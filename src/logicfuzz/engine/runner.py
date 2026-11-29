from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from fnmatch import fnmatchcase

import httpx

from logicfuzz.config import RunConfig
from logicfuzz.ingest.har import load_har
from logicfuzz.ingest.openapi import load_operations
from logicfuzz.ingest.users import (
    RequestSpec,
    Session,
    anonymous_session,
    authenticate,
    dig,
    fill_vars,
)
from logicfuzz.invariants import InvariantSet, load_invariants
from logicfuzz.model import Finding, HttpRequest, Operation
from logicfuzz.safety import SafetyPolicy, Targets, guard_of, make_client

from . import access
from .actions import Action, dedupe_and_order, from_har, from_openapi
from .http import send

log = logging.getLogger(__name__)


@dataclass
class RunResult:
    target: str
    base_url: str
    started: str
    duration_s: float = 0.0
    requests_sent: int = 0
    actions: int = 0
    checks: list[str] = field(default_factory=list)
    read_only: bool = False
    findings: list[Finding] = field(default_factory=list)


@dataclass
class Context:
    cfg: RunConfig
    client: httpx.AsyncClient
    base_url: str
    ops: list[Operation]
    invariants: InvariantSet
    sessions: dict[str, Session]
    actions: list[Action]
    har: list = field(default_factory=list)
    variables: dict[str, dict[str, str]] = field(default_factory=dict)
    read_only: bool = False

    def actor_for(self, op: Operation | None, requires_auth: bool) -> Session:
        """Quién ejecuta una prueba sobre un endpoint: anónimo si no pide auth."""
        needs = op.requires_auth if op is not None else requires_auth
        if not needs:
            return self.sessions[anonymous_session().user]
        return next(s for name, s in self.sessions.items() if name != anonymous_session().user)

    def sample_body(self, endpoint: str) -> str | None:
        """Un cuerpo real para ese endpoint, preferiblemente del HAR."""
        for a in self.actions:
            if a.endpoint == endpoint and a.request.body:
                return a.request.body
        return None

    def sample_action(self, endpoint: str) -> Action | None:
        """Una acción grabada (petición concreta + propietario) para ese endpoint."""
        for a in self.actions:
            if a.endpoint == endpoint and a.request.body:
                return a
        return None


async def resolve_objects(
    client: httpx.AsyncClient, base_url: str, cfg: RunConfig, sessions: dict[str, Session]
) -> dict[str, dict[str, str]]:
    """Valores de parámetros que pertenecen a cada usuario."""
    out: dict[str, dict[str, str]] = {}
    for user in cfg.users:
        values: dict[str, str] = {}
        for param, ref in user.objects.items():
            if ref.value is not None:
                values[param] = ref.value
                continue
            method, _, path = (ref.from_ or "").partition(" ")
            req = HttpRequest(method=method or "GET", url=base_url + path)
            ex = await send(client, req, sessions[user.name])
            value = dig(ex.response.json_body(), ref.path or "") if ex.response else None
            if value is None:
                log.warning("%s: no se pudo obtener %s de %s", user.name, param, ref.from_)
            else:
                values[param] = str(value)
        out[user.name] = values
    return out


def spec_request(base_url: str, spec: RequestSpec) -> HttpRequest:
    headers = dict(spec.headers)
    body = None
    if spec.json_body is not None:
        body = json.dumps(spec.json_body)
        headers.setdefault("Content-Type", "application/json")
    return HttpRequest(method=spec.method, url=base_url + spec.path, headers=headers, body=body)


def wanted_endpoints(ops: list[Operation], invariants: InvariantSet) -> set[str]:
    """Endpoints del OpenAPI que merece la pena probar.

    Las escrituras solo si una invariante explícita las cubre: generar un POST
    con un cuerpo de ejemplo contra cualquier endpoint autenticado acaba
    cambiando contraseñas o emails de los propios usuarios de prueba.
    """
    wanted = set()
    for op in ops:
        explicit = [i for i in invariants.for_endpoint(op.key) if i.rule in access.ACCESS_RULES]
        if explicit or (op.method in access.READ_METHODS and op.requires_auth):
            wanted.add(op.key)
    return wanted


def skipped(endpoint: str, patterns: list[str]) -> bool:
    return any(fnmatchcase(endpoint, p) for p in patterns)


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    """Un hallazgo por (tipo, endpoint, invariante); se queda el de más confianza."""
    best: dict[str, Finding] = {}
    actors: dict[str, list[str]] = {}
    for f in findings:
        seen = actors.setdefault(f.fingerprint, [])
        if f.attacker and f.attacker not in seen:
            seen.append(f.attacker)
        current = best.get(f.fingerprint)
        if current is None or f.confidence > current.confidence:
            best[f.fingerprint] = f
    for key, f in best.items():
        f.affected = actors[key]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(best.values(), key=lambda f: (order[f.severity], f.endpoint, f.kind))


_SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
FAIL_LEVELS = ("any", "low", "medium", "high", "critical", "none")


def meets_gate(findings: list[Finding], fail_on: str) -> bool:
    """¿Debe fallar la ejecución? ``fail_on`` es el nivel mínimo que cuenta.

    ``any`` falla con cualquier hallazgo, ``none`` nunca falla, y una severidad
    falla si hay algún hallazgo de ese nivel o superior.
    """
    if fail_on == "none":
        return False
    if fail_on == "any":
        return bool(findings)
    threshold = _SEVERITY_ORDER[fail_on]
    return any(_SEVERITY_ORDER[f.severity] >= threshold for f in findings)


async def build_context(cfg: RunConfig, client: httpx.AsyncClient, base_url: str) -> Context:
    ops = load_operations(cfg.openapi) if cfg.openapi else []
    invariants = load_invariants(cfg.invariants) if cfg.invariants else InvariantSet()

    anonymous = anonymous_session()
    for spec in cfg.setup:
        await send(client, spec_request(base_url, spec), anonymous)

    sessions = {}
    variables: dict[str, dict[str, str]] = {}
    for user in cfg.users:
        session = await authenticate(client, base_url, user)
        variables[user.name] = await run_fixtures(client, base_url, user.fixtures, session)
        sessions[user.name] = session
    sessions[anonymous.user] = anonymous

    har = load_har(cfg.har.path, base_url) if cfg.har else []
    actions: list[Action] = []
    if cfg.har:
        actions += from_har(har, cfg.har.user, ops)
    if ops:
        objects = await resolve_objects(client, base_url, cfg, sessions)
        roles = {u.name: u.role for u in cfg.users}
        actions += from_openapi(ops, base_url, objects, roles, wanted_endpoints(ops, invariants))
    actions = [a for a in dedupe_and_order(actions) if not skipped(a.endpoint, cfg.skip_endpoints)]
    return Context(cfg, client, base_url, ops, invariants, sessions, actions, har, variables)


async def run_fixtures(
    client: httpx.AsyncClient, base_url: str, specs: list[RequestSpec], session: Session
) -> dict[str, str]:
    """Ejecuta los fixtures en orden y devuelve las variables capturadas."""
    variables: dict[str, str] = {}
    for spec in specs:
        spec = spec.model_copy(
            update={
                "path": fill_vars(spec.path, variables),
                "json_body": fill_vars(spec.json_body, variables),
            }
        )
        ex = await send(client, spec_request(base_url, spec), session)
        if ex.response is None:
            continue
        log.debug("fixture %s %s -> %s", spec.method, spec.path, ex.response.status)
        body = ex.response.json_body()
        for name, path in spec.capture.items():
            found = dig(body, path)
            if found is None:
                log.warning("fixture %s: no se pudo capturar %s (%s)", spec.path, name, path)
            else:
                variables[name] = str(found)
    return variables


def invariant_request(ctx: Context, inv) -> tuple[str, HttpRequest] | None:
    """Petición base de un field_range declarada en la invariante, con variables resueltas."""
    if inv.request is None:
        return None
    actor = inv.actor or next(iter(ctx.variables), "")
    spec = RequestSpec.model_validate(fill_vars(inv.request, ctx.variables.get(actor, {})))
    if "{{" in spec.path:
        log.info("%s: faltan variables capturadas para la petición", inv.id)
        return None
    return actor, spec_request(ctx.base_url, spec)


async def _reset(client: httpx.AsyncClient, cfg: RunConfig, base_url: str) -> None:
    anon = anonymous_session()
    for spec in cfg.setup:
        await send(client, spec_request(base_url, spec), anon)


def _har_steps(ctx: Context, inv) -> list[HttpRequest]:
    """Una petición grabada por cada paso del flujo, en orden."""
    steps = []
    for ep in inv.steps:
        method, _, path = ep.partition(" ")
        match = next(
            (e.request for e in ctx.har if e.request.method == method and _path_matches(path, e)),
            None,
        )
        if match is None:
            return []
        steps.append(match)
    return steps


def _path_matches(template: str, entry) -> bool:
    from logicfuzz.model import path_regex

    return bool(path_regex(template).fullmatch(entry.request.path))


async def run_phase2(ctx: Context) -> list[Finding]:
    from . import flows, race, values

    cfg, client, base = ctx.cfg, ctx.client, ctx.base_url
    findings: list[Finding] = []

    if "mass_assignment" in cfg.checks:
        for inv in ctx.invariants.by_rule("readonly_fields"):
            op = _op_for(ctx, inv.endpoints[0])
            actor = ctx.actor_for(op, requires_auth=False)
            findings += await values.check_mass_assignment(client, base, inv, actor)

    if "values" in cfg.checks:
        for inv in ctx.invariants.by_rule("field_range"):
            declared = invariant_request(ctx, inv)
            if declared is not None:
                owner, request = declared
                actor = ctx.sessions[owner]
            else:
                action = ctx.sample_action(inv.endpoints[0])
                if action is None:
                    log.info("%s: sin petición grabada para field_range", inv.id)
                    continue
                actor = ctx.sessions.get(action.owner) or ctx.actor_for(action.operation, True)
                request = action.request
            findings += await values.check_field_range(client, base, inv, actor, request)

    if "race" in cfg.checks and not ctx.read_only:
        for inv in ctx.invariants.by_rule("single_use"):
            op = _op_for(ctx, inv.endpoints[0])
            actor = ctx.actor_for(op, requires_auth=True)
            findings += await race.check_race(
                client, base, inv, actor, cfg.race_concurrency, ctx.sample_body(inv.endpoints[0])
            )

    if "flows" in cfg.checks and not ctx.read_only:

        async def reset() -> None:
            await _reset(client, cfg, base)

        for inv in ctx.invariants.by_rule("flow_order"):
            if inv.requests is not None:
                declared = flow_specs(ctx, inv)
                if declared is None:
                    continue
                owner, specs = declared
                findings += await flows.check_flow_declared(
                    client, base, inv, specs, ctx.sessions[owner], reset
                )
                continue
            steps = _har_steps(ctx, inv)
            if not steps:
                log.info("%s: faltan pasos en el HAR para el flujo", inv.id)
                continue
            actor = ctx.sessions.get(cfg.har.user) if cfg.har else None
            findings += await flows.check_flow(
                client, inv, steps, actor or anonymous_session(), reset
            )
        for inv in ctx.invariants.by_rule("state_transition"):
            actor = inv.actor or next(iter(ctx.variables), None)
            if actor is None or actor not in ctx.sessions:
                log.info("%s: sin actor para la máquina de estados", inv.id)
                continue
            captured = ctx.variables.get(actor, {})
            setup = [RequestSpec.model_validate(fill_vars(r, captured)) for r in inv.setup]
            trans = [
                RequestSpec.model_validate(fill_vars(t.request, captured)) for t in inv.transitions
            ]
            findings += await flows.check_state_machine(
                client, base, inv, setup, trans, ctx.sessions[actor], reset
            )
    return findings


def flow_specs(ctx: Context, inv) -> tuple[str, list[RequestSpec]] | None:
    """Pasos declarados de un flow_order, con las variables de fixtures resueltas.

    Las variables del propio flujo (capturadas entre pasos) se dejan sin
    resolver; las rellena ``check_flow_declared`` en cada reproducción.
    """
    actor = inv.actor or next(iter(ctx.variables), None)
    if actor is None or actor not in ctx.sessions:
        log.info("%s: sin actor para el flujo declarado", inv.id)
        return None
    captured = ctx.variables.get(actor, {})
    specs = [RequestSpec.model_validate(fill_vars(r, captured)) for r in inv.requests]
    return actor, specs


def _op_for(ctx: Context, endpoint: str):
    return next((op for op in ctx.ops if op.key == endpoint), None)


async def run(
    cfg: RunConfig,
    targets: Targets,
    *,
    read_only: bool = False,
    authorized: bool = False,
    max_rate: float | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> RunResult:
    """``transport`` sustituye a la red real (tests); la política se aplica igual."""
    target = targets.by_name(cfg.target)
    policy = SafetyPolicy(targets, read_only=read_only, authorized=authorized, max_rate=max_rate)
    result = RunResult(
        target=target.name,
        base_url=target.base_url,
        started=datetime.now(UTC).isoformat(timespec="seconds"),
        checks=list(cfg.checks),
        read_only=read_only,
    )
    t0 = time.perf_counter()
    async with make_client(policy, inner=transport) as client:
        ctx = await build_context(cfg, client, target.base_url)
        ctx.read_only = read_only
        result.actions = len(ctx.actions)
        log.info("%d acciones, %d usuarios", len(ctx.actions), len(cfg.users))

        findings: list[Finding] = []
        if "access" in cfg.checks:
            for action in ctx.actions:
                findings += await access.check_action(
                    client,
                    action,
                    ctx.sessions,
                    ctx.invariants,
                    cfg.similarity_threshold,
                    cfg.verify_runs,
                )
        findings += await run_phase2(ctx)
        result.findings = dedupe_findings(findings)
        result.requests_sent = guard_of(client).sent
    result.duration_s = round(time.perf_counter() - t0, 2)
    return result
