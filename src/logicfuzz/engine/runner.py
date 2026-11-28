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


async def build_context(cfg: RunConfig, client: httpx.AsyncClient, base_url: str) -> Context:
    ops = load_operations(cfg.openapi) if cfg.openapi else []
    invariants = load_invariants(cfg.invariants) if cfg.invariants else InvariantSet()

    anonymous = anonymous_session()
    for spec in cfg.setup:
        await send(client, spec_request(base_url, spec), anonymous)

    sessions = {}
    for user in cfg.users:
        session = await authenticate(client, base_url, user)
        for spec in user.fixtures:
            ex = await send(client, spec_request(base_url, spec), session)
            log.debug("fixture %s %s -> %s", spec.method, spec.path, ex.response.status)
        sessions[user.name] = session
    sessions[anonymous.user] = anonymous

    actions: list[Action] = []
    if cfg.har:
        actions += from_har(load_har(cfg.har.path, base_url), cfg.har.user, ops)
    if ops:
        objects = await resolve_objects(client, base_url, cfg, sessions)
        roles = {u.name: u.role for u in cfg.users}
        actions += from_openapi(ops, base_url, objects, roles, wanted_endpoints(ops, invariants))
    actions = [a for a in dedupe_and_order(actions) if not skipped(a.endpoint, cfg.skip_endpoints)]
    return Context(cfg, client, base_url, ops, invariants, sessions, actions)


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
        result.findings = dedupe_findings(findings)
        result.requests_sent = guard_of(client).sent
    result.duration_s = round(time.perf_counter() - t0, 2)
    return result
