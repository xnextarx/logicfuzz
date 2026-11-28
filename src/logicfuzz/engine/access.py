"""Control de acceso: BOLA/IDOR, BFLA y acceso sin autenticar.

Para cada acción se obtiene la respuesta del propietario (línea base) y se
repite la misma petición como cada uno de los demás actores. ``judge`` decide
con las respuestas ya obtenidas, sin red, así que se prueba aparte.

- Lecturas: hay hallazgo si el otro actor recibe 2xx y una respuesta
  parecida a la del propietario (no solo un 200 con un mensaje de error).
- Escrituras: basta el 2xx; DELETE además exige que, después, el propietario
  ya no encuentre el recurso, porque no se puede repetir para verificar.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

import httpx

from logicfuzz.ingest.users import ANONYMOUS, Session
from logicfuzz.invariants import Invariant, InvariantSet
from logicfuzz.model import Exchange, Finding, FindingKind, Operation
from logicfuzz.safety import SafetyError

from .actions import Action
from .compare import has_content, is_success, similarity
from .http import send

log = logging.getLogger(__name__)

READ_METHODS = frozenset({"GET", "HEAD"})
ACCESS_RULES = ("owner_only", "role_required", "auth_required")


@dataclass(frozen=True)
class Verdict:
    kind: FindingKind
    confidence: float
    evidence: str


def rules_for(endpoint: str, op: Operation | None, invariants: InvariantSet) -> list[Invariant]:
    found = [i for i in invariants.for_endpoint(endpoint) if i.rule in ACCESS_RULES]
    # Cualquier regla de acceso explícita ya cubre al anónimo; la implícita
    # del OpenAPI solo entra cuando nadie ha escrito nada para este endpoint.
    if op is not None and op.requires_auth and not found:
        found.append(
            Invariant(
                id="openapi-security",
                rule="auth_required",
                endpoints=[endpoint],
                severity="medium",
                description="El OpenAPI declara seguridad para esta operación",
            )
        )
    return found


def _kind_for(inv: Invariant, owner: Session, actor: Session) -> FindingKind | None:
    if actor.user == owner.user:
        return None
    anonymous = actor.user == ANONYMOUS
    if inv.rule == "auth_required":
        return "UNAUTHENTICATED_ACCESS" if anonymous else None
    if inv.rule == "owner_only":
        if actor.role in inv.roles:  # roles exentos (p. ej. admin)
            return None
        return "UNAUTHENTICATED_ACCESS" if anonymous else "BOLA"
    if inv.rule == "role_required":
        if actor.role in inv.roles:
            return None
        return "UNAUTHENTICATED_ACCESS" if anonymous else "BFLA"
    return None


def judge(
    inv: Invariant,
    method: str,
    owner: Session,
    actor: Session,
    baseline: Exchange | None,
    probe: Exchange,
    threshold: float,
) -> Verdict | None:
    kind = _kind_for(inv, owner, actor)
    if kind is None or probe.response is None or not is_success(probe.response.status):
        return None
    status = probe.response.status

    if method.upper() in READ_METHODS:
        if baseline is None or baseline.response is None:
            return None
        if not is_success(baseline.response.status) or not has_content(baseline.response):
            return None
        sim = similarity(baseline.response, probe.response)
        if sim < threshold:
            return None
        return Verdict(
            kind,
            round(sim, 2),
            f"{actor.user} obtiene HTTP {status} con el {sim:.0%} de los datos de {owner.user}",
        )

    if method.upper() == "DELETE":
        gone = baseline is not None and baseline.response and baseline.response.status in (404, 410)
        if not gone:
            return None
        return Verdict(
            kind,
            0.9,
            f"{actor.user} borra con HTTP {status}; después {owner.user} recibe "
            f"{baseline.response.status}",
        )

    return Verdict(kind, 0.7, f"{actor.user} ejecuta la operación con HTTP {status}")


def judge_owner_role(inv: Invariant, owner: Session, baseline: Exchange) -> Verdict | None:
    """El propio propietario no tiene el rol exigido y aun así la operación funciona."""
    if inv.rule != "role_required" or owner.role in inv.roles or baseline.response is None:
        return None
    if not is_success(baseline.response.status):
        return None
    return Verdict(
        "BFLA",
        0.8,
        f"{owner.user} (rol {owner.role}) ejecuta una operación reservada a "
        f"{', '.join(inv.roles)} con HTTP {baseline.response.status}",
    )


def _finding(
    action: Action, inv: Invariant, verdict: Verdict, attacker: str, steps: list[Exchange]
) -> Finding:
    labels = {
        "BOLA": "Acceso a objeto ajeno",
        "BFLA": "Función sin control de rol",
        "UNAUTHENTICATED_ACCESS": "Acceso sin autenticación",
    }
    return Finding(
        kind=verdict.kind,
        title=f"{labels.get(verdict.kind, verdict.kind)}: {action.endpoint}",
        severity=inv.severity,
        endpoint=action.endpoint,
        invariant_id=inv.id,
        owner=action.owner,
        attacker=attacker,
        evidence=verdict.evidence,
        confidence=verdict.confidence,
        steps=steps,
    )


async def check_action(
    client: httpx.AsyncClient,
    action: Action,
    sessions: dict[str, Session],
    invariants: InvariantSet,
    threshold: float = 0.8,
    verify_runs: int = 1,
) -> list[Finding]:
    rules = rules_for(action.endpoint, action.operation, invariants)
    if not rules:
        return []
    owner = sessions[action.owner]
    actors = [s for s in sessions.values() if s.user != owner.user]
    method = action.request.method.upper()

    try:
        if method in READ_METHODS:
            baseline = await send(client, action.request, owner)
            probes = [await send(client, action.request, a) for a in actors]
        else:
            # En escrituras el propietario va al final: así un DELETE ajeno se nota.
            probes = [await send(client, action.request, a) for a in actors]
            baseline = await send(client, action.request, owner)
    except SafetyError as exc:
        log.info("omitida %s: %s", action.endpoint, exc)
        return []
    except httpx.HTTPError as exc:
        log.warning("error de red en %s: %s", action.endpoint, exc)
        return []

    findings = []
    for inv in rules:
        v = judge_owner_role(inv, owner, baseline)
        if v:
            findings.append(_finding(action, inv, v, owner.user, [baseline]))
        for actor, probe in zip(actors, probes, strict=True):
            v = judge(inv, method, owner, actor, baseline, probe, threshold)
            if v is None:
                continue
            steps = [baseline, probe] if method in READ_METHODS else [probe, baseline]
            f = _finding(action, inv, v, actor.user, steps)
            if await _reproduces(
                client, action, inv, owner, actor, baseline, threshold, verify_runs
            ):
                f.reproduced = verify_runs
                findings.append(f)
            else:
                log.info("descartado (no se reproduce): %s como %s", action.endpoint, actor.user)
    return findings


async def _reproduces(
    client: httpx.AsyncClient,
    action: Action,
    inv: Invariant,
    owner: Session,
    actor: Session,
    baseline: Exchange,
    threshold: float,
    runs: int,
) -> bool:
    method = action.request.method.upper()
    if method == "DELETE":
        return True  # verificado por efecto: el propietario ya no ve el recurso
    for _ in range(runs):
        try:
            probe = await send(client, action.request, actor)
        except (SafetyError, httpx.HTTPError):
            return False
        if judge(inv, method, owner, actor, baseline, probe, threshold) is None:
            return False
    return True
