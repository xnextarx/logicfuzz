"""Manipulación de valores y mass assignment.

- ``field_range``: enviar valores fuera del rango de negocio y ver si el
  servidor los acepta (y, si hay ``check``, si el valor malo queda guardado).
- ``readonly_fields``: inyectar campos que el cliente no debería poder fijar
  (``admin``, ``role``, saldo...) y confirmar que tomaron efecto.

La confirmación es lo que separa un hallazgo de un falso positivo: un 2xx a
secas no basta, hay que ver el efecto.
"""

from __future__ import annotations

import logging
import secrets
from typing import Any

import httpx

from logicfuzz.ingest.users import Session, dig, session_for
from logicfuzz.invariants import Invariant
from logicfuzz.model import Finding, HttpRequest

from .compare import is_success
from .http import send
from .mutate import injection_mutations, range_mutations
from .split import split_endpoint

log = logging.getLogger(__name__)


def render(value: Any, uid: str) -> Any:
    if isinstance(value, str):
        return value.replace("{{uid}}", uid)
    if isinstance(value, dict):
        return {k: render(v, uid) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, uid) for v in value]
    return value


def _probe_body(inv: Invariant, uid: str) -> dict[str, Any] | None:
    if inv.probe is not None:
        return render(inv.probe, uid)
    return None


async def _reads_back(
    client: httpx.AsyncClient, base_url: str, inv: Invariant, uid: str, session: Session
) -> Any:
    """Lee el campo de verificación tras una creación, iniciando sesión como la entidad nueva."""
    if inv.verify_login is not None:
        vl = inv.verify_login
        spec = render(vl.login, uid)
        method, path = spec.get("method", "POST"), spec["path"]
        ex = await send(
            client,
            HttpRequest(
                method=method,
                url=base_url + path,
                headers={"Content-Type": "application/json"},
                body=_dumps(spec.get("json")),
            ),
            session,
        )
        token = (
            dig(ex.response.json_body(), spec.get("token_path", "token")) if ex.response else None
        )
        if not token:
            return None
        new_session = session_for(_bearer_user(), str(token))
        cm, cp = split_endpoint(vl.check)
        ex = await send(client, HttpRequest(method=cm, url=base_url + cp), new_session)
        return dig(ex.response.json_body(), vl.field) if ex.response else None
    if inv.check is not None:
        cm, cp = split_endpoint(inv.check)
        ex = await send(client, HttpRequest(method=cm, url=base_url + cp), session)
        return dig(ex.response.json_body(), inv.check_field or "") if ex.response else None
    return None


async def check_mass_assignment(
    client: httpx.AsyncClient, base_url: str, inv: Invariant, actor: Session
) -> list[Finding]:
    method, path = split_endpoint(inv.endpoints[0])
    findings = []
    for field in inv.fields:
        uid = secrets.token_hex(4)
        base = _probe_body(inv, uid)
        if base is None:
            log.info("%s: sin cuerpo para probar mass assignment", inv.id)
            return []
        for mut in injection_mutations(base, field):
            req = HttpRequest(
                method=method,
                url=base_url + path,
                headers={"Content-Type": "application/json"},
                body=mut.body,
            )
            created = await send(client, req, actor)
            if created.response is None or not is_success(created.response.status):
                continue
            got = await _reads_back(client, base_url, inv, uid, actor)
            if got is not None and _matches(got, mut.value):
                created.note = mut.note
                findings.append(
                    _finding(
                        inv,
                        "MASS_ASSIGNMENT",
                        f"El cliente fija {field}={mut.value!r} y queda guardado "
                        f"(leído de vuelta: {got!r})",
                        actor.user,
                        [created],
                    )
                )
                break  # un valor que funciona basta para este campo
    return findings


async def check_field_range(
    client: httpx.AsyncClient, base_url: str, inv: Invariant, actor: Session, recorded_body: str
) -> list[Finding]:
    from .mutate import parse_body

    method, path = split_endpoint(inv.endpoints[0])
    base = parse_body(recorded_body)
    if base is None or inv.field not in base:
        return []
    url = base_url + path
    baseline = await send(
        client,
        HttpRequest(
            method=method, url=url, body=recorded_body, headers={"Content-Type": "application/json"}
        ),
        actor,
    )
    if baseline.response is None or not is_success(baseline.response.status):
        return []  # si ni el valor válido se acepta, no podemos comparar

    for mut in range_mutations(base, inv.field):
        if not _within_declared(inv, mut.value):
            req = HttpRequest(
                method=method, url=url, body=mut.body, headers={"Content-Type": "application/json"}
            )
            ex = await send(client, req, actor)
            if ex.response is None or not is_success(ex.response.status):
                continue
            confirmed = True
            if inv.check and inv.check_field:
                cm, cp = split_endpoint(inv.check)
                rb = await send(client, HttpRequest(method=cm, url=base_url + cp), actor)
                confirmed = rb.response is not None and _matches(
                    dig(rb.response.json_body(), inv.check_field), mut.value
                )
            if confirmed:
                ex.note = mut.note
                return [
                    _finding(
                        inv,
                        "VALUE_MANIPULATION",
                        f"El servidor acepta {mut.note}, fuera del rango declarado",
                        actor.user,
                        [baseline, ex],
                        confidence=1.0 if (inv.check and inv.check_field) else 0.6,
                    )
                ]
    return []


def _within_declared(inv: Invariant, value: Any) -> bool:
    if not isinstance(value, int | float):
        return False
    if inv.min is not None and value < inv.min:
        return False
    return not (inv.max is not None and value > inv.max)


def _matches(got: Any, injected: Any) -> bool:
    """¿El valor leído de vuelta es exactamente el que se inyectó?"""
    if isinstance(injected, bool):
        truthy = {"true", "1", "yes"}
        return (str(got).lower() in truthy) is injected
    return str(got).lower() == str(injected).lower()


def _dumps(value: Any) -> str | None:
    import json

    return None if value is None else json.dumps(value)


def _bearer_user() -> Session:
    from logicfuzz.ingest.users import User

    return User(name="__new__", token="x", scheme="bearer")  # noqa: S106


def _finding(inv, kind, evidence, attacker, steps, confidence: float = 1.0) -> Finding:
    labels = {"MASS_ASSIGNMENT": "Mass assignment", "VALUE_MANIPULATION": "Valor fuera de rango"}
    return Finding(
        kind=kind,
        title=f"{labels[kind]}: {inv.endpoints[0]}",
        severity=inv.severity,
        endpoint=inv.endpoints[0],
        invariant_id=inv.id,
        attacker=attacker,
        evidence=evidence,
        confidence=confidence,
        steps=steps,
        reproduced=1,
    )
