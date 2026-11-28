"""Condiciones de carrera en acciones que deberían ser de un solo uso.

Se lanza una ráfaga de peticiones idénticas en paralelo. Si más de una
"triunfa" (aplica el efecto), la comprobación de unicidad del servidor tiene
una ventana de carrera. Cuando la invariante apunta a un contador con
``check``/``check_field``, se mide además el efecto acumulado.

El rate limit del objetivo sigue vigente: para que la ventana sea estrecha
conviene un ``rate_limit`` alto en ``targets.yaml`` o ``--max-rate``.
"""

from __future__ import annotations

import asyncio
import logging
import secrets

import httpx

from logicfuzz.ingest.users import Session, dig
from logicfuzz.invariants import Invariant
from logicfuzz.model import Exchange, Finding, HttpRequest

from .compare import is_success
from .http import send
from .split import split_endpoint
from .values import render

log = logging.getLogger(__name__)


def _applied(inv: Invariant, ex: Exchange) -> bool:
    if ex.response is None or not is_success(ex.response.status):
        return False
    if inv.success_marker:
        return inv.success_marker.lower() in ex.response.body.lower()
    return True


async def _counter(client: httpx.AsyncClient, base_url: str, inv: Invariant, actor: Session):
    if not (inv.check and inv.check_field):
        return None
    cm, cp = split_endpoint(inv.check)
    ex = await send(client, HttpRequest(method=cm, url=base_url + cp), actor)
    value = dig(ex.response.json_body(), inv.check_field) if ex.response else None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


async def check_race(
    client: httpx.AsyncClient,
    base_url: str,
    inv: Invariant,
    actor: Session,
    concurrency: int,
    recorded_body: str | None = None,
) -> list[Finding]:
    method, path = split_endpoint(inv.endpoints[0])
    uid = secrets.token_hex(4)
    body = _dumps(render(inv.probe, uid)) if inv.probe is not None else recorded_body
    req = HttpRequest(
        method=method,
        url=base_url + path,
        body=body,
        headers={"Content-Type": "application/json"} if body else {},
    )
    before = await _counter(client, base_url, inv, actor)
    results = await asyncio.gather(
        *(send(client, req, actor) for _ in range(concurrency)), return_exceptions=True
    )
    exchanges = [r for r in results if isinstance(r, Exchange)]
    applied = [e for e in exchanges if _applied(inv, e)]
    after = await _counter(client, base_url, inv, actor)

    if len(applied) <= 1:
        return []
    effect = ""
    if before is not None and after is not None:
        effect = f"; el contador pasó de {before:g} a {after:g}"
    return [
        Finding(
            kind="RACE_CONDITION",
            title=f"Condición de carrera: {inv.endpoints[0]}",
            severity=inv.severity,
            endpoint=inv.endpoints[0],
            invariant_id=inv.id,
            owner=actor.user,
            attacker=actor.user,
            evidence=(
                f"{len(applied)} de {concurrency} peticiones concurrentes aplicaron una acción "
                f"de un solo uso{effect}"
            ),
            confidence=1.0,
            steps=applied[:3],
            reproduced=1,
        )
    ]


def _dumps(value):
    import json

    return None if value is None else json.dumps(value)
