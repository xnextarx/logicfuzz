"""Máquinas de estados de flujos a partir del tráfico grabado.

Un flujo es una secuencia de pasos que debería ocurrir en orden (carrito →
pedido → pago → entrega). Con las peticiones reales del HAR probamos a:

- **saltar** un paso intermedio y ver si el último sigue aceptándose;
- **reordenar** dos pasos consecutivos.

Para que cada intento parta del mismo estado, antes de cada uno se ejecuta
``reset`` (normalmente el ``setup`` global de la configuración). Sin un reset
fiable el resultado no sería reproducible, así que si no hay reset el check
se omite.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable

import httpx

from logicfuzz.ingest.users import Session
from logicfuzz.invariants import Invariant
from logicfuzz.model import Exchange, Finding, HttpRequest

from .compare import is_success
from .http import send

log = logging.getLogger(__name__)

Reset = Callable[[], Awaitable[None]]


async def _replay(client, requests: list[HttpRequest], session: Session) -> list[Exchange]:
    out = []
    for req in requests:
        out.append(await send(client, req, session))
    return out


def _last_ok(exchanges: list[Exchange]) -> bool:
    return (
        bool(exchanges)
        and exchanges[-1].response is not None
        and is_success(exchanges[-1].response.status)
    )


async def check_flow(
    client: httpx.AsyncClient,
    inv: Invariant,
    steps: list[HttpRequest],
    session: Session,
    reset: Reset | None,
) -> list[Finding]:
    if reset is None or len(steps) < 2:
        if reset is None:
            log.info("%s: sin reset fiable, se omite el check de flujo", inv.id)
        return []

    await reset()
    baseline = await _replay(client, steps, session)
    if not _last_ok(baseline):
        log.info("%s: el flujo completo no termina en 2xx, no se puede probar", inv.id)
        return []

    findings = []
    last = inv.steps[-1]

    # Saltar cada paso intermedio: si el último sigue en 2xx, no era requisito.
    for i in range(len(steps) - 1):
        await reset()
        trial = await _replay(client, steps[:i] + steps[i + 1 :], session)
        if _last_ok(trial):
            findings.append(
                _finding(
                    inv,
                    f"Se puede ejecutar «{last}» saltándose el paso «{inv.steps[i]}»",
                    trial,
                )
            )

    # Reordenar los dos primeros pasos.
    await reset()
    swapped = [steps[1], steps[0], *steps[2:]]
    trial = await _replay(client, swapped, session)
    if _last_ok(trial):
        findings.append(
            _finding(
                inv, f"Los pasos «{inv.steps[0]}» y «{inv.steps[1]}» se pueden invertir", trial
            )
        )
    return findings


def _finding(inv: Invariant, evidence: str, steps: list[Exchange]) -> Finding:
    return Finding(
        kind="FLOW_BYPASS",
        title=f"Flujo sin orden forzado: {inv.id}",
        severity=inv.severity,
        endpoint=inv.endpoints[0],
        invariant_id=inv.id,
        evidence=evidence,
        confidence=0.9,
        steps=steps,
        reproduced=1,
    )
