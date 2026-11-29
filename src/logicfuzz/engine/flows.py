"""Máquinas de estados de flujos a partir del tráfico grabado o declarado.

Un flujo es una secuencia de pasos que debería ocurrir en orden (carrito →
pedido → pago → entrega). Probamos a:

- **saltar** un paso intermedio y ver si el último sigue aceptándose;
- **reordenar** los dos primeros pasos.

Hay dos formas de dar los pasos:

- **Grabados** (HAR): peticiones fijas que se reproducen tal cual. Como el
  estado no se puede regenerar, antes de cada intento se ejecuta ``reset``
  (el ``setup`` global). Sin un reset fiable el resultado no sería
  reproducible, así que el check se omite.
- **Declarados** (``requests`` en la invariante): cada paso es una petición
  con ``{{variables}}`` que se capturan de la respuesta de un paso anterior
  (igual que los fixtures). Así cada intento crea su propio recurso fresco y
  no necesita reset: un ``order_id`` nuevo por intento, en vez de reusar uno
  del HAR que ya está consumido.

Cuando un paso referencia una variable que no se capturó (porque el paso que
la producía se saltó o se movió detrás), la petición no se puede construir y
el intento se descarta: eso es exactamente el orden que el servidor sí exige,
no un fallo.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import httpx

from logicfuzz.ingest.users import RequestSpec, Session, dig, fill_vars
from logicfuzz.invariants import Invariant
from logicfuzz.model import Exchange, Finding, HttpRequest

from .compare import is_success
from .http import send

log = logging.getLogger(__name__)

Reset = Callable[[], Awaitable[None]]


@dataclass
class _Step:
    """Un paso del flujo: fijo (grabado) o declarado con captura de variables."""

    label: str
    fixed: HttpRequest | None = None
    spec: RequestSpec | None = None
    base_url: str = ""

    def build(self, variables: dict[str, str]) -> HttpRequest | None:
        if self.fixed is not None:
            return self.fixed
        assert self.spec is not None
        path = fill_vars(self.spec.path, variables)
        body = fill_vars(self.spec.json_body, variables)
        if _unresolved(path) or _unresolved(body):
            return None  # falta una variable de un paso anterior
        headers = dict(self.spec.headers)
        data = None
        if body is not None:
            data = json.dumps(body)
            headers.setdefault("Content-Type", "application/json")
        return HttpRequest(
            method=self.spec.method, url=self.base_url + path, headers=headers, body=data
        )

    def capture(self, ex: Exchange, variables: dict[str, str]) -> None:
        if self.spec is None or not self.spec.capture or ex.response is None:
            return
        body = ex.response.json_body()
        for name, path in self.spec.capture.items():
            found = dig(body, path)
            if found is not None:
                variables[name] = str(found)


def _unresolved(value: object) -> bool:
    if isinstance(value, str):
        return "{{" in value
    if isinstance(value, dict):
        return any(_unresolved(v) for v in value.values())
    if isinstance(value, list):
        return any(_unresolved(v) for v in value)
    return False


async def _run(
    client: httpx.AsyncClient, steps: list[_Step], order: list[int], session: Session
) -> tuple[list[Exchange], bool]:
    """Reproduce los pasos en el orden dado, encadenando variables capturadas.

    Devuelve los intercambios y si la secuencia pudo construirse entera.
    """
    variables: dict[str, str] = {}
    out: list[Exchange] = []
    for i in order:
        step = steps[i]
        req = step.build(variables)
        if req is None:
            return out, False
        ex = await send(client, req, session)
        out.append(ex)
        step.capture(ex, variables)
    return out, True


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
    """Flujo con pasos grabados (HAR). Necesita ``reset`` entre intentos."""
    if reset is None:
        if len(steps) >= 2:
            log.info("%s: sin reset fiable, se omite el check de flujo", inv.id)
        return []
    plan = [_Step(label=inv.steps[i], fixed=req) for i, req in enumerate(steps)]
    return await _detect(client, inv, plan, session, reset)


async def check_flow_declared(
    client: httpx.AsyncClient,
    base_url: str,
    inv: Invariant,
    specs: list[RequestSpec],
    session: Session,
    reset: Reset | None = None,
) -> list[Finding]:
    """Flujo con pasos declarados que encadenan variables; no exige reset."""
    plan = [_Step(label=inv.steps[i], spec=spec, base_url=base_url) for i, spec in enumerate(specs)]
    return await _detect(client, inv, plan, session, reset)


async def _detect(
    client: httpx.AsyncClient,
    inv: Invariant,
    steps: list[_Step],
    session: Session,
    reset: Reset | None,
) -> list[Finding]:
    n = len(steps)
    if n < 2:
        return []

    async def run(order: list[int]) -> tuple[list[Exchange], bool]:
        if reset is not None:
            await reset()
        return await _run(client, steps, order, session)

    baseline, complete = await run(list(range(n)))
    if not complete or not _last_ok(baseline):
        log.info("%s: el flujo completo no termina en 2xx, no se puede probar", inv.id)
        return []

    findings = []
    last = inv.steps[-1]

    # Saltar cada paso intermedio: si el último sigue en 2xx, no era requisito.
    for i in range(n - 1):
        trial, complete = await run([j for j in range(n) if j != i])
        if complete and _last_ok(trial):
            findings.append(
                _finding(inv, f"Se puede ejecutar «{last}» saltándose «{inv.steps[i]}»", trial)
            )

    # Reordenar los dos primeros pasos.
    trial, complete = await run([1, 0, *range(2, n)])
    if complete and _last_ok(trial):
        evidence = f"Los pasos «{inv.steps[0]}» y «{inv.steps[1]}» se pueden invertir"
        findings.append(_finding(inv, evidence, trial))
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


def reachable_paths(inv: Invariant) -> dict[str, list[int]]:
    """Camino más corto (índices de transiciones legales) desde ``initial`` a cada estado."""
    paths: dict[str, list[int]] = {inv.initial: []}
    queue = [inv.initial]
    for state in queue:
        for i, t in enumerate(inv.transitions):
            if state in t.src and t.dst not in paths:
                paths[t.dst] = [*paths[state], i]
                queue.append(t.dst)
    return paths


async def check_state_machine(
    client: httpx.AsyncClient,
    base_url: str,
    inv: Invariant,
    setup: list[RequestSpec],
    transitions: list[RequestSpec],
    session: Session,
    reset: Reset | None = None,
) -> list[Finding]:
    """Prueba cada transición no declarada desde cada estado alcanzable.

    Para cada par (estado, transición ilegal) crea un recurso fresco, lo lleva
    al estado por el camino legal más corto e intenta la transición. Si el
    camino legal no se completa con 2xx no se puede afirmar nada y se omite.
    """
    plan = [_Step(label="setup", spec=s, base_url=base_url) for s in setup]
    plan += [
        _Step(label=t.name, spec=s, base_url=base_url)
        for t, s in zip(inv.transitions, transitions, strict=True)
    ]
    k = len(setup)
    findings = []
    for state, path in reachable_paths(inv).items():
        for i, t in enumerate(inv.transitions):
            if state in t.src:
                continue
            if reset is not None:
                await reset()
            order = [*range(k), *(k + j for j in path), k + i]
            exchanges, complete = await _run(client, plan, order, session)
            if not complete or not _path_ok(exchanges[k:-1]) or not _last_ok(exchanges):
                continue
            evidence = f"«{t.name}» se acepta estando en el estado «{state}»"
            findings.append(_finding(inv, evidence, exchanges))
    return findings


def _path_ok(exchanges: list[Exchange]) -> bool:
    return all(e.response is not None and is_success(e.response.status) for e in exchanges)
