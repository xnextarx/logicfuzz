"""Reejecuta los pasos de un hallazgo guardado en un report.json.

El informe está redactado: cabeceras de auth y secretos del cuerpo son
``***REDACTED***``. Solo se reconstruye lo que se puede: los tokens vuelven
de las variables ``LF_TOKEN_<USUARIO>`` que el curl del informe ya nombra.
Un paso con cualquier otro valor redactado no se puede reenviar fielmente y
hace que el hallazgo se marque como no reconstruible (no se envía nada).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

import httpx

from logicfuzz.safety.redact import MASK

_AUTH_IN_CURL = re.compile(r'-H "([^":]+): ([^"]*\$\{(LF_TOKEN_\w+)\}[^"]*)"')


@dataclass
class ReplayOutcome:
    endpoint: str
    status: str  # "reproduce" | "no reproduce" | "no reconstruible"
    detail: str = ""
    statuses: list[int] = field(default_factory=list)


def _rebuild(step: dict[str, Any], env: dict[str, str]) -> tuple[dict, str | None]:
    """(kwargs para httpx, motivo si no se puede reconstruir)."""
    req = step["request"]
    headers = dict(req.get("headers", {}))
    for name, value, var in _AUTH_IN_CURL.findall(step.get("curl", "")):
        if var not in env:
            return {}, f"falta la variable {var}"
        headers[name] = value.replace("${" + var + "}", env[var])
    if MASK in req["url"] or MASK in (req.get("body") or "") or MASK in headers.values():
        return {}, "el paso contiene valores redactados"
    body = req.get("body")
    return {
        "method": req["method"],
        "url": req["url"],
        "headers": headers,
        "content": body.encode() if body else None,
    }, None


def recorded_status(step: dict[str, Any]) -> int | None:
    return (step.get("response") or {}).get("status")


async def replay_finding(
    raw: dict[str, Any], client: httpx.AsyncClient, env: dict[str, str] | None = None
) -> ReplayOutcome:
    env = dict(os.environ) if env is None else env
    endpoint = raw["endpoint"]
    steps = raw.get("steps", [])
    if not steps:
        return ReplayOutcome(endpoint, "no reconstruible", "el hallazgo no guarda pasos")
    rebuilt = []
    for step in steps:
        kwargs, why = _rebuild(step, env)
        if why:
            return ReplayOutcome(endpoint, "no reconstruible", why)
        rebuilt.append(kwargs)
    seen: list[int] = []
    for kwargs in rebuilt:
        seen.append((await client.request(**kwargs)).status_code)
    expected = [recorded_status(s) for s in steps]
    if any(e is None for e in expected):
        return ReplayOutcome(endpoint, "no reconstruible", "faltan los estados registrados", seen)
    same = seen == expected
    return ReplayOutcome(
        endpoint,
        "reproduce" if same else "no reproduce",
        f"estados esperados {expected}, obtenidos {seen}",
        seen,
    )
