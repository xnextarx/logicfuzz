"""Comparación de respuestas. Todo puro y determinista."""

from __future__ import annotations

import difflib
import re
from typing import Any

from logicfuzz.model import HttpResponse

# Claves cuyo valor cambia entre peticiones idénticas y no dicen nada del objeto.
_VOLATILE = re.compile(
    r"(time|date|timestamp|created|updated|modified|expires?|nonce|csrf|request_?id|trace|"
    r"etag|signature|_at$|^ts$)",
    re.IGNORECASE,
)
_TEXT_LIMIT = 4000


def is_success(status: int) -> bool:
    return 200 <= status < 300


def leaves(data: Any, prefix: str = "") -> set[tuple[str, str]]:
    """Pares (ruta, valor) de las hojas de un JSON, ignorando claves volátiles.

    Los índices de listas se omiten de la ruta para que el orden no importe.
    """
    if isinstance(data, dict):
        out: set[tuple[str, str]] = set()
        for k, v in data.items():
            if not _VOLATILE.search(str(k)):
                out |= leaves(v, f"{prefix}.{k}" if prefix else str(k))
        return out
    if isinstance(data, list):
        out = set()
        for v in data:
            out |= leaves(v, f"{prefix}[]")
        return out
    return {(prefix, repr(data))}


def similarity(a: HttpResponse, b: HttpResponse) -> float:
    """0..1. JSON: Jaccard de hojas; texto: ratio de difflib sobre el principio."""
    ja, jb = a.json_body(), b.json_body()
    if ja is not None and jb is not None:
        la, lb = leaves(ja), leaves(jb)
        if not la and not lb:
            return 1.0 if ja == jb else 0.0
        return len(la & lb) / len(la | lb)
    ta, tb = a.body[:_TEXT_LIMIT], b.body[:_TEXT_LIMIT]
    if ta == tb:
        return 1.0
    return difflib.SequenceMatcher(None, ta, tb, autojunk=False).ratio()


def has_content(resp: HttpResponse) -> bool:
    """Si la respuesta lleva datos con los que comparar (no solo {} o vacío)."""
    data = resp.json_body()
    if data is not None:
        return bool(leaves(data))
    return bool(resp.body.strip())
