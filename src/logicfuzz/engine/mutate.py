"""Mutaciones puras de cuerpos JSON para los checks de valores.

Todo son funciones puras: reciben un cuerpo (texto o dict) y devuelven
variantes. El motor decide luego cuáles enviar y cómo juzgar la respuesta.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

# Valores que un campo numérico no debería aceptar si tiene un rango de negocio.
OUT_OF_RANGE = {
    "negativo": -1,
    "cero": 0,
    "enorme": 10**9,
    "fraccion": -0.01,
}
# Valores con los que se intenta escalar al fijar un campo de solo lectura.
PRIVILEGE_GUESSES: dict[str, list[Any]] = {
    "bool": [True],
    "role": ["admin", "ROLE_ADMIN", "administrator"],
    "number": [10**6, 999999.0],
    "string": ["admin"],
}


@dataclass
class Mutation:
    body: str
    field: str
    value: Any
    note: str


def parse_body(body: str | None) -> dict[str, Any] | None:
    if not body:
        return None
    try:
        data = json.loads(body)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _dump(data: dict[str, Any]) -> str:
    return json.dumps(data)


def set_field(body: dict[str, Any], field: str, value: Any) -> str:
    return _dump({**body, field: value})


def range_mutations(body: dict[str, Any], field: str) -> list[Mutation]:
    if field not in body:
        return []
    out = []
    for note, value in OUT_OF_RANGE.items():
        out.append(
            Mutation(set_field(body, field, value), field, value, f"{field}={value} ({note})")
        )
    return out


def _guesses_for(current: Any) -> list[Any]:
    if isinstance(current, bool):
        return PRIVILEGE_GUESSES["bool"]
    if isinstance(current, int | float):
        return PRIVILEGE_GUESSES["number"]
    return PRIVILEGE_GUESSES["role"] + PRIVILEGE_GUESSES["string"]


def injection_mutations(body: dict[str, Any], field: str, current: Any = None) -> list[Mutation]:
    """Inyecta un campo que no debería poder fijar el cliente (mass assignment)."""
    guesses = (
        _guesses_for(current)
        if current is not None
        else (PRIVILEGE_GUESSES["bool"] + PRIVILEGE_GUESSES["role"] + PRIVILEGE_GUESSES["number"])
    )
    return [
        Mutation(set_field(body, field, v), field, v, f"inyecta {field}={v!r}") for v in guesses
    ]
