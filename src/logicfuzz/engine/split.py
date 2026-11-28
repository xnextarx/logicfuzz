"""Partir 'METODO /ruta' en sus dos piezas. Compartido por varios módulos."""

from __future__ import annotations


def split_endpoint(endpoint: str) -> tuple[str, str]:
    method, _, path = endpoint.strip().partition(" ")
    return method.upper(), path
