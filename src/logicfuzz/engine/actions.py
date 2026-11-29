"""Acciones concretas a probar: una petición real con un propietario.

Salen de dos sitios:
- del HAR, grabado por un usuario conocido;
- del OpenAPI, rellenando los parámetros de ruta con los objetos que cada
  usuario declara como suyos en la configuración.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlencode

from pydantic import BaseModel

from logicfuzz.ingest.har import HarEntry
from logicfuzz.ingest.openapi import find_operation
from logicfuzz.model import HttpRequest, Operation

# Orden de ejecución: primero lecturas, lo destructivo al final para no
# romper el estado que necesitan las demás pruebas.
_METHOD_ORDER = {"GET": 0, "HEAD": 0, "POST": 1, "PUT": 2, "PATCH": 2, "DELETE": 3}


class Action(BaseModel):
    endpoint: str  # "METHOD /plantilla" (o la ruta concreta si no hay OpenAPI)
    request: HttpRequest
    owner: str
    source: str  # "har" | "openapi"
    operation: Operation | None = None


def endpoint_key(ops: list[Operation], method: str, path: str) -> tuple[str, Operation | None]:
    op = find_operation(ops, method, path)
    return (op.key, op) if op else (f"{method.upper()} {path}", None)


def from_har(entries: list[HarEntry], owner: str, ops: list[Operation]) -> list[Action]:
    actions = []
    for e in entries:
        key, op = endpoint_key(ops, e.request.method, e.request.path)
        actions.append(
            Action(endpoint=key, request=e.request, owner=owner, source="har", operation=op)
        )
    return actions


def from_openapi(
    ops: list[Operation],
    base_url: str,
    objects: dict[str, dict[str, str]],
    roles: dict[str, str],
    wanted: set[str] | None = None,
) -> list[Action]:
    """Una acción por (operación, usuario) cuando el usuario tiene todos los parámetros.

    ``objects`` es {usuario: {parámetro: valor}} y ``roles`` {usuario: rol}.
    Los parámetros de query que el usuario tenga como objeto también se
    envían. Sin parámetros de ruta ni de query no hay objeto propio, así que basta un usuario por
    rol. ``wanted`` limita a los endpoints que alguna invariante cubre, para
    no lanzar tráfico sin sentido.

    Un objeto puede acotarse a una operación con la clave ``"param@METODO /ruta"``
    (p. ej. cuando ``{id}`` significa cosas distintas en dos endpoints). Si algún
    usuario acota un parámetro para una operación, el valor pelado deja de valer
    ahí: así los demás usuarios no entran con un id que no corresponde.
    """
    scoped = {
        (key.split("@", 1)[1], key.split("@", 1)[0])
        for values in objects.values()
        for key in values
        if "@" in key
    }

    def value_of(values: dict[str, str], param: str, op_key: str) -> str | None:
        if (sk := f"{param}@{op_key}") in values:
            return values[sk]
        if (op_key, param) in scoped:
            return None  # acotado para esta operación: el valor pelado no aplica
        return values.get(param)

    actions = []
    for op in ops:
        if wanted is not None and op.key not in wanted:
            continue
        roles_seen: set[str] = set()
        for user, values in objects.items():
            resolved = {p: value_of(values, p, op.key) for p in op.path_params}
            if any(v is None for v in resolved.values()):
                continue
            query = {
                q: v for q in op.query_params if (v := value_of(values, q, op.key)) is not None
            }
            if not op.path_params and not query:
                if roles[user] in roles_seen:
                    continue
                roles_seen.add(roles[user])
            path = op.path
            for p in op.path_params:
                path = path.replace("{" + p + "}", resolved[p])
            if query:
                path += "?" + urlencode(query)
            body = example_body(op.request_schema)
            headers = {"Content-Type": "application/json"} if body is not None else {}
            actions.append(
                Action(
                    endpoint=op.key,
                    request=HttpRequest(
                        method=op.method,
                        url=base_url + path,
                        headers=headers,
                        body=json.dumps(body) if body is not None else None,
                    ),
                    owner=user,
                    source="openapi",
                    operation=op,
                )
            )
    return actions


def example_body(schema: dict[str, Any] | None) -> Any:
    """Cuerpo mínimo a partir de example/default/enum del esquema."""
    if not schema:
        return None
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if schema.get("enum"):
        return schema["enum"][0]
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        props = schema.get("properties") or {}
        return {
            name: example_body(sub)
            for name, sub in props.items()
            if isinstance(sub, dict) and not sub.get("readOnly")
        }
    if kind == "array":
        item = example_body(schema.get("items") or {})
        return [] if item is None else [item]
    return {"string": "test", "integer": 1, "number": 1, "boolean": True}.get(kind)


def dedupe_and_order(actions: list[Action]) -> list[Action]:
    seen, out = set(), []
    for a in actions:
        key = (a.request.method, a.request.url, a.request.body, a.owner)
        if key not in seen:
            seen.add(key)
            out.append(a)
    return sorted(out, key=lambda a: _METHOD_ORDER.get(a.request.method, 1))
