"""Lectura de OpenAPI 3.x (JSON o YAML) a una lista de ``Operation``.

Solo resolvemos ``$ref`` locales (``#/components/...``). Es lo que usan los
specs reales con los que probamos y evita traer una dependencia más.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from logicfuzz.model import Operation

HTTP_METHODS = ("get", "post", "put", "patch", "delete")


def load_spec(path: str | Path) -> dict[str, Any]:
    text = Path(path).read_text()
    return json.loads(text) if str(path).endswith(".json") else yaml.safe_load(text)


def resolve(spec: dict[str, Any], node: Any, _seen: frozenset[str] = frozenset()) -> Any:
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/"):
            if ref in _seen:  # esquema recursivo: cortamos aquí
                return {}
            target: Any = spec
            for part in ref[2:].split("/"):
                target = target.get(part.replace("~1", "/").replace("~0", "~"), {})
            return resolve(spec, target, _seen | {ref})
        return {k: resolve(spec, v, _seen) for k, v in node.items()}
    if isinstance(node, list):
        return [resolve(spec, v, _seen) for v in node]
    return node


def parse_operations(spec: dict[str, Any]) -> list[Operation]:
    global_security = spec.get("security") or []
    ops = []
    for path, item in (spec.get("paths") or {}).items():
        item = resolve(spec, item)
        shared = item.get("parameters", [])
        for method in HTTP_METHODS:
            raw = item.get(method)
            if raw is None:
                continue
            params = _merge_params(shared, raw.get("parameters", []))
            path_params = [p["name"] for p in params if p.get("in") == "path"]
            # Algunos specs (crAPI) no declaran los parámetros de ruta.
            for name in _template_names(path):
                if name not in path_params:
                    path_params.append(name)
            schema = _json_body_schema(raw)
            ops.append(
                Operation(
                    method=method.upper(),
                    path=path,
                    operation_id=raw.get("operationId"),
                    path_params=path_params,
                    query_params=[p["name"] for p in params if p.get("in") == "query"],
                    requires_auth=bool(raw.get("security", global_security)),
                    request_schema=schema,
                    readonly_fields=_readonly_fields(schema),
                    tags=raw.get("tags", []),
                )
            )
    return ops


def load_operations(path: str | Path) -> list[Operation]:
    return parse_operations(load_spec(path))


def _merge_params(shared: list[dict], own: list[dict]) -> list[dict]:
    merged = {(p.get("in"), p.get("name")): p for p in shared if isinstance(p, dict)}
    merged.update({(p.get("in"), p.get("name")): p for p in own if isinstance(p, dict)})
    return list(merged.values())


def _template_names(path: str) -> list[str]:
    names, rest = [], path
    while "{" in rest:
        start = rest.index("{")
        end = rest.index("}", start)
        names.append(rest[start + 1 : end])
        rest = rest[end + 1 :]
    return names


def _json_body_schema(raw: dict) -> dict | None:
    content = (raw.get("requestBody") or {}).get("content") or {}
    for ctype, media in content.items():
        if "json" in ctype:
            return flatten_schema(media.get("schema"))
    return None


def flatten_schema(schema: Any) -> Any:
    """Fusiona ``allOf`` y se queda con la primera variante de ``oneOf``/``anyOf``.

    Para generar cuerpos y detectar campos readOnly nos basta una variante válida.
    """
    if not isinstance(schema, dict):
        return schema
    out = {k: v for k, v in schema.items() if k not in ("allOf", "oneOf", "anyOf")}
    parts = list(schema.get("allOf") or [])
    for key in ("oneOf", "anyOf"):
        if schema.get(key):
            parts.append(schema[key][0])
    for part in parts:
        part = flatten_schema(part)
        if not isinstance(part, dict):
            continue
        for k, v in part.items():
            if k == "properties":
                out["properties"] = {**out.get("properties", {}), **v}
            elif k == "required":
                out["required"] = sorted(set(out.get("required", [])) | set(v))
            else:
                out.setdefault(k, v)
    if isinstance(out.get("properties"), dict):
        out["properties"] = {k: flatten_schema(v) for k, v in out["properties"].items()}
    if "items" in out:
        out["items"] = flatten_schema(out["items"])
    return out


def _readonly_fields(schema: dict | None) -> list[str]:
    if not schema:
        return []
    props = schema.get("properties") or {}
    return [name for name, s in props.items() if isinstance(s, dict) and s.get("readOnly")]


def find_operation(ops: list[Operation], method: str, path: str) -> Operation | None:
    """La operación más específica (menos parámetros) que encaja con la ruta concreta."""
    candidates = [op for op in ops if op.matches(method, path)]
    return min(candidates, key=lambda op: len(op.path_params), default=None)
