"""Sugerencia de invariantes con un modelo local vía Ollama (opcional).

Lee el OpenAPI y propone invariantes en el esquema de logicfuzz. **Nunca** se
aplican solas: se escriben a un fichero aparte para que una persona las revise
y mueva a su fichero de invariantes.

Requisitos: Ollama corriendo en local (API compatible con OpenAI en
http://localhost:11434). Si no está, la función se desactiva y el resto de la
herramienta funciona igual. No se usa ninguna API de pago.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

import httpx
import yaml

from logicfuzz.ingest.openapi import parse_operations
from logicfuzz.invariants import Invariant

log = logging.getLogger(__name__)

DEFAULT_BASE = "http://localhost:11434"
DEFAULT_MODEL = "llama3.1"

SYSTEM = """Eres un asistente de seguridad de APIs. A partir de una lista de endpoints
propones invariantes de control de acceso y lógica de negocio para la herramienta
logicfuzz. Respondes SOLO con YAML válido, sin texto alrededor, con esta forma:

invariants:
  - id: kebab-case-unico
    rule: owner_only | role_required | auth_required | readonly_fields | field_range | single_use
    endpoints: ["METODO /ruta/{param}"]
    severity: low | medium | high | critical
    description: una frase
    roles: [admin]        # solo para role_required o roles exentos
    fields: [is_admin]    # solo para readonly_fields

Reglas: usa los endpoints tal cual aparecen. No inventes rutas. Prioriza objetos
con {parametros} de ruta (owner_only) y rutas de admin/gestión (role_required)."""


def available(base_url: str = DEFAULT_BASE, timeout: float = 2.0) -> bool:
    try:
        r = httpx.get(f"{base_url}/api/tags", timeout=timeout)
        return r.status_code == 200
    except httpx.HTTPError:
        return False


def _endpoint_digest(spec: dict[str, Any]) -> str:
    lines = []
    for op in parse_operations(spec):
        auth = "auth" if op.requires_auth else "público"
        params = f" params={op.path_params}" if op.path_params else ""
        lines.append(f"{op.key} ({auth}){params}")
    return "\n".join(lines)


def _extract_yaml(text: str) -> str:
    fence = re.search(r"```(?:yaml)?\s*(.*?)```", text, re.DOTALL)
    return fence.group(1) if fence else text


def _complete(prompt: str, model: str, base_url: str, timeout: float) -> str:
    r = httpx.post(
        f"{base_url}/v1/chat/completions",
        json={
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0,
            "stream": False,
        },
        timeout=timeout,
    )
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"]


def parse_suggestions(text: str) -> list[Invariant]:
    """Parsea y valida la respuesta del modelo; descarta lo que no encaje."""
    try:
        data = yaml.safe_load(_extract_yaml(text)) or {}
    except yaml.YAMLError:
        log.warning("la respuesta del modelo no es YAML válido")
        return []
    if not isinstance(data, dict):
        log.warning("la respuesta del modelo no tiene la forma esperada")
        return []
    out = []
    for raw in data.get("invariants", []):
        try:
            out.append(Invariant.model_validate(raw))
        except Exception as exc:
            log.info("sugerencia descartada: %s", exc)
    return out


def suggest_invariants(
    spec: dict[str, Any],
    model: str = DEFAULT_MODEL,
    base_url: str = DEFAULT_BASE,
    timeout: float = 120.0,
) -> list[Invariant]:
    prompt = "Endpoints:\n" + _endpoint_digest(spec)
    text = _complete(prompt, model, base_url, timeout)
    log.debug("respuesta del modelo:\n%s", text)
    return parse_suggestions(text)


def dump_for_review(invariants: list[Invariant], model: str) -> str:
    body = {
        "invariants": [i.model_dump(exclude_defaults=True, exclude_none=True) for i in invariants]
    }
    header = (
        f"# SUGERIDO POR IA LOCAL ({model}) — REVISAR ANTES DE USAR.\n"
        "# Estas invariantes NO se aplican solas. Revísalas una a una y mueve las\n"
        "# correctas a tu fichero de invariantes. Una invariante equivocada genera\n"
        "# ruido o falsos negativos.\n\n"
    )
    return header + yaml.safe_dump(body, sort_keys=False, allow_unicode=True)


def _json(spec_text: str) -> dict:
    return json.loads(spec_text)
