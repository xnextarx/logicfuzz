"""Tipos compartidos entre ingest, engine y report."""

from __future__ import annotations

import json
import re
from functools import cached_property
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field

FindingKind = Literal[
    "BOLA",
    "BFLA",
    "UNAUTHENTICATED_ACCESS",
    "FLOW_BYPASS",
    "REPLAY",
    "RACE_CONDITION",
    "VALUE_MANIPULATION",
    "MASS_ASSIGNMENT",
]
Severity = Literal["low", "medium", "high", "critical"]


class Operation(BaseModel):
    """Operación declarada en el OpenAPI."""

    method: str
    path: str  # plantilla, p. ej. /users/v1/{username}
    operation_id: str | None = None
    path_params: list[str] = Field(default_factory=list)
    query_params: list[str] = Field(default_factory=list)
    requires_auth: bool = False
    request_schema: dict[str, Any] | None = None
    readonly_fields: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"

    @cached_property
    def pattern(self) -> re.Pattern[str]:
        return path_regex(self.path)

    def matches(self, method: str, path: str) -> bool:
        return method.upper() == self.method and bool(self.pattern.fullmatch(path))

    def extract(self, path: str) -> dict[str, str]:
        m = self.pattern.fullmatch(path)
        return m.groupdict() if m else {}


def path_regex(template: str) -> re.Pattern[str]:
    parts = re.split(r"(\{[^}]+\})", template.rstrip("/") or "/")
    out = []
    for part in parts:
        if part.startswith("{") and part.endswith("}"):
            name = re.sub(r"\W", "_", part[1:-1])
            out.append(f"(?P<{name}>[^/]+)")
        else:
            out.append(re.escape(part))
    return re.compile("".join(out) + "/?")


class HttpRequest(BaseModel):
    method: str
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None

    @property
    def path(self) -> str:
        return httpx.URL(self.url).path


class HttpResponse(BaseModel):
    status: int
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    elapsed_ms: float = 0.0

    def json_body(self) -> Any:
        try:
            return json.loads(self.body)
        except ValueError:
            return None


class Exchange(BaseModel):
    """Una petición enviada como un actor concreto y su respuesta."""

    actor: str  # nombre de usuario de config o "anonymous"
    request: HttpRequest
    response: HttpResponse | None = None
    note: str | None = None


class Finding(BaseModel):
    kind: FindingKind
    title: str
    severity: Severity
    endpoint: str  # "METHOD /plantilla"
    invariant_id: str | None = None
    owner: str | None = None
    attacker: str | None = None
    evidence: str = ""
    confidence: float = Field(default=1.0, ge=0, le=1)
    steps: list[Exchange] = Field(default_factory=list)
    reproduced: int = 0  # veces que se reprodujo en la verificación
    affected: list[str] = Field(default_factory=list)  # todos los actores que lo consiguen

    @property
    def fingerprint(self) -> str:
        return f"{self.kind}|{self.endpoint}|{self.invariant_id}"
