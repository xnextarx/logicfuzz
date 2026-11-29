"""Invariantes de negocio declaradas en YAML.

Cada invariante tiene un ``rule`` de un conjunto cerrado. Preferimos un
vocabulario pequeño y bien probado a un mini-lenguaje de expresiones: es más
fácil de revisar por una persona y de comprobar de forma determinista.

    invariants:
      - id: books-owner-only
        rule: owner_only
        endpoints: ["GET /books/v1/{book_title}"]
        severity: high
"""

from __future__ import annotations

from fnmatch import fnmatchcase
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from logicfuzz.engine.split import split_endpoint
from logicfuzz.model import Severity

Rule = Literal[
    "owner_only",  # solo el propietario del objeto puede leerlo o modificarlo
    "role_required",  # solo los roles listados pueden invocar el endpoint
    "auth_required",  # sin credenciales debe fallar
    "flow_order",  # los pasos deben ocurrir en este orden, sin saltarse ninguno
    "state_transition",  # solo se permiten las transiciones declaradas entre estados
    "single_use",  # la acción no debe tener efecto dos veces (repetición o carrera)
    "field_range",  # un campo de entrada debe estar en [min, max]
    "readonly_fields",  # el cliente no debe poder fijar estos campos
]


class VerifyLogin(BaseModel):
    """Cómo confirmar un mass assignment que crea una entidad con sesión propia."""

    login: dict  # LoginSpec: {path, json, token_path, method?}
    check: str  # "GET /me", o "GET /api/Users/{{id}}" si se usa id_from
    field: str  # ruta con puntos; se compara con el valor inyectado
    id_from: str | None = (
        None  # ruta con puntos para sacar el id del recurso creado; va a {{id}} en check
    )


class Transition(BaseModel):
    """Transición permitida de un state_transition: ``request`` lleva de ``src`` a ``dst``."""

    model_config = ConfigDict(populate_by_name=True)

    name: str
    src: list[str] = Field(alias="from", min_length=1)
    dst: str = Field(alias="to")
    request: dict


class Invariant(BaseModel):
    id: str
    rule: Rule
    endpoints: list[str] = Field(min_length=1)
    description: str = ""
    severity: Severity = "high"
    roles: list[str] = Field(default_factory=list)
    steps: list[str] = Field(default_factory=list)
    field: str | None = None
    min: float | None = None
    max: float | None = None
    fields: list[str] = Field(default_factory=list)
    # Endpoint GET para comprobar el efecto de una acción (single_use, field_range...)
    check: str | None = None
    check_field: str | None = None  # ruta con puntos dentro del JSON de 'check'
    probe: dict | None = None  # cuerpo base a mutar; admite {{uid}} para un id único
    success_marker: str | None = None  # subcadena que indica que la acción se aplicó (single_use)
    # field_range sin HAR: petición base con {{variables}} capturadas en los
    # fixtures de ``actor`` (ver ingest.users.RequestSpec.capture)
    request: dict | None = None
    actor: str | None = None
    # flow_order sin HAR: un paso por petición (RequestSpec), encadenando
    # {{variables}} capturadas de pasos anteriores. Mismo orden que 'steps'.
    requests: list[dict] | None = None
    # state_transition: ``setup`` crea un recurso fresco en el estado ``initial``
    # (RequestSpec con capture); cada transición es una petición sobre él.
    initial: str | None = None
    transitions: list[Transition] = Field(default_factory=list)
    setup: list[dict] = Field(default_factory=list)
    # Para mass assignment en endpoints de alta: tras crear, inicia sesión como
    # la entidad nueva y comprueba que el campo inyectado tomó efecto.
    verify_login: VerifyLogin | None = None

    @model_validator(mode="after")
    def _params_for_rule(self) -> Invariant:
        need = {
            "role_required": ("roles", self.roles),
            "flow_order": ("steps", self.steps),
            "field_range": ("field", self.field),
            "readonly_fields": ("fields", self.fields),
        }
        if self.rule in need:
            name, value = need[self.rule]
            if not value:
                raise ValueError(f"{self.id}: la regla {self.rule} necesita '{name}'")
        if self.rule == "field_range" and self.min is None and self.max is None:
            raise ValueError(f"{self.id}: field_range necesita 'min' o 'max'")
        if self.rule == "flow_order" and len(self.steps) < 2:
            raise ValueError(f"{self.id}: flow_order necesita al menos dos pasos")
        if self.rule == "state_transition":
            self._check_state_machine()
        if (
            self.rule == "flow_order"
            and self.requests is not None
            and len(self.requests) != len(self.steps)
        ):
            raise ValueError(f"{self.id}: 'requests' debe tener un paso por cada 'steps'")
        for ep in self.endpoints + self.steps:
            _split(ep)
        return self

    def _check_state_machine(self) -> None:
        if not self.initial or not self.transitions:
            raise ValueError(f"{self.id}: state_transition necesita 'initial' y 'transitions'")
        names = [t.name for t in self.transitions]
        if len(set(names)) != len(names):
            raise ValueError(f"{self.id}: nombres de transición repetidos")
        known = {self.initial} | {t.dst for t in self.transitions}
        for t in self.transitions:
            unknown = set(t.src) - known
            if unknown:
                raise ValueError(
                    f"{self.id}: la transición {t.name} parte de estados que nadie alcanza "
                    f"{sorted(unknown)}"
                )

    def applies_to(self, endpoint: str) -> bool:
        method, path = _split(endpoint)
        for pattern in self.endpoints:
            if pattern == "*":
                return True
            pm, pp = _split(pattern)
            if (pm == "*" or pm == method) and fnmatchcase(path, pp):
                return True
        return False


class InvariantSet(BaseModel):
    invariants: list[Invariant] = Field(default_factory=list)

    @model_validator(mode="after")
    def _unique_ids(self) -> InvariantSet:
        ids = [i.id for i in self.invariants]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"ids de invariante repetidos: {sorted(dupes)}")
        return self

    def for_endpoint(self, endpoint: str, rule: Rule | None = None) -> list[Invariant]:
        return [
            i
            for i in self.invariants
            if i.applies_to(endpoint) and (rule is None or i.rule == rule)
        ]

    def by_rule(self, rule: Rule) -> list[Invariant]:
        return [i for i in self.invariants if i.rule == rule]


def _split(endpoint: str) -> tuple[str, str]:
    if endpoint == "*":
        return "*", "*"
    method, path = split_endpoint(endpoint)
    if not path.startswith("/"):
        raise ValueError(f"endpoint mal formado (se espera 'METODO /ruta'): {endpoint!r}")
    return method, path


class InvariantError(ValueError):
    """Fichero de invariantes ilegible o con una regla mal definida."""


def _problem(exc: ValidationError) -> str:
    parts = []
    for e in exc.errors():
        loc = ".".join(str(x) for x in e["loc"])
        msg = e["msg"].removeprefix("Value error, ")
        parts.append(f"{loc}: {msg}" if loc else msg)
    return "; ".join(parts)


def load_invariants(path: str | Path) -> InvariantSet:
    try:
        raw = yaml.safe_load(Path(path).read_text()) or {}
    except yaml.YAMLError as exc:
        raise InvariantError(f"{path}: YAML inválido: {exc}") from exc
    items = raw.get("invariants") if isinstance(raw, dict) else None
    if not isinstance(items, list):
        raise InvariantError(f"{path}: se esperaba una lista bajo 'invariants'")
    for n, item in enumerate(items, 1):
        name = item.get("id", f"#{n}") if isinstance(item, dict) else f"#{n}"
        try:
            Invariant.model_validate(item)
        except ValidationError as exc:
            raise InvariantError(f"{path}: invariante {name}: {_problem(exc)}") from exc
    try:
        return InvariantSet.model_validate(raw)
    except ValidationError as exc:
        raise InvariantError(f"{path}: {_problem(exc)}") from exc
