"""Configuración de una ejecución.

La lista blanca (``targets.yaml``) va aparte y la elige quien lanza la
herramienta: un fichero de configuración no puede ampliarla.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, model_validator

from logicfuzz.ingest.users import RequestSpec, User, expand_env

Check = Literal["access", "flows", "race", "values", "mass_assignment"]


class HarSource(BaseModel):
    path: Path
    user: str  # quién grabó el tráfico: será el propietario de esas acciones


class ObjectRef(BaseModel):
    """Valor de un parámetro de ruta que pertenece a un usuario.

    Literal (``value``) o sacado de una respuesta del propio usuario
    (``from: "GET /ruta"`` + ``path`` con puntos dentro del JSON).
    """

    value: str | None = None
    from_: str | None = Field(default=None, alias="from")
    path: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _literal(cls, data: Any) -> Any:
        if isinstance(data, str | int):
            return {"value": str(data)}
        return data


class UserConfig(User):
    objects: dict[str, ObjectRef] = Field(default_factory=dict)


class RunConfig(BaseModel):
    target: str
    openapi: Path | None = None
    har: HarSource | None = None
    invariants: Path | None = None
    users: list[UserConfig] = Field(min_length=1)
    setup: list[RequestSpec] = Field(default_factory=list)  # una vez, antes de todo
    checks: list[Check] = Field(default_factory=lambda: ["access"])
    similarity_threshold: float = Field(default=0.8, ge=0, le=1)
    verify_runs: int = Field(default=1, ge=0, description="re-ejecuciones antes de reportar")
    race_concurrency: int = Field(
        default=20, ge=2, description="peticiones en paralelo para carreras"
    )
    skip_endpoints: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _har_user_exists(self) -> RunConfig:
        names = [u.name for u in self.users]
        if len(set(names)) != len(names):
            raise ValueError("nombres de usuario repetidos")
        if self.har and self.har.user not in names:
            raise ValueError(f"har.user {self.har.user!r} no está en users")
        return self

    def user(self, name: str) -> UserConfig:
        return next(u for u in self.users if u.name == name)


def load_config(path: str | Path) -> RunConfig:
    path = Path(path)
    raw = expand_env(yaml.safe_load(path.read_text()) or {})
    cfg = RunConfig.model_validate(raw)
    base = path.parent
    if cfg.openapi:
        cfg.openapi = base / cfg.openapi
    if cfg.invariants:
        cfg.invariants = base / cfg.invariants
    if cfg.har:
        cfg.har.path = base / cfg.har.path
    return cfg
