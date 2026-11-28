from __future__ import annotations

from pathlib import Path
from typing import Literal

import httpx
import yaml
from pydantic import BaseModel, Field, field_validator

Environment = Literal["lab", "staging", "production"]


class Target(BaseModel):
    name: str
    base_url: str
    environment: Environment = "lab"
    rate_limit: float = Field(default=10.0, gt=0, description="peticiones por segundo")

    @field_validator("base_url")
    @classmethod
    def _valid_url(cls, value: str) -> str:
        url = httpx.URL(value)
        if url.scheme not in ("http", "https") or not url.host:
            raise ValueError(f"base_url inválida: {value!r}")
        return value.rstrip("/")

    @property
    def host(self) -> str:
        return httpx.URL(self.base_url).host.lower()

    @property
    def port(self) -> int:
        return effective_port(httpx.URL(self.base_url))

    def matches(self, url: httpx.URL) -> bool:
        return url.host.lower() == self.host and effective_port(url) == self.port


class Targets(BaseModel):
    targets: list[Target]

    def find(self, url: str | httpx.URL) -> Target | None:
        url = httpx.URL(url)
        return next((t for t in self.targets if t.matches(url)), None)

    def by_name(self, name: str) -> Target:
        for t in self.targets:
            if t.name == name:
                return t
        raise KeyError(f"objetivo {name!r} no está en targets.yaml")


def effective_port(url: httpx.URL) -> int:
    if url.port is not None:
        return url.port
    return 443 if url.scheme == "https" else 80


def load_targets(path: str | Path) -> Targets:
    data = yaml.safe_load(Path(path).read_text()) or {}
    return Targets.model_validate(data)
