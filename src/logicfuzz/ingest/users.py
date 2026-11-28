"""Usuarios de prueba y cómo obtienen credenciales.

Las contraseñas y tokens se leen de variables de entorno (``${VAR}`` o
``${VAR:-defecto}``) para que los ficheros de configuración se puedan
versionar sin secretos.
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any

import httpx
from pydantic import BaseModel, Field, model_validator

log = logging.getLogger(__name__)

ANONYMOUS = "anonymous"
_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


class RequestSpec(BaseModel):
    method: str = "POST"
    path: str
    json_body: Any = Field(default=None, alias="json")
    headers: dict[str, str] = Field(default_factory=dict)
    # {variable: ruta con puntos en la respuesta}; luego se usa como {{variable}}
    capture: dict[str, str] = Field(default_factory=dict)


def fill_vars(value: Any, variables: dict[str, str]) -> Any:
    """Sustituye ``{{nombre}}`` en cadenas, dicts y listas."""
    if isinstance(value, str):
        for name, val in variables.items():
            value = value.replace("{{" + name + "}}", val)
        return value
    if isinstance(value, dict):
        return {k: fill_vars(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [fill_vars(v, variables) for v in value]
    return value


class LoginSpec(RequestSpec):
    token_path: str = "token"  # noqa: S105 - ruta con puntos dentro del JSON de respuesta


class User(BaseModel):
    name: str
    role: str = "user"
    scheme: str = "bearer"  # bearer | header:<Nombre> | cookie:<nombre>
    token: str | None = None
    login: LoginSpec | None = None
    setup: list[RequestSpec] = Field(default_factory=list)  # antes del login, sin credenciales
    fixtures: list[RequestSpec] = Field(default_factory=list)  # después, como este usuario

    @model_validator(mode="after")
    def _has_credentials(self) -> User:
        if self.token is None and self.login is None:
            raise ValueError(f"el usuario {self.name!r} necesita 'token' o 'login'")
        if self.name == ANONYMOUS:
            raise ValueError(f"{ANONYMOUS!r} es un nombre reservado")
        return self


class Session(BaseModel):
    user: str
    role: str
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    token: str | None = None


def expand_env(value: Any) -> Any:
    if isinstance(value, str):

        def sub(m: re.Match[str]) -> str:
            name, default = m.group(1), m.group(2)
            if name in os.environ:
                return os.environ[name]
            if default is not None:
                return default
            raise KeyError(f"falta la variable de entorno {name}")

        return _ENV_REF.sub(sub, value)
    if isinstance(value, dict):
        return {k: expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_env(v) for v in value]
    return value


def dig(data: Any, dotted: str) -> Any:
    for part in dotted.split("."):
        if isinstance(data, dict):
            data = data.get(part)
        elif isinstance(data, list) and part.isdigit() and int(part) < len(data):
            data = data[int(part)]
        else:
            return None
    return data


def session_for(user: User, token: str) -> Session:
    s = Session(user=user.name, role=user.role, token=token)
    kind, _, name = user.scheme.partition(":")
    if kind == "bearer":
        s.headers["Authorization"] = f"Bearer {token}"
    elif kind == "header" and name:
        s.headers[name] = token
    elif kind == "cookie" and name:
        s.cookies[name] = token
    else:
        raise ValueError(f"scheme no soportado: {user.scheme!r}")
    return s


def anonymous_session() -> Session:
    return Session(user=ANONYMOUS, role=ANONYMOUS)


async def authenticate(client: httpx.AsyncClient, base_url: str, user: User) -> Session:
    for step in user.setup:
        r = await client.request(
            step.method, base_url + step.path, json=step.json_body, headers=step.headers
        )
        # El registro suele fallar con 4xx si el usuario ya existe; no es un error.
        log.debug("setup %s %s -> %s", step.method, step.path, r.status_code)
    if user.token is not None:
        return session_for(user, user.token)

    assert user.login is not None
    r = await client.request(
        user.login.method,
        base_url + user.login.path,
        json=user.login.json_body,
        headers=user.login.headers,
    )
    try:
        token = dig(r.json(), user.login.token_path)
    except ValueError:
        token = None
    if not token and user.scheme.startswith("cookie:"):
        token = r.cookies.get(user.scheme.partition(":")[2])
    if not token:
        raise RuntimeError(f"login de {user.name} falló (HTTP {r.status_code})")
    return session_for(user, str(token))
