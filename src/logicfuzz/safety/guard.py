"""Punto único de salida de tráfico.

``GuardTransport`` envuelve el transporte real de httpx. Cualquier petición,
incluidas las de redirecciones, pasa por ``handle_async_request`` antes de
tocar la red, así que no hay forma de saltarse la lista blanca usando el
cliente que devuelve ``make_client``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

import httpx

from .production import header_signals, host_signals
from .ratelimit import RateLimiter
from .targets import Target, Targets

log = logging.getLogger(__name__)

MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class SafetyError(Exception):
    """Petición bloqueada por la política de seguridad. No se envió nada."""


class HostNotAllowed(SafetyError):
    pass


class MutationBlocked(SafetyError):
    pass


class ProductionBlocked(SafetyError):
    pass


@dataclass
class SafetyPolicy:
    targets: Targets
    read_only: bool = False
    authorized: bool = False  # --i-have-authorization
    max_rate: float | None = None  # tope global que se impone al de cada objetivo


def production_reasons(target: Target) -> list[str]:
    reasons = host_signals(target.host)
    if target.environment == "production":
        reasons.insert(0, f"{target.name} está declarado como production en targets.yaml")
    return reasons


@dataclass
class GuardTransport(httpx.AsyncBaseTransport):
    policy: SafetyPolicy
    inner: httpx.AsyncBaseTransport = field(default_factory=httpx.AsyncHTTPTransport)
    sent: int = 0
    _limiters: dict[str, RateLimiter] = field(default_factory=dict)
    _flagged: dict[str, list[str]] = field(default_factory=dict)

    def check(self, request: httpx.Request) -> Target:
        """Valida la petición sin enviarla. Lanza ``SafetyError`` si no procede."""
        target = self.policy.targets.find(request.url)
        if target is None:
            raise HostNotAllowed(
                f"{request.url.host}:{request.url.port or ''} no está en targets.yaml; "
                "no se envía la petición"
            )
        if self.policy.read_only and request.method.upper() in MUTATING_METHODS:
            raise MutationBlocked(f"modo read-only: {request.method} {request.url.path} bloqueado")
        reasons = self._flagged.get(target.name) or production_reasons(target)
        if reasons and not self.policy.authorized:
            raise ProductionBlocked(
                f"{target.name} parece producción ({'; '.join(reasons)}). "
                "Usa --i-have-authorization solo si tienes permiso por escrito."
            )
        return target

    def _limiter(self, target: Target) -> RateLimiter:
        if target.name not in self._limiters:
            rate = target.rate_limit
            if self.policy.max_rate:
                rate = min(rate, self.policy.max_rate)
            self._limiters[target.name] = RateLimiter(rate)
        return self._limiters[target.name]

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        target = self.check(request)
        await self._limiter(target).wait()
        self.sent += 1
        response = await self.inner.handle_async_request(request)
        self._inspect(target, response)
        return response

    def _inspect(self, target: Target, response: httpx.Response) -> None:
        if target.name in self._flagged:
            return
        signals = header_signals(response.headers)
        if signals:
            self._flagged[target.name] = signals
            log.warning("%s: señales de producción en la respuesta: %s", target.name, signals)

    async def aclose(self) -> None:
        await self.inner.aclose()


def make_client(
    policy: SafetyPolicy,
    inner: httpx.AsyncBaseTransport | None = None,
    timeout: float = 15.0,
) -> httpx.AsyncClient:
    transport = GuardTransport(policy, inner) if inner else GuardTransport(policy)
    # Sin redirecciones automáticas: queremos ver el 30x tal cual en el informe.
    return httpx.AsyncClient(transport=transport, timeout=timeout, follow_redirects=False)


def guard_of(client: httpx.AsyncClient) -> GuardTransport:
    transport = client._transport
    if not isinstance(transport, GuardTransport):
        raise TypeError("el cliente no se creó con make_client")
    return transport
