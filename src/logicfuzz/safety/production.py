"""Heurísticas para detectar que un objetivo parece producción.

No pretenden ser infalibles: sirven para frenar el error típico de apuntar la
herramienta a la URL equivocada. Si hay cualquier señal se exige
``--i-have-authorization``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping

_NON_PROD_HOST = re.compile(
    r"(^|[.-])(localhost|local|test|testing|dev|develop|staging|stage|stg|qa|uat|sandbox|lab|demo|"
    r"preprod|internal|lan|example)([.-]|$)",
    re.IGNORECASE,
)
_PROD_HOST = re.compile(r"(^|[.-])(prod|production|live|www)([.-]|$)", re.IGNORECASE)

_CDN_HEADERS = (
    "cf-ray",
    "x-amz-cf-id",
    "x-akamai-transformed",
    "x-fastly-request-id",
    "x-azure-ref",
)
_ENV_HEADERS = ("x-environment", "x-env", "x-app-env", "x-deployment-env")


def host_signals(host: str) -> list[str]:
    host = host.lower().strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return (
            [] if (ip.is_private or ip.is_loopback or ip.is_link_local) else [f"IP pública {host}"]
        )
    if "." not in host or _NON_PROD_HOST.search(host):
        return []
    if _PROD_HOST.search(host):
        return [f"el nombre {host} sugiere producción"]
    return [f"{host} es un dominio público sin marca de entorno de pruebas"]


def header_signals(headers: Mapping[str, str]) -> list[str]:
    lowered = {k.lower(): v for k, v in headers.items()}
    signals = [f"cabecera de CDN {h}" for h in _CDN_HEADERS if h in lowered]
    for h in _ENV_HEADERS:
        value = lowered.get(h, "").lower()
        if value in ("prod", "production", "live"):
            signals.append(f"{h}: {value}")
    return signals
