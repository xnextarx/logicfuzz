"""Redacción de secretos para logs e informes.

Todo lo que acaba en disco o en consola pasa por aquí. Preferimos redactar de
más: un informe con un id tapado es molesto, uno con un token real es un
incidente.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from typing import Any

MASK = "***REDACTED***"

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

_SENSITIVE_KEY = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|session|cookie|auth|credential|otp|pin|cvv)",
    re.IGNORECASE,
)

_PATTERNS = [
    # JWT: tres segmentos base64url, el primero empieza por eyJ ("{"")
    re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"),
    re.compile(r"(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}"),
    # clave=valor en query strings, formularios o JSON plano
    re.compile(
        r"(?i)([\"']?(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|session(?:id)?)"
        r"[\"']?\s*[:=]\s*)[\"']?[^\"'&\s,;}]+[\"']?"
    ),
]


def is_sensitive_key(key: str) -> bool:
    return bool(_SENSITIVE_KEY.search(key))


def redact_text(text: str) -> str:
    text = _PATTERNS[0].sub(MASK, text)
    text = _PATTERNS[1].sub(lambda m: f"{m.group(1)} {MASK}", text)
    text = _PATTERNS[2].sub(lambda m: f"{m.group(1)}{MASK}", text)
    return text


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    return {
        k: (MASK if k.lower() in SENSITIVE_HEADERS else redact_text(v)) for k, v in headers.items()
    }


def redact_data(value: Any) -> Any:
    """Redacta recursivamente dicts/listas (cuerpos JSON ya parseados)."""
    if isinstance(value, Mapping):
        return {
            k: (MASK if is_sensitive_key(str(k)) and value[k] not in (None, "") else redact_data(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact_data(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact_text(record.getMessage())
        record.args = None
        return True


def install_log_redaction(logger: logging.Logger | None = None) -> None:
    logger = logger or logging.getLogger()
    for handler in logger.handlers or [logging.lastResort]:
        if handler and not any(isinstance(f, RedactingFilter) for f in handler.filters):
            handler.addFilter(RedactingFilter())
