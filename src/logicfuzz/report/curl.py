"""Exchange → comando curl reproducible.

Los tokens ya vienen sustituidos por ``${LF_TOKEN_<USUARIO>}`` desde
``engine.http.send``; aquí se redacta el resto (contraseñas en cuerpos,
cookies sueltas) y se cita para shell. Las cabeceras con variable van entre
comillas dobles para que el shell la expanda.
"""

from __future__ import annotations

import shlex

from logicfuzz.model import HttpRequest
from logicfuzz.safety.redact import MASK, SENSITIVE_HEADERS, redact_text

_SKIP = frozenset({"content-length", "host", "accept-encoding", "connection", "user-agent"})


def _quote_with_vars(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`")
    return f'"{escaped}"'


def to_curl(req: HttpRequest) -> str:
    parts = ["curl", "-sS", "-i", "-X", req.method, shlex.quote(req.url)]
    for name, value in req.headers.items():
        lname = name.lower()
        if lname in _SKIP:
            continue
        if "${LF_TOKEN_" in value:
            parts += ["-H", _quote_with_vars(f"{name}: {value}")]
        elif lname in SENSITIVE_HEADERS:
            parts += ["-H", shlex.quote(f"{name}: {MASK}")]
        else:
            parts += ["-H", shlex.quote(f"{name}: {redact_text(value)}")]
    if req.body:
        parts += ["--data-raw", shlex.quote(redact_text(req.body))]
    return " ".join(parts)


def token_vars(commands: list[str]) -> list[str]:
    found = []
    for cmd in commands:
        start = 0
        while (i := cmd.find("${LF_TOKEN_", start)) != -1:
            end = cmd.index("}", i)
            name = cmd[i + 2 : end]
            if name not in found:
                found.append(name)
            start = end
    return found
