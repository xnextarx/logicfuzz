from __future__ import annotations

import logging
import time

import httpx

from logicfuzz.ingest.users import Session
from logicfuzz.model import Exchange, HttpRequest, HttpResponse

log = logging.getLogger(__name__)

BODY_LIMIT = 64_000


def token_placeholder(user: str) -> str:
    return "${LF_TOKEN_" + "".join(c if c.isalnum() else "_" for c in user).upper() + "}"


def auth_headers(session: Session) -> dict[str, str]:
    headers = dict(session.headers)
    if session.cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in session.cookies.items())
    return headers


def _placeholdered(session: Session) -> dict[str, str]:
    """Las cabeceras de auth del actor con el token sustituido por una variable."""
    if not session.token:
        return auth_headers(session)
    ph = token_placeholder(session.user)
    return {k: v.replace(session.token, ph) for k, v in auth_headers(session).items()}


async def send(client: httpx.AsyncClient, req: HttpRequest, session: Session) -> Exchange:
    headers = {**req.headers, **auth_headers(session)}
    started = time.perf_counter()
    r = await client.request(
        req.method, req.url, content=req.body.encode() if req.body else None, headers=headers
    )
    elapsed = (time.perf_counter() - started) * 1000
    log.debug("%s %s as %s -> %s", req.method, req.url, session.user, r.status_code)
    # Lo que guardamos nunca lleva el token real: se pone la variable de entorno.
    recorded = req.model_copy(update={"headers": {**req.headers, **_placeholdered(session)}})
    return Exchange(
        actor=session.user,
        request=recorded,
        response=HttpResponse(
            status=r.status_code,
            headers=dict(r.headers),
            body=r.text[:BODY_LIMIT],
            elapsed_ms=round(elapsed, 1),
        ),
    )
