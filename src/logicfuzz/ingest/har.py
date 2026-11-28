"""Parseo de HAR 1.2 (exportado desde el navegador, Burp, ZAP o mitmproxy).

Del HAR nos quedamos con las peticiones a la API del objetivo, en orden, sin
cabeceras de autenticación: las credenciales de cada actor se ponen al
reproducir, nunca se reutilizan las grabadas.
"""

from __future__ import annotations

import base64
import binascii
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
from pydantic import BaseModel

from logicfuzz.model import HttpRequest, HttpResponse

DROP_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "host",
        "content-length",
        "connection",
        "accept-encoding",
        "x-api-key",
        "x-auth-token",
    }
)
STATIC_SUFFIXES = (
    ".js",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".map",
    ".html",
)


class HarEntry(BaseModel):
    request: HttpRequest
    response: HttpResponse | None = None
    started: str = ""


def parse_har(data: dict[str, Any], base_url: str | None = None) -> list[HarEntry]:
    base = httpx.URL(base_url) if base_url else None
    entries = []
    for raw in data.get("log", {}).get("entries", []):
        req = raw.get("request", {})
        url = httpx.URL(req.get("url", ""))
        if base is not None and (url.host, url.port) != (base.host, base.port):
            continue
        if url.path.lower().endswith(STATIC_SUFFIXES) or req.get("method") == "OPTIONS":
            continue
        headers = {
            h["name"]: h["value"]
            for h in req.get("headers", [])
            if h["name"].lower() not in DROP_HEADERS and not h["name"].startswith(":")
        }
        body = _request_body(req.get("postData"))
        entries.append(
            HarEntry(
                request=HttpRequest(
                    method=req.get("method", "GET").upper(),
                    url=str(url),
                    headers=headers,
                    body=body,
                ),
                response=_response(raw.get("response")),
                started=raw.get("startedDateTime", ""),
            )
        )
    entries.sort(key=lambda e: e.started)
    return entries


def _request_body(post: dict | None) -> str | None:
    if not post:
        return None
    if post.get("text"):
        return post["text"]
    # algunos exportadores solo rellenan params (formularios)
    params = post.get("params") or []
    if params:
        return urlencode([(p["name"], p.get("value", "")) for p in params])
    return None


def _decode_content(content: dict) -> str:
    text = content.get("text") or ""
    if content.get("encoding") == "base64" and text:
        try:
            return base64.b64decode(text, validate=True).decode("utf-8", errors="replace")
        except (binascii.Error, ValueError):
            return text
    return text


def _response(raw: dict | None) -> HttpResponse | None:
    if not raw:
        return None
    content = raw.get("content") or {}
    return HttpResponse(
        status=raw.get("status", 0),
        headers={h["name"]: h["value"] for h in raw.get("headers", [])},
        body=_decode_content(content),
    )


def load_har(path: str | Path, base_url: str | None = None) -> list[HarEntry]:
    return parse_har(json.loads(Path(path).read_text()), base_url)


def to_har(entries: list[tuple[HttpRequest, HttpResponse]]) -> dict[str, Any]:
    """HAR mínimo; lo usamos para grabar flujos de ejemplo contra los laboratorios."""
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "logicfuzz", "version": "0"},
            "entries": [
                {
                    "startedDateTime": f"2026-01-01T00:00:{i:02d}.000Z",
                    "request": {
                        "method": req.method,
                        "url": req.url,
                        "headers": [{"name": k, "value": v} for k, v in req.headers.items()],
                        **({"postData": {"text": req.body}} if req.body else {}),
                    },
                    "response": {
                        "status": resp.status,
                        "headers": [{"name": k, "value": v} for k, v in resp.headers.items()],
                        "content": {"text": resp.body},
                    },
                }
                for i, (req, resp) in enumerate(entries)
            ],
        }
    }
