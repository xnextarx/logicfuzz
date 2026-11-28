"""API de juguete en memoria con fallos conocidos, para tests sin red.

Fallos a propósito:
- GET /orders/{id}: no comprueba el propietario (BOLA).
- GET /admin/stats: no comprueba el rol (BFLA).
- DELETE /notes/{id}: cualquiera autenticado borra notas ajenas (BOLA).

Endpoints correctos, para medir falsos positivos:
- GET /profile/{id}, GET /me, GET /admin/users, GET /public/info.
"""

from __future__ import annotations

import json

import httpx

BASE = "http://localhost:8888"

USERS = {
    "alice": {"id": "1", "role": "user", "password": "pw-a"},
    "bob": {"id": "2", "role": "user", "password": "pw-b"},
    "root": {"id": "3", "role": "admin", "password": "pw-r"},
}
SPEC = {
    "openapi": "3.0.1",
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearer": []}],
    "paths": {
        "/login": {"post": {"security": []}},
        "/me": {"get": {}},
        "/orders/{order_id}": {"get": {}},
        "/profile/{user_id}": {"get": {}},
        "/notes/{note_id}": {"get": {}, "delete": {}},
        "/admin/stats": {"get": {}},
        "/admin/users": {"get": {}},
        "/public/info": {"get": {"security": []}},
    },
}


class ToyShop:
    def __init__(self) -> None:
        self.orders = {
            "100": {"id": "100", "owner": "alice", "item": "lamp", "total": 30},
            "200": {"id": "200", "owner": "bob", "item": "desk", "total": 120},
        }
        self.notes = {
            "n1": {"id": "n1", "owner": "alice", "text": "alice private note"},
            "n2": {"id": "n2", "owner": "bob", "text": "bob private note"},
        }
        self.calls: list[str] = []

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handle)

    def _user(self, request: httpx.Request) -> str | None:
        auth = request.headers.get("authorization", "")
        token = auth.removeprefix("Bearer ")
        return token.removeprefix("tok-") if token.startswith("tok-") else None

    def handle(self, request: httpx.Request) -> httpx.Response:
        method, path = request.method, request.url.path
        self.calls.append(f"{method} {path}")
        user = self._user(request)
        parts = path.strip("/").split("/")

        if (method, path) == ("POST", "/login"):
            body = json.loads(request.content or b"{}")
            name = body.get("username")
            if name in USERS and USERS[name]["password"] == body.get("password"):
                return httpx.Response(200, json={"token": f"tok-{name}"})
            return httpx.Response(401, json={"error": "bad credentials"})
        if path == "/public/info":
            return httpx.Response(200, json={"shop": "toy", "open": True})
        if user not in USERS:
            return httpx.Response(401, json={"error": "login required"})

        if path == "/me":
            return httpx.Response(200, json={"name": user, **USERS[user], "password": None})
        if parts[0] == "orders" and len(parts) == 2:
            order = self.orders.get(parts[1])
            return httpx.Response(200, json=order) if order else httpx.Response(404)
        if parts[0] == "profile" and len(parts) == 2:
            if USERS[user]["id"] != parts[1]:
                return httpx.Response(403, json={"error": "forbidden"})
            return httpx.Response(200, json={"id": parts[1], "name": user, "email": f"{user}@x"})
        if parts[0] == "notes" and len(parts) == 2:
            note = self.notes.get(parts[1])
            if note is None:
                return httpx.Response(404, json={"error": "not found"})
            if method == "DELETE":
                del self.notes[parts[1]]
                return httpx.Response(204)
            if note["owner"] != user:
                return httpx.Response(403, json={"error": "forbidden"})
            return httpx.Response(200, json=note)
        if path == "/admin/stats":
            return httpx.Response(200, json={"users": 3, "revenue": 150})
        if path == "/admin/users":
            if USERS[user]["role"] != "admin":
                return httpx.Response(403, json={"error": "admins only"})
            return httpx.Response(200, json={"users": list(USERS)})
        return httpx.Response(404)


INVARIANTS = """
invariants:
  - id: orders-owner-only
    rule: owner_only
    endpoints: ["GET /orders/{order_id}"]
  - id: profile-owner-only
    rule: owner_only
    endpoints: ["GET /profile/{user_id}"]
  - id: notes-owner-only
    rule: owner_only
    endpoints: ["* /notes/{note_id}"]
    severity: critical
  - id: admin-only
    rule: role_required
    roles: [admin]
    endpoints: ["GET /admin/*"]
"""


def config_yaml(spec_path: str, invariants_path: str) -> str:
    users = []
    for name, u in USERS.items():
        objects = {"user_id": u["id"]}
        if name == "alice":
            objects |= {"order_id": "100", "note_id": "n1"}
        if name == "bob":
            objects |= {"order_id": "200", "note_id": "n2"}
        users.append(
            {
                "name": name,
                "role": u["role"],
                "login": {
                    "path": "/login",
                    "json": {"username": name, "password": u["password"]},
                },
                "objects": objects,
            }
        )
    return json.dumps(
        {
            "target": "toy",
            "openapi": spec_path,
            "invariants": invariants_path,
            "users": users,
        }
    )
