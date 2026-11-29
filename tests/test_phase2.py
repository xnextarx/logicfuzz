"""Tests de los checks de la Fase 2 con apps mock deterministas.

Las carreras reales no se pueden reproducir con un transporte mock (el
handler es síncrono y atómico), así que aquí se prueba la *lógica* de cada
check; la carrera real se valida contra crAPI en tests/test_lab.py.
"""

import json

import httpx

from logicfuzz.engine import flows, race, values
from logicfuzz.engine.mutate import injection_mutations, parse_body, range_mutations
from logicfuzz.engine.values import render
from logicfuzz.ingest.users import Session
from logicfuzz.invariants import Invariant
from logicfuzz.model import HttpRequest
from logicfuzz.safety import SafetyPolicy, Target, Targets, make_client


def client(handler):
    policy = SafetyPolicy(
        Targets(targets=[Target(name="t", base_url="http://localhost:8888", rate_limit=1e6)])
    )
    return make_client(policy, inner=httpx.MockTransport(handler))


def bearer(name: str) -> Session:
    s = Session(user=name, role="user")
    s.headers["Authorization"] = f"Bearer tok-{name}"
    s.token = f"tok-{name}"
    return s


ANON = Session(user="anonymous", role="anonymous")


# --- mutaciones puras ---------------------------------------------------------


def test_range_mutations():
    muts = range_mutations({"qty": 5, "x": 1}, "qty")
    assert {m.value for m in muts} == {-1, 0, 10**9, -0.01}
    assert all(json.loads(m.body)["x"] == 1 for m in muts)
    assert range_mutations({"x": 1}, "qty") == []


def test_injection_mutations_by_type():
    assert [m.value for m in injection_mutations({"admin": False}, "admin", False)] == [True]
    assert 10**6 in [m.value for m in injection_mutations({"credit": 1}, "credit", 1)]


def test_parse_body():
    assert parse_body('{"a": 1}') == {"a": 1}
    assert parse_body("[1,2]") is None
    assert parse_body("not json") is None
    assert parse_body(None) is None


def test_render_uid():
    assert render({"u": "x_{{uid}}", "n": [{"e": "{{uid}}@h"}]}, "AB") == {
        "u": "x_AB",
        "n": [{"e": "AB@h"}],
    }


# --- mass assignment ----------------------------------------------------------


class SignupApp:
    """POST /signup acepta 'role' (bug). Login emite token, /me refleja el rol."""

    def __init__(self, honor_role=True):
        self.users = {}
        self.honor_role = honor_role

    def __call__(self, request):
        path = request.url.path
        body = json.loads(request.content or b"{}")
        if path == "/signup":
            role = body.get("role", "user") if self.honor_role else "user"
            self.users[body["username"]] = {"password": body["password"], "role": role}
            return httpx.Response(201, json={"status": "ok"})
        if path == "/login":
            u = self.users.get(body["username"])
            if u and u["password"] == body["password"]:
                return httpx.Response(200, json={"token": f"t-{body['username']}"})
            return httpx.Response(401)
        if path == "/me":
            token = request.headers.get("authorization", "").removeprefix("Bearer t-")
            return httpx.Response(200, json={"role": self.users.get(token, {}).get("role")})
        return httpx.Response(404)


MASS_INV = Invariant(
    id="signup-no-admin",
    rule="readonly_fields",
    endpoints=["POST /signup"],
    fields=["role"],
    probe={"username": "u_{{uid}}", "password": "p_{{uid}}"},
    verify_login={
        "login": {
            "path": "/login",
            "json": {"username": "u_{{uid}}", "password": "p_{{uid}}"},
            "token_path": "token",
        },
        "check": "GET /me",
        "field": "role",
    },
)


async def test_mass_assignment_detected_when_role_honored():
    async with client(SignupApp(honor_role=True)) as c:
        found = await values.check_mass_assignment(c, "http://localhost:8888", MASS_INV, ANON)
    assert len(found) == 1
    assert found[0].kind == "MASS_ASSIGNMENT" and "role" in found[0].evidence


async def test_no_mass_assignment_when_server_ignores_field():
    async with client(SignupApp(honor_role=False)) as c:
        found = await values.check_mass_assignment(c, "http://localhost:8888", MASS_INV, ANON)
    assert found == []


class SignupByIdApp:
    """El alta devuelve un id; el rol solo se relee en GET /users/{id} (no hay /me)."""

    def __init__(self, honor_role=True):
        self.users = {}  # id -> {username, password, role}
        self.by_name = {}
        self.honor_role = honor_role

    def __call__(self, request):
        path = request.url.path
        body = json.loads(request.content or b"{}")
        if path == "/signup":
            role = body.get("role", "user") if self.honor_role else "user"
            uid = len(self.users) + 1
            self.users[uid] = {
                "username": body["username"],
                "password": body["password"],
                "role": role,
            }
            self.by_name[body["username"]] = uid
            return httpx.Response(201, json={"id": uid, "status": "ok"})
        if path == "/login":
            uid = self.by_name.get(body["username"])
            u = self.users.get(uid)
            if u and u["password"] == body["password"]:
                return httpx.Response(200, json={"token": f"t-{uid}"})
            return httpx.Response(401)
        if path.startswith("/users/"):
            uid = int(path.rsplit("/", 1)[1])
            return httpx.Response(200, json={"role": self.users.get(uid, {}).get("role")})
        return httpx.Response(404)


MASS_INV_ID = Invariant(
    id="signup-no-admin-byid",
    rule="readonly_fields",
    endpoints=["POST /signup"],
    fields=["role"],
    probe={"username": "u_{{uid}}", "password": "p_{{uid}}"},
    verify_login={
        "login": {
            "path": "/login",
            "json": {"username": "u_{{uid}}", "password": "p_{{uid}}"},
            "token_path": "token",
        },
        "check": "GET /users/{{id}}",
        "field": "role",
        "id_from": "id",
    },
)


async def test_mass_assignment_reads_back_by_created_id():
    async with client(SignupByIdApp(honor_role=True)) as c:
        found = await values.check_mass_assignment(c, "http://localhost:8888", MASS_INV_ID, ANON)
    assert len(found) == 1 and found[0].kind == "MASS_ASSIGNMENT"


async def test_no_mass_assignment_byid_when_server_ignores_field():
    async with client(SignupByIdApp(honor_role=False)) as c:
        found = await values.check_mass_assignment(c, "http://localhost:8888", MASS_INV_ID, ANON)
    assert found == []


# --- field range --------------------------------------------------------------


class QtyApp:
    def __init__(self, clamp=False):
        self.qty = 1
        self.clamp = clamp

    def __call__(self, request):
        if request.url.path == "/order":
            qty = json.loads(request.content)["qty"]
            if self.clamp and not (1 <= qty <= 10):
                return httpx.Response(400, json={"error": "rango"})
            self.qty = qty
            return httpx.Response(200, json={"ok": True})
        if request.url.path == "/state":
            return httpx.Response(200, json={"qty": self.qty})
        return httpx.Response(404)


RANGE_INV = Invariant(
    id="qty-range",
    rule="field_range",
    endpoints=["POST /order"],
    field="qty",
    min=1,
    max=10,
    check="GET /state",
    check_field="qty",
)


QTY_REQ = HttpRequest(
    method="POST",
    url="http://localhost:8888/order",
    body='{"qty": 5}',
    headers={"Content-Type": "application/json"},
)


async def test_field_range_detected_and_confirmed():
    async with client(QtyApp(clamp=False)) as c:
        found = await values.check_field_range(
            c, "http://localhost:8888", RANGE_INV, bearer("a"), QTY_REQ
        )
    assert len(found) == 1 and found[0].confidence == 1.0


async def test_field_range_no_fp_when_server_validates():
    async with client(QtyApp(clamp=True)) as c:
        found = await values.check_field_range(
            c, "http://localhost:8888", RANGE_INV, bearer("a"), QTY_REQ
        )
    assert found == []


async def test_field_range_confirmed_from_put_response():
    """Sin 'check': se confirma releyendo el campo de la propia respuesta del PUT."""

    def echo(request):
        if request.url.path.startswith("/item/"):
            qty = __import__("json").loads(request.content)["qty"]
            return httpx.Response(200, json={"data": {"id": 9, "qty": qty}})
        return httpx.Response(404)

    inv = RANGE_INV.model_copy(update={"check": None, "check_field": "data.qty"})
    req = QTY_REQ.model_copy(update={"method": "PUT", "url": "http://localhost:8888/item/9"})
    async with client(echo) as c:
        found = await values.check_field_range(c, "http://localhost:8888", inv, bearer("a"), req)
    assert len(found) == 1 and found[0].confidence == 1.0


# --- race (lógica, no carrera real) -------------------------------------------


class CouponApp:
    """Vulnerable: cada apply devuelve éxito y suma crédito (sin unicidad)."""

    def __init__(self, enforce=False):
        self.credit = 100
        self.claimed = False
        self.enforce = enforce

    def __call__(self, request):
        if request.url.path == "/apply":
            if self.enforce and self.claimed:
                return httpx.Response(200, json={"message": "already claimed"})
            self.claimed = True
            self.credit += 75
            return httpx.Response(200, json={"message": "successfully applied"})
        if request.url.path == "/dash":
            return httpx.Response(200, json={"available_credit": self.credit})
        return httpx.Response(404)


RACE_INV = Invariant(
    id="coupon-once",
    rule="single_use",
    endpoints=["POST /apply"],
    probe={"code": "X"},
    success_marker="successfully applied",
    check="GET /dash",
    check_field="available_credit",
)


async def test_race_flags_multiple_successes():
    async with client(CouponApp(enforce=False)) as c:
        found = await race.check_race(c, "http://localhost:8888", RACE_INV, bearer("a"), 5)
    assert len(found) == 1 and found[0].kind == "RACE_CONDITION"
    assert "100" in found[0].evidence  # contador inicial en la evidencia


async def test_race_quiet_when_single_use_enforced():
    async with client(CouponApp(enforce=True)) as c:
        found = await race.check_race(c, "http://localhost:8888", RACE_INV, bearer("a"), 5)
    assert found == []


# --- flujos -------------------------------------------------------------------


class ShopApp:
    """cart -> pay -> ship. Si require_pay=False, ship no comprueba el pago."""

    def __init__(self, require_pay=True):
        self.require_pay = require_pay
        self.reset()

    def reset(self):
        self.in_cart = False
        self.paid = False

    def __call__(self, request):
        p = request.url.path
        if p == "/reset":
            self.reset()
            return httpx.Response(200, json={"ok": True})
        if p == "/cart":
            self.in_cart = True
            return httpx.Response(200, json={"ok": True})
        if p == "/pay":
            if not self.in_cart:
                return httpx.Response(409, json={"error": "sin carrito"})
            self.paid = True
            return httpx.Response(200, json={"ok": True})
        if p == "/ship":
            if self.require_pay and not self.paid:
                return httpx.Response(402, json={"error": "sin pagar"})
            return httpx.Response(200, json={"shipped": True})
        return httpx.Response(404)


FLOW_INV = Invariant(
    id="checkout-order",
    rule="flow_order",
    endpoints=["POST /ship"],
    steps=["POST /cart", "POST /pay", "POST /ship"],
    severity="high",
)
STEPS = [
    HttpRequest(method="POST", url=f"http://localhost:8888{p}") for p in ("/cart", "/pay", "/ship")
]


async def test_flow_bypass_detected():
    app = ShopApp(require_pay=False)

    async def reset():
        app.reset()

    async with client(app) as c:
        found = await flows.check_flow(c, FLOW_INV, STEPS, bearer("a"), reset)
    assert any("pay" in f.evidence.lower() or "pagar" in f.evidence.lower() for f in found) or found
    assert found and all(f.kind == "FLOW_BYPASS" for f in found)


async def test_flow_no_fp_when_order_enforced():
    app = ShopApp(require_pay=True)

    async def reset():
        app.reset()

    async with client(app) as c:
        found = await flows.check_flow(c, FLOW_INV, STEPS, bearer("a"), reset)
    assert found == []


async def test_flow_skipped_without_reset():
    async with client(ShopApp()) as c:
        found = await flows.check_flow(c, FLOW_INV, STEPS, bearer("a"), None)
    assert found == []


# --- flujos declarados con encadenamiento de variables ------------------------


class OrderShop:
    """Cada pedido tiene su id. ship usa el id capturado al crear el pedido.

    Con ``require_pay=False`` se puede enviar sin pagar; cada intento crea su
    propio pedido, así que no hace falta reset.
    """

    def __init__(self, require_pay=True):
        self.require_pay = require_pay
        self.orders = {}
        self.next_id = 1

    def __call__(self, request):
        parts = request.url.path.strip("/").split("/")
        if request.url.path == "/orders":
            oid = self.next_id
            self.next_id += 1
            self.orders[oid] = {"paid": False}
            return httpx.Response(201, json={"id": oid})
        if len(parts) == 3 and parts[0] == "orders":
            order = self.orders.get(int(parts[1])) if parts[1].isdigit() else None
            if order is None:
                return httpx.Response(404)
            if parts[2] == "pay":
                order["paid"] = True
                return httpx.Response(200, json={"ok": True})
            if parts[2] == "ship":
                if self.require_pay and not order["paid"]:
                    return httpx.Response(402, json={"error": "sin pagar"})
                return httpx.Response(200, json={"shipped": True})
        return httpx.Response(404)


DECLARED_FLOW_INV = Invariant(
    id="order-pay-ship",
    rule="flow_order",
    endpoints=["POST /orders/{id}/ship"],
    steps=["POST /orders", "POST /orders/{id}/pay", "POST /orders/{id}/ship"],
    requests=[
        {"method": "POST", "path": "/orders", "json": {}, "capture": {"oid": "id"}},
        {"method": "POST", "path": "/orders/{{oid}}/pay"},
        {"method": "POST", "path": "/orders/{{oid}}/ship"},
    ],
)


def _declared_specs():
    from logicfuzz.ingest.users import RequestSpec

    return [RequestSpec.model_validate(r) for r in DECLARED_FLOW_INV.requests]


async def test_declared_flow_bypass_detected():
    async with client(OrderShop(require_pay=False)) as c:
        found = await flows.check_flow_declared(
            c, "http://localhost:8888", DECLARED_FLOW_INV, _declared_specs(), bearer("a")
        )
    assert len(found) == 1
    assert found[0].kind == "FLOW_BYPASS" and "pay" in found[0].evidence


async def test_declared_flow_no_fp_when_order_enforced():
    async with client(OrderShop(require_pay=True)) as c:
        found = await flows.check_flow_declared(
            c, "http://localhost:8888", DECLARED_FLOW_INV, _declared_specs(), bearer("a")
        )
    assert found == []


def test_flow_requests_must_match_steps():
    import pytest

    with pytest.raises(ValueError, match="un paso por cada"):
        Invariant(
            id="bad-flow",
            rule="flow_order",
            endpoints=["POST /ship"],
            steps=["POST /cart", "POST /ship"],
            requests=[{"method": "POST", "path": "/cart"}],
        )


# --- gate por severidad (--fail-on) -------------------------------------------


def _finding(sev):
    from logicfuzz.model import Finding

    return Finding(kind="BOLA", title="x", severity=sev, endpoint="GET /x")


def test_meets_gate_levels():
    from logicfuzz.engine.runner import meets_gate

    findings = [_finding("low"), _finding("high")]
    assert meets_gate(findings, "any") is True
    assert meets_gate(findings, "none") is False
    assert meets_gate(findings, "high") is True
    assert meets_gate(findings, "critical") is False
    assert meets_gate([_finding("low")], "medium") is False
    assert meets_gate([], "any") is False


# --- fixtures con captura y petición declarada --------------------------------


async def test_fixtures_capture_variables_and_chain():
    from logicfuzz.engine.runner import run_fixtures
    from logicfuzz.ingest.users import RequestSpec

    seen = []

    def app(request):
        seen.append((request.method, request.url.path))
        if request.url.path == "/api/Baskets":
            return httpx.Response(201, json={"data": {"id": 7}})
        return httpx.Response(200, json={"data": {"id": 31}})

    specs = [
        RequestSpec(method="POST", path="/api/Baskets", capture={"basket": "data.id"}),
        RequestSpec(
            method="POST",
            path="/api/Items",
            json={"BasketId": "{{basket}}"},
            capture={"item": "data.id"},
        ),
    ]
    async with client(app) as c:
        got = await run_fixtures(c, "http://localhost:8888", specs, bearer("a"))
    assert got == {"basket": "7", "item": "31"}


def test_invariant_request_resolves_variables():
    from types import SimpleNamespace

    from logicfuzz.engine.runner import invariant_request

    inv = Invariant(
        id="qty",
        rule="field_range",
        endpoints=["PUT /api/BasketItems/{id}"],
        field="quantity",
        min=1,
        request={"method": "PUT", "path": "/api/BasketItems/{{item}}", "json": {"quantity": 2}},
        actor="a",
    )
    ctx = SimpleNamespace(base_url="http://x", variables={"a": {"item": "31"}})
    owner, req = invariant_request(ctx, inv)
    assert owner == "a" and req.url == "http://x/api/BasketItems/31"
    ctx.variables = {"a": {}}
    assert invariant_request(ctx, inv) is None
