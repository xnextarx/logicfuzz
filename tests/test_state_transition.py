import httpx
import pytest

from logicfuzz.engine import flows
from logicfuzz.ingest.users import RequestSpec, Session
from logicfuzz.invariants import Invariant
from logicfuzz.safety import SafetyPolicy, Target, Targets, make_client

BASE = "http://localhost:8888"


def client(handler):
    policy = SafetyPolicy(Targets(targets=[Target(name="t", base_url=BASE, rate_limit=1e6)]))
    return make_client(policy, inner=httpx.MockTransport(handler))


def session() -> Session:
    s = Session(user="a", role="user")
    s.headers["Authorization"] = "Bearer tok-a"
    s.token = "tok-a"
    return s


INV = Invariant.model_validate(
    {
        "id": "order-states",
        "rule": "state_transition",
        "endpoints": ["POST /orders/{id}/pay"],
        "initial": "created",
        "setup": [{"method": "POST", "path": "/orders", "json": {}, "capture": {"oid": "id"}}],
        "transitions": [
            {
                "name": "pay",
                "from": ["created"],
                "to": "paid",
                "request": {"path": "/orders/{{oid}}/pay"},
            },
            {
                "name": "ship",
                "from": ["paid"],
                "to": "shipped",
                "request": {"path": "/orders/{{oid}}/ship"},
            },
            {
                "name": "cancel",
                "from": ["created", "paid"],
                "to": "cancelled",
                "request": {"path": "/orders/{{oid}}/cancel"},
            },
        ],
    }
)


def specs():
    setup = [RequestSpec.model_validate(r) for r in INV.setup]
    return setup, [RequestSpec.model_validate(t.request) for t in INV.transitions]


class Shop:
    """Tienda de pedidos; ``strict`` aplica la máquina de estados real."""

    def __init__(self, strict: bool):
        self.strict = strict
        self.orders: dict[int, str] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        parts = request.url.path.strip("/").split("/")
        if parts == ["orders"]:
            oid = len(self.orders) + 1
            self.orders[oid] = "created"
            return httpx.Response(201, json={"id": oid})
        oid, action = int(parts[1]), parts[2]
        allowed = {"pay": {"created"}, "ship": {"paid"}, "cancel": {"created", "paid"}}[action]
        if self.strict and self.orders[oid] not in allowed:
            return httpx.Response(409)
        self.orders[oid] = {"pay": "paid", "ship": "shipped", "cancel": "cancelled"}[action]
        return httpx.Response(200)


def test_reachable_paths_are_shortest():
    assert flows.reachable_paths(INV) == {
        "created": [],
        "paid": [0],
        "shipped": [0, 1],
        "cancelled": [2],
    }


async def test_strict_server_has_no_findings():
    setup, trans = specs()
    async with client(Shop(strict=True)) as c:
        found = await flows.check_state_machine(c, BASE, INV, setup, trans, session())
    assert found == []


async def test_lax_server_accepts_illegal_transitions():
    setup, trans = specs()
    async with client(Shop(strict=False)) as c:
        found = await flows.check_state_machine(c, BASE, INV, setup, trans, session())
    evidence = {f.evidence for f in found}
    assert "«pay» se acepta estando en el estado «paid»" in evidence
    assert "«cancel» se acepta estando en el estado «shipped»" in evidence
    assert all(f.kind == "FLOW_BYPASS" and f.invariant_id == "order-states" for f in found)
    assert all(len(f.steps) >= 2 for f in found)


async def test_unreachable_state_is_not_blamed():
    # si 'pay' falla siempre, no se llega a 'paid' y no se puede afirmar nada
    def app(request):
        if request.url.path.endswith("/pay"):
            return httpx.Response(500)
        return Shop(strict=False)(request)

    setup, trans = specs()
    async with client(app) as c:
        found = await flows.check_state_machine(c, BASE, INV, setup, trans, session())
    assert not any("«paid»" in f.evidence for f in found)


@pytest.mark.parametrize(
    ("patch", "msg"),
    [
        ({"transitions": []}, "necesita 'initial' y 'transitions'"),
        ({"initial": None}, "necesita 'initial' y 'transitions'"),
        (
            {
                "transitions": [
                    {"name": "x", "from": ["fantasma"], "to": "b", "request": {"path": "/x"}}
                ]
            },
            "nadie alcanza",
        ),
    ],
)
def test_malformed_state_machine_is_rejected(patch, msg):
    raw = {**INV.model_dump(by_alias=True), **patch}
    with pytest.raises(ValueError, match=msg):
        Invariant.model_validate(raw)
