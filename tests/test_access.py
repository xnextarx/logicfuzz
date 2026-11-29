import json

import pytest

from logicfuzz.engine.access import judge, judge_owner_role, rules_for
from logicfuzz.engine.actions import dedupe_and_order, example_body, from_openapi
from logicfuzz.engine.compare import has_content, leaves, similarity
from logicfuzz.ingest.users import Session
from logicfuzz.invariants import Invariant, InvariantSet
from logicfuzz.model import Exchange, HttpRequest, HttpResponse, Operation
from logicfuzz.report.curl import to_curl, token_vars

ALICE = Session(user="alice", role="user")
BOB = Session(user="bob", role="user")
ADMIN = Session(user="admin", role="admin")
ANON = Session(user="anonymous", role="anonymous")

OWNER_ONLY = Invariant(id="o", rule="owner_only", endpoints=["GET /o/{id}"])
ADMIN_ONLY = Invariant(id="r", rule="role_required", roles=["admin"], endpoints=["GET /adm"])


def ex(actor, status, body, method="GET"):
    payload = body if isinstance(body, str) else json.dumps(body)
    return Exchange(
        actor=actor,
        request=HttpRequest(method=method, url="http://localhost/o/1"),
        response=HttpResponse(status=status, body=payload),
    )


ORDER = {"id": 1, "owner": "alice", "total": 30, "updated_at": "now"}


def test_similarity_ignores_volatile_fields_and_order():
    a = HttpResponse(status=200, body=json.dumps({"items": [1, 2], "ts": 1, "created_at": "x"}))
    b = HttpResponse(status=200, body=json.dumps({"items": [2, 1], "ts": 2, "created_at": "y"}))
    assert similarity(a, b) == 1.0


def test_similarity_own_data_vs_foreign_data():
    mine = HttpResponse(status=200, body=json.dumps({"name": "alice", "email": "a@x", "ok": True}))
    theirs = HttpResponse(status=200, body=json.dumps({"name": "bob", "email": "b@x", "ok": True}))
    assert similarity(mine, theirs) < 0.5


def test_leaves_and_content():
    assert leaves({"a": {"b": 1}, "c": [1]}) == {("a.b", "1"), ("c[]", "1")}
    assert not has_content(HttpResponse(status=200, body="{}"))
    assert has_content(HttpResponse(status=200, body="hola"))


def test_bola_on_read():
    v = judge(OWNER_ONLY, "GET", ALICE, BOB, ex("alice", 200, ORDER), ex("bob", 200, ORDER), 0.8)
    assert v and v.kind == "BOLA" and v.confidence == 1.0


@pytest.mark.parametrize(
    "probe",
    [
        ex("bob", 403, {"error": "forbidden"}),
        ex("bob", 200, {"error": "not yours"}),  # 200 con mensaje de error
        ex("bob", 200, {"id": 2, "owner": "bob", "total": 99}),  # sus propios datos
    ],
)
def test_no_bola_when_denied_or_different(probe):
    assert judge(OWNER_ONLY, "GET", ALICE, BOB, ex("alice", 200, ORDER), probe, 0.8) is None


def test_no_finding_when_baseline_failed_or_empty():
    probe = ex("bob", 200, ORDER)
    assert judge(OWNER_ONLY, "GET", ALICE, BOB, ex("alice", 500, ORDER), probe, 0.8) is None
    assert (
        judge(OWNER_ONLY, "GET", ALICE, BOB, ex("alice", 200, {}), ex("bob", 200, {}), 0.8) is None
    )


def test_owner_only_exempt_roles():
    inv = OWNER_ONLY.model_copy(update={"roles": ["admin"]})
    assert (
        judge(inv, "GET", ALICE, ADMIN, ex("alice", 200, ORDER), ex("admin", 200, ORDER), 0.8)
        is None
    )


def test_anonymous_is_unauthenticated_access():
    v = judge(
        OWNER_ONLY, "GET", ALICE, ANON, ex("alice", 200, ORDER), ex("anonymous", 200, ORDER), 0.8
    )
    assert v and v.kind == "UNAUTHENTICATED_ACCESS"


def test_bfla_and_owner_without_role():
    base = ex("admin", 200, {"stats": [1, 2, 3]})
    v = judge(ADMIN_ONLY, "GET", ADMIN, BOB, base, ex("bob", 200, {"stats": [1, 2, 3]}), 0.8)
    assert v and v.kind == "BFLA"
    v = judge_owner_role(ADMIN_ONLY, BOB, ex("bob", 200, {"stats": [1]}))
    assert v and v.kind == "BFLA"
    assert judge_owner_role(ADMIN_ONLY, ADMIN, base) is None


def test_writes_and_delete_verification():
    put = ex("bob", 204, "", method="PUT")
    v = judge(OWNER_ONLY, "PUT", ALICE, BOB, ex("alice", 204, ""), put, 0.8)
    assert v and v.confidence == 0.7
    delete = ex("bob", 204, "", method="DELETE")
    # Si el propietario aún ve el recurso, el 204 no basta.
    assert judge(OWNER_ONLY, "DELETE", ALICE, BOB, ex("alice", 204, ""), delete, 0.8) is None
    v = judge(OWNER_ONLY, "DELETE", ALICE, BOB, ex("alice", 404, ""), delete, 0.8)
    assert v and v.confidence == 0.9


def test_implicit_auth_rule_only_without_explicit_rules():
    op = Operation(method="GET", path="/o/{id}", requires_auth=True)
    assert [i.id for i in rules_for(op.key, op, InvariantSet())] == ["openapi-security"]
    explicit = InvariantSet(invariants=[OWNER_ONLY])
    assert [i.id for i in rules_for(op.key, op, explicit)] == ["o"]
    public = Operation(method="GET", path="/p")
    assert rules_for(public.key, public, InvariantSet()) == []


def test_from_openapi_fills_params_and_one_per_role():
    ops = [
        Operation(method="GET", path="/o/{id}", path_params=["id"]),
        Operation(method="GET", path="/stats"),
    ]
    objects = {"alice": {"id": "1"}, "bob": {"id": "2"}, "admin": {}}
    roles = {"alice": "user", "bob": "user", "admin": "admin"}
    actions = from_openapi(ops, "http://h", objects, roles)
    urls = sorted((a.owner, a.request.url) for a in actions)
    assert urls == [
        ("admin", "http://h/stats"),
        ("alice", "http://h/o/1"),
        ("alice", "http://h/stats"),
        ("bob", "http://h/o/2"),
    ]


def test_from_openapi_sends_owned_query_param():
    ops = [Operation(method="GET", path="/report", query_params=["report_id", "page"])]
    objects = {"admin": {"report_id": "7"}, "bob": {}}
    actions = from_openapi(ops, "http://h", objects, {"admin": "admin", "bob": "user"})
    assert [(a.owner, a.request.url) for a in actions] == [
        ("admin", "http://h/report?report_id=7"),
        ("bob", "http://h/report"),
    ]


def test_from_openapi_scoped_object_per_operation():
    # {id} significa cosas distintas en dos endpoints; se acota por operación.
    ops = [
        Operation(method="GET", path="/basket/{id}", path_params=["id"]),
        Operation(method="GET", path="/items/{id}", path_params=["id"]),
    ]
    objects = {
        "jim": {"id": "2", "id@GET /items/{id}": "12"},
        "bob": {"id": "3"},
    }
    roles = {"jim": "user", "bob": "user"}
    actions = from_openapi(ops, "http://h", objects, roles)
    urls = sorted((a.owner, a.request.url) for a in actions)
    # /basket usa el id pelado de ambos; /items solo el acotado de jim (bob queda fuera).
    assert urls == [
        ("bob", "http://h/basket/3"),
        ("jim", "http://h/basket/2"),
        ("jim", "http://h/items/12"),
    ]


def test_actions_order_puts_delete_last():
    ops = [Operation(method=m, path="/x") for m in ("DELETE", "GET", "PUT")]
    actions = dedupe_and_order(from_openapi(ops, "http://h", {"a": {}}, {"a": "user"}))
    assert [a.request.method for a in actions] == ["GET", "PUT", "DELETE"]


def test_example_body():
    schema = {
        "type": "object",
        "properties": {
            "name": {"type": "string", "example": "n"},
            "qty": {"type": "integer"},
            "id": {"type": "integer", "readOnly": True},
            "kind": {"enum": ["a", "b"]},
        },
    }
    assert example_body(schema) == {"name": "n", "qty": 1, "kind": "a"}


def test_curl_uses_token_variable_and_redacts():
    req = HttpRequest(
        method="PUT",
        url="http://localhost:5002/users/v1/alice/password",
        headers={"Authorization": "Bearer ${LF_TOKEN_BOB}", "Cookie": "s=abc", "Accept": "*/*"},
        body='{"password": "hunter2"}',
    )
    cmd = to_curl(req)
    assert '"Authorization: Bearer ${LF_TOKEN_BOB}"' in cmd
    assert "abc" not in cmd and "hunter2" not in cmd
    assert token_vars([cmd]) == ["LF_TOKEN_BOB"]
