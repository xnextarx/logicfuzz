import pytest
from pydantic import ValidationError

from logicfuzz.invariants import Invariant, InvariantSet, load_invariants


def inv(**kw):
    return Invariant(**{"id": "x", "rule": "owner_only", "endpoints": ["GET /a/{id}"], **kw})


def test_applies_to_exact_wildcards_and_any_method():
    assert inv().applies_to("GET /a/{id}")
    assert not inv().applies_to("PUT /a/{id}")
    assert inv(endpoints=["* /a/{id}"]).applies_to("DELETE /a/{id}")
    assert inv(endpoints=["GET /admin/*"]).applies_to("GET /admin/users/all")
    assert inv(endpoints=["*"]).applies_to("POST /anything")


@pytest.mark.parametrize(
    "kw",
    [
        {"rule": "role_required"},
        {"rule": "flow_order", "steps": ["POST /a"]},
        {"rule": "field_range", "field": "qty"},
        {"rule": "readonly_fields"},
        {"rule": "unknown_rule"},
        {"endpoints": []},
        {"endpoints": ["sin-metodo"]},
    ],
)
def test_invalid_invariants_fail_on_load(kw):
    with pytest.raises(ValidationError):
        inv(**kw)


def test_duplicate_ids_rejected():
    with pytest.raises(ValidationError):
        InvariantSet(invariants=[inv(), inv()])


def test_for_endpoint_filters_by_rule():
    s = InvariantSet(
        invariants=[inv(), inv(id="y", rule="role_required", roles=["admin"], endpoints=["*"])]
    )
    assert [i.id for i in s.for_endpoint("GET /a/{id}")] == ["x", "y"]
    assert [i.id for i in s.for_endpoint("GET /a/{id}", "role_required")] == ["y"]


@pytest.mark.parametrize("path", ["invariants/vampi.yaml", "invariants/crapi.yaml"])
def test_repo_invariants_load(path):
    assert load_invariants(path).invariants
