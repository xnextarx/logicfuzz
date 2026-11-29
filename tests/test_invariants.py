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


@pytest.mark.parametrize(
    ("yaml_text", "esperado"),
    [
        ("invariants:\n  - {id: r1, rule: nope, endpoints: ['GET /a']}\n", "r1"),
        (
            "invariants:\n  - id: f1\n    rule: flow_order\n    endpoints: ['GET /a']\n"
            "    steps: ['GET /a']\n",
            "f1: flow_order necesita al menos dos pasos",
        ),
        (
            "invariants:\n  - {id: fr1, rule: field_range, endpoints: ['POST /a']}\n",
            "fr1: la regla field_range necesita 'field'",
        ),
        ("invariants: [\n", "YAML inválido"),
        ("invariants: 3\n", "lista bajo 'invariants'"),
    ],
)
def test_load_invariants_mensajes_claros(tmp_path, yaml_text, esperado):
    from logicfuzz.invariants import InvariantError

    p = tmp_path / "inv.yaml"
    p.write_text(yaml_text)
    with pytest.raises(InvariantError, match=esperado.replace("'", "'")):
        load_invariants(p)


def test_cli_invariantes_invalidas_salen_con_2(tmp_path, caplog):
    from typer.testing import CliRunner

    from logicfuzz.cli import app

    inv = tmp_path / "inv.yaml"
    inv.write_text("invariants:\n  - {id: r1, rule: nope, endpoints: ['GET /a']}\n")
    cfg = tmp_path / "c.yaml"
    cfg.write_text(
        "target: vampi\ninvariants: inv.yaml\nusers:\n  - {name: a, role: user, token: t}\n"
    )
    res = CliRunner().invoke(app, ["run", "-c", str(cfg), "--targets", "targets.yaml"])
    assert res.exit_code == 2
    assert "Traceback" not in res.output
    assert "r1" in caplog.text
