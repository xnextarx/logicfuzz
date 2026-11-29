import json

from typer.testing import CliRunner

from logicfuzz.cli import app
from logicfuzz.model import Exchange, Finding, HttpRequest, HttpResponse


def _finding():
    step = Exchange(
        actor="bob",
        request=HttpRequest(
            method="GET", url="http://x/orders/1", headers={"Authorization": "Bearer SECRETO"}
        ),
        response=HttpResponse(status=200),
    )
    return Finding(
        kind="BOLA",
        title="Bob lee pedido de alice",
        severity="high",
        endpoint="GET /orders/{id}",
        invariant_id="order-owner-only",
        owner="alice",
        attacker="bob",
        evidence="token Bearer SECRETO.abc.def",
        steps=[step],
    )


def _report(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"findings": [_finding().model_dump(mode="json")]}))
    return str(p)


def test_explain_names_rule_and_actors_without_secrets(tmp_path):
    res = CliRunner().invoke(app, ["explain", _report(tmp_path)])
    assert res.exit_code == 0
    assert "order-owner-only" in res.output
    assert "alice" in res.output and "bob" in res.output
    assert "SECRETO" not in res.output


def test_explain_filters_by_id(tmp_path):
    res = CliRunner().invoke(app, ["explain", _report(tmp_path), "--id", "nada"])
    assert "Sin hallazgos" in res.output
