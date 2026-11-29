import json

from typer.testing import CliRunner

from logicfuzz.cli import app
from logicfuzz.diff import diff_findings, render_diff
from logicfuzz.model import Exchange, Finding, HttpRequest


def _f(kind, endpoint, conf=1.0, steps=None):
    return Finding(
        kind=kind,
        title="x",
        severity="high",
        endpoint=endpoint,
        invariant_id=kind.lower(),
        confidence=conf,
        steps=steps or [],
    )


def test_diff_new_resolved_and_confidence():
    base = [_f("BOLA", "GET /a"), _f("BFLA", "GET /b", 0.9)]
    cur = [_f("BFLA", "GET /b", 0.5), _f("BOLA", "GET /c")]
    d = diff_findings(base, cur)
    assert [f.endpoint for f in d.new] == ["GET /c"]
    assert [f.endpoint for f in d.resolved] == ["GET /a"]
    assert d.confidence_changed[0][1] == 0.9
    assert "## NUEVOS (1)" in render_diff(d, "md")


def test_cli_diff_does_not_leak_secrets(tmp_path):
    step = Exchange(
        actor="bob",
        request=HttpRequest(
            method="GET", url="http://x/a", headers={"Authorization": "Bearer SECRETO"}
        ),
    )

    def dump(fs):
        return json.dumps({"findings": [f.model_dump(mode="json") for f in fs]})

    (tmp_path / "a.json").write_text(dump([_f("BOLA", "GET /a", steps=[step])]))
    (tmp_path / "b.json").write_text(dump([_f("BFLA", "GET /b", steps=[step])]))
    res = CliRunner().invoke(app, ["diff", str(tmp_path / "a.json"), str(tmp_path / "b.json")])
    assert res.exit_code == 0
    assert "NUEVOS (1)" in res.output and "RESUELTOS (1)" in res.output
    assert "SECRETO" not in res.output
