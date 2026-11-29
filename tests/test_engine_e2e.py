import json

import pytest

from logicfuzz.config import load_config
from logicfuzz.engine import runner
from logicfuzz.report import write_reports
from logicfuzz.safety import MutationBlocked, SafetyPolicy, Target, Targets

from .toyshop import INVARIANTS, SPEC, ToyShop, config_yaml


@pytest.fixture
def cfg(tmp_path):
    (tmp_path / "spec.json").write_text(json.dumps(SPEC))
    (tmp_path / "inv.yaml").write_text(INVARIANTS)
    (tmp_path / "config.yaml").write_text(config_yaml("spec.json", "inv.yaml"))
    return load_config(tmp_path / "config.yaml")


@pytest.fixture
def targets():
    return Targets(targets=[Target(name="toy", base_url="http://localhost:8888", rate_limit=1e6)])


async def test_detects_seeded_bugs_without_false_positives(cfg, targets):
    shop = ToyShop()
    result = await runner.run(cfg, targets, transport=shop.transport())
    got = {(f.kind, f.endpoint) for f in result.findings}

    assert ("BOLA", "GET /orders/{order_id}") in got
    assert ("BFLA", "GET /admin/stats") in got
    assert ("BOLA", "DELETE /notes/{note_id}") in got

    clean = {"GET /profile/{user_id}", "GET /me", "GET /admin/users", "GET /public/info"}
    assert not [f for f in result.findings if f.endpoint in clean]
    assert all(f.reproduced >= 1 or f.endpoint.startswith("DELETE") for f in result.findings)


async def test_findings_are_grouped_by_endpoint(cfg, targets):
    result = await runner.run(cfg, targets, transport=ToyShop().transport())
    bfla = [f for f in result.findings if f.kind == "BFLA"]
    assert len(bfla) == 1
    assert set(bfla[0].affected) == {"alice", "bob"}


async def test_read_only_sends_no_mutations(cfg, targets):
    shop = ToyShop()
    cfg.users = [u.model_copy(update={"login": None, "token": f"tok-{u.name}"}) for u in cfg.users]
    result = await runner.run(cfg, targets, read_only=True, transport=shop.transport())
    assert not [c for c in shop.calls if not c.startswith("GET")]
    assert shop.notes.keys() == {"n1", "n2"}
    assert not [f for f in result.findings if f.endpoint.startswith("DELETE")]


async def test_read_only_blocks_password_login(cfg, targets):
    with pytest.raises(MutationBlocked):
        await runner.run(cfg, targets, read_only=True, transport=ToyShop().transport())


async def test_unlisted_target_sends_nothing(cfg):
    shop = ToyShop()
    other = Targets(targets=[Target(name="otro", base_url="http://localhost:9999")])
    with pytest.raises(KeyError, match=r"no está en targets\.yaml"):
        await runner.run(cfg, other, transport=shop.transport())
    assert shop.calls == []


async def test_har_entries_for_other_hosts_are_ignored(cfg, targets, tmp_path):
    from logicfuzz.config import HarSource
    from logicfuzz.ingest.har import to_har
    from logicfuzz.model import HttpRequest, HttpResponse

    har = to_har(
        [
            (
                HttpRequest(method="GET", url="http://tracker.example.com/t"),
                HttpResponse(status=200),
            ),
            (
                HttpRequest(method="GET", url="http://localhost:8888/orders/100"),
                HttpResponse(status=200),
            ),
        ]
    )
    (tmp_path / "s.har").write_text(json.dumps(har))
    cfg.har = HarSource(path=tmp_path / "s.har", user="alice")
    shop = ToyShop()
    await runner.run(cfg, targets, transport=shop.transport())
    assert "GET /t" not in shop.calls


async def test_reports_contain_curl_and_no_tokens(cfg, targets, tmp_path):
    result = await runner.run(cfg, targets, transport=ToyShop().transport())
    # Ningún formato debe filtrar secretos.
    paths = write_reports(result, tmp_path / "out", ("json", "html", "sarif", "junit", "md"))
    text = "".join(p.read_text() for p in paths)
    assert "tok-alice" not in text and "tok-bob" not in text and "pw-a" not in text
    data = json.loads((tmp_path / "out" / "report.json").read_text())
    curl = data["findings"][0]["steps"][-1]["curl"]
    assert curl.startswith("curl ") and "${LF_TOKEN_" in curl


async def test_junit_report_structure(cfg, targets, tmp_path):
    result = await runner.run(cfg, targets, transport=ToyShop().transport())
    write_reports(result, tmp_path / "out", ("junit",))
    xml = (tmp_path / "out" / "report.junit.xml").read_text()
    n = len(result.findings)
    assert n > 0
    assert xml.startswith("<?xml")
    assert f'failures="{n}"' in xml
    assert xml.count("<testcase ") == n and xml.count("<failure ") == n


async def test_markdown_report_structure(cfg, targets, tmp_path):
    result = await runner.run(cfg, targets, transport=ToyShop().transport())
    write_reports(result, tmp_path / "out", ("md",))
    md = (tmp_path / "out" / "report.md").read_text()
    n = len(result.findings)
    assert n > 0
    assert md.count("\n## ") == n
    assert "| Severidad |" in md and "curl " in md and "${LF_TOKEN_" in md
    assert "tok-alice" not in md and "tok-bob" not in md and "pw-a" not in md


def test_policy_is_not_widened_by_config(cfg):
    # El config nombra un objetivo, pero la lista blanca la pasa quien ejecuta.
    assert not hasattr(cfg, "targets")
    assert SafetyPolicy(Targets(targets=[])).targets.find("http://localhost:8888") is None


async def test_render_from_saved_json(cfg, targets, tmp_path):
    from typer.testing import CliRunner

    from logicfuzz.cli import app

    result = await runner.run(cfg, targets, transport=ToyShop().transport())
    write_reports(result, tmp_path / "run", ("json",))
    src = tmp_path / "run" / "report.json"
    res = CliRunner().invoke(
        app, ["render", str(src), "--format", "html,sarif", "--out", str(tmp_path / "r")]
    )
    assert res.exit_code == 0, res.output
    sarif = json.loads((tmp_path / "r" / "report.sarif").read_text())
    n = len(json.loads(src.read_text())["findings"])
    assert n > 0 and len(sarif["runs"][0]["results"]) == n
    text = (tmp_path / "r" / "report.html").read_text() + json.dumps(sarif)
    assert "tok-alice" not in text and "tok-bob" not in text and "pw-a" not in text


def test_render_rejects_bad_json(tmp_path):
    from typer.testing import CliRunner

    from logicfuzz.cli import app

    bad = tmp_path / "x.json"
    bad.write_text("{no")
    assert CliRunner().invoke(app, ["render", str(bad)]).exit_code == 2
