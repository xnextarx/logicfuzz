import json
from pathlib import Path

import httpx
import pytest

from logicfuzz.ai import ollama
from logicfuzz.model import Exchange, Finding, HttpRequest, HttpResponse
from logicfuzz.report.sarif import to_sarif


def finding(**kw):
    base = dict(
        kind="BOLA",
        title="Acceso a objeto ajeno: GET /o/{id}",
        severity="high",
        endpoint="GET /o/{id}",
        invariant_id="orders-owner-only",
        owner="alice",
        attacker="bob",
        evidence="bob obtiene HTTP 200 con el 100% de los datos de alice",
    )
    base.update(kw)
    f = Finding(**base)
    f.steps = [
        Exchange(
            actor="bob",
            request=HttpRequest(method="GET", url="http://localhost:5002/o/1"),
            response=HttpResponse(status=200, body="{}"),
        )
    ]
    return f


def test_sarif_shape_and_levels():
    doc = to_sarif([finding(), finding(kind="BFLA", invariant_id="admin-only", severity="medium")])
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "logicfuzz"
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {"orders-owner-only", "admin-only"}
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels == {"orders-owner-only": "error", "admin-only": "warning"}
    loc = run["results"][0]["locations"][0]
    assert loc["logicalLocations"][0]["fullyQualifiedName"] == "GET /o/{id}"


def test_sarif_is_json_serializable():
    json.dumps(to_sarif([finding()]))


def test_sarif_empty():
    doc = to_sarif([])
    assert doc["runs"][0]["results"] == []


# --- Ollama: todo con HTTP mockeado, sin modelo real --------------------------


def _mock_ollama(monkeypatch, *, up=True, content=""):
    def handler(request):
        if request.url.path == "/api/tags":
            return httpx.Response(200 if up else 503, json={"models": []})
        if request.url.path == "/v1/chat/completions":
            return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(httpx, "get", lambda url, **kw: httpx.Client(transport=transport).get(url))
    monkeypatch.setattr(
        httpx, "post", lambda url, **kw: httpx.Client(transport=transport).post(url, **_strip(kw))
    )


def _strip(kw):
    kw.pop("timeout", None)
    return kw


def test_available_false_when_down(monkeypatch):
    _mock_ollama(monkeypatch, up=False)
    assert ollama.available() is False


def test_available_true(monkeypatch):
    _mock_ollama(monkeypatch, up=True)
    assert ollama.available() is True


def test_parse_suggestions_validates_and_filters():
    text = """```yaml
invariants:
  - id: loc-owner
    rule: owner_only
    endpoints: ["GET /vehicle/{id}/location"]
    severity: high
  - id: roto
    rule: role_required
    endpoints: ["GET /admin"]
  - id: regla-inexistente
    rule: telepathy
    endpoints: ["GET /x"]
```"""
    found = ollama.parse_suggestions(text)
    assert [i.id for i in found] == ["loc-owner"]  # los otros dos no validan


def test_parse_suggestions_handles_garbage():
    assert ollama.parse_suggestions("lo siento, no puedo ayudarte") == []


def test_suggest_invariants_end_to_end(monkeypatch):
    content = (
        "invariants:\n"
        "  - id: book-owner\n"
        "    rule: owner_only\n"
        '    endpoints: ["GET /books/v1/{book_title}"]\n'
        "    severity: high\n"
    )
    _mock_ollama(monkeypatch, content=content)
    spec = json.loads(Path("examples/vampi/openapi.json").read_text())
    found = ollama.suggest_invariants(spec, model="test")
    assert len(found) == 1 and found[0].rule == "owner_only"


def test_dump_for_review_has_warning_header():
    found = ollama.parse_suggestions(
        'invariants:\n  - {id: a, rule: auth_required, endpoints: ["GET /me"]}'
    )
    out = ollama.dump_for_review(found, "llama3.1")
    assert "REVISAR ANTES DE USAR" in out and "id: a" in out
    # el YAML resultante se vuelve a cargar a invariantes válidas
    import yaml

    from logicfuzz.invariants import InvariantSet

    reloaded = InvariantSet.model_validate(yaml.safe_load(out))
    assert reloaded.invariants[0].id == "a"


@pytest.mark.parametrize("digest_target", ["examples/vampi/openapi.json"])
def test_endpoint_digest_lists_operations(digest_target):
    spec = json.loads(Path(digest_target).read_text())
    digest = ollama._endpoint_digest(spec)
    assert "GET /books/v1/{book_title} (auth)" in digest
    assert "POST /users/v1/register (público)" in digest


def test_html_resumen_por_severidad_e_indice(tmp_path):
    from logicfuzz.report import summarize, write_html

    fs = [finding(), finding(title="Otro", severity="low", endpoint="GET /x")]
    data = {
        "target": "t",
        "base_url": "http://x",
        "started": "",
        "duration_s": 0,
        "requests_sent": 0,
        "actions": 0,
        "checks": [],
        "read_only": False,
        "version": "0",
        "summary": summarize(fs),
        "findings": [f.model_dump() for f in fs],
    }
    html = write_html(data, tmp_path / "r.html").read_text()
    assert 'href="#h2"' in html and 'id="h2"' in html
    assert html.index('class="sev high"') < html.index('class="sev low"')


def test_html_explica_la_confianza_sin_filtrar_secretos(tmp_path):
    from logicfuzz.report import confidence_factors, finding_dict, summarize, write_html

    ev = "bob obtiene HTTP 200 con el 93% de los datos de alice. Bearer abc.def.ghi"
    f = finding(evidence=ev)
    f.reproduced = 3
    f.affected = ["bob", "carol"]
    d = finding_dict(f)
    factores = confidence_factors(d)
    assert "3 reproducciones confirmadas" in factores
    assert any("93%" in x for x in factores)
    assert "2 actores lo consiguen" in factores
    data = {
        "target": "t",
        "base_url": "http://x",
        "started": "",
        "duration_s": 0,
        "requests_sent": 0,
        "actions": 0,
        "checks": [],
        "read_only": False,
        "version": "0",
        "summary": summarize([f]),
        "findings": [d],
    }
    html = write_html(data, tmp_path / "r.html").read_text()
    assert "Por qué confianza" in html and "3 reproducciones confirmadas" in html
    assert "abc.def.ghi" not in html
