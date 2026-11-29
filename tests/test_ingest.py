import json

import pytest

from logicfuzz.config import load_config
from logicfuzz.ingest.har import load_har, parse_har, to_har
from logicfuzz.ingest.openapi import find_operation, load_operations, parse_operations, resolve
from logicfuzz.ingest.users import User, dig, expand_env, session_for
from logicfuzz.model import HttpRequest, HttpResponse


def test_vampi_spec():
    ops = {op.key: op for op in load_operations("examples/vampi/openapi.json")}
    assert ops["GET /books/v1/{book_title}"].requires_auth
    assert ops["GET /books/v1/{book_title}"].path_params == ["book_title"]
    assert not ops["POST /users/v1/register"].requires_auth
    assert ops["PUT /users/v1/{username}/password"].request_schema


def test_crapi_spec_path_level_params():
    ops = {op.key: op for op in load_operations("examples/crapi/openapi.json")}
    # crAPI no declara vehicleId como parámetro; lo sacamos de la plantilla.
    assert ops["GET /identity/api/v2/vehicle/{vehicleId}/location"].path_params == ["vehicleId"]


def test_find_operation_prefers_static_segment():
    spec = {"paths": {"/orders/{id}": {"get": {}}, "/orders/all": {"get": {}}}}
    ops = parse_operations(spec)
    assert find_operation(ops, "GET", "/orders/all").path == "/orders/all"
    assert find_operation(ops, "GET", "/orders/42").path == "/orders/{id}"
    assert find_operation(ops, "GET", "/orders/42/") is not None
    assert find_operation(ops, "POST", "/orders/42") is None


def test_resolve_local_refs_and_recursion():
    spec = {
        "components": {
            "schemas": {
                "Node": {
                    "type": "object",
                    "properties": {"next": {"$ref": "#/components/schemas/Node"}},
                }
            }
        }
    }
    out = resolve(spec, {"$ref": "#/components/schemas/Node"})
    assert out["type"] == "object"
    assert out["properties"]["next"] == {}  # el ciclo se corta en la primera vuelta


def test_readonly_fields():
    spec = {
        "paths": {
            "/u": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "properties": {
                                        "name": {"type": "string"},
                                        "is_admin": {"type": "boolean", "readOnly": True},
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert parse_operations(spec)[0].readonly_fields == ["is_admin"]


def test_har_parse_strips_auth_and_static(tmp_path):
    har = to_har(
        [
            (
                HttpRequest(
                    method="GET",
                    url="http://localhost:5002/me",
                    headers={"Authorization": "Bearer x", "Cookie": "s=1", "Accept": "json"},
                ),
                HttpResponse(status=200),
            ),
            (
                HttpRequest(method="GET", url="http://localhost:5002/app.js"),
                HttpResponse(status=200),
            ),
            (HttpRequest(method="GET", url="http://cdn.example.com/x"), HttpResponse(status=200)),
        ]
    )
    entries = parse_har(har, base_url="http://localhost:5002")
    assert [e.request.path for e in entries] == ["/me"]
    assert entries[0].request.headers == {"Accept": "json"}


def test_example_har_loads():
    entries = load_har("examples/vampi/alice-session.har", "http://localhost:5002")
    assert [e.request.method for e in entries] == ["GET", "GET", "PUT"]


def test_expand_env(monkeypatch):
    monkeypatch.setenv("LF_PW", "s3cret")
    assert expand_env({"a": ["${LF_PW}", "${LF_MISSING:-dflt}"]}) == {"a": ["s3cret", "dflt"]}
    with pytest.raises(KeyError):
        expand_env("${LF_MISSING}")


def test_dig():
    data = {"orders": [{"id": 7}], "token": "t"}
    assert dig(data, "orders.0.id") == 7
    assert dig(data, "token") == "t"
    assert dig(data, "orders.5.id") is None


@pytest.mark.parametrize(
    ("scheme", "headers", "cookies"),
    [
        ("bearer", {"Authorization": "Bearer T"}, {}),
        ("header:X-Api-Key", {"X-Api-Key": "T"}, {}),
        ("cookie:session", {}, {"session": "T"}),
    ],
)
def test_session_schemes(scheme, headers, cookies):
    s = session_for(User(name="u", token="T", scheme=scheme), "T")
    assert s.headers == headers and s.cookies == cookies


def test_user_needs_credentials():
    with pytest.raises(ValueError):
        User(name="u")
    with pytest.raises(ValueError):
        User(name="anonymous", token="x")


@pytest.mark.parametrize("path", ["examples/vampi/config.yaml", "examples/crapi/config.yaml"])
def test_example_configs_load(path):
    cfg = load_config(path)
    assert len(cfg.users) == 3
    assert cfg.openapi.exists() and cfg.invariants.exists()


def test_config_rejects_unknown_har_user(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(
        json.dumps(
            {
                "target": "t",
                "har": {"path": "x.har", "user": "ghost"},
                "users": [{"name": "a", "token": "x"}],
            }
        )
    )
    with pytest.raises(ValueError, match="ghost"):
        load_config(p)


def test_body_schema_allof_oneof_and_path_params_refs():
    spec = {
        "components": {
            "schemas": {
                "Base": {
                    "type": "object",
                    "properties": {"id": {"type": "integer", "readOnly": True}},
                },
                "Dog": {"type": "object", "properties": {"bark": {"type": "boolean"}}},
                "Cat": {"type": "object", "properties": {"meow": {"type": "boolean"}}},
            },
            "parameters": {"Page": {"name": "page", "in": "query"}},
        },
        "paths": {
            "/pets/{petId}": {
                "parameters": [
                    {"name": "petId", "in": "path"},
                    {"$ref": "#/components/parameters/Page"},
                ],
                "put": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "allOf": [
                                        {"$ref": "#/components/schemas/Base"},
                                        {
                                            "oneOf": [
                                                {"$ref": "#/components/schemas/Dog"},
                                                {"$ref": "#/components/schemas/Cat"},
                                            ]
                                        },
                                    ]
                                }
                            }
                        }
                    }
                },
            }
        },
    }
    (op,) = parse_operations(spec)
    assert set(op.request_schema["properties"]) == {"id", "bark"}
    assert op.readonly_fields == ["id"]
    assert op.path_params == ["petId"]
    assert op.query_params == ["page"]


def test_har_variantes_burp_zap():
    har = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "post",
                        "url": "http://localhost:5002/login",
                        "headers": [{"name": ":authority", "value": "x"}],
                        "postData": {"params": [{"name": "u", "value": "a b"}, {"name": "p"}]},
                    },
                    "response": {
                        "status": 200,
                        "content": {"text": "eyJvayI6IHRydWV9", "encoding": "base64"},
                    },
                },
                {
                    "request": {"method": "GET", "url": "http://localhost:5002/x"},
                    "response": {
                        "status": 200,
                        "content": {"text": "no-b64!", "encoding": "base64"},
                    },
                },
            ]
        }
    }
    a, b = parse_har(har, base_url="http://localhost:5002")
    assert a.request.method == "POST"
    assert a.request.body == "u=a+b&p="
    assert a.request.headers == {}
    assert a.response.body == '{"ok": true}'
    assert b.response.body == "no-b64!"


@pytest.mark.parametrize(
    ("contenido", "esperado"),
    [("users: [\n", "configuración inválida"), ('{"target": "x"}', "users")],
)
def test_cli_config_invalida_sale_con_mensaje(tmp_path, caplog, contenido, esperado):
    from typer.testing import CliRunner

    from logicfuzz.cli import app

    cfg = tmp_path / "c.yaml"
    cfg.write_text(contenido)
    res = CliRunner().invoke(app, ["run", "-c", str(cfg), "--targets", "targets.yaml"])
    assert res.exit_code == 2
    assert "Traceback" not in res.output
    assert esperado in caplog.text
