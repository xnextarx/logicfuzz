import json

import pytest

from logicfuzz.config import load_config
from logicfuzz.engine import runner
from logicfuzz.replay import replay_finding
from logicfuzz.report import finding_dict
from logicfuzz.safety import HostNotAllowed, SafetyPolicy, Target, Targets, make_client

from .toyshop import INVARIANTS, SPEC, ToyShop, config_yaml

TARGETS = Targets(targets=[Target(name="toy", base_url="http://localhost:8888", rate_limit=1e6)])
ENV = {"LF_TOKEN_ALICE": "tok-alice", "LF_TOKEN_BOB": "tok-bob", "LF_TOKEN_ROOT": "tok-root"}


@pytest.fixture
async def bola_raw(tmp_path):
    (tmp_path / "spec.json").write_text(json.dumps(SPEC))
    (tmp_path / "inv.yaml").write_text(INVARIANTS)
    (tmp_path / "config.yaml").write_text(config_yaml("spec.json", "inv.yaml"))
    result = await runner.run(
        load_config(tmp_path / "config.yaml"), TARGETS, transport=ToyShop().transport()
    )
    f = next(f for f in result.findings if f.endpoint == "GET /orders/{order_id}")
    return json.loads(json.dumps(finding_dict(f)))


def _client(shop, **policy):
    return make_client(SafetyPolicy(TARGETS, **policy), inner=shop.transport())


async def test_replay_still_reproduces(bola_raw):
    shop = ToyShop()
    async with _client(shop) as client:
        out = await replay_finding(bola_raw, client, ENV)
    assert out.status == "reproduce"
    assert shop.calls  # se reenviaron los pasos


async def test_replay_after_fix_no_longer_reproduces(bola_raw):
    shop = ToyShop()
    shop.orders = {}  # el pedido ya no existe: la respuesta cambia
    async with _client(shop) as client:
        out = await replay_finding(bola_raw, client, ENV)
    assert out.status == "no reproduce"


async def test_replay_without_token_sends_nothing(bola_raw):
    shop = ToyShop()
    async with _client(shop) as client:
        out = await replay_finding(bola_raw, client, {})
    assert out.status == "no reconstruible"
    assert "LF_TOKEN" in out.detail
    assert not shop.calls


async def test_replay_redacted_body_is_not_replayed():
    raw = {
        "endpoint": "POST /x",
        "steps": [
            {
                "actor": "a",
                "request": {
                    "method": "POST",
                    "url": "http://localhost:8888/x",
                    "headers": {},
                    "body": '{"password": "***REDACTED***"}',
                },
                "response": {"status": 200},
            }
        ],
    }
    shop = ToyShop()
    async with _client(shop) as client:
        out = await replay_finding(raw, client, {})
    assert out.status == "no reconstruible"
    assert not shop.calls


async def test_replay_respects_allowlist_and_read_only(bola_raw):
    other = json.loads(json.dumps(bola_raw).replace("localhost:8888", "evil.example:9"))
    async with _client(ToyShop()) as client:
        with pytest.raises(HostNotAllowed):
            await replay_finding(other, client, ENV)

    delete_step = {
        "endpoint": "DELETE /n",
        "steps": [
            {
                "actor": "a",
                "request": {
                    "method": "DELETE",
                    "url": "http://localhost:8888/notes/n1",
                    "headers": {},
                },
                "response": {"status": 200},
            }
        ],
    }
    shop = ToyShop()
    async with _client(shop, read_only=True) as client:
        with pytest.raises(Exception, match="read-only"):
            await replay_finding(delete_step, client, ENV)
    assert not shop.calls
