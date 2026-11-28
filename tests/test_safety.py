import logging

import httpx
import pytest

from logicfuzz.safety import (
    HostNotAllowed,
    MutationBlocked,
    ProductionBlocked,
    SafetyPolicy,
    Target,
    Targets,
    load_targets,
    make_client,
    redact_data,
    redact_headers,
    redact_text,
)
from logicfuzz.safety.production import header_signals, host_signals
from logicfuzz.safety.ratelimit import RateLimiter
from logicfuzz.safety.redact import MASK, RedactingFilter


class Recorder(httpx.AsyncBaseTransport):
    """Transporte falso: registra lo que habría salido a la red."""

    def __init__(self, headers=None):
        self.requests: list[httpx.Request] = []
        self.headers = headers or {}

    async def handle_async_request(self, request):
        self.requests.append(request)
        return httpx.Response(200, headers=self.headers, json={"ok": True})


def lab_targets(**extra) -> Targets:
    return Targets(
        targets=[
            Target(name="lab", base_url="http://localhost:8888", rate_limit=1000, **extra),
        ]
    )


def client_for(policy, recorder):
    return make_client(policy, inner=recorder)


async def test_allowed_host_goes_through():
    rec = Recorder()
    async with client_for(SafetyPolicy(lab_targets()), rec) as c:
        r = await c.get("http://localhost:8888/api/x")
    assert r.status_code == 200
    assert len(rec.requests) == 1


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.example.org/",
        "http://localhost:9999/",  # mismo host, otro puerto
        "https://localhost/",  # mismo host, puerto 443
        "http://127.0.0.1:8888/",  # otra forma de escribir el host: no se asume equivalente
        "http://localhost.attacker.net:8888/",
    ],
)
async def test_host_not_in_allowlist_is_rejected_without_traffic(url):
    rec = Recorder()
    async with client_for(SafetyPolicy(lab_targets()), rec) as c:
        with pytest.raises(HostNotAllowed):
            await c.get(url)
    assert rec.requests == []


async def test_redirect_to_other_host_is_not_followed_even_if_requested():
    class Redirector(Recorder):
        async def handle_async_request(self, request):
            self.requests.append(request)
            return httpx.Response(302, headers={"Location": "http://evil.example.org/steal"})

    rec = Redirector()
    async with client_for(SafetyPolicy(lab_targets()), rec) as c:
        r = await c.get("http://localhost:8888/")
        assert r.status_code == 302
        with pytest.raises(HostNotAllowed):
            await c.get("http://localhost:8888/", follow_redirects=True)
    assert all(req.url.host == "localhost" for req in rec.requests)


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "post"])
async def test_read_only_blocks_mutations(method):
    rec = Recorder()
    async with client_for(SafetyPolicy(lab_targets(), read_only=True), rec) as c:
        with pytest.raises(MutationBlocked):
            await c.request(method, "http://localhost:8888/api/orders")
        await c.get("http://localhost:8888/api/orders")
    assert [r.method for r in rec.requests] == ["GET"]


async def test_declared_production_requires_authorization():
    targets = lab_targets(environment="production")
    rec = Recorder()
    async with client_for(SafetyPolicy(targets), rec) as c:
        with pytest.raises(ProductionBlocked):
            await c.get("http://localhost:8888/")
    assert rec.requests == []

    async with client_for(SafetyPolicy(targets, authorized=True), rec) as c:
        await c.get("http://localhost:8888/")
    assert len(rec.requests) == 1


async def test_production_headers_stop_later_requests():
    rec = Recorder(headers={"cf-ray": "abc123"})
    async with client_for(SafetyPolicy(lab_targets()), rec) as c:
        await c.get("http://localhost:8888/")
        with pytest.raises(ProductionBlocked):
            await c.get("http://localhost:8888/again")
    assert len(rec.requests) == 1


@pytest.mark.parametrize(
    ("host", "is_prod"),
    [
        ("localhost", False),
        ("127.0.0.1", False),
        ("10.0.0.5", False),
        ("api.staging.acme.com", False),
        ("shop-dev.acme.io", False),
        ("crapi.lab", False),
        ("api.acme.com", True),
        ("prod-api.acme.com", True),
        ("8.8.8.8", True),
    ],
)
def test_host_signals(host, is_prod):
    assert bool(host_signals(host)) is is_prod


def test_header_signals():
    assert header_signals({"X-Environment": "Production"})
    assert header_signals({"x-amz-cf-id": "1"})
    assert not header_signals({"server": "nginx", "x-environment": "staging"})


async def test_rate_limiter_spaces_requests():
    now = [0.0]
    slept = []

    async def fake_sleep(d):
        slept.append(d)
        now[0] += d

    limiter = RateLimiter(4, clock=lambda: now[0], sleep=fake_sleep)
    for _ in range(4):
        await limiter.wait()
    assert slept == pytest.approx([0.25, 0.25, 0.25])


def test_load_targets(tmp_path):
    p = tmp_path / "targets.yaml"
    p.write_text("targets:\n  - name: a\n    base_url: http://localhost:1234/\n")
    t = load_targets(p)
    assert t.by_name("a").base_url == "http://localhost:1234"
    assert t.find("http://LOCALHOST:1234/x") is not None


def test_repo_targets_file_only_lists_local_labs():
    t = load_targets("targets.yaml")
    assert {x.host for x in t.targets} <= {"localhost", "127.0.0.1"}


JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyQGV4YW1wbGUuY29tIn0.c2lnbmF0dXJlLXZhbHVl"


def test_redact_text():
    out = redact_text(f"Authorization: Bearer {JWT} and ?password=hunter2&page=1")
    assert JWT not in out and "hunter2" not in out
    assert "page=1" in out


def test_redact_headers():
    out = redact_headers({"Authorization": "Bearer abc", "Cookie": "s=1", "Accept": "json"})
    assert out == {"Authorization": MASK, "Cookie": MASK, "Accept": "json"}


def test_redact_data_nested():
    data = {"user": {"email": "a@b.c", "password": "x", "token": JWT}, "items": [{"api_key": "k"}]}
    out = redact_data(data)
    assert out["user"]["email"] == "a@b.c"
    assert out["user"]["password"] == MASK
    assert out["user"]["token"] == MASK
    assert out["items"][0]["api_key"] == MASK


def test_logging_filter_redacts(caplog):
    logger = logging.getLogger("logicfuzz.test")
    logger.addFilter(RedactingFilter())
    with caplog.at_level(logging.INFO, logger="logicfuzz.test"):
        logger.info("token %s", JWT)
    assert JWT not in caplog.text
    assert MASK in caplog.text
