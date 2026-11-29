"""Validación contra los laboratorios reales (make lab-up && make test-lab).

``EXPECTED`` es la verdad de referencia: fallos conocidos de cada
laboratorio que nuestras invariantes cubren. Todo lo demás que aparezca se
cuenta como falso positivo.
"""

import httpx
import pytest

from logicfuzz.config import load_config
from logicfuzz.engine import race, runner
from logicfuzz.ingest.users import session_for
from logicfuzz.invariants import Invariant
from logicfuzz.safety import SafetyPolicy, load_targets, make_client

pytestmark = pytest.mark.lab

EXPECTED = {
    "vampi": {
        ("BOLA", "GET /books/v1/{book_title}"),
        ("BOLA", "PUT /users/v1/{username}/password"),
        ("BOLA", "PUT /users/v1/{username}/email"),
        ("BFLA", "GET /users/v1/_debug"),
        ("UNAUTHENTICATED_ACCESS", "GET /users/v1/_debug"),
        ("MASS_ASSIGNMENT", "POST /users/v1/register"),
    },
    "crapi": {
        ("BOLA", "GET /identity/api/v2/vehicle/{vehicleId}/location"),
        ("BOLA", "GET /workshop/api/shop/orders/{order_id}"),
        ("UNAUTHENTICATED_ACCESS", "GET /workshop/api/shop/orders/{order_id}"),
        ("BFLA", "GET /workshop/api/management/users/all"),
        ("BOLA", "GET /workshop/api/mechanic/mechanic_report"),
        # El OpenAPI exige auth y responde sin ella (contenido poco sensible).
        ("UNAUTHENTICATED_ACCESS", "GET /workshop/api/shop/return_qr_code"),
        ("VALUE_MANIPULATION", "POST /workshop/api/shop/orders"),
        # El estado del pedido no se valida como máquina: se puede saltar
        # 'return pending' o des-devolver un pedido ya 'returned'.
        ("FLOW_BYPASS", "PUT /workshop/api/shop/orders/{order_id}"),
    },
    "juice-shop": {
        ("BOLA", "GET /rest/basket/{id}"),
        ("BFLA", "GET /api/Users"),
        ("VALUE_MANIPULATION", "PUT /api/BasketItems/{id}"),
        ("FLOW_BYPASS", "POST /rest/basket/{id}/checkout"),
        ("MASS_ASSIGNMENT", "POST /api/Users"),
        ("BOLA", "GET /api/BasketItems/{id}"),
    },
}
# Solo aparecen la primera vez tras make lab-reset: cambian estado y no se
# repiten en la siguiente ejecución sin resetear (DELETE destructivo, cupón
# ya canjeado). No se exigen, pero tampoco cuentan como falso positivo.
ONE_SHOT = {
    "crapi": {
        ("BFLA", "DELETE /identity/api/v2/admin/videos/{video_id}"),
        ("RACE_CONDITION", "POST /workshop/api/shop/apply_coupon"),
    }
}


def _up(url: str) -> bool:
    try:
        return httpx.get(url, timeout=3).status_code < 500
    except httpx.HTTPError:
        return False


@pytest.mark.parametrize("name", ["vampi", "crapi", "juice-shop"])
async def test_lab(name):
    targets = load_targets("targets.yaml")
    if not _up(targets.by_name(name).base_url):
        pytest.skip(f"{name} no está levantado")
    cfg = load_config(f"examples/{name}/config.yaml")
    result = await runner.run(cfg, targets)
    got = {(f.kind, f.endpoint) for f in result.findings}

    missing = EXPECTED[name] - got
    false_positives = got - EXPECTED[name] - ONE_SHOT.get(name, set())
    assert not missing, f"no detectados: {missing}"
    assert not false_positives, f"falsos positivos: {false_positives}"


async def test_crapi_coupon_race():
    """Carrera del cupón TRAC075 sembrado, con un usuario que no lo ha canjeado.

    Es reproducible tras ``make lab-reset``. Si el estado no está fresco (el
    usuario ya tiene crédito modificado), se salta en lugar de dar un falso
    fallo: la prueba es inherentemente destructiva.
    """
    targets = load_targets("targets.yaml")
    base = targets.by_name("crapi").base_url
    if not _up(base):
        pytest.skip("crapi no está levantado")

    seeded = [
        ("adam007@example.com", "adam007!123"),
        ("pogba006@example.com", "pogba006!123"),
        ("robot001@example.com", "robot001!123"),
    ]
    async with make_client(SafetyPolicy(targets)) as c:
        victim = None
        for email, pw in seeded:
            s = await _login(c, base, email, pw)
            dash = await c.get(f"{base}/identity/api/v2/user/dashboard", headers=s.headers)
            if dash.json()["available_credit"] == 100.0:
                victim = s
                break
        if victim is None:
            pytest.skip("ningún usuario con crédito fresco; hace falta make lab-reset")

        inv = Invariant(
            id="coupon-race",
            rule="single_use",
            endpoints=["POST /workshop/api/shop/apply_coupon"],
            probe={"coupon_code": "TRAC075", "amount": 75},
            success_marker="successfully applied",
            check="GET /identity/api/v2/user/dashboard",
            check_field="available_credit",
        )
        found = await race.check_race(c, base, inv, victim, concurrency=25)
    assert found, "la carrera del cupón no se reprodujo (sube rate_limit o concurrencia)"
    assert found[0].kind == "RACE_CONDITION"


async def _login(client, base, email, password):
    r = await client.post(
        f"{base}/identity/api/auth/login", json={"email": email, "password": password}
    )
    return session_for(_dummy_user(email), r.json()["token"])


def _dummy_user(name):
    from logicfuzz.ingest.users import User

    return User(name=name.split("@")[0], token="x", scheme="bearer")
