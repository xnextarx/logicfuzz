"""Validación contra los laboratorios reales (make lab-up && make test-lab).

``EXPECTED`` es la verdad de referencia: fallos conocidos de cada
laboratorio que nuestras invariantes cubren. Todo lo demás que aparezca se
cuenta como falso positivo.
"""

import httpx
import pytest

from logicfuzz.config import load_config
from logicfuzz.engine import runner
from logicfuzz.safety import load_targets

pytestmark = pytest.mark.lab

EXPECTED = {
    "vampi": {
        ("BOLA", "GET /books/v1/{book_title}"),
        ("BOLA", "PUT /users/v1/{username}/password"),
        ("BOLA", "PUT /users/v1/{username}/email"),
        ("BFLA", "GET /users/v1/_debug"),
        ("UNAUTHENTICATED_ACCESS", "GET /users/v1/_debug"),
    },
    "crapi": {
        ("BOLA", "GET /identity/api/v2/vehicle/{vehicleId}/location"),
        ("BOLA", "GET /workshop/api/shop/orders/{order_id}"),
        ("UNAUTHENTICATED_ACCESS", "GET /workshop/api/shop/orders/{order_id}"),
        ("BFLA", "GET /workshop/api/management/users/all"),
        # El OpenAPI exige auth y responde sin ella (contenido poco sensible).
        ("UNAUTHENTICATED_ACCESS", "GET /workshop/api/shop/return_qr_code"),
    },
}
# Solo aparecen la primera vez tras make lab-reset: la prueba es destructiva.
ONE_SHOT = {"crapi": {("BFLA", "DELETE /identity/api/v2/admin/videos/{video_id}")}}


def _up(url: str) -> bool:
    try:
        return httpx.get(url, timeout=3).status_code < 500
    except httpx.HTTPError:
        return False


@pytest.mark.parametrize("name", ["vampi", "crapi"])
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
