.PHONY: install lint fmt test test-lab lab-keys lab-up lab-reset lab-down lab-status run-demo clean

CRAPI_REF ?= v1.1.6
COMPOSE = docker compose -f docker-compose.yml

install:
	uv sync

lint:
	uv run ruff check .
	uv run ruff format --check .

fmt:
	uv run ruff format .
	uv run ruff check --fix .

test:
	uv run pytest -q

# Tests de integración contra los laboratorios (requiere make lab-up)
test-lab:
	uv run pytest -q -m lab

# crAPI necesita su JWKS de laboratorio; se descarga, no se versiona.
lab-keys:
	@mkdir -p lab/crapi/keys
	@test -f lab/crapi/keys/jwks.json || curl -sSfL -o lab/crapi/keys/jwks.json \
		https://raw.githubusercontent.com/OWASP/crAPI/$(CRAPI_REF)/deploy/docker/keys/jwks.json

lab-up: lab-keys
	$(COMPOSE) pull -q
	$(COMPOSE) up -d --wait --wait-timeout 600

lab-reset:
	$(COMPOSE) down -v
	$(MAKE) lab-up

lab-down:
	$(COMPOSE) down

lab-status:
	$(COMPOSE) ps

# Demo contra VAmPI (make lab-up antes). logicfuzz sale con 1 si hay
# hallazgos, que aquí es lo esperado.
run-demo:
	uv run logicfuzz run --config examples/vampi/config.yaml --out reports/demo || test $$? -eq 1

clean:
	rm -rf reports .pytest_cache .ruff_cache
