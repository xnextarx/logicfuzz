# logicfuzz

Property-based testing de **lógica de negocio** para APIs. Le das un OpenAPI,
tráfico grabado (HAR), unos usuarios con roles distintos y unas invariantes
de negocio en YAML; logicfuzz intenta violarlas y reporta cada fallo con la
secuencia exacta de peticiones que lo reproduce.

Está pensada para encontrar los fallos que los escáneres clásicos no ven:
acceso a objetos ajenos (BOLA/IDOR), funciones sin control de rol (BFLA),
mass assignment, condiciones de carrera y flujos que se pueden saltar.

> ⚠️ **Solo para APIs propias o con autorización escrita.** logicfuzz envía
> tráfico anómalo y modifica estado. Úsalo sobre staging o laboratorios, no
> sobre producción. Mira [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## El problema

La mayoría de los fallos graves de una API no son inyecciones: son errores de
autorización y de lógica. «Este endpoint existe y responde 200» no dice nada;
lo que importa es *quién* debería poder llamarlo y *sobre qué objetos*. Eso no
se deduce del esquema, hay que declararlo. logicfuzz convierte esas reglas de
negocio en invariantes y las prueba sistemáticamente con varios usuarios.

## Seguridad primero

- **Lista blanca** (`targets.yaml`): si el host no está, no se envía nada.
- **Detección de producción**: por dominio y por cabeceras; exige
  `--i-have-authorization`.
- **`--read-only`**: no envía POST/PUT/PATCH/DELETE ni ejecuta carreras.
- **Rate limit** por objetivo y `--max-rate` global.
- **Redacción** de tokens y secretos en logs e informes.

## Instalación

```bash
make install            # uv sync (Python 3.12)
make lab-up             # crAPI, Juice Shop y VAmPI en Docker (opcional)
```

## Quickstart

```bash
# contra VAmPI, ya configurado en examples/
uv run logicfuzz run --config examples/vampi/config.yaml --out reports/vampi
open reports/vampi/report.html
```

`logicfuzz targets` lista los objetivos permitidos. La guía completa está en
[`docs/USAGE.md`](docs/USAGE.md).

## Módulos

| Módulo | Qué hace |
|--------|----------|
| `safety` | Lista blanca, detección de producción, rate limit, read-only y redacción de secretos. Todo el tráfico sale por aquí. |
| `ingest` | Parseo de OpenAPI 3.x y HAR; carga de usuarios con roles y objetos. |
| `invariants` | Invariantes de negocio en YAML con un vocabulario cerrado de reglas. |
| `engine` | Los checks: control de acceso (BOLA/BFLA), valores y mass assignment, carreras y flujos. Verifica antes de reportar. |
| `report` | Informe JSON y HTML con la secuencia reproducible en `curl`. |
| `model` | Tipos compartidos (operaciones, peticiones, hallazgos). |

## Qué detecta

| Check | Regla(s) | Hallazgo |
|-------|----------|----------|
| `access` | `owner_only`, `role_required`, `auth_required` | BOLA/IDOR, BFLA, acceso sin autenticación |
| `mass_assignment` | `readonly_fields` | el cliente fija campos privilegiados |
| `values` | `field_range` | el servidor acepta valores fuera de rango |
| `race` | `single_use` | una acción de un solo uso se aplica varias veces |
| `flows` | `state_transition` | se acepta una transición de estado no declarada |
| `flows` | `flow_order` | se puede saltar o reordenar un paso del flujo |

## Resultados sobre los laboratorios

`make lab-up && make test-lab`, laboratorios locales (2026-11-29). Un hallazgo
solo cuenta si se reproduce; se mide la tasa de falsos positivos.

| Objetivo | Hallazgos | Falsos positivos | Peticiones | Tiempo |
|----------|-----------|------------------|------------|--------|
| VAmPI | 6 (3 BOLA, 1 BFLA, 1 acceso sin auth, 1 mass assignment) | 0 | 93 | ~5 s |
| crAPI | 10 (3 BOLA, 2 BFLA, 2 acceso sin auth, 1 cantidad negativa en `POST /workshop/api/shop/orders`, 1 máquina de estados de pedido en `PUT /workshop/api/shop/orders/{order_id}`, 1 carrera) | 0 | ~205 | ~6 s |
| Juice Shop | 6 (1 BOLA de cesta, 1 BOLA de línea de cesta en `GET /api/BasketItems/{id}`, 1 BFLA en `/api/Users`, 1 cantidad negativa en `PUT /api/BasketItems/{id}`, 1 pedido sin pago en `POST /rest/basket/{id}/checkout`, 1 alta como admin en `POST /api/Users`) | 0 | ~48 | ~2 s |

Detalle, reproducción y matices en [`HANDOFF.md`](HANDOFF.md).

## Limitaciones

- Las invariantes las escribe una persona: logicfuzz prueba lo que le
  declaras, no adivina las reglas de negocio. `logicfuzz suggest` puede
  proponerlas con un modelo local opcional, pero siempre con aprobación
  humana (ver abajo).
- La detección de acceso compara respuestas por similitud; umbral
  configurable (`similarity_threshold`). Objetos muy parecidos entre usuarios
  pueden bajar la confianza.
- Las pruebas de carrera dependen del timing y **modifican estado**; conviene
  un `rate_limit` alto y resetear el laboratorio entre ejecuciones.
- Solo se resuelven `$ref` locales del OpenAPI.
- Sin cobertura de GraphQL ni gRPC: HTTP/JSON y formularios.

## SARIF e integración continua

`--format sarif` genera un `report.sarif` para GitHub code scanning, y
`--format junit` un `report.junit.xml` para pipelines que leen informes de
pruebas (GitLab CI, Jenkins, CircleCI, Azure). Hay un workflow de ejemplo en
`.github/workflows/logicfuzz.yml` que levanta VAmPI, lo prueba y sube el
resultado.

## IA opcional (local)

`logicfuzz suggest --openapi spec.json` propone invariantes leyendo el OpenAPI
con un modelo **local** vía Ollama. Es siempre opcional (si Ollama no está, se
desactiva y el resto funciona igual), nunca aplica nada solo —escribe las
sugerencias para que una persona las apruebe— y no usa ninguna API de pago.

## Desarrollo

```bash
make lint     # ruff
make test     # tests unitarios (sin laboratorios)
make test-lab # validación contra los laboratorios (make lab-up antes)
```

## Licencia

Apache-2.0, ver [LICENSE](LICENSE).
