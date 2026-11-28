# HANDOFF

Estado vivo del proyecto. Se actualiza al cerrar cada fase con lo que de
verdad funciona, no con lo planeado.

## Estado

| Fase | Contenido | Estado | Tests |
|------|-----------|--------|-------|
| -1 | Estructura, Makefile, pyproject (uv), ruff, docker-compose de laboratorios | hecho | `make lint` ok |
| 0 | `safety`: lista blanca, detección de producción, rate limit, read-only, redacción | hecho | 31 (`tests/test_safety.py`) |
| 1 | `ingest` (OpenAPI, HAR, usuarios), `invariants`, `engine` de control de acceso, `report` JSON/HTML + curl. Validación en crAPI y VAmPI. **v0.1** | hecho (v0.1.0) | 84 unitarios + 2 de laboratorio |
| 2 | Flujos desde HAR (saltar/repetir/reordenar), carreras, manipulación de valores y mass assignment, dedup + verificación | pendiente | — |
| 3 | Sugerencia de invariantes con Ollama (opcional, aprobación humana), SARIF, GitHub Action de ejemplo | pendiente | — |
| T | README, docs/THREAT_MODEL.md, docs/USAGE.md, tabla de resultados | pendiente | — |

## Plan por fases

### Fase 0 — Seguridad primero
Todo el tráfico sale por un único cliente (`safety.SafeClient`) que aplica,
en este orden: lista blanca de host → modo read-only → rate limit. Si el host
no está en `targets.yaml` la petición no llega a abrirse socket.
Detección de producción por nombre de dominio y cabeceras de la primera
respuesta; si hay señales, se exige `--i-have-authorization`.
La redacción de secretos es una función pura que usan logs e informes.

Criterio de cierre: tests que prueban que un host no permitido se rechaza
sin tráfico de red, que read-only bloquea métodos mutantes y que los tokens
no aparecen en la salida.

### Fase 1 — Núcleo (v0.1)
- `ingest.openapi`: operaciones (método, ruta, parámetros, si requieren auth).
- `ingest.har`: peticiones grabadas, normalizadas, sin cabeceras de auth.
- `ingest.users`: 2-3 usuarios con rol y forma de autenticarse.
- `invariants`: YAML con `id`, `rule`, `endpoints`, `severity`.
- `engine.access`: cada acción del propietario se repite con otros roles y
  sin auth; se compara estado y cuerpo para clasificar BOLA/IDOR/BFLA.
- `report`: JSON + HTML con la secuencia en curl (secretos redactados).

Criterio de cierre: hallazgos reproducibles en crAPI y VAmPI, documentados
con falsos positivos y tiempo.

### Fase 2
Máquinas de estados de flujos a partir del HAR; carreras con peticiones
concurrentes; manipulación de valores (negativos, cero, enormes, tipos) y
mass assignment de campos que el OpenAPI marca de solo lectura; dedup y
re-ejecución antes de reportar.

### Fase 3
Sugerencia de invariantes con un modelo local vía Ollama. Nunca se aplican
sin aprobación explícita. SARIF y una GitHub Action de ejemplo.

## Decisiones

- **Seguridad en el transporte**: `safety.GuardTransport` envuelve el
  transporte de httpx. Lista blanca, read-only, producción y rate limit se
  comprueban ahí, así que también cubren redirecciones. `make_client` es la
  única forma prevista de obtener un cliente HTTP en el proyecto.
- **Lista blanca por host+puerto exactos**. `localhost` y `127.0.0.1` son
  entradas distintas a propósito: no resolvemos DNS para decidir.
- **Producción**: señales por nombre (dominio público sin marca de
  test/staging/dev/lab, `prod`, `www`, IP pública), por `environment:
  production` en `targets.yaml` y por cabeceras (CDN, `X-Environment`). Las
  de cabecera se detectan en la primera respuesta y bloquean las siguientes.
- **Redacción**: cabeceras sensibles por nombre, claves JSON sensibles por
  patrón, JWT/Bearer y `password=` en texto libre. Preferimos redactar de más.
- **Acciones**: salen del HAR (propietario = `har.user`) y del OpenAPI,
  rellenando parámetros de ruta con `objects` declarados por usuario
  (literales o leídos de una respuesta propia con `from` + `path`).
- **Escrituras solo con invariante explícita**. En la primera validación
  contra crAPI la regla implícita "el OpenAPI declara seguridad" generó
  `POST reset-password` con el cuerpo de ejemplo y el usuario de prueba
  perdió su contraseña. Ahora desde el OpenAPI solo se generan lecturas
  salvo que una invariante escrita por una persona cubra el endpoint.
- **Regla implícita `openapi-security`** (auth_required) solo si no hay
  ninguna invariante de acceso explícita para ese endpoint; si no, se
  duplicaban hallazgos.
- **Criterio de hallazgo**: lecturas → 2xx y similitud ≥ 0.8 (Jaccard de
  hojas JSON, sin claves volátiles) con la respuesta del propietario.
  Escrituras → 2xx (confianza 0.7). DELETE → 2xx y además el propietario
  recibe 404/410 después (verificado por efecto).
- **Verificación**: cada candidato se repite `verify_runs` veces (1 por
  defecto) antes de reportarse; DELETE se verifica por efecto.
- **Agrupación**: un hallazgo por (tipo, endpoint, invariante), con la
  lista de actores que lo consiguen en `affected`.
- **Tokens en informes**: nunca se guardan; en las peticiones grabadas se
  sustituyen por `${LF_TOKEN_<USUARIO>}` y el curl los lee del entorno.
- **Read-only es estricto**: también bloquea el `POST` de login, así que en
  ese modo los usuarios deben usar `token:`.
- **`setup` global y `fixtures` por usuario**: VAmPI se resetea con
  `GET /createdb` al empezar, así cada ejecución parte del mismo estado.
- **Salida**: código 1 si hay hallazgos (útil en CI), 2 si la política de
  seguridad bloquea la ejecución.
- **crAPI sin chatbot**: el servicio de chatbot necesita una API key de
  OpenAI. Se quita del compose para mantener coste cero; nginx de
  `crapi-web` apunta su upstream a workshop para no fallar al arrancar.
- **Versiones fijadas** de las imágenes: crAPI `1.1.6-rc8` (la etiqueta
  `1.1.6` solo existe para `crapi-identity`), Juice Shop v20.4.0. VAmPI solo
  publica `latest`.
- **JWKS de crAPI** se descarga en `make lab-keys` en lugar de versionarlo.
- **Puertos**: VAmPI en 5002 (el 5000 suele estar ocupado).
- Los tests que necesitan los laboratorios llevan la marca `lab` y no corren
  en `make test`; se ejecutan con `make test-lab`.

## Resultados de validación (Fase 1)

`make test-lab` contra los laboratorios locales, 2026-11-28:

| Objetivo | Esperados | Detectados | Falsos positivos | Peticiones | Tiempo |
|----------|-----------|------------|------------------|------------|--------|
| VAmPI | 5 | 5 | 0 | 90 | 4.7 s |
| crAPI | 5 (+1 destructivo) | 5 (+1 en la primera ejecución) | 0 | 153 | 8.1 s |

El +1 de crAPI es `DELETE /identity/api/v2/admin/videos/{video_id}` con un
usuario normal: borra el vídeo, así que solo se observa tras `make lab-reset`.

## Cómo retomar

```
make install
make lab-up      # primera vez tarda: descarga imágenes
make lint test
```
