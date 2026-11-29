# HANDOFF

Estado vivo del proyecto. Se actualiza al cerrar cada fase con lo que de
verdad funciona, no con lo planeado.

## Estado

| Fase | Contenido | Estado | Tests |
|------|-----------|--------|-------|
| -1 | Estructura, Makefile, pyproject (uv), ruff, docker-compose de laboratorios | hecho | `make lint` ok |
| 0 | `safety`: lista blanca, detección de producción, rate limit, read-only, redacción | hecho | 31 (`tests/test_safety.py`) |
| 1 | `ingest` (OpenAPI, HAR, usuarios), `invariants`, `engine` de control de acceso, `report` JSON/HTML + curl. Validación en crAPI y VAmPI. **v0.1** | hecho (v0.1.0) | 84 unitarios + 2 de laboratorio |
| 2 | Flujos desde HAR (saltar/reordenar), carreras, manipulación de valores y mass assignment, dedup + verificación | hecho | 97 unitarios + 3 de laboratorio |
| 3 | Sugerencia de invariantes con Ollama (opcional, aprobación humana), SARIF, GitHub Action de ejemplo | hecho | 107 unitarios + 3 de laboratorio |
| T | README, docs/THREAT_MODEL.md, docs/USAGE.md, tabla de resultados | hecho (README + docs) | — |

## Backlog de mejoras (fases siguientes, trabajo nocturno)

Pendientes priorizadas. Cada sesión nocturna coge la primera `pendiente`, hace
SOLO esa, la verifica (lint + test en verde; si toca laboratorio, `make lab-up`
antes y `make test-lab`), commit en local, y marca el estado aquí.

| Fase | Contenido | Estado |
|------|-----------|--------|
| F4 | LICENSE Apache-2.0 (titular `xnextarx`, 2026) coherente con pyproject; comprobar que no quedan URLs/identificadores inventados en el repo | hecho |
| F5 | Workflow de CI que corre `make lint` + `make test` (unitarios, sin laboratorios) en push/PR, separado del workflow de SARIF | hecho (`.github/workflows/ci.yml`) |
| F6 | Validación real de `values` en Juice Shop: soporte para resolver un `object` creando un recurso (POST) y capturando un campo de la respuesta, usarlo en `PUT /api/BasketItems/{id}` y detectar la cantidad negativa. Partir en dos si no cabe en una sesión (1: motor+tests unitarios; 2: invariante+validación en laboratorio) | hecho (F6.1 motor con fixtures `capture`; F6.2 invariante `basket-quantity-positive` validada en Juice Shop, reproducida 2 veces, 0 falsos positivos; se reutiliza una línea existente de la cesta porque `(ProductId, BasketId)` es único) |
| F7 | Validación real de `flows` contra un flujo multistep reseteable (crAPI return_order o similar). Si tras 3 intentos no hay objetivo limpio, anotarlo como bloqueado aquí y pasar | hecho (ver nota): motor con pasos declarados que encadenan variables + invariante `checkout-requires-payment` validada en Juice Shop (pedido sin pago), reproducida 2 veces, 0 falsos positivos |
| F8 | Robustez de `ingest`: casos borde de OpenAPI (allOf/oneOf, refs anidados, parámetros a nivel de path) y variantes de HAR (Burp/ZAP), con tests | hecho (OpenAPI: allOf/oneOf aplanados, params de path/refs; HAR: contenido base64 y `postData.params` de Burp/ZAP) |
| F9 | Más invariantes verificables en los tres labs (p. ej. crAPI mechanic_report BOLA), cada una validada y sin falsos positivos; actualizar las tablas de resultados | hecho (crAPI: BOLA en `mechanic_report`, report_id fijo del seed del admin; el motor ahora envía query params propios; reproducido 2 veces, 0 falsos positivos. Juice Shop y VAmPI sin invariantes nuevas) |
| F10 | Pulido de informes: resumen ejecutivo por severidad en HTML y un índice; sin romper la redacción | hecho |
| G1 | VAmPI: investigar si queda algún hallazgo reproducible no cubierto y expresable con el vocabulario de invariantes (p. ej. `DELETE /users/v1/{username}` sin ser admin = BFLA/BOLA, o borrar un libro ajeno). Si lo hay, invariante + validación en lab (reproducido, 0 FP). Si tras probarlo no hay nada limpio, anotar "VAmPI saturado" y marcar hecho. **No inventar ni forzar hallazgos.** | hecho (VAmPI saturado: las 13 rutas del OpenAPI están cubiertas o no tienen invariante expresable; `DELETE /users/v1/{username}` ya está en `delete-user-admin-only`, no existe borrado de libros, `GET /users/v1/{username}` es público por diseño. No se añade nada) |
| G2 | crAPI: un hallazgo más validado SOLO si existe uno limpio y expresable (owner_only / role_required / field_range / readonly_fields). Candidatos a investigar a mano primero: BOLA en `mechanic/service_requests`, mass assignment en perfil de usuario. Ya descartado: `status` en el POST de pedido no se guarda (no es mass assignment). Si no hay nada limpio, anotar y marcar hecho. **0 falsos positivos o no se añade.** | hecho (nada limpio: `GET mechanic/service_requests` es una lista por usuario y vacía en el seed, y `contact_mechanic` devuelve 500 sin un mecánico real, así que no hay recurso ajeno con id estable para `owner_only`; `/user/dashboard` solo admite GET (405 a PUT/PATCH/POST), sin mass assignment en perfil. No se añade nada) |
| G3 | Empaquetado v0.1: `CHANGELOG.md` (formato Keep a Changelog) con lo hecho hasta hoy; comprobar que la versión es coherente en `pyproject.toml`, SARIF e informe; repasar README/USAGE sin inventar afirmaciones. Verificable: lint + test verdes, CHANGELOG presente. No publicar a PyPI (lo hace el usuario). | hecho (CHANGELOG.md; versión 0.3.0 coherente en pyproject, SARIF e informe, con test) |
| G4 | Robustez de `ingest`/CLI: añadir tests SOLO de huecos reales (p. ej. HAR con cookies, config inválida con mensaje claro, OpenAPI con cuerpos raros). No cambiar comportamiento que ya funciona por tocarlo. Verificable: tests nuevos en verde. | hecho (hueco real: config inválida daba traceback; ahora `run` sale con código 2 y mensaje claro, con test. HAR con cookies/params y OpenAPI allOf/oneof ya estaban cubiertos) |
| H1 | Demostrar el gate de regresiones en el workflow de ejemplo (`.github/workflows/logicfuzz.yml`): fijar una línea base commiteada del lab (`ci/baseline-vampi.json`, generada con `--write-baseline`) y ejecutar con `--baseline ... --fail-on any`, de modo que el job falle solo ante hallazgos NUEVOS (regresiones), además de seguir subiendo el SARIF. Documentar el patrón en USAGE. Verificable: el YAML es válido (`yaml.safe_load`), el fichero de línea base existe y es JSON válido con `version`/`fingerprints`, lint + test verdes. No tocar el gate del otro workflow (`ci.yml`). | hecho |
| H2 | Subcomando `logicfuzz render <report.json> --format html,sarif --out DIR`: regenera informes desde un `report.json` ya guardado, sin re-ejecutar nada contra el objetivo (útil cuando CI archiva solo el JSON). Requiere reconstruir `RunResult`/`Finding` desde el JSON del informe (parseo puro, sin red). Verificable: test que hace run→json y luego render→html+sarif comprobando que (a) no se filtran secretos en ninguna salida y (b) el nº de hallazgos coincide con el JSON original. Si el `report.json` no trae campos suficientes para reconstruir fielmente, anotarlo en la fila y hacer SOLO la parte reconstruible. | hecho: `render` genera HTML (desde el JSON) y SARIF (hallazgos reconstruidos); los pasos vuelven sin respuesta (el JSON solo guarda vista previa), suficiente para ambos formatos |
| H3 | Marca de novedad en el resumen de consola: cuando se pasa `--baseline`, el resumen final de cada hallazgo indica si es NUEVO o ya conocido (misma partición que usa el gate). Solo salida por consola; no cambiar el informe ni el código de salida. Verificable: test de la función de resumen que comprueba la marca con y sin línea base. | hecho: el resumen marca NUEVO/conocido por hallazgo con `--baseline` (test en test_baseline.py) |
| H4 | Mensajes de error claros al cargar invariantes inválidas: regla desconocida, `flow_order` con `steps` < 2, `field_range` sin `field`/`min`/`max`, YAML roto. Hoy pueden dar traceback; deben salir con código 2 y un mensaje que nombre el id de la invariante y el problema. No cambiar invariantes válidas. Verificable: tests por cada caso (código 2 + mensaje). | hecho: `load_invariants` lanza `InvariantError` con id y problema; `run` sale con código 2 (tests en test_invariants.py) |
| H5 | Cierre: cuando H1–H4 estén `hecho` (o anotados sin trabajo limpio), repasar que README/USAGE/CHANGELOG reflejan lo real, dejar todo verde y **parar** (no inventar relleno). Verificable: lint + test verdes, CHANGELOG coherente. Si no hay nada limpio que añadir, anotar "proyecto en estado estable, sin trabajo limpio pendiente" y marcar hecho. | hecho: proyecto en estado estable, sin trabajo limpio pendiente (CHANGELOG al día; lint y test verdes) |
| H6 | Más hallazgos en labs: nuevo hallazgo limpio en Juice Shop. `register-not-admin` (mass assignment): `POST /api/Users` acepta `role: admin` y lo persiste → cuenta con privilegios de admin (confirmado: la cuenta nueva obtiene 200 en `GET /api/Users`, admin-only). Reproducido 2 veces contra el lab vivo, 0 falsos positivos (la relectura exige leer de vuelta `role='admin'`). Requirió una extensión mínima y aditiva del motor: `verify_login.id_from` para releer el recurso creado por su id (`check: "GET /api/Users/{{id}}"`), con tests deterministas. Descartado por no encajar limpio en el vocabulario: feedback forjado (exige CAPTCHA); edición de reseñas (id de Mongo sin lectura estable); y edición de reseñas (id de Mongo sin lectura estable). | hecho |
| H7 | Objetos por endpoint + BOLA de línea de cesta: el motor resuelve los parámetros de ruta por nombre, así que `{id}` colisionaba entre `/rest/basket/{id}` (cesta) y `/api/BasketItems/{id}` (línea). Añadido mapeo de objetos acotado por operación (`"param@METODO /ruta"`): si algún usuario acota un parámetro para una operación, el valor pelado deja de aplicarse ahí (nadie entra con un id ajeno). Extensión aditiva, retrocompatible, con test determinista. Desbloquea `basket-item-owner-only` (BOLA en `GET /api/BasketItems/{id}`: bender lee la línea de jim, 200 con el 100% de sus datos), validada contra el lab vivo, reproducida 2 veces, 0 falsos positivos. | hecho |
| H8 | Salida JUnit XML (`--format junit` → `report.junit.xml`): cada hallazgo es un `testcase` fallido, para pipelines que leen informes de pruebas (GitLab CI, Jenkins, CircleCI, Azure); complementa a SARIF (GitHub). Reutiliza la misma redacción (sin cabeceras, cuerpos ni curl). Cableado en `write_reports` y `render`, con test de estructura y de no-fuga. Verificable: lint + test verdes; XML válido con `failures` = nº de hallazgos. | hecho |
| N1 | `logicfuzz diff <base.json> <nuevo.json>`: compara dos informes por fingerprint y lista hallazgos NUEVOS / RESUELTOS / cambios de confianza. Salida consola y opción `--format md`. Parseo puro, sin red; reutiliza `findings_from_report`. Complementa a `--baseline` (que decide pasa/falla) permitiendo VER la regresión. Verificable: test con dos informes (run→json y una variante) que comprueba el añadido/quitado y que no filtra secretos. Documentar en USAGE/CHANGELOG. | hecho: `diff.py` + comando `diff`, tests de estructura y no-fuga |
| N2 | Informe Markdown `--format md` → `report.md`: tabla de hallazgos (severidad, endpoint, invariante, confianza) + reproducción, para pegar en PR/issue. MISMA redacción que el resto (sin cabeceras/cuerpos; el curl con placeholder `${LF_TOKEN_*}` como ya hace). Cableado en `write_reports` y `render`. Verificable: test de estructura + test de no-fuga (como junit). USAGE/CHANGELOG/README. | hecho: `report/markdown.py`, cableado en `write_reports`/`render`, test de estructura y no-fuga |
| N3 | `logicfuzz explain <report.json> [--id FINGERPRINT]`: imprime en claro por cada hallazgo qué regla se violó, usuarios/objetos implicados y por qué cuenta como fallo (no solo el curl). Parseo puro. Verificable: test que comprueba que nombra la invariante y el actor y que no filtra secretos. USAGE/CHANGELOG. | hecho: `explain.py` + comando `explain`, tests de contenido y no-fuga |
| N4 | Regla nueva `state_transition` (generaliza `flow_order` a grafo de estados): se declaran estados y transiciones permitidas; prueba transiciones ilegales (pagar dos veces, cancelar lo ya enviado). Vocabulario cerrado: añadir la regla al modelo con error claro si está mal formada. Partir si no cabe: (N4.1) motor + tests unitarios deterministas; (N4.2) validación en lab reseteable (crAPI pedidos/devolución o Juice Shop) reproducida 2x, 0 FP. Si tras 3 intentos no hay objetivo limpio, anotar bloqueado y marcar hecho. **No forzar falsos positivos.** | hecho. N4.1: regla `state_transition` + `flows.check_state_machine` (tests deterministas con mock). N4.2: validada en crAPI con `order-status-machine` — el estado del pedido (`delivered → return pending → returned`) no se valida como máquina; `PUT /workshop/api/shop/orders/{order_id}` acepta el salto `delivered → returned` (sin `return pending`) y des-devolver uno ya `returned`, mientras que un `status` inventado sí da 400 (descarta FP trivial). El `setup` crea un pedido fresco por intento (nace `delivered`), así que se autorresetea sin tocar `reset`. Reproducida 3 veces contra el lab vivo, 0 falsos positivos; `make test-lab` en verde con el nuevo esperado |
| N5 | `--replay <report.json>`: reejecuta SOLO los pasos de un hallazgo contra el lab vivo y dice si sigue reproduciéndose o ya no (prueba de regresión ejecutable). Respeta safety (lista blanca, read-only, rate limit). Si el JSON no guarda pasos suficientes para reejecutar fielmente, hacer solo la parte reconstruible y anotarlo. Verificable: test con transporte mock que confirma la reejecución; sin fuga. USAGE/CHANGELOG. | hecho: `replay.py` + comando `replay`; tests con transporte mock (reproduce / ya no / sin token / redactado / safety). Carreras en secuencia, pasos con secretos redactados no reconstruibles |
| N6 | Perfil de confianza en el HTML: por hallazgo, mostrar POR QUÉ la confianza es la que es (nº de reproducciones, similitud, campos coincidentes) en vez de un número pelado. Solo presentación, sin cambiar el cálculo ni la redacción. Verificable: test de que el HTML incluye los factores y no filtra secretos. | hecho: `confidence_factors` en `report/__init__.py` (reproducciones, similitud sacada de la evidencia, actores afectados, códigos HTTP); solo HTML, el JSON no cambia |
| N7 | Cierre: cuando N1..N6 estén `hecho` (o anotados sin trabajo limpio), repasar que README/USAGE/CHANGELOG reflejan lo real, dejar todo verde y PARAR (`touch "$NOCHE_COMPLETO"`). No inventar relleno. Si en algún punto no queda nada limpio que añadir, anotar "estado estable" y parar. | hecho: proyecto en estado estable, sin trabajo limpio pendiente (README/USAGE/CHANGELOG al día; lint y test verdes) |

Nota F7: el bloqueo del motor ya está resuelto. `flow_order` admite ahora pasos
**declarados** (`requests`) que encadenan `{{variables}}` capturadas entre pasos,
igual que los fixtures de `values`, así que cada intento crea su propio recurso
(un `order_id` nuevo) y no depende de un `reset`. `check_flow_declared` descarta
un intento cuando un paso referencia una variable no capturada (orden que el
servidor sí exige): eso evita falsos positivos. Validado con tests deterministas
en `tests/test_phase2.py` (`test_declared_flow_bypass_detected`,
`test_declared_flow_no_fp_when_order_enforced`).

Objetivo de laboratorio: Juice Shop coloca el pedido sin pasar por el pago. La
invariante `checkout-requires-payment` (en `invariants/juice-shop.yaml`) declara
el flujo `POST /api/Cards` → `POST /rest/basket/{id}/checkout`; al saltarse el
primer paso, el checkout sigue devolviendo 200 y persiste el pedido con
`paymentId`/`addressId` nulos. crAPI no servía: su flujo pedido → devolución sí
hace cumplir el orden (un pedido nace `delivered`, `return_order` lo pasa a
`return pending` y repetirlo da 400).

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
- **Juice Shop sin OpenAPI oficial**: se escribe a mano un OpenAPI mínimo
  (`examples/juice-shop/openapi.json`) con los endpoints bajo prueba. Los ids
  de cesta (admin=1, jim=2, bender=3) son estables en un contenedor recién
  arrancado y van como literales en la config.
- Los tests que necesitan los laboratorios llevan la marca `lab` y no corren
  en `make test`; se ejecutan con `make test-lab`.

## Decisiones (Fase 2)

- **Un check por tipo de regla**: `mass_assignment`→`readonly_fields`,
  `values`→`field_range`, `race`→`single_use`, `flows`→`flow_order`. Se
  activan con `checks:` en la config (por defecto solo `access`).
- **Confirmar el efecto, no el 2xx**: un POST que devuelve 200 no prueba
  nada. Mass assignment se confirma leyendo de vuelta el campo (vía
  `verify_login` para altas con sesión propia, o `check`/`check_field`).
  `field_range` se confirma releyendo el valor guardado; sin `check` baja la
  confianza a 0.6. Esto es lo que mantiene los falsos positivos en 0.
- **`{{uid}}`** en `probe`/`verify_login`: cada intento de mass assignment en
  un endpoint de alta crea una entidad nueva, así la prueba es repetible.
- **Carreras y rate limit**: el rate limit espacia los arranques; si es bajo
  cierra la ventana de carrera. Por eso `crapi` tiene `rate_limit: 100` en
  `targets.yaml` y la carrera usa `race_concurrency: 30`. A rate 20 (50 ms)
  la carrera del cupón no se reproducía; a rate 100 (10 ms) sí (15-20 de 30).
- **Carreras/flujos no corren en `--read-only`**: modifican estado.
- **Flujos con reset entre intentos**: para que saltar/reordenar un paso sea
  reproducible, antes de cada intento se ejecuta el `setup` global (reset).
  Sin reset fiable el check se omite. Validado de forma determinista con una
  app mock (`tests/test_phase2.py`), no contra los laboratorios: ninguno
  tiene un flujo multistep reseteable limpio.
- **Carreras no reproducibles con mock**: el transporte mock es síncrono y
  atómico, no hay carrera real. Se prueba la *lógica* del check con el mock y
  la carrera real contra crAPI.
- **`new-coupon` de crAPI no sirve para la carrera**: los cupones acuñados por
  admin no los encuentra `apply_coupon` ("Coupon not found"). La carrera usa
  el cupón sembrado TRAC075 con un usuario que no lo haya canjeado; el test
  salta si no queda ninguno fresco (es destructivo, pide `make lab-reset`).

## Resultados de validación (Fase 1)

`make test-lab` contra los laboratorios locales, 2026-11-28:

| Objetivo | Esperados | Detectados | Falsos positivos | Peticiones | Tiempo |
|----------|-----------|------------|------------------|------------|--------|
| VAmPI | 5 | 5 | 0 | 90 | 4.7 s |
| crAPI | 5 (+1 destructivo) | 5 (+1 en la primera ejecución) | 0 | 153 | 8.1 s |
| Juice Shop | 2 | 2 (1 BOLA de cesta, 1 BFLA en `/api/Users`) | 0 | 30 | 1.5 s |

El +1 de crAPI es `DELETE /identity/api/v2/admin/videos/{video_id}` con un
usuario normal: borra el vídeo, así que solo se observa tras `make lab-reset`.

## Resultados de validación (Fase 2)

Mismos laboratorios, tras `make lab-reset` (estado fresco). Cifras de
`uv run logicfuzz run` con todos los checks activos:

| Objetivo | Hallazgos totales | Nuevos en Fase 2 | Falsos positivos | Peticiones | Tiempo |
|----------|-------------------|------------------|------------------|------------|--------|
| VAmPI | 6 | 1 mass assignment (`POST /users/v1/register` con `admin:true`) | 0 | 93 | 4.8 s |
| crAPI | 8 | 1 valor fuera de rango (`POST /workshop/api/shop/orders`, cantidad negativa → crédito ↑) · 1 carrera (`apply_coupon`: 15-30 de 30 aplican el cupón, crédito ×N) | 0 | ~190 | 6.1 s |
| Juice Shop | 4 | 1 valor fuera de rango (`PUT /api/BasketItems/{id}`, cantidad negativa) · 1 salto de flujo (`POST /rest/basket/{id}/checkout`: pedido sin pago) | 0 | ~35 | ~2 s |

Los cuatro checks (`access`, `mass_assignment`, `values`, `flows`) están
probados de forma determinista en `tests/test_phase2.py` (detección y ausencia
de falsos positivos) y, además, forzados contra los laboratorios reales:

- **values**: dos labs con el fallo, ambos confirmados releyendo el valor
  guardado (no solo un 2xx):
  - **Juice Shop** acepta `quantity` negativa en `PUT /api/BasketItems/{id}`.
    Un `fixture` captura el id de una línea existente de la cesta (`(ProductId,
    BasketId)` es único, así que se reutiliza en vez de re-postear).
  - **crAPI** acepta cantidad negativa en `POST /workshop/api/shop/orders` y
    además **acredita al usuario** (el crédito sube). Se confirma releyendo
    `orders.0.quantity` (la lista va de más nuevo a más viejo). Es destructivo
    (crea pedidos e infla el crédito), pero reproducible en cada ejecución.
- **flows**: Juice Shop coloca el pedido sin pasar por el pago. La invariante
  `checkout-requires-payment` declara el flujo `registrar pago → checkout` con
  pasos `requests` (sin HAR): al saltarse el paso de pago, `POST
  /rest/basket/{id}/checkout` sigue devolviendo 200 y crea el pedido
  (`paymentId`/`addressId` nulos). Usa el usuario `bender` (el checkout vacía la
  cesta y así no interfiere con el check `values`, que prueba la de `jim`).
  Reproducido en dos ejecuciones seguidas, 0 falsos positivos.

## Decisiones (Fase 3)

- **IA siempre local y opcional**: `logicfuzz suggest` llama a Ollama (API
  compatible OpenAI en localhost:11434). Si no responde, el comando lo dice y
  sale con 0; ningún otro comando depende de ella. Ninguna API de pago.
- **La IA no aplica nada**: las sugerencias se validan contra el modelo
  `Invariant` (se descarta lo que no encaje) y se escriben a
  `invariants/suggested.yaml` con una cabecera de aviso. Una persona las mueve
  a mano a su fichero de invariantes.
- **No validable sin Ollama en esta máquina**: Ollama no está instalado aquí,
  así que la lógica (disponibilidad, parseo, validación, volcado) se prueba
  con el HTTP mockeado en `tests/test_phase3.py`. El camino "Ollama ausente"
  sí se probó de verdad (sale limpio).
- **SARIF 2.1.0**: un hallazgo de API no tiene fichero, así que la ubicación
  física es la URI del endpoint y se añade una lógica con método+ruta. Incluye
  `security-severity` para que GitHub lo ordene. Todo pasa por la redacción.
- **GitHub Action de ejemplo**: levanta VAmPI como service, ejecuta logicfuzz
  y sube el SARIF a code scanning. No falla el job por tener hallazgos (el
  gate es el SARIF).

## Cómo retomar

```
make install
make lab-up      # primera vez tarda: descarga imágenes
make lint test
```
