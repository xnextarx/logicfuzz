# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/).
Las versiones 0.1.0–0.3.0 se etiquetaron por fase de desarrollo; aún no hay
publicación en PyPI.

## [Sin publicar]

### Añadido
- El informe HTML explica la confianza de cada hallazgo (reproducciones,
  similitud, actores afectados, códigos HTTP). Solo presentación.
- `logicfuzz replay <report.json> [--id HUELLA]`: reejecuta los pasos de un
  hallazgo contra el lab vivo y dice si sigue reproduciéndose (sale con 1 si
  alguno sí). Pasa por la lista blanca, `--read-only` y el rate limit. Los
  tokens salen de `LF_TOKEN_<USUARIO>`; un paso con valores redactados no se
  reenvía y se marca «no reconstruible».
- Regla `state_transition`: se declaran `initial`, `setup` y `transitions`
  (`from`/`to`/`request`); prueba cada transición no declarada desde cada
  estado alcanzable (p. ej. pagar dos veces) y reporta `FLOW_BYPASS`.
- Invariante validada en crAPI: `order-status-machine` (el estado de un pedido
  no se valida como máquina; `PUT /workshop/api/shop/orders/{order_id}` acepta
  saltarse `return pending` o des-devolver un pedido ya `returned`). Reproducida
  y sin falsos positivos (un `status` inventado sí da 400).
- `logicfuzz explain <report.json> [--id HUELLA]`: explica en claro la regla
  violada, los actores implicados y por qué cuenta como fallo. Sin red ni secretos.
- Informe Markdown (`--format md` → `report.md`): tabla de hallazgos y
  reproducción en curl con `${LF_TOKEN_*}`, para PR/issue. Sin secretos.
- `logicfuzz diff <base.json> <nuevo.json> [--format text|md]`: lista hallazgos
  nuevos, resueltos y cambios de confianza por huella. Sin red ni secretos.
- Salida JUnit XML (`--format junit` → `report.junit.xml`): cada hallazgo es un
  `testcase` fallido, para pipelines que leen informes de pruebas (GitLab CI,
  Jenkins, CircleCI, Azure). Sin cabeceras, cuerpos ni curl.
- Invariante validada en Juice Shop: `basket-item-owner-only` (BOLA en
  `GET /api/BasketItems/{id}`: un usuario lee la línea de cesta de otro),
  reproducida y sin falsos positivos.
- Objetos de usuario acotables por operación (`"param@METODO /ruta"`), para
  cuando un mismo parámetro significa cosas distintas en dos endpoints.
- Invariante validada en Juice Shop: `register-not-admin` (alta con `role: admin`,
  escalada por mass assignment), reproducida y sin falsos positivos.
- `readonly_fields`: `verify_login` admite `id_from` para releer el recurso creado
  por su id (`check: "GET /api/Users/{{id}}"`).
- Resumen de consola con marca NUEVO/conocido por hallazgo al usar `--baseline`.
- Errores claros al cargar invariantes inválidas (nombran el id; salida con código 2).
- Subcomando `logicfuzz render report.json`: regenera HTML y SARIF desde un informe guardado, sin tocar el objetivo.
- `--baseline` / `--write-baseline` en la CLI: línea base de hallazgos conocidos;
  solo los nuevos cuentan para el código de salida (detección de regresiones en CI).
- `--fail-on` en la CLI: código de salida distinto de cero según severidad (gate en CI).
- Fixtures con captura de variables y petición declarada para `field_range`.
- Flujos declarados (`flow_order`) con pasos que encadenan variables capturadas.
- Query params propios en las acciones del motor.
- Invariantes validadas en laboratorio, reproducidas y sin falsos positivos:
  Juice Shop (`basket-quantity-positive`, `checkout-requires-payment`),
  crAPI (BOLA en `mechanic_report`, `order-quantity-positive`).
- Resumen por severidad e índice de hallazgos en el informe HTML.
- Ingesta OpenAPI: `allOf`/`oneOf` aplanados, parámetros a nivel de path.
- Ingesta HAR: contenido base64 y `postData.params` (Burp/ZAP).
- LICENSE Apache-2.0 y workflow de CI (lint y tests unitarios).

## [0.3.0]

### Añadido
- Salida SARIF, sugerencia de invariantes con Ollama (opcional, local) y GitHub Action.

## [0.2.0]

### Añadido
- Invariantes de valores, mass assignment, carreras y flujos.

## [0.1.0]

### Añadido
- Núcleo: capa de seguridad (lista blanca, rate limit, `--read-only`, redacción de secretos),
  ingesta OpenAPI/HAR, invariantes de control de acceso e informes.
