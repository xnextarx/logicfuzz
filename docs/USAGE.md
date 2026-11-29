# Uso

## Instalación

```bash
make install        # uv sync
```

Necesitas Python 3.12, [uv](https://docs.astral.sh/uv/) y, para los
laboratorios, Docker con el plugin compose.

## Levantar los laboratorios

```bash
make lab-up         # descarga imágenes y arranca crAPI, Juice Shop y VAmPI
make lab-status
make lab-reset      # borra volúmenes y vuelve a arrancar (estado limpio)
make lab-down
```

- crAPI: http://localhost:8888
- Juice Shop: http://localhost:3000
- VAmPI: http://localhost:5002

## Una ejecución

```bash
uv run logicfuzz run --config examples/vampi/config.yaml --out reports/vampi
```

Código de salida: `0` sin hallazgos, `1` con hallazgos (útil en CI), `2` si
la política de seguridad bloquea la ejecución.

Flags útiles:

- `--read-only`: no envía peticiones mutantes ni ejecuta carreras/flujos.
- `--max-rate N`: tope global de peticiones por segundo (además del de cada
  objetivo).
- `--i-have-authorization`: necesario si el objetivo parece producción.
- `--format json,html,sarif,junit,md`: formatos del informe. `sarif` para GitHub
  code scanning; `junit` (`report.junit.xml`) para pipelines que leen informes
  de pruebas (GitLab CI, Jenkins, CircleCI, Azure): cada hallazgo es un
  `testcase` fallido; `md` (`report.md`) es una tabla más la reproducción en
  curl, para pegar en un PR o issue. Ninguno incluye cabeceras, cuerpos ni curl.
- `--fail-on`: nivel que hace salir con código 1, para usar como gate en CI.
  `any` (por defecto) falla con cualquier hallazgo; `high` solo con `high` o
  `critical`; `none` nunca falla (deja el gate al SARIF). Niveles: `any`,
  `low`, `medium`, `high`, `critical`, `none`.
- `--baseline FICHERO`: línea base de hallazgos conocidos. Solo los hallazgos
  **nuevos** (respecto a la línea base) cuentan para el gate, así el pipeline
  falla ante una regresión y no ante deuda ya conocida. El informe sigue
  incluyendo todos.
- `--write-baseline`: escribe los hallazgos de esta ejecución en `--baseline`
  y sale sin fallar. Úsalo una vez para fijar la línea base; luego ejecuta con
  `--baseline` a secas en cada build.

  ```bash
  # fijar la línea base una vez
  logicfuzz run -c examples/vampi/config.yaml --baseline baseline.json --write-baseline
  # en CI: falla solo si aparece algo nuevo
  logicfuzz run -c examples/vampi/config.yaml --baseline baseline.json --fail-on any
  ```

`uv run logicfuzz targets` muestra la lista blanca y marca lo que parece
producción.

## Configurar un objetivo

### 1. Lista blanca (`targets.yaml`)

```yaml
targets:
  - name: vampi
    base_url: http://localhost:5002
    environment: lab          # lab | staging | production
    rate_limit: 20            # peticiones/segundo (súbelo para probar carreras)
```

Si el host no está aquí, logicfuzz no envía nada.

### 2. Usuarios y objetos (`config.yaml`)

```yaml
target: vampi
openapi: openapi.json
invariants: ../../invariants/vampi.yaml

users:
  - name: alice
    role: user
    login:
      path: /users/v1/login
      json: {username: alice_lf, password: "${VAMPI_ALICE_PASSWORD:-Lf-alice-1}"}
      token_path: auth_token    # dónde está el token en la respuesta
    objects:                    # qué objetos son suyos (para BOLA)
      username: alice_lf
      book_title: lf-alice-book
```

- `scheme`: `bearer` (defecto), `header:X-Api-Key` o `cookie:nombre`.
- `token:` fijo en vez de `login:` si ya tienes el token.
- `objects`: valores literales o leídos de una respuesta propia:
  `{from: "GET /me", path: "data.id"}`. Si un mismo nombre de parámetro
  significa cosas distintas en dos endpoints (p. ej. `{id}` es la cesta en
  `/rest/basket/{id}` pero la línea en `/api/BasketItems/{id}`), acota el objeto
  a una operación con la clave `"param@METODO /ruta"`:

  ```yaml
  objects:
    id: "2"                                    # por defecto para {id}
    "id@GET /api/BasketItems/{id}":            # solo para esa operación
      {from: "GET /rest/basket/2", path: data.Products.0.BasketItem.id}
  ```

  Cuando algún usuario acota un parámetro para una operación, el valor pelado
  deja de aplicarse ahí, así ningún otro usuario entra con un id que no es suyo.
- `setup:` (nivel raíz) se ejecuta una vez antes de todo (p. ej.
  `GET /createdb` resetea VAmPI). `fixtures:` por usuario se ejecutan tras su
  login (crear los objetos que luego se prueban). Un fixture puede capturar
  campos de su respuesta con `capture: {basket: data.id}` y los siguientes los
  usan como `{{basket}}`. Una invariante `field_range` puede llevar `request:`
  (con esas variables) y `actor:` en vez de depender del HAR.

### 3. Invariantes (`invariants/*.yaml`)

```yaml
invariants:
  - id: book-secret-owner-only
    rule: owner_only
    endpoints: ["GET /books/v1/{book_title}"]
    severity: high
```

Reglas disponibles:

| Regla | Qué comprueba | Campos extra |
|-------|---------------|--------------|
| `owner_only` | Solo el propietario accede al objeto (BOLA/IDOR) | `roles` exentos |
| `role_required` | Solo ciertos roles invocan el endpoint (BFLA) | `roles` |
| `auth_required` | Sin credenciales debe fallar | — |
| `readonly_fields` | El cliente no puede fijar estos campos (mass assignment) | `fields`, `probe`, `verify_login` (con `id_from` opcional) |
| `field_range` | Un campo debe estar en `[min, max]` | `field`, `min`, `max`, `check`, `check_field` |
| `single_use` | La acción no debe aplicarse dos veces (carrera) | `probe`, `success_marker`, `check`, `check_field` |
| `state_transition` | Solo valen las transiciones declaradas entre estados | `initial`, `transitions` (`name`, `from`, `to`, `request`), `setup` |
| `flow_order` | Los pasos deben ir en orden, sin saltos | `steps` (≥2), `requests` (opcional) |

`endpoints` admite comodines (`GET /admin/*`) y `*` para cualquier método.

Para `readonly_fields`, `verify_login` confirma el efecto iniciando sesión como
la entidad recién creada y releyendo un campo (no se fía del eco del alta). Si
el recurso solo se relee por su id (p. ej. `GET /api/Users/{{id}}`), añade
`id_from` con la ruta del id en la respuesta del alta; se sustituye en `{{id}}`
del `check`:

```yaml
- id: register-not-admin
  rule: readonly_fields
  endpoints: ["POST /api/Users"]
  fields: [role]
  probe: {email: "lf_{{uid}}@lab.test", password: "Lf-{{uid}}-1"}
  verify_login:
    login: {path: /rest/user/login, json: {email: "lf_{{uid}}@lab.test", password: "Lf-{{uid}}-1"}, token_path: authentication.token}
    check: "GET /api/Users/{{id}}"
    field: data.role
    id_from: data.id
```

## Checks (`checks:` en la config)

Por defecto solo `access`. Activa los demás según lo que quieras probar:

```yaml
checks: [access, mass_assignment, values, race, flows]
race_concurrency: 25
```

- `access`: BOLA/BFLA/acceso sin auth, repitiendo cada acción con otros roles.
- `mass_assignment`: inyecta campos de solo lectura y confirma el efecto.
- `values`: envía valores fuera de rango y comprueba si el servidor los acepta.
- `race`: ráfaga concurrente sobre acciones de un solo uso. **Modifica
  estado**; sube `rate_limit` del objetivo para que la ventana sea estrecha.
- `flows`: prueba a saltar y reordenar pasos. Dos formas de dar los pasos:
  - **Grabados**: se toman del HAR por cada endpoint de `steps`. Como el estado
    no se regenera, necesita un `setup` que lo resetee entre intentos.
  - **Declarados** (`requests`): un paso por petición, encadenando
    `{{variables}}` capturadas de la respuesta de un paso anterior (igual que
    los fixtures). Cada intento crea su propio recurso, así que no necesita
    reset. Útil cuando el flujo depende de un id nuevo en cada ejecución:

    ```yaml
    - id: order-pay-ship
      rule: flow_order
      endpoints: ["POST /orders/{id}/ship"]
      steps: ["POST /orders", "POST /orders/{id}/pay", "POST /orders/{id}/ship"]
      requests:
        - { method: POST, path: /orders, json: {}, capture: { oid: id } }
        - { method: POST, path: "/orders/{{oid}}/pay" }
        - { method: POST, path: "/orders/{{oid}}/ship" }
    ```

    Si un paso referencia una variable que no se capturó (porque su paso se
    saltó o se movió detrás), la petición no se construye y ese intento se
    descarta: eso es el orden que el servidor sí exige, no un fallo.

## Tráfico grabado (HAR)

```yaml
har:
  path: alice-session.har
  user: alice           # quién grabó el tráfico (propietario de esas acciones)
```

Exporta el HAR desde el navegador (DevTools → Network → Save all as HAR),
Burp, ZAP o mitmproxy. logicfuzz descarta estáticos y cabeceras de auth; las
credenciales se ponen al reproducir, nunca se reutilizan las grabadas.

## Reproducir un hallazgo

El informe trae cada paso como comando `curl` con el token en una variable.
Para reproducir:

```bash
export LF_TOKEN_BOB="...el token de bob..."
# pega el curl del informe
```

## Sugerir invariantes con IA local (opcional)

Si tienes [Ollama](https://ollama.com) corriendo, logicfuzz puede proponer
invariantes leyendo el OpenAPI. Es **opcional** (si Ollama no está, el resto
funciona igual) y **nunca aplica nada solo**: escribe las sugerencias a un
fichero para que las revises.

```bash
ollama serve &            # en otra terminal
ollama pull llama3.1
uv run logicfuzz suggest --openapi examples/vampi/openapi.json \
    --out invariants/suggested.yaml
```

Revisa `invariants/suggested.yaml` y mueve las correctas a tu fichero de
invariantes. Una invariante mal propuesta genera ruido; la aprobación humana
es parte del flujo, no un trámite.

## Integración continua (SARIF)

`--format sarif` genera `report.sarif`, que GitHub code scanning y otras
herramientas entienden. Hay un workflow de ejemplo en
`.github/workflows/logicfuzz.yml` que levanta VAmPI, lo prueba y sube el SARIF.

El workflow usa la línea base commiteada `ci/baseline-vampi.json` con
`--baseline ci/baseline-vampi.json --fail-on any`: el job falla solo ante
hallazgos nuevos (regresiones) y el SARIF se sube igualmente (`if: always()`).
Para aceptar un cambio, regenera la línea base:

```bash
uv run logicfuzz run -c examples/vampi/config.yaml \
  --baseline ci/baseline-vampi.json --write-baseline
```

## Comparar informes

`logicfuzz diff base.json nuevo.json [--format md]` lista los hallazgos nuevos,
resueltos y los cambios de confianza entre dos `report.json` (por huella).
Complementa a `--baseline`, que decide pasa/falla.

## Explicar hallazgos

`logicfuzz explain report.json [--id KIND|ENDPOINT|INVARIANTE]` describe cada
hallazgo: regla violada, objeto y atacante, evidencia redactada y pasos.

## Replay de un hallazgo

`logicfuzz replay report.json [--id KIND|ENDPOINT|INVARIANTE] [--read-only]`
reenvía los pasos guardados y compara los estados HTTP con los registrados:
`reproduce` (sigue vivo, salida 1), `no reproduce` o `no reconstruible`.
El informe está redactado, así que los tokens se toman de las variables
`LF_TOKEN_<USUARIO>` (las mismas que usa el curl del informe). Si un paso
tiene secretos redactados en el cuerpo o en otra cabecera, no se envía nada.
Las carreras se reejecutan en secuencia, no en paralelo.
