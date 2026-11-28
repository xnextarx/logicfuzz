# logicfuzz

Property-based testing para lógica de negocio de APIs. Herramienta de
seguridad defensiva para probar APIs **propias o con autorización
explícita** (p. ej. laboratorios OWASP crAPI, Juice Shop, VAmPI).

## Alcance y seguridad (no negociable)
- Solo actúa contra hosts de una lista blanca (`targets.yaml`). Si el host
  no está, se niega a enviar nada.
- Pensada para staging/laboratorios, no para producción. Si detecta señales
  de producción (dominio, cabeceras), avisa y exige `--i-have-authorization`.
- Rate limit configurable y un modo `--read-only` que no envía peticiones
  mutantes (POST/PUT/PATCH/DELETE).
- Nunca guardar secretos reales en el repo ni en los informes; redactar
  tokens y cookies en la salida.

## Qué hace
Le das un OpenAPI, tráfico grabado (HAR) y 2-3 usuarios con roles distintos,
más unas invariantes de negocio en YAML. Intenta violarlas y reporta cada
fallo con la secuencia exacta de peticiones que lo reproduce.

## Stack
- Python 3.12, gestión con `uv`.
- httpx (async), Pydantic v2, Hypothesis (property-based), Typer (CLI),
  SQLite (stdlib), Jinja2 (informes). Parseo HAR propio.
- IA opcional y SIEMPRE local vía Ollama (API compatible OpenAI en
  http://localhost:11434). Nunca APIs de pago. Si Ollama no está, la
  función de IA se desactiva y el resto funciona igual.
- Todo debe correr offline y sin coste.

## Estructura
- `src/logicfuzz/{ingest,model,invariants,engine,report,safety}/`
- `cmd` → CLI en `src/logicfuzz/cli.py`
- `tests/`, `targets.yaml`, `invariants/`, `docs/`

## Convenciones de código (importante)
- Código simple y legible, sin sobreingeniería. Pocos prints; usar logging.
- Funciones pequeñas y testeables. Detectores y checks como funciones puras
  cuando se pueda.
- Que no parezca generado por IA: nada de comentarios obvios ni abstracciones
  de más. Comentar solo lo que no es evidente.
- Markdown para explicar decisiones en docs/, no en comentarios largos.
- Cada módulo con sus tests. No marcar algo como hecho si los tests fallan.

## Validación
- Objetivos de prueba en Docker: crAPI, Juice Shop, VAmPI.
- Un hallazgo solo cuenta si se reproduce. Medir y publicar la tasa de
  falsos positivos.
- `make test`, `make lint` (ruff) y `make run-demo` deben pasar.

## Flujo de trabajo con Claude Code
- Avanzar por fases (ver HANDOFF.md). No empezar una fase sin la anterior
  verde y con tests.
- Al terminar cada fase, actualizar HANDOFF.md con el estado real.
- No cambiar decisiones de diseño sin consultar.
