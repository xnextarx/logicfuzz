# Modelo de amenazas

logicfuzz envía tráfico deliberadamente anómalo contra una API: peticiones
con credenciales cruzadas, valores fuera de rango, ráfagas concurrentes y
flujos desordenados. Una herramienta así puede hacer daño si apunta al sitio
equivocado o filtra secretos. Este documento explica contra qué protege el
diseño y qué queda fuera de alcance.

## Para qué es (y para qué no)

**Uso previsto:** probar APIs propias o de terceros con autorización escrita,
sobre entornos de staging o laboratorio. El caso de referencia son los
laboratorios OWASP (crAPI, VAmPI, Juice Shop) en Docker local.

**Fuera de alcance:** usarlo contra sistemas sin permiso. La herramienta no
intenta evadir defensas, no explota las vulnerabilidades más allá de
demostrar la violación de una invariante, y no está pensada para producción.

## Activos a proteger

1. **Sistemas de terceros no autorizados.** El mayor riesgo es apuntar sin
   querer a un host que no se debe tocar.
2. **Credenciales y tokens** de los usuarios de prueba: no deben acabar en el
   repositorio, en los logs ni en los informes.
3. **El propio entorno de pruebas:** las pruebas mutantes y las carreras
   cambian estado; hay que poder acotarlas.

## Amenazas y mitigaciones

| Amenaza | Mitigación | Dónde |
|---------|-----------|-------|
| Enviar tráfico a un host no autorizado | Lista blanca por host+puerto exactos en `targets.yaml`; la petición se rechaza antes de abrir el socket | `safety/guard.py`, `safety/targets.py` |
| Saltarse la lista con una redirección | El control está en el transporte de httpx, no en el cliente; cubre también las redirecciones | `safety/guard.py` |
| Confundir producción con staging | Señales por dominio, por `environment: production` y por cabeceras de la respuesta (CDN, `X-Environment`); exige `--i-have-authorization` | `safety/production.py` |
| Cambiar datos sin querer | Modo `--read-only` que bloquea POST/PUT/PATCH/DELETE; las pruebas de carrera y flujo no se ejecutan en read-only | `safety/guard.py`, `engine/runner.py` |
| Saturar el objetivo | Rate limit por objetivo en `targets.yaml` y tope global `--max-rate` | `safety/ratelimit.py` |
| Filtrar secretos en salida | Redacción de cabeceras sensibles, claves JSON sensibles, JWT y `password=`; los tokens se sustituyen por `${LF_TOKEN_...}` en las peticiones grabadas | `safety/redact.py`, `report/curl.py` |
| Secretos en el repositorio | Contraseñas vía variables de entorno (`${VAR:-defecto}`); `.gitignore` excluye `.env`, `users.local.yaml` y las claves de crAPI | `ingest/users.py`, `.gitignore` |

## Supuestos y límites conocidos

- La detección de producción es heurística: puede fallar en ambos sentidos.
  La lista blanca es la barrera dura; las heurísticas solo reducen el error
  humano.
- La lista blanca compara host y puerto literales; no resuelve DNS. Por eso
  `localhost` y `127.0.0.1` son entradas distintas.
- La redacción cubre los patrones habituales de secreto, pero un valor
  sensible con un nombre inesperado puede escaparse. Revisa los informes
  antes de compartirlos.
- Las pruebas de carrera y mass assignment **modifican estado** en el
  objetivo. Úsalas solo donde puedas restaurar el entorno (`make lab-reset`).
- logicfuzz confía en quien edita `targets.yaml` e `invariants/`: son la
  parte de la configuración que concede permiso para actuar.
