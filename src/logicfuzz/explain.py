"""Explicación en claro de un hallazgo: qué regla se violó y por qué es fallo."""

from __future__ import annotations

from logicfuzz.model import Finding
from logicfuzz.safety.redact import redact_text

_WHY = {
    "BOLA": "un usuario accede a un objeto que pertenece a otro",
    "BFLA": "un usuario sin el rol necesario ejecuta una función privilegiada",
    "UNAUTHENTICATED_ACCESS": "se obtiene el recurso sin autenticarse",
    "FLOW_BYPASS": "se salta un paso obligatorio del flujo de negocio",
    "REPLAY": "una petición ya usada se acepta de nuevo",
    "RACE_CONDITION": "peticiones concurrentes rompen una regla que en serie se cumple",
    "VALUE_MANIPULATION": "el servidor acepta un valor que debería rechazar",
    "MASS_ASSIGNMENT": "el servidor acepta campos que el cliente no debería poder fijar",
}


def explain(f: Finding) -> str:
    lines = [
        f"{f.title} [{f.severity}]",
        f"  Regla violada: {f.invariant_id or 'sin invariante asociada'} ({f.kind})",
        f"  Endpoint: {f.endpoint}",
    ]
    if f.owner or f.attacker:
        lines.append(f"  Objeto de: {f.owner or '?'} · accede: {f.attacker or '?'}")
    if len(f.affected) > 1:
        lines.append(f"  Actores afectados: {', '.join(f.affected)}")
    lines.append(f"  Por qué es fallo: {_WHY[f.kind]}.")
    if f.evidence:
        lines.append(f"  Evidencia: {redact_text(f.evidence)}")
    lines.append(f"  Confianza: {f.confidence:.2f} ({f.reproduced} reproducciones)")
    for n, s in enumerate(f.steps, 1):
        status = s.response.status if s.response else "-"
        lines.append(f"  {n}. {s.actor}: {s.request.method} {s.request.url} -> {status}")
    return "\n".join(lines) + "\n"


def explain_all(findings: list[Finding], fingerprint: str | None = None) -> str:
    chosen = [f for f in findings if fingerprint is None or f.fingerprint == fingerprint]
    if not chosen:
        return "Sin hallazgos que coincidan.\n"
    return "\n".join(explain(f) for f in chosen)
