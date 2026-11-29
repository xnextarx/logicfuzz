"""Informe Markdown para pegar en un PR o issue.

Solo texto ya redactado: la evidencia pasa por ``redact_text`` y los pasos van
como curl con ``${LF_TOKEN_*}``, sin cabeceras ni cuerpos de respuesta.
"""

from __future__ import annotations

from logicfuzz.safety.redact import redact_text

from .curl import to_curl


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(findings: list) -> str:
    lines = ["# logicfuzz", ""]
    if not findings:
        return "\n".join([*lines, "Sin hallazgos."]) + "\n"
    lines += [
        "| # | Severidad | Endpoint | Invariante | Confianza |",
        "|---|-----------|----------|------------|-----------|",
    ]
    for i, f in enumerate(findings, 1):
        lines.append(
            f"| {i} | {f.severity} | `{_cell(f.endpoint)}` | "
            f"{_cell(f.invariant_id or f.kind)} | {f.confidence} |"
        )
    for i, f in enumerate(findings, 1):
        lines += ["", f"## {i}. {f.title}", ""]
        lines.append(f"- Tipo: {f.kind} · propietario: {f.owner} · atacante: {f.attacker}")
        lines += [f"- Evidencia: {redact_text(f.evidence)}", ""]
        for n, step in enumerate(f.steps, 1):
            lines += [f"{n}. {step.actor}", "", "   ```sh", f"   {to_curl(step.request)}", "   ```"]
    return "\n".join(lines) + "\n"
