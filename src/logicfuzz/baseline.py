"""Línea base de hallazgos conocidos, para detectar regresiones en CI.

Se guarda la huella (``fingerprint``) de cada hallazgo. En ejecuciones
posteriores, los hallazgos ya presentes en la línea base no cuentan para el
código de salida: solo los nuevos. Así un pipeline falla ante una regresión,
no ante deuda ya conocida.
"""

from __future__ import annotations

import json
from pathlib import Path

from logicfuzz.model import Finding


def load_baseline(path: Path) -> set[str]:
    data = json.loads(path.read_text())
    return set(data.get("fingerprints", []))


def save_baseline(path: Path, findings: list[Finding]) -> int:
    fingerprints = sorted({f.fingerprint for f in findings})
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"version": 1, "fingerprints": fingerprints}
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    return len(fingerprints)


def partition_new(findings: list[Finding], known: set[str]) -> tuple[list[Finding], list[Finding]]:
    """Separa los hallazgos en (nuevos, ya conocidos) según la línea base."""
    new = [f for f in findings if f.fingerprint not in known]
    seen = [f for f in findings if f.fingerprint in known]
    return new, seen


def summary_lines(findings: list[Finding], known: set[str] | None) -> list[str]:
    """Una línea por hallazgo; con línea base, marca si es NUEVO o conocido."""
    lines = []
    for f in findings:
        mark = ""
        if known is not None:
            mark = "NUEVO " if f.fingerprint not in known else "conocido "
        lines.append(f"  [{f.severity}] {mark}{f.kind} {f.endpoint}")
    return lines
