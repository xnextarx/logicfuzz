"""Salida JUnit XML: cada hallazgo es un ``testcase`` fallido.

La consumen GitLab CI, Jenkins, CircleCI o Azure Pipelines como informe de
pruebas (SARIF cubre GitHub code scanning). No incluye cabeceras, cuerpos ni
curl: solo texto ya redactado, igual que SARIF.
"""

from __future__ import annotations

from typing import Any
from xml.etree.ElementTree import Element, SubElement, tostring

from logicfuzz.safety.redact import redact_text


def to_junit(findings: list) -> str:
    n = str(len(findings))
    suites = Element("testsuites", name="logicfuzz", tests=n, failures=n)
    suite = SubElement(suites, "testsuite", name="logicfuzz", tests=n, failures=n)
    for f in findings:
        case = SubElement(
            suite,
            "testcase",
            name=f.endpoint,
            classname=f.invariant_id or f.kind,
        )
        evidence = redact_text(f.evidence)
        failure: Any = SubElement(
            case,
            "failure",
            type=f.kind,
            message=f"{f.title}. {evidence}",
        )
        failure.text = (
            f"{f.kind} [{f.severity}] en {f.endpoint}\n"
            f"invariante: {f.invariant_id}\n"
            f"propietario: {f.owner} · atacante: {f.attacker} · confianza: {f.confidence}\n"
            f"{evidence}"
        )
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + tostring(suites, encoding="unicode")
