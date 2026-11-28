"""Salida SARIF 2.1.0 para integrarse con GitHub code scanning y similares.

Un hallazgo de API no tiene fichero ni línea, así que la ubicación física es
el endpoint (URI) y añadimos una ubicación lógica con el método y la ruta.
"""

from __future__ import annotations

from typing import Any

from logicfuzz import __version__
from logicfuzz.safety.redact import redact_text

SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_SECURITY_SEVERITY = {"critical": "9.3", "high": "7.5", "medium": "5.0", "low": "3.0"}


def _rules(findings: list) -> list[dict[str, Any]]:
    rules: dict[str, dict] = {}
    for f in findings:
        rule_id = f.invariant_id or f.kind
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f.kind,
                "shortDescription": {"text": f.title},
                "defaultConfiguration": {"level": _LEVEL[f.severity]},
                "properties": {
                    "security-severity": _SECURITY_SEVERITY[f.severity],
                    "tags": ["security", "api", f.kind.lower()],
                },
            }
    return list(rules.values())


def _result(f) -> dict[str, Any]:
    _, _, path = f.endpoint.partition(" ")
    url = redact_text(f.steps[-1].request.url) if f.steps else path
    return {
        "ruleId": f.invariant_id or f.kind,
        "level": _LEVEL[f.severity],
        "message": {"text": f"{f.title}. {redact_text(f.evidence)}"},
        "locations": [
            {
                "physicalLocation": {"artifactLocation": {"uri": url}},
                "logicalLocations": [
                    {"fullyQualifiedName": f.endpoint, "kind": "function", "name": path}
                ],
            }
        ],
        "properties": {
            "kind": f.kind,
            "owner": f.owner,
            "attacker": f.attacker,
            "confidence": f.confidence,
        },
    }


def to_sarif(findings: list) -> dict[str, Any]:
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "logicfuzz",
                        "version": __version__,
                        "informationUri": "https://github.com/xnextarx/bussiness_logic_pentesting",
                        "rules": _rules(findings),
                    }
                },
                "results": [_result(f) for f in findings],
            }
        ],
    }
