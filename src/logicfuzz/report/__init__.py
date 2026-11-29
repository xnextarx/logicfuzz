"""Informes JSON y HTML. Todo lo que se escribe pasa antes por la redacción."""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path
from typing import Any

from jinja2 import Environment, PackageLoader, select_autoescape

from logicfuzz import __version__
from logicfuzz.model import Exchange, Finding, HttpRequest
from logicfuzz.safety.redact import redact_data, redact_headers, redact_text

from .curl import to_curl, token_vars

BODY_PREVIEW = 2000


def _body_preview(body: str) -> Any:
    try:
        data = json.loads(body)
    except ValueError:
        return redact_text(body[:BODY_PREVIEW])
    text = json.dumps(redact_data(data), ensure_ascii=False, indent=2)
    return text if len(text) <= BODY_PREVIEW else text[:BODY_PREVIEW] + "\n…"


def exchange_dict(ex: Exchange) -> dict[str, Any]:
    out: dict[str, Any] = {
        "actor": ex.actor,
        "request": {
            "method": ex.request.method,
            "url": redact_text(ex.request.url),
            "headers": redact_headers(ex.request.headers),
            "body": redact_text(ex.request.body) if ex.request.body else None,
        },
        "curl": to_curl(ex.request),
    }
    if ex.note:
        out["note"] = ex.note
    if ex.response is not None:
        out["response"] = {
            "status": ex.response.status,
            "elapsed_ms": ex.response.elapsed_ms,
            "body_preview": _body_preview(ex.response.body),
        }
    return out


def finding_dict(f: Finding) -> dict[str, Any]:
    steps = [exchange_dict(s) for s in f.steps]
    return {
        "kind": f.kind,
        "title": f.title,
        "severity": f.severity,
        "endpoint": f.endpoint,
        "invariant_id": f.invariant_id,
        "owner": f.owner,
        "attacker": f.attacker,
        "affected": f.affected,
        "evidence": redact_text(f.evidence),
        "confidence": f.confidence,
        "reproduced": f.reproduced,
        "token_vars": token_vars([s["curl"] for s in steps]),
        "steps": steps,
    }


def result_dict(result: Any) -> dict[str, Any]:
    meta = {k: v for k, v in dataclasses.asdict(result).items() if k != "findings"}
    return {
        "tool": "logicfuzz",
        "version": __version__,
        **meta,
        "summary": summarize(result.findings),
        "findings": [finding_dict(f) for f in result.findings],
    }


def summarize(findings: list[Finding]) -> dict[str, dict[str, int]]:
    by_kind: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for f in findings:
        by_kind[f.kind] = by_kind.get(f.kind, 0) + 1
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
    return {"by_kind": by_kind, "by_severity": by_severity}


def write_json(data: dict[str, Any], path: Path) -> Path:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2))
    return path


def confidence_factors(f: dict[str, Any]) -> list[str]:
    """Explica de dónde sale la confianza a partir de lo que ya guarda el hallazgo."""
    out = []
    runs = f.get("reproduced") or 0
    out.append(f"{runs} reproducciones confirmadas" if runs else "sin verificación por repetición")
    sim = re.search(r"(\d+)% de los datos", f.get("evidence") or "")
    if sim:
        out.append(f"similitud de la respuesta con la del propietario: {sim.group(1)}%")
    affected = f.get("affected") or []
    if len(affected) > 1:
        out.append(f"{len(affected)} actores lo consiguen")
    steps = f.get("steps") or []
    statuses = [s["response"]["status"] for s in steps if s.get("response")]
    if statuses:
        out.append("HTTP " + ", ".join(str(c) for c in statuses))
    return out


def write_html(data: dict[str, Any], path: Path) -> Path:
    env = Environment(
        loader=PackageLoader("logicfuzz.report", "templates"),
        autoescape=select_autoescape(["html", "j2"]),
    )
    path.write_text(env.get_template("report.html.j2").render(r=data, factors=confidence_factors))
    return path


def write_reports(result: Any, out_dir: Path, formats: tuple[str, ...] = ("json", "html")) -> list:
    out_dir.mkdir(parents=True, exist_ok=True)
    data = result_dict(result)
    written = []
    if "json" in formats:
        written.append(write_json(data, out_dir / "report.json"))
    if "html" in formats:
        written.append(write_html(data, out_dir / "report.html"))
    if "sarif" in formats:
        from .sarif import to_sarif

        written.append(write_json(to_sarif(result.findings), out_dir / "report.sarif"))
    if "junit" in formats:
        from .junit import to_junit

        written.append(_write_text(to_junit(result.findings), out_dir / "report.junit.xml"))
    if "md" in formats:
        from .markdown import to_markdown

        written.append(_write_text(to_markdown(result.findings), out_dir / "report.md"))
    return written


def _write_text(text: str, path: Path) -> Path:
    path.write_text(text)
    return path


def findings_from_report(data: dict[str, Any]) -> list[Finding]:
    """Reconstruye hallazgos desde un report.json.

    Las respuestas solo se guardan como vista previa, así que los pasos
    vuelven sin respuesta; basta para SARIF y para el resumen.
    """
    fields = Finding.model_fields
    out = []
    for raw in data["findings"]:
        steps = [
            Exchange(
                actor=s["actor"],
                request=HttpRequest(**s["request"]),
                note=s.get("note"),
            )
            for s in raw.get("steps", [])
        ]
        out.append(
            Finding(**{k: v for k, v in raw.items() if k in fields and k != "steps"}, steps=steps)
        )
    return out


def render_reports(data: dict[str, Any], out_dir: Path, formats: tuple[str, ...]) -> list:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    if "html" in formats:
        written.append(write_html(data, out_dir / "report.html"))
    if "sarif" in formats:
        from .sarif import to_sarif

        written.append(write_json(to_sarif(findings_from_report(data)), out_dir / "report.sarif"))
    if "junit" in formats:
        from .junit import to_junit

        written.append(
            _write_text(to_junit(findings_from_report(data)), out_dir / "report.junit.xml")
        )
    if "md" in formats:
        from .markdown import to_markdown

        written.append(_write_text(to_markdown(findings_from_report(data)), out_dir / "report.md"))
    return written
