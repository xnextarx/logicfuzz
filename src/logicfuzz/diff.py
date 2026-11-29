"""Comparación de dos informes por huella de hallazgo."""

from __future__ import annotations

from dataclasses import dataclass, field

from logicfuzz.model import Finding


@dataclass
class ReportDiff:
    new: list[Finding] = field(default_factory=list)
    resolved: list[Finding] = field(default_factory=list)
    # (hallazgo nuevo, confianza anterior)
    confidence_changed: list[tuple[Finding, float]] = field(default_factory=list)


def diff_findings(base: list[Finding], current: list[Finding]) -> ReportDiff:
    before = {f.fingerprint: f for f in base}
    after = {f.fingerprint: f for f in current}
    out = ReportDiff()
    out.new = [f for k, f in after.items() if k not in before]
    out.resolved = [f for k, f in before.items() if k not in after]
    for k, f in after.items():
        if k in before and abs(f.confidence - before[k].confidence) >= 0.01:
            out.confidence_changed.append((f, before[k].confidence))
    return out


def _line(f: Finding) -> str:
    return f"[{f.severity}] {f.kind} {f.endpoint} ({f.invariant_id})"


def render_diff(d: ReportDiff, fmt: str = "text") -> str:
    md = fmt == "md"
    bullet = "- " if md else "  "
    sections = [
        ("NUEVOS", [_line(f) for f in d.new]),
        ("RESUELTOS", [_line(f) for f in d.resolved]),
        (
            "CONFIANZA",
            [f"{_line(f)}: {old:.2f} -> {f.confidence:.2f}" for f, old in d.confidence_changed],
        ),
    ]
    lines = []
    for title, items in sections:
        lines.append(f"## {title} ({len(items)})" if md else f"{title} ({len(items)})")
        lines += [bullet + i for i in items]
        if md:
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"
