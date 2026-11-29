from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

import typer
import yaml
from pydantic import ValidationError

from .ai import ollama
from .baseline import load_baseline, partition_new, save_baseline, summary_lines
from .config import load_config
from .engine import runner
from .ingest.openapi import load_spec
from .invariants import InvariantError
from .report import render_reports, write_reports
from .safety import SafetyError, SafetyPolicy, load_targets, make_client
from .safety.guard import production_reasons
from .safety.redact import install_log_redaction

app = typer.Typer(no_args_is_help=True, add_completion=False)
log = logging.getLogger("logicfuzz")


@app.callback()
def main(verbose: bool = typer.Option(False, "-v", "--verbose")) -> None:
    """logicfuzz: pruebas de lógica de negocio para APIs autorizadas."""
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )
    logging.getLogger("httpx").setLevel(logging.DEBUG if verbose else logging.WARNING)
    install_log_redaction()


def _short(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        return "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors())
    return " ".join(str(exc).split())


@app.command()
def targets(path: Path = typer.Option(Path("targets.yaml"), "--targets")) -> None:
    """Muestra la lista blanca y si algún objetivo parece producción."""
    for t in load_targets(path).targets:
        reasons = production_reasons(t)
        flag = f"  [requiere --i-have-authorization: {'; '.join(reasons)}]" if reasons else ""
        typer.echo(f"{t.name:<12} {t.base_url:<32} {t.environment:<10} {t.rate_limit} req/s{flag}")


@app.command()
def run(
    config: Path = typer.Option(..., "--config", "-c", exists=True, dir_okay=False),
    targets_file: Path = typer.Option(Path("targets.yaml"), "--targets", exists=True),
    out: Path = typer.Option(Path("reports/latest"), "--out", "-o"),
    read_only: bool = typer.Option(False, "--read-only", help="No enviar POST/PUT/PATCH/DELETE"),
    authorized: bool = typer.Option(
        False, "--i-have-authorization", help="Necesario si el objetivo parece producción"
    ),
    max_rate: float | None = typer.Option(None, "--max-rate", help="Tope global de req/s"),
    formats: str = typer.Option("json,html", "--format", help="json,html,sarif,junit,md"),
    fail_on: str = typer.Option(
        "any", "--fail-on", help="Nivel que hace fallar: any|low|medium|high|critical|none"
    ),
    baseline: Path = typer.Option(
        None, "--baseline", help="Hallazgos conocidos; solo los nuevos cuentan para el gate"
    ),
    write_baseline: bool = typer.Option(
        False, "--write-baseline", help="Escribe los hallazgos actuales a --baseline y sale"
    ),
) -> None:
    """Ejecuta las comprobaciones configuradas contra un objetivo de la lista blanca."""
    if fail_on not in runner.FAIL_LEVELS:
        raise typer.BadParameter(f"--fail-on debe ser uno de {', '.join(runner.FAIL_LEVELS)}")
    if write_baseline and baseline is None:
        raise typer.BadParameter("--write-baseline necesita --baseline")
    try:
        cfg = load_config(config)
    except (yaml.YAMLError, ValidationError, ValueError, KeyError, OSError) as exc:
        log.error("configuración inválida en %s: %s", config, _short(exc))
        raise typer.Exit(2) from exc
    try:
        result = asyncio.run(
            runner.run(
                cfg,
                load_targets(targets_file),
                read_only=read_only,
                authorized=authorized,
                max_rate=max_rate,
            )
        )
    except (SafetyError, InvariantError, KeyError) as exc:
        log.error("%s", exc)
        raise typer.Exit(2) from exc
    written = write_reports(result, out, tuple(formats.split(",")))
    typer.echo(
        f"{len(result.findings)} hallazgos verificados · {result.requests_sent} peticiones · "
        f"{result.duration_s} s"
    )
    for path in written:
        typer.echo(f"  {path}")

    if write_baseline:
        n = save_baseline(baseline, result.findings)
        typer.echo(f"  línea base escrita en {baseline} ({n} hallazgos)")
        return

    gated = result.findings
    known = None
    if baseline is not None:
        known = load_baseline(baseline) if baseline.exists() else set()
    for line in summary_lines(result.findings, known):
        typer.echo(line)
    if known is not None:
        gated, seen = partition_new(result.findings, known)
        typer.echo(f"{len(gated)} nuevos · {len(seen)} ya en la línea base")
    if runner.meets_gate(gated, fail_on):
        raise typer.Exit(1)


@app.command()
def render(
    report: Path = typer.Argument(..., exists=True, dir_okay=False),
    formats: str = typer.Option("html,sarif", "--format", help="html,sarif,junit,md"),
    out: Path = typer.Option(Path("reports/render"), "--out", "-o"),
) -> None:
    """Regenera informes desde un report.json guardado, sin tocar el objetivo."""
    from .report import findings_from_report

    try:
        data = json.loads(report.read_text())
        findings_from_report(data)
    except (ValueError, KeyError, TypeError, ValidationError) as exc:
        log.error("report.json inválido en %s: %s", report, _short(exc))
        raise typer.Exit(2) from exc
    for path in render_reports(data, out, tuple(formats.split(","))):
        typer.echo(f"  {path}")


@app.command()
def diff(
    base: Path = typer.Argument(..., exists=True, dir_okay=False),
    new: Path = typer.Argument(..., exists=True, dir_okay=False),
    fmt: str = typer.Option("text", "--format", help="text|md"),
) -> None:
    """Compara dos report.json: hallazgos nuevos, resueltos y cambios de confianza."""
    from .diff import diff_findings, render_diff
    from .report import findings_from_report

    try:
        old, cur = (findings_from_report(json.loads(p.read_text())) for p in (base, new))
    except (ValueError, KeyError, TypeError, ValidationError) as exc:
        log.error("report.json inválido: %s", _short(exc))
        raise typer.Exit(2) from exc
    typer.echo(render_diff(diff_findings(old, cur), fmt), nl=False)


@app.command()
def explain(
    report: Path = typer.Argument(..., exists=True, dir_okay=False),
    id: str = typer.Option(None, "--id", help="huella KIND|ENDPOINT|INVARIANTE"),
) -> None:
    """Explica en claro cada hallazgo de un report.json."""
    from .explain import explain_all
    from .report import findings_from_report

    try:
        found = findings_from_report(json.loads(report.read_text()))
    except (ValueError, KeyError, TypeError, ValidationError) as exc:
        log.error("report.json inválido: %s", _short(exc))
        raise typer.Exit(2) from exc
    typer.echo(explain_all(found, id), nl=False)


@app.command()
def suggest(
    openapi: Path = typer.Option(..., "--openapi", exists=True, dir_okay=False),
    out: Path = typer.Option(Path("invariants/suggested.yaml"), "--out", "-o"),
    model: str = typer.Option(ollama.DEFAULT_MODEL, "--model"),
    base_url: str = typer.Option(ollama.DEFAULT_BASE, "--ollama"),
) -> None:
    """Sugiere invariantes leyendo el OpenAPI con un modelo local (Ollama).

    Opcional: si Ollama no está, no hace nada. Las sugerencias se escriben para
    revisión humana; nunca se aplican solas.
    """
    if not ollama.available(base_url):
        typer.echo(
            f"Ollama no responde en {base_url}. Esta función es opcional; "
            "arranca Ollama (ollama serve) para usarla."
        )
        raise typer.Exit(0)
    spec = load_spec(openapi)
    found = ollama.suggest_invariants(spec, model=model, base_url=base_url)
    if not found:
        typer.echo("El modelo no propuso invariantes válidas.")
        raise typer.Exit(0)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(ollama.dump_for_review(found, model))
    typer.echo(f"{len(found)} invariantes sugeridas (sin aplicar) en {out}")
    typer.echo("Revísalas y mueve las correctas a tu fichero de invariantes.")


@app.command()
def replay(
    report: Path = typer.Argument(..., exists=True, dir_okay=False),
    targets_file: Path = typer.Option(Path("targets.yaml"), "--targets", exists=True),
    id: str = typer.Option(None, "--id", help="huella KIND|ENDPOINT|INVARIANTE"),
    read_only: bool = typer.Option(False, "--read-only", help="No enviar POST/PUT/PATCH/DELETE"),
    authorized: bool = typer.Option(False, "--i-have-authorization"),
    max_rate: float | None = typer.Option(None, "--max-rate", help="Tope global de req/s"),
) -> None:
    """Reejecuta los pasos de cada hallazgo y dice si sigue reproduciéndose."""
    from .replay import replay_finding
    from .report import findings_from_report

    try:
        data = json.loads(report.read_text())
        found = findings_from_report(data)
    except (ValueError, KeyError, TypeError, ValidationError) as exc:
        log.error("report.json inválido: %s", _short(exc))
        raise typer.Exit(2) from exc
    raws = [r for r, f in zip(data["findings"], found, strict=True) if id in (None, f.fingerprint)]
    policy = SafetyPolicy(
        load_targets(targets_file), read_only=read_only, authorized=authorized, max_rate=max_rate
    )

    async def go() -> list:
        async with make_client(policy) as client:
            return [await replay_finding(r, client) for r in raws]

    try:
        outcomes = asyncio.run(go())
    except SafetyError as exc:
        log.error("%s", exc)
        raise typer.Exit(2) from exc
    for o in outcomes:
        typer.echo(f"{o.status:<17} {o.endpoint}  {o.detail}")
    if not outcomes:
        typer.echo("Sin hallazgos que reejecutar.")
    if any(o.status == "reproduce" for o in outcomes):
        raise typer.Exit(1)
