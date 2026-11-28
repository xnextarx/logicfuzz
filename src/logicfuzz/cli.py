from __future__ import annotations

import asyncio
import logging
from pathlib import Path

import typer

from .config import load_config
from .engine import runner
from .report import write_reports
from .safety import SafetyError, load_targets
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
    formats: str = typer.Option("json,html", "--format", help="json,html,sarif"),
) -> None:
    """Ejecuta las comprobaciones configuradas contra un objetivo de la lista blanca."""
    cfg = load_config(config)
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
    except (SafetyError, KeyError) as exc:
        log.error("%s", exc)
        raise typer.Exit(2) from exc
    written = write_reports(result, out, tuple(formats.split(",")))
    typer.echo(
        f"{len(result.findings)} hallazgos verificados · {result.requests_sent} peticiones · "
        f"{result.duration_s} s"
    )
    for path in written:
        typer.echo(f"  {path}")
    if result.findings:
        raise typer.Exit(1)
