"""Command line interface. Exit codes: 0 = no gaps, 1 = gaps found, 2 = config or runtime error."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .adapters.demo import demo_config
from .config import ConfigError, load_config
from .engine import run
from .models import Finding, Status

app = typer.Typer(
    help="Oneglass: one view of what's covered, and what's missing.", no_args_is_help=True
)

STYLES = {
    Status.OK: "green",
    Status.MISSING: "red",
    Status.UNHEALTHY: "yellow",
    Status.AMBIGUOUS: "magenta",
    Status.ORPHAN: "cyan",
}


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)


@app.command()
def check(
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Config file (YAML).")
    ] = None,
    demo: Annotated[bool, typer.Option("--demo", help="Use built-in demo data.")] = False,
    fmt: Annotated[str, typer.Option("--format", "-f", help="table or json.")] = "table",
    show_all: Annotated[bool, typer.Option("--all", help="Also show checks that passed.")] = False,
) -> None:
    """Compare every system against the source of truth and list what is missing."""
    if fmt not in ("table", "json"):
        typer.echo("--format must be 'table' or 'json'", err=True)
        raise typer.Exit(code=2)
    try:
        if demo:
            cfg = demo_config()
        elif config is not None:
            cfg = load_config(config)
        else:
            typer.echo("Give --config FILE, or try --demo", err=True)
            raise typer.Exit(code=2)
        report = run(cfg)
    except ConfigError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    if fmt == "json":
        typer.echo(report.model_dump_json(indent=2))
    else:
        _print_table(report.findings, show_all)
        console = Console()
        console.print(
            f"\n{report.assets_checked} assets checked, {report.checks} checks, "
            f"{len(report.gaps)} gaps."
        )
    raise typer.Exit(code=1 if report.gaps else 0)


def _print_table(findings: list[Finding], show_all: bool) -> None:
    table = Table(show_lines=False)
    for column in ("status", "rule", "system", "asset", "detail"):
        table.add_column(column, overflow="fold")
    for f in findings:
        if f.status is Status.OK and not show_all:
            continue
        style = STYLES[f.status]
        status = f"[{style}]{f.status.value}[/{style}]"
        table.add_row(status, f.rule_id, f.system, f.asset, f.detail)
    Console().print(table)
