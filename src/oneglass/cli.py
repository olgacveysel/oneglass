"""Command line interface. Exit codes: 0 = no gaps, 1 = gaps found, 2 = the run could not complete
(bad config, a system could not be read, or an unexpected error)."""

from __future__ import annotations

import logging
import traceback
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .adapters.demo import demo_config
from .config import ConfigError, load_config
from .engine import Report, RunError, describe, run, why_empty
from .models import Finding, Severity, Status

app = typer.Typer(
    help="Oneglass: one view of what's covered, and what's missing.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,  # locals can hold tokens
)


class _Stderr(logging.Handler):
    """Shows what adapters warn about (e.g. TLS verification off) as `warning: ...` on stderr."""

    def emit(self, record: logging.LogRecord) -> None:
        typer.echo(f"{record.levelname.lower()}: {record.getMessage()}", err=True)


logging.getLogger("oneglass").addHandler(_Stderr(logging.WARNING))

STYLES = {
    Status.OK: "green",
    Status.MISSING: "red",
    Status.UNHEALTHY: "yellow",
    Status.AMBIGUOUS: "magenta",
    Status.ORPHAN: "cyan",
    Status.UNAVAILABLE: "bold red",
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
    fail_on: Annotated[
        Severity,
        typer.Option("--fail-on", help="Exit 1 on findings of this severity or worse."),
    ] = Severity.ERROR,
    allow_empty: Annotated[
        bool, typer.Option("--allow-empty", help="Do not fail when no machine was checked.")
    ] = False,
    debug: Annotated[bool, typer.Option("--debug", help="Show full tracebacks of errors.")] = False,
) -> None:
    """Compare every system against the source of truth and list what is missing."""
    if fmt not in ("table", "json"):
        _fail("--format must be 'table' or 'json'")
    if config is not None and demo:
        _fail("give either --config FILE or --demo, not both")
    if config is None and not demo:
        _fail("give --config FILE, or try --demo")
    try:
        cfg = load_config(config) if config is not None else demo_config()
        report = run(cfg)
    except (ConfigError, RunError) as exc:
        _fail(str(exc), exc if debug else None)
    except Exception as exc:
        _fail(f"internal error: {describe(exc)}", exc if debug else None)

    _print_report(report, fmt, show_all)
    if debug:
        for error in report.exceptions.values():
            traceback.print_exception(error)
    if not report.complete:
        _fail(f"could not read {', '.join(report.exceptions)}, so the results are incomplete")
    reason = why_empty(cfg, report)
    if reason is not None and not allow_empty:
        _fail(f"no machines were checked: {reason}. Use --allow-empty if that is expected")
    raise typer.Exit(code=1 if report.failing(fail_on) else 0)


def _fail(message: str, exc: BaseException | None = None) -> NoReturn:
    """Exit 2: the run could not complete. Given an exception (--debug), print its traceback."""
    if exc is not None:
        traceback.print_exception(exc)
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code=2)


def _print_report(report: Report, fmt: str, show_all: bool) -> None:
    if fmt == "json":
        typer.echo(report.model_dump_json(indent=2))
        return
    _print_table(report.findings, show_all)
    errors = sum(f.severity is Severity.ERROR for f in report.gaps)
    Console().print(
        f"\n{report.assets_checked} assets checked, {report.checks} checks, "
        f"{len(report.gaps)} gaps: {errors} errors, {len(report.gaps) - errors} warnings."
    )


def _print_table(findings: list[Finding], show_all: bool) -> None:
    table = Table(show_lines=False)
    for column in ("status", "rule", "system", "asset", "detail"):
        table.add_column(column, overflow="fold")
    for f in findings:
        if f.status is Status.OK and not show_all:
            continue
        style = STYLES[f.status]
        status = f"[{style}]{f.status.value}[/{style}]"
        detail = f.detail
        if f.matched_by == "short":  # weak evidence: say so
            detail = (
                f"{detail} (matched by short name only)" if detail else "matched by short name only"
            )
        table.add_row(status, f.rule_id, f.system, f.asset, detail)
    Console().print(table)
