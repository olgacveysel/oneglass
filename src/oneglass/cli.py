"""Command line interface. Exit codes: 0 = no gaps, 1 = gaps found, 2 = the run could not complete
(bad config, a system could not be read, or an unexpected error)."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import time
import traceback
from dataclasses import asdict
from functools import partial
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import __version__
from .adapters.demo import demo_config
from .config import Config, ConfigError, load_config
from .doctor import PLACEHOLDER, diagnose, placeholders
from .engine import Report, RunError, build_adapter, describe, run, why_empty
from .metrics import exposition, failed_run
from .models import Finding, Record, Severity, Status
from .suggest import render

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
    fmt: Annotated[
        str, typer.Option("--format", "-f", help="table, json or prometheus.")
    ] = "table",
    output: Annotated[
        Path | None,
        typer.Option(
            "--output", "-o", help="Write to this file in one step (json, prometheus) instead."
        ),
    ] = None,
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
    if fmt not in ("table", "json", "prometheus"):
        _fail("--format must be table, json or prometheus")
    if output is not None and fmt == "table":
        _fail("--output needs --format json or prometheus")
    started = time.monotonic()
    try:
        cfg = _config(config, demo, debug)
        report = _run(cfg, debug)
    except typer.Exit:
        if fmt == "prometheus":  # replace the last file: old results must not look current
            _emit(failed_run(time.time()), output)
        raise

    _print_report(report, cfg, fmt, show_all, output, time.monotonic() - started)
    if debug:
        for error in report.exceptions.values():
            traceback.print_exception(error)
    if not report.complete:
        _fail(f"could not read {', '.join(report.exceptions)}, so the results are incomplete")
    reason = why_empty(cfg, report)
    if reason is not None and not allow_empty:
        _fail(f"no machines were checked: {reason}. Use --allow-empty if that is expected")
    raise typer.Exit(code=1 if report.failing(fail_on) else 0)


@app.command()
def show(
    system: Annotated[str, typer.Argument(help="The name of a system in the config.")],
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Config file (YAML).")
    ] = None,
    demo: Annotated[bool, typer.Option("--demo", help="Use built-in demo data.")] = False,
    fmt: Annotated[str, typer.Option("--format", "-f", help="table or json.")] = "table",
    debug: Annotated[bool, typer.Option("--debug", help="Show full tracebacks of errors.")] = False,
) -> None:
    """Read one system and list what Oneglass sees in it, without rules or matching: to set up
    and check one system at a time."""
    if fmt not in ("table", "json"):
        _fail("--format must be 'table' or 'json'")
    cfg = _config(config, demo, debug)
    if system not in cfg.systems:
        _fail(f"no system '{system}' in the config; there are {', '.join(sorted(cfg.systems))}")
    try:
        records = build_adapter(cfg, system).fetch()
    except ConfigError as exc:
        _fail(str(exc), exc if debug else None)
    except Exception as exc:
        _fail(f"{system} could not be read: {describe(exc)}", exc if debug else None)
    kind = cfg.systems[system].type
    if fmt == "json":
        records_json = [record.model_dump(mode="json") for record in records]
        answer = {"system": system, "type": kind, "count": len(records), "records": records_json}
        typer.echo(json.dumps(answer, indent=2))
        return
    _print_records(records)
    noun = "record" if len(records) == 1 else "records"
    summary = f"\n{len(records)} {noun} from {system} ({kind})."
    if not records:
        summary += (
            " Is that expected? Some systems answer an account that may not see anything with "
            "an empty list."
        )
    Console().print(summary)


@app.command()
def doctor(
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Config file (YAML).")
    ] = None,
    demo: Annotated[bool, typer.Option("--demo", help="Use built-in demo data.")] = False,
    fmt: Annotated[str, typer.Option("--format", "-f", help="table or json.")] = "table",
    debug: Annotated[bool, typer.Option("--debug", help="Show full tracebacks of errors.")] = False,
) -> None:
    """Read every system once and say whether it works, before the first real run. Exit 0 if all
    is well, 1 with warnings only, 2 if a system could not be read."""
    if fmt not in ("table", "json"):
        _fail("--format must be 'table' or 'json'")
    cfg = _config(config, demo, debug)
    lines = placeholders(config.read_text(encoding="utf-8")) if config is not None else []
    results = diagnose(cfg)
    if fmt == "json":
        answer = {"systems": [asdict(r) for r in results], "placeholders": lines}
        typer.echo(json.dumps(answer, indent=2))
    else:
        table = Table(show_lines=False)
        for column in ("system", "type", "role", "result", "detail", "time"):
            table.add_column(column, overflow="fold")
        colors = {"ok": "green", "warning": "yellow", "error": "red"}
        for r in results:
            level = f"[{colors[r.level]}]{r.level}[/{colors[r.level]}]"
            cells = (r.system, r.type, r.role, r.message, f"{r.seconds:.1f} s")
            table.add_row(*map(escape, cells[:3]), level, *map(escape, cells[3:]))
        console = Console()
        console.print(table)
        counts = {level: sum(r.level == level for r in results) for level in colors}
        console.print(
            f"\n{_count(counts['error'], 'error')}, {_count(counts['warning'], 'warning')}, "
            f"{counts['ok']} ok."
        )
        if lines:
            where = "line" if len(lines) == 1 else "lines"
            console.print(
                f"[yellow]warning[/yellow]: the config still has "
                f"{_count(len(lines), PLACEHOLDER + ' placeholder')}, on {where} "
                f"{', '.join(map(str, lines))}."
            )
    if any(r.level == "error" for r in results):
        raise typer.Exit(code=2)
    raise typer.Exit(code=1 if lines or any(r.level == "warning" for r in results) else 0)


@app.command()
def collect(
    config: Annotated[Path, typer.Option("--config", "-c", help="Config file (YAML).")],
    output: Annotated[Path, typer.Option("--output", "-o", help="Markdown file to write.")] = Path(
        "oneglass-report.md"
    ),
) -> None:
    """Run doctor and a check, and write everything about it to one Markdown file to send to
    whoever helps with the setup: versions, the config without where secrets are kept, doctor's
    table, every gap, orphans, suggestions and warnings. Known secrets are masked. Exit 0 even
    when systems fail: the file says what failed."""
    from .collect import collect as build

    typer.echo("reading every system twice (doctor, then a check); this can take a while", err=True)
    _emit(build(config), output, private=True)
    typer.echo(
        f"wrote {output}, readable by you only. Read it before sending it: it names machines, "
        "IPs, system addresses and user names.",
        err=True,
    )


def main() -> None:
    """The oneglass command. An error no command handled exits 2 (the run could not
    complete), not 1, which means gaps were found."""
    try:
        app()
    except (SystemExit, KeyboardInterrupt):
        raise
    except Exception as exc:
        typer.echo(f"error: internal error: {describe(exc)}", err=True)
        raise SystemExit(2) from exc


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


@app.command("suggest")
def suggest_command(
    config: Annotated[
        Path | None, typer.Option("--config", "-c", help="Config file (YAML).")
    ] = None,
    demo: Annotated[bool, typer.Option("--demo", help="Use built-in demo data.")] = False,
    debug: Annotated[bool, typer.Option("--debug", help="Show full tracebacks of errors.")] = False,
) -> None:
    """Suggest aliases and domain mappings for records no machine matched, as YAML to copy into
    the config. Nothing is changed; read each suggestion first."""
    cfg = _config(config, demo, debug)
    report = _run(cfg, debug)
    if not report.complete:
        typer.echo(
            f"warning: could not read {', '.join(report.exceptions)}; no suggestions for them",
            err=True,
        )
    typer.echo(render(report.suggestions), nl=False)


@app.command()
def serve(
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Config file (YAML), read again for every check."),
    ] = None,
    demo: Annotated[bool, typer.Option("--demo", help="Use built-in demo data.")] = False,
    host: Annotated[
        str,
        typer.Option(
            help="Address to listen on. There is no login: keep 127.0.0.1, or put a reverse "
            "proxy with its own login in front."
        ),
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option(help="Port to listen on.")] = 8080,
    interval: Annotated[int, typer.Option(min=1, help="Minutes between checks.")] = 15,
    url_prefix: Annotated[
        str,
        typer.Option(
            help="The path a reverse proxy serves Oneglass under, e.g. /oneglass (the proxy "
            "strips it)."
        ),
    ] = "",
    allowed_host: Annotated[
        list[str] | None,
        typer.Option(
            "--allowed-host",
            help="A host name the web view answers to besides localhost and 127.0.0.1, e.g. "
            "the reverse proxy's name; repeat for more.",
        ),
    ] = None,
    debug: Annotated[bool, typer.Option("--debug", help="Show full tracebacks of errors.")] = False,
) -> None:
    """Serve the web view: a check every --interval minutes, and a Check now button."""
    _config(config, demo, debug)  # a broken config stops here, before anything listens
    prefix = url_prefix.rstrip("/")
    if prefix and not re.fullmatch(r"(/[A-Za-z0-9._~-]+)+", prefix):
        _fail("--url-prefix must be a path such as /oneglass")
    if not _is_loopback(host):
        typer.echo(
            f"warning: listening on {host}: the web view has no login of its own; put a reverse "
            "proxy with a login in front, or keep 127.0.0.1",
            err=True,
        )
    import uvicorn  # here, so that check and show do not load the web stack

    from .web import Checker, create_app

    load = demo_config if config is None else partial(load_config, config)
    checker = Checker(load, interval=interval * 60, debug=debug)
    shown = f"[{host}]" if ":" in host else host
    typer.echo(
        f"Oneglass on http://{shown}:{port}{prefix}/, a check every {interval} min", err=True
    )
    web = create_app(checker, url_prefix=prefix, allowed_hosts=allowed_host or [])
    uvicorn.run(web, host=host, port=port, server_header=False)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _run(cfg: Config, debug: bool) -> Report:
    try:
        return run(cfg)
    except (ConfigError, RunError) as exc:
        _fail(str(exc), exc if debug else None)
    except Exception as exc:
        _fail(f"internal error: {describe(exc)}", exc if debug else None)


def _emit(text: str, output: Path | None, *, private: bool = False) -> None:
    """Print text, or write it to output in one step: write a temporary file next to it, then
    rename. A reader such as node_exporter never sees half a file. private: readable by the
    owner only (0600), from the moment it exists."""
    if output is None:
        typer.echo(text, nl=not text.endswith("\n"))
        return
    temporary = output.with_name(f".{output.name}.tmp")
    data = (text if text.endswith("\n") else text + "\n").encode("utf-8")
    try:
        temporary.unlink(missing_ok=True)  # a leftover would keep its own permissions
        mode = 0o600 if private else 0o666  # less what the umask takes away
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(descriptor, "wb") as file:
            file.write(data)
        os.replace(temporary, output)
    except OSError as exc:
        _fail(f"cannot write {output}: {exc.strerror or type(exc).__name__}")


def _config(config: Path | None, demo: bool, debug: bool) -> Config:
    """The config to use: the file given, or the demo. Exactly one of the two."""
    if config is not None and demo:
        _fail("give either --config FILE or --demo, not both")
    if config is None and not demo:
        _fail("give --config FILE, or try --demo")
    try:
        return load_config(config) if config is not None else demo_config()
    except ConfigError as exc:
        _fail(str(exc), exc if debug else None)
    except Exception as exc:
        _fail(f"internal error: {describe(exc)}", exc if debug else None)


def _fail(message: str, exc: BaseException | None = None) -> NoReturn:
    """Exit 2: the run could not complete. Given an exception (--debug), print its traceback."""
    if exc is not None:
        traceback.print_exception(exc)
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code=2)


def _print_report(
    report: Report, cfg: Config, fmt: str, show_all: bool, output: Path | None, duration: float
) -> None:
    if fmt == "json":
        _emit(report.model_dump_json(indent=2), output)
        return
    if fmt == "prometheus":
        _emit(exposition(report, cfg, time.time(), duration), output)
        return
    _print_table(report.findings, show_all)
    errors = sum(f.severity is Severity.ERROR for f in report.gaps)
    Console().print(
        f"\n{report.assets_checked} assets checked, {report.checks} checks, "
        f"{len(report.gaps)} gaps: {errors} errors, {len(report.gaps) - errors} warnings."
    )


def _print_records(records: list[Record]) -> None:
    table = Table(show_lines=False)
    for column in ("name", "state", "ips", "hostnames", "attributes"):
        table.add_column(column, overflow="fold")
    for r in records:
        attributes = "; ".join(
            f"{key}={','.join(map(str, value)) if isinstance(value, list) else value}"
            for key, value in r.attributes.items()
        )
        cells = (r.name, r.state, ", ".join(r.ips), ", ".join(r.hostnames), attributes)
        table.add_row(*map(escape, cells))
    Console().print(table)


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
        # Rich reads [text] as a style tag: everything but the status column is escaped
        table.add_row(status, *map(escape, (f.rule_id, f.system, f.asset, detail)))
    Console().print(table)
