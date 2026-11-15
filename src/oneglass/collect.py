"""oneglass collect: everything about one run in a single Markdown file, to read and then send to
whoever helps with the setup. Nothing in it fails the run: a config that cannot be loaded or a
system that cannot be read goes into the file like everything else.

What is in it: versions; the config (systems with their options, without where secrets are kept);
doctor's table; the results of a check (counts per rule, every gap, orphans, suggestions); and
every warning logged meanwhile. Machine names and IPs stay in: matching problems cannot be fixed
without them. Every secret Oneglass can find (the values token_env and password_env name, the
contents of token_file and password_file) is replaced by *** before the text is returned, on top
of the rule that no message ever holds one.
"""

from __future__ import annotations

import logging
import os
import platform
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from . import __version__
from .config import Config, ConfigError, load_config
from .doctor import diagnose, placeholders
from .engine import Report, RunError, describe, run
from .models import Status
from .suggest import render

MASK = "***"
# Options that say where a secret is, or point at a file: left out of the summary
HIDDEN = ("_env", "_file")


def collect(path: Path, clock: Callable[[], float] = time.time) -> str:
    """The report for the config at path, as Markdown, with every known secret masked."""
    lines = [
        "# Oneglass report",
        "",
        f"- Oneglass {__version__}, Python {platform.python_version()}, {platform.platform()}",
        f"- Written {time.strftime('%Y-%m-%d %H:%M:%S %z', time.localtime(clock()))}",
        f"- Config: {path.name}",
        "",
        "Read it before sending it on: it names machines, IPs, system addresses and user names",
        "(e.g. an Atlassian account's email); secrets are masked as ***.",
    ]
    secrets: list[str] = []
    with _warnings() as warned:
        try:
            config = load_config(path)
        except ConfigError as exc:
            lines += ["", "## Config", "", f"The config could not be loaded: {exc}"]
            config = None
        except Exception as exc:
            lines += ["", "## Config", "", f"Unexpected error: {describe(exc)}"]
            config = None
        if config is not None:
            secrets = _secrets(config)
            lines += _config(config, path)
            lines += _doctor(config)
            lines += _check(config)
    lines += ["", "## Warnings", ""]
    lines += [f"- {message}" for message in warned] or ["None."]
    return mask("\n".join(lines) + "\n", secrets)


def mask(text: str, secrets: list[str]) -> str:
    # longest first, so that a secret containing another is masked whole
    for secret in sorted(set(secrets), key=len, reverse=True):
        if len(secret) >= 4:  # shorter values would mask ordinary text; no real secret is
            text = text.replace(secret, MASK)
    return text


@contextmanager
def _warnings() -> Iterator[list[str]]:
    """Every warning and error the oneglass loggers write while the block runs."""
    found: list[str] = []

    class Collector(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            found.append(f"{record.levelname.lower()}: {record.getMessage()}")

    logger = logging.getLogger("oneglass")
    handler = Collector(logging.WARNING)
    logger.addHandler(handler)
    try:
        yield found
    finally:
        logger.removeHandler(handler)


def _secrets(config: Config) -> list[str]:
    found = []
    for system in config.systems.values():
        for key, value in system.options.items():
            if not isinstance(value, str) or not value:
                continue
            if key.endswith("_env") and os.environ.get(value, "").strip():
                found.append(os.environ[value].strip())
            elif key.endswith("_file") and key not in ("ca_file",):
                try:
                    content = Path(value).expanduser().read_text(encoding="utf-8-sig").strip()
                except (OSError, UnicodeDecodeError):
                    continue
                if content and "\n" not in content:  # a secret is one line
                    found.append(content)
    return found


def _config(config: Config, path: Path) -> list[str]:
    lines = ["", "## Config", "", f"Sources: {', '.join(config.sources)}", ""]
    lines += _table(
        ["system", "type", "role", "options"],
        [
            [
                name,
                system.type,
                "source" if name in config.sources else "checked",
                _options(system.options),
            ]
            for name, system in config.systems.items()
        ],
    )
    lines += ["", "Rules:", ""]
    for rule in config.rules:
        parts = [f"`{rule.id}`: requires {rule.require.system}"]
        if rule.require.state != ["present"]:
            parts.append(f"in state {', '.join(rule.require.state)}")
        if rule.applies_to:
            parts.append(f"for {_short(rule.applies_to)}")
        if rule.skip:
            parts.append(f"skipping {', '.join(rule.skip)}")
        lines.append("- " + " ".join(parts))
    if not config.rules:
        lines.append("- none")
    matching = config.matching
    lines += [
        "",
        f"Matching: short_names {matching.short_names}; "
        f"ignore_ips {', '.join(map(str, matching.ignore_ips)) or 'none'}; "
        f"domains {_short(matching.domains) if matching.domains else 'none'}; "
        f"{len(config.aliases)} alias(es); "
        f"orphans checked in {', '.join(config.orphans) or 'none'}",
    ]
    try:
        unfinished = placeholders(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        unfinished = []
    if unfinished:
        lines.append(f"Placeholders still in the config on lines {', '.join(map(str, unfinished))}")
    return lines


def _doctor(config: Config) -> list[str]:
    lines = ["", "## Doctor", ""]
    try:
        results = diagnose(config)
    except Exception as exc:
        return lines + [f"doctor could not run: {describe(exc)}"]
    return lines + _table(
        ["system", "type", "role", "result", "detail", "time"],
        [[r.system, r.type, r.role, r.level, r.message, f"{r.seconds:.1f} s"] for r in results],
    )


def _check(config: Config) -> list[str]:
    lines = ["", "## Check", ""]
    started = time.monotonic()
    try:
        report = run(config)
    except (ConfigError, RunError) as exc:
        return lines + [f"The check could not complete: {exc}"]
    except Exception as exc:
        return lines + [f"Unexpected error: {describe(exc)}"]
    seconds = time.monotonic() - started
    lines += [
        f"{report.source_assets} machine(s) from the sources "
        f"({', '.join(f'{n}: {c}' for n, c in report.sources.items())}), "
        f"{report.assets_checked} checked, {report.checks} check(s), "
        f"{len(report.gaps)} gap(s), in {seconds:.1f} s.",
    ]
    if report.exceptions:
        lines.append(
            "Could not be read: "
            + "; ".join(f"{n}: {describe(e)}" for n, e in report.exceptions.items())
        )
    lines += ["", "### Per rule", ""] + _per_rule(report, config)
    lines += ["", "### Gaps", ""]
    lines += _table(
        ["rule", "status", "severity", "system", "machine", "detail", "matched by"],
        [
            [
                f.rule_id,
                f.status.value,
                f.severity.value if f.severity else "",
                f.system,
                f.asset,
                f.detail,
                f.matched_by or "",
            ]
            for f in report.gaps
            if f.status is not Status.ORPHAN  # in their own section below
        ],
    ) or ["None."]
    lines += ["", "### Orphans", ""]
    lines += _table(
        ["system", "record", "hostnames", "ips", "state", "detail"],
        [
            [
                o.system,
                o.record.name,
                ", ".join(o.record.hostnames),
                ", ".join(o.record.ips),
                o.record.state,
                o.detail,
            ]
            for o in report.orphans
        ],
    ) or ["None."]
    lines += ["", "### Suggestions", ""]
    if report.suggestions:
        lines += ["```yaml", render(report.suggestions).rstrip("\n"), "```"]
    else:
        lines.append("None.")
    return lines


def _per_rule(report: Report, config: Config) -> list[str]:
    counts = report.counts_by_rule()
    statuses = [s.value for s in Status if s is not Status.ORPHAN]
    rows = []
    for rule in config.rules:
        found = counts.get(rule.id)
        rows.append([rule.id, *(str(found[s]) if found else "0" for s in statuses)])
    return _table(["rule", *statuses], rows) or ["No rules."]


def _options(options: dict[str, Any]) -> str:
    shown = {
        key: value
        for key, value in options.items()
        if key != "file" and not key.endswith(HIDDEN) and key != "records"
    }
    return _short(shown) if shown else ""


def _short(value: Any) -> str:
    if isinstance(value, dict):
        return ", ".join(f"{k}: {_short(v)}" for k, v in value.items())
    if isinstance(value, list):
        return "[" + ", ".join(_short(v) for v in value) + "]"
    return str(value)


def _table(header: list[str], rows: list[list[str]]) -> list[str]:
    """A Markdown table; empty without rows."""
    if not rows:
        return []

    def cell(text: str) -> str:
        return " ".join(str(text).split()).replace("|", "\\|")

    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(cell(c) for c in row) + " |" for row in rows]
    return lines
