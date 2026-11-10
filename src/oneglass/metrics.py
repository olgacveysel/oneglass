"""Oneglass's results as Prometheus metrics, in the text format: for node_exporter's (and
windows_exporter's) textfile collector with oneglass check --format prometheus --output FILE, or
scraped from oneglass serve at /metrics.

Written by hand rather than with prometheus_client: the format is small, and it keeps the
dependencies as they are.

oneglass_gap has one series per gap. That is what a Grafana table of what is missing needs; it
also means as many series as gaps, which is fine for small teams and worth knowing for large ones.
"""

from __future__ import annotations

from collections import Counter

from .config import Config
from .engine import Report
from .models import Status

HELP = {
    "oneglass_run_complete": "1 if every system could be read, 0 if not.",
    "oneglass_last_run_timestamp_seconds": "When the run ended, in seconds since 1970.",
    "oneglass_check_duration_seconds": "How long the run took, in seconds.",
    "oneglass_source_machines": "Machines each source of truth returned.",
    "oneglass_system_up": "1 if the system could be read, 0 if it was unavailable.",
    "oneglass_checks": "Machines each rule applies to: one check each.",
    "oneglass_ok": "Checks of each rule that passed.",
    "oneglass_gaps": "Gaps, by rule, system, status and severity.",
    "oneglass_gap": "One series per gap (value 1), for a table of what is missing.",
}

Labels = tuple[tuple[str, str], ...]


def exposition(report: Report, config: Config, finished: float, duration: float) -> str:
    """The whole report as metrics. finished: when the run ended (time.time()); duration: how
    long it took, in seconds."""
    samples: dict[str, list[tuple[Labels, float]]] = {name: [] for name in HELP}
    samples["oneglass_run_complete"].append(((), 1 if report.complete else 0))
    samples["oneglass_last_run_timestamp_seconds"].append(((), round(finished, 3)))
    samples["oneglass_check_duration_seconds"].append(((), round(duration, 3)))
    for source, count in report.sources.items():
        samples["oneglass_source_machines"].append(((("source", source),), count))
    for system in config.systems:
        samples["oneglass_system_up"].append(
            ((("system", system),), 0 if system in report.exceptions else 1)
        )
    by_rule = report.counts_by_rule()
    for rule in config.rules:
        counts = by_rule.get(rule.id, Counter())
        labels = (("rule", rule.id), ("system", rule.require.system))
        samples["oneglass_checks"].append((labels, counts.total()))
        samples["oneglass_ok"].append((labels, counts[Status.OK.value]))
    gaps: Counter[Labels] = Counter()
    gap: Counter[Labels] = Counter()  # counted, so that two equal gaps stay one valid series
    for f in report.gaps:
        severity = f.severity.value if f.severity else ""
        status = (("status", f.status.value), ("severity", severity))
        gaps[(("rule", f.rule_id), ("system", f.system), *status)] += 1
        gap[(("rule", f.rule_id), ("system", f.system), ("asset", f.asset), *status)] += 1
    samples["oneglass_gaps"] = list(gaps.items())
    samples["oneglass_gap"] = list(gap.items())
    return "".join(_metric(name, samples[name]) for name in HELP)


def failed_run(finished: float) -> str:
    """What a run that stopped (bad config, a source that cannot be read) can still say. It
    replaces the last file, so old results are not shown as current."""
    return _metric("oneglass_run_complete", [((), 0)]) + _metric(
        "oneglass_last_run_timestamp_seconds", [((), round(finished, 3))]
    )


def label_value(value: str) -> str:
    """A label value in the text format: backslash, double quote and newline escaped."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _metric(name: str, samples: list[tuple[Labels, float]]) -> str:
    lines = [f"# HELP {name} {HELP[name]}", f"# TYPE {name} gauge"]
    for labels, value in samples:
        written = ",".join(f'{key}="{label_value(text)}"' for key, text in labels)
        lines.append(f"{name}{{{written}}} {value}" if labels else f"{name} {value}")
    return "\n".join(lines) + "\n"
