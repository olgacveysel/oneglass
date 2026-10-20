"""The engine: fetch from every system, match records to source assets, evaluate the rules."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from pydantic import BaseModel, PrivateAttr

from .adapters import REGISTRY, Adapter, AdapterError
from .config import Config, ConfigError
from .matching import Match, Matcher
from .models import Finding, Record, Severity, Status
from .rules import applies, evaluate_rule


class RunError(Exception):
    """The run could not complete, for example because the source of truth could not be read."""


@dataclass
class SystemResult:
    """What one system knows, grouped by which source asset each record belongs to."""

    by_source: dict[str, list[Match]] = field(default_factory=dict)
    ambiguous: list[Match] = field(default_factory=list)  # records that could be several machines
    ambiguous_for: dict[str, list[Match]] = field(default_factory=dict)  # the same, by candidate
    orphans: list[Record] = field(default_factory=list)


class Report(BaseModel):
    source_assets: int  # machines the source of truth returned
    assets_checked: int  # machines at least one rule applied to
    checks: int
    complete: bool = True  # False when a system could not be read
    findings: list[Finding]
    # Why each unavailable system failed, for --debug. Never serialized.
    _exceptions: dict[str, Exception] = PrivateAttr(default_factory=dict)

    @property
    def gaps(self) -> list[Finding]:
        return [f for f in self.findings if f.status is not Status.OK]

    @property
    def exceptions(self) -> dict[str, Exception]:
        return self._exceptions

    def failing(self, fail_on: Severity) -> list[Finding]:
        """The gaps that fail the run: errors, and also warnings when fail_on is warning."""
        counted = {Severity.ERROR, fail_on}
        return [f for f in self.gaps if f.severity in counted]


def describe(exc: BaseException) -> str:
    """One line for humans: the error type and the first line of its message. An AdapterError
    is written for humans already, so it is shown as it is."""
    if isinstance(exc, AdapterError):
        return exc.reason
    lines = str(exc).strip().splitlines()
    return f"{type(exc).__name__}: {lines[0]}" if lines else type(exc).__name__


def build_adapters(config: Config) -> dict[str, Adapter]:
    adapters: dict[str, Adapter] = {}
    for name, system in config.systems.items():
        if system.type not in REGISTRY:
            known = ", ".join(sorted(REGISTRY))
            raise ConfigError(f"system '{name}': unknown type '{system.type}' (known: {known})")
        try:
            adapters[name] = REGISTRY[system.type](name, system.options)
        except ConfigError:
            raise  # parse_options names the system and every bad option already
        except Exception as exc:  # the adapter rejected its options some other way
            raise ConfigError(f"system '{name}': {describe(exc)}") from exc
    return adapters


def run(config: Config) -> Report:
    adapters = build_adapters(config)
    try:
        sources = adapters[config.source].fetch()
    except Exception as exc:
        raise RunError(f"source '{config.source}' could not be read: {describe(exc)}") from exc
    _check_unique_ids(config.source, sources)
    matcher = Matcher(
        sources,
        config.aliases,
        ignore_ips=config.matching.ignore_ips,
        short_names=config.matching.short_names == "auto",
    )

    results: dict[str, SystemResult] = {}
    failed: dict[str, Exception] = {}
    for name, adapter in adapters.items():
        if name == config.source:
            continue
        try:
            records = adapter.fetch()
        except Exception as exc:  # any failure: report the system as unavailable and go on
            failed[name] = exc
            continue
        result = SystemResult()
        for record in records:
            match = matcher.match(record)
            if match.source_id:
                result.by_source.setdefault(match.source_id, []).append(match)
            elif match.candidates:
                result.ambiguous.append(match)
                for candidate in match.candidates:
                    result.ambiguous_for.setdefault(candidate, []).append(match)
            else:
                result.orphans.append(record)
        results[name] = result

    findings = [_unavailable(name, exc, config) for name, exc in failed.items()]
    checked: set[str] = set()
    checks = 0
    explained: set[tuple[str, str]] = set()  # (system, asset) a rule reported as ambiguous
    for rule in config.rules:
        if rule.require.system in failed:
            continue  # skipped, not missing: the unavailable finding already says why
        for asset in sources:
            if not applies(rule, asset):
                continue
            checks += 1
            checked.add(asset.native_id)
            finding = evaluate_rule(rule, asset, results[rule.require.system])
            if finding.status is Status.AMBIGUOUS:
                explained.add((rule.require.system, asset.native_id))
            findings.append(finding)

    for system in config.orphans:
        if system in failed:
            continue
        for record in results[system].orphans:
            findings.append(
                Finding(
                    rule_id="orphan",
                    status=Status.ORPHAN,
                    system=system,
                    asset=record.name,
                    detail=f"{system} knows '{record.name}' but the source of truth does not",
                )
            )

    # Every ambiguous record is reported, even one no rule finding mentions (a stray duplicate)
    names = {source.native_id: source.name for source in sources}
    for system, result in results.items():
        for match in result.ambiguous:
            if not any((system, candidate) in explained for candidate in match.candidates):
                findings.append(_unexplained_ambiguity(system, match, names))

    report = Report(
        source_assets=len(sources),
        assets_checked=len(checked),
        checks=checks,
        complete=not failed,
        findings=findings,
    )
    report._exceptions.update(failed)
    return report


def why_empty(config: Config, report: Report) -> str | None:
    """Why no machine was checked, or None if at least one was. Checking nothing proves nothing."""
    if report.assets_checked:
        return None
    if not config.rules:
        return "the config has no rules"
    if not report.source_assets:
        return f"source '{config.source}' returned no machines"
    return "no machine matched the applies_to of any rule"


def _check_unique_ids(system: str, sources: list[Record]) -> None:
    """Two machines under one id would let one machine's records cover for the other."""
    counts = Counter(source.native_id for source in sources)
    duplicates = sorted(native_id for native_id, n in counts.items() if n > 1)
    if not duplicates:
        return
    shown = ", ".join(duplicates[:5])
    if len(duplicates) > 5:
        shown += f" and {len(duplicates) - 5} more"
    raise RunError(
        f"source '{system}' returned duplicate ids: {shown}. Every machine needs its own id; "
        "an adapter that reads several kinds of objects should prefix the kind, e.g. 'vm:5', "
        "'device:5'"
    )


def _unexplained_ambiguity(system: str, match: Match, names: dict[str, str]) -> Finding:
    """No rule checked the machines this record could be, so like an orphan it is a warning."""
    if match.conflict:
        detail = f"{match.conflict}; fix the data in one of the systems"
    else:
        could_be = " or ".join(sorted(names[candidate] for candidate in match.candidates))
        detail = f"could be {could_be}; add an alias"
    return Finding(
        rule_id="ambiguous",
        status=Status.AMBIGUOUS,
        severity=Severity.WARNING,
        system=system,
        asset=match.record.name,
        detail=detail,
    )


def _unavailable(system: str, exc: Exception, config: Config) -> Finding:
    detail = f"could not read {system}: {describe(exc)}"
    skipped = [rule.id for rule in config.rules if rule.require.system == system]
    if skipped:
        detail += f"; skipped rules: {', '.join(skipped)}"
    return Finding(
        rule_id="unavailable", status=Status.UNAVAILABLE, system=system, asset="", detail=detail
    )
