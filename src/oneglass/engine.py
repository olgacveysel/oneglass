"""The engine: fetch from every system, match records to source assets, evaluate the rules."""

from __future__ import annotations

import logging
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from pydantic import BaseModel, Field, PrivateAttr

from .adapters import REGISTRY, Adapter, AdapterError
from .config import Config, ConfigError
from .matching import LABELS, Match, Matcher
from .models import Finding, Record, Severity, Status
from .rules import applies, evaluate_rule
from .suggest import Suggestion, suggest

log = logging.getLogger(__name__)


class RunError(Exception):
    """The run could not complete, for example because the source of truth could not be read."""


@dataclass
class SystemResult:
    """What one system knows, grouped by which source asset each record belongs to."""

    by_source: dict[str, list[Match]] = field(default_factory=dict)
    ambiguous: list[Match] = field(default_factory=list)  # records that could be several machines
    ambiguous_for: dict[str, list[Match]] = field(default_factory=dict)  # the same, by candidate
    orphans: list[Record] = field(default_factory=list)


class Sighting(BaseModel):
    """A record of another system, and how the run tied it to a source machine, if it did."""

    system: str
    record: Record
    matched_by: str | None = None  # uuid, mac, fqdn, ip, or short (weak); None when not tied
    detail: str = ""  # for a record that could be several machines: why


class Asset(BaseModel):
    """One source machine and what every other system knows about it."""

    record: Record  # as its source reports it; native_id is <source>/<id>, unique in the run
    matched: list[Sighting] = Field(default_factory=list)  # records tied to it, every system
    ambiguous: list[Sighting] = Field(default_factory=list)  # records that could be it or another


class Report(BaseModel):
    sources: dict[str, int]  # machines each source returned
    source_assets: int  # machines all sources returned together
    assets_checked: int  # machines at least one rule applied to
    checks: int
    complete: bool = True  # False when a system could not be read
    findings: list[Finding]
    assets: list[Asset] = Field(default_factory=list)  # every source machine, in source order
    orphans: list[Sighting] = Field(default_factory=list)  # of the systems under orphans:
    # aliases and domain mappings that would tie more records, for a person to review
    suggestions: list[Suggestion] = Field(default_factory=list)
    # Why each unavailable system failed, for --debug. Never serialized.
    _exceptions: dict[str, Exception] = PrivateAttr(default_factory=dict)

    @property
    def gaps(self) -> list[Finding]:
        return [f for f in self.findings if f.status is not Status.OK]

    @property
    def exceptions(self) -> dict[str, Exception]:
        return self._exceptions

    def counts_by_rule(self) -> dict[str, Counter[str]]:
        """For each rule id, how many of its findings have each status, in one pass over them."""
        counts: dict[str, Counter[str]] = {}
        for finding in self.findings:
            counts.setdefault(finding.rule_id, Counter())[finding.status.value] += 1
        return counts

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


# Systems read at the same time: a slow or unreachable one holds up no other. A few, not all:
# some systems are the same server (two Prometheus jobs), and none should see a burst.
WORKERS = 4


def fetch_all(adapters: dict[str, Adapter]) -> dict[str, list[Record] | Exception]:
    """Every adapter's records, or what stopped it, WORKERS at a time, in the given order."""

    def one(adapter: Adapter) -> list[Record] | Exception:
        try:
            return adapter.fetch()
        except Exception as exc:  # whatever stops one, the others are still read
            return exc

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        return dict(zip(adapters, pool.map(one, adapters.values()), strict=True))


def build_adapters(config: Config) -> dict[str, Adapter]:
    return {name: build_adapter(config, name) for name in config.systems}


def build_adapter(config: Config, name: str) -> Adapter:
    """The adapter for one system of the config, its options checked."""
    system = config.systems[name]
    if system.type not in REGISTRY:
        known = ", ".join(sorted(REGISTRY))
        raise ConfigError(f"system '{name}': unknown type '{system.type}' (known: {known})")
    try:
        return REGISTRY[system.type](name, system.options)
    except ConfigError:
        raise  # parse_options names the system and every bad option already
    except Exception as exc:  # the adapter rejected its options some other way
        raise ConfigError(f"system '{name}': {describe(exc)}") from exc


def run(config: Config) -> Report:
    fetched = fetch_all(build_adapters(config))  # sources and the others together
    sources: list[Record] = []
    per_source: dict[str, int] = {}
    for name in config.sources:
        records = fetched[name]
        if isinstance(records, Exception):  # going on would hide its machines' gaps
            raise RunError(f"source '{name}' could not be read: {describe(records)}") from records
        _check_unique_ids(name, records)
        per_source[name] = len(records)
        sources += [_as_source(name, record) for record in records]
    matcher = Matcher(
        sources,
        config.aliases,
        ignore_ips=config.matching.ignore_ips,
        short_names=config.matching.short_names == "auto",
        domains=config.matching.domains,
    )
    names = {source.native_id: source.name for source in sources}
    _warn_about_machines_in_two_sources(matcher, names)

    results: dict[str, SystemResult] = {}
    failed: dict[str, Exception] = {}
    for name, answer in fetched.items():
        if name in per_source:
            continue
        if isinstance(answer, Exception):  # report the system as unavailable and go on
            failed[name] = answer
            continue
        records = answer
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
    # A source that returned nothing would take its machines' gaps with it, silently
    findings += [_empty_source(name) for name, count in per_source.items() if not count]
    checked: set[str] = set()
    checks = 0
    explained: set[tuple[str, str]] = set()  # (system, asset) a rule reported as ambiguous
    for rule in config.rules:
        if rule.require.system in failed:
            continue  # skipped, not missing: the unavailable finding already says why
        before = checks
        for asset in sources:
            if not applies(rule, asset):
                continue
            checks += 1
            checked.add(asset.native_id)
            finding = evaluate_rule(rule, asset, results[rule.require.system])
            if finding.status is Status.AMBIGUOUS:
                explained.add((rule.require.system, asset.native_id))
            findings.append(finding)
        if checks == before and sources:  # with no machines at all, empty-source says why
            findings.append(_unused_rule(rule.id, rule.require.system))

    orphans = [
        Sighting(system=system, record=record)
        for system in config.orphans
        if system not in failed
        for record in results[system].orphans
    ]
    for orphan in orphans:
        name = orphan.record.name
        findings.append(
            Finding(
                rule_id="orphan",
                status=Status.ORPHAN,
                system=orphan.system,
                asset=name,
                detail=f"{orphan.system} knows '{name}' but the source of truth does not",
            )
        )

    # Every ambiguous record is reported, even one no rule finding mentions (a stray duplicate)
    for system, result in results.items():
        for match in result.ambiguous:
            if not any((system, candidate) in explained for candidate in match.candidates):
                findings.append(_unexplained_ambiguity(system, match, names))

    report = Report(
        sources=per_source,
        source_assets=len(sources),
        assets_checked=len(checked),
        checks=checks,
        complete=not failed,
        findings=findings,
        assets=_assets(sources, results, names),
        orphans=orphans,
        suggestions=suggest(sources, results, matcher),
    )
    report._exceptions.update(failed)
    return report


def _assets(
    sources: list[Record], results: dict[str, SystemResult], names: dict[str, str]
) -> list[Asset]:
    """Every source machine with the records each system tied to it, or might have."""
    assets = {source.native_id: Asset(record=source) for source in sources}
    for system, result in results.items():
        for source_id, matches in result.by_source.items():
            assets[source_id].matched += [
                Sighting(system=system, record=m.record, matched_by=m.reason) for m in matches
            ]
        for source_id, matches in result.ambiguous_for.items():
            assets[source_id].ambiguous += [
                Sighting(system=system, record=m.record, detail=_why_ambiguous(m, names))
                for m in matches
            ]
    return list(assets.values())


def why_empty(config: Config, report: Report) -> str | None:
    """Why no machine was checked, or None if at least one was. Checking nothing proves nothing."""
    if report.assets_checked:
        return None
    if not config.rules:
        return "the config has no rules"
    if not report.source_assets:
        if len(config.sources) == 1:
            return f"source '{config.sources[0]}' returned no machines"
        return f"sources {', '.join(config.sources)} returned no machines"
    return "no machine matched the applies_to of any rule"


def _as_source(system: str, record: Record) -> Record:
    """A source record as the engine uses it: its id prefixed with its system, so `server:42`
    from two Hetzner projects stays two machines, and the system as an attribute for rules."""
    return record.model_copy(
        update={
            "native_id": f"{system}/{record.native_id}",
            "attributes": {**record.attributes, "source_system": system},
        }
    )


def _warn_about_machines_in_two_sources(matcher: Matcher, names: dict[str, str]) -> None:
    """Two sources that list one machine (an XCP-ng host that is also a Hetzner Robot server)
    make every system ambiguous about it. Values shared within one source (VIPs) are normal."""
    pairs: dict[tuple[str, str], str] = {}
    for (kind, value), ids in sorted(matcher.shared.items()):
        for first in sorted(ids):
            for second in sorted(ids):
                if first < second and first.split("/")[0] != second.split("/")[0]:
                    pairs.setdefault((first, second), f"{LABELS[kind]} {value}")
    for (first, second), shared in list(pairs.items())[:10]:
        log.warning(
            "the same machine in two sources? %s '%s' and %s '%s' share %s; list it in one "
            "source only, or every system is ambiguous about it",
            first.split("/")[0],
            names[first],
            second.split("/")[0],
            names[second],
            shared,
        )
    if len(pairs) > 10:
        log.warning("... and %d more machines that two sources seem to share", len(pairs) - 10)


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
    advice = "fix the data in one of the systems" if match.conflict else "add an alias"
    return Finding(
        rule_id="ambiguous",
        status=Status.AMBIGUOUS,
        severity=Severity.WARNING,
        system=system,
        asset=match.record.name,
        detail=f"{_why_ambiguous(match, names)}; {advice}",
    )


def _why_ambiguous(match: Match, names: dict[str, str]) -> str:
    if match.conflict:
        return match.conflict
    return "could be " + " or ".join(sorted(names[candidate] for candidate in match.candidates))


def _empty_source(system: str) -> Finding:
    return Finding(
        rule_id="empty-source",
        status=Status.UNAVAILABLE,
        severity=Severity.ERROR,
        system=system,
        asset="",
        detail=f"source {system} returned no machines, so none of its machines was checked; "
        "often an account that may see nothing (oneglass doctor says so too)",
    )


def _unused_rule(rule_id: str, system: str) -> Finding:
    return Finding(
        rule_id="unused-rule",
        status=Status.UNAVAILABLE,
        severity=Severity.WARNING,
        system=system,
        asset="",
        detail=f"rule {rule_id} applies to no machine, so it checks nothing; "
        "check its applies_to and skip",
    )


def _unavailable(system: str, exc: Exception, config: Config) -> Finding:
    detail = f"could not read {system}: {describe(exc)}"
    skipped = [rule.id for rule in config.rules if rule.require.system == system]
    if skipped:
        detail += f"; skipped rules: {', '.join(skipped)}"
    return Finding(
        rule_id="unavailable", status=Status.UNAVAILABLE, system=system, asset="", detail=detail
    )
