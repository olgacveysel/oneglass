"""The engine: fetch from every system, match records to source assets, evaluate the rules."""

from __future__ import annotations

from dataclasses import dataclass, field

from pydantic import BaseModel

from .adapters import REGISTRY, Adapter
from .config import Config, ConfigError
from .matching import Matcher
from .models import Finding, Record, Status
from .rules import applies, evaluate_rule


@dataclass
class SystemResult:
    """What one system knows, grouped by which source asset each record belongs to."""

    by_source: dict[str, list[Record]] = field(default_factory=dict)
    ambiguous_for: dict[str, list[Record]] = field(default_factory=dict)
    orphans: list[Record] = field(default_factory=list)


class Report(BaseModel):
    assets_checked: int
    checks: int
    findings: list[Finding]

    @property
    def gaps(self) -> list[Finding]:
        return [f for f in self.findings if f.status is not Status.OK]


def build_adapters(config: Config) -> dict[str, Adapter]:
    adapters: dict[str, Adapter] = {}
    for name, system in config.systems.items():
        if system.type not in REGISTRY:
            known = ", ".join(sorted(REGISTRY))
            raise ConfigError(f"system '{name}': unknown type '{system.type}' (known: {known})")
        adapters[name] = REGISTRY[system.type](name, system.options)
    return adapters


def run(config: Config) -> Report:
    adapters = build_adapters(config)
    sources = adapters[config.source].fetch()
    matcher = Matcher(sources, config.aliases)

    results: dict[str, SystemResult] = {}
    for name, adapter in adapters.items():
        if name == config.source:
            continue
        result = SystemResult()
        for record in adapter.fetch():
            match = matcher.match(record)
            if match.source_id:
                result.by_source.setdefault(match.source_id, []).append(record)
            elif match.candidates:
                for candidate in match.candidates:
                    result.ambiguous_for.setdefault(candidate, []).append(record)
            else:
                result.orphans.append(record)
        results[name] = result

    findings: list[Finding] = []
    checked: set[str] = set()
    checks = 0
    for rule in config.rules:
        for asset in sources:
            if not applies(rule, asset):
                continue
            checks += 1
            checked.add(asset.native_id)
            findings.append(evaluate_rule(rule, asset, results[rule.require.system]))

    for system in config.orphans:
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
    return Report(assets_checked=len(checked), checks=checks, findings=findings)
