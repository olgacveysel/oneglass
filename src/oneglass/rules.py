"""Rules: which source assets must be covered by which system, in which state.

A rule says: "for every asset in the source where <applies_to>, system <require.system> must have a
record whose state is one of <require.state>." The state "present" (the default) means the
record exists, in whatever state.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import Finding, Record, Status

if TYPE_CHECKING:
    from .engine import SystemResult
    from .matching import Match


def _as_str_list(value: Any) -> Any:
    if isinstance(value, (str, int, bool)):
        return [str(value)]
    if isinstance(value, list):
        return [str(v) for v in value]
    return value


class Requirement(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a typo must be an error, not silently ignored

    system: str
    state: list[str] = Field(default_factory=lambda: ["present"])  # present: any state will do

    @field_validator("state", mode="before")
    @classmethod
    def _listify(cls, value: Any) -> Any:
        return _as_str_list(value)


class Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    description: str = ""
    # {"role": ["prod"], "status": ["active"]}: all keys must match an attribute of the source asset
    applies_to: dict[str, list[str]] = Field(default_factory=dict)
    require: Requirement

    @field_validator("applies_to", mode="before")
    @classmethod
    def _listify_values(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return {k: _as_str_list(v) for k, v in value.items()}
        return value


def applies(rule: Rule, asset: Record) -> bool:
    for key, allowed in rule.applies_to.items():
        if key not in asset.attributes:
            return False
        value = asset.attributes[key]
        values = value if isinstance(value, list) else [value]
        wanted = {a.lower() for a in allowed}  # "Prod" matches prod; YAML true matches True
        if not any(str(v).lower() in wanted for v in values):
            return False
    return True


def evaluate_rule(rule: Rule, asset: Record, result: SystemResult) -> Finding:
    system = rule.require.system
    wanted = rule.require.state
    matches = result.by_source.get(asset.native_id, [])

    good = matches if "present" in wanted else [m for m in matches if m.record.state in wanted]
    if good:
        return Finding(
            rule_id=rule.id,
            status=Status.OK,
            system=system,
            asset=asset.name,
            matched_by=good[0].reason,
        )
    if matches:
        seen = ", ".join(sorted({m.record.state for m in matches}))
        return Finding(
            rule_id=rule.id,
            status=Status.UNHEALTHY,
            system=system,
            asset=asset.name,
            detail=f"{system} reports '{seen}', wanted: {', '.join(wanted)}",
            matched_by=matches[0].reason,
        )
    ambiguous = result.ambiguous_for.get(asset.native_id, [])
    if ambiguous:
        return Finding(
            rule_id=rule.id,
            status=Status.AMBIGUOUS,
            system=system,
            asset=asset.name,
            detail=ambiguous_detail(system, ambiguous),
        )
    return Finding(
        rule_id=rule.id,
        status=Status.MISSING,
        system=system,
        asset=asset.name,
        detail=f"no record in {system}",
    )


def ambiguous_detail(system: str, matches: list[Match]) -> str:
    """Why these records could not be tied to one machine, and what to do about it."""
    parts = [
        f"{system} record '{m.record.name}': {m.conflict}; fix the data in one of the systems"
        for m in matches
        if m.conflict
    ]
    unclear = [m.record.name for m in matches if not m.conflict]
    if unclear:
        names = ", ".join(unclear)
        parts.insert(
            0, f"{system} record(s) [{names}] could be this asset or another; add an alias"
        )
    return "; ".join(parts)
