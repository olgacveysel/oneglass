"""Suggestions for the config: aliases and domain mappings that would tie records Oneglass could
not tie to a machine. They are proposals, never applied: a person reads them and copies what is
right into the config, where git keeps every change reviewed. The web view stays read-only.

Only names count, never an IP alone:
- a record that no machine matched, whose short name is that of exactly one machine the system
  has no record of: an alias (web-01.example.local -> web-01.example.net)
- two or more such records with the same pair of domains: a domain mapping instead
- a record that could be several machines by name: one alias per machine still without a record
  in that system, as alternatives to choose from
Records with conflicting evidence get none: their data is wrong, and an alias would hide it.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, Field

from .matching import Matcher, norm_host
from .models import Record

if TYPE_CHECKING:
    from .engine import SystemResult

NAME_EVIDENCE = ("fqdn", "short")
PLAIN = re.compile(r"[a-z0-9_][a-z0-9._-]*")  # needs no quotes in YAML
NUMBER = re.compile(r"[-+]?\d+(\.\d+)?")  # would read as a number


class Suggestion(BaseModel):
    kind: Literal["alias", "domain"]
    name: str  # the name a system uses, or the domain to map
    to: str  # the name the source uses, or the domain it stands for
    systems: list[str]  # where the records are
    reason: str
    choice: str = ""  # suggestions with the same choice are alternatives: keep one
    machines: list[str] = Field(default_factory=list)  # source machines it would tie records to
    records: list[str] = Field(default_factory=list)  # those records, as system/native id


@dataclass
class _Tie:
    """Records of other systems that one alias would tie to one source machine."""

    source_id: str
    systems: set[str] = field(default_factory=set)
    records: set[str] = field(default_factory=set)


def suggest(
    sources: list[Record], results: Mapping[str, SystemResult], matcher: Matcher
) -> list[Suggestion]:
    names = {source.native_id: source.name for source in sources}
    idents = {source.native_id: matcher.identity(source) for source in sources}
    by_short: dict[str, set[str]] = {}
    for source_id, ident in idents.items():
        for short in ident["short"]:
            by_short.setdefault(short, set()).add(source_id)

    found: dict[tuple[str, str], _Tie] = {}  # (name, to) -> what that alias would tie
    alternatives: list[Suggestion] = []
    for system, result in results.items():
        has_record = set(result.by_source)
        for record in result.orphans:
            key = _key(record)
            if not key or key in matcher.aliases:
                continue
            shorts = matcher.identity(record)["short"]
            fits = {s for short in shorts for s in by_short.get(short, set())} - has_record
            fits -= set(result.ambiguous_for)  # another record might be it already
            if len(fits) == 1:
                [source_id] = fits
                tie = found.setdefault((key, _name(idents[source_id])), _Tie(source_id))
                tie.systems.add(system)
                tie.records.add(f"{system}/{record.native_id}")
        for match in result.ambiguous:
            if match.conflict or match.reason not in NAME_EVIDENCE:
                continue
            key = _key(match.record)
            open_ = sorted(c for c in match.candidates if c not in has_record)
            if not key or not open_:
                continue  # every candidate has its record: this one is a stray
            choice = f"{system}/{match.record.native_id}" if len(open_) > 1 else ""
            reason = (
                f"{system} has '{match.record.name}', which could be any of these: keep the right "
                "one"
                if choice
                else f"{system} has '{match.record.name}'; of the machines it could be, only "
                f"{names[open_[0]]} has no record there"
            )
            alternatives += [
                Suggestion(
                    kind="alias",
                    name=key,
                    to=_name(idents[c]),
                    systems=[system],
                    reason=reason,
                    choice=choice,
                    machines=[c],
                    records=[f"{system}/{match.record.native_id}"],
                )
                for c in open_
            ]

    domains = _domains(found, matcher)
    aliases = [
        Suggestion(
            kind="alias",
            name=key,
            to=to,
            systems=sorted(tie.systems),
            reason=f"same short name as {names[tie.source_id]}, which {_and(sorted(tie.systems))} "
            f"{'has' if len(tie.systems) == 1 else 'have'} no record of",
            machines=[tie.source_id],
            records=sorted(tie.records),
        )
        for (key, to), tie in sorted(found.items())
        if not any(_domain_pair(key, to) == (d.name, d.to) for d in domains)
    ]
    return domains + aliases + sorted(alternatives, key=lambda s: (s.choice, s.name, s.to))


def render(suggestions: list[Suggestion]) -> str:
    """The suggestions as YAML to merge into the config, a comment above each saying why."""
    if not suggestions:
        return "# No suggestions: every record Oneglass could tie by name is tied.\n"
    lines = [
        "# Suggestions from the latest check. Read each one, and copy what is right into the",
        "# config, into its sections of the same names.",
    ]
    domains = [s for s in suggestions if s.kind == "domain"]
    if domains:
        lines += ["matching:", "  domains:"]
        for s in domains:
            lines += [f"    # {s.reason}", f"    {_scalar(s.name)}: {_scalar(s.to)}"]
    aliases = [s for s in suggestions if s.kind == "alias"]
    if aliases:
        lines.append("aliases:")
        shown: set[str] = set()
        for s in aliases:
            if s.choice and s.choice in shown:
                lines.append(f"  # {_scalar(s.name)}: {_scalar(s.to)}")
                continue
            lines.append(f"  # {s.reason}")
            if s.choice:  # alternatives stay comments until a person picks one
                shown.add(s.choice)
                lines.append(f"  # {_scalar(s.name)}: {_scalar(s.to)}")
            else:
                lines.append(f"  {_scalar(s.name)}: {_scalar(s.to)}")
    return "\n".join(lines) + "\n"


def _domains(found: Mapping[tuple[str, str], _Tie], matcher: Matcher) -> list[Suggestion]:
    """A domain mapping where two or more aliases would map one domain to another."""
    groups: dict[tuple[str, str], list[tuple[str, _Tie]]] = {}
    for (key, to), tie in found.items():
        pair = _domain_pair(key, to)
        if pair and pair[0] not in matcher.domains:
            groups.setdefault(pair, []).append((key.split(".")[0], tie))
    return [
        Suggestion(
            kind="domain",
            name=old,
            to=new,
            systems=sorted({s for _, tie in ties for s in tie.systems}),
            reason=f"{len(ties)} hosts in {old} have the short name of a machine in {new}: "
            + ", ".join(sorted(host for host, _ in ties)),
            machines=sorted({tie.source_id for _, tie in ties}),
            records=sorted({r for _, tie in ties for r in tie.records}),
        )
        for (old, new), ties in sorted(groups.items())
        if len(ties) > 1
    ]


def _domain_pair(key: str, to: str) -> tuple[str, str] | None:
    """(example.local, example.net) for web-01.example.local -> web-01.example.net."""
    if "." not in key or "." not in to:
        return None
    (short, old), (target, new) = key.split(".", 1), to.split(".", 1)
    return (old, new) if short == target and old != new else None


def _key(record: Record) -> str:
    """The name to give an alias for: the record's own name, as matching reads it."""
    for name in (record.name, *record.hostnames):
        if name.strip():
            return norm_host(name)
    return ""


def _name(ident: dict[str, set[str]]) -> str:
    """The source machine's name as matching knows it (domains mapped): what an alias points at."""
    return min(ident["fqdn"]) if ident["fqdn"] else min(ident["short"], default="")


def _scalar(text: str) -> str:
    if PLAIN.fullmatch(text) and not NUMBER.fullmatch(text) and text not in ("true", "false"):
        return text
    return json.dumps(text)


def _and(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]
