"""Identity matching: decide which record in system B is the same machine as an asset in the source.

Strongest evidence first: uuid, mac, fqdn, ip, short hostname. The first level that produces any
candidate decides. Exactly one candidate means a match. Several candidates means AMBIGUOUS: we never
guess, because a wrong guess hides a real gap.

Known limits (see docs/ROADMAP.md): a strong key that disagrees with a weaker one is not flagged
yet, and shared IPs (VIPs, NAT) can cause ambiguity. Use `aliases` in the config to resolve odd
names.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from .models import Record

KIND_ORDER = ("uuid", "mac", "fqdn", "ip", "short")


def norm_host(name: str) -> str:
    return name.strip().rstrip(".").lower()


def norm_mac(mac: str) -> str:
    digits = "".join(c for c in mac.lower() if c in "0123456789abcdef")
    if len(digits) != 12:
        return ""
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def norm_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip.strip().split("/")[0]))
    except ValueError:
        return ""


def identity(record: Record, aliases: dict[str, str]) -> dict[str, set[str]]:
    """All the normalized identity values a record offers, grouped by kind."""
    hosts: set[str] = set()
    ips = {i for i in map(norm_ip, record.ips) if i}
    for name in [record.name, *record.hostnames]:
        if not name.strip():
            continue
        host = aliases.get(norm_host(name), norm_host(name))
        if norm_ip(host):  # a name that is an address (Icinga hosts often are) is an IP
            ips.add(norm_ip(host))
        else:
            hosts.add(host)
    return {
        "uuid": {u.strip().lower() for u in record.uuids if u.strip()},
        "mac": {m for m in map(norm_mac, record.macs) if m},
        "fqdn": {h for h in hosts if "." in h},
        "ip": ips,
        "short": {h.split(".")[0] for h in hosts},
    }


@dataclass
class Match:
    record: Record
    source_id: str | None  # set when exactly one source asset matched
    reason: str = ""  # which kind of evidence decided it
    candidates: list[str] = field(default_factory=list)  # set when ambiguous


class Matcher:
    def __init__(self, sources: list[Record], aliases: dict[str, str] | None = None) -> None:
        # aliases: {"PRODAPI007": "prod-api-07.example.net"} (odd name -> the name the source uses)
        self.aliases = {norm_host(k): norm_host(v) for k, v in (aliases or {}).items()}
        self._index: dict[str, dict[str, set[str]]] = {kind: {} for kind in KIND_ORDER}
        for source in sources:
            for kind, values in identity(source, self.aliases).items():
                for value in values:
                    self._index[kind].setdefault(value, set()).add(source.native_id)

    def match(self, record: Record) -> Match:
        ident = identity(record, self.aliases)
        for kind in KIND_ORDER:
            found: set[str] = set()
            for value in ident[kind]:
                found |= self._index[kind].get(value, set())
            if len(found) == 1:
                return Match(record, next(iter(found)), reason=kind)
            if len(found) > 1:
                return Match(record, None, reason=kind, candidates=sorted(found))
        return Match(record, None)
