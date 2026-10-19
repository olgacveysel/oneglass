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
from collections.abc import Sequence
from dataclasses import dataclass, field

from .models import Record

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

KIND_ORDER = ("uuid", "mac", "fqdn", "ip", "short")
HARD_KINDS = ("uuid", "mac", "ip")  # what a machine has, as opposed to what it is called
# Every Docker host has 172.17.0.1 on its default bridge. More: matching.ignore_ips in the config.
IGNORED_NETWORKS = (ipaddress.ip_network("172.17.0.0/16"),)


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


def norm_uuid(uuid: str) -> str:
    return uuid.strip().strip("{}").lower()


# The informative_* checks say whether a value can tell one machine from another. Values that many
# machines have would only ever produce false matches or make a whole step ambiguous.


def informative_uuid(uuid: str) -> bool:
    digits = set(uuid.replace("-", ""))
    return bool(digits) and digits != {"0"} and digits != {"f"}  # placeholders: all 0, all f


def informative_mac(mac: str) -> bool:
    # all-zero; multicast and broadcast (lowest bit of the first byte) belong to no single NIC
    return mac != "00:00:00:00:00:00" and not int(mac[:2], 16) & 1


def informative_ip(ip: str, ignored: Sequence[IPNetwork]) -> bool:
    address = ipaddress.ip_address(ip)
    if address.is_loopback or address.is_link_local or address.is_unspecified:
        return False
    if address.is_multicast:
        return False
    return not any(address in network for network in ignored)


def identity(
    record: Record, aliases: dict[str, str], ignored: Sequence[IPNetwork] = IGNORED_NETWORKS
) -> dict[str, set[str]]:
    """All the normalized identity values a record offers, grouped by kind, without the ones that
    cannot tell machines apart."""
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
        "uuid": {u for u in map(norm_uuid, record.uuids) if informative_uuid(u)},
        "mac": {m for m in map(norm_mac, record.macs) if m and informative_mac(m)},
        "fqdn": {h for h in hosts if "." in h},
        "ip": {i for i in ips if informative_ip(i, ignored)},
        "short": {h.split(".")[0] for h in hosts},
    }


@dataclass
class Match:
    record: Record
    source_id: str | None  # set when exactly one source asset matched
    reason: str = ""  # which kind of evidence decided it
    candidates: list[str] = field(default_factory=list)  # set when ambiguous


class Matcher:
    def __init__(
        self,
        sources: list[Record],
        aliases: dict[str, str] | None = None,
        ignore_ips: Sequence[IPNetwork] = (),
    ) -> None:
        # aliases: {"PRODAPI007": "prod-api-07.example.net"} (odd name -> the name the source uses)
        self.aliases = {norm_host(k): norm_host(v) for k, v in (aliases or {}).items()}
        self.ignored = (*IGNORED_NETWORKS, *ignore_ips)
        self._index: dict[str, dict[str, set[str]]] = {kind: {} for kind in KIND_ORDER}
        for source in sources:
            for kind, values in identity(source, self.aliases, self.ignored).items():
                for value in values:
                    self._index[kind].setdefault(value, set()).add(source.native_id)
        # An IP, MAC or UUID on several source machines (a VIP, a cloned VM) cannot tell them
        # apart: forget it, so it never makes a step ambiguous.
        for kind in HARD_KINDS:
            shared = [value for value, ids in self._index[kind].items() if len(ids) > 1]
            for value in shared:
                del self._index[kind][value]

    def match(self, record: Record) -> Match:
        ident = identity(record, self.aliases, self.ignored)
        for kind in KIND_ORDER:
            found: set[str] = set()
            for value in ident[kind]:
                found |= self._index[kind].get(value, set())
            if len(found) == 1:
                return Match(record, next(iter(found)), reason=kind)
            if len(found) > 1:
                return Match(record, None, reason=kind, candidates=sorted(found))
        return Match(record, None)
