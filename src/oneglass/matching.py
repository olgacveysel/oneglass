"""Identity matching: decide which record in system B is the same machine as an asset in the source.

Strongest evidence first: uuid, mac, fqdn, ip, short hostname. The first level that produces any
candidate decides. Several candidates means AMBIGUOUS: we never guess, because a wrong guess hides
a real gap. One candidate is a match only if nothing else on the record contradicts it; a
contradiction is AMBIGUOUS too ("conflicting evidence").

Values that cannot tell machines apart (loopback IPs, placeholder UUIDs, an IP that several source
machines share) are ignored, and an IP the source does not know is no evidence either way. Use
`aliases` in the config to resolve odd names, and `matching.domains` for a whole domain that
stands for another. Known limits: docs/ROADMAP.md.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping, Sequence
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


HOSTNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*")
# a MAC written as six pairs with : or - (or none), or as three groups of four with dots
MAC = re.compile(
    r"(?<![0-9A-Fa-f:.-])"
    r"(?:[0-9A-Fa-f]{2}(?P<sep>[:-]?)[0-9A-Fa-f]{2}(?:(?P=sep)[0-9A-Fa-f]{2}){4}"
    r"|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})"
    r"(?![0-9A-Fa-f:.-])"
)


def looks_like_hostname(text: str) -> bool:
    """Letters, digits, dots and dashes, as a host or domain name has: "web-01", "web-01.ex.net"."""
    return bool(HOSTNAME.fullmatch(text))


def macs_in(text: str) -> list[str]:
    """The MACs written in a free text (an inventory field), normalized; none from text that
    only happens to hold twelve hex digits, such as "Dell R640 bay 12"."""
    return [norm_mac(match.group()) for match in MAC.finditer(text)]


def norm_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip.strip().split("/")[0]))
    except ValueError:
        return ""


def norm_uuid(uuid: str) -> str:
    return uuid.strip().strip("{}").lower()


# The informative_* checks say whether a value can tell one machine from another. Values that many
# machines have would only ever produce false matches or make a whole step ambiguous.


def byte_swapped_uuid(uuid: str) -> str:
    """The same SMBIOS UUID in the other byte order of its first three groups: vCenter says
    4238d4b6-0090-3e75-9406-b310eafa2b1e, Windows (and Linux on SMBIOS 2.6 and later)
    b6d43842-9000-753e-9406-b310eafa2b1e. "" for anything that is not a UUID."""
    parts = norm_uuid(uuid).split("-")
    if [len(p) for p in parts] != [8, 4, 4, 4, 12] or not all(
        c in "0123456789abcdef" for p in parts for c in p
    ):
        return ""
    swapped = ["".join(reversed([p[i : i + 2] for i in range(0, len(p), 2)])) for p in parts[:3]]
    return "-".join([*swapped, *parts[3:]])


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


def map_domain(host: str, domains: Mapping[str, str]) -> str:
    """The host in the domain matching.domains maps its own to, if any; the longest domain wins.
    Whole labels only: example.local never matches badexample.local."""
    for domain in sorted(domains, key=len, reverse=True):
        if host.endswith("." + domain):
            return host[: -len(domain)] + domains[domain]
    return host


def identity(
    record: Record,
    aliases: dict[str, str],
    ignored: Sequence[IPNetwork] = IGNORED_NETWORKS,
    domains: Mapping[str, str] | None = None,
) -> dict[str, set[str]]:
    """All the normalized identity values a record offers, grouped by kind, without the ones that
    cannot tell machines apart."""
    hosts: set[str] = set()
    ips = {i for i in map(norm_ip, record.ips) if i}
    for name in [record.name, *record.hostnames]:
        if not name.strip():
            continue
        # an alias names one host, so it wins over the mapping of its whole domain
        host = aliases.get(norm_host(name)) or map_domain(norm_host(name), domains or {})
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
    conflict: str = ""  # set when ambiguous because evidence on the record disagrees


LABELS = {"uuid": "uuid", "mac": "mac", "fqdn": "name", "ip": "ip", "short": "short name"}


class Matcher:
    def __init__(
        self,
        sources: list[Record],
        aliases: dict[str, str] | None = None,
        ignore_ips: Sequence[IPNetwork] = (),
        short_names: bool = True,
        domains: Mapping[str, str] | None = None,
    ) -> None:
        # aliases: {"PRODAPI007": "prod-api-07.example.net"} (odd name -> the name the source uses)
        self.aliases = {norm_host(k): norm_host(v) for k, v in (aliases or {}).items()}
        self.ignored = (*IGNORED_NETWORKS, *ignore_ips)
        self.short_names = short_names
        self.domains = dict(domains or {})  # {"example.local": "example.net"}, normalized
        self._names = {source.native_id: source.name for source in sources}
        self._identities = {s.native_id: self.identity(s) for s in sources}
        self._index: dict[str, dict[str, set[str]]] = {kind: {} for kind in KIND_ORDER}
        for source_id, ident in self._identities.items():
            for kind, values in ident.items():
                for value in values:
                    self._index[kind].setdefault(value, set()).add(source_id)
        # Every full name, IP, MAC or UUID that several source machines have, e.g. to warn when
        # one machine is listed by two sources.
        self.shared = {
            (kind, value): set(ids)
            for kind in ("uuid", "mac", "fqdn", "ip")
            for value, ids in self._index[kind].items()
            if len(ids) > 1
        }
        # An IP, MAC or UUID on several source machines (a VIP, a cloned VM) cannot tell them
        # apart: forget it, so it never makes a step ambiguous or a match look contradicted.
        self._shared: dict[str, set[str]] = {}
        for kind in HARD_KINDS:
            self._shared[kind] = {v for v, ids in self._index[kind].items() if len(ids) > 1}
            for value in self._shared[kind]:
                del self._index[kind][value]
            for ident in self._identities.values():
                ident[kind] -= self._shared[kind]

    def identity(self, record: Record) -> dict[str, set[str]]:
        """The record's identity values as this matcher sees them: aliases and domains applied."""
        return identity(record, self.aliases, self.ignored, self.domains)

    def match(self, record: Record) -> Match:
        ident = self.identity(record)
        for kind in HARD_KINDS:
            ident[kind] -= self._shared[kind]
        found = {kind: self._lookup(kind, ident[kind]) for kind in KIND_ORDER}
        if not self.short_names:
            found["short"] = set()
        elif ident["fqdn"]:
            # a short name never links two machines whose full names say they are different
            found["short"] = {c for c in found["short"] if self._same_or_no_fqdn(c, ident)}
        for kind in KIND_ORDER:
            if len(found[kind]) > 1:
                return Match(record, None, reason=kind, candidates=sorted(found[kind]))
            if found[kind]:
                [chosen] = found[kind]
                return self._unless_contradicted(record, chosen, kind, ident, found)
        return Match(record, None)

    def _lookup(self, kind: str, values: set[str]) -> set[str]:
        found: set[str] = set()
        for value in values:
            found |= self._index[kind].get(value, set())
        return found

    def _same_or_no_fqdn(self, source_id: str, ident: dict[str, set[str]]) -> bool:
        theirs = self._identities[source_id]["fqdn"]
        return not theirs or bool(theirs & ident["fqdn"])

    def _unless_contradicted(
        self,
        record: Record,
        chosen: str,
        decided_by: str,
        ident: dict[str, set[str]],
        found: dict[str, set[str]],
    ) -> Match:
        """One candidate is a match only if nothing else on the record says otherwise: another
        identifier that points to a different source machine, or a UUID or MAC that both sides
        have but do not share. An IP the source does not know is no evidence (NAT, DHCP)."""
        evidence = [f"{LABELS[decided_by]} says {self._names[chosen]}"]
        others: set[str] = set()
        for kind in KIND_ORDER:
            # the deciding kind agrees by definition; a full name speaks for the short name too
            if kind == decided_by or (kind == "short" and found["fqdn"]):
                continue
            if found[kind] and chosen not in found[kind]:
                others |= found[kind]
                names = " or ".join(sorted(self._names[o] for o in found[kind]))
                evidence.append(f"{LABELS[kind]} says {names}")
            elif kind in ("uuid", "mac") and ident[kind] and not found[kind]:
                if self._identities[chosen][kind]:  # both sides have one, and they differ
                    evidence.append(f"{LABELS[kind]} differs")
        if len(evidence) == 1:
            return Match(record, chosen, reason=decided_by)
        conflict = "conflicting evidence: " + ", ".join(evidence)
        return Match(
            record, None, reason=decided_by, candidates=sorted({chosen, *others}), conflict=conflict
        )
