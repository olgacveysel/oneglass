"""Icinga 2: every host object, read through the Icinga 2 REST API.

Checked against the Icinga 2 v2.16.5 docs and source in October 2026. Run 2.16.2 or later: it
fixes critical security issues.

Options, besides the shared ones in adapters/http.py (not token_env or token_file):
  url            the API, e.g. https://icinga-master.example.net:5665. Use the node name: the
                 certificates of Icinga's own CA name the node, not its IP.
  ca_file        Icinga's CA, from /var/lib/icinga2/certs/ca.crt on the master
  username       an ApiUser
  password_env   name of an environment variable that holds its password
  password_file  path of a file that holds its password (one of the two is required)
  groups         only hosts in at least one of these host groups, e.g. [linux-servers], so that
                 website or switch checks do not show up as orphans

A read-only ApiUser, e.g. in /etc/icinga2/conf.d/api-users.conf (keep the password out of any
repository):

    object ApiUser "oneglass" {
      password = "..."
      permissions = [ "objects/query/Host" ]
    }

It can read hosts and change nothing. To hide hosts on the Icinga side instead of with groups:

    permissions = [ {
      permission = "objects/query/Host"
      filter = {{ "linux-servers" in host.groups }}
    } ]

Oneglass never sends a filter= query: from Icinga 2.17 on that needs another permission.

Each host becomes a Record:
  native_id   host:<name>
  name        the host object name (often the FQDN)
  hostnames   display_name if it looks like a hostname; address or address6 if they are names
  ips         address and address6 if they are IP addresses
  state       pending (never checked: Icinga itself reports such a host as DOWN), unreachable,
              up or down
  attributes  groups, in_downtime, acknowledged
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import Field

from ..matching import norm_ip
from ..models import Record
from .base import Adapter, AdapterError, parse_options, register
from .http import Api, BasicAuthOptions

PATH = "/v1/objects/hosts"
ATTRS = [  # only what is needed: Icinga answers with every attribute otherwise
    "name",
    "display_name",
    "address",
    "address6",
    "groups",
    "state",
    "last_check",
    "last_reachable",
    "downtime_depth",
    "acknowledgement",
]
HOSTNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*")


class Icinga2Options(BasicAuthOptions):
    groups: list[str] = Field(default_factory=list)


@register("icinga2")
class Icinga2(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, Icinga2Options, options)

    def fetch(self) -> list[Record]:
        with Api(self.name, self.settings, basic=self.settings.login(self.name)) as api:
            answer = api.get(PATH, {"attrs": ATTRS})
        results = answer.get("results") if isinstance(answer, dict) else None
        if not isinstance(results, list):
            raise AdapterError(self.name, f"GET {PATH}: the answer has no results; check url")
        wanted = set(self.settings.groups)
        records = []
        for entry in results:
            attrs = self._attrs(entry)
            groups = [str(group) for group in attrs.get("groups") or []]
            if wanted and not wanted & set(groups):
                continue
            records.append(self._record(entry, attrs, groups))
        return records

    def _attrs(self, entry: Any) -> dict[str, Any]:
        if isinstance(entry, dict) and isinstance(entry.get("attrs"), dict):
            attrs: dict[str, Any] = entry["attrs"]
            return attrs
        if isinstance(entry, dict) and "code" in entry:  # e.g. an attribute this Icinga lacks
            raise AdapterError(
                self.name,
                f"GET {PATH}: Icinga answered with an error (code {_number(entry['code']):g}) "
                "instead of a host; check the Icinga version",
            )
        raise AdapterError(self.name, f"GET {PATH}: a result without attrs; check url")

    def _record(self, entry: dict[str, Any], attrs: dict[str, Any], groups: list[str]) -> Record:
        name = str(entry.get("name") or attrs.get("name") or "")
        if not name:
            raise AdapterError(self.name, f"GET {PATH}: a host without a name; check url")
        hostnames: list[str] = []
        ips: list[str] = []
        display = str(attrs.get("display_name") or "")
        if display != name and HOSTNAME.fullmatch(display):
            hostnames.append(display)
        for key in ("address", "address6"):
            value = str(attrs.get(key) or "").strip()
            if value:
                (ips if norm_ip(value) else hostnames).append(value)
        return Record(
            system=self.name,
            native_id=f"host:{name}",
            name=name,
            hostnames=hostnames,
            ips=ips,
            state=_state(attrs),
            attributes={
                "groups": groups,
                "in_downtime": _number(attrs.get("downtime_depth")) > 0,
                "acknowledged": _number(attrs.get("acknowledgement")) > 0,
            },
        )


def _state(attrs: dict[str, Any]) -> str:
    """pending, unreachable, up or down. Icinga reports a host that was never checked as DOWN,
    so pending comes first; unreachable is a separate flag, not a state."""
    if _number(attrs.get("last_check"), default=-1) <= 0:
        return "pending"
    if attrs.get("last_reachable") is False:
        return "unreachable"
    return "up" if _number(attrs.get("state"), default=1) == 0 else "down"


def _number(value: Any, default: float = 0) -> float:
    """Icinga sends numbers as floats (state 0.0)."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return default
    return float(value)
