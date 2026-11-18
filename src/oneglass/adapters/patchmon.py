"""PatchMon: every host whose PatchMon agent reports, and when it last did, read through
PatchMon's integration API (/api/v1/api).

Checked against PatchMon v2.1.8 (released 2026-11-06): its integration API guide
(https://patchmon.net/docs/patchmon-api-integrations-guide/integration-api-documentation) and
the server source at that tag (router.go, middleware/api_auth.go, api_scope.go,
handler/api_hosts.go, store/host_status.go). Target 2.1 and later.

Options, besides the shared ones in adapters/http.py (not token_env or token_file):
  url            PatchMon, e.g. https://patchmon.example.net
  username       the API credential's key (patchmon_ae_...); not a secret on its own
  password_env   name of an environment variable that holds the credential's secret
  password_file  path of a file that holds it (one of the two is required)
  max_age_hours  how long ago the agent may have last reported (default 24)
  groups         only hosts in at least one of these host groups (names or ids); PatchMon
                 filters, so an unknown group gives an empty list

A read-only credential: Settings -> Integrations -> Auto-Enrollment & API -> New Token, usage
type API, scope host: get only (never host: delete), an expiry date, and the Oneglass machine's
address under Allowed IPs. The secret is shown once. Never use an agent's X-API-ID/X-API-KEY:
those are what agents report with.

One request: GET /api/v1/api/hosts?include=stats (no paging: PatchMon returns every host).

Each host becomes a Record:
  native_id   host:<id>
  name        hostname, or the friendly name when PatchMon has no hostname
  hostnames   the friendly name too, if it differs and looks like a host name
  ips         ip
  state       reporting (last report within max_age_hours), stale (older), or pending (the
              agent never reported: PatchMon keeps the enrolment time as last_update then)
  attributes  last_report (ISO 8601, UTC), age_hours, note ("last report 3 h ago", shown in
              the finding), os, groups, patchmon_state (PatchMon's own reporting_state, which
              uses its update interval, by default 2 hours), updates, security_updates,
              needs_reboot
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import Field

from ..matching import looks_like_hostname, norm_ip
from ..models import AttrValue, Record
from .backup_file import age_text
from .base import Adapter, AdapterError, parse_options, register
from .http import Api, BasicAuthOptions

PATH = "/api/v1/api/hosts"


def now() -> datetime:
    return datetime.now(UTC)


class PatchmonOptions(BasicAuthOptions):
    max_age_hours: float = Field(default=24, gt=0)
    groups: list[str] = Field(default_factory=list)


@register("patchmon")
class Patchmon(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, PatchmonOptions, options)

    def fetch(self) -> list[Record]:
        params: dict[str, Any] = {"include": "stats"}
        if self.settings.groups:
            params["hostgroup"] = ",".join(self.settings.groups)
        hints = {
            401: "check the key and secret, and that the credential is active, not expired "
            "and of usage type API",
            403: "give the credential the scope host: get, and allow the Oneglass machine's "
            "address in its Allowed IPs",
        }
        login = self.settings.login(self.name)
        with Api(self.name, self.settings, basic=login, hints=hints) as api:
            answer = api.get(PATH, params)
        hosts = answer.get("hosts") if isinstance(answer, dict) else None
        if not isinstance(hosts, list):
            raise AdapterError(self.name, f"GET {PATH}: the answer has no host list; check url")
        current = now()
        max_age = timedelta(hours=self.settings.max_age_hours)
        return [self._record(host, current, max_age) for host in hosts]

    def _record(self, host: dict[str, Any], current: datetime, max_age: timedelta) -> Record:
        hostid = str(host["id"])
        hostname = str(host.get("hostname") or "").strip()
        friendly = str(host.get("friendly_name") or "").strip()
        name = hostname or friendly or f"host-{hostid}"
        hostnames = (
            [friendly]
            if friendly and friendly.lower() != name.lower() and looks_like_hostname(friendly)
            else []
        )
        ip = norm_ip(str(host.get("ip") or ""))
        attributes: dict[str, AttrValue] = {
            "os": " ".join(str(host.get(k) or "") for k in ("os_type", "os_version")).strip(),
            "groups": [str(g["name"]) for g in host.get("host_groups") or [] if g.get("name")],
            "patchmon_state": str(host.get("reporting_state") or ""),
            "updates": int(host.get("updates_count") or 0),
            "security_updates": int(host.get("security_updates_count") or 0),
            "needs_reboot": bool(host.get("needs_reboot")),
        }
        status = str(host.get("effective_status") or host.get("status") or "")
        if status == "pending":
            state = "pending"
            attributes["note"] = "the agent never reported"
        else:
            last = self._time(host.get("last_update"), hostid)
            age = max(current - last, timedelta(0))
            state = "reporting" if age <= max_age else "stale"
            attributes["last_report"] = last.isoformat()
            attributes["age_hours"] = int(age.total_seconds() // 3600)
            attributes["note"] = f"last report {age_text(age)} ago"
        return Record(
            system=self.name,
            native_id=f"host:{hostid}",
            name=name,
            hostnames=hostnames,
            ips=[ip] if ip else [],
            state=state,
            attributes=attributes,
        )

    def _time(self, value: Any, hostid: str) -> datetime:
        """last_update: RFC 3339 (2026-11-18T09:12:44Z), UTC when it has no offset."""
        try:
            when = datetime.fromisoformat(str(value))
        except ValueError as exc:
            raise AdapterError(
                self.name, f"host {hostid}: last_update is not a time; check the PatchMon version"
            ) from exc
        return when if when.tzinfo else when.replace(tzinfo=UTC)
