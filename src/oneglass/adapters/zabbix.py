"""Zabbix: every host, read with host.get through the Zabbix JSON-RPC API.

Checked against the Zabbix 7.0 LTS docs (and the 7.2 and 7.4 API changes) in November 2026:
https://www.zabbix.com/documentation/7.0/en/manual/api. Target 7.0 and later; the token goes in
the Authorization header (6.4+), as 7.2 dropped the auth property.

Options, besides the shared ones in adapters/http.py:
  url         the frontend, e.g. https://zabbix.example.net or https://example.net/zabbix
              (without api_jsonrpc.php)
  token_env   name of an environment variable that holds an API token (or token_file)
  groups      only hosts in at least one of these host groups (by name), e.g. [Linux servers],
              so that network devices or web checks do not show up as orphans

A read-only token: a user role with API access and an allow list of only host.get (Users → User
roles → API methods: Allow list), User type "User", in a user group with Read on the host groups
to check; then Users → API tokens, with an expiry date. Zabbix silently leaves out the hosts the
user may not read, so a group without Read gives a list with machines missing.

Each host (not templates) becomes a Record:
  native_id   host:<hostid>
  name        the host name (technical name, e.g. web-01 or web-01.example.net)
  hostnames   the visible name if it differs and is a full name (web-01.example.net: with a
              dot, so that a visible name such as "Database" matches nothing); the DNS
              names of its interfaces
  ips         the IPs of its interfaces
  macs        the MACs written in MAC address A and B of its inventory, if inventory is on
  state       disabled (not monitored); else available, unavailable or unknown: whether the
              Zabbix agent answers (a passive agent interface, or active checks), and for hosts
              without agent, their other interfaces (SNMP, IPMI, JMX)
  attributes  visible_name, monitored, in_maintenance, discovered, groups, tags (key=value)
"""

from __future__ import annotations

from typing import Any

from pydantic import Field, field_validator, model_validator

from ..matching import looks_like_hostname, macs_in
from ..models import Record
from .base import Adapter, AdapterError, parse_options, register
from .http import Api, HttpOptions

PATH = "/api_jsonrpc.php"
HOST_FIELDS = [
    "hostid",
    "host",
    "name",
    "status",
    "maintenance_status",
    "flags",
    "active_available",
]
INTERFACE_FIELDS = ["type", "ip", "dns", "available"]
AGENT = "1"  # interface type: 1 agent, 2 SNMP, 3 IPMI, 4 JMX
AVAILABLE, UNAVAILABLE = "1", "2"  # interface available and host active_available; 0 is unknown


class ZabbixOptions(HttpOptions):
    groups: list[str] = Field(default_factory=list)

    @field_validator("url")
    @classmethod
    def _frontend(cls, url: str) -> str:
        if url.rstrip("/").endswith(".php"):
            raise ValueError("is the frontend's address, without api_jsonrpc.php")
        return url

    @model_validator(mode="after")
    def _token(self) -> ZabbixOptions:
        if self.token_env is None and self.token_file is None:
            raise ValueError("set token_env or token_file: Zabbix needs an API token")
        return self


@register("zabbix")
class Zabbix(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, ZabbixOptions, options)

    def fetch(self) -> list[Record]:
        params = {
            "output": HOST_FIELDS,
            "selectInterfaces": INTERFACE_FIELDS,
            "selectInventory": ["macaddress_a", "macaddress_b"],
            "selectHostGroups": ["name"],
            "selectTags": ["tag", "value"],
            "sortfield": "hostid",
        }
        hints = {
            401: "check the token",
            403: "check the token, and that its user role allows API access",
        }
        with Api(self.name, self.settings, hints=hints) as api:
            answer = api.post(
                PATH, json={"jsonrpc": "2.0", "method": "host.get", "params": params, "id": 1}
            )
        hosts = self._result(answer)
        wanted = set(self.settings.groups)
        records = []
        for host in hosts:
            groups = [str(g.get("name", "")) for g in _dicts(host.get("hostgroups"))]
            if wanted and not wanted & set(groups):
                continue
            records.append(self._record(host, groups))
        return records

    def _result(self, answer: Any) -> list[dict[str, Any]]:
        if not isinstance(answer, dict):
            raise AdapterError(self.name, f"POST {PATH}: the answer is not JSON-RPC; check url")
        if isinstance(answer.get("error"), dict):
            raise AdapterError(self.name, f"host.get failed: {_describe(answer['error'])}")
        result = answer.get("result")
        if not isinstance(result, list) or not all(isinstance(h, dict) for h in result):
            raise AdapterError(self.name, f"POST {PATH}: the answer has no host list; check url")
        return result

    def _record(self, host: dict[str, Any], groups: list[str]) -> Record:
        hostid, name = str(host.get("hostid") or ""), str(host.get("host") or "")
        if not hostid or not name:
            raise AdapterError(self.name, "host.get returned a host without hostid or host")
        visible = str(host.get("name") or "")
        interfaces = _dicts(host.get("interfaces"))
        full_name = "." in visible and looks_like_hostname(visible)
        hostnames = [visible] if visible != name and full_name else []
        ips: list[str] = []
        for interface in interfaces:
            dns = str(interface.get("dns") or "").strip()
            ip = str(interface.get("ip") or "").strip()
            if dns and dns not in hostnames and dns != name:
                hostnames.append(dns)
            if ip and ip not in ips:
                ips.append(ip)
        inventory = host.get("inventory")  # [] or {} when inventory is off
        macs: list[str] = []
        if isinstance(inventory, dict):
            for key in ("macaddress_a", "macaddress_b"):
                for mac in macs_in(str(inventory.get(key) or "")):
                    if mac not in macs:
                        macs.append(mac)
        monitored = str(host.get("status")) == "0"
        return Record(
            system=self.name,
            native_id=f"host:{hostid}",
            name=name,
            hostnames=hostnames,
            ips=ips,
            macs=macs,
            state=_state(host, interfaces) if monitored else "disabled",
            attributes={
                "visible_name": visible,
                "monitored": monitored,
                "in_maintenance": str(host.get("maintenance_status")) == "1",
                "discovered": str(host.get("flags")) == "4",
                "groups": groups,
                "tags": [
                    f"{t.get('tag', '')}={t.get('value', '')}" if t.get("value") else str(t["tag"])
                    for t in _dicts(host.get("tags"))
                    if t.get("tag")
                ],
            },
        )


def _state(host: dict[str, Any], interfaces: list[dict[str, Any]]) -> str:
    """available, unavailable or unknown. The agent decides when there is one (a passive agent
    interface, or active checks that report); else the host's other interfaces do."""
    agent = [str(i.get("available")) for i in interfaces if str(i.get("type")) == AGENT]
    agent.append(str(host.get("active_available")))
    others = [str(i.get("available")) for i in interfaces if str(i.get("type")) != AGENT]
    for signals in (agent, others):
        if AVAILABLE in signals:
            return "available"
        if UNAVAILABLE in signals:
            return "unavailable"
    return "unknown"


def _describe(error: dict[str, Any]) -> str:
    message = str(error.get("message") or "error").rstrip(".")
    data = str(error.get("data") or "").rstrip(".")
    text = f"{message}: {data}" if data else message
    if "authoriz" in text.lower() or "token" in text.lower() or "session" in text.lower():
        text += (
            "; check the token (not expired or disabled), and that its user role allows API "
            "access and host.get"
        )
    elif "no permissions" in text.lower():
        text += "; check that the user role allows host.get"
    return text


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []
