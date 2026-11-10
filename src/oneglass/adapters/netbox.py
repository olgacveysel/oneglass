"""NetBox: virtual machines and devices, read through NetBox's REST API. Usable as the source
(the machines that should exist) or as a system checked against one.

Checked against NetBox's docs, source and release notes up to v4.7.4 in November 2026; for
NetBox 4.2 and later. Lists ask only for the fields used (`fields=`, since 4.0) and follow the
`next` links, on the configured url only.

Options, besides the shared ones in adapters/http.py:
  url              NetBox's root, e.g. https://netbox.example.net
  token_env        or token_file: an API token. v2 tokens (nbt_..., NetBox 4.5 and later) go as
                   Bearer, v1 tokens as Token (deprecated since 4.6, gone in 5.0). Without one,
                   NetBox must allow anonymous reads (LOGIN_REQUIRED off).
  virtual_machines read virtualization/virtual-machines, default true
  devices          read dcim/devices, default true
  filters          NetBox filters for both lists, e.g. {status: [active, planned], site: fsn1,
                   role: server, tag: prod}; slugs, as in NetBox's own API. (cluster filters
                   differ: VMs take cluster names, devices only cluster_id.)
  dns_names        also read the DNS names of every IP assigned to them (one more list), default
                   true; the primary IPs' DNS names are read either way
  uuid_field       a custom field that holds the machine's UUID, if your team keeps one
  page_size        objects per request, default 1000 (NetBox's MAX_PAGE_SIZE)

Make the token read-only: a user whose permissions only View devices, virtual machines and IP
addresses, and a token without "write enabled". NetBox answers 403, not 401, for a wrong or
missing token. A user who may not view VMs or devices gets an empty list instead, with no error:
every machine would then look missing, so check new tokens with `oneglass show`.

Devices without a name (patch panels and the like) are left out, with a warning. MAC addresses
are not read: they are objects of their own since 4.2, and the platforms report them anyway.

Each VM or device becomes a Record:
  native_id   vm:<id> or device:<id> (VM 5 and device 5 are different objects)
  name        name
  hostnames   the DNS names of the primary IPs, and of every assigned IP (dns_names)
  ips         the primary IPv4 and IPv6 addresses
  uuids       the uuid_field custom field, if set
  state       status: active, planned, staged, offline, failed, decommissioning, inventory...
  attributes  kind (vm or device), status, and the slugs of site, role, tenant and platform, the
              cluster's name, the tags' slugs; only those that are set
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from typing import Any

from pydantic import Field, field_validator

from ..models import AttrValue, Record
from .base import Adapter, parse_options, read_secret, register
from .http import Api, HttpOptions

log = logging.getLogger(__name__)

FIELDS = (
    "id,name,status,primary_ip4,primary_ip6,site,cluster,role,tenant,platform,tags,custom_fields"
)
IP_FIELDS = "address,dns_name,assigned_object_type,assigned_object"
KINDS = {  # kind (the native id prefix): its list, and its key in the interface an IP sits on
    "vm": ("/api/virtualization/virtual-machines/", "virtual_machine"),
    "device": ("/api/dcim/devices/", "device"),
}
FILTER_NAME = re.compile(r"[a-z][a-z0-9_]*")  # goes into the query string as a parameter name
HINTS = {
    403: "check the token (NetBox answers 403 for a wrong or missing token too) and that its "
    "user may view virtual machines, devices and IP addresses",
}


class NetboxOptions(HttpOptions):
    virtual_machines: bool = True
    devices: bool = True
    filters: dict[str, str | list[str]] = Field(default_factory=dict)
    dns_names: bool = True
    uuid_field: str | None = None
    page_size: int = Field(default=1000, gt=0)

    @field_validator("filters")
    @classmethod
    def _filter_names(cls, filters: dict[str, str | list[str]]) -> dict[str, str | list[str]]:
        if not all(FILTER_NAME.fullmatch(name) for name in filters):
            raise ValueError("filter names are NetBox's, e.g. status, site, role, tag")
        return filters


@register("netbox")
class Netbox(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, NetboxOptions, options)

    def fetch(self) -> list[Record]:
        token = read_secret(self.name, "token", self.settings.token_env, self.settings.token_file)
        v2 = token is not None and token.get_secret_value().startswith("nbt_")
        kinds = [
            k
            for k, on in (("vm", self.settings.virtual_machines), ("device", self.settings.devices))
            if on
        ]
        scheme = "Bearer" if v2 else "Token"
        with Api(self.name, self.settings, scheme=scheme, hints=HINTS, token=token) as api:
            objects = {kind: list(self._list(api, kind)) for kind in kinds}
            dns = self._dns_names(api) if self.settings.dns_names else {}
        records: list[Record] = []
        unnamed = 0
        for kind, items in objects.items():
            for item in items:
                if not item.get("name"):
                    unnamed += 1
                    continue
                records.append(self._record(kind, item, dns.get(f"{kind}:{item.get('id')}", [])))
        if unnamed:
            noun = "device has" if unnamed == 1 else "devices have"
            log.warning("%s: %d %s no name and was left out", self.name, unnamed, noun)
        return records

    def _list(self, api: Api, kind: str) -> Iterator[Any]:
        path, _ = KINDS[kind]
        params: dict[str, Any] = {
            **self.settings.filters,
            "fields": FIELDS,
            "limit": self.settings.page_size,
        }
        return api.follow_next(path, items="results", params=params)

    def _dns_names(self, api: Api) -> dict[str, list[str]]:
        """vm:<id> or device:<id> -> the DNS names of the IPs assigned to its interfaces."""
        names: dict[str, list[str]] = {}
        params = {
            "fields": IP_FIELDS,
            "assigned_to_interface": "true",
            "limit": self.settings.page_size,
        }
        for ip in api.follow_next("/api/ipam/ip-addresses/", items="results", params=params):
            dns_name = (ip.get("dns_name") or "").strip()
            interface = ip.get("assigned_object") or {}
            for kind, (_, parent) in KINDS.items():
                owner = interface.get(parent) if isinstance(interface, dict) else None
                if dns_name and isinstance(owner, dict) and owner.get("id") is not None:
                    names.setdefault(f"{kind}:{owner['id']}", []).append(dns_name)
        return names

    def _record(self, kind: str, item: dict[str, Any], dns: list[str]) -> Record:
        primary = [item.get("primary_ip4"), item.get("primary_ip6")]
        ips = [str(ip["address"]).split("/")[0] for ip in primary if ip and ip.get("address")]
        hostnames: list[str] = []
        for name in [*(ip.get("dns_name") for ip in primary if ip), *dns]:
            if name and name.lower() not in (h.lower() for h in hostnames):
                hostnames.append(name.lower())
        status = str((item.get("status") or {}).get("value", ""))
        attributes: dict[str, AttrValue] = {"kind": kind, "status": status}
        for key in ("site", "role", "tenant", "platform"):
            if item.get(key):
                attributes[key] = str(item[key].get("slug") or item[key].get("name", ""))
        if item.get("cluster"):
            attributes["cluster"] = str(item["cluster"].get("name", ""))
        attributes["tags"] = [
            str(t.get("slug") or t.get("name", "")) for t in item.get("tags") or []
        ]
        uuids: list[str] = []
        if self.settings.uuid_field:
            value = (item.get("custom_fields") or {}).get(self.settings.uuid_field)
            if isinstance(value, str) and value.strip():
                uuids.append(value.strip())
        return Record(
            system=self.name,
            native_id=f"{kind}:{item['id']}",
            name=str(item["name"]),
            hostnames=hostnames,
            ips=ips,
            uuids=uuids,
            state=status or "present",
            attributes=attributes,
        )
