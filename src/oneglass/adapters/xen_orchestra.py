"""Xen Orchestra: the VMs of every XCP-ng pool that one Xen Orchestra (XOA) manages, read through
its REST API (/rest/v0).

Checked against https://docs.xen-orchestra.com/automation/restapi and the Xen Orchestra source
in October 2026 (XO 6.9, XCP-ng 8.3). XCP-ng's own docs advise building on this API rather than
on XAPI, the hosts' API; on an XCP-ng host there is in effect only root, which is not read-only.

Options, besides the shared ones in adapters/http.py (not token_env or token_file):
  url            Xen Orchestra, e.g. https://xoa.example.net
  ca_file        its certificate or CA: XOA uses a self-signed certificate unless replaced
  username       a Xen Orchestra user with the built-in "Read only" role
  password_env   name of an environment variable that holds its password
  password_file  path of a file that holds its password (one of the two is required)

Give the user the "Read only" role: copy the role template with POST
/rest/v0/acl-roles/<template-id>/actions/copy, then assign it with PUT
/rest/v0/acl-roles/<role-id>/users/<user-id> (roles are managed through the REST API only). On
XOA, roles need the Essential+ bundle or higher. Xen Orchestra silently leaves out whatever the
user may not read, so a too narrow role gives a list with machines missing.

Before reading VMs, every enabled pool connection must be connected: the VMs of a disconnected
pool would be missing from the list, which hides their gaps. A user that cannot see the pool
connections at all gets a warning instead.

Each VM becomes a Record (templates, snapshots and dom0 are not VMs in this API):
  native_id   vm:<uuid>
  name        name_label
  uuids       the VM's UUID
  ips         the addresses the guest tools report (none without them, or when halted)
  macs        the MACs of its network interfaces
  state       running, halted, suspended or paused
  attributes  running (true/false, the same on every VM platform), power_state, pool (its
              name), tags
"""

from __future__ import annotations

import logging
from typing import Any

from ..models import Record
from .base import Adapter, AdapterError, parse_options, register
from .http import Api, BasicAuthOptions

log = logging.getLogger(__name__)

VM_FIELDS = "id,uuid,name_label,power_state,addresses,tags,$pool"


@register("xen-orchestra")
class XenOrchestra(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, BasicAuthOptions, options)

    def fetch(self) -> list[Record]:
        with Api(self.name, self.settings, basic=self.settings.login(self.name)) as api:
            self._check_pools(self._list(api, "servers", "label,host,enabled,status"))
            pools = {
                p["id"]: str(p.get("name_label") or p["id"])
                for p in self._list(api, "pools", "id,name_label")
                if "id" in p
            }
            macs: dict[str, list[str]] = {}
            for vif in self._list(api, "vifs", "MAC,$VM"):
                if vif.get("MAC") and vif.get("$VM"):
                    macs.setdefault(str(vif["$VM"]), []).append(str(vif["MAC"]))
            return [self._record(vm, pools, macs) for vm in self._list(api, "vms", VM_FIELDS)]

    def _list(self, api: Api, collection: str, fields: str) -> list[dict[str, Any]]:
        answer = api.get(f"/rest/v0/{collection}", {"fields": fields})
        if not isinstance(answer, list) or not all(isinstance(item, dict) for item in answer):
            raise AdapterError(
                self.name,
                f"GET /rest/v0/{collection}: the answer is not a list of objects; check url",
            )
        return answer

    def _check_pools(self, servers: list[dict[str, Any]]) -> None:
        if not servers:
            log.warning(
                "%s: this user cannot see Xen Orchestra's pool connections, so a disconnected "
                "pool (whose VMs would be missing) goes unnoticed; give it the Read only role",
                self.name,
            )
        for server in servers:
            if server.get("enabled") and server.get("status") != "connected":
                label = server.get("label") or server.get("host") or server.get("id")
                raise AdapterError(
                    self.name,
                    f"pool connection '{label}' ({server.get('host')}) is "
                    f"{server.get('status') or 'not connected'}, so its VMs would be missing; "
                    "reconnect it in Xen Orchestra, or disable it there",
                )

    def _record(
        self, vm: dict[str, Any], pools: dict[str, str], macs: dict[str, list[str]]
    ) -> Record:
        uuid = str(vm.get("uuid") or vm.get("id") or "")
        if not uuid:
            raise AdapterError(self.name, "GET /rest/v0/vms: a VM without a uuid; check url")
        ips: list[str] = []
        for value in (vm.get("addresses") or {}).values():
            ips += [ip for ip in str(value).split() if ip not in ips]
        power = str(vm.get("power_state") or "Unknown")
        pool = vm.get("$pool")
        return Record(
            system=self.name,
            native_id=f"vm:{uuid}",
            name=str(vm.get("name_label") or uuid),
            uuids=[uuid],
            ips=ips,
            macs=macs.get(str(vm.get("id") or uuid), []),
            state=power.lower(),
            attributes={
                "running": power == "Running",
                "power_state": power,
                "pool": pools.get(str(pool), str(pool)) if pool else "",
                "tags": [str(tag) for tag in vm.get("tags") or []],
            },
        )
