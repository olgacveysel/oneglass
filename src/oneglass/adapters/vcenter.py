"""VMware vCenter: the VMs of every host and cluster one vCenter Server manages, read through its
REST API (the vSphere Automation API under /api).

Checked against the vSphere Automation API reference for vSphere 8.0 U3 and 9.0 on
developer.broadcom.com, and Broadcom KBs 301570 (4000 VMs per list), 377421 (200 sessions per
user) and 53609 (UUID byte order), in November 2026. Target vCenter 8 and 9. Standalone ESXi
hosts have no such API for VMs: read them through the vCenter that manages them.

Options, besides the shared ones in adapters/http.py (not token_env or token_file):
  url            vCenter, e.g. https://vcenter.example.net
  ca_file        its CA: vCenter's own (download it from https://<vcenter>/certs/download.zip)
                 unless the certificate was replaced
  username       a vCenter user with the built-in Read-only role, e.g. oneglass@vsphere.local
  password_env   name of an environment variable that holds its password
  password_file  path of a file that holds its password (one of the two is required)
  clusters       only VMs on hosts of these clusters (by name), e.g. [prod-cluster]
  guest          ask VMware Tools of running VMs for their hostname and IPs (default true)

The user needs the Read-only role at the vCenter root (Administration > Access Control >
Global Permissions, or the vCenter object's Permissions tab) with "Propagate to children":
vCenter silently leaves out the VMs it may not see.

One run signs in (POST /api/session), lists hosts and clusters, lists the VMs host by host (so
that each gets its host and cluster, and the 4000-VM limit of one list never applies), then
asks for each VM's details and, while it runs, what VMware Tools reports: 1 + 3 requests per
running VM, one after another. It signs out at the end: vCenter allows 200 sessions per user.

Each VM becomes a Record (templates are not VMs in this API; one that slips in is skipped):
  native_id   vm:<id> (vm-1042)
  name        the VM's name in vCenter
  hostnames   the guest's hostname, from VMware Tools
  ips         the guest's IPs, from VMware Tools (none without them, or when off)
  macs        the MACs of its network adapters, and what VMware Tools reports
  uuids       its BIOS UUID as vCenter shows it, and the same UUID with the first three groups
              byte-swapped: Windows, and Linux on VM hardware 13 or later, report that form
              from inside the VM, so a system that reads it there still matches
  state       running, stopped or suspended
  attributes  running (true/false, the same on every VM platform), power_state, host, cluster,
              guest_os, hardware_version, instance_uuid
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Any

from pydantic import Field, SecretStr

from ..matching import byte_swapped_uuid, norm_ip, norm_mac
from ..models import AttrValue, Record
from .base import Adapter, AdapterError, parse_options, register
from .http import Api, BasicAuthOptions

log = logging.getLogger(__name__)

STATES = {"POWERED_ON": "running", "POWERED_OFF": "stopped", "SUSPENDED": "suspended"}
NO_GUEST_DATA = {503}  # VMware Tools not running, or nothing reported yet
GONE = {404}  # a template, or a VM removed while the list was read


class VcenterOptions(BasicAuthOptions):
    clusters: list[str] = Field(default_factory=list)
    guest: bool = True


@register("vcenter")
class Vcenter(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, VcenterOptions, options)

    def fetch(self) -> list[Record]:
        hints = {
            401: "check the username and password",
            403: "give the user the Read-only role at the vCenter root, with Propagate to children",
        }
        with Api(self.name, self.settings, hints=hints) as api:
            token = api.sign_in("/api/session", self.settings.login(self.name))
            if not isinstance(token, str) or not token:
                raise AdapterError(self.name, "POST /api/session gave no session id; check url")
            api.authorize(SecretStr(token), header="vmware-api-session-id")
            try:
                return self._read(api)
            finally:
                api.sign_out("/api/session")

    def _read(self, api: Api) -> list[Record]:
        clusters = {
            c["cluster"]: str(c.get("name") or c["cluster"]) for c in self._list(api, "cluster")
        }
        wanted = set(self.settings.clusters)
        unknown = wanted - set(clusters.values())
        if unknown:
            raise AdapterError(
                self.name, f"clusters: {', '.join(sorted(unknown))} not found in vCenter"
            )
        cluster_of: dict[str, str] = {}
        for cluster_id, name in clusters.items():
            for host in self._list(api, "host", {"clusters": cluster_id}):
                cluster_of[host["host"]] = name
        records: list[Record] = []
        for host in self._list(api, "host"):
            cluster = cluster_of.get(host["host"], "")
            if wanted and cluster not in wanted:
                continue
            host_name = str(host.get("name") or host["host"])
            for vm in self._list(api, "vm", {"hosts": host["host"]}):
                record = self._vm(api, vm, host_name, cluster)
                if record is not None:
                    records.append(record)
        return records

    def _list(
        self, api: Api, kind: str, params: dict[str, str] | None = None
    ) -> list[dict[str, Any]]:
        answer = api.get(f"/api/vcenter/{kind}", params)
        if not isinstance(answer, list) or not all(isinstance(i, dict) for i in answer):
            raise AdapterError(
                self.name, f"GET /api/vcenter/{kind}: the answer is not a list; check url"
            )
        return [item for item in answer if item.get(kind)]  # {"vm": "vm-1042", ...}

    def _vm(self, api: Api, vm: dict[str, Any], host: str, cluster: str) -> Record | None:
        vm_id = str(vm["vm"])
        base = f"/api/vcenter/vm/{vm_id}"
        details = api.get(base, accept=GONE)
        if not isinstance(details, dict) or _is_error(details):
            log.debug("%s: %s is gone or a template; left out", self.name, vm_id)
            return None
        power = str(details.get("power_state") or vm.get("power_state") or "")
        identity = _dict(details.get("identity"))
        uuids: list[str] = []
        bios = str(identity.get("bios_uuid") or "").strip().lower()
        if bios:
            uuids += [u for u in (bios, byte_swapped_uuid(bios)) if u]
        macs: list[str] = []
        nics = _dict(details.get("nics"))
        for nic in nics.values():
            _add(norm_mac(str(_dict(nic).get("mac_address") or "")), macs)
        hostnames: list[str] = []
        ips: list[str] = []
        if self.settings.guest and power == "POWERED_ON":
            self._guest(api, base, hostnames, ips, macs)
        hardware = _dict(details.get("hardware"))
        attributes: dict[str, AttrValue] = {
            "running": power == "POWERED_ON",
            "power_state": power,
            "host": host,
            "cluster": cluster,
            "guest_os": str(details.get("guest_OS") or ""),
            "hardware_version": str(hardware.get("version") or ""),
            "instance_uuid": str(identity.get("instance_uuid") or ""),
        }
        return Record(
            system=self.name,
            native_id=f"vm:{vm_id}",
            name=str(details.get("name") or vm.get("name") or vm_id),
            hostnames=hostnames,
            ips=ips,
            macs=macs,
            uuids=uuids,
            state=STATES.get(power, power.lower() or "unknown"),
            attributes=attributes,
        )

    def _guest(
        self, api: Api, base: str, hostnames: list[str], ips: list[str], macs: list[str]
    ) -> None:
        """What VMware Tools reports; nothing, without an error, when it does not run."""
        identity = api.get(f"{base}/guest/identity", accept=NO_GUEST_DATA | GONE)
        if isinstance(identity, dict) and not _is_error(identity):
            _add(str(identity.get("host_name") or "").strip(), hostnames)
            _add_ip(str(identity.get("ip_address") or ""), ips)
        interfaces = api.get(f"{base}/guest/networking/interfaces", accept=NO_GUEST_DATA | GONE)
        for interface in interfaces if isinstance(interfaces, list) else []:
            if not isinstance(interface, dict):
                continue
            _add(norm_mac(str(interface.get("mac_address") or "")), macs)
            ip = _dict(interface.get("ip"))
            for address in ip.get("ip_addresses") or []:
                if isinstance(address, dict):
                    _add_ip(str(address.get("ip_address") or ""), ips)


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _is_error(answer: dict[str, Any]) -> bool:
    """An accepted error answer: {"error_type": "NOT_FOUND", "messages": [...]}."""
    return "error_type" in answer


def _add_ip(value: str, ips: list[str]) -> None:
    ip = norm_ip(value)
    if ip and not (address := ipaddress.ip_address(ip)).is_loopback and not address.is_link_local:
        _add(ip, ips)


def _add(value: str, values: list[str]) -> None:
    if value and value not in values:
        values.append(value)
