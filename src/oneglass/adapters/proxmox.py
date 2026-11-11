"""Proxmox VE: the VMs and containers of a cluster (or a single node), read through its REST API.

Checked against the Proxmox VE API viewer, the wiki (Proxmox VE API, User Management, 9.0
Roadmap) and the pve-manager, qemu-server, pve-container and pve-access-control sources in
November 2026. Target Proxmox VE 8 and 9.

Options, besides the shared ones in adapters/http.py:
  url          any node of the cluster, e.g. https://pve1.example.net:8006
  token_env    name of an environment variable that holds the API token as
               USER@REALM!TOKENID=SECRET, e.g. oneglass@pve!check=1b2c...; or token_file
  ca_file      the cluster's CA (/etc/pve/pve-root-ca.pem on a node): nodes use certificates
               it signed unless replaced
  guest_agent  ask the QEMU guest agent of running VMs for their IPs (default true)
  nodes        list the cluster's nodes as machines too (default false): only when no other
               source lists the physical servers

A read-only token: a user (e.g. oneglass@pve) and its API token, both with the built-in
PVEAuditor role on / (with privilege separation, the default, the token needs the role
itself). Proxmox VE silently leaves out the guests the token may not audit. PVEAuditor may ask
the guest agent from Proxmox VE 9 on (VM.GuestAgent.Audit); on 8 the agent needs VM.Monitor,
which also opens the QEMU monitor, so Oneglass then warns once and goes without agent IPs.

Requests: one for the list, one config per guest, and one for the IPs of each running VM with
the agent on and each running container, one after another. A VM whose agent is on but not
installed costs about 3 s (Proxmox pings the agent first); with many such VMs, install the
agent or set guest_agent: false. A node that does not answer is asked nothing more in that
check: its guests keep what the list says, and one warning names them.

Each guest (not templates) becomes a Record:
  native_id   qemu:<vmid> or lxc:<vmid>
  name        its name (VM) or hostname (container)
  uuids       a VM's SMBIOS UUID (smbios1 uuid=)
  ips         static IPs in the config (containers' ip/ip6, cloud-init ipconfig), and what the
              guest agent or the container reports while running
  macs        the MACs of its network devices, and what the agent reports
  state       Proxmox's status: running, stopped, paused or unknown (node not answering)
  attributes  running (true/false, the same on every VM platform), kind (vm or container),
              node, pool, tags; hastate for HA guests
A node, with nodes: true, becomes node:<name>, with its cluster IP, state online or offline.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from typing import Any

from pydantic import SecretStr, model_validator

from ..matching import macs_in, norm_ip, norm_mac
from ..models import Record
from .base import Adapter, AdapterError, parse_options, read_secret, register
from .http import Api, HttpOptions

log = logging.getLogger(__name__)

API = "/api2/json"
TOKEN = re.compile(r"[^\s!@]+@[^\s!@]+![A-Za-z][A-Za-z0-9._-]*=\S+")
# Answers about one guest that are no reason to fail the whole system: its node does not
# answer (595, 596 from the node asked through; 502 to 504 from a proxy), or Proxmox cannot
# give its data (500, e.g. a guest agent that is not running)
NODE_DOWN = {502, 503, 504, 595, 596}
GUEST_ERROR = {500, 501}
NETWORK = re.compile(r"net\d+")
IPCONFIG = re.compile(r"ipconfig\d+")


class ProxmoxOptions(HttpOptions):
    guest_agent: bool = True
    nodes: bool = False

    @model_validator(mode="after")
    def _token(self) -> ProxmoxOptions:
        if self.token_env is None and self.token_file is None:
            raise ValueError("set token_env or token_file: Proxmox VE needs an API token")
        return self


@register("proxmox")
class Proxmox(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, ProxmoxOptions, options)

    def fetch(self) -> list[Record]:
        token = read_secret(self.name, "token", self.settings.token_env, self.settings.token_file)
        if token is None or not TOKEN.fullmatch(token.get_secret_value()):
            raise AdapterError(
                self.name,
                "the token must look like USER@REALM!TOKENID=SECRET, e.g. "
                "oneglass@pve!check=<secret>; check token_env or token_file",
            )
        header = SecretStr(f"PVEAPIToken={token.get_secret_value()}")
        hints = {
            401: "check the token (USER@REALM!TOKENID=SECRET), and that it has not expired",
            403: "give the token, and with privilege separation its user too, the PVEAuditor "
            "role on /",
        }
        with Api(
            self.name, self.settings, token_header="Authorization", token=header, hints=hints
        ) as api:
            return _Reader(self.name, self.settings, api).read()


class _Reader:
    """One fetch: the list, then each guest's config and IPs."""

    def __init__(self, system: str, settings: ProxmoxOptions, api: Api) -> None:
        self.system = system
        self.settings = settings
        self.api = api
        self.agent = settings.guest_agent  # turned off after a 403 (Proxmox VE 8)
        self.down: dict[str, list[str]] = {}  # node -> its guests read from the list only
        self.failed: list[str] = []  # guests whose config Proxmox could not give

    def read(self) -> list[Record]:
        guests = self._data("/cluster/resources", {"type": "vm"})
        if not isinstance(guests, list):
            raise AdapterError(self.system, "GET /cluster/resources: no list of guests; check url")
        records = [
            self._guest(guest)
            for guest in guests
            if isinstance(guest, dict)
            and guest.get("type") in ("qemu", "lxc")
            and not _number(guest.get("template"))
        ]
        for node, names in self.down.items():
            log.warning(
                "%s: node %s did not answer; %d guest(s) without config or IPs: %s",
                self.system,
                node,
                len(names),
                _some(names),
            )
        if self.failed:
            log.warning(
                "%s: Proxmox could not give the config or IPs of %d guest(s) (HTTP 500): %s",
                self.system,
                len(self.failed),
                _some(self.failed),
            )
        if self.settings.nodes:
            records += self._nodes()
        return records

    def _data(self, path: str, params: dict[str, Any] | None = None) -> Any:
        answer = self.api.get(API + path, params)
        if isinstance(answer, dict) and "data" in answer:
            return answer["data"]
        raise AdapterError(self.system, f"GET {API}{path}: the answer has no data; check url")

    def _guest_data(self, node: str, name: str, path: str, *, agent: bool = False) -> Any:
        """The data of one guest's request, or None. A node that does not answer is asked
        nothing more (each request would wait for the timeout); a 403 is fatal, except from the
        guest agent, which Proxmox VE 8 does not let PVEAuditor ask."""
        if node in self.down:
            self.down[node].append(name)
            return None
        accept = NODE_DOWN | GUEST_ERROR | ({403} if agent else set())
        status, answer = self.api.try_get(API + path, accept=accept)
        if status is None or status in NODE_DOWN:
            self.down[node] = [name]
            return None
        if status == 403:
            self.agent = False
            log.warning(
                "%s: the token may not ask guest agents (Proxmox VE 8 needs VM.Monitor for "
                "that); VMs are matched without the IPs their agent knows",
                self.system,
            )
            return None
        if status in GUEST_ERROR:
            # a guest agent that is not running is a 500 too: normal, not worth a warning
            if not agent:
                self.failed.append(name)
            return None
        return answer.get("data") if isinstance(answer, dict) else None

    def _guest(self, guest: dict[str, Any]) -> Record:
        kind, vmid, node = str(guest["type"]), str(guest.get("vmid", "")), str(guest.get("node"))
        name = str(guest.get("name") or f"{kind}-{vmid}")
        status = str(guest.get("status") or "unknown")
        base = f"/nodes/{node}/{kind}/{vmid}"
        ips: list[str] = []
        macs: list[str] = []
        uuids: list[str] = []
        config: Any = None
        if status == "unknown":  # the cluster has lost its node: asking would only wait
            self.down.setdefault(node, []).append(name)
        else:
            config = self._guest_data(node, name, f"{base}/config")
        if isinstance(config, dict):
            _from_config(kind, config, ips, macs, uuids)
        if status == "running" and node not in self.down:
            if kind == "lxc":
                _add_interfaces(self._guest_data(node, name, f"{base}/interfaces"), ips, macs)
            elif self.agent and isinstance(config, dict) and _agent_on(config.get("agent")):
                path = f"{base}/agent/network-get-interfaces"
                data = self._guest_data(node, name, path, agent=True)
                _add_interfaces(data.get("result") if isinstance(data, dict) else None, ips, macs)
        attributes: dict[str, Any] = {
            "running": status == "running",
            "kind": "vm" if kind == "qemu" else "container",
            "node": node,
            "pool": str(guest.get("pool") or ""),
            "tags": _tags(guest.get("tags")),
        }
        if guest.get("hastate"):
            attributes["hastate"] = str(guest["hastate"])
        return Record(
            system=self.system,
            native_id=f"{kind}:{vmid}",
            name=name,
            ips=ips,
            macs=macs,
            uuids=uuids,
            state=status,
            attributes=attributes,
        )

    def _nodes(self) -> list[Record]:
        status = self._data("/cluster/status")
        records = []
        for entry in status if isinstance(status, list) else []:
            if not isinstance(entry, dict) or entry.get("type") != "node" or not entry.get("name"):
                continue
            online = _number(entry.get("online")) == 1
            ip = norm_ip(str(entry.get("ip") or ""))
            records.append(
                Record(
                    system=self.system,
                    native_id=f"node:{entry['name']}",
                    name=str(entry["name"]),
                    ips=[ip] if ip else [],
                    state="online" if online else "offline",
                    attributes={"running": online, "kind": "node"},
                )
            )
        return records


def _from_config(
    kind: str, config: dict[str, Any], ips: list[str], macs: list[str], uuids: list[str]
) -> None:
    for key, value in config.items():
        if NETWORK.fullmatch(key):
            for index, (item, setting) in enumerate(_settings(value)):
                if kind == "lxc" and item in ("ip", "ip6"):
                    _add_ip(setting, ips)
                # the MAC is the model's value (virtio=BC:24:..), macaddr= or, for containers,
                # hwaddr=; nothing else in the line is read as one
                elif (kind == "qemu" and (index == 0 or item == "macaddr")) or item == "hwaddr":
                    for mac in macs_in(setting):
                        _add(mac, macs)
        elif kind == "qemu" and IPCONFIG.fullmatch(key):
            for item, setting in _settings(value):
                if item in ("ip", "ip6"):
                    _add_ip(setting, ips)
        elif kind == "qemu" and key == "smbios1":
            uuid = dict(_settings(value)).get("uuid", "").strip()
            if uuid:
                uuids.append(uuid)


def _add_interfaces(interfaces: Any, ips: list[str], macs: list[str]) -> None:
    """What the guest agent (VM) or the container reports: hardware-address and ip-addresses,
    or the older hwaddr, inet and inet6 (containers on Proxmox VE 8)."""
    for interface in interfaces if isinstance(interfaces, list) else []:
        if not isinstance(interface, dict) or interface.get("name") == "lo":
            continue
        mac = norm_mac(str(interface.get("hardware-address") or interface.get("hwaddr") or ""))
        if mac and mac != "00:00:00:00:00:00":
            _add(mac, macs)
        for address in interface.get("ip-addresses") or []:
            if isinstance(address, dict):
                _add_ip(str(address.get("ip-address") or ""), ips)
        for key in ("inet", "inet6"):
            for value in str(interface.get(key) or "").split():
                _add_ip(value, ips)


def _settings(value: Any) -> list[tuple[str, str]]:
    """A Proxmox property string, "virtio=BC:24:11:..,bridge=vmbr0", as (key, value) pairs."""
    pairs = []
    for part in str(value).split(","):
        key, _, setting = part.partition("=")
        pairs.append((key.strip(), setting.strip()))
    return pairs


def _agent_on(value: Any) -> bool:
    """agent: "1", "enabled=1,fstrim_cloned_disks=1", or "0"."""
    for key, setting in _settings(value or "0"):
        if key == "enabled" or not setting:
            return (setting or key) == "1"
    return False


def _add_ip(value: str, ips: list[str]) -> None:
    ip = norm_ip(value)  # "10.0.0.5/24" -> 10.0.0.5; dhcp, manual, auto -> ""
    if ip and not (address := ipaddress.ip_address(ip)).is_loopback and not address.is_link_local:
        _add(ip, ips)


def _add(value: str, values: list[str]) -> None:
    if value not in values:
        values.append(value)


def _some(names: list[str]) -> str:
    more = f" and {len(names) - 10} more" if len(names) > 10 else ""
    return ", ".join(names[:10]) + more


def _tags(value: Any) -> list[str]:
    return [tag for tag in re.split(r"[;, ]+", str(value or "")) if tag]


def _number(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0
