"""Hetzner Cloud: the cloud servers of one Hetzner Cloud project, read through the Cloud API.

Checked against Hetzner's API spec (https://docs.hetzner.cloud/cloud.spec.json) in October 2026.

Options, besides the shared ones in adapters/http.py (token_env or token_file is required):
  url             default https://api.hetzner.cloud/v1
  label_selector  only servers whose labels match, in Hetzner's syntax, e.g. "env=prod"

Create the token with the Read permission: Hetzner then allows it GET requests only. A token
belongs to one project; for several projects, define one system per project.

Each server becomes a Record:
  native_id   server:<id>
  name        the server name (an RFC 1123 hostname)
  ips         the public IPv4, and the IPs and alias IPs in private networks. The public IPv6 is a
              /64 network, not an address, so it is not used for matching.
  macs        the MACs in private networks (Hetzner reports none for the public interface)
  state       Hetzner's status: running, off, initializing, starting, stopping, deleting,
              migrating, rebuilding or unknown
  attributes  status, running (true/false, the same on every VM platform), location (e.g.
              fsn1), server_type (e.g. cpx22), label_<key> per label
"""

from __future__ import annotations

from typing import Any

from pydantic import model_validator

from ..models import AttrValue, Record
from .base import Adapter, AdapterError, parse_options, register
from .http import Api, HttpOptions


class HetznerCloudOptions(HttpOptions):
    url: str = "https://api.hetzner.cloud/v1"
    label_selector: str | None = None

    @model_validator(mode="after")
    def _token_required(self) -> HetznerCloudOptions:
        if self.token_env is None and self.token_file is None:
            raise ValueError(
                "set token_env or token_file (a Hetzner Cloud token with Read permission)"
            )
        return self


@register("hetzner-cloud")
class HetznerCloud(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, HetznerCloudOptions, options)

    def fetch(self) -> list[Record]:
        params = {}
        if self.settings.label_selector:
            params["label_selector"] = self.settings.label_selector
        with Api(self.name, self.settings) as api:
            servers = api.by_page(
                "/servers", items="servers", next_page="meta.pagination.next_page", params=params
            )
            return [self._record(server) for server in servers]

    def _record(self, server: Any) -> Record:
        if not isinstance(server, dict) or "id" not in server:
            raise AdapterError(self.name, "GET /servers: a server without an id; check url")
        status = str(server.get("status") or "unknown")
        ipv4 = (server.get("public_net") or {}).get("ipv4") or {}
        ips = [ipv4["ip"]] if ipv4.get("ip") else []
        macs = []
        for network in server.get("private_net") or []:
            ips += [ip for ip in [network.get("ip"), *(network.get("alias_ips") or [])] if ip]
            if network.get("mac_address"):
                macs.append(network["mac_address"])
        attributes: dict[str, AttrValue] = {"status": status, "running": status == "running"}
        for key in ("location", "server_type"):
            if (server.get(key) or {}).get("name"):
                attributes[key] = str(server[key]["name"])
        for label, value in (server.get("labels") or {}).items():
            attributes[f"label_{label}"] = str(value)
        return Record(
            system=self.name,
            native_id=f"server:{server['id']}",
            name=str(server.get("name") or f"server-{server['id']}"),
            ips=ips,
            macs=macs,
            state=status,
            attributes=attributes,
        )
