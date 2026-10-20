"""Hetzner Robot: the dedicated servers of one Hetzner account, read through the Robot webservice.

Checked against https://robot.hetzner.com/doc/webservice/en.html in October 2026. Dedicated
servers are still managed there, not in the Cloud API.

Options, besides the shared ones in adapters/http.py (except token_env and token_file):
  url            default https://robot-ws.your-server.de
  username       the webservice user (Robot: Settings > Web service and app settings)
  password_env   name of an environment variable that holds its password
  password_file  path of a file that holds its password (one of the two is required)

Careful: as far as Hetzner documents it, a webservice user cannot be limited to reading. Oneglass
only sends GET requests, but the password itself could change or cancel servers. Keep it where
only Oneglass can read it. Three failed logins block the calling IP for 10 minutes.

Robot allows GET /server 200 times per hour; one run makes one request.

Each server becomes a Record:
  native_id   server:<server_number>
  name        server_name, else the main IPv4, else server-<server_number>
  ips         server_ip and the IPv4s in ip. IPv6 subnets are networks, not addresses: not used.
  state       cancelled for a cancelled server (it stays listed until it ends), else Robot's
              status: ready or in process
  attributes  status, cancelled (true/false), product, dc, paid_until
"""

from __future__ import annotations

from typing import Any

from ..models import AttrValue, Record
from .base import Adapter, AdapterError, parse_options, register
from .http import Api, BasicAuthOptions


class HetznerRobotOptions(BasicAuthOptions):
    url: str = "https://robot-ws.your-server.de"


@register("hetzner-robot")
class HetznerRobot(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, HetznerRobotOptions, options)

    def fetch(self) -> list[Record]:
        with Api(self.name, self.settings, basic=self.settings.login(self.name)) as api:
            # Robot answers "no servers" with 404 and a rate limit with 403: read those ourselves
            answer = api.get("/server", accept={403, 404})
        if isinstance(answer, dict) and isinstance(answer.get("error"), dict):
            return self._no_servers(answer["error"])
        if not isinstance(answer, list):
            raise AdapterError(self.name, "GET /server: the answer is not a server list; check url")
        return [
            self._record(item.get("server") if isinstance(item, dict) else None) for item in answer
        ]

    def _no_servers(self, error: dict[str, Any]) -> list[Record]:
        """[] for Robot's "no servers" answer; any other error answer is an AdapterError."""
        code = str(error.get("code") or "")
        if code == "SERVER_NOT_FOUND":
            return []
        if code == "RATE_LIMIT_EXCEEDED":
            allowed = f"{error.get('max_request', '?')} requests per {error.get('interval', '?')} s"
            raise AdapterError(
                self.name, f"GET /server: rate limited (Robot allows {allowed}); run less often"
            )
        refused = code or "an unknown error"
        hint = "check url and the webservice user"
        raise AdapterError(self.name, f"GET /server: Robot refused with {refused}; {hint}")

    def _record(self, server: Any) -> Record:
        if not isinstance(server, dict) or "server_number" not in server:
            raise AdapterError(self.name, "GET /server: a server without server_number; check url")
        number = server["server_number"]
        ips = [ip for ip in [server.get("server_ip"), *(server.get("ip") or [])] if ip]
        status = str(server.get("status") or "unknown")
        cancelled = bool(server.get("cancelled"))
        attributes: dict[str, AttrValue] = {"status": status, "cancelled": cancelled}
        for key in ("product", "dc", "paid_until"):
            if server.get(key):
                attributes[key] = str(server[key])
        return Record(
            system=self.name,
            native_id=f"server:{number}",
            name=str(server.get("server_name") or server.get("server_ip") or f"server-{number}"),
            ips=list(dict.fromkeys(ips)),  # server_ip is usually in ip too
            state="cancelled" if cancelled else status,
            attributes=attributes,
        )
