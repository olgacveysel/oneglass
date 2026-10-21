"""Wazuh: every agent the Wazuh manager knows, read through the Wazuh server API (port 55000).

Checked against the Wazuh 4.14 documentation and API spec in October 2026 (4.14.9; the 5.0
release candidate keeps every field used here).

Options, besides the shared ones in adapters/http.py (not token_env or token_file):
  url            the server API, e.g. https://wazuh-manager.example.net:55000
  ca_file        its certificate: without your own, the API makes a self-signed one at start
                 (/var/ossec/api/configuration/ssl/server.crt)
  username       an API user with the built-in role agents_readonly (not wazuh or wazuh-wui:
                 those are administrators)
  password_env   name of an environment variable that holds its password
  password_file  path of a file that holds its password (one of the two is required)

Create the user with an administrator's token: POST /security/users {"username", "password"},
look up the id of agents_readonly with GET /security/roles, then POST
/security/users/<user-id>/roles?role_ids=<role-id>. Grant it every agent (agent:id:*), or agents
left out show up as missing.

One run signs in once (POST /security/user/authenticate, basic auth) and uses the token it gets,
which lasts 15 minutes by default, for the agent list. Wazuh allows 300 requests per minute by
default, shared with the dashboard; one run needs one per 500 agents.

Each agent becomes a Record (agent 000 is the manager itself, so it covers the manager's VM):
  native_id   agent:<id>
  name        the agent name (as enrolled; usually the hostname)
  ips         ip and registerIP, except "any" and any address several agents share: ip is the
              address an agent connects from, which behind NAT is not its own
  state       active, disconnected, never_connected or pending
  attributes  status, os, groups, version
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from pydantic import SecretStr

from ..models import AttrValue, Record
from .base import Adapter, AdapterError, parse_options, register
from .http import Api, BasicAuthOptions, dig

LOGIN = "/security/user/authenticate"
AGENTS = "/agents"
SELECT = "id,name,ip,registerIP,status,os.name,group,version"


@register("wazuh")
class Wazuh(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, BasicAuthOptions, options)

    def fetch(self) -> list[Record]:
        with Api(self.name, self.settings) as api:
            token = dig(api.sign_in(LOGIN, self.settings.login(self.name)), "data.token")
            if not token:
                raise AdapterError(self.name, f"POST {LOGIN}: the answer has no token; check url")
            api.authorize(SecretStr(str(token)))
            agents = list(
                api.by_offset(
                    AGENTS,
                    items="data.affected_items",
                    total="data.total_affected_items",
                    params={"select": SELECT},
                    check=self._complete,
                )
            )
        addressed = [(agent, _addresses(agent)) for agent in agents]
        # an address several agents share (NAT) is not theirs: it tells them apart for nothing
        counts = Counter(ip for _, ips in addressed for ip in ips)
        return [
            self._record(agent, [ip for ip in ips if counts[ip] == 1]) for agent, ips in addressed
        ]

    def _complete(self, page: Any) -> None:
        """A page Wazuh only partly answered (error 1 or 2) would make agents look missing."""
        if dig(page, "error") not in (0, None):
            failed = dig(page, "data.total_failed_items") or "some"
            raise AdapterError(
                self.name,
                f"GET {AGENTS}: Wazuh returned only part of the agents ({failed} failed); "
                "run again, or check the Wazuh cluster",
            )

    def _record(self, agent: Any, ips: list[str]) -> Record:
        if not isinstance(agent, dict) or not agent.get("id") or not agent.get("name"):
            raise AdapterError(self.name, f"GET {AGENTS}: an agent without id or name; check url")
        status = str(agent.get("status") or "unknown")
        attributes: dict[str, AttrValue] = {
            "status": status,
            "groups": [str(group) for group in agent.get("group") or []],
        }
        if dig(agent, "os.name"):
            attributes["os"] = str(dig(agent, "os.name"))
        if agent.get("version"):
            attributes["version"] = str(agent["version"])
        return Record(
            system=self.name,
            native_id=f"agent:{agent['id']}",
            name=str(agent["name"]),
            ips=ips,
            state=status,
            attributes=attributes,
        )


def _addresses(agent: Any) -> list[str]:
    if not isinstance(agent, dict):
        return []
    found: list[str] = []
    for key in ("ip", "registerIP"):
        value = str(agent.get(key) or "").strip()
        if value and value.lower() != "any" and value not in found:
            found.append(value)
    return found
