"""Demo adapters with made-up data (example.net, 192.0.2.0/24) and deliberate gaps.

They let anyone try Oneglass without connecting a real system, and they power the tests.
Expected result of the demo config: see tests/test_engine.py.
"""

from __future__ import annotations

from ..config import Config
from ..models import Record
from .base import Adapter, register

DOMAIN = "example.net"
HOSTS = {
    "web-01": 11,
    "web-02": 12,
    "db-01": 21,
    "db-02": 22,
    "app-01": 31,
    "app-02": 32,
    "vault-01": 41,
    "test-01": 91,
}


@register("demo-source")
class DemoSource(Adapter):
    """Stands in for NetBox: the list of machines that should exist."""

    def fetch(self) -> list[Record]:
        return [
            Record(
                system=self.name,
                native_id=f"vm:{n}",
                name=f"{host}.{DOMAIN}",
                hostnames=[f"{host}.{DOMAIN}"],
                ips=[f"192.0.2.{n}"],
                macs=[f"52:54:00:00:00:{n:02x}"],
                attributes={"role": "test" if host == "test-01" else "prod", "status": "active"},
            )
            for host, n in HOSTS.items()
        ]


@register("demo-wazuh")
class DemoWazuh(Adapter):
    """Stands in for Wazuh. Gaps: app-02 has no agent, db-02 is disconnected, old-build-box is
    unknown to the source. Agents use short upper-case names, like many real installs."""

    STATES = {
        "web-01": "active",
        "web-02": "active",
        "db-01": "active",
        "db-02": "disconnected",
        "app-01": "active",
        "vault-01": "active",
        "test-01": "active",
    }

    def fetch(self) -> list[Record]:
        records = [
            Record(
                system=self.name,
                native_id=f"agent-{HOSTS[host]}",
                name=host.upper(),
                ips=[f"192.0.2.{HOSTS[host]}"],
                state=state,
            )
            for host, state in self.STATES.items()
        ]
        records.append(
            Record(
                system=self.name,
                native_id="agent-200",
                name="old-build-box",
                ips=["192.0.2.200"],
                state="never_connected",
            )
        )
        return records


@register("demo-icinga")
class DemoIcinga(Adapter):
    """Stands in for Icinga2. Gaps: vault-01 is monitored only under its old internal name
    vault-01.corp.local (Oneglass suggests the alias), staging-old is unknown, and db-01's address
    was copied from web-01, so its name and its IP point at different machines."""

    ADDRESSES = {"db-01": f"192.0.2.{HOSTS['web-01']}"}

    def fetch(self) -> list[Record]:
        records = [
            Record(
                system=self.name,
                native_id=f"{host}.{DOMAIN}",
                name=f"{host}.{DOMAIN}",
                ips=[self.ADDRESSES[host]] if host in self.ADDRESSES else [],
            )
            for host in HOSTS
            if host != "vault-01"
        ]
        records.append(
            Record(
                system=self.name,
                native_id=f"staging-old.{DOMAIN}",
                name=f"staging-old.{DOMAIN}",
                ips=["192.0.2.201"],
            )
        )
        records.append(
            Record(system=self.name, native_id="vault-01.corp.local", name="vault-01.corp.local")
        )
        return records


@register("demo-itop")
class DemoItop(Adapter):
    """Stands in for iTop. Gap: db-02 has no configuration item."""

    def fetch(self) -> list[Record]:
        return [
            Record(system=self.name, native_id=f"ci-{n}", name=f"{host}.{DOMAIN}")
            for host, n in HOSTS.items()
            if host != "db-02"
        ]


def demo_config() -> Config:
    return Config.model_validate(
        {
            "source": "netbox",
            "systems": {
                "netbox": {"type": "demo-source"},
                "wazuh": {"type": "demo-wazuh"},
                "icinga": {"type": "demo-icinga"},
                "itop": {"type": "demo-itop"},
            },
            "rules": [
                {
                    "id": "wazuh-agent-active",
                    "description": "Every production machine has an active Wazuh agent",
                    "applies_to": {"role": "prod"},
                    "require": {"system": "wazuh", "state": "active"},
                },
                {
                    "id": "icinga-host-exists",
                    "description": "Every production machine is monitored in Icinga2",
                    "applies_to": {"role": "prod"},
                    "require": {"system": "icinga"},
                },
                {
                    "id": "itop-ci-exists",
                    "description": "Every production machine has a configuration item in iTop",
                    "applies_to": {"role": "prod"},
                    "require": {"system": "itop"},
                },
            ],
            "orphans": ["wazuh", "icinga", "itop"],
        }
    )
