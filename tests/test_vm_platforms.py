"""End to end: every VM platform together as the source (Harvester, XCP-ng through Xen
Orchestra, Hetzner Cloud) plus machines listed by hand (physical servers), checked against
Icinga, Prometheus (node_exporter, mysqld_exporter), Wazuh, iTop and Atlassian Assets, with
rules for running machines, for database servers and for every machine."""

import json
import logging
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from oneglass.config import Config
from oneglass.engine import run
from oneglass.models import Status

FIXTURES = Path(__file__).parent / "fixtures"
MACHINES = FIXTURES / "manual" / "machines.yaml"
HARVESTER = "https://192.0.2.100:6443"
XOA = "https://xoa.example.net"
HCLOUD = "https://api.hetzner.cloud/v1"
ICINGA = "https://icinga-master.example.net:5665"
PROMETHEUS = "http://prometheus.example.net:9090"
WAZUH = "https://wazuh-manager.example.net:55000"
ITOP = "https://itop.example.net"
JIRA = "https://example.atlassian.net"
ASSETS = "https://api.atlassian.com/jsm/assets/workspace/1060ba0e-178b-4e0e-90a1-3edb02cccb5f/v1"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def config() -> Config:
    login = {"username": "oneglass", "password_env": "PASSWORD"}
    return Config.model_validate(
        {
            "source": ["harvester", "xcpng", "hcloud", "manual"],
            "systems": {
                "manual": {"type": "manual", "options": {"file": str(MACHINES)}},
                "harvester": {
                    "type": "harvester",
                    "options": {"url": HARVESTER, "token_env": "HARVESTER_TOKEN"},
                },
                "xcpng": {"type": "xen-orchestra", "options": {"url": XOA, **login}},
                "hcloud": {"type": "hetzner-cloud", "options": {"token_env": "HCLOUD_TOKEN"}},
                "icinga": {"type": "icinga2", "options": {"url": ICINGA, **login}},
                "wazuh": {"type": "wazuh", "options": {"url": WAZUH, **login}},
                "itop": {"type": "itop", "options": {"url": ITOP, **login}},
                "assets": {
                    "type": "atlassian-assets",
                    "options": {
                        "url": JIRA,
                        "username": "oneglass@example.net",
                        "password_env": "PASSWORD",
                    },
                },
                "prom-node": {"type": "prometheus", "options": {"url": PROMETHEUS, "job": "node"}},
                "prom-mysql": {
                    "type": "prometheus",
                    "options": {"url": PROMETHEUS, "job": "mysql"},
                },
            },
            "rules": [
                {
                    "id": "monitored",
                    "applies_to": {"running": True},
                    "require": {"system": "icinga"},
                },
                {"id": "database", "applies_to": {"name": "db*"}, "require": {"system": "icinga"}},
                {
                    "id": "node-exporter",
                    "applies_to": {"running": True},
                    "require": {"system": "prom-node", "state": "up"},
                },
                {
                    "id": "wazuh-agent",
                    "applies_to": {"running": True},
                    "require": {"system": "wazuh", "state": "active"},
                },
                {
                    "id": "in-itop",
                    "require": {"system": "itop", "state": ["production", "implementation"]},
                },
                {"id": "in-assets", "require": {"system": "assets"}},
                {
                    "id": "mysql-exporter",
                    "applies_to": {"running": True, "name": "db*"},
                    "require": {"system": "prom-mysql", "state": "up"},
                },
            ],
        }
    )


def serve(router: respx.MockRouter) -> None:
    def harvester_vms(request: httpx.Request) -> httpx.Response:
        page = "vms_page2.json" if "continue" in request.url.params else "vms_page1.json"
        return httpx.Response(200, json=fixture(f"harvester/{page}"))

    def hcloud_servers(request: httpx.Request) -> httpx.Response:
        page = request.url.params["page"]
        return httpx.Response(200, json=fixture(f"hetzner_cloud/servers_page{page}.json"))

    router.get(f"{HARVESTER}/apis/kubevirt.io/v1/virtualmachines").mock(side_effect=harvester_vms)
    router.get(f"{HARVESTER}/apis/kubevirt.io/v1/virtualmachineinstances").respond(
        200, json=fixture("harvester/vmis.json")
    )
    for collection in ("servers", "pools", "vms", "vifs"):
        router.get(f"{XOA}/rest/v0/{collection}").respond(
            200, json=fixture(f"xen_orchestra/{collection}.json")
        )
    router.get(f"{HCLOUD}/servers").mock(side_effect=hcloud_servers)
    router.get(f"{ICINGA}/v1/objects/hosts").respond(200, json=fixture("icinga2/hosts.json"))

    def prometheus_up(request: httpx.Request) -> httpx.Response:
        job = "mysql" if "mysql" in request.url.params["query"] else "node"
        return httpx.Response(200, json=fixture(f"prometheus/up_{job}.json"))

    router.get(f"{PROMETHEUS}/api/v1/query").mock(side_effect=prometheus_up)

    def wazuh_agents(request: httpx.Request) -> httpx.Response:
        page = "agents_page2.json" if request.url.params["offset"] != "0" else "agents_page1.json"
        return httpx.Response(200, json=fixture(f"wazuh/{page}"))

    router.post(f"{WAZUH}/security/user/authenticate").respond(
        200, json=fixture("wazuh/authenticate.json")
    )
    router.get(f"{WAZUH}/agents").mock(side_effect=wazuh_agents)
    router.post(f"{ITOP}/webservices/rest.php").respond(200, json=fixture("itop/vms_all.json"))
    router.get(f"{JIRA}/rest/servicedeskapi/assets/workspace").respond(
        200, json=fixture("atlassian_assets/workspace.json")
    )

    def assets_objects(request: httpx.Request) -> httpx.Response:
        page = "aql_page1.json" if request.url.params["startAt"] == "0" else "aql_page2.json"
        return httpx.Response(200, json=fixture(f"atlassian_assets/{page}"))

    router.post(f"{ASSETS}/object/aql").mock(side_effect=assets_objects)


@pytest.fixture(autouse=True)
def secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HARVESTER_TOKEN", "HCLOUD_TOKEN", "PASSWORD"):
        monkeypatch.setenv(name, f"test-{name.lower()}")


def test_every_vm_platform_together_against_icinga(caplog: pytest.LogCaptureFixture) -> None:
    with respx.mock(assert_all_called=True) as router, caplog.at_level(logging.WARNING):
        serve(router)
        report = run(config())
    assert report.sources == {"harvester": 3, "xcpng": 3, "hcloud": 3, "manual": 3}
    assert {(f.rule_id, f.asset, f.status) for f in report.findings} == {
        # running machines only: db-01 (off), db-02 (halted), db-03 (stopped), build-07 and
        # legacy-vm-07 (running: false in the machines file) are not checked
        ("monitored", "web-01.example.net", Status.OK),
        ("monitored", "web-02.example.net", Status.MISSING),
        ("monitored", "build-agent-3", Status.MISSING),
        ("monitored", "web-03", Status.MISSING),
        ("monitored", "k8s-node-1", Status.MISSING),
        # a physical server only the machines file lists, which Icinga knows (down, but there)
        ("monitored", "backend-02.example.net", Status.OK),
        ("monitored", "backup-srv-01.example.net", Status.MISSING),
        # database servers, by name, on all three platforms
        ("database", "db-01", Status.OK),
        ("database", "db-02", Status.MISSING),
        ("database", "db-03", Status.MISSING),
        # node_exporter on running VMs: web-02 is scraped by IP, web-03's scrape fails
        ("node-exporter", "web-01.example.net", Status.OK),
        ("node-exporter", "web-02.example.net", Status.OK),
        ("node-exporter", "build-agent-3", Status.MISSING),
        ("node-exporter", "web-03", Status.UNHEALTHY),
        ("node-exporter", "k8s-node-1", Status.MISSING),
        ("node-exporter", "backend-02.example.net", Status.MISSING),
        ("node-exporter", "backup-srv-01.example.net", Status.MISSING),
        # an active Wazuh agent on running VMs: web-01 is found by IP, k8s-node-1 by name (its
        # NAT address is shared with k8s-node-2, so not used)
        ("wazuh-agent", "web-01.example.net", Status.OK),
        ("wazuh-agent", "web-02.example.net", Status.UNHEALTHY),  # disconnected
        ("wazuh-agent", "build-agent-3", Status.UNHEALTHY),  # never connected
        ("wazuh-agent", "web-03", Status.MISSING),
        ("wazuh-agent", "k8s-node-1", Status.OK),
        ("wazuh-agent", "backend-02.example.net", Status.MISSING),
        ("wazuh-agent", "backup-srv-01.example.net", Status.MISSING),
        # a CI in iTop for every machine, running or not, in production or implementation
        ("in-itop", "web-01.example.net", Status.OK),
        ("in-itop", "web-02.example.net", Status.UNHEALTHY),  # its CI is obsolete
        ("in-itop", "db-01", Status.OK),
        ("in-itop", "db-02", Status.MISSING),
        ("in-itop", "db-03", Status.MISSING),
        ("in-itop", "build-07", Status.MISSING),
        ("in-itop", "build-agent-3", Status.MISSING),
        ("in-itop", "web-03", Status.MISSING),
        ("in-itop", "k8s-node-1", Status.MISSING),
        ("in-itop", "backend-02.example.net", Status.MISSING),
        ("in-itop", "backup-srv-01.example.net", Status.MISSING),
        ("in-itop", "legacy-vm-07", Status.MISSING),
        # an object in Atlassian Assets for every machine, alongside iTop: web-01 by its MAC
        ("in-assets", "web-01.example.net", Status.OK),
        ("in-assets", "db-01", Status.OK),
        ("in-assets", "build-07", Status.OK),
        ("in-assets", "web-02.example.net", Status.MISSING),
        ("in-assets", "db-02", Status.MISSING),
        ("in-assets", "db-03", Status.MISSING),
        ("in-assets", "build-agent-3", Status.MISSING),
        ("in-assets", "web-03", Status.MISSING),
        ("in-assets", "k8s-node-1", Status.MISSING),
        ("in-assets", "backend-02.example.net", Status.MISSING),
        ("in-assets", "backup-srv-01.example.net", Status.MISSING),
        ("in-assets", "legacy-vm-07", Status.MISSING),
        # mysql-exporter: every database VM in the fixtures is stopped, so none is required,
        # and the run says that the rule checked nothing
        ("unused-rule", "", Status.UNAVAILABLE),
    }
    assert "two sources" not in caplog.text
