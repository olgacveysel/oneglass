"""End to end: every VM platform together as the source (Harvester, XCP-ng through Xen Orchestra,
Hetzner Cloud), checked against Icinga, with rules for running VMs and for database servers."""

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
HARVESTER = "https://192.0.2.100:6443"
XOA = "https://xoa.example.net"
HCLOUD = "https://api.hetzner.cloud/v1"
ICINGA = "https://icinga-master.example.net:5665"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def config() -> Config:
    login = {"username": "oneglass", "password_env": "PASSWORD"}
    return Config.model_validate(
        {
            "source": ["harvester", "xcpng", "hcloud"],
            "systems": {
                "harvester": {
                    "type": "harvester",
                    "options": {"url": HARVESTER, "token_env": "HARVESTER_TOKEN"},
                },
                "xcpng": {"type": "xen-orchestra", "options": {"url": XOA, **login}},
                "hcloud": {"type": "hetzner-cloud", "options": {"token_env": "HCLOUD_TOKEN"}},
                "icinga": {"type": "icinga2", "options": {"url": ICINGA, **login}},
            },
            "rules": [
                {
                    "id": "monitored",
                    "applies_to": {"running": True},
                    "require": {"system": "icinga"},
                },
                {"id": "database", "applies_to": {"name": "db*"}, "require": {"system": "icinga"}},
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


@pytest.fixture(autouse=True)
def secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HARVESTER_TOKEN", "HCLOUD_TOKEN", "PASSWORD"):
        monkeypatch.setenv(name, f"test-{name.lower()}")


def test_every_vm_platform_together_against_icinga(caplog: pytest.LogCaptureFixture) -> None:
    with respx.mock(assert_all_called=True) as router, caplog.at_level(logging.WARNING):
        serve(router)
        report = run(config())
    assert report.sources == {"harvester": 3, "xcpng": 3, "hcloud": 3}
    assert {(f.rule_id, f.asset, f.status) for f in report.findings} == {
        # running VMs only: db-01 (off), db-02 (halted), db-03 (stopped), build-07 are not checked
        ("monitored", "web-01.example.net", Status.OK),
        ("monitored", "web-02.example.net", Status.MISSING),
        ("monitored", "build-agent-3", Status.MISSING),
        ("monitored", "web-03", Status.MISSING),
        ("monitored", "k8s-node-1", Status.MISSING),
        # database servers, by name, on all three platforms
        ("database", "db-01", Status.OK),
        ("database", "db-02", Status.MISSING),
        ("database", "db-03", Status.MISSING),
    }
    assert "two sources" not in caplog.text
