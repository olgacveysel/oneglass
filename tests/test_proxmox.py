"""The Proxmox VE adapter, tested offline against answers shaped after the Proxmox VE API (8 and
9): as the source, and as a system checked against one."""

import json
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.proxmox import Proxmox
from oneglass.config import Config, ConfigError
from oneglass.engine import run
from oneglass.models import Record, Status

URL = "https://pve1.example.net:8006"
API = "/api2/json"
FIXTURES = Path(__file__).parent / "fixtures" / "proxmox"
SECRET = "1b2c3d4e-5f60-4718-8293-a4b5c6d7e8f9"
TOKEN = f"oneglass@pve!check={SECRET}"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PVE_TOKEN", TOKEN)


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=URL + API, assert_all_called=False) as router:
        yield router


def serve(mock: respx.MockRouter, agent: str = "agent_100.json") -> dict[str, respx.Route]:
    routes = {
        "list": mock.get("/cluster/resources").respond(200, json=fixture("resources.json")),
        "status": mock.get("/cluster/status").respond(200, json=fixture("cluster_status.json")),
        "agent": mock.get("/nodes/pve1/qemu/100/agent/network-get-interfaces").respond(
            200 if agent == "agent_100.json" else 403, json=fixture(agent)
        ),
        "agent101": mock.get("/nodes/pve1/qemu/101/agent/network-get-interfaces").respond(
            500, json=fixture("agent_not_running.json")
        ),
        "lxc": mock.get("/nodes/pve2/lxc/201/interfaces").respond(
            200, json=fixture("interfaces_201.json")
        ),
    }
    for node, kind, vmid in [
        ("pve1", "qemu", 100),
        ("pve1", "qemu", 101),
        ("pve2", "qemu", 103),
        ("pve2", "lxc", 201),
        ("pve2", "lxc", 202),
    ]:
        routes[f"config{vmid}"] = mock.get(f"/nodes/{node}/{kind}/{vmid}/config").respond(
            200, json=fixture(f"config_{vmid}.json")
        )
    return routes


def adapter(**options: Any) -> Proxmox:
    return Proxmox("pve", {"url": URL, "token_env": "PVE_TOKEN", **options})


def records(mock: respx.MockRouter, **options: Any) -> dict[str, Record]:
    serve(mock)
    return {record.native_id: record for record in adapter(**options).fetch()}


def test_is_registered() -> None:
    assert REGISTRY["proxmox"] is Proxmox


def test_the_token_goes_in_the_proxmox_header(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    adapter().fetch()
    header = routes["list"].calls[0].request.headers["authorization"]
    assert header == f"PVEAPIToken={TOKEN}"
    assert routes["list"].calls[0].request.url.params["type"] == "vm"


def test_a_running_vm_with_the_guest_agent(mock: respx.MockRouter) -> None:
    web = records(mock)["qemu:100"]
    assert web.name == "web-01"
    assert web.uuids == ["5c1e7f0a-3b2d-4c6e-9a8b-1f2e3d4c5b6a"]
    assert web.macs == ["bc:24:11:aa:00:11", "bc:24:11:aa:01:11"]
    # cloud-init's static IP, then the agent's; no loopback, no link-local
    assert web.ips == ["192.0.2.11", "2001:db8::11"]
    assert web.state == "running"
    assert web.attributes == {
        "running": True,
        "kind": "vm",
        "node": "pve1",
        "pool": "shop",
        "tags": ["prod", "web"],
        "hastate": "started",
    }


def test_a_vm_whose_agent_does_not_answer_keeps_its_config(mock: respx.MockRouter) -> None:
    db = records(mock)["qemu:101"]
    assert (db.ips, db.macs, db.uuids) == (
        [],
        ["bc:24:11:aa:00:21"],
        ["7d3a9c10-1e2f-4a5b-8c6d-0e1f2a3b4c5d"],
    )


def test_a_stopped_vm_without_agent_is_not_asked(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    build = {r.native_id: r for r in adapter().fetch()}["qemu:103"]
    assert (build.state, build.attributes["running"]) == ("stopped", False)
    assert not any("103/agent" in str(c.request.url) for c in mock.calls)
    assert routes["config103"].called


def test_a_running_container(mock: respx.MockRouter) -> None:
    dns = records(mock)["lxc:201"]
    assert dns.name == "dns-01"
    assert dns.ips == ["192.0.2.53", "2001:db8::53"]  # ip6=auto is no address
    assert dns.macs == ["bc:24:11:dd:ee:01"]
    assert dns.uuids == []
    assert (dns.attributes["kind"], dns.attributes["tags"]) == ("container", ["infra"])


def test_a_stopped_container_with_dhcp(mock: respx.MockRouter) -> None:
    mail = records(mock)["lxc:202"]
    assert (mail.ips, mail.macs, mail.state) == ([], ["bc:24:11:dd:ee:02"], "stopped")


def test_templates_are_left_out(mock: respx.MockRouter) -> None:
    assert "qemu:9000" not in records(mock)


def test_a_guest_on_a_node_the_cluster_lost_is_not_asked_but_named(
    mock: respx.MockRouter, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        app = records(mock)["qemu:104"]
    assert (app.name, app.state, app.ips) == ("app-09", "unknown", [])
    assert not any("/104/" in str(c.request.url) for c in mock.calls)
    assert "node pve3 did not answer; 1 guest(s) without config or IPs: app-09" in caplog.text


@pytest.mark.parametrize(
    "failure",
    [httpx.Response(595, text="595 No route to host"), httpx.ReadTimeout("no answer")],
    ids=["595", "timeout"],
)
def test_a_node_that_stops_answering_is_asked_nothing_more(
    failure: Any, mock: respx.MockRouter, caplog: pytest.LogCaptureFixture
) -> None:
    routes = serve(mock)
    if isinstance(failure, httpx.Response):
        mock.get("/nodes/pve2/qemu/103/config").mock(return_value=failure)
    else:
        mock.get("/nodes/pve2/qemu/103/config").mock(side_effect=failure)
    with caplog.at_level(logging.WARNING):
        found = {r.native_id: r for r in adapter().fetch()}
    # one wait for pve2, not one per guest: its containers are taken from the list as they are
    assert not routes["config201"].called and not routes["config202"].called
    assert not routes["lxc"].called
    assert (found["lxc:201"].state, found["lxc:201"].ips) == ("running", [])
    assert "node pve2 did not answer; 3 guest(s) without config or IPs: build-07, dns-01, " in (
        caplog.text
    )
    assert found["qemu:100"].ips  # the other nodes are read as usual


def test_a_config_proxmox_cannot_give_is_a_warning_of_its_own(
    mock: respx.MockRouter, caplog: pytest.LogCaptureFixture
) -> None:
    routes = serve(mock)
    mock.get("/nodes/pve2/qemu/103/config").respond(500, json={"data": None, "message": "x"})
    with caplog.at_level(logging.WARNING):
        found = {r.native_id: r for r in adapter().fetch()}
    assert found["qemu:103"].macs == []
    assert routes["config201"].called  # the node answers: its other guests are read
    assert "could not give the config or IPs of 1 guest(s) (HTTP 500): build-07" in caplog.text
    assert "pve2 did not answer" not in caplog.text


def test_a_guest_agent_that_is_not_running_is_no_warning(
    mock: respx.MockRouter, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        records(mock)  # db-01's agent answers 500: not running
    assert "db-01" not in caplog.text


@pytest.mark.parametrize("body", [b"", b"forbidden"], ids=["empty", "not JSON"])
def test_a_403_from_the_agent_counts_whatever_its_text(
    body: bytes, mock: respx.MockRouter, caplog: pytest.LogCaptureFixture
) -> None:
    routes = serve(mock)
    mock.get("/nodes/pve1/qemu/100/agent/network-get-interfaces").respond(403, content=body)
    with caplog.at_level(logging.WARNING):
        adapter().fetch()
    assert caplog.text.count("may not ask guest agents") == 1
    assert not routes["agent101"].called


def test_only_the_mac_settings_of_a_network_line_are_read() -> None:
    from oneglass.adapters.proxmox import _from_config

    ips: list[str] = []
    macs: list[str] = []
    uuids: list[str] = []
    config = {
        "net0": "virtio=BC:24:11:AA:00:99,bridge=vmbr0,trunks=aabbccddeeff",
        "net1": "e1000,bridge=vmbr1,macaddr=bc:24:11:aa:01:99",
    }
    _from_config("qemu", config, ips, macs, uuids)
    assert macs == ["bc:24:11:aa:00:99", "bc:24:11:aa:01:99"]


def test_proxmox_8_without_agent_rights_warns_once_and_goes_on(
    mock: respx.MockRouter, caplog: pytest.LogCaptureFixture
) -> None:
    routes = serve(mock, agent="agent_forbidden.json")
    with caplog.at_level(logging.WARNING):
        web = {r.native_id: r for r in adapter().fetch()}["qemu:100"]
    assert web.ips == ["192.0.2.11"]  # from the config only
    assert caplog.text.count("may not ask guest agents") == 1
    assert not routes["agent101"].called  # not asked again


def test_without_guest_agent_no_agent_is_asked(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    adapter(guest_agent=False).fetch()
    assert not routes["agent"].called
    assert routes["lxc"].called  # containers report their IPs without an agent


def test_nodes_only_when_asked(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    assert not any(r.native_id.startswith("node:") for r in adapter().fetch())
    assert not routes["status"].called
    nodes = {r.native_id: r for r in adapter(nodes=True).fetch() if r.native_id[:5] == "node:"}
    assert set(nodes) == {"node:pve1", "node:pve2", "node:pve3"}
    assert (nodes["node:pve1"].ips, nodes["node:pve1"].state) == (["203.0.113.1"], "online")
    assert nodes["node:pve3"].attributes == {"running": False, "kind": "node"}


@pytest.mark.parametrize(
    ("status", "says"),
    [(401, "check the token (USER@REALM!TOKENID=SECRET)"), (403, "PVEAuditor role on /")],
)
def test_auth_errors_say_what_to_check(status: int, says: str, mock: respx.MockRouter) -> None:
    mock.get("/cluster/resources").respond(status, json={"data": None})
    with pytest.raises(AdapterError) as info:
        adapter().fetch()
    assert says in info.value.reason
    assert SECRET not in info.value.reason


def test_a_token_without_its_id_is_refused_before_any_request(
    mock: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PVE_TOKEN", SECRET)  # the secret alone, as Proxmox shows it once
    route = mock.get("/cluster/resources")
    with pytest.raises(AdapterError) as info:
        adapter().fetch()
    assert "USER@REALM!TOKENID=SECRET" in info.value.reason
    assert SECRET not in info.value.reason
    assert not route.called


def test_a_token_is_required() -> None:
    with pytest.raises(ConfigError, match="Proxmox VE needs an API token"):
        Proxmox("pve", {"url": URL})


def config(source: str, target: str, other: list[dict[str, Any]]) -> Config:
    systems = {
        "pve": {"type": "proxmox", "options": {"url": URL, "token_env": "PVE_TOKEN"}},
        "other": {"type": "test-records", "options": {"records": other}},
    }
    return Config.model_validate(
        {
            "source": source,
            "systems": systems,
            "rules": [{"id": "r", "require": {"system": target}}],
        }
    )


def test_proxmox_as_the_source(mock: respx.MockRouter) -> None:
    serve(mock)
    monitoring: list[dict[str, Any]] = [
        {"native_id": "1", "name": "web-01.example.net", "ips": ["192.0.2.11"]},
        {"native_id": "2", "name": "dns-01"},
    ]
    report = run(config("pve", "other", monitoring))
    found = {f.asset: f.status for f in report.findings}
    assert found["web-01"] is Status.OK
    assert found["dns-01"] is Status.OK
    assert found["db-01"] is Status.MISSING
    assert len(found) == 6  # the template is no machine


def test_proxmox_checked_against_another_source(mock: respx.MockRouter) -> None:
    serve(mock)
    inventory: list[dict[str, Any]] = [
        {"native_id": "a", "name": "srv-a", "uuids": ["7D3A9C10-1E2F-4A5B-8C6D-0E1F2A3B4C5D"]},
        {"native_id": "b", "name": "srv-b"},
    ]
    report = run(config("other", "pve", inventory))
    assert {(f.asset, f.status, f.matched_by) for f in report.findings} == {
        ("srv-a", Status.OK, "uuid"),
        ("srv-b", Status.MISSING, None),
    }
