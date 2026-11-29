"""The vCenter adapter, tested offline against answers shaped after the vSphere Automation API
reference (vSphere 8.0 U3 and 9.0): as a source, and as a system checked against one."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.vcenter import Vcenter
from oneglass.config import Config
from oneglass.engine import run
from oneglass.matching import byte_swapped_uuid
from oneglass.models import Record, Status

URL = "https://vcenter.example.net"
PASSWORD = "vc-Pa55word-0f1e2d"
SESSION = "b0a5c4e6d1f2a3b4c5d6e7f8091a2b3c"
ANSWERS = json.loads(
    (Path(__file__).parent / "fixtures" / "vcenter" / "answers.json").read_text(encoding="utf-8")
)


@pytest.fixture(autouse=True)
def secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VCENTER_PASSWORD", PASSWORD)


def serve(router: respx.MockRouter) -> dict[str, respx.Route]:
    def hosts(request: httpx.Request) -> httpx.Response:
        cluster = request.url.params.get("clusters")
        return httpx.Response(200, json=ANSWERS[f"hosts_in_{cluster}" if cluster else "hosts"])

    def vms(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=ANSWERS[f"vms_on_{request.url.params['hosts']}"])

    def vm(request: httpx.Request) -> httpx.Response:
        parts = request.url.path.split("/")  # /api/vcenter/vm/<id>[/guest/<what>[/interfaces]]
        vm_id, rest = parts[4], parts[5:]
        if not rest:
            found = ANSWERS.get(vm_id)
            return (
                httpx.Response(200, json=found)
                if found
                else httpx.Response(404, json=ANSWERS["not_found"])
            )
        key = f"{vm_id}-{'identity' if rest[-1] == 'identity' else 'interfaces'}"
        if key in ANSWERS:
            return httpx.Response(200, json=ANSWERS[key])
        return httpx.Response(503, json=ANSWERS["tools_not_running"])

    return {
        "login": router.post("/api/session").respond(201, json=SESSION),
        "logout": router.delete("/api/session").respond(204),
        "clusters": router.get("/api/vcenter/cluster").respond(200, json=ANSWERS["clusters"]),
        "hosts": router.get("/api/vcenter/host").mock(side_effect=hosts),
        "vms": router.get("/api/vcenter/vm").mock(side_effect=vms),
        "vm": router.get(url__regex=r"/api/vcenter/vm/vm-\d+").mock(side_effect=vm),
    }


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=URL, assert_all_called=False) as router:
        yield router


def adapter(**options: Any) -> Vcenter:
    return Vcenter(
        "vcenter",
        {"url": URL, "username": "oneglass@vsphere.local", "password_env": "VCENTER_PASSWORD"}
        | options,
    )


def records(mock: respx.MockRouter, **options: Any) -> dict[str, Record]:
    serve(mock)
    return {r.native_id: r for r in adapter(**options).fetch()}


def test_is_registered() -> None:
    assert REGISTRY["vcenter"] is Vcenter


def test_it_signs_in_uses_the_session_and_signs_out(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    adapter().fetch()
    login = routes["login"].calls[0].request
    assert login.headers["authorization"].startswith("Basic ")
    later = routes["clusters"].calls[0].request
    assert later.headers["vmware-api-session-id"] == SESSION
    assert "authorization" not in later.headers
    assert routes["logout"].call_count == 1


def test_it_signs_out_even_when_reading_fails(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    mock.get("/api/vcenter/cluster").respond(500)
    with pytest.raises(AdapterError):
        adapter().fetch()
    assert routes["logout"].call_count == 1


def test_a_running_vm_with_vmware_tools(mock: respx.MockRouter) -> None:
    web = records(mock)["vm:vm-1042"]
    assert web.name == "web01"
    assert web.hostnames == ["web01.example.net"]
    assert web.ips == ["192.0.2.21", "2001:db8::21"]  # no link-local
    assert web.macs == ["00:50:56:b8:00:14"]
    # as vCenter shows it, and as Windows or Linux on hardware 13+ see it from inside
    assert web.uuids == [
        "4238d4b6-0090-3e75-9406-b310eafa2b1e",
        "b6d43842-9000-753e-9406-b310eafa2b1e",
    ]
    assert web.state == "running"
    assert web.attributes == {
        "running": True,
        "power_state": "POWERED_ON",
        "host": "esx01.example.net",
        "cluster": "prod-cluster",
        "guest_os": "RHEL_9_64",
        "hardware_version": "VMX_21",
        "instance_uuid": "5038a1c2-7d1e-4f2a-9b3c-0d4e5f6a7b8c",
    }


def test_a_vm_that_is_off_is_not_asked_about_its_guest(mock: respx.MockRouter) -> None:
    serve(mock)
    found = {r.native_id: r for r in adapter().fetch()}
    db = found["vm:vm-1043"]
    assert (db.state, db.ips, db.macs) == ("stopped", [], ["00:50:56:b8:00:31"])
    assert not any("vm-1043/guest" in str(c.request.url) for c in mock.calls)


def test_a_vm_without_vmware_tools_keeps_what_vcenter_knows(mock: respx.MockRouter) -> None:
    legacy = records(mock)["vm:vm-2001"]
    assert (legacy.hostnames, legacy.ips) == ([], [])
    assert legacy.macs == ["00:50:56:b8:20:01"]
    assert legacy.attributes["cluster"] == ""  # a host in no cluster
    assert legacy.attributes["host"] == "esx-lab.example.net"


def test_a_template_or_a_vm_that_is_gone_is_left_out(mock: respx.MockRouter) -> None:
    assert "vm:vm-9000" not in records(mock)


def test_without_guest_vmware_tools_is_not_asked(mock: respx.MockRouter) -> None:
    serve(mock)
    web = {r.native_id: r for r in adapter(guest=False).fetch()}["vm:vm-1042"]
    assert (web.hostnames, web.ips) == ([], [])
    assert not any("/guest/" in str(c.request.url) for c in mock.calls)


def test_clusters_leave_out_the_other_hosts(mock: respx.MockRouter) -> None:
    found = records(mock, clusters=["prod-cluster"])
    assert set(found) == {"vm:vm-1042", "vm:vm-1043"}


def test_an_unknown_cluster_is_an_error(mock: respx.MockRouter) -> None:
    serve(mock)
    with pytest.raises(AdapterError, match="clusters: test-cluster not found"):
        adapter(clusters=["test-cluster"]).fetch()


@pytest.mark.parametrize(
    ("status", "says"),
    [(401, "check the username and password"), (403, "Read-only role at the vCenter root")],
)
def test_auth_errors_say_what_to_check(status: int, says: str, mock: respx.MockRouter) -> None:
    routes = serve(mock)
    if status == 401:
        mock.post("/api/session").respond(401, json=ANSWERS["unauthenticated"])
    else:
        mock.get("/api/vcenter/cluster").respond(403)
    with pytest.raises(AdapterError) as info:
        adapter().fetch()
    assert says in info.value.reason
    assert PASSWORD not in info.value.reason
    assert SESSION not in info.value.reason
    assert routes["logout"].call_count == (0 if status == 401 else 1)


def test_a_vm_that_times_out_fails_the_read(mock: respx.MockRouter) -> None:
    # a source must not lose a machine silently: its gaps would vanish with it
    # registered first: respx answers with the first route that matches
    mock.get("/api/vcenter/vm/vm-1043").mock(side_effect=httpx.ReadTimeout("slow"))
    serve(mock)
    with pytest.raises(AdapterError, match="no answer"):
        adapter().fetch()


def test_byte_swapped_uuid() -> None:
    # Microsoft's example: the VMX file / vCenter, and Windows' Win32_ComputerSystemProduct
    assert byte_swapped_uuid("4238d4b6-0090-3e75-9406-b310eafa2b1e") == (
        "b6d43842-9000-753e-9406-b310eafa2b1e"
    )
    assert byte_swapped_uuid("{B6D43842-9000-753E-9406-B310EAFA2B1E}") == (
        "4238d4b6-0090-3e75-9406-b310eafa2b1e"
    )
    assert byte_swapped_uuid("not-a-uuid") == ""


def config(source: str, target: str, other: list[dict[str, Any]]) -> Config:
    systems = {
        "vcenter": {
            "type": "vcenter",
            "options": {
                "url": URL,
                "username": "oneglass@vsphere.local",
                "password_env": "VCENTER_PASSWORD",
            },
        },
        "other": {"type": "test-records", "options": {"records": other}},
    }
    return Config.model_validate(
        {
            "source": source,
            "systems": systems,
            "rules": [{"id": "r", "require": {"system": target}}],
        }
    )


def test_vcenter_as_the_source(mock: respx.MockRouter) -> None:
    serve(mock)
    # Windows inside legacy-app reports its UUID the other way round: still the same machine
    inventory: list[dict[str, Any]] = [
        {"native_id": "1", "name": "WEB01.example.net"},
        {"native_id": "2", "name": "srv-x", "uuids": ["2B1A4D56-4D3C-6F5E-7A8B-9C0D1E2F3A4B"]},
    ]
    report = run(config("vcenter", "other", inventory))
    found = {f.asset: (f.status, f.matched_by) for f in report.findings}
    assert found["web01"] == (Status.OK, "fqdn")
    assert found["legacy-app"] == (Status.OK, "uuid")
    assert found["db01"] == (Status.MISSING, None)


def test_vcenter_checked_against_another_source(mock: respx.MockRouter) -> None:
    serve(mock)
    platform: list[dict[str, Any]] = [
        {"native_id": "a", "name": "web01.example.net", "macs": ["00-50-56-B8-00-14"]},
        {"native_id": "b", "name": "app-09.example.net"},
    ]
    report = run(config("other", "vcenter", platform))
    assert {(f.asset, f.status) for f in report.findings} == {
        ("web01.example.net", Status.OK),
        ("app-09.example.net", Status.MISSING),
    }
