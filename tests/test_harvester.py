"""The Harvester adapter, tested offline against answers shaped after the KubeVirt API."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.harvester import Harvester
from oneglass.config import ConfigError
from oneglass.models import Record

URL = "https://192.0.2.100:6443"
VMS = "/apis/kubevirt.io/v1/virtualmachines"
VMIS = "/apis/kubevirt.io/v1/virtualmachineinstances"
FIXTURES = Path(__file__).parent / "fixtures" / "harvester"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HARVESTER_TOKEN", "sa-test-token")


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=URL, assert_all_called=False) as router:
        yield router


def vm_pages(request: httpx.Request) -> httpx.Response:
    page = "vms_page2.json" if "continue" in request.url.params else "vms_page1.json"
    return httpx.Response(200, json=fixture(page))


def serve(mock: respx.MockRouter) -> dict[str, respx.Route]:
    return {
        "vms": mock.get(VMS).mock(side_effect=vm_pages),
        "vmis": mock.get(VMIS).respond(200, json=fixture("vmis.json")),
    }


def adapter(**options: Any) -> Harvester:
    return Harvester("harvester", {"url": URL, "token_env": "HARVESTER_TOKEN", **options})


def vms(mock: respx.MockRouter, **options: Any) -> dict[str, Record]:
    serve(mock)
    return {record.name: record for record in adapter(**options).fetch()}


def reason_of(harvester: Harvester) -> str:
    with pytest.raises(AdapterError) as info:
        harvester.fetch()
    return info.value.reason


def test_is_registered_as_harvester() -> None:
    assert REGISTRY["harvester"] is Harvester


def test_vms_become_records(mock: respx.MockRouter) -> None:
    web = vms(mock)["web-03"]
    assert web.native_id == "vm:default/web-03"
    assert web.hostnames == ["web-03.example.net"]
    assert web.uuids == ["5d307ca9-b3ef-428c-8861-06e72d69f223"]  # the firmware UUID
    assert web.ips == ["192.0.2.13", "fe80::5054:ff:feaa:301"]  # prefix lengths removed
    assert web.macs == ["52:54:00:aa:03:01"]
    assert web.state == "running"
    assert web.attributes == {
        "running": True,
        "status": "Running",
        "namespace": "default",
        "label_harvesterhci.io/creator": "harvester",
        "label_harvesterhci.io/os": "linux",
    }


def test_a_stopped_vm_keeps_its_configured_mac(mock: respx.MockRouter) -> None:
    db = vms(mock)["db-03"]
    assert (db.state, db.attributes["running"], db.ips) == ("stopped", False, [])
    assert db.macs == ["52:54:00:aa:03:02"]
    assert db.hostnames == []  # the hostname is just the VM name again


def test_a_vm_without_guest_agent_or_firmware_uuid(mock: respx.MockRouter) -> None:
    node = vms(mock)["k8s-node-1"]
    assert (node.ips, node.uuids, node.macs) == ([], [], ["52:54:00:bb:00:01"])
    assert node.attributes["guest_cluster"] == "apps"  # a Rancher guest-cluster node


def test_harvester_system_is_skipped(mock: respx.MockRouter) -> None:
    # during an upgrade Harvester runs a helper VM there
    assert set(vms(mock)) == {"web-03", "db-03", "k8s-node-1"}


def test_namespaces_keep_only_those(mock: respx.MockRouter) -> None:
    assert set(vms(mock, namespaces=["rancher-guests"])) == {"k8s-node-1"}


def test_vms_are_paged_and_the_token_is_sent(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    adapter().fetch()
    pages = [dict(call.request.url.params) for call in routes["vms"].calls]
    assert pages == [
        {"limit": "500"},
        {"limit": "500", "continue": "eyJ2IjoibWV0YS5rOHMuaW8vdjEiLCJydiI6MTIzNDV9"},
    ]
    assert routes["vmis"].calls.last.request.headers["Authorization"] == "Bearer sa-test-token"


def test_no_vms(mock: respx.MockRouter) -> None:
    empty = {"kind": "VirtualMachineList", "metadata": {"continue": ""}, "items": []}
    mock.get(VMS).respond(200, json=empty)
    mock.get(VMIS).respond(200, json={**empty, "kind": "VirtualMachineInstanceList"})
    assert adapter().fetch() == []


def test_an_unknown_token(mock: respx.MockRouter) -> None:
    mock.get(VMS).respond(401, json=fixture("status_unauthorized.json"))
    assert reason_of(adapter()) == f"HTTP 401 from GET {VMS}: check the token"


def test_a_token_without_read_rights(mock: respx.MockRouter) -> None:
    mock.get(VMS).respond(403, json=fixture("status_forbidden.json"))
    assert reason_of(adapter()) == f"HTTP 403 from GET {VMS}: check what the token may read"


def test_a_vm_without_name(mock: respx.MockRouter) -> None:
    mock.get(VMS).respond(200, json={"items": [{"metadata": {}}], "metadata": {}})
    mock.get(VMIS).respond(200, json={"items": [], "metadata": {}})
    assert reason_of(adapter()) == f"GET {VMS}: a VM without name or namespace; check url"


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"url": None}, "url: Input should be a valid string"),
        ({"token_env": None}, "set token_env or token_file"),
        ({"namespaces": "default"}, "namespaces: Input should be a valid list"),
    ],
)
def test_bad_options_are_config_errors(options: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError) as info:
        adapter(**options)
    assert message in str(info.value)
