"""The Xen Orchestra adapter (XCP-ng VMs), tested offline against answers shaped after XO's API."""

import base64
import json
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.xen_orchestra import XenOrchestra
from oneglass.config import ConfigError
from oneglass.models import Record

URL = "https://xoa.example.net"
FIXTURES = Path(__file__).parent / "fixtures" / "xen_orchestra"
PASSWORD = "xo-test-password"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XO_PASSWORD", PASSWORD)


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=URL, assert_all_called=False) as router:
        yield router


def serve(mock: respx.MockRouter, servers: str = "servers.json") -> dict[str, respx.Route]:
    return {
        name: mock.get(f"/rest/v0/{name}").respond(200, json=fixture(file))
        for name, file in [
            ("servers", servers),
            ("pools", "pools.json"),
            ("vms", "vms.json"),
            ("vifs", "vifs.json"),
        ]
    }


def adapter(**options: Any) -> XenOrchestra:
    return XenOrchestra(
        "xcpng", {"url": URL, "username": "oneglass", "password_env": "XO_PASSWORD", **options}
    )


def vms(mock: respx.MockRouter) -> dict[str, Record]:
    serve(mock)
    return {record.name: record for record in adapter().fetch()}


def reason_of(xo: XenOrchestra) -> str:
    with pytest.raises(AdapterError) as info:
        xo.fetch()
    return info.value.reason


def test_is_registered_as_xen_orchestra() -> None:
    assert REGISTRY["xen-orchestra"] is XenOrchestra


def test_vms_become_records(mock: respx.MockRouter) -> None:
    web = vms(mock)["web-02.example.net"]
    assert web.native_id == "vm:770aa52a-fd42-8faf-f167-8c5c4a237cac"
    assert web.uuids == ["770aa52a-fd42-8faf-f167-8c5c4a237cac"]
    assert web.ips == ["192.0.2.12", "fe80::4c1:2ff:fe03:412"]  # link-local is ignored later
    assert web.macs == ["fe:2e:01:f9:75:38"]  # from the VM's network interfaces
    assert web.state == "running"
    assert web.attributes == {
        "running": True,
        "power_state": "Running",
        "pool": "pool-prod",
        "tags": ["prod", "web"],
    }


def test_a_halted_vm_has_no_ips_but_keeps_its_mac(mock: respx.MockRouter) -> None:
    db = vms(mock)["db-02"]
    assert (db.state, db.attributes["running"], db.ips, db.macs) == (
        "halted",
        False,
        [],
        ["fe:2e:01:f9:75:39"],
    )


def test_a_vm_without_guest_tools_or_other_fields(mock: respx.MockRouter) -> None:
    build = vms(mock)["build-agent-3"]
    assert (build.ips, build.macs, build.attributes["tags"]) == ([], [], [])
    assert build.attributes["pool"] == "pool-dev"


def test_only_the_needed_fields_are_asked_for(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    adapter().fetch()
    request = routes["vms"].calls.last.request
    assert request.url.params["fields"] == "id,uuid,name_label,power_state,addresses,tags,$pool"
    assert routes["vifs"].calls.last.request.url.params["fields"] == "MAC,$VM"
    login = base64.b64encode(f"oneglass:{PASSWORD}".encode()).decode()
    assert request.headers["Authorization"] == f"Basic {login}"


def test_a_disconnected_pool_stops_the_run(mock: respx.MockRouter) -> None:
    # its VMs would silently be missing from the list of machines, hiding their gaps
    serve(mock, servers="servers_disconnected.json")
    assert reason_of(adapter()) == (
        "pool connection 'pool-dev' (xcp-dev-01.example.net) is disconnected, so its VMs would "
        "be missing; reconnect it in Xen Orchestra, or disable it there"
    )


def test_a_disabled_pool_connection_is_fine(mock: respx.MockRouter) -> None:
    # servers.json has pool-old: disabled and disconnected
    assert len(vms(mock)) == 3


def test_no_visible_pool_connections_is_a_warning(
    mock: respx.MockRouter, caplog: pytest.LogCaptureFixture
) -> None:
    serve(mock)
    mock.get("/rest/v0/servers").respond(200, json=[])
    with caplog.at_level(logging.WARNING, logger="oneglass"):
        assert len(adapter().fetch()) == 3
    assert "xcpng: this user cannot see Xen Orchestra's pool connections" in caplog.text


def test_no_vms(mock: respx.MockRouter) -> None:
    serve(mock)
    mock.get("/rest/v0/vms").respond(200, json=[])
    assert adapter().fetch() == []


def test_a_bad_login(mock: respx.MockRouter) -> None:
    mock.get("/rest/v0/servers").respond(401, json={"error": "invalid credentials"})
    assert (
        reason_of(adapter())
        == "HTTP 401 from GET /rest/v0/servers: check the username and password"
    )


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"url": None}, "url: Input should be a valid string"),
        ({"password_env": None}, "set password_env or password_file"),
        ({"token_env": "X"}, "signs in with username and password_env or password_file"),
    ],
)
def test_bad_options_are_config_errors(options: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError) as info:
        adapter(**options)
    assert message in str(info.value)
