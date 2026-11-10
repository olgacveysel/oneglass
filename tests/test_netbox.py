"""The NetBox adapter, tested offline against answers shaped after NetBox's REST API (4.2 to 4.7):
as the source, and as a system checked against one."""

import json
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.netbox import Netbox
from oneglass.config import Config, ConfigError
from oneglass.engine import run
from oneglass.models import Record, Status

URL = "https://netbox.example.net"
VMS = "/api/virtualization/virtual-machines/"
DEVICES = "/api/dcim/devices/"
IPS = "/api/ipam/ip-addresses/"
FIXTURES = Path(__file__).parent / "fixtures" / "netbox"
V1 = "0123456789abcdef0123456789abcdef01234567"
V2 = "nbt_k3y.s3cr3t-plaintext"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETBOX_TOKEN", V1)
    monkeypatch.setenv("NETBOX_TOKEN_V2", V2)


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=URL, assert_all_called=False) as router:
        yield router


def serve(mock: respx.MockRouter) -> dict[str, respx.Route]:
    def vms(request: httpx.Request) -> httpx.Response:
        page = "vms_page2.json" if request.url.params.get("offset") else "vms_page1.json"
        return httpx.Response(200, json=fixture(page))

    return {
        "vms": mock.get(VMS).mock(side_effect=vms),
        "devices": mock.get(DEVICES).respond(200, json=fixture("devices.json")),
        "ips": mock.get(IPS).respond(200, json=fixture("ip_addresses.json")),
    }


def adapter(**options: Any) -> Netbox:
    return Netbox("netbox", {"url": URL, "token_env": "NETBOX_TOKEN", **options})


def records(mock: respx.MockRouter, **options: Any) -> dict[str, Record]:
    serve(mock)
    return {record.native_id: record for record in adapter(**options).fetch()}


def test_is_registered() -> None:
    assert REGISTRY["netbox"] is Netbox


def test_a_virtual_machine(mock: respx.MockRouter) -> None:
    web = records(mock, uuid_field="vm_uuid")["vm:11"]
    assert web.name == "web-01.example.net"
    assert web.ips == ["192.0.2.11", "2001:db8::11"]
    # from the primary IP, and from every IP assigned to it (case does not matter)
    assert web.hostnames == ["web-01.example.net", "web-01.internal.example.net"]
    assert web.uuids == ["4c4c4544-0042-3510-8052-b4c04f4e0011"]
    assert web.state == "active"
    assert web.attributes == {
        "kind": "vm",
        "status": "active",
        "site": "fsn1",
        "cluster": "xcp-pool-1",
        "role": "web-server",
        "tenant": "shop",
        "platform": "debian-13",
        "tags": ["prod"],
    }


def test_a_virtual_machine_with_little_set(mock: respx.MockRouter) -> None:
    db = records(mock)["vm:12"]
    assert (db.name, db.ips, db.hostnames, db.uuids, db.state) == ("db-01", [], [], [], "planned")
    assert db.attributes == {"kind": "vm", "status": "planned", "tags": []}


def test_a_device(mock: respx.MockRouter) -> None:
    backup = records(mock)["device:5"]
    assert (backup.name, backup.ips, backup.hostnames) == (
        "backup-srv-01.example.net",
        ["203.0.113.41"],
        ["backup.example.net"],
    )
    assert backup.attributes["kind"] == "device"
    assert backup.attributes["role"] == "backup"


def test_unnamed_devices_are_left_out_with_a_warning(
    mock: respx.MockRouter, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        found = records(mock)
    assert "device:6" not in found
    assert "netbox: 1 device has no name and was left out" in caplog.text


def test_it_pages_on_the_configured_server_and_asks_only_for_what_it_needs(
    mock: respx.MockRouter,
) -> None:
    routes = serve(mock)
    assert len(adapter(page_size=2).fetch()) == 4
    # the next link said http://netbox.internal:8080: it is followed on url, never there
    assert [str(c.request.url.host) for c in routes["vms"].calls] == ["netbox.example.net"] * 2
    first = routes["vms"].calls[0].request.url.params
    assert first["limit"] == "2"
    assert "custom_fields" in first["fields"].split(",")


def test_filters_go_to_both_lists(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    adapter(filters={"status": ["active", "planned"], "site": "fsn1"}).fetch()
    for name in ("vms", "devices"):
        params = routes[name].calls[0].request.url.params
        assert params.get_list("status") == ["active", "planned"]
        assert params["site"] == "fsn1"


def test_only_vms_or_only_devices(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    assert {r.native_id[:3] for r in adapter(devices=False).fetch()} == {"vm:"}
    assert not routes["devices"].called


def test_without_dns_names_there_is_no_ip_request(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    web = {r.native_id: r for r in adapter(dns_names=False).fetch()}["vm:11"]
    assert web.hostnames == ["web-01.example.net"]  # the primary IP's own dns_name stays
    assert not routes["ips"].called


@pytest.mark.parametrize(
    ("env", "header"), [("NETBOX_TOKEN", f"Token {V1}"), ("NETBOX_TOKEN_V2", f"Bearer {V2}")]
)
def test_both_token_formats(env: str, header: str, mock: respx.MockRouter) -> None:
    routes = serve(mock)
    adapter(token_env=env).fetch()
    assert routes["vms"].calls[0].request.headers["authorization"] == header


def test_the_token_is_read_once(
    mock: respx.MockRouter, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from oneglass.adapters import base

    reads: list[str] = []
    real = base.read_secret

    def counting(system: str, name: str, env: str | None, file: Path | None) -> Any:
        reads.append(name)
        return real(system, name, env, file)

    monkeypatch.setattr("oneglass.adapters.netbox.read_secret", counting)
    monkeypatch.setattr("oneglass.adapters.http.read_secret", counting)
    serve(mock)
    adapter().fetch()
    assert reads == ["token"]


def test_without_a_token_it_reads_as_anonymous(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    Netbox("netbox", {"url": URL}).fetch()
    assert "authorization" not in routes["vms"].calls[0].request.headers


def test_a_bad_token_says_what_to_check(mock: respx.MockRouter) -> None:
    mock.get(VMS).respond(403, json=fixture("error_403.json"))
    with pytest.raises(AdapterError) as info:
        adapter().fetch()
    assert "NetBox answers 403 for a wrong or missing token too" in info.value.reason
    assert V1 not in info.value.reason


def test_filter_names_are_checked() -> None:
    with pytest.raises(ConfigError, match="filters"):
        adapter(filters={"site&x": "1"})


def config(source: str, target: str, records_of_other: list[dict[str, Any]]) -> Config:
    systems = {
        "netbox": {"type": "netbox", "options": {"url": URL, "token_env": "NETBOX_TOKEN"}},
        "other": {"type": "test-records", "options": {"records": records_of_other}},
    }
    return Config.model_validate(
        {
            "source": source,
            "systems": systems,
            "rules": [{"id": "r", "require": {"system": target}}],
        }
    )


def test_netbox_as_the_source(mock: respx.MockRouter) -> None:
    serve(mock)
    other = [{"native_id": "1", "name": "WEB-01", "ips": ["192.0.2.11"]}]
    report = run(config("netbox", "other", other))
    assert {(f.asset, f.status) for f in report.findings} == {
        ("web-01.example.net", Status.OK),
        ("db-01", Status.MISSING),
        ("build-07", Status.MISSING),
        ("backup-srv-01.example.net", Status.MISSING),
    }


def test_netbox_checked_against_another_source(mock: respx.MockRouter) -> None:
    serve(mock)
    platform = [
        {"native_id": "vm:1", "name": "web-01.internal.example.net"},  # by a DNS name in NetBox
        {"native_id": "vm:2", "name": "app-09.example.net"},
    ]
    report = run(config("other", "netbox", platform))
    assert {(f.asset, f.status, f.matched_by) for f in report.findings} == {
        ("web-01.internal.example.net", Status.OK, "fqdn"),
        ("app-09.example.net", Status.MISSING, None),
    }
