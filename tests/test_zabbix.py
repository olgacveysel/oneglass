"""The Zabbix adapter, tested offline against answers shaped after the Zabbix 7.0 API docs: as a
system checked against a source, and as the source."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.zabbix import Zabbix
from oneglass.config import Config, ConfigError
from oneglass.engine import run
from oneglass.models import Record, Status

URL = "https://zabbix.example.net/zabbix"
API = "/zabbix/api_jsonrpc.php"
FIXTURES = Path(__file__).parent / "fixtures" / "zabbix"
TOKEN = "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ZABBIX_TOKEN", TOKEN)


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url="https://zabbix.example.net", assert_all_called=False) as router:
        yield router


def adapter(**options: Any) -> Zabbix:
    return Zabbix("zabbix", {"url": URL, "token_env": "ZABBIX_TOKEN", **options})


def records(mock: respx.MockRouter, **options: Any) -> dict[str, Record]:
    mock.post(API).respond(200, json=fixture("hosts.json"))
    return {record.name: record for record in adapter(**options).fetch()}


def test_is_registered() -> None:
    assert REGISTRY["zabbix"] is Zabbix


def test_it_asks_host_get_with_the_token_in_the_header(mock: respx.MockRouter) -> None:
    route = mock.post(API).respond(200, json=fixture("hosts.json"))
    adapter().fetch()
    request = route.calls[0].request
    assert request.headers["authorization"] == f"Bearer {TOKEN}"
    body = json.loads(request.content)
    assert (body["jsonrpc"], body["method"], body["id"]) == ("2.0", "host.get", 1)
    assert "auth" not in body  # removed in Zabbix 7.2
    assert body["params"]["selectHostGroups"] == ["name"]  # selectGroups is gone in 7.2


def test_a_host_with_a_passive_agent(mock: respx.MockRouter) -> None:
    web = records(mock)["web-01.example.net"]
    assert web.native_id == "host:10501"
    assert web.hostnames == ["web-01.internal.example.net"]  # "Web 01 (shop)" is no hostname
    assert web.ips == ["192.0.2.11"]
    assert web.macs == ["bc:24:11:aa:00:11"]  # free text in inventory B is not a MAC
    assert web.state == "available"
    assert web.attributes == {
        "visible_name": "Web 01 (shop)",
        "monitored": True,
        "in_maintenance": False,
        "discovered": False,
        "groups": ["Linux servers"],
        "tags": ["env=prod", "web"],
    }


def test_a_discovered_host_in_maintenance_without_inventory(mock: respx.MockRouter) -> None:
    db = records(mock)["db-01"]
    assert db.hostnames == ["db-01.example.net"]  # the visible name, when it is a hostname
    assert (db.macs, db.state) == ([], "unavailable")  # active checks stopped reporting
    assert db.attributes["in_maintenance"] is True
    assert db.attributes["discovered"] is True
    assert db.attributes["groups"] == ["Linux servers", "Databases"]


def test_active_checks_count_when_the_passive_agent_does_not_answer(
    mock: respx.MockRouter,
) -> None:
    assert records(mock)["app-02"].state == "available"


def test_a_disabled_host_is_disabled_whatever_its_interfaces_say(mock: respx.MockRouter) -> None:
    old = records(mock)["old-01"]
    assert (old.state, old.attributes["monitored"]) == ("disabled", False)


def test_a_host_without_agent_goes_by_its_other_interfaces(mock: respx.MockRouter) -> None:
    assert records(mock)["switch-01"].state == "unavailable"


def test_groups_leave_out_other_hosts(mock: respx.MockRouter) -> None:
    found = records(mock, groups=["Linux servers"])
    assert "switch-01" not in found
    assert len(found) == 4


@pytest.mark.parametrize(
    ("name", "says"),
    [
        ("error_not_authorized.json", "check the token (not expired or disabled)"),
        ("error_no_permissions.json", "check that the user role allows host.get"),
    ],
)
def test_errors_say_what_to_check(name: str, says: str, mock: respx.MockRouter) -> None:
    mock.post(API).respond(200, json=fixture(name))
    with pytest.raises(AdapterError) as info:
        adapter().fetch()
    assert says in info.value.reason
    assert TOKEN not in info.value.reason


def test_an_answer_that_is_not_zabbix(mock: respx.MockRouter) -> None:
    mock.post(API).respond(200, json={"hello": "world"})
    with pytest.raises(AdapterError, match="no host list; check url"):
        adapter().fetch()


def test_http_errors_go_through_the_shared_client(mock: respx.MockRouter) -> None:
    mock.post(API).mock(side_effect=httpx.ConnectError("refused"))
    with pytest.raises(AdapterError, match="cannot connect"):
        adapter().fetch()


def test_a_token_is_required() -> None:
    with pytest.raises(ConfigError, match="Zabbix needs an API token"):
        Zabbix("zabbix", {"url": URL})


def test_the_url_is_the_frontend() -> None:
    with pytest.raises(ConfigError, match="without api_jsonrpc.php"):
        adapter(url=f"{URL}/api_jsonrpc.php")


def config(source: str, target: str, other: list[dict[str, Any]]) -> Config:
    systems = {
        "zabbix": {"type": "zabbix", "options": {"url": URL, "token_env": "ZABBIX_TOKEN"}},
        "other": {"type": "test-records", "options": {"records": other}},
    }
    rule: dict[str, Any] = {"system": target}
    if target == "zabbix":
        rule["state"] = ["available"]
    return Config.model_validate(
        {"source": source, "systems": systems, "rules": [{"id": "r", "require": rule}]}
    )


def test_zabbix_checked_against_a_source(mock: respx.MockRouter) -> None:
    mock.post(API).respond(200, json=fixture("hosts.json"))
    platform: list[dict[str, Any]] = [
        {"native_id": "vm:1", "name": "web-01.example.net", "macs": ["BC-24-11-AA-00-11"]},
        {"native_id": "vm:2", "name": "db-01.example.net"},  # by the visible name
        {"native_id": "vm:3", "name": "old-01"},
        {"native_id": "vm:4", "name": "new-01"},
    ]
    report = run(config("other", "zabbix", platform))
    assert {(f.asset, f.status) for f in report.findings} == {
        ("web-01.example.net", Status.OK),
        ("db-01.example.net", Status.UNHEALTHY),
        ("old-01", Status.UNHEALTHY),
        ("new-01", Status.MISSING),
    }


def test_zabbix_as_the_source(mock: respx.MockRouter) -> None:
    mock.post(API).respond(200, json=fixture("hosts.json"))
    report = run(config("zabbix", "other", [{"native_id": "1", "name": "APP-02"}]))
    found = {f.asset: f.status for f in report.findings}
    assert found["app-02"] is Status.OK
    assert found["web-01.example.net"] is Status.MISSING


def host(**fields: Any) -> dict[str, Any]:
    return {"hostid": "1", "host": "srv-17", "name": "srv-17", "status": "0", **fields}


def one(mock: respx.MockRouter, entry: dict[str, Any]) -> Record:
    mock.post(API).respond(200, json={"jsonrpc": "2.0", "result": [entry], "id": 1})
    [record] = adapter().fetch()
    return record


@pytest.mark.parametrize(
    ("text", "macs"),
    [
        ("Dell R640 bay 12", []),  # twelve hex digits in it, but no MAC
        ("aa:bb:cc:dd:ee:01 / spare", ["aa:bb:cc:dd:ee:01"]),
        ("AA-BB-CC-DD-EE-01, aabb.ccdd.ee02", ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"]),
    ],
)
def test_only_macs_written_as_macs_count(
    text: str, macs: list[str], mock: respx.MockRouter
) -> None:
    assert one(mock, host(inventory={"macaddress_a": text})).macs == macs


@pytest.mark.parametrize(
    ("visible", "hostnames"),
    [("Database", []), ("db-17", []), ("db-17.example.net", ["db-17.example.net"])],
)
def test_a_visible_name_counts_only_as_a_full_name(
    visible: str, hostnames: list[str], mock: respx.MockRouter
) -> None:
    # a single word could match any machine of that short name
    assert one(mock, host(name=visible)).hostnames == hostnames
