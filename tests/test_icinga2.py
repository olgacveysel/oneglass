"""The Icinga 2 adapter, tested offline against answers shaped after the Icinga 2.16 docs."""

import base64
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.icinga2 import Icinga2
from oneglass.config import Config, ConfigError
from oneglass.engine import run
from oneglass.models import Record, Status

URL = "https://icinga-master.example.net:5665"
FIXTURES = Path(__file__).parent / "fixtures"
PASSWORD = "icinga-test-password"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ICINGA_PASSWORD", PASSWORD)


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=URL, assert_all_called=False) as router:
        yield router


def adapter(**options: Any) -> Icinga2:
    return Icinga2(
        "icinga",
        {"url": URL, "username": "oneglass", "password_env": "ICINGA_PASSWORD", **options},
    )


def hosts(mock: respx.MockRouter, **options: Any) -> dict[str, Record]:
    mock.get("/v1/objects/hosts").respond(200, json=fixture("icinga2/hosts.json"))
    return {record.name: record for record in adapter(**options).fetch()}


def reason_of(icinga: Icinga2) -> str:
    with pytest.raises(AdapterError) as info:
        icinga.fetch()
    return info.value.reason


def test_is_registered_as_icinga2() -> None:
    assert REGISTRY["icinga2"] is Icinga2


def test_hosts_become_records(mock: respx.MockRouter) -> None:
    found = hosts(mock)
    web = found["web-01.example.net"]
    assert (web.native_id, web.ips, web.state) == ("host:web-01.example.net", ["192.0.2.11"], "up")
    assert web.attributes == {
        "groups": ["linux-servers"],
        "in_downtime": False,
        "acknowledged": False,
    }
    db = found["db-01"]
    # display_name "DB primary" is no hostname, the address is one; address6 is an IP
    assert (db.hostnames, db.ips) == (["db-01.example.net"], ["2001:db8::21"])


def test_only_the_needed_attributes_are_asked_for(mock: respx.MockRouter) -> None:
    route = mock.get("/v1/objects/hosts").respond(200, json={"results": []})
    adapter().fetch()
    request = route.calls.last.request
    assert request.url.params.get_list("attrs") == [
        "name",
        "display_name",
        "address",
        "address6",
        "groups",
        "state",
        "last_check",
        "last_reachable",
        "downtime_depth",
        "acknowledgement",
    ]
    assert "filter" not in request.url.params  # needs an extra permission from Icinga 2.17
    login = base64.b64encode(f"oneglass:{PASSWORD}".encode()).decode()
    assert request.headers["Authorization"] == f"Basic {login}"
    assert request.headers["Accept"] == "application/json"


def test_host_states(mock: respx.MockRouter) -> None:
    found = hosts(mock)
    assert found["web-01.example.net"].state == "up"
    assert found["db-01"].state == "down"
    assert found["db-01"].attributes["in_downtime"] is True
    # never checked: Icinga reports DOWN, but nothing has been checked yet
    assert found["app-03.example.net"].state == "pending"
    assert found["backend-02.example.net"].state == "unreachable"
    assert found["backend-02.example.net"].attributes["acknowledged"] is True


def test_a_host_with_missing_fields(mock: respx.MockRouter) -> None:
    bare = hosts(mock)["bare-host"]
    assert (bare.hostnames, bare.ips, bare.state, bare.attributes["groups"]) == ([], [], "up", [])


def test_groups_keep_only_machines(mock: respx.MockRouter) -> None:
    found = hosts(mock, groups=["linux-servers"])
    assert "www.example.net" not in found  # a website check, not a machine
    assert "bare-host" not in found  # in no group at all
    assert len(found) == 4


def test_no_hosts(mock: respx.MockRouter) -> None:
    mock.get("/v1/objects/hosts").respond(200, json={"results": []})
    assert adapter().fetch() == []


def test_an_error_inside_the_results(mock: respx.MockRouter) -> None:
    # an attribute this Icinga does not know: HTTP 200, with an error where a host should be
    mock.get("/v1/objects/hosts").respond(200, json=fixture("icinga2/invalid_attribute.json"))
    assert reason_of(adapter()) == (
        "GET /v1/objects/hosts: Icinga answered with an error (code 400) instead of a host; "
        "check the Icinga version"
    )


def test_a_bad_login(mock: respx.MockRouter) -> None:
    mock.get("/v1/objects/hosts").respond(401, json=fixture("icinga2/error_unauthorized.json"))
    assert reason_of(adapter()) == (
        "HTTP 401 from GET /v1/objects/hosts: check the username and password"
    )


def test_a_missing_permission(mock: respx.MockRouter) -> None:
    error = fixture("icinga2/error_missing_permission.json")
    mock.get("/v1/objects/hosts").respond(403, json=error)
    assert (
        reason_of(adapter()) == "HTTP 403 from GET /v1/objects/hosts: check what the user may read"
    )


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"url": None}, "url: Input should be a valid string"),
        ({"password_env": None}, "set password_env or password_file"),
        ({"token_env": "X"}, "signs in with username and password_env or password_file"),
        ({"groups": "linux-servers"}, "groups: Input should be a valid list"),
    ],
)
def test_bad_options_are_config_errors(options: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError) as info:
        adapter(**options)
    assert message in str(info.value)


def test_every_hetzner_machine_must_be_in_icinga(monkeypatch: pytest.MonkeyPatch) -> None:
    """The real setup: Hetzner Cloud and Robot together are the source, checked against Icinga."""
    monkeypatch.setenv("HCLOUD_TOKEN", "hc-test-token")
    monkeypatch.setenv("ROBOT_PASSWORD", "robot-test-password")
    config = Config.model_validate(
        {
            "source": ["hcloud", "robot"],
            "systems": {
                "hcloud": {"type": "hetzner-cloud", "options": {"token_env": "HCLOUD_TOKEN"}},
                "robot": {
                    "type": "hetzner-robot",
                    "options": {"username": "#ws+abc", "password_env": "ROBOT_PASSWORD"},
                },
                "icinga": {
                    "type": "icinga2",
                    "options": {
                        "url": URL,
                        "username": "oneglass",
                        "password_env": "ICINGA_PASSWORD",
                    },
                },
            },
            "rules": [{"id": "monitored", "require": {"system": "icinga"}}],
        }
    )
    page1, page2 = (
        fixture("hetzner_cloud/servers_page1.json"),
        fixture("hetzner_cloud/servers_page2.json"),
    )
    with respx.mock(assert_all_called=True) as router:
        router.get("https://api.hetzner.cloud/v1/servers", params={"page": "2"}).respond(
            200, json=page2
        )
        router.get("https://api.hetzner.cloud/v1/servers").respond(200, json=page1)
        router.get("https://robot-ws.your-server.de/server").respond(
            200, json=fixture("hetzner_robot/servers.json")
        )
        router.get(f"{URL}/v1/objects/hosts").respond(200, json=fixture("icinga2/hosts.json"))
        report = run(config)
    assert report.sources == {"hcloud": 3, "robot": 3}
    assert {(f.asset, f.status, f.matched_by) for f in report.findings} == {
        ("web-01.example.net", Status.OK, "fqdn"),
        ("db-01", Status.OK, "short"),  # Icinga's down host in downtime still counts as monitored
        ("build-07", Status.MISSING, None),
        ("mail-01.example.net", Status.MISSING, None),
        ("backup-01", Status.MISSING, None),
        ("server-323", Status.MISSING, None),
    }
