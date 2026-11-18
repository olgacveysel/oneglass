"""The PatchMon adapter, tested offline against answers shaped after PatchMon v2.1.8."""

import base64
import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters import patchmon as module
from oneglass.adapters.patchmon import Patchmon
from oneglass.config import Config, ConfigError
from oneglass.engine import run
from oneglass.models import Record, Status

URL = "https://patchmon.example.net"
PATH = "/api/v1/api/hosts"
KEY = "patchmon_ae_0f1e2d3c4b5a"
SECRET = "s3cret-0f1e2d3c4b5a69788796a5b4c3d2e1f0"
FIXTURES = Path(__file__).parent / "fixtures" / "patchmon"
NOW = datetime(2026, 11, 18, 9, 0, tzinfo=UTC)


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def setup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATCHMON_SECRET", SECRET)
    monkeypatch.setattr(module, "now", lambda: NOW)


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=URL, assert_all_called=False) as router:
        yield router


def adapter(**options: Any) -> Patchmon:
    return Patchmon(
        "patchmon", {"url": URL, "username": KEY, "password_env": "PATCHMON_SECRET", **options}
    )


def records(mock: respx.MockRouter, **options: Any) -> dict[str, Record]:
    mock.get(PATH).respond(200, json=fixture("hosts.json"))
    return {r.name: r for r in adapter(**options).fetch()}


def test_is_registered() -> None:
    assert REGISTRY["patchmon"] is Patchmon


def test_one_request_with_the_key_and_secret(mock: respx.MockRouter) -> None:
    route = mock.get(PATH).respond(200, json=fixture("hosts.json"))
    adapter().fetch()
    request = route.calls[0].request
    expected = base64.b64encode(f"{KEY}:{SECRET}".encode()).decode()
    assert request.headers["authorization"] == f"Basic {expected}"
    assert request.url.params["include"] == "stats"
    assert "hostgroup" not in request.url.params


def test_a_host_that_reported_recently(mock: respx.MockRouter) -> None:
    web = records(mock)["web-01.example.net"]
    assert web.native_id == "host:550e8400-e29b-41d4-a716-446655440011"
    assert (web.ips, web.hostnames, web.state) == (["192.0.2.11"], ["web-01"], "reporting")
    assert web.attributes == {
        "os": "Ubuntu 24.04 LTS",
        "groups": ["Production"],
        "patchmon_state": "overdue",  # PatchMon's own 2-hour view; ours is 24 h
        "updates": 15,
        "security_updates": 3,  # shown, but no rule needs it
        "needs_reboot": False,
        "last_report": "2026-11-18T07:12:44+00:00",
        "age_hours": 1,
        "note": "last report 1 h ago",
    }


def test_a_host_that_stopped_reporting(mock: respx.MockRouter) -> None:
    db = records(mock)["db-01.example.net"]
    assert db.state == "stale"
    assert db.hostnames == []  # "Database 1" is no host name
    assert db.attributes["note"] == "last report 2 days 10 h ago"


def test_a_host_whose_agent_never_reported(mock: respx.MockRouter) -> None:
    app = records(mock)["app-02.example.net"]  # no hostname: the friendly name
    assert (app.state, app.ips) == ("pending", [])
    assert app.attributes["note"] == "the agent never reported"
    assert "last_report" not in app.attributes  # PatchMon's time is the enrolment there


def test_max_age_is_an_option(mock: respx.MockRouter) -> None:
    assert records(mock, max_age_hours=72)["db-01.example.net"].state == "reporting"


def test_groups_are_passed_to_patchmon(mock: respx.MockRouter) -> None:
    route = mock.get(PATH).respond(200, json={"hosts": [], "total": 0})
    adapter(groups=["Production", "Staging"]).fetch()
    assert route.calls[0].request.url.params["hostgroup"] == "Production,Staging"


@pytest.mark.parametrize(
    ("status", "body", "says"),
    [
        (401, {"error": "API key has expired"}, "not expired and of usage type API"),
        (403, {"error": "IP address not allowed"}, "allow the Oneglass machine's address"),
    ],
)
def test_auth_errors_say_what_to_check(
    status: int, body: dict[str, str], says: str, mock: respx.MockRouter
) -> None:
    mock.get(PATH).respond(status, json=body)
    with pytest.raises(AdapterError) as info:
        adapter().fetch()
    assert says in info.value.reason
    assert SECRET not in info.value.reason


def test_an_answer_that_is_not_patchmon(mock: respx.MockRouter) -> None:
    mock.get(PATH).respond(200, json={"hello": "world"})
    with pytest.raises(AdapterError, match="no host list; check url"):
        adapter().fetch()


def test_a_time_that_is_not_a_time(mock: respx.MockRouter) -> None:
    host = fixture("hosts.json")["hosts"][0] | {"last_update": "yesterday"}
    mock.get(PATH).respond(200, json={"hosts": [host], "total": 1})
    with pytest.raises(AdapterError, match="last_update is not a time"):
        adapter().fetch()


def test_a_secret_is_required() -> None:
    with pytest.raises(ConfigError, match="password_env or password_file"):
        Patchmon("patchmon", {"url": URL, "username": KEY})


def test_patchmon_checked_against_a_source(mock: respx.MockRouter) -> None:
    mock.get(PATH).respond(200, json=fixture("hosts.json"))
    machines: list[dict[str, Any]] = [
        {"native_id": "1", "name": "web-01.example.net"},
        {"native_id": "2", "name": "db-01.example.net"},
        {"native_id": "3", "name": "app-02.example.net"},
        {"native_id": "4", "name": "new-01.example.net"},
    ]
    config = Config.model_validate(
        {
            "source": "platform",
            "systems": {
                "platform": {"type": "test-records", "options": {"records": machines}},
                "patchmon": {
                    "type": "patchmon",
                    "options": {"url": URL, "username": KEY, "password_env": "PATCHMON_SECRET"},
                },
            },
            "rules": [{"id": "patched", "require": {"system": "patchmon", "state": "reporting"}}],
        }
    )
    found = {f.asset: f for f in run(config).findings}
    assert found["web-01.example.net"].status is Status.OK
    assert found["db-01.example.net"].detail == (
        "patchmon reports 'stale' (last report 2 days 10 h ago), wanted: reporting"
    )
    assert found["app-02.example.net"].detail == (
        "patchmon reports 'pending' (the agent never reported), wanted: reporting"
    )
    assert found["new-01.example.net"].status is Status.MISSING
