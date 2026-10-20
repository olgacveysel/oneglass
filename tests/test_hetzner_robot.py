"""The Hetzner Robot adapter, tested offline against answers shaped after the Robot docs."""

import base64
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.hetzner_robot import HetznerRobot
from oneglass.config import ConfigError

API = "https://robot-ws.your-server.de"
FIXTURES = Path(__file__).parent / "fixtures" / "hetzner_robot"
PASSWORD = "robot-test-password"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROBOT_PASSWORD", PASSWORD)


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=API, assert_all_called=False) as router:
        yield router


def adapter(**options: Any) -> HetznerRobot:
    return HetznerRobot(
        "robot", {"username": "#ws+abc", "password_env": "ROBOT_PASSWORD", **options}
    )


def reason_of(robot: HetznerRobot) -> str:
    with pytest.raises(AdapterError) as info:
        robot.fetch()
    return info.value.reason


def test_is_registered_as_hetzner_robot() -> None:
    assert REGISTRY["hetzner-robot"] is HetznerRobot


def test_servers_become_records(mock: respx.MockRouter) -> None:
    route = mock.get("/server").respond(200, json=fixture("servers.json"))
    mail, backup, _ = adapter().fetch()
    assert (mail.native_id, mail.name, mail.state) == ("server:321", "mail-01.example.net", "ready")
    assert mail.ips == ["203.0.113.31", "203.0.113.32"]  # server_ip is listed once
    assert mail.attributes == {
        "status": "ready",
        "cancelled": False,
        "product": "AX42",
        "dc": "FSN1-DC10",
        "paid_until": "2026-11-30",
    }
    # a cancelled server stays listed until it ends; its state says so, for rules and for review
    assert (backup.state, backup.attributes["cancelled"]) == ("cancelled", True)
    login = base64.b64encode(f"#ws+abc:{PASSWORD}".encode()).decode()
    assert route.calls.last.request.headers["Authorization"] == f"Basic {login}"


def test_a_server_with_missing_fields(mock: respx.MockRouter) -> None:
    mock.get("/server").respond(200, json=fixture("servers.json"))
    unnamed = adapter().fetch()[2]  # no name, no IPv4; its IPv6 subnet is a network
    assert (unnamed.name, unnamed.ips, unnamed.state) == ("server-323", [], "in process")


def test_an_account_without_servers(mock: respx.MockRouter) -> None:
    # Robot answers "no servers" with 404 SERVER_NOT_FOUND, not with an empty list
    mock.get("/server").respond(404, json=fixture("error_server_not_found.json"))
    assert adapter().fetch() == []


def test_the_rate_limit_says_so(mock: respx.MockRouter) -> None:
    # Robot answers a rate limit with 403, which would otherwise read as a login problem
    mock.get("/server").respond(403, json=fixture("error_rate_limit.json"))
    assert reason_of(adapter()) == (
        "GET /server: rate limited (Robot allows 200 requests per 3600 s); run less often"
    )


def test_a_bad_login(mock: respx.MockRouter) -> None:
    mock.get("/server").respond(401)
    assert reason_of(adapter()) == "HTTP 401 from GET /server: check the username and password"


def test_an_answer_that_is_not_a_server_list(mock: respx.MockRouter) -> None:
    mock.get("/server").respond(404, text="<html>not here</html>")
    assert reason_of(adapter()) == "GET /server: the answer is not a server list; check url"


def test_the_password_never_shows(mock: respx.MockRouter) -> None:
    mock.get("/server").mock(side_effect=httpx.ConnectError(f"proxy: bad login {PASSWORD}"))
    assert PASSWORD not in reason_of(adapter())


def test_the_password_can_come_from_a_file(tmp_path: Path, mock: respx.MockRouter) -> None:
    secret = tmp_path / "robot-password"
    secret.write_text(f"{PASSWORD}\n", encoding="utf-8")
    mock.get("/server").respond(200, json=[])
    assert adapter(password_env=None, password_file=str(secret)).fetch() == []


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"password_env": None}, "set password_env or password_file"),
        ({"password_file": "/run/secrets/robot"}, "set password_env or password_file"),
        ({"token_env": "X"}, "Robot signs in with username and password_env or password_file"),
        ({"username": None}, "username: Input should be a valid string"),
    ],
)
def test_bad_options_are_config_errors(options: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError) as info:
        adapter(**options)
    assert message in str(info.value)
