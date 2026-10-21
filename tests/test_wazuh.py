"""The Wazuh adapter, tested offline against answers shaped after the Wazuh 4.14 server API."""

import base64
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.wazuh import Wazuh
from oneglass.config import ConfigError
from oneglass.models import Record

URL = "https://wazuh-manager.example.net:55000"
LOGIN = "/security/user/authenticate"
FIXTURES = Path(__file__).parent / "fixtures" / "wazuh"
PASSWORD = "wazuh-test-password"
TOKEN = "eyJhbGciOiJFUzUxMiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJ3YXp1aCJ9.test-signature"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WAZUH_PASSWORD", PASSWORD)


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=URL, assert_all_called=False) as router:
        yield router


def agent_pages(request: httpx.Request) -> httpx.Response:
    page = "agents_page2.json" if request.url.params["offset"] != "0" else "agents_page1.json"
    return httpx.Response(200, json=fixture(page))


def serve(mock: respx.MockRouter) -> dict[str, respx.Route]:
    return {
        "login": mock.post(LOGIN).respond(200, json=fixture("authenticate.json")),
        "agents": mock.get("/agents").mock(side_effect=agent_pages),
    }


def adapter(**options: Any) -> Wazuh:
    return Wazuh(
        "wazuh", {"url": URL, "username": "oneglass", "password_env": "WAZUH_PASSWORD", **options}
    )


def agents(mock: respx.MockRouter) -> dict[str, Record]:
    serve(mock)
    return {record.name: record for record in adapter().fetch()}


def reason_of(wazuh: Wazuh) -> str:
    with pytest.raises(AdapterError) as info:
        wazuh.fetch()
    return info.value.reason


def test_is_registered_as_wazuh() -> None:
    assert REGISTRY["wazuh"] is Wazuh


def test_agents_become_records(mock: respx.MockRouter) -> None:
    web = agents(mock)["web-01"]
    assert (web.native_id, web.ips, web.state) == ("agent:001", ["203.0.113.11"], "active")
    assert web.attributes == {
        "status": "active",
        "os": "Debian GNU/Linux",
        "groups": ["default", "web"],
        "version": "Wazuh v4.14.9",
    }


def test_agent_states(mock: respx.MockRouter) -> None:
    found = agents(mock)
    assert found["web-02.example.net"].state == "disconnected"
    assert found["build-agent-3"].state == "never_connected"


def test_the_manager_itself_is_an_agent_too(mock: respx.MockRouter) -> None:
    # agent 000 is the Wazuh manager; it covers the manager's own VM
    manager = agents(mock)["wazuh-manager"]
    assert (manager.native_id, manager.state) == ("agent:000", "active")


def test_addresses_that_tell_agents_apart_for_nothing_are_dropped(mock: respx.MockRouter) -> None:
    found = agents(mock)
    assert found["web-02.example.net"].ips == []  # "any": not connected
    # two agents behind one NAT address: the address is not theirs
    assert found["k8s-node-1"].ips == []
    assert found["k8s-node-2"].ips == []


def test_a_record_with_missing_fields(mock: respx.MockRouter) -> None:
    build = agents(mock)["build-agent-3"]  # never connected: no os, no version
    assert build.attributes == {"status": "never_connected", "groups": ["default"]}


def test_it_signs_in_once_then_uses_the_token(mock: respx.MockRouter) -> None:
    routes = serve(mock)
    adapter().fetch()
    login = base64.b64encode(f"oneglass:{PASSWORD}".encode()).decode()
    assert routes["login"].calls.last.request.headers["Authorization"] == f"Basic {login}"
    assert len(routes["login"].calls) == 1
    pages = routes["agents"].calls
    assert [c.request.headers["Authorization"] for c in pages] == [f"Bearer {TOKEN}"] * 2
    assert [c.request.url.params["offset"] for c in pages] == ["0", "3"]
    assert pages.last.request.url.params["select"] == (
        "id,name,ip,registerIP,status,os.name,group,version"
    )


def test_a_partial_answer_is_an_error(mock: respx.MockRouter) -> None:
    # agents missing from the list would show up as false "missing" findings
    mock.post(LOGIN).respond(200, json=fixture("authenticate.json"))
    mock.get("/agents").respond(200, json=fixture("agents_partial.json"))
    assert reason_of(adapter()) == (
        "GET /agents: Wazuh returned only part of the agents (1 failed); run again, or check "
        "the Wazuh cluster"
    )


def test_a_bad_login(mock: respx.MockRouter) -> None:
    mock.post(LOGIN).respond(401, json=fixture("error_unauthorized.json"))
    assert reason_of(adapter()) == f"HTTP 401 from POST {LOGIN}: check the username and password"


def test_a_user_without_the_read_role(mock: respx.MockRouter) -> None:
    mock.post(LOGIN).respond(200, json=fixture("authenticate.json"))
    mock.get("/agents").respond(403, json=fixture("error_forbidden.json"))
    assert reason_of(adapter()) == "HTTP 403 from GET /agents: check what the user may read"


def test_a_login_answer_without_a_token(mock: respx.MockRouter) -> None:
    mock.post(LOGIN).respond(200, json={"data": {}, "error": 0})
    assert reason_of(adapter()) == f"POST {LOGIN}: the answer has no token; check url"


def test_the_token_never_shows(mock: respx.MockRouter) -> None:
    mock.post(LOGIN).respond(200, json=fixture("authenticate.json"))
    mock.get("/agents").mock(side_effect=httpx.ConnectError(f"proxy: bad token {TOKEN}"))
    assert TOKEN not in reason_of(adapter())


def test_no_agents(mock: respx.MockRouter) -> None:
    mock.post(LOGIN).respond(200, json=fixture("authenticate.json"))
    empty = {"data": {"affected_items": [], "total_affected_items": 0}, "error": 0}
    mock.get("/agents").respond(200, json=empty)
    assert adapter().fetch() == []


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
