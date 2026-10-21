"""The iTop adapter, tested offline against answers shaped after iTop's REST/JSON API."""

import base64
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.itop import Itop
from oneglass.config import ConfigError
from oneglass.models import Record

URL = "https://itop.example.net"
PATH = "/webservices/rest.php"
FIXTURES = Path(__file__).parent / "fixtures" / "itop"
PASSWORD = "itop-test-password"
TOKEN = "itop-test-token"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def request_of(call: Any) -> dict[str, Any]:
    """The core/get request an iTop call sent, from its json_data form field."""
    form = parse_qs(call.request.content.decode())
    request: dict[str, Any] = json.loads(form["json_data"][0])
    return request


@pytest.fixture(autouse=True)
def secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ITOP_PASSWORD", PASSWORD)
    monkeypatch.setenv("ITOP_TOKEN", TOKEN)


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=URL, assert_all_called=False) as router:
        yield router


def adapter(**options: Any) -> Itop:
    return Itop(
        "itop", {"url": URL, "username": "oneglass", "password_env": "ITOP_PASSWORD", **options}
    )


def cis(mock: respx.MockRouter, **options: Any) -> dict[str, Record]:
    mock.post(PATH).respond(200, json=fixture("vms_all.json"))
    return {record.name: record for record in adapter(**options).fetch()}


def reason_of(itop: Itop) -> str:
    with pytest.raises(AdapterError) as info:
        itop.fetch()
    return info.value.reason


def test_is_registered_as_itop() -> None:
    assert REGISTRY["itop"] is Itop


def test_cis_become_records(mock: respx.MockRouter) -> None:
    web = cis(mock)["web-01.example.net"]
    assert (web.native_id, web.ips, web.state) == (
        "ci:VirtualMachine::12",
        ["203.0.113.11"],
        "production",
    )
    assert web.attributes == {
        "class": "VirtualMachine",
        "status": "production",
        "organization": "Demo",
        "virtual_host": "hcloud-fsn1",
        "os_family": "Linux",
    }


def test_obsolete_cis_are_read_with_their_status(mock: respx.MockRouter) -> None:
    # a rule can then say state: [production, implementation]
    assert cis(mock)["web-02.example.net"].state == "obsolete"


def test_a_ci_with_missing_fields(mock: respx.MockRouter) -> None:
    db = cis(mock)["db-01"]  # no management IP, no OS family
    assert (db.ips, db.state) == ([], "implementation")
    assert "os_family" not in db.attributes


def test_the_request_asks_for_virtual_machines_and_the_needed_fields(
    mock: respx.MockRouter,
) -> None:
    route = mock.post(PATH).respond(200, json=fixture("vms_all.json"))
    adapter().fetch()
    call = route.calls.last
    assert call.request.url.params["version"] == "1.4"
    assert request_of(call) == {
        "operation": "core/get",
        "class": "VirtualMachine",
        "key": "SELECT VirtualMachine",
        "output_fields": (
            "name,managementip,status,organization_name,virtualhost_name,osfamily_name"
        ),
        "limit": 500,
        "page": 1,
    }
    login = base64.b64encode(f"oneglass:{PASSWORD}".encode()).decode()
    assert call.request.headers["Authorization"] == f"Basic {login}"


def test_cis_are_paged(mock: respx.MockRouter) -> None:
    def pages(request: httpx.Request) -> httpx.Response:
        page = json.loads(parse_qs(request.content.decode())["json_data"][0])["page"]
        return httpx.Response(200, json=fixture(f"vms_page{page}.json"))

    route = mock.post(PATH).mock(side_effect=pages)
    assert len(adapter(page_size=2).fetch()) == 3
    assert [request_of(call)["page"] for call in route.calls] == [1, 2]


def test_an_itop_that_ignores_paging_is_read_once(mock: respx.MockRouter) -> None:
    # all three CIs come back for page 1 although two were asked for: there is no page 2
    route = mock.post(PATH).respond(200, json=fixture("vms_all.json"))
    assert len(adapter(page_size=2).fetch()) == 3
    assert len(route.calls) == 1


def test_more_classes(mock: respx.MockRouter) -> None:
    def by_class(request: httpx.Request) -> httpx.Response:
        cls = json.loads(parse_qs(request.content.decode())["json_data"][0])["class"]
        return httpx.Response(
            200, json=fixture("servers.json" if cls == "Server" else "vms_all.json")
        )

    mock.post(PATH).mock(side_effect=by_class)
    found = {r.name: r for r in adapter(classes=["VirtualMachine", "Server"]).fetch()}
    assert found["backup-srv-01"].native_id == "ci:Server::7"  # iTop may send the key as a number
    assert len(found) == 4


def test_no_cis(mock: respx.MockRouter) -> None:
    mock.post(PATH).respond(200, json=fixture("empty.json"))
    assert adapter().fetch() == []


def test_a_token_goes_in_auth_token(mock: respx.MockRouter) -> None:
    route = mock.post(PATH).respond(200, json=fixture("empty.json"))
    Itop("itop", {"url": URL, "token_env": "ITOP_TOKEN"}).fetch()
    headers = route.calls.last.request.headers
    assert (headers["Auth-Token"], "Authorization" in headers) == (TOKEN, False)


def test_a_refused_login_comes_as_code_1(mock: respx.MockRouter) -> None:
    # iTop answers errors with HTTP 200 and a code in the body
    mock.post(PATH).respond(200, json=fixture("error_unauthorized.json"))
    assert reason_of(adapter()) == (
        f"POST {PATH}: iTop refused the login or the read (code 1); check the user or token, "
        "its REST Services User profile and its read rights"
    )


def test_an_internal_error(mock: respx.MockRouter) -> None:
    mock.post(PATH).respond(200, json=fixture("error_internal.json"))
    reason = reason_of(adapter(classes=["VirtualMachne"]))
    assert reason == f"POST {PATH}: iTop could not answer (code 100); check classes, and iTop's log"
    assert "Unknown class" not in reason  # iTop's own message is never shown


def test_an_answer_that_is_not_from_itop(mock: respx.MockRouter) -> None:
    mock.post(PATH).respond(200, json=["not", "itop"])
    assert reason_of(adapter()) == f"POST {PATH}: the answer is not iTop's; check url"


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"username": None, "password_env": None}, "set username with password_env or"),
        ({"classes": ["VirtualMachine WHERE 1"]}, "classes: use iTop class names"),
        ({"classes": []}, "classes: give at least one class"),
        ({"page_size": 0}, "page_size: Input should be greater than 0"),
        ({"token_env": "ITOP_TOKEN"}, "use a username and password, or a token, not both"),
    ],
)
def test_bad_options_are_config_errors(options: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError) as info:
        adapter(**options)
    assert message in str(info.value)
