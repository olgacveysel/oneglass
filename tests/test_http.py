"""The shared HTTP helper for adapters, tested offline with respx."""

import logging
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from pydantic import SecretStr
from typer.testing import CliRunner

from oneglass.adapters import REGISTRY, Adapter
from oneglass.adapters.base import AdapterError, parse_options, read_secret
from oneglass.adapters.http import Api, HttpOptions
from oneglass.cli import app
from oneglass.config import Config, ConfigError
from oneglass.engine import run
from oneglass.models import Record, Status

BASE = "https://netbox.example.net"
TOKEN = "nb-test-token-123"
WriteConfig = Callable[[str], Path]


@pytest.fixture(autouse=True)
def token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETBOX_TOKEN", TOKEN)


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=BASE, assert_all_called=False) as router:
        yield router


def options(**extra: Any) -> HttpOptions:
    return parse_options("netbox", HttpOptions, {"url": BASE, "token_env": "NETBOX_TOKEN", **extra})


def api(**extra: Any) -> Api:
    return Api("netbox", options(**extra), scheme="Token")


def error_of(call: Callable[[], object]) -> str:
    with pytest.raises(AdapterError) as info:
        call()
    assert info.value.system == "netbox"
    return info.value.reason


# --- requests -------------------------------------------------------------------------------


def test_get_sends_the_token_and_returns_json(mock: respx.MockRouter) -> None:
    route = mock.get("/api/status/").respond(200, json={"netbox-version": "4.4"})
    with api() as client:
        assert client.get("/api/status/") == {"netbox-version": "4.4"}
    assert route.calls.last.request.headers["Authorization"] == f"Token {TOKEN}"


def test_a_path_under_the_base_url_is_kept() -> None:
    with respx.mock(assert_all_called=True) as router:
        router.get("https://example.net/netbox/api/status/").respond(200, json={})
        with Api("netbox", options(url="https://example.net/netbox"), scheme="Token") as client:
            client.get("/api/status/")


def test_post_sends_a_body_for_apis_that_read_through_post(mock: respx.MockRouter) -> None:
    route = mock.post("/webservices/rest.php").respond(200, json={"objects": {}})
    with api() as client:
        client.post("/webservices/rest.php", data={"json_data": '{"operation": "core/get"}'})
    assert b"core%2Fget" in route.calls.last.request.content


def test_the_client_cannot_change_anything() -> None:
    assert not any(hasattr(Api, verb) for verb in ("put", "patch", "delete"))


def test_a_token_obtained_at_run_time_is_used_and_kept_secret(mock: respx.MockRouter) -> None:
    jwt = "eyJ-wazuh-jwt"
    route = mock.get("/agents").mock(side_effect=httpx.ConnectError(f"boom {jwt}"))
    with api() as client:
        client.authorize(SecretStr(jwt))
        reason = error_of(lambda: client.get("/agents"))
    assert route.calls.last.request.headers["Authorization"] == f"Bearer {jwt}"
    assert jwt not in reason


# --- paging ---------------------------------------------------------------------------------


def test_follow_next_reads_every_page(mock: respx.MockRouter) -> None:
    mock.get("/api/dcim/devices/", params={"offset": "2"}).respond(
        200, json={"results": [{"id": 3}], "next": None}
    )
    mock.get("/api/dcim/devices/").respond(
        200,
        json={"results": [{"id": 1}, {"id": 2}], "next": f"{BASE}/api/dcim/devices/?offset=2"},
    )
    with api() as client:
        assert [d["id"] for d in client.follow_next("/api/dcim/devices/")] == [1, 2, 3]


def test_follow_next_stays_on_the_configured_server(mock: respx.MockRouter) -> None:
    # NetBox behind a TLS proxy often links to http://; that would send the token in clear text
    page2 = mock.get("/api/dcim/devices/", params={"offset": "1"}).respond(
        200, json={"results": [{"id": 2}], "next": None}
    )
    mock.get("/api/dcim/devices/").respond(
        200,
        json={
            "results": [{"id": 1}],
            "next": "http://other.example.net/api/dcim/devices/?offset=1",
        },
    )
    with api() as client:
        assert len(list(client.follow_next("/api/dcim/devices/"))) == 2
    assert str(page2.calls.last.request.url).startswith(f"{BASE}/api/dcim/devices/")


def test_follow_next_under_a_base_path() -> None:
    # NetBox served at /netbox: its next links carry the prefix, which must not be doubled
    base = "https://example.net/netbox"
    with respx.mock(assert_all_called=True) as router:
        router.get(f"{base}/api/vms/", params={"offset": "1"}).respond(
            200, json={"results": [{"id": 2}], "next": None}
        )
        router.get(f"{base}/api/vms/").respond(
            200, json={"results": [{"id": 1}], "next": f"{base}/api/vms/?offset=1"}
        )
        with Api("netbox", options(url=base), scheme="Token") as client:
            assert [vm["id"] for vm in client.follow_next("/api/vms/")] == [1, 2]


def test_an_empty_list_is_fine(mock: respx.MockRouter) -> None:
    mock.get("/api/dcim/devices/").respond(200, json={"count": 0, "results": [], "next": None})
    with api() as client:
        assert list(client.follow_next("/api/dcim/devices/")) == []


def test_by_offset_reads_until_the_total(mock: respx.MockRouter) -> None:
    def page(request: httpx.Request) -> httpx.Response:
        offset = int(request.url.params["offset"])
        items = [{"id": n} for n in range(offset, min(offset + 2, 5))]  # the server caps at 2
        return httpx.Response(
            200, json={"data": {"affected_items": items, "total_affected_items": 5}}
        )

    route = mock.get("/agents").mock(side_effect=page)
    with api() as client:
        found = client.by_offset(
            "/agents", items="data.affected_items", total="data.total_affected_items"
        )
        assert [a["id"] for a in found] == [0, 1, 2, 3, 4]
    assert [c.request.url.params["offset"] for c in route.calls] == ["0", "2", "4"]


def hetzner_pages(request: httpx.Request) -> httpx.Response:
    """Two pages in Hetzner Cloud's style: page numbers, meta.pagination.next_page."""
    number = int(request.url.params["page"])
    servers = {1: [{"id": 1}, {"id": 2}], 2: [{"id": 3}]}[number]
    pagination = {"page": number, "next_page": 2 if number == 1 else None}
    return httpx.Response(200, json={"servers": servers, "meta": {"pagination": pagination}})


def test_by_page_follows_page_numbers(mock: respx.MockRouter) -> None:
    route = mock.get("/servers").mock(side_effect=hetzner_pages)
    with api() as client:
        found = client.by_page(
            "/servers", items="servers", next_page="meta.pagination.next_page", per_page=50
        )
        assert [s["id"] for s in found] == [1, 2, 3]
    pages = [(c.request.url.params["page"], c.request.url.params["per_page"]) for c in route.calls]
    assert pages == [("1", "50"), ("2", "50")]


def test_by_page_that_never_ends_is_an_error(mock: respx.MockRouter) -> None:
    pagination = {"next_page": 2}
    mock.get("/servers").respond(200, json={"servers": [{}], "meta": {"pagination": pagination}})
    with api() as client:
        pages = client.by_page(
            "/servers", items="servers", next_page="meta.pagination.next_page", max_pages=3
        )
        reason = error_of(lambda: list(pages))
    assert reason == "GET /servers: still more pages after 3; paging does not end"


def test_paging_that_never_ends_is_an_error(mock: respx.MockRouter) -> None:
    mock.get("/api/x/").respond(200, json={"results": [{}], "next": f"{BASE}/api/x/?offset=1"})
    with api() as client:
        reason = error_of(lambda: list(client.follow_next("/api/x/", max_pages=3)))
    assert reason == "GET /api/x/: still more pages after 3; paging does not end"


def test_an_answer_without_the_list_is_a_clear_error(mock: respx.MockRouter) -> None:
    mock.get("/api/x/").respond(200, json={"detail": "something else"})
    with api() as client:
        reason = error_of(lambda: list(client.follow_next("/api/x/")))
    assert reason == "GET /api/x/: the answer has no list at 'results'; check url"


# --- errors ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "reason"),
    [
        (401, "HTTP 401 from GET /api/x/: check the token"),
        (403, "HTTP 403 from GET /api/x/: check what the token may read"),
        (404, "HTTP 404 from GET /api/x/: check url, and that this API version has that path"),
        (429, "HTTP 429 from GET /api/x/: rate limited; run less often, or try again later"),
        (500, "HTTP 500 from GET /api/x/"),
        (302, "HTTP 302 from GET /api/x/: the server redirects; set url to where it redirects to"),
    ],
)
def test_http_errors_say_what_to_check(mock: respx.MockRouter, status: int, reason: str) -> None:
    mock.get("/api/x/").respond(status, headers={"Location": "https://login.example.net/"})
    with api() as client:
        assert error_of(lambda: client.get("/api/x/")) == reason


def test_an_accepted_status_returns_the_answer(mock: respx.MockRouter) -> None:
    # Hetzner Robot answers "no servers" with 404 and an error body the adapter must read
    body = {"error": {"status": 404, "code": "SERVER_NOT_FOUND"}}
    mock.get("/server").respond(404, json=body)
    with api() as client:
        assert client.get("/server", accept={404}) == body
        assert error_of(lambda: client.get("/server")).startswith("HTTP 404 from GET /server")


def test_an_accepted_status_without_json_returns_none(mock: respx.MockRouter) -> None:
    mock.get("/server").respond(404, text="<html>not found</html>")
    with api() as client:
        assert client.get("/server", accept={404}) is None


def test_a_timeout_says_what_to_check(mock: respx.MockRouter) -> None:
    mock.get("/api/x/").mock(side_effect=httpx.ReadTimeout("timed out"))
    with api(timeout=5) as client:
        reason = error_of(lambda: client.get("/api/x/"))
    assert reason == "no answer to GET /api/x/ within 5s; check url, or raise timeout"


def test_a_tls_failure_suggests_ca_file(mock: respx.MockRouter) -> None:
    failure = httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
    mock.get("/api/x/").mock(side_effect=failure)
    with api() as client:
        reason = error_of(lambda: client.get("/api/x/"))
    assert reason == (
        f"the TLS certificate of {BASE} could not be verified; set ca_file to your CA bundle"
    )


def test_a_certificate_for_another_name_says_so(mock: respx.MockRouter) -> None:
    # Icinga's certificates name the node, not its IP: connecting by IP fails like this
    failure = httpx.ConnectError(
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: IP address mismatch, "
        "certificate is not valid for '192.0.2.5'. (_ssl.c:1000)"
    )
    mock.get("/api/x/").mock(side_effect=failure)
    with api() as client:
        reason = error_of(lambda: client.get("/api/x/"))
    assert reason == (
        f"the TLS certificate of {BASE} is made out to another name; "
        "use the name in the certificate in url"
    )


@pytest.mark.parametrize(
    ("status", "reason"),
    [(401, "check the username and password"), (403, "check what the user may read")],
)
def test_basic_auth_hints(mock: respx.MockRouter, status: int, reason: str) -> None:
    mock.get("/api/x/").respond(status)
    login = ("monitor", SecretStr("pw"))
    with Api("netbox", options(token_env=None), basic=login) as client:
        assert (
            error_of(lambda: client.get("/api/x/")) == f"HTTP {status} from GET /api/x/: {reason}"
        )


def test_a_refused_connection_names_the_server(mock: respx.MockRouter) -> None:
    mock.get("/api/x/").mock(side_effect=httpx.ConnectError("[Errno 111] Connection refused"))
    with api() as client:
        reason = error_of(lambda: client.get("/api/x/"))
    assert reason == f"cannot connect to {BASE}: [Errno 111] Connection refused"


def test_an_answer_that_is_not_json(mock: respx.MockRouter) -> None:
    mock.get("/api/x/").respond(200, text="<html>login</html>")
    with api() as client:
        assert (
            error_of(lambda: client.get("/api/x/")) == "GET /api/x/ did not return JSON; check url"
        )


def test_errors_never_hold_the_token(mock: respx.MockRouter) -> None:
    mock.get("/api/x/").mock(side_effect=httpx.ConnectError(f"proxy said: bad token {TOKEN}"))
    mock.get("/api/y/").respond(500)
    with api() as client:
        assert TOKEN not in error_of(lambda: client.get("/api/x/"))
        # a query string can carry secrets, so errors show the path only
        assert (
            error_of(lambda: client.get("/api/y/", params={"key": TOKEN}))
            == "HTTP 500 from GET /api/y/"
        )


# --- credentials ----------------------------------------------------------------------------


def test_the_token_can_come_from_a_file(tmp_path: Path, mock: respx.MockRouter) -> None:
    secret = tmp_path / "netbox-token"
    secret.write_text(f"{TOKEN}\n", encoding="utf-8")
    route = mock.get("/api/status/").respond(200, json={})
    with Api("netbox", options(token_env=None, token_file=secret), scheme="Token") as client:
        client.get("/api/status/")
    assert route.calls.last.request.headers["Authorization"] == f"Token {TOKEN}"


def test_an_unset_token_variable_is_a_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETBOX_TOKEN")
    assert error_of(api) == "token_env names NETBOX_TOKEN, which is not set or empty"


@pytest.mark.parametrize(("content", "reason"), [(None, "cannot read"), ("\n", "is empty")])
def test_a_bad_token_file_is_a_clear_error(
    tmp_path: Path, content: str | None, reason: str
) -> None:
    secret = tmp_path / "netbox-token"
    if content is not None:
        secret.write_text(content, encoding="utf-8")
    message = error_of(lambda: read_secret("netbox", "token", None, secret))
    assert reason in message
    assert str(secret) in message


def test_no_token_means_no_authorization_header(mock: respx.MockRouter) -> None:
    route = mock.get("/api/status/").respond(200, json={})
    with Api("netbox", options(token_env=None)) as client:
        client.get("/api/status/")
    assert "Authorization" not in route.calls.last.request.headers


# --- options --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("extra", "message"),
    [
        ({"token_file": "/run/secrets/x"}, "set token_env or token_file, not both"),
        ({"verify_ssl": False}, "verify_ssl: unknown key, check the spelling"),
        (
            {"url": "netbox.example.net"},
            "url: must start with https:// (or http://) and name a host",
        ),
        ({"url": "https://admin:hunter2@netbox.example.net"}, "url: must not contain a user name"),
        ({"timeout": 0}, "timeout: Input should be greater than 0"),
        (
            {"verify_tls": False, "ca_file": "ca.pem"},
            "ca_file has no effect with verify_tls: false",
        ),
    ],
)
def test_bad_options_are_config_errors(extra: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match="^system 'netbox' options:\n") as info:
        options(**extra)
    assert message in str(info.value)
    assert "hunter2" not in str(info.value)


def test_turning_tls_verification_off_warns(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="oneglass"), api(verify_tls=False):
        pass
    assert "netbox: TLS verification is off (verify_tls: false)" in caplog.text


def test_plain_http_with_a_token_warns(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="oneglass"), api(url="http://netbox.local"):
        pass
    assert "netbox: url is http://, so the token travels unencrypted" in caplog.text


def test_a_missing_ca_file_is_a_clear_error(tmp_path: Path) -> None:
    missing = tmp_path / "ca.pem"
    assert error_of(lambda: api(ca_file=missing)).startswith(f"cannot load ca_file {missing}")


# --- in an adapter, through the engine and the CLI -----------------------------------------


class Inventory(Adapter):
    """A minimal adapter on top of the helper, built the way the real ones will be."""

    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, HttpOptions, options)

    def fetch(self) -> list[Record]:
        with Api(self.name, self.settings, scheme="Token") as client:
            return [
                Record(system=self.name, native_id=str(vm["id"]), name=vm["name"])
                for vm in client.follow_next("/api/vms/")
            ]


@pytest.fixture
def inventory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(REGISTRY, "test-http", Inventory)


def inventory_config(**extra: Any) -> Config:
    return Config.model_validate(
        {
            "source": "nb",
            "systems": {
                "nb": {"type": "demo-source"},
                "inventory": {
                    "type": "test-http",
                    "options": {"url": BASE, "token_env": "NETBOX_TOKEN", **extra},
                },
            },
            "rules": [
                {"id": "r", "applies_to": {"role": "prod"}, "require": {"system": "inventory"}}
            ],
        }
    )


@pytest.mark.usefixtures("inventory")
def test_an_adapter_error_makes_only_that_system_unavailable(mock: respx.MockRouter) -> None:
    mock.get("/api/vms/").respond(401)
    [finding] = run(inventory_config()).findings
    assert finding.status is Status.UNAVAILABLE
    assert finding.detail == (
        "could not read inventory: HTTP 401 from GET /api/vms/: check the token; skipped rules: r"
    )


@pytest.mark.usefixtures("inventory")
def test_a_missing_token_makes_only_that_system_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("NETBOX_TOKEN")
    [finding] = run(inventory_config()).findings
    assert finding.status is Status.UNAVAILABLE
    assert "token_env names NETBOX_TOKEN, which is not set or empty" in finding.detail


@pytest.mark.usefixtures("inventory")
def test_bad_adapter_options_stop_the_run() -> None:
    with pytest.raises(ConfigError, match="verify_ssl: unknown key"):
        run(inventory_config(verify_ssl=False))


@pytest.mark.usefixtures("inventory")
def test_the_cli_shows_the_tls_warning(write_config: WriteConfig, mock: respx.MockRouter) -> None:
    mock.get("/api/vms/").respond(200, json={"results": [], "next": None})
    text = f"""
source: nb
systems:
  nb: {{type: demo-source}}
  inventory:
    type: test-http
    options: {{url: "{BASE}", token_env: NETBOX_TOKEN, verify_tls: false}}
rules:
  - {{id: r, applies_to: {{role: prod}}, require: {{system: inventory}}}}
"""
    result = CliRunner().invoke(app, ["check", "--config", str(write_config(text))])
    assert "warning: inventory: TLS verification is off (verify_tls: false)" in result.stderr
    assert TOKEN not in result.output


# --- Kubernetes lists (Harvester) ------------------------------------------------------------

EXPIRED = {
    "kind": "Status",
    "apiVersion": "v1",
    "status": "Failure",
    "reason": "Expired",
    "code": 410,
}


def kubernetes_pages(expire: int) -> Callable[[httpx.Request], httpx.Response]:
    """Two pages linked by a continue token; the first `expire` continued requests get 410."""
    expired = {"left": expire}

    def answer(request: httpx.Request) -> httpx.Response:
        if "continue" not in request.url.params:
            return httpx.Response(200, json={"items": [{"n": 1}], "metadata": {"continue": "t1"}})
        if expired["left"]:
            expired["left"] -= 1
            return httpx.Response(410, json=EXPIRED)
        return httpx.Response(200, json={"items": [{"n": 2}], "metadata": {"continue": ""}})

    return answer


def test_by_continue_reads_every_page(mock: respx.MockRouter) -> None:
    route = mock.get("/apis/kubevirt.io/v1/virtualmachines").mock(side_effect=kubernetes_pages(0))
    with api() as client:
        assert client.by_continue("/apis/kubevirt.io/v1/virtualmachines", limit=1) == [
            {"n": 1},
            {"n": 2},
        ]
    queries = [dict(c.request.url.params) for c in route.calls]
    assert queries == [{"limit": "1"}, {"limit": "1", "continue": "t1"}]


def test_by_continue_starts_again_once_when_the_token_expired(mock: respx.MockRouter) -> None:
    # a continue token lives about 5 minutes; continuing after 410 would mix two snapshots
    route = mock.get("/apis/kubevirt.io/v1/virtualmachines").mock(side_effect=kubernetes_pages(1))
    with api() as client:
        assert client.by_continue("/apis/kubevirt.io/v1/virtualmachines") == [{"n": 1}, {"n": 2}]
    assert len(route.calls) == 4  # page 1, expired, page 1 again, page 2


def test_by_continue_gives_up_when_the_token_expires_twice(mock: respx.MockRouter) -> None:
    mock.get("/apis/kubevirt.io/v1/virtualmachines").mock(side_effect=kubernetes_pages(2))
    with api() as client:
        reason = error_of(lambda: client.by_continue("/apis/kubevirt.io/v1/virtualmachines"))
    assert reason == (
        "GET /apis/kubevirt.io/v1/virtualmachines: the list kept changing while it was read "
        "(continue token expired twice); run again"
    )


# --- signing in for a token (Wazuh) ----------------------------------------------------------

LOGIN = "/security/user/authenticate"


def test_sign_in_uses_basic_auth_for_that_request_only(mock: respx.MockRouter) -> None:
    login = mock.post(LOGIN).respond(200, json={"data": {"token": "jwt-123"}, "error": 0})
    agents = mock.get("/agents").respond(200, json={"data": {}})
    with Api("netbox", options(token_env=None)) as client:
        answer = client.sign_in(LOGIN, ("oneglass", SecretStr("pw")))
        client.authorize(SecretStr(answer["data"]["token"]))
        client.get("/agents")
    assert login.calls.last.request.headers["Authorization"].startswith("Basic ")
    assert agents.calls.last.request.headers["Authorization"] == "Bearer jwt-123"


def test_a_failed_sign_in_says_what_to_check(mock: respx.MockRouter) -> None:
    mock.post(LOGIN).respond(401, json={"title": "Unauthorized", "detail": "Invalid credentials"})
    with Api("netbox", options(token_env=None)) as client:
        reason = error_of(lambda: client.sign_in(LOGIN, ("oneglass", SecretStr("pw"))))
    assert reason == f"HTTP 401 from POST {LOGIN}: check the username and password"


def test_the_sign_in_password_never_shows(mock: respx.MockRouter) -> None:
    mock.post(LOGIN).mock(side_effect=httpx.ConnectError("proxy said: bad password pw-secret-1"))
    with Api("netbox", options(token_env=None)) as client:
        reason = error_of(lambda: client.sign_in(LOGIN, ("oneglass", SecretStr("pw-secret-1"))))
    assert "pw-secret-1" not in reason


def test_by_offset_lets_the_adapter_check_each_page(mock: respx.MockRouter) -> None:
    partial = {"data": {"affected_items": [{"id": "001"}], "total_affected_items": 2}, "error": 2}
    mock.get("/agents").respond(200, json=partial)

    def complete(page: Any) -> None:
        if page.get("error"):
            raise AdapterError("netbox", "only part of the agents came back")

    with api() as client:
        pages = client.by_offset(
            "/agents",
            items="data.affected_items",
            total="data.total_affected_items",
            check=complete,
        )
        assert error_of(lambda: list(pages)) == "only part of the agents came back"


def test_a_token_can_go_in_a_header_of_its_own(mock: respx.MockRouter) -> None:
    # iTop takes a token as Auth-Token: <token>
    route = mock.get("/api/x/").respond(200, json={})
    with Api("netbox", options(), token_header="Auth-Token") as client:
        client.get("/api/x/")
    headers = route.calls.last.request.headers
    assert headers["Auth-Token"] == TOKEN
    assert "Authorization" not in headers


def test_a_token_in_its_own_header_never_shows(mock: respx.MockRouter) -> None:
    mock.get("/api/x/").mock(side_effect=httpx.ConnectError(f"proxy: {TOKEN}"))
    with Api("netbox", options(), token_header="Auth-Token") as client:
        assert TOKEN not in error_of(lambda: client.get("/api/x/"))


def test_a_secret_file_with_a_byte_order_mark(tmp_path: Path) -> None:
    # Windows PowerShell 5.1 writes one (Set-Content -Encoding utf8); it is not part of the secret
    secret = tmp_path / "token"
    secret.write_bytes(b"\xef\xbb\xbf" + TOKEN.encode() + b"\r\n")
    found = read_secret("netbox", "token", None, secret)
    assert found is not None and found.get_secret_value() == TOKEN


# --- try_get: one request among many, whose failure is not the whole system's ---------------


def test_try_get_gives_the_status_of_an_accepted_answer(mock: respx.MockRouter) -> None:
    mock.get("/ok").respond(200, json={"data": 1})
    mock.get("/gone").respond(595, text="595 No route to host")
    with api() as client:
        assert client.try_get("/ok", accept={595}) == (200, {"data": 1})
        assert client.try_get("/gone", accept={595}) == (595, None)  # not JSON


@pytest.mark.parametrize(
    "failure", [httpx.ReadTimeout("slow"), httpx.ConnectError("refused")], ids=["timeout", "down"]
)
def test_try_get_gives_none_when_there_is_no_answer(
    failure: Exception, mock: respx.MockRouter
) -> None:
    mock.get("/slow").mock(side_effect=failure)
    with api() as client:
        assert client.try_get("/slow", accept=()) == (None, None)


def test_try_get_still_raises_for_what_is_not_accepted(mock: respx.MockRouter) -> None:
    mock.get("/secret").respond(401)
    with api() as client:
        assert "check the token" in error_of(lambda: client.try_get("/secret", accept={595}))


# --- sessions (vCenter): sign in, a header of its own, sign out ------------------------------


def test_sign_in_keeps_the_adapters_own_hints(mock: respx.MockRouter) -> None:
    mock.post("/login").respond(200, json="token")
    mock.get("/x").respond(403)
    with Api("netbox", options(), hints={403: "give it the Read-only role"}) as client:
        client.sign_in("/login", ("user", SecretStr("pw-12345")))
        assert "give it the Read-only role" in error_of(lambda: client.get("/x"))


def test_a_session_id_in_a_header_of_its_own(mock: respx.MockRouter) -> None:
    route = mock.get("/x").respond(200, json={})
    with Api("netbox", options(token_env=None)) as client:
        client.authorize(SecretStr("sess-1234"), header="vmware-api-session-id")
        client.get("/x")
    headers = route.calls.last.request.headers
    assert headers["vmware-api-session-id"] == "sess-1234"
    assert "authorization" not in headers


def test_sign_out_ends_the_session_and_never_fails(mock: respx.MockRouter) -> None:
    route = mock.delete("/session").respond(204)
    with api() as client:
        client.sign_out("/session")
    assert route.call_count == 1
    mock.delete("/gone").mock(side_effect=httpx.ConnectError("down"))
    with api() as client:
        client.sign_out("/gone")  # best effort: no exception
