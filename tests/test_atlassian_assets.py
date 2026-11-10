"""The Atlassian Assets adapter (Jira Cloud), tested offline against answers shaped after the
Assets REST API's OpenAPI spec and the Jira Service Management workspace endpoint."""

import base64
import json
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.atlassian_assets import AtlassianAssets
from oneglass.config import ConfigError
from oneglass.models import Record

SITE = "https://example.atlassian.net"
WORKSPACE = "1060ba0e-178b-4e0e-90a1-3edb02cccb5f"
ASSETS = f"https://api.atlassian.com/jsm/assets/workspace/{WORKSPACE}/v1"
FIXTURES = Path(__file__).parent / "fixtures" / "atlassian_assets"
TOKEN = "assets-test-api-token"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ASSETS_TOKEN", TOKEN)


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as router:
        yield router


def adapter(**options: Any) -> AtlassianAssets:
    return AtlassianAssets(
        "assets",
        {
            "url": SITE,
            "username": "oneglass@example.net",
            "password_env": "ASSETS_TOKEN",
            **options,
        },
    )


def serve(mock: respx.MockRouter, base: str = ASSETS) -> respx.Route:
    mock.get(f"{SITE}/rest/servicedeskapi/assets/workspace").respond(
        200, json=fixture("workspace.json")
    )

    def pages(request: httpx.Request) -> httpx.Response:
        first = request.url.params["startAt"] == "0"
        return httpx.Response(200, json=fixture("aql_page1.json" if first else "aql_page2.json"))

    return mock.post(f"{base}/object/aql").mock(side_effect=pages)


def objects(mock: respx.MockRouter, **options: Any) -> dict[str, Record]:
    serve(mock)
    return {record.name: record for record in adapter(**options).fetch()}


def test_is_registered() -> None:
    assert REGISTRY["atlassian-assets"] is AtlassianAssets


def test_objects_become_records(mock: respx.MockRouter) -> None:
    web = objects(mock)["web-01.example.net"]
    assert web.native_id == "object:ITAM-101"
    assert web.hostnames == ["web-01.example.net"]
    assert web.ips == ["203.0.113.11", "2001:db8::11"]
    assert web.macs == ["86:00:ff:2a:7d:11"]
    assert web.state == "in use"
    assert web.attributes == {
        "object_type": "Virtual Machine",
        "key": "ITAM-101",
        "status": "In Use",
    }


def test_an_object_with_few_attributes(mock: respx.MockRouter) -> None:
    found = objects(mock)
    assert (found["db-01"].ips, found["db-01"].state) == (["192.0.2.21"], "retired")
    build = found["build-07"]
    assert (build.hostnames, build.ips, build.state) == ([], [], "present")
    assert build.attributes == {"object_type": "Virtual Machine", "key": "ITAM-103"}


def test_objects_without_key_or_id_are_left_out(
    mock: respx.MockRouter, caplog: pytest.LogCaptureFixture
) -> None:
    page = fixture("aql_page2.json")
    page["values"].append({"label": "no-key", "objectType": {"name": "Server"}, "attributes": []})
    page["values"].append({"label": "no-key-2", "objectType": {"name": "Server"}})
    mock.post(f"{ASSETS}/object/aql").respond(200, json=page)
    with caplog.at_level(logging.WARNING):
        found = [r.name for r in adapter(workspace_id=WORKSPACE).fetch()]
    assert found == ["build-07"]
    assert "assets: 2 objects without a key or id were left out" in caplog.text


def test_it_pages_until_the_last_page(mock: respx.MockRouter) -> None:
    route = serve(mock)
    assert len(adapter(page_size=2).fetch()) == 3
    starts = [call.request.url.params["startAt"] for call in route.calls]
    assert starts == ["0", "2"]  # isLast came as the string "false", then as true
    first = route.calls[0].request
    assert first.url.params["maxResults"] == "2"
    assert first.url.params["includeAttributes"] == "true"
    assert json.loads(first.content) == {"qlQuery": 'objectType in ("Server", "Virtual Machine")'}


def test_its_own_aql(mock: respx.MockRouter) -> None:
    route = serve(mock)
    adapter(aql='objectSchema = "IT" AND objectType = Host').fetch()
    assert json.loads(route.calls[0].request.content)["qlQuery"] == (
        'objectSchema = "IT" AND objectType = Host'
    )


def test_it_signs_in_with_the_account_email_and_api_token(mock: respx.MockRouter) -> None:
    route = serve(mock)
    adapter().fetch()
    expected = "Basic " + base64.b64encode(f"oneglass@example.net:{TOKEN}".encode()).decode()
    assert route.calls[0].request.headers["authorization"] == expected


def test_a_known_workspace_skips_the_lookup(mock: respx.MockRouter) -> None:
    route = serve(mock)
    lookup = mock.get(f"{SITE}/rest/servicedeskapi/assets/workspace")
    adapter(workspace_id=WORKSPACE).fetch()
    assert route.called and not lookup.called


def test_a_scoped_token_goes_through_the_cloud_id(mock: respx.MockRouter) -> None:
    cloud = "a1b2c3d4-0000-4000-8000-000000000001"
    route = serve(
        mock, f"https://api.atlassian.com/ex/jira/{cloud}/jsm/assets/workspace/{WORKSPACE}/v1"
    )
    assert len(adapter(cloud_id=cloud).fetch()) == 3
    assert route.called


def test_attribute_names_are_configurable_and_ignore_case(mock: respx.MockRouter) -> None:
    web = objects(mock, hostname_attributes=["NAME"], ip_attributes=[], status_attributes=[])[
        "web-01.example.net"
    ]
    assert (web.hostnames, web.ips, web.state) == (["web-01.example.net"], [], "present")


def test_a_site_without_assets(mock: respx.MockRouter) -> None:
    mock.get(f"{SITE}/rest/servicedeskapi/assets/workspace").respond(
        200, json=fixture("workspace_none.json")
    )
    with pytest.raises(AdapterError) as info:
        adapter().fetch()
    assert info.value.reason == (
        "the site has no Assets workspace; Assets comes with paid Jira and Jira Service "
        "Management plans"
    )


@pytest.mark.parametrize(
    ("status", "hint"),
    [
        (
            401,
            "check the account email and API token (tokens expire; a scoped token also "
            "needs cloud_id)",
        ),
        (403, "check what the user may read: the Object schema users role on the schema"),
    ],
)
def test_login_and_permission_problems_say_what_to_check(
    status: int, hint: str, mock: respx.MockRouter
) -> None:
    serve(mock)
    mock.post(f"{ASSETS}/object/aql").respond(status, json=fixture("error_403.json"))
    with pytest.raises(AdapterError) as info:
        adapter().fetch()
    assert hint in info.value.reason
    assert TOKEN not in info.value.reason


def test_ids_that_go_into_the_url_are_checked() -> None:
    with pytest.raises(ConfigError, match="workspace_id"):
        adapter(workspace_id="../admin")
    with pytest.raises(ConfigError, match="cloud_id"):
        adapter(cloud_id="x/y")


def test_it_needs_a_login() -> None:
    with pytest.raises(ConfigError):
        AtlassianAssets("assets", {"url": SITE})
