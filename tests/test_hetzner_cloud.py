"""The Hetzner Cloud adapter, tested offline against answers shaped after Hetzner's API spec."""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.hetzner_cloud import HetznerCloud
from oneglass.config import Config, ConfigError
from oneglass.engine import run
from oneglass.models import Status

API = "https://api.hetzner.cloud/v1"
FIXTURES = Path(__file__).parent / "fixtures" / "hetzner_cloud"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HCLOUD_TOKEN", "hc-test-token")


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=API, assert_all_called=False) as router:
        yield router


def serve_two_pages(mock: respx.MockRouter) -> respx.Route:
    pages = {"1": fixture("servers_page1.json"), "2": fixture("servers_page2.json")}
    return mock.get("/servers").mock(
        side_effect=lambda request: httpx.Response(200, json=pages[request.url.params["page"]])
    )


def adapter(**options: Any) -> HetznerCloud:
    return HetznerCloud("hcloud", {"token_env": "HCLOUD_TOKEN", **options})


def test_is_registered_as_hetzner_cloud() -> None:
    assert REGISTRY["hetzner-cloud"] is HetznerCloud


def test_servers_become_records(mock: respx.MockRouter) -> None:
    route = serve_two_pages(mock)
    records = adapter().fetch()
    assert [r.native_id for r in records] == ["server:42", "server:43", "server:44"]
    web = records[0]
    assert web.name == "web-01.example.net"
    # the public IPv6 is a /64 network, not an address: not used for matching
    assert web.ips == ["203.0.113.11", "10.0.0.11", "10.0.0.111"]
    assert web.macs == ["86:00:ff:2a:7d:11"]
    assert web.state == "running"
    assert web.attributes == {
        "status": "running",
        "running": True,
        "location": "fsn1",
        "server_type": "cpx22",
        "label_env": "prod",
        "label_role": "web",
    }
    assert (records[1].state, records[1].attributes["running"]) == ("off", False)
    assert route.calls.last.request.headers["Authorization"] == "Bearer hc-test-token"
    assert [c.request.url.params["per_page"] for c in route.calls] == ["50", "50"]


def test_a_server_with_missing_fields(mock: respx.MockRouter) -> None:
    serve_two_pages(mock)
    build = adapter().fetch()[2]  # no public IPs, no private network, no labels
    assert (build.name, build.ips, build.macs, build.state) == ("build-07", [], [], "initializing")
    assert build.attributes == {
        "status": "initializing",
        "running": False,
        "location": "hel1",
        "server_type": "cx23",
    }


def test_a_project_without_servers(mock: respx.MockRouter) -> None:
    mock.get("/servers").respond(200, json=fixture("servers_empty.json"))
    assert adapter().fetch() == []


def test_label_selector_is_passed_on(mock: respx.MockRouter) -> None:
    route = mock.get("/servers").respond(200, json=fixture("servers_empty.json"))
    adapter(label_selector="env=prod").fetch()
    assert route.calls.last.request.url.params["label_selector"] == "env=prod"


def test_a_bad_token(mock: respx.MockRouter) -> None:
    mock.get("/servers").respond(401, json=fixture("error_unauthorized.json"))
    with pytest.raises(AdapterError) as info:
        adapter().fetch()
    assert info.value.reason == "HTTP 401 from GET /servers: check the token"


def test_an_answer_that_is_not_a_server_list(mock: respx.MockRouter) -> None:
    mock.get("/servers").respond(200, json={"servers": [{"name": "no-id"}], "meta": {}})
    with pytest.raises(AdapterError, match="a server without an id"):
        adapter().fetch()


def test_a_token_is_required() -> None:
    with pytest.raises(ConfigError, match="set token_env or token_file"):
        HetznerCloud("hcloud", {})


def test_hetzner_cloud_can_be_the_source_of_truth(mock: respx.MockRouter) -> None:
    serve_two_pages(mock)
    config = Config.model_validate(
        {
            "source": "hcloud",
            "systems": {
                "hcloud": {"type": "hetzner-cloud", "options": {"token_env": "HCLOUD_TOKEN"}},
                "icinga": {"type": "demo-icinga"},
            },
            "rules": [
                {
                    "id": "monitored",
                    "applies_to": {"label_env": "prod"},
                    "require": {"system": "icinga"},
                }
            ],
        }
    )
    findings = {(f.asset, f.status, f.matched_by) for f in run(config).findings}
    assert findings == {
        ("web-01.example.net", Status.OK, "fqdn"),
        ("db-01", Status.OK, "short"),  # Hetzner has only the short name: weak, but uncontradicted
    }
