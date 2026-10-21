"""The Prometheus adapter, tested offline against answers shaped after the Prometheus HTTP API."""

import base64
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import respx

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.prometheus import Prometheus, host_of
from oneglass.config import ConfigError
from oneglass.models import Record

URL = "http://prometheus.example.net:9090"
FIXTURES = Path(__file__).parent / "fixtures" / "prometheus"


def fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROM_PASSWORD", "prom-test-password")
    monkeypatch.setenv("PROXY_TOKEN", "proxy-test-token")


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url=URL, assert_all_called=False) as router:
        yield router


def adapter(**options: Any) -> Prometheus:
    return Prometheus("prom-node", {"url": URL, **options})


def targets(mock: respx.MockRouter, answer: str = "up_node.json", **options: Any) -> list[Record]:
    mock.get("/api/v1/query").respond(200, json=fixture(answer))
    return adapter(**options).fetch()


def reason_of(prometheus: Prometheus) -> str:
    with pytest.raises(AdapterError) as info:
        prometheus.fetch()
    return info.value.reason


def test_is_registered_as_prometheus() -> None:
    assert REGISTRY["prometheus"] is Prometheus


@pytest.mark.parametrize(
    ("instance", "host"),
    [
        ("web-01.example.net:9100", "web-01.example.net"),
        ("192.0.2.11:9100", "192.0.2.11"),
        ("[2001:db8::13]:9100", "2001:db8::13"),
        ("2001:db8::13", "2001:db8::13"),
        ("web-01", "web-01"),
        ("https://web-01.example.net:8443/metrics", "web-01.example.net"),
    ],
)
def test_the_host_of_an_instance_label(instance: str, host: str) -> None:
    assert host_of(instance) == host


def test_series_become_records(mock: respx.MockRouter) -> None:
    found = {record.name: record for record in targets(mock)}
    assert set(found) == {"web-01.example.net", "192.0.2.12", "web-03.example.net", "2001:db8::13"}
    web = found["web-01.example.net"]
    assert web.native_id == "target:node/web-01.example.net:9100"
    assert web.state == "up"
    assert web.attributes == {"job": "node", "instance": "web-01.example.net:9100"}
    assert found["web-03.example.net"].state == "down"  # scraped, but the scrape fails


def test_the_query_asks_for_the_job(mock: respx.MockRouter) -> None:
    route = mock.get("/api/v1/query").respond(200, json=fixture("up_mysql.json"))
    [db] = adapter(job="mysql").fetch()
    assert route.calls.last.request.url.params["query"] == 'up{job="mysql"}'
    assert (db.name, db.state) == ("db-01", "up")


def test_the_job_is_quoted_safely(mock: respx.MockRouter) -> None:
    route = mock.get("/api/v1/query").respond(200, json=fixture("up_empty.json"))
    adapter(job='odd"job').fetch()
    assert route.calls.last.request.url.params["query"] == 'up{job="odd\\"job"}'


def test_a_query_of_your_own(mock: respx.MockRouter) -> None:
    route = mock.get("/api/v1/query").respond(200, json=fixture("up_empty.json"))
    adapter(query='up{job="node", env="prod"}').fetch()
    assert route.calls.last.request.url.params["query"] == 'up{job="node", env="prod"}'


def test_another_label_can_name_the_host(mock: respx.MockRouter) -> None:
    answer = {
        "status": "success",
        "data": {
            "resultType": "vector",
            "result": [
                {
                    "metric": {
                        "instance": "exporter-01:9104",
                        "target": "db-07:3306",
                        "job": "mysql",
                    },
                    "value": [1792555200.1, "1"],
                }
            ],
        },
    }
    mock.get("/api/v1/query").respond(200, json=answer)
    [db] = adapter(job="mysql", host_label="target").fetch()
    assert db.name == "db-07"


def test_no_series(mock: respx.MockRouter) -> None:
    assert targets(mock, "up_empty.json") == []


def test_no_login_by_default(mock: respx.MockRouter) -> None:
    route = mock.get("/api/v1/query").respond(200, json=fixture("up_empty.json"))
    adapter().fetch()
    assert "Authorization" not in route.calls.last.request.headers


def test_basic_auth(mock: respx.MockRouter) -> None:
    route = mock.get("/api/v1/query").respond(200, json=fixture("up_empty.json"))
    adapter(username="oneglass", password_env="PROM_PASSWORD").fetch()
    login = base64.b64encode(b"oneglass:prom-test-password").decode()
    assert route.calls.last.request.headers["Authorization"] == f"Basic {login}"


def test_a_token_for_a_reverse_proxy(mock: respx.MockRouter) -> None:
    route = mock.get("/api/v1/query").respond(200, json=fixture("up_empty.json"))
    adapter(token_env="PROXY_TOKEN").fetch()
    assert route.calls.last.request.headers["Authorization"] == "Bearer proxy-test-token"


@pytest.mark.parametrize("status", [400, 422])
def test_a_rejected_query(mock: respx.MockRouter, status: int) -> None:
    mock.get("/api/v1/query").respond(status, json=fixture("error_bad_data.json"))
    assert reason_of(adapter(query="up{!}")) == (
        "GET /api/v1/query: Prometheus rejected the query (bad_data); check job or query"
    )


def test_an_answer_that_is_not_an_instant_vector(mock: respx.MockRouter) -> None:
    mock.get("/api/v1/query").respond(200, json=fixture("matrix.json"))
    assert reason_of(adapter(query="up[1m]")) == (
        "GET /api/v1/query: the answer is not a list of series (an instant vector); "
        "check url and query"
    )


def test_a_series_without_the_host_label(mock: respx.MockRouter) -> None:
    mock.get("/api/v1/query").respond(200, json=fixture("up_node.json"))
    assert reason_of(adapter(host_label="nodename")) == (
        "GET /api/v1/query: a series without the label nodename; check host_label"
    )


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"url": None}, "url: Input should be a valid string"),
        ({"username": "oneglass"}, "a username needs password_env or password_file"),
        ({"password_env": "PROM_PASSWORD"}, "password_env or password_file needs a username"),
        (
            {"username": "oneglass", "password_env": "PROM_PASSWORD", "token_env": "PROXY_TOKEN"},
            "a username and password, or a token, not both",
        ),
    ],
)
def test_bad_options_are_config_errors(options: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError) as info:
        adapter(**options)
    assert message in str(info.value)
