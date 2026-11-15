"""The web view: pages, filters, Check now, failed checks, escaping, and oneglass serve."""

import asyncio
import re
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from typer.testing import CliRunner

from oneglass.adapters.demo import demo_config
from oneglass.cli import app as cli
from oneglass.config import Config, ConfigError
from oneglass.web import Checker, create_app
from oneglass.web.app import ago


def call(app: FastAPI, method: str, path: str, **kwargs: Any) -> httpx.Response:
    """One request to the app, in memory (lifespan not run: tests check by hand)."""

    async def go() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://localhost:8080"
        ) as client:
            return await client.request(method, path, **kwargs)

    return asyncio.run(go())


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


def checked(load: Callable[[], Config] = demo_config, **kwargs: Any) -> tuple[Checker, FastAPI]:
    """A checker that has run one check, and the app around it."""
    checker = Checker(load, interval=900, **kwargs)
    checker.check()
    return checker, create_app(checker, background=False)


def page(path: str, app: FastAPI | None = None) -> str:
    if app is None:
        app = checked()[1]
    response = call(app, "GET", path)
    assert response.status_code == 200
    return response.text


def records(source: list[dict[str, Any]], target: str = "test-records") -> Config:
    return Config.model_validate(
        {
            "source": "netbox",
            "systems": {
                "netbox": {"type": "test-records", "options": {"records": source}},
                "wazuh": {"type": target, "options": {"records": []}},
            },
            "rules": [{"id": "agent", "require": {"system": "wazuh"}}],
        }
    )


def test_before_the_first_check() -> None:
    app = create_app(Checker(demo_config, interval=900), background=False)
    text = page("/", app)
    assert "No results yet" in text
    assert '<meta http-equiv="refresh" content="5">' in text
    assert "No results yet" in page("/machines", app)


def test_the_overview() -> None:
    text = page("/")
    assert '<span class="n">8</span>machines' in text
    assert '<span class="n">5</span>errors' in text
    assert '<span class="n">3</span>warnings' in text
    assert "wazuh-agent-active" in text
    assert "/findings?rule=wazuh-agent-active&amp;status=missing" in text
    assert "3 records</a> in other systems" in text
    assert "http-equiv" not in text  # nothing running: no reloading


def test_the_machines_table() -> None:
    text = page("/machines")
    assert "8 of 8 machines" in text
    assert "/machine?id=netbox/vm%3A21" in text
    # test-01 is not in production: no rule applies to it
    assert 'title="the rule does not apply to this machine">–</span>' in text
    assert 'title="no record in wazuh">missing</span>' in text


def test_the_machines_filters() -> None:
    app = checked()[1]
    gaps = page("/machines?gaps=true", app)
    assert "4 of 8 machines" in gaps
    assert ">db-02.example.net</a>" in gaps
    assert ">web-01.example.net</a>" not in gaps
    by_ip = page("/machines?q=192.0.2.21", app)
    assert "1 of 8 machines" in by_ip
    assert "db-01.example.net" in by_ip
    assert "0 of 8 machines" in page("/machines?source=elsewhere", app)


def test_one_machine() -> None:
    text = page("/machine?id=netbox/vm:21")
    assert "<h1>db-01.example.net</h1>" in text
    assert "Seen in" in text
    assert "Could be this machine, or another" in text
    assert "conflicting evidence: name says db-01.example.net, ip says web-01.example.net" in text
    assert "<dt>role</dt><dd>prod</dd>" in text


def test_an_unknown_machine() -> None:
    response = call(checked()[1], "GET", "/machine?id=netbox/vm:999")
    assert response.status_code == 404
    assert "No such machine" in response.text


def test_findings_and_their_filters() -> None:
    app = checked()[1]
    gaps = page("/findings", app)
    assert "8 findings" in gaps  # gaps only, by default
    assert '<a href="/machine?id=netbox/vm%3A21">db-01.example.net</a>' in gaps
    assert "24 findings" in page("/findings?ok=true", app)
    unhealthy = page("/findings?status=unhealthy", app)
    assert "1 findings" in unhealthy
    assert "db-02.example.net" in unhealthy
    assert "3 findings" in page("/findings?severity=warning", app)
    assert "1 findings" in page("/findings?rule=itop-ci-exists", app)
    assert "0 findings" in page("/findings?q=nothing-like-this", app)


def test_orphans() -> None:
    app = checked()[1]
    text = page("/orphans", app)
    assert "old-build-box" in text
    assert "staging-old.example.net" in text
    only = page("/orphans?q=old-build", app)
    assert "1 records" in only
    assert "staging-old" not in only


def test_suggestions() -> None:
    app = checked()[1]
    text = page("/suggestions", app)
    assert "<code>vault-01.corp.local</code> → <code>vault-01.example.net</code>" in text
    assert "vault-01.corp.local: vault-01.example.net\n</pre>" in text
    assert '<a href="/machine?id=netbox/vm%3A41">vault-01.example.net</a>' in text
    assert 'Suggestions <span class="count">1</span></a>' in text  # in the menu, on every page
    assert "1 suggestion</a> for the config" in page("/", app)


def test_suggestions_are_linked_where_they_help() -> None:
    app = checked()[1]
    orphans = page("/orphans", app)
    assert orphans.count("alias suggested</a>") == 1  # vault-01.corp.local, not the others
    machine = page("/machine?id=netbox/vm:41", app)
    assert "icinga has <code>vault-01.corp.local</code>" in machine
    assert "Maybe under another name" not in page("/machine?id=netbox/vm:11", app)


def test_no_suggestions() -> None:
    app = checked(lambda: records([{"native_id": "1", "name": "web-01"}]))[1]
    text = page("/suggestions", app)
    assert "# No suggestions" in text
    assert 'class="count"' not in text


def test_suggestions_escape_odd_names() -> None:
    source = [{"native_id": "1", "name": "web-01.example.net"}]
    config = records(source)
    config.systems["wazuh"].options["records"] = [{"native_id": "9", "name": "web-01.<b>x</b>"}]
    text = page("/suggestions", checked(lambda: config)[1])
    assert "<b>x</b>" not in text
    assert "web-01.&lt;b&gt;x&lt;/b&gt;" in text


HTMX = {"HX-Request": "true"}


def test_htmx_gets_only_the_results_of_a_filter() -> None:
    app = checked()[1]
    for path, count in [
        ("/machines?gaps=true", "4 of 8 machines"),
        ("/findings?status=unhealthy", "1 findings"),
        ("/orphans?q=old-build", "1 records"),
    ]:
        response = call(app, "GET", path, headers=HTMX)
        assert response.status_code == 200
        assert response.text.startswith('<div id="results">'), path
        assert count in response.text
        assert "<html" not in response.text and "<form" not in response.text
        assert response.headers["vary"] == "HX-Request"


def test_a_reload_or_the_back_button_gets_the_whole_page() -> None:
    app = checked()[1]
    assert "<html" in call(app, "GET", "/machines?gaps=true").text
    restore = {**HTMX, "HX-History-Restore-Request": "true"}
    assert "<html" in call(app, "GET", "/machines?gaps=true", headers=restore).text
    # pages without a results block are always whole
    assert "<html" in call(app, "GET", "/", headers=HTMX).text


def test_filters_work_with_and_without_javascript() -> None:
    text = page("/findings")
    assert '<form class="filters" method="get" action="/findings" hx-get="/findings"' in text
    assert '<button type="submit">Filter</button>' in text


def test_htmx_is_vendored_and_runs_without_eval_or_inline_code() -> None:
    import hashlib
    from pathlib import Path

    import oneglass.web

    static = Path(oneglass.web.__file__).parent / "static"
    js = (static / "htmx.min.js").read_bytes()
    # htmx 2.0.11 from npm, checked against the package's published SHA-512
    assert hashlib.sha256(js).hexdigest() == (
        "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717"
    )
    assert (static / "htmx.LICENSE.txt").read_text(encoding="utf-8").startswith("Zero-Clause BSD")
    app = checked()[1]
    text = page("/machines", app)
    assert '<script src="/static/htmx.min.js" defer></script>' in text
    assert '"allowEval": false' in text and '"historyCacheSize": 0' in text
    assert re.findall(r"<script(?![^>]*\bsrc=)", text) == []  # no inline scripts
    csp = call(app, "GET", "/").headers["content-security-policy"]
    assert "script-src 'self'" in csp and "connect-src 'self'" in csp
    assert "unsafe" not in csp
    served = call(app, "GET", "/static/htmx.min.js")
    assert served.content == js


def test_the_status_poll_reloads_the_page_when_the_check_ends() -> None:
    clock = Clock()
    checker, app = checked(clock=clock)
    clock.now += 61
    checker.request()
    running = page("/", app)
    assert 'hx-get="/status" hx-trigger="every 3s"' in running
    assert '<noscript><meta http-equiv="refresh" content="5"></noscript>' in running
    assert call(app, "GET", "/status").status_code == 204
    checker.check()
    done = call(app, "GET", "/status")
    assert (done.status_code, done.headers["hx-refresh"]) == (200, "true")
    assert 'hx-get="/status"' not in page("/", app)


def test_whatever_the_systems_report_is_escaped() -> None:
    evil = {"native_id": "1", "name": "<script>alert(1)</script>", "attributes": {"x": '"><b>'}}
    checker, app = checked(lambda: records([evil]))
    for path in ("/machines", "/machine?id=netbox/1", "/findings"):
        text = page(path, app)
        assert "<script>" not in text
        assert "&lt;script&gt;" in text
    assert '"><b>' not in page("/machine?id=netbox/1", app)


def test_check_now_starts_a_check_and_then_waits_for_the_cooldown() -> None:
    clock = Clock()
    checker, app = checked(clock=clock)
    clock.now += 61
    response = call(app, "POST", "/check")
    assert (response.status_code, response.headers["location"]) == (303, "/?check=started")
    assert checker.snapshot.running
    # a second click while it runs
    assert call(app, "POST", "/check").headers["location"] == "/?check=busy"
    checker.check()
    clock.now += 30
    assert call(app, "POST", "/check").headers["location"] == "/?check=busy"
    assert "less than a minute ago" in page("/?check=busy", app)


def test_check_now_refuses_other_sites() -> None:
    clock = Clock()
    checker, app = checked(clock=clock)
    clock.now += 61
    response = call(app, "POST", "/check", headers={"sec-fetch-site": "cross-site"})
    assert response.status_code == 403
    assert not checker.snapshot.running


def test_a_running_check_reloads_the_page() -> None:
    clock = Clock()
    checker, app = checked(clock=clock)
    clock.now += 61
    checker.request()
    text = page("/", app)
    assert '<meta http-equiv="refresh" content="5">' in text
    assert "Checking…</button>" in text


def test_a_failed_check_keeps_the_last_results() -> None:
    configs: list[Callable[[], Config]] = [demo_config]

    def load() -> Config:
        if not configs:
            raise ConfigError("invalid config oneglass.yaml:\n  rules.0.id: Field required")
        return configs.pop()()

    checker, app = checked(load)
    checker.check()
    text = page("/", app)
    assert "The latest check failed" in text
    assert "rules.0.id: Field required" in text
    assert "Below are the results of the check before" in text
    assert '<span class="n">8</span>machines' in text


def test_a_source_that_cannot_be_read_before_any_result() -> None:
    config = records([])
    config.systems["netbox"].type = "test-broken"
    text = page("/", checked(lambda: config)[1])
    assert "No results yet" in text
    assert "source &#39;netbox&#39; could not be read: ConnectionError: connection refused" in text
    assert "http-equiv" not in text  # nothing to wait for until the next check


def test_a_system_that_cannot_be_read() -> None:
    app = checked(lambda: records([{"native_id": "1", "name": "web-01"}], "test-broken"))[1]
    overview = page("/", app)
    assert "<strong>Incomplete:</strong> wazuh could not be read" in overview
    assert "skipped: wazuh could not be read" in overview
    assert 'title="wazuh could not be read">?</span>' in page("/machines", app)


def test_unexpected_errors_are_one_line_without_a_traceback() -> None:
    def load() -> Config:
        raise KeyError("boom")

    text = page("/", checked(load)[1])
    assert "unexpected error: KeyError: &#39;boom&#39;" in text
    assert "Traceback" not in text


def test_every_answer_has_the_security_headers() -> None:
    app = checked()[1]
    for path in ("/", "/static/style.css", "/machine?id=nope"):
        headers = call(app, "GET", path).headers
        assert "default-src 'none'" in headers["content-security-policy"]
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"


PROMETHEUS_TEXT = "text/plain; version=0.0.4; charset=utf-8"


def test_metrics_for_prometheus() -> None:
    clock = Clock()
    checker, app = checked(clock=clock, timer=clock)
    response = call(app, "GET", "/metrics")
    assert (response.status_code, response.headers["content-type"]) == (200, PROMETHEUS_TEXT)
    lines = response.text.splitlines()
    assert "oneglass_run_complete 1" in lines
    assert "oneglass_last_run_timestamp_seconds 1000000.0" in lines
    assert "oneglass_check_duration_seconds 0.0" in lines
    assert 'oneglass_source_machines{source="netbox"} 8' in lines
    assert (
        'oneglass_gap{rule="itop-ci-exists",system="itop",asset="db-02.example.net",'
        'status="missing",severity="error"} 1'
    ) in lines


def test_the_duration_comes_from_a_clock_that_never_jumps() -> None:
    wall, timer = Clock(), Clock()

    def load() -> Config:
        wall.now -= 3600  # the wall clock is set back an hour during the check
        timer.now += 2.5
        return demo_config()

    checker = Checker(load, interval=900, clock=wall, timer=timer)
    checker.check()
    assert checker.snapshot.duration == 2.5


def test_metrics_before_the_first_check() -> None:
    app = create_app(Checker(demo_config, interval=900), background=False)
    response = call(app, "GET", "/metrics")
    # no data yet, not a failure: Prometheus marks the scrape down until the first check ends
    assert response.status_code == 503
    assert "oneglass_run_complete" not in response.text


def test_metrics_after_a_failed_check_do_not_repeat_old_results() -> None:
    configs: list[Callable[[], Config]] = [demo_config]

    def load() -> Config:
        if not configs:
            raise ConfigError("invalid config oneglass.yaml:\n  rules.0.id: Field required")
        return configs.pop()()

    clock = Clock()
    checker, app = checked(load, clock=clock)
    clock.now += 900
    checker.check()
    # like a cron run that stopped: the old gaps must not look current
    assert call(app, "GET", "/metrics").text == (
        "# HELP oneglass_run_complete 1 if every system could be read, 0 if not.\n"
        "# TYPE oneglass_run_complete gauge\n"
        "oneglass_run_complete 0\n"
        "# HELP oneglass_last_run_timestamp_seconds When the run ended, in seconds since 1970.\n"
        "# TYPE oneglass_last_run_timestamp_seconds gauge\n"
        "oneglass_last_run_timestamp_seconds 1000900.0\n"
    )


def test_metrics_of_an_incomplete_check() -> None:
    app = checked(lambda: records([{"native_id": "1", "name": "web-01"}], "test-broken"))[1]
    lines = call(app, "GET", "/metrics").text.splitlines()
    assert "oneglass_run_complete 0" in lines
    assert 'oneglass_system_up{system="wazuh"} 0' in lines


def test_head_for_uptime_checks_and_a_favicon() -> None:
    app = checked()[1]
    assert call(app, "HEAD", "/").status_code == 200
    icon = call(app, "GET", "/favicon.ico")
    assert (icon.status_code, icon.headers["content-type"]) == (200, "image/svg+xml")


def test_no_api_docs() -> None:
    app = checked()[1]
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert call(app, "GET", path).status_code == 404


def test_a_url_prefix_for_a_reverse_proxy() -> None:
    clock = Clock()
    checker = Checker(demo_config, interval=900, clock=clock)
    checker.check()
    clock.now += 61
    app = create_app(checker, url_prefix="/oneglass", background=False)
    text = page("/", app)
    assert 'href="/oneglass/static/style.css"' in text
    assert 'href="/oneglass/machines"' in text
    assert call(app, "POST", "/check").headers["location"] == "/oneglass/?check=started"


def test_checks_run_in_the_background_until_stopped() -> None:
    calls: list[float] = []

    def load() -> Config:
        calls.append(time.monotonic())
        return demo_config()

    checker = Checker(load, interval=3600, cooldown=0)
    checker.start()
    try:
        wait_for(lambda: checker.snapshot.report is not None and not checker.snapshot.running)
        assert checker.request()
        wait_for(lambda: len(calls) == 2 and not checker.snapshot.running)
    finally:
        checker.stop()
    assert not any(thread.name == "oneglass-checks" for thread in threading.enumerate())


def wait_for(condition: Callable[[], bool]) -> None:
    deadline = time.monotonic() + 10
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.01)


def test_ago() -> None:
    now = time.time()
    assert [ago(None), ago(now - 30), ago(now - 600), ago(now - 7200), ago(now - 3 * 86400)] == [
        "",
        "just now",
        "10 min ago",
        "2 h ago",
        "3 days ago",
    ]


@pytest.fixture
def served(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """What oneglass serve hands to uvicorn, instead of serving."""
    seen: dict[str, Any] = {}

    def run(app: Any, **kwargs: Any) -> None:
        seen.update(kwargs, app=app)

    monkeypatch.setattr(uvicorn, "run", run)
    return seen


def test_serve_listens_on_localhost_by_default(served: dict[str, Any]) -> None:
    result = CliRunner().invoke(cli, ["serve", "--demo"])
    assert result.exit_code == 0
    assert (served["host"], served["port"]) == ("127.0.0.1", 8080)
    assert isinstance(served["app"], FastAPI)
    assert "Oneglass on http://127.0.0.1:8080/, a check every 15 min" in result.stderr
    assert "warning" not in result.stderr


def test_serve_warns_when_it_listens_elsewhere(served: dict[str, Any]) -> None:
    result = CliRunner().invoke(cli, ["serve", "--demo", "--host", "0.0.0.0", "--port", "9000"])
    assert result.exit_code == 0
    assert "warning: listening on 0.0.0.0: the web view has no login of its own" in result.stderr


def test_serve_stops_on_a_broken_config(
    served: dict[str, Any], write_config: Callable[[str], Any]
) -> None:
    result = CliRunner().invoke(cli, ["serve", "--config", str(write_config("source: [\n"))])
    assert result.exit_code == 2
    assert result.stderr.startswith("error: cannot parse")
    assert served == {}


def test_serve_checks_the_url_prefix(served: dict[str, Any]) -> None:
    result = CliRunner().invoke(cli, ["serve", "--demo", "--url-prefix", "/a b"])
    assert result.exit_code == 2
    assert "--url-prefix must be a path such as /oneglass" in result.stderr
    assert served == {}
