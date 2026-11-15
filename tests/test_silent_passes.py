"""Ways a check could look clean while it checked less than it seems: a source that returned no
machines, a rule that applies to none. Also the web view's allowed host names, the collect
file's permissions and URLs that would hide a key."""

import os
import stat
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from test_web import call
from typer.testing import CliRunner

from oneglass.adapters.demo import demo_config
from oneglass.adapters.http import HttpOptions
from oneglass.cli import app
from oneglass.config import Config
from oneglass.engine import run
from oneglass.models import Severity, Status
from oneglass.web.app import create_app, host_name
from oneglass.web.checker import Checker

WEB = [{"native_id": "1", "name": "web-01.example.net", "attributes": {"role": "prod"}}]


def config(platforms: dict[str, list[dict[str, Any]]], rules: list[dict[str, Any]]) -> Config:
    systems = {n: {"type": "test-records", "options": {"records": r}} for n, r in platforms.items()}
    systems["monitoring"] = {"type": "test-records", "options": {"records": WEB}}
    return Config.model_validate({"source": list(platforms), "systems": systems, "rules": rules})


RULE = {"id": "monitored", "require": {"system": "monitoring"}}


def test_a_source_that_returned_nothing_is_an_error() -> None:
    report = run(config({"xcpng": WEB, "proxmox": []}, [RULE]))
    [empty] = [f for f in report.findings if f.rule_id == "empty-source"]
    assert (empty.system, empty.status, empty.severity) == (
        "proxmox",
        Status.UNAVAILABLE,
        Severity.ERROR,
    )
    assert "source proxmox returned no machines" in empty.detail
    assert report.complete  # it was read: the results are what it said


def test_an_empty_source_makes_check_exit_1(write_config: Callable[[str], Path]) -> None:
    path = write_config(
        """
source: [xcpng, proxmox]
systems:
  xcpng: {type: test-records, options: {records: [{native_id: "1", name: web-01}]}}
  proxmox: {type: test-records, options: {records: []}}
  monitoring: {type: test-records, options: {records: [{native_id: a, name: web-01}]}}
rules:
  - {id: monitored, require: {system: monitoring}}
"""
    )
    result = CliRunner().invoke(app, ["check", "--config", str(path), "--format", "json"])
    assert result.exit_code == 1, result.output
    assert "empty-source" in result.output


def test_a_rule_that_applies_to_no_machine_is_a_warning() -> None:
    typo = {"id": "prod-monitored", "applies_to": {"rol": "prod"}, "require": RULE["require"]}
    report = run(config({"xcpng": WEB}, [RULE, typo]))
    [unused] = [f for f in report.findings if f.rule_id == "unused-rule"]
    assert unused.severity is Severity.WARNING
    assert unused.detail.startswith("rule prod-monitored applies to no machine")
    assert unused.system == "monitoring"


def test_a_rule_that_skips_every_machine_is_a_warning_too() -> None:
    skipped = {"id": "r", "skip": ["web-*"], "require": RULE["require"]}
    assert "unused-rule" in {f.rule_id for f in run(config({"xcpng": WEB}, [skipped])).findings}


def test_no_unused_rule_noise_when_there_are_no_machines_at_all() -> None:
    ids = [f.rule_id for f in run(config({"xcpng": []}, [RULE])).findings]
    assert ids == ["empty-source"]


def test_the_demo_has_neither() -> None:
    ids = {f.rule_id for f in run(demo_config()).findings}
    assert not ids & {"empty-source", "unused-rule"}


@pytest.mark.parametrize("rule_id", ["empty-source", "unused-rule"])
def test_their_ids_are_reserved(rule_id: str) -> None:
    with pytest.raises(ValueError, match="reserved"):
        config({"xcpng": WEB}, [{"id": rule_id, "require": RULE["require"]}])


# --- a key in a URL ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url", ["https://x.example.net/?api_key=abc", "https://x.example.net/#token=abc"]
)
def test_a_url_with_a_query_or_fragment_is_refused(url: str) -> None:
    with pytest.raises(ValueError, match=r"must not contain \?\.\.\. or #"):
        HttpOptions.model_validate({"url": url})


# --- allowed host names -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "name"),
    [
        ("localhost:8080", "localhost"),
        ("127.0.0.1", "127.0.0.1"),
        ("[::1]:8080", "::1"),
        ("Oneglass.Example.NET", "oneglass.example.net"),
        ("[::1", ""),
    ],
)
def test_host_name(header: str, name: str) -> None:
    assert host_name(header) == name


def answer(host: str, allowed: tuple[str, ...] = ()) -> int:
    web = create_app(Checker(demo_config, interval=900), background=False, allowed_hosts=allowed)
    return call(web, "GET", "/metrics", headers={"host": host}).status_code


@pytest.mark.parametrize("host", ["localhost:8080", "127.0.0.1:8080", "[::1]:8080"])
def test_local_names_are_answered(host: str) -> None:
    assert answer(host) == 503  # no check yet, but answered


def test_another_name_gets_400_unless_allowed() -> None:
    assert answer("rebound.attacker.example") == 400
    assert answer("oneglass.example.net") == 400
    assert answer("oneglass.example.net:443", ("Oneglass.example.net",)) == 503


def test_the_400_carries_the_security_headers() -> None:
    web = create_app(Checker(demo_config, interval=900), background=False)
    response = call(web, "GET", "/", headers={"host": "evil.example"})
    assert response.status_code == 400
    assert "--allowed-host" in response.text
    assert response.headers["X-Frame-Options"] == "DENY"


# --- the collect file -------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_the_collect_file_is_readable_by_its_owner_only(tmp_path: Path) -> None:
    output = tmp_path / "report.md"
    old = os.umask(0o022)
    try:
        result = CliRunner().invoke(
            app, ["collect", "--config", "oneglass.example.yaml", "-o", str(output)]
        )
    finally:
        os.umask(old)
    assert result.exit_code == 0, result.output
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert "readable by you only" in result.output
    assert "user names" in output.read_text(encoding="utf-8")
