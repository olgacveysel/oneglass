"""Small guarantees from the architecture review: the checker thread survives anything, an
unhandled CLI error exits 2, names are checked, pages are not cached, one version."""

import tomllib
from pathlib import Path
from typing import Any

import pytest
from test_web import call

import oneglass
from oneglass import cli
from oneglass.adapters.demo import demo_config
from oneglass.config import Config
from oneglass.web.app import create_app
from oneglass.web.checker import Checker

ROOT = Path(__file__).parent.parent


def test_the_checker_thread_survives_an_unexpected_error(monkeypatch: pytest.MonkeyPatch) -> None:
    checker = Checker(demo_config, interval=900)

    def broken() -> None:
        checker._stop.set()  # one round of the loop is enough,
        checker._wake.set()  # and no waiting for the next one
        raise RuntimeError("boom")

    monkeypatch.setattr(checker, "check", broken)
    checker._loop()  # returns instead of raising: the thread would live on
    snap = checker.snapshot
    assert snap.running is False  # the page does not say Checking... forever
    assert snap.error == "unexpected error: RuntimeError: boom"


def test_an_unhandled_cli_error_exits_2(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken() -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "app", broken)
    with pytest.raises(SystemExit) as info:
        cli.main()
    assert info.value.code == 2  # 1 would mean gaps were found
    assert "error: internal error: RuntimeError: boom" in capsys.readouterr().err


def test_the_command_is_main() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["project"]["scripts"]["oneglass"] == "oneglass.cli:main"


def config(system: str = "monitoring", rule: str = "r") -> dict[str, Any]:
    return {
        "source": "platform",
        "systems": {
            "platform": {"type": "test-records", "options": {"records": []}},
            system: {"type": "test-records", "options": {"records": []}},
        },
        "rules": [{"id": rule, "require": {"system": system}}],
    }


@pytest.mark.parametrize("name", ["a/b", "", "-x", "with space", "x" * 64])
def test_system_names_are_checked(name: str) -> None:
    with pytest.raises(ValueError, match="system name"):
        Config.model_validate(config(system=name))


@pytest.mark.parametrize("rule", ["", "a/b", "über"])
def test_rule_ids_are_checked(rule: str) -> None:
    with pytest.raises(ValueError, match="rule id"):
        Config.model_validate(config(rule=rule))


def test_ordinary_names_pass() -> None:
    Config.model_validate(config(system="prom-node.mysql_1", rule="in-itop.2"))


def test_pages_are_not_cached_and_static_files_may_be() -> None:
    checker = Checker(demo_config, interval=900)
    checker.check()
    web = create_app(checker, background=False)
    for path in ("/", "/machines", "/findings", "/metrics", "/status"):
        assert call(web, "GET", path).headers["Cache-Control"] == "no-store", path
    assert "no-store" not in call(web, "GET", "/static/style.css").headers.get("Cache-Control", "")


def test_the_version_comes_from_pyproject() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert oneglass.__version__ == project["project"]["version"]
