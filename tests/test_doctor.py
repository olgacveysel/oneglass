"""oneglass doctor: every system read once, before the first real run. Problems that raise no
error (no records at all, placeholders left in the config) are warnings."""

import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from oneglass.adapters import REGISTRY, Adapter
from oneglass.cli import app
from oneglass.config import Config
from oneglass.doctor import Diagnosis, diagnose, placeholders
from oneglass.models import Record

WriteConfig = Callable[[str], Path]

ALL_KINDS = """
source: nb
systems:
  nb: {type: test-records, options: {records: [{native_id: "1", name: web-01}]}}
  empty: {type: test-empty}
  broken: {type: test-broken}
  wrong: {type: test-bad-options}
"""


def doctor(*args: str) -> Result:
    return CliRunner().invoke(app, ["doctor", *args], env={"COLUMNS": "200"})


def by_system(results: list[Diagnosis]) -> dict[str, Diagnosis]:
    return {r.system: r for r in results}


def config(text: str, write_config: WriteConfig) -> Config:
    from oneglass.config import load_config

    return load_config(write_config(text))


def test_each_system_gets_a_verdict(write_config: WriteConfig) -> None:
    results = diagnose(config(ALL_KINDS, write_config))
    assert [r.system for r in results] == ["nb", "empty", "broken", "wrong"]  # config order
    found = by_system(results)
    assert (found["nb"].level, found["nb"].count, found["nb"].role) == ("ok", 1, "source")
    assert found["nb"].message == "1 record"
    assert (found["empty"].level, found["empty"].count) == ("warning", 0)
    assert "no records at all" in found["empty"].message
    assert found["broken"].level == "error"
    assert found["broken"].message == "ConnectionError: connection refused"
    assert found["wrong"].level == "error"
    assert found["wrong"].count is None
    assert found["empty"].role == "checked"


def test_zero_records_says_what_usually_causes_it(write_config: WriteConfig) -> None:
    text = "source: m\nsystems:\n  m: {type: test-empty}\n"
    [result] = diagnose(config(text, write_config))
    assert result.message == (
        "no records at all: is that expected? An account that may not see anything often gets "
        "an empty list instead of an error"
    )


def test_option_errors_fit_on_one_line(write_config: WriteConfig) -> None:
    text = "source: m\nsystems:\n  m: {type: manual, options: {path: x}}\n"
    [result] = diagnose(config(text, write_config))
    assert result.level == "error"
    assert result.message == "file: Field required; path: unknown key, check the spelling"


def test_an_empty_machines_file_says_so(write_config: WriteConfig, tmp_path: Path) -> None:
    (tmp_path / "machines.yaml").write_text("machines: []\n", encoding="utf-8")
    text = "source: m\nsystems:\n  m: {type: manual, options: {file: machines.yaml}}\n"
    [result] = diagnose(config(text, write_config))
    assert (result.level, result.message) == ("warning", "the machines file lists no machines yet")


class Slow(Adapter):
    started: list[float] = []
    lock = threading.Lock()

    def fetch(self) -> list[Record]:
        with self.lock:
            self.started.append(time.monotonic())
        time.sleep(0.3)
        return [Record(system=self.name, native_id="1", name="x")]


def test_systems_are_read_four_at_a_time(
    write_config: WriteConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(REGISTRY, "test-slow", Slow)
    Slow.started = []
    systems = "".join(f"  s{i}: {{type: test-slow}}\n" for i in range(5))
    begin = time.monotonic()
    results = diagnose(config(f"source: s0\nsystems:\n{systems}", write_config))
    assert all(r.level == "ok" for r in results)
    assert time.monotonic() - begin < 1.2  # 5 x 0.3 s one after another would be 1.5 s
    assert sum(t - begin < 0.2 for t in Slow.started) == 4  # the fifth waits for a free slot


def test_placeholders_left_in_the_config() -> None:
    text = (
        "# replace every CHANGE-ME\n"
        "systems:\n"
        "  a: {url: https://CHANGE-ME-icinga}   # the url\n"
        "  # groups: [CHANGE-ME-linux]\n"
    )
    assert placeholders(text) == [3]  # comments change nothing
    assert placeholders("systems: {}\n") == []


def test_the_command(write_config: WriteConfig) -> None:
    result = doctor("--config", str(write_config(ALL_KINDS)))
    assert result.exit_code == 2  # a system could not be read
    out = result.stdout
    assert "nb" in out and "ok" in out and "1 record" in out
    assert "ConnectionError: connection refused" in out
    assert "2 errors, 1 warning, 1 ok" in out


def test_warnings_only_exit_1(write_config: WriteConfig) -> None:
    text = "source: nb\nsystems:\n  nb: {type: test-records, options: {records: []}}\n"
    assert doctor("--config", str(write_config(text))).exit_code == 1


def test_all_ok_exit_0() -> None:
    result = doctor("--demo")
    assert result.exit_code == 0
    assert "0 errors, 0 warnings, 4 ok" in result.stdout


def test_placeholders_are_a_warning(write_config: WriteConfig) -> None:
    text = ALL_KINDS.split("\n  empty")[0] + "\naliases: {CHANGE-ME: x}\n"
    result = doctor("--config", str(write_config(text)))
    assert result.exit_code == 1
    assert "the config still has 1 CHANGE-ME placeholder, on line 5" in result.stdout


def test_a_broken_config_is_an_error_before_anything_is_read(write_config: WriteConfig) -> None:
    result = doctor("--config", str(write_config("source: [\n")))
    assert result.exit_code == 2
    assert result.stderr.startswith("error: cannot parse")


def test_json_for_scripts(write_config: WriteConfig) -> None:
    import json

    result = doctor("--config", str(write_config(ALL_KINDS)), "--format", "json")
    data: dict[str, Any] = json.loads(result.stdout)
    assert [s["level"] for s in data["systems"]] == ["ok", "warning", "error", "error"]
    assert data["placeholders"] == []
