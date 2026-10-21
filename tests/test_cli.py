"""CLI behaviour: exit codes (0 = no gaps, 1 = gaps, 2 = the run could not complete) and errors."""

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from oneglass import cli
from oneglass.cli import app
from oneglass.config import Config
from oneglass.engine import Report

WriteConfig = Callable[[str], Path]

BROKEN_TARGET = """
source: netbox
systems:
  netbox: {type: demo-source}
  wazuh: {type: test-broken}
  icinga: {type: demo-icinga}
rules:
  - {id: wazuh-agent, applies_to: {role: prod}, require: {system: wazuh}}
  - {id: icinga-host, applies_to: {role: prod}, require: {system: icinga}}
"""

BROKEN_SOURCE = """
source: netbox
systems:
  netbox: {type: test-broken}
  icinga: {type: demo-icinga}
rules:
  - {id: icinga-host, require: {system: icinga}}
"""

SOURCE_ERROR = "error: source 'netbox' could not be read: ConnectionError: connection refused\n"

NO_RULES = "source: netbox\nsystems:\n  netbox: {type: demo-source}\n"

EMPTY_SOURCE = """
source: netbox
systems:
  netbox: {type: test-empty}
  icinga: {type: demo-icinga}
rules:
  - {id: icinga-host, require: {system: icinga}}
"""

NOTHING_MATCHES = """
source: netbox
systems:
  netbox: {type: demo-source}
  icinga: {type: demo-icinga}
rules:
  - {id: icinga-host, applies_to: {role: does-not-exist}, require: {system: icinga}}
"""


def check(*args: str) -> Result:
    return CliRunner().invoke(app, ["check", *args])


def test_unreadable_target_exits_2_and_still_reports_the_rest(write_config: WriteConfig) -> None:
    result = check("--config", str(write_config(BROKEN_TARGET)), "--format", "json")
    assert result.exit_code == 2
    report = json.loads(result.stdout)
    assert report["complete"] is False
    assert {f["status"] for f in report["findings"]} == {
        "unavailable",
        "ok",
        "missing",
        "ambiguous",
    }
    assert result.stderr == "error: could not read wazuh, so the results are incomplete\n"


def test_unreadable_source_exits_2_with_one_line_and_no_traceback(
    write_config: WriteConfig,
) -> None:
    result = check("--config", str(write_config(BROKEN_SOURCE)))
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr == SOURCE_ERROR


def test_debug_shows_the_traceback(write_config: WriteConfig) -> None:
    result = check("--config", str(write_config(BROKEN_SOURCE)), "--debug")
    assert result.exit_code == 2
    assert "Traceback" in result.stderr
    assert result.stderr.endswith(SOURCE_ERROR)


def test_debug_shows_tracebacks_of_unavailable_systems(write_config: WriteConfig) -> None:
    result = check("--config", str(write_config(BROKEN_TARGET)), "--debug")
    assert result.exit_code == 2
    assert "Traceback" in result.stderr
    assert "second line that must not be shown" in result.stderr  # the full error, on request


def test_adapter_that_fails_on_creation_is_named(write_config: WriteConfig) -> None:
    text = BROKEN_TARGET.replace("type: test-broken", "type: test-bad-options")
    result = check("--config", str(write_config(text)))
    assert result.exit_code == 2
    assert result.stderr == "error: system 'wazuh': KeyError: 'NETBOX_TOKEN'\n"


def test_unexpected_error_exits_2_without_traceback(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(config: Config) -> Report:
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "run", boom)
    result = check("--demo")
    assert result.exit_code == 2
    assert result.stderr == "error: internal error: RuntimeError: boom\n"


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        (NO_RULES, "the config has no rules"),
        (EMPTY_SOURCE, "source 'netbox' returned no machines"),
        (NOTHING_MATCHES, "no machine matched the applies_to of any rule"),
    ],
    ids=["no rules", "empty source", "nothing matches"],
)
def test_a_run_that_checked_nothing_exits_2(
    write_config: WriteConfig, text: str, reason: str
) -> None:
    result = check("--config", str(write_config(text)))
    assert result.exit_code == 2
    assert result.stderr == (
        f"error: no machines were checked: {reason}. Use --allow-empty if that is expected\n"
    )


def test_allow_empty_accepts_a_run_that_checked_nothing(write_config: WriteConfig) -> None:
    result = check("--config", str(write_config(NO_RULES)), "--allow-empty")
    assert result.exit_code == 0


ONLY_ORPHANS = """
source: netbox
systems:
  netbox: {type: demo-source}
  icinga: {type: demo-icinga}
rules:
  - {id: icinga-test-host, applies_to: {role: test}, require: {system: icinga}}
orphans: [icinga]
"""


def test_orphans_alone_do_not_fail_the_run(write_config: WriteConfig) -> None:
    # orphans are usually test hosts; failing cron on them trains people to ignore the tool
    result = check("--config", str(write_config(ONLY_ORPHANS)))
    assert result.exit_code == 0
    assert "2 gaps: 0 errors, 2 warnings." in result.stdout


def test_fail_on_warning_makes_orphans_fail_the_run(write_config: WriteConfig) -> None:
    result = check("--config", str(write_config(ONLY_ORPHANS)), "--fail-on", "warning")
    assert result.exit_code == 1


def test_json_findings_carry_their_severity() -> None:
    result = check("--demo", "--format", "json")
    severities = {(f["status"], f["severity"]) for f in json.loads(result.stdout)["findings"]}
    assert ("orphan", "warning") in severities
    assert ("missing", "error") in severities


SHORT_NAME_MATCH = """
source: netbox
systems:
  netbox:
    type: test-records
    options: {records: [{native_id: "vm:1", name: web-01.example.net}]}
  wazuh:
    type: test-records
    options: {records: [{native_id: "1", name: WEB-01}]}
rules:
  - {id: agent, require: {system: wazuh}}
"""


def test_short_name_matches_are_marked_as_weak(write_config: WriteConfig) -> None:
    path = str(write_config(SHORT_NAME_MATCH))
    [finding] = json.loads(check("--config", path, "--format", "json").stdout)["findings"]
    assert (finding["status"], finding["matched_by"]) == ("ok", "short")
    table = CliRunner().invoke(app, ["check", "--config", path, "--all"], env={"COLUMNS": "200"})
    assert "matched by short name only" in table.stdout


def test_fail_on_rejects_unknown_values() -> None:
    assert check("--demo", "--fail-on", "info").exit_code == 2


def test_demo_and_config_together_is_an_error(write_config: WriteConfig) -> None:
    result = check("--demo", "--config", str(write_config(NO_RULES)))
    assert result.exit_code == 2
    assert result.stderr == "error: give either --config FILE or --demo, not both\n"


def test_tracebacks_never_show_local_variables() -> None:
    # locals can hold tokens; do not depend on Typer's default
    assert app.pretty_exceptions_show_locals is False


# --- oneglass show ---------------------------------------------------------------------------


def show(*args: str) -> Result:
    return CliRunner().invoke(app, ["show", *args], env={"COLUMNS": "200"})


def test_show_lists_what_one_system_returns() -> None:
    result = show("wazuh", "--demo")
    assert result.exit_code == 0
    assert "WEB-01" in result.stdout
    assert "disconnected" in result.stdout
    assert "8 records from wazuh (demo-wazuh)" in result.stdout


def test_show_json_has_every_field() -> None:
    result = show("netbox", "--demo", "--format", "json")
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert (data["system"], data["type"], data["count"]) == ("netbox", "demo-source", 8)
    first = data["records"][0]
    assert first["native_id"] == "vm:11"
    assert first["ips"] == ["192.0.2.11"]
    assert first["attributes"]["role"] == "prod"


def test_show_an_unknown_system() -> None:
    result = show("ghost", "--demo")
    assert result.exit_code == 2
    assert result.stderr == (
        "error: no system 'ghost' in the config; there are icinga, itop, netbox, wazuh\n"
    )


def test_show_finds_a_machines_file_next_to_the_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # cron or a service runs Oneglass from another folder
    folder = tmp_path / "etc"
    folder.mkdir()
    (folder / "machines.yaml").write_text(
        "machines:\n  - {name: backup-srv-01, ips: [203.0.113.41]}\n", encoding="utf-8"
    )
    config = folder / "oneglass.yaml"
    config.write_text(
        "source: manual\nsystems:\n  manual: {type: manual, options: {file: machines.yaml}}\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    result = show("manual", "--config", str(config))
    assert result.exit_code == 0
    assert "backup-srv-01" in result.stdout
    assert "1 record from manual (manual)." in result.stdout


def test_show_a_system_that_cannot_be_read(write_config: WriteConfig) -> None:
    result = show("wazuh", "--config", str(write_config(BROKEN_TARGET)))
    assert result.exit_code == 2
    assert result.stderr == "error: wazuh could not be read: ConnectionError: connection refused\n"
    assert "Traceback" not in result.stderr


def test_show_with_debug_prints_the_traceback(write_config: WriteConfig) -> None:
    result = show("wazuh", "--config", str(write_config(BROKEN_TARGET)), "--debug")
    assert result.exit_code == 2
    assert "Traceback" in result.stderr


def test_show_only_builds_the_system_it_shows(write_config: WriteConfig) -> None:
    # another system with options its adapter rejects does not get in the way
    text = BROKEN_TARGET.replace("type: test-broken", "type: test-bad-options")
    result = show("icinga", "--config", str(write_config(text)))
    assert result.exit_code == 0
    assert "records from icinga (demo-icinga)" in result.stdout


def test_show_says_when_a_system_returns_nothing(write_config: WriteConfig) -> None:
    result = show("netbox", "--config", str(write_config(EMPTY_SOURCE)))
    assert result.exit_code == 0
    assert "0 records from netbox (test-empty)" in result.stdout
    assert "an account that may not see anything" in result.stdout


def test_show_needs_config_or_demo() -> None:
    assert show("wazuh").exit_code == 2
    assert show("wazuh", "--demo", "--config", "x.yaml").exit_code == 2


BRACKETS = """
source: netbox
systems:
  netbox:
    type: test-records
    options:
      records:
        - {native_id: "vm:1", name: web-01.prod.example.net}
        - {native_id: "vm:2", name: web-01.dev.example.net}
        - {native_id: "vm:3", name: "lab-[old]"}
  wazuh:
    type: test-records
    options: {records: [{native_id: "1", name: WEB-01}]}
rules:
  - {id: agent, require: {system: wazuh}}
"""


def test_the_table_shows_brackets_as_text(write_config: WriteConfig) -> None:
    # Rich reads [WEB-01] as a style tag and drops it, unless it is escaped
    path = str(write_config(BRACKETS))
    result = CliRunner().invoke(app, ["check", "--config", path], env={"COLUMNS": "200"})
    assert "wazuh record(s) [WEB-01] could be this asset or another" in result.stdout
    assert "lab-[old]" in result.stdout


def test_show_shows_brackets_as_text(write_config: WriteConfig) -> None:
    assert "lab-[old]" in show("netbox", "--config", str(write_config(BRACKETS))).stdout
