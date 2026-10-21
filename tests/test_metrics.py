"""Oneglass's results as Prometheus metrics (the text format node_exporter's textfile collector
reads), and writing them to a file."""

import re
from collections.abc import Callable
from pathlib import Path

from typer.testing import CliRunner, Result

from oneglass.adapters.demo import demo_config
from oneglass.cli import app
from oneglass.engine import run
from oneglass.metrics import exposition, failed_run, label_value
from oneglass.models import Finding, Status

WriteConfig = Callable[[str], Path]
# one sample: name{label="value",...} number
SAMPLE = re.compile(r'^[a-z_]+(\{([a-z_]+="([^"\\\n]|\\["\\n])*",?)+\})? [0-9.e+-]+$')


def demo_metrics() -> str:
    config = demo_config()
    return exposition(run(config), config, finished=1792555200.5, duration=2.25)


def check(*args: str) -> Result:
    return CliRunner().invoke(app, ["check", *args])


def test_every_line_is_valid_text_format() -> None:
    text = demo_metrics()
    assert text.endswith("\n")
    for line in text.splitlines():
        assert line.startswith(("# HELP ", "# TYPE ")) or SAMPLE.match(line), line


def test_each_metric_is_described_once() -> None:
    text = demo_metrics()
    names = [line.split()[2] for line in text.splitlines() if line.startswith("# TYPE ")]
    assert len(names) == len(set(names))
    assert set(names) == {
        "oneglass_run_complete",
        "oneglass_last_run_timestamp_seconds",
        "oneglass_check_duration_seconds",
        "oneglass_source_machines",
        "oneglass_system_up",
        "oneglass_checks",
        "oneglass_ok",
        "oneglass_gaps",
        "oneglass_gap",
    }


def test_the_demo_as_metrics() -> None:
    lines = set(demo_metrics().splitlines())
    expected = {
        "oneglass_run_complete 1",
        "oneglass_last_run_timestamp_seconds 1792555200.5",
        "oneglass_check_duration_seconds 2.25",
        'oneglass_source_machines{source="netbox"} 8',
        'oneglass_system_up{system="netbox"} 1',
        'oneglass_system_up{system="wazuh"} 1',
        'oneglass_checks{rule="wazuh-agent-active",system="wazuh"} 7',
        'oneglass_ok{rule="wazuh-agent-active",system="wazuh"} 5',
        'oneglass_gaps{rule="wazuh-agent-active",system="wazuh",status="missing",'
        'severity="error"} 1',
        'oneglass_gaps{rule="orphan",system="wazuh",status="orphan",severity="warning"} 1',
        'oneglass_gap{rule="wazuh-agent-active",system="wazuh",asset="app-02.example.net",'
        'status="missing",severity="error"} 1',
        'oneglass_gap{rule="orphan",system="wazuh",asset="old-build-box",status="orphan",'
        'severity="warning"} 1',
    }
    assert expected <= lines


def test_a_rule_without_gaps_still_has_its_checks() -> None:
    lines = set(demo_metrics().splitlines())
    # every production machine is in iTop except db-02: 6 of 7 ok, so graphs never run dry
    assert 'oneglass_checks{rule="itop-ci-exists",system="itop"} 7' in lines
    assert 'oneglass_ok{rule="itop-ci-exists",system="itop"} 6' in lines


def test_label_values_are_escaped() -> None:
    assert label_value('a "quoted" \\ name\nnext') == 'a \\"quoted\\" \\\\ name\\nnext'


def test_an_odd_asset_name_stays_valid() -> None:
    config = demo_config()
    report = run(config)
    odd = Finding(rule_id="orphan", status=Status.ORPHAN, system="wazuh", asset='lab "b"\\x')
    report.findings.append(odd)
    text = exposition(report, config, finished=1.0, duration=0.5)
    for line in text.splitlines():
        assert line.startswith("#") or SAMPLE.match(line), line


def test_a_failed_run_says_so() -> None:
    assert failed_run(finished=1792555200.5) == (
        "# HELP oneglass_run_complete 1 if every system could be read, 0 if not.\n"
        "# TYPE oneglass_run_complete gauge\n"
        "oneglass_run_complete 0\n"
        "# HELP oneglass_last_run_timestamp_seconds When the run ended, in seconds since 1970.\n"
        "# TYPE oneglass_last_run_timestamp_seconds gauge\n"
        "oneglass_last_run_timestamp_seconds 1792555200.5\n"
    )


# --- the CLI ---------------------------------------------------------------------------------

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


def test_cli_prometheus_format_keeps_the_exit_code() -> None:
    result = check("--demo", "--format", "prometheus")
    assert result.exit_code == 1  # gaps, as with every other format
    assert "oneglass_run_complete 1" in result.stdout
    assert re.search(r"^oneglass_check_duration_seconds \d+(\.\d+)?$", result.stdout, re.M)


def test_cli_an_unreadable_system_is_down(write_config: WriteConfig) -> None:
    result = check("--config", str(write_config(BROKEN_TARGET)), "--format", "prometheus")
    assert result.exit_code == 2
    assert "oneglass_run_complete 0" in result.stdout
    assert 'oneglass_system_up{system="wazuh"} 0' in result.stdout
    assert 'oneglass_system_up{system="icinga"} 1' in result.stdout


def test_cli_a_run_that_stops_still_writes_metrics(
    write_config: WriteConfig, tmp_path: Path
) -> None:
    # otherwise the old file stays, and Prometheus keeps showing old results as current
    target = tmp_path / "oneglass.prom"
    target.write_text("oneglass_run_complete 1\n", encoding="utf-8")
    config = str(write_config(BROKEN_SOURCE))
    result = check("--config", config, "--format", "prometheus", "--output", str(target))
    assert result.exit_code == 2
    assert "oneglass_run_complete 0" in target.read_text(encoding="utf-8")
    assert result.stderr.startswith("error: source 'netbox' could not be read")


def test_cli_output_replaces_the_file_in_one_step(tmp_path: Path) -> None:
    target = tmp_path / "oneglass.prom"
    target.write_text("old\n", encoding="utf-8")
    result = check("--demo", "--format", "prometheus", "--output", str(target))
    assert result.exit_code == 1
    assert result.stdout == ""
    assert target.read_text(encoding="utf-8").startswith("# HELP oneglass_run_complete")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["oneglass.prom"]  # no leftovers


def test_cli_output_works_for_json_too(tmp_path: Path) -> None:
    target = tmp_path / "report.json"
    check("--demo", "--format", "json", "--output", str(target))
    assert '"assets_checked": 7' in target.read_text(encoding="utf-8")


def test_cli_output_is_not_for_tables(tmp_path: Path) -> None:
    result = check("--demo", "--output", str(tmp_path / "x.txt"))
    assert result.exit_code == 2
    assert result.stderr == "error: --output needs --format json or prometheus\n"


def test_cli_a_file_that_cannot_be_written(tmp_path: Path) -> None:
    target = tmp_path / "no-such-folder" / "oneglass.prom"
    result = check("--demo", "--format", "prometheus", "--output", str(target))
    assert result.exit_code == 2
    assert result.stderr.startswith(f"error: cannot write {target}: ")
