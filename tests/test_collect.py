"""oneglass collect: one Markdown file about a run, with known secrets masked, that never fails
the run itself."""

import logging
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from oneglass.adapters import REGISTRY, Adapter, AdapterError
from oneglass.cli import app
from oneglass.collect import collect, mask
from oneglass.models import Record

ROOT = Path(__file__).parent.parent
SECRET = "s3cret-token-value-42"
PASSWORD = "file-password-77"
log = logging.getLogger("oneglass.adapters.test")


class Leaky(Adapter):
    """An adapter that, against every rule, says its secret in a warning and in its error."""

    def fetch(self) -> list[Record]:
        log.warning("leaky: tried %s", SECRET)
        raise AdapterError(self.name, f"refused {SECRET} and {PASSWORD}")


@pytest.fixture(autouse=True)
def leaky(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(REGISTRY, "test-leaky", Leaky)
    monkeypatch.setenv("LEAKY_TOKEN", SECRET)


def config_with_secrets(write_config: Callable[[str], Path], tmp_path: Path) -> Path:
    (tmp_path / "password").write_text(PASSWORD + "\n", encoding="utf-8")
    return write_config(
        """
source: platform
systems:
  platform:
    type: test-records
    options:
      records:
        - {native_id: "1", name: web-01.example.net, ips: [192.0.2.11]}
        - {native_id: "2", name: db-01.example.net}
  monitoring:
    type: test-records
    options: {records: [{native_id: a, name: web-01.example.net}, {native_id: b, name: old-01}]}
  leaky:
    type: test-leaky
    options: {url: "https://leaky.example.net", token_env: LEAKY_TOKEN, password_file: password}
rules:
  - {id: monitored, require: {system: monitoring}}
  - {id: in-leaky, skip: [db-*], require: {system: leaky, state: up}}
orphans: [monitoring]
"""
    )


def test_the_report_has_every_part(write_config: Callable[[str], Path], tmp_path: Path) -> None:
    text = collect(config_with_secrets(write_config, tmp_path))
    for heading in (
        "# Oneglass report",
        "## Config",
        "## Doctor",
        "## Check",
        "### Per rule",
        "### Gaps",
        "### Orphans",
        "### Suggestions",
        "## Warnings",
    ):
        assert f"\n{heading}\n" in f"\n{text}", heading
    assert (
        "| monitored | missing | error | monitoring | db-01.example.net | no record in monitoring"
        in text
    )
    assert "| monitoring | old-01 |" in text  # an orphan, in its own section only
    assert "| orphan |" not in text
    assert "`in-leaky`: requires leaky in state up skipping db-*" in text
    assert "| leaky | test-leaky | checked | error |" in text  # doctor's row
    assert "Could not be read: leaky:" in text


def test_secrets_are_masked_wherever_they_show_up(
    write_config: Callable[[str], Path], tmp_path: Path
) -> None:
    text = collect(config_with_secrets(write_config, tmp_path))
    assert SECRET not in text
    assert PASSWORD not in text
    assert "refused *** and ***" in text
    assert "warning: leaky: tried ***" in text


def test_where_secrets_are_kept_is_left_out(
    write_config: Callable[[str], Path], tmp_path: Path
) -> None:
    text = collect(config_with_secrets(write_config, tmp_path))
    assert "| leaky | test-leaky | checked | url: https://leaky.example.net |" in text
    assert "LEAKY_TOKEN" not in text
    assert "password_file" not in text


def test_a_config_that_cannot_be_loaded_still_gives_a_report(
    write_config: Callable[[str], Path],
) -> None:
    text = collect(write_config("source: nowhere\nsystems: {}\n"))
    assert "The config could not be loaded:" in text
    assert "## Warnings" in text


def test_the_command_writes_the_file_and_exits_0(
    write_config: Callable[[str], Path], tmp_path: Path
) -> None:
    output = tmp_path / "report.md"
    result = CliRunner().invoke(
        app,
        [
            "collect",
            "--config",
            str(config_with_secrets(write_config, tmp_path)),
            "-o",
            str(output),
        ],
    )
    assert result.exit_code == 0, result.output
    assert output.read_text(encoding="utf-8").startswith("# Oneglass report")
    assert "Read it before sending it" in result.output


def test_the_example_config_works() -> None:
    text = collect(ROOT / "oneglass.example.yaml")
    assert "| wazuh-agent-active |" in text
    assert "### Suggestions" in text


def test_mask_leaves_short_values_and_masks_the_longest_first() -> None:
    assert mask("a abc abcdef", ["abc", "abcdef"]) == "a abc ***"
    assert mask("token abcd and abcdefgh", ["abcd", "abcdefgh"]) == "token *** and ***"
