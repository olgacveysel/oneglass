"""Config loading and validation: mistakes must be errors, never a silent "all clear"."""

from collections.abc import Callable
from pathlib import Path

import pytest

from oneglass.config import ConfigError, load_config
from oneglass.engine import run

WriteConfig = Callable[[str], Path]

BASE = """
source: netbox
systems:
  netbox: {type: demo-source}
  icinga: {type: demo-icinga}
"""


@pytest.mark.parametrize(
    ("text", "key"),
    [
        (BASE + "rule:\n  - {id: r, require: {system: icinga}}\n", "rule"),
        (BASE + "orphan: [icinga]\n", "orphan"),
        ("source: netbox\nsystems:\n  netbox: {type: demo-source, option: {}}\n", "option"),
        (
            BASE + "rules:\n  - {id: r, apply_to: {role: prod}, require: {system: icinga}}\n",
            "apply_to",
        ),
        (BASE + "rules:\n  - {id: r, require: {system: icinga, states: [present]}}\n", "states"),
    ],
    ids=["top level", "top level list", "system", "rule", "requirement"],
)
def test_unknown_keys_are_rejected(write_config: WriteConfig, text: str, key: str) -> None:
    with pytest.raises(ConfigError, match=rf"\b{key}\b"):
        load_config(write_config(text))


def test_duplicate_rule_ids_are_rejected(write_config: WriteConfig) -> None:
    text = (
        BASE
        + "rules:\n  - {id: r, require: {system: icinga}}\n  - {id: r, require: {system: icinga}}\n"
    )
    with pytest.raises(ConfigError, match="rule id 'r' is used more than once"):
        load_config(write_config(text))


@pytest.mark.parametrize("rule_id", ["orphan", "unavailable"])
def test_rule_ids_used_by_the_engine_are_reserved(write_config: WriteConfig, rule_id: str) -> None:
    text = BASE + f"rules:\n  - {{id: {rule_id}, require: {{system: icinga}}}}\n"
    with pytest.raises(ConfigError, match=f"rule id '{rule_id}' is reserved"):
        load_config(write_config(text))


def test_two_systems_of_the_same_type_are_allowed(write_config: WriteConfig) -> None:
    text = """
source: netbox
systems:
  netbox: {type: demo-source}
  icinga-a: {type: demo-icinga}
  icinga-b: {type: demo-icinga}
rules:
  - {id: a, applies_to: {role: prod}, require: {system: icinga-a}}
  - {id: b, applies_to: {role: prod}, require: {system: icinga-b}}
"""
    report = run(load_config(write_config(text)))
    assert {(f.rule_id, f.asset) for f in report.gaps} == {
        ("a", "vault-01.example.net"),
        ("b", "vault-01.example.net"),
    }
