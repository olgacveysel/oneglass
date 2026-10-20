"""Which source assets a rule applies to."""

from collections.abc import Callable
from pathlib import Path

from oneglass.config import load_config
from oneglass.models import AttrValue, Record
from oneglass.rules import Rule, applies

WriteConfig = Callable[[str], Path]


def asset(**attributes: AttrValue) -> Record:
    return Record(system="nb", native_id="vm:1", name="web-01", attributes=attributes)


def rule(applies_to: dict[str, object]) -> Rule:
    return Rule.model_validate({"id": "r", "applies_to": applies_to, "require": {"system": "x"}})


def test_applies_to_values_compare_case_insensitively() -> None:
    prod = rule({"role": "Prod"})
    assert applies(prod, asset(role="prod"))
    assert applies(prod, asset(role=["db", "PROD"]))
    assert not applies(prod, asset(role="test"))


def test_booleans_match_whether_true_or_text() -> None:
    # a NetBox boolean custom field arrives as True; a text field holds "true"
    monitored = rule({"monitored": True})
    assert applies(monitored, asset(monitored=True))
    assert applies(monitored, asset(monitored="true"))
    assert not applies(monitored, asset(monitored=False))


def test_yaml_yes_and_no_stay_text_in_applies_to(write_config: WriteConfig) -> None:
    text = """
source: nb
systems:
  nb: {type: demo-source}
  icinga: {type: demo-icinga}
rules:
  - {id: r, applies_to: {country: NO, backup: yes}, require: {system: icinga}}
"""
    [loaded] = load_config(write_config(text)).rules
    assert loaded.applies_to == {"country": ["NO"], "backup": ["yes"]}
    assert applies(loaded, asset(country="no", backup="Yes"))
