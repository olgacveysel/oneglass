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


def named(name: str, **attributes: AttrValue) -> Record:
    return Record(system="nb", native_id="vm:1", name=name, attributes=attributes)


def test_name_matches_the_machines_own_name() -> None:
    # database servers are the ones whose name starts with db
    databases = rule({"name": "db*"})
    assert applies(databases, named("db-01"))
    assert applies(databases, named("DB-02.example.net"))
    assert not applies(databases, named("web-db-01"))


def test_name_is_always_the_machines_name() -> None:
    # an adapter attribute that happens to be called name does not change what name means
    odd = Record(system="nb", native_id="vm:1", name="db-01", attributes={"name": "web-01"})
    assert applies(rule({"name": "db*"}), odd)


def test_wildcards_work_for_every_attribute() -> None:
    assert applies(rule({"tags": "prod-*"}), asset(tags=["backup", "prod-eu"]))
    assert applies(rule({"location": "fsn?"}), asset(location="FSN1"))
    assert not applies(rule({"location": "fsn?"}), asset(location="fsn10"))


def test_without_a_wildcard_the_match_stays_exact() -> None:
    assert not applies(rule({"role": "prod"}), asset(role="prod-eu"))
    # brackets are plain text, not a character class
    assert applies(rule({"rack": "[a]"}), asset(rack="[a]"))
    assert not applies(rule({"rack": "[a]"}), asset(rack="a"))


def test_running_vms_only(write_config: WriteConfig) -> None:
    text = """
source: nb
systems:
  nb: {type: demo-source}
  icinga: {type: demo-icinga}
rules:
  - {id: mysql-exporter, applies_to: {running: true, name: "db*"}, require: {system: icinga}}
"""
    [loaded] = load_config(write_config(text)).rules
    assert applies(loaded, named("db-01", running=True))
    assert not applies(loaded, named("db-02", running=False))
    assert not applies(loaded, named("web-01", running=True))
