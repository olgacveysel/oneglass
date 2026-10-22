"""Suggestions for the config: aliases and domain mappings that would tie records to machines.
Only from names, only proposals: a person copies what is right into the config."""

from typing import Any

from typer.testing import CliRunner

from oneglass.adapters.demo import demo_config
from oneglass.cli import app
from oneglass.config import Config, parse_yaml
from oneglass.engine import Report, run
from oneglass.models import Status
from oneglass.suggest import Suggestion, render

WEB = {"native_id": "vm:1", "name": "web-01.example.net", "ips": ["10.0.0.5"]}
DB = {"native_id": "vm:2", "name": "db-01.example.net", "ips": ["10.0.0.6"]}


def config(
    source: list[dict[str, Any]],
    wazuh: list[dict[str, Any]],
    icinga: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> Config:
    systems: dict[str, Any] = {
        "netbox": {"type": "test-records", "options": {"records": source}},
        "wazuh": {"type": "test-records", "options": {"records": wazuh}},
    }
    if icinga is not None:
        systems["icinga"] = {"type": "test-records", "options": {"records": icinga}}
    return Config.model_validate(
        {
            "source": "netbox",
            "systems": systems,
            "rules": [{"id": "agent", "require": {"system": "wazuh"}}],
            **extra,
        }
    )


def pairs(report: Report) -> list[tuple[str, str, str, list[str], str]]:
    return [(s.kind, s.name, s.to, s.systems, s.choice) for s in report.suggestions]


def test_a_machine_under_another_domain_gets_an_alias() -> None:
    report = run(config([WEB, DB], [{"native_id": "1", "name": "web-01.example.local"}]))
    assert pairs(report) == [("alias", "web-01.example.local", "web-01.example.net", ["wazuh"], "")]
    [suggestion] = report.suggestions
    assert suggestion.reason == (
        "same short name as web-01.example.net, which wazuh has no record of"
    )


def test_a_suggestion_names_the_machine_and_the_records() -> None:
    local = [{"native_id": "1", "name": "web-01.example.local"}]
    [alias] = run(config([WEB, DB], local, icinga=local)).suggestions
    assert (alias.machines, alias.records) == (["netbox/vm:1"], ["icinga/1", "wazuh/1"])
    wazuh = [*local, {"native_id": "2", "name": "db-01.example.local"}]
    [domain] = run(config([WEB, DB], wazuh)).suggestions
    assert (domain.machines, domain.records) == (
        ["netbox/vm:1", "netbox/vm:2"],
        ["wazuh/1", "wazuh/2"],
    )


def test_no_alias_when_the_machine_already_has_a_record() -> None:
    # then the other record is a stray, not this machine under another name
    wazuh = [
        {"native_id": "1", "name": "web-01.example.net"},
        {"native_id": "2", "name": "web-01.example.local"},
    ]
    assert run(config([WEB], wazuh)).suggestions == []


def test_no_alias_when_several_machines_have_that_short_name() -> None:
    source = [
        {"native_id": "vm:1", "name": "web-01.prod.example.net"},
        {"native_id": "vm:2", "name": "web-01.dev.example.net"},
    ]
    wazuh = [{"native_id": "1", "name": "web-01.example.local"}]
    assert run(config(source, wazuh)).suggestions == []


def test_nothing_from_a_record_that_shares_no_name() -> None:
    wazuh = [{"native_id": "1", "name": "agent-7.example.local", "ips": ["192.0.2.99"]}]
    assert run(config([WEB], wazuh)).suggestions == []


def test_several_hosts_of_one_domain_get_a_domain_mapping_instead() -> None:
    wazuh = [
        {"native_id": "1", "name": "web-01.example.local"},
        {"native_id": "2", "name": "db-01.example.local"},
    ]
    report = run(config([WEB, DB], wazuh))
    assert pairs(report) == [("domain", "example.local", "example.net", ["wazuh"], "")]
    assert report.suggestions[0].reason == (
        "2 hosts in example.local have the short name of a machine in example.net: db-01, web-01"
    )


def test_one_name_seen_in_two_systems_is_one_suggestion() -> None:
    local = [{"native_id": "1", "name": "web-01.example.local"}]
    report = run(config([WEB, DB], local, icinga=local))
    assert pairs(report) == [
        ("alias", "web-01.example.local", "web-01.example.net", ["icinga", "wazuh"], "")
    ]
    assert report.suggestions[0].reason.endswith("which icinga and wazuh have no record of")


PROD = {"native_id": "vm:1", "name": "web-01.prod.example.net"}
DEV = {"native_id": "vm:2", "name": "web-01.dev.example.net"}
SHORT = {"native_id": "9", "name": "WEB-01"}


def test_a_record_that_could_be_several_machines_gets_alternatives() -> None:
    report = run(config([PROD, DEV], [SHORT]))
    assert pairs(report) == [
        ("alias", "web-01", "web-01.dev.example.net", ["wazuh"], "wazuh/9"),
        ("alias", "web-01", "web-01.prod.example.net", ["wazuh"], "wazuh/9"),
    ]
    assert report.suggestions[0].reason == (
        "wazuh has 'WEB-01', which could be any of these: keep the right one"
    )


def test_alternatives_leave_out_machines_that_have_their_record() -> None:
    wazuh = [SHORT, {"native_id": "1", "name": "web-01.prod.example.net"}]
    assert pairs(run(config([PROD, DEV], wazuh))) == [
        ("alias", "web-01", "web-01.dev.example.net", ["wazuh"], "")
    ]
    # every candidate covered: WEB-01 is a stray, no alias would be right
    covered = [*wazuh, {"native_id": "2", "name": "web-01.dev.example.net"}]
    assert run(config([PROD, DEV], covered)).suggestions == []


def test_no_suggestion_for_conflicting_evidence() -> None:
    # the name says web-01, the IP says db-01: the data is wrong, an alias would hide it
    wazuh = [{"native_id": "1", "name": "web-01.example.net", "ips": ["10.0.0.6"]}]
    report = run(config([WEB, DB], wazuh))
    assert {f.status for f in report.findings} == {Status.AMBIGUOUS}
    assert report.suggestions == []


def test_following_the_suggestions_closes_the_gaps() -> None:
    wazuh = [
        {"native_id": "1", "name": "web-01.example.local"},
        {"native_id": "2", "name": "db-01.example.local"},
    ]
    before = run(config([WEB, DB], wazuh))
    assert {f.status for f in before.findings} == {Status.MISSING}
    block = parse_yaml(render(before.suggestions))
    after = run(config([WEB, DB], wazuh, **block))
    assert {f.status for f in after.findings} == {Status.OK}
    assert after.suggestions == []


def test_the_demo_suggests_the_alias_it_needs() -> None:
    report = run(demo_config())
    assert pairs(report) == [
        ("alias", "vault-01.corp.local", "vault-01.example.net", ["icinga"], "")
    ]
    fixed = demo_config().model_copy(
        update={"aliases": {"vault-01.corp.local": "vault-01.example.net"}}
    )
    findings = {(f.rule_id, f.asset): f.status for f in run(fixed).findings}
    assert findings[("icinga-host-exists", "vault-01.example.net")] is Status.OK
    assert ("orphan", "vault-01.corp.local") not in findings


def test_the_block_is_yaml_to_copy() -> None:
    suggestions = [
        Suggestion(
            kind="domain",
            name="example.local",
            to="example.net",
            systems=["icinga"],
            reason="2 hosts ...",
        ),
        Suggestion(
            kind="alias",
            name="vault-01.corp.local",
            to="vault-01.example.net",
            systems=["icinga"],
            reason="same short name ...",
        ),
        Suggestion(
            kind="alias",
            name="web-01",
            to="web-01.dev.example.net",
            systems=["wazuh"],
            reason="could be any",
            choice="wazuh/9",
        ),
        Suggestion(
            kind="alias",
            name="web-01",
            to="web-01.prod.example.net",
            systems=["wazuh"],
            reason="could be any",
            choice="wazuh/9",
        ),
        Suggestion(kind="alias", name="1.5", to="odd: name", systems=["wazuh"], reason="odd"),
    ]
    text = render(suggestions)
    assert "    # 2 hosts ...\n    example.local: example.net\n" in text
    # alternatives are commented out: keep the right one
    assert "  # web-01: web-01.dev.example.net\n  # web-01: web-01.prod.example.net\n" in text
    data = parse_yaml(text)
    assert data == {
        "matching": {"domains": {"example.local": "example.net"}},
        "aliases": {"vault-01.corp.local": "vault-01.example.net", "1.5": "odd: name"},
    }


def test_render_with_nothing_to_suggest() -> None:
    assert render([]).startswith("# No suggestions")
    assert parse_yaml(render([])) is None


def test_the_suggest_command() -> None:
    result = CliRunner().invoke(app, ["suggest", "--demo"])
    assert result.exit_code == 0
    assert parse_yaml(result.stdout) is not None


def test_the_suggest_command_when_the_run_cannot_complete(write_config: Any) -> None:
    text = "source: nb\nsystems:\n  nb: {type: test-broken}\n"
    result = CliRunner().invoke(app, ["suggest", "--config", str(write_config(text))])
    assert result.exit_code == 2
    assert result.stderr.startswith("error: source 'nb' could not be read")
