import json
import logging
import re
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from oneglass.adapters import REGISTRY
from oneglass.adapters.demo import demo_config
from oneglass.cli import app
from oneglass.config import Config, ConfigError, load_config
from oneglass.engine import Report, RunError, run, why_empty
from oneglass.models import Severity, Status

EXAMPLE = Path(__file__).parent.parent / "oneglass.example.yaml"


def gaps(report: Report) -> set[tuple[str, str, str]]:
    return {(f.rule_id, f.asset, f.status.value) for f in report.gaps}


def test_demo_finds_exactly_the_planted_gaps() -> None:
    report = run(demo_config())
    assert gaps(report) == {
        ("wazuh-agent-active", "app-02.example.net", "missing"),
        ("wazuh-agent-active", "db-02.example.net", "unhealthy"),
        ("icinga-host-exists", "vault-01.example.net", "missing"),
        ("icinga-host-exists", "db-01.example.net", "ambiguous"),
        ("itop-ci-exists", "db-02.example.net", "missing"),
        ("orphan", "old-build-box", "orphan"),
        ("orphan", "staging-old.example.net", "orphan"),
        # vault-01 under its old name: oneglass suggest proposes the alias
        ("orphan", "vault-01.corp.local", "orphan"),
    }


def test_demo_counts() -> None:
    report = run(demo_config())
    # 7 production machines x 3 rules; test-01 is not production so no rule applies to it
    assert report.source_assets == 8
    assert report.assets_checked == 7
    assert report.checks == 21
    ok = [f for f in report.findings if f.status is Status.OK]
    assert len(ok) == 16


def test_orphans_are_warnings_and_other_gaps_are_errors() -> None:
    report = run(demo_config())
    assert {(f.status, f.severity) for f in report.findings} == {
        (Status.OK, None),
        (Status.MISSING, Severity.ERROR),
        (Status.UNHEALTHY, Severity.ERROR),
        (Status.AMBIGUOUS, Severity.ERROR),
        (Status.ORPHAN, Severity.WARNING),
    }
    assert len(report.failing(Severity.ERROR)) == 5
    assert len(report.failing(Severity.WARNING)) == 8


def test_example_yaml_behaves_like_demo() -> None:
    assert gaps(run(load_config(EXAMPLE))) == gaps(run(demo_config()))


def test_rule_with_unknown_system_is_rejected() -> None:
    with pytest.raises(ValueError, match="not a defined system"):
        Config.model_validate(
            {
                "source": "nb",
                "systems": {"nb": {"type": "demo-source"}},
                "rules": [{"id": "r", "require": {"system": "ghost"}}],
            }
        )


def test_unknown_adapter_type_is_a_clear_error() -> None:
    cfg = Config.model_validate({"source": "nb", "systems": {"nb": {"type": "nope"}}, "rules": []})
    with pytest.raises(ConfigError, match="unknown type 'nope'"):
        run(cfg)


def test_unavailable_system_is_one_finding_and_the_rest_still_runs() -> None:
    cfg = Config.model_validate(
        {
            "source": "netbox",
            "systems": {
                "netbox": {"type": "demo-source"},
                "wazuh": {"type": "test-broken"},
                "icinga": {"type": "demo-icinga"},
            },
            "rules": [
                {
                    "id": "wazuh-agent",
                    "applies_to": {"role": "prod"},
                    "require": {"system": "wazuh"},
                },
                {
                    "id": "icinga-host",
                    "applies_to": {"role": "prod"},
                    "require": {"system": "icinga"},
                },
            ],
            "orphans": ["wazuh", "icinga"],
        }
    )
    report = run(cfg)
    assert not report.complete
    # wazuh's rule and orphan check are skipped, not turned into "missing" for every machine
    assert gaps(report) == {
        ("unavailable", "", "unavailable"),
        ("icinga-host", "vault-01.example.net", "missing"),
        ("icinga-host", "db-01.example.net", "ambiguous"),
        ("orphan", "staging-old.example.net", "orphan"),
        ("orphan", "vault-01.corp.local", "orphan"),
    }
    [down] = [f for f in report.findings if f.status is Status.UNAVAILABLE]
    assert down.system == "wazuh"
    assert down.severity is Severity.ERROR
    assert down.detail == (
        "could not read wazuh: ConnectionError: connection refused; skipped rules: wazuh-agent"
    )


def test_source_failure_stops_the_run() -> None:
    cfg = Config.model_validate(
        {"source": "netbox", "systems": {"netbox": {"type": "test-broken"}}}
    )
    with pytest.raises(RunError, match="^source 'netbox' could not be read: ConnectionError: "):
        run(cfg)


def duplicate_source(copies: int) -> Config:
    return Config.model_validate(
        {
            "source": "netbox",
            "systems": {
                "netbox": {"type": "test-duplicate-ids", "options": {"copies": copies}},
                "icinga": {"type": "demo-icinga"},
            },
            "rules": [{"id": "icinga-host", "require": {"system": "icinga"}}],
        }
    )


def test_duplicate_source_ids_stop_the_run() -> None:
    # two machines under one id would let one machine's agent cover for the other
    with pytest.raises(RunError, match=r"^source 'netbox' returned duplicate ids: 5\. "):
        run(duplicate_source(copies=1))


def test_duplicate_source_ids_message_stays_short() -> None:
    with pytest.raises(RunError, match=r"duplicate ids: 10, 11, 12, 13, 14 and 5 more\. "):
        run(duplicate_source(copies=10))


def test_demo_source_ids_are_namespaced_by_kind() -> None:
    netbox = demo_config().systems["netbox"]
    records = REGISTRY[netbox.type]("netbox", netbox.options).fetch()
    assert all(re.fullmatch(r"vm:\d+", r.native_id) for r in records)


def records_config(
    source: list[dict[str, Any]],
    target: list[dict[str, Any]],
    matching: dict[str, Any] | None = None,
    applies_to: dict[str, Any] | None = None,
    state: list[str] | None = None,
) -> Config:
    """A config whose source and wazuh return the given records, with one rule for wazuh."""
    require: dict[str, Any] = (
        {"system": "wazuh"} if state is None else {"system": "wazuh", "state": state}
    )
    return Config.model_validate(
        {
            "source": "netbox",
            "systems": {
                "netbox": {"type": "test-records", "options": {"records": source}},
                "wazuh": {"type": "test-records", "options": {"records": target}},
            },
            "rules": [{"id": "agent", "applies_to": applies_to or {}, "require": require}],
            "matching": matching or {},
        }
    )


RUNNING_SOURCE = [{"native_id": "server:1", "name": "web-01.example.net"}]
RUNNING_TARGET = [{"native_id": "1", "name": "web-01.example.net", "state": "running"}]


def test_a_rule_without_state_accepts_a_record_in_any_state() -> None:
    # "present" means "exists": a Hetzner server reports running, an Icinga host up
    [finding] = run(records_config(RUNNING_SOURCE, RUNNING_TARGET)).findings
    assert finding.status is Status.OK


def test_present_accepts_any_state_even_when_written_out() -> None:
    config = records_config(RUNNING_SOURCE, RUNNING_TARGET, state=["present"])
    [finding] = run(config).findings
    assert finding.status is Status.OK


def test_states_compare_without_case() -> None:
    # written as a system's UI shows it; adapters report states as their APIs do
    [finding] = run(records_config(RUNNING_SOURCE, RUNNING_TARGET, state=["Running"])).findings
    assert finding.status is Status.OK
    [present] = run(records_config(RUNNING_SOURCE, RUNNING_TARGET, state=["Present"])).findings
    assert present.status is Status.OK


def test_a_named_state_is_still_required() -> None:
    [finding] = run(records_config(RUNNING_SOURCE, RUNNING_TARGET, state=["off"])).findings
    assert finding.status is Status.UNHEALTHY


def test_ignore_ips_from_the_config_reaches_matching() -> None:
    source = [
        {"native_id": "vm:1", "name": "a.example.net", "ips": ["10.99.0.1"]},
        {"native_id": "vm:2", "name": "b.example.net", "ips": ["10.0.0.2"]},
    ]
    target = [{"native_id": "1", "name": "agent", "ips": ["10.99.0.1", "10.0.0.2"]}]
    assert {f.status for f in run(records_config(source, target)).findings} == {Status.AMBIGUOUS}
    tuned = run(records_config(source, target, matching={"ignore_ips": ["10.99.0.0/16"]}))
    assert {(f.asset, f.status) for f in tuned.findings} == {
        ("a.example.net", Status.MISSING),
        ("b.example.net", Status.OK),
    }


def test_domains_from_the_config_reach_matching() -> None:
    source = [{"native_id": "vm:1", "name": "web-01.example.net"}]
    target = [{"native_id": "1", "name": "web-01.example.local"}]
    [missing] = run(records_config(source, target)).findings
    assert missing.status is Status.MISSING
    mapped = records_config(source, target, matching={"domains": {"example.local": "example.net"}})
    [found] = run(mapped).findings
    assert (found.status, found.matched_by) == (Status.OK, "fqdn")


def test_conflicting_evidence_is_reported_as_ambiguous() -> None:
    source = [
        {"native_id": "vm:1", "name": "web-01.example.net", "ips": ["10.0.0.5"]},
        {"native_id": "vm:2", "name": "db-01.example.net", "ips": ["10.0.0.6"]},
    ]
    target = [{"native_id": "1", "name": "web-01.example.net", "ips": ["10.0.0.6"]}]
    report = run(records_config(source, target))
    assert {(f.asset, f.status) for f in report.findings} == {
        ("web-01.example.net", Status.AMBIGUOUS),
        ("db-01.example.net", Status.AMBIGUOUS),
    }
    assert report.findings[0].detail == (
        "wazuh record 'web-01.example.net': conflicting evidence: name says web-01.example.net, "
        "ip says db-01.example.net; fix the data in one of the systems"
    )


def test_findings_say_how_the_record_was_matched() -> None:
    report = run(demo_config())
    matched_by = {(f.system, f.matched_by) for f in report.findings if f.status is Status.OK}
    assert matched_by == {("wazuh", "ip"), ("icinga", "fqdn"), ("itop", "fqdn")}
    assert all(f.matched_by is None for f in report.gaps if f.status is not Status.UNHEALTHY)
    [unhealthy] = [f for f in report.findings if f.status is Status.UNHEALTHY]
    assert unhealthy.matched_by == "ip"


SHORT_ONLY_SOURCE = [{"native_id": "vm:1", "name": "web-01.example.net"}]
SHORT_ONLY_TARGET = [{"native_id": "1", "name": "WEB-01"}]


def test_short_name_matches_are_marked() -> None:
    [finding] = run(records_config(SHORT_ONLY_SOURCE, SHORT_ONLY_TARGET)).findings
    assert (finding.status, finding.matched_by) == (Status.OK, "short")


def test_short_names_off_from_the_config_reaches_matching() -> None:
    config = records_config(SHORT_ONLY_SOURCE, SHORT_ONLY_TARGET, matching={"short_names": "off"})
    [finding] = run(config).findings
    assert finding.status is Status.MISSING


def test_ambiguous_records_are_reported_even_when_no_rule_needs_them() -> None:
    source = [
        {"native_id": "vm:1", "name": "web-01.prod.example.net", "attributes": {"role": "test"}},
        {"native_id": "vm:2", "name": "web-01.dev.example.net", "attributes": {"role": "test"}},
        {"native_id": "vm:3", "name": "db-01.example.net", "attributes": {"role": "prod"}},
    ]
    target = [{"native_id": "1", "name": "WEB-01"}, {"native_id": "2", "name": "db-01.example.net"}]
    report = run(records_config(source, target, applies_to={"role": "prod"}))
    [finding] = report.gaps
    assert (finding.rule_id, finding.asset, finding.status) == (
        "ambiguous",
        "WEB-01",
        Status.AMBIGUOUS,
    )
    assert finding.detail == (
        "could be web-01.dev.example.net or web-01.prod.example.net; add an alias"
    )
    # nothing a rule checks depends on it, so like an orphan it is a warning
    assert finding.severity is Severity.WARNING
    assert report.failing(Severity.ERROR) == []


def test_a_stray_duplicate_is_reported_even_when_every_machine_is_covered() -> None:
    source = [
        {"native_id": "vm:1", "name": "web-01.prod.example.net"},
        {"native_id": "vm:2", "name": "web-01.dev.example.net"},
    ]
    target = [
        {"native_id": "1", "name": "web-01.prod.example.net"},
        {"native_id": "2", "name": "web-01.dev.example.net"},
        {"native_id": "3", "name": "WEB-01"},  # an old agent nobody removed
    ]
    report = run(records_config(source, target))
    assert {(f.rule_id, f.asset, f.status) for f in report.findings} == {
        ("agent", "web-01.prod.example.net", Status.OK),
        ("agent", "web-01.dev.example.net", Status.OK),
        ("ambiguous", "WEB-01", Status.AMBIGUOUS),
    }


def two_sources(
    hcloud: list[dict[str, Any]],
    robot: list[dict[str, Any]],
    icinga: list[dict[str, Any]],
    applies_to: dict[str, Any] | None = None,
) -> Config:
    """Hetzner Cloud and Robot together as the source, Icinga to check against."""
    return Config.model_validate(
        {
            "source": ["hcloud", "robot"],
            "systems": {
                "hcloud": {"type": "test-records", "options": {"records": hcloud}},
                "robot": {"type": "test-records", "options": {"records": robot}},
                "icinga": {"type": "test-records", "options": {"records": icinga}},
            },
            "rules": [
                {"id": "monitored", "applies_to": applies_to or {}, "require": {"system": "icinga"}}
            ],
        }
    )


CLOUD = [{"native_id": "server:1", "name": "web-01.example.net", "ips": ["203.0.113.11"]}]
ROBOT = [{"native_id": "server:1", "name": "db-01.example.net", "ips": ["203.0.113.21"]}]
ICINGA = [
    {"native_id": "host:web-01", "name": "web-01.example.net"},
    {"native_id": "host:db-01", "name": "db-01.example.net"},
]


def test_several_sources_form_one_list_of_machines() -> None:
    # the same id (server:1) in two sources is two machines, not a duplicate
    report = run(two_sources(CLOUD, ROBOT, ICINGA))
    assert {(f.asset, f.status) for f in report.findings} == {
        ("web-01.example.net", Status.OK),
        ("db-01.example.net", Status.OK),
    }
    assert report.sources == {"hcloud": 1, "robot": 1}
    assert report.source_assets == 2


def test_source_machines_say_which_source_they_came_from() -> None:
    config = two_sources(CLOUD, ROBOT, ICINGA, applies_to={"source_system": "robot"})
    assert [f.asset for f in run(config).findings] == ["db-01.example.net"]


def test_a_failing_source_stops_the_run_even_when_others_work() -> None:
    config = two_sources(CLOUD, ROBOT, ICINGA)
    config.systems["robot"].type = "test-broken"
    # carrying on would hide every gap of robot's machines
    with pytest.raises(RunError, match="^source 'robot' could not be read: "):
        run(config)


def test_the_same_machine_in_two_sources_is_a_warning(caplog: pytest.LogCaptureFixture) -> None:
    twice = [{"native_id": "server:9", "name": "xcp-host-01", "ips": ["203.0.113.11"]}]
    with caplog.at_level(logging.WARNING, logger="oneglass"):
        run(two_sources(CLOUD, twice, ICINGA))
    assert (
        "the same machine in two sources? hcloud 'web-01.example.net' and robot 'xcp-host-01' "
        "share ip 203.0.113.11; list it in one source only, or every system is ambiguous about it"
    ) in caplog.text


def test_machines_that_share_a_value_within_one_source_are_not_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # a VIP on two nodes of one platform is normal (and ignored for matching)
    vip = [
        {"native_id": "server:1", "name": "lb-01", "ips": ["203.0.113.100"]},
        {"native_id": "server:2", "name": "lb-02", "ips": ["203.0.113.100"]},
    ]
    with caplog.at_level(logging.WARNING, logger="oneglass"):
        run(two_sources(vip, ROBOT, ICINGA))
    assert "two sources" not in caplog.text


def test_why_empty_names_every_source() -> None:
    config = two_sources([], [], ICINGA)
    assert why_empty(config, run(config)) == "sources hcloud, robot returned no machines"


def test_cli_demo_exits_1_when_gaps_exist() -> None:
    result = CliRunner().invoke(app, ["check", "--demo"])
    assert result.exit_code == 1
    assert "8 gaps" in result.output


def test_cli_json_is_valid() -> None:
    result = CliRunner().invoke(app, ["check", "--demo", "--format", "json"])
    assert result.exit_code == 1
    data = json.loads(result.output)
    assert data["checks"] == 21


def test_cli_needs_config_or_demo() -> None:
    result = CliRunner().invoke(app, ["check"])
    assert result.exit_code == 2
