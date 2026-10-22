"""Run details: every source machine with the records each system tied to it, the records that
could be it, and the orphans themselves. The web view's machine pages and --format json use them.
"""

import json
from typing import Any

from typer.testing import CliRunner

from oneglass.adapters.demo import demo_config
from oneglass.cli import app
from oneglass.config import Config
from oneglass.engine import Asset, Report, run
from oneglass.models import Status


def config(
    source: list[dict[str, Any]],
    wazuh: list[dict[str, Any]],
    icinga: list[dict[str, Any]] | None = None,
    orphans: list[str] | None = None,
) -> Config:
    """netbox as the source; wazuh with a rule; icinga, when given, without one."""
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
            "orphans": orphans or [],
        }
    )


def asset(report: Report, name: str) -> Asset:
    [found] = [a for a in report.assets if a.record.name == name]
    return found


WEB = {"native_id": "vm:1", "name": "web-01.example.net", "ips": ["10.0.0.5"]}
DB = {"native_id": "vm:2", "name": "db-01.example.net", "ips": ["10.0.0.6"]}


def test_every_source_machine_is_an_asset() -> None:
    report = run(demo_config())
    assert len(report.assets) == report.source_assets == 8
    ids = [a.record.native_id for a in report.assets]
    assert len(set(ids)) == 8
    assert all(native_id.startswith("netbox/") for native_id in ids)
    assert {a.record.attributes["source_system"] for a in report.assets} == {"netbox"}


def test_an_asset_lists_the_records_tied_to_it() -> None:
    agent = {"native_id": "7", "name": "agent-7", "ips": ["10.0.0.5"], "state": "active"}
    host = {"native_id": "web", "name": "web-01.example.net", "state": "up"}
    web = asset(run(config([WEB, DB], [agent], icinga=[host])), "web-01.example.net")
    # every system, also one no rule asks about
    assert [(s.system, s.record.native_id, s.record.state, s.matched_by) for s in web.matched] == [
        ("wazuh", "7", "active", "ip"),
        ("icinga", "web", "up", "fqdn"),
    ]
    assert web.ambiguous == []


def test_an_asset_lists_the_records_that_could_be_it() -> None:
    # the name says web-01, the IP db-01
    confused = {"native_id": "1", "name": "web-01.example.net", "ips": ["10.0.0.6"]}
    report = run(config([WEB, DB], [confused]))
    for name in ("web-01.example.net", "db-01.example.net"):
        found = asset(report, name)
        assert found.matched == []
        [could_be] = found.ambiguous
        assert (could_be.system, could_be.record.native_id, could_be.matched_by) == (
            "wazuh",
            "1",
            None,
        )
        assert could_be.detail == (
            "conflicting evidence: name says web-01.example.net, ip says db-01.example.net"
        )


def test_a_record_that_could_be_several_machines_says_which() -> None:
    source = [
        {"native_id": "vm:1", "name": "web-01.prod.example.net"},
        {"native_id": "vm:2", "name": "web-01.dev.example.net"},
    ]
    report = run(config(source, [{"native_id": "1", "name": "WEB-01"}]))
    details = {a.record.name: [s.detail for s in a.ambiguous] for a in report.assets}
    could_be = "could be web-01.dev.example.net or web-01.prod.example.net"
    assert details == {"web-01.prod.example.net": [could_be], "web-01.dev.example.net": [could_be]}


def test_findings_name_the_asset_by_id() -> None:
    # two machines may share a name (in two sources, say); the id tells them apart
    report = run(demo_config())
    ids = {a.record.name: a.record.native_id for a in report.assets}
    for finding in report.findings:
        if finding.rule_id in ("orphan", "ambiguous", "unavailable"):
            assert finding.asset_id == ""
        else:
            assert finding.asset_id == ids[finding.asset]


def test_orphans_carry_their_records() -> None:
    stray = {"native_id": "9", "name": "old-box", "ips": ["10.0.0.99"], "state": "disconnected"}
    unlisted = {"native_id": "h9", "name": "old-host"}
    report = run(config([WEB], [stray], icinga=[unlisted], orphans=["wazuh"]))
    # only the systems under orphans:, like the orphan findings
    assert [(o.system, o.record.name, o.record.state) for o in report.orphans] == [
        ("wazuh", "old-box", "disconnected")
    ]
    assert [f.asset for f in report.findings if f.status is Status.ORPHAN] == ["old-box"]


def test_a_system_that_cannot_be_read_ties_nothing() -> None:
    cfg = config([WEB], [])
    cfg.systems["wazuh"].type = "test-broken"
    report = run(cfg)
    assert [(a.matched, a.ambiguous) for a in report.assets] == [([], [])]
    assert report.orphans == []


def test_json_has_the_details() -> None:
    result = CliRunner().invoke(app, ["check", "--demo", "--format", "json"])
    data = json.loads(result.stdout)
    assert len(data["assets"]) == 8
    first = data["assets"][0]
    assert first["record"]["native_id"].startswith("netbox/")
    assert {s["system"] for s in first["matched"]} <= {"wazuh", "icinga", "itop"}
    assert all(s["matched_by"] for s in first["matched"])
    assert {o["record"]["name"] for o in data["orphans"]} == {
        "old-build-box",
        "staging-old.example.net",
        "vault-01.corp.local",
    }
    assert {f["asset_id"] for f in data["findings"] if f["status"] == "ok"} <= {
        a["record"]["native_id"] for a in data["assets"]
    }
