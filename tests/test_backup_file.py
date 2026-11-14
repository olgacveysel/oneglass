"""The backup file: JSON or YAML that a backup tool writes, read strictly, and the freshness of
each machine's last good backup."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters import backup_file as module
from oneglass.adapters.backup_file import BackupFile
from oneglass.config import Config
from oneglass.engine import run
from oneglass.models import Record, Status
from oneglass.rules import Rule, applies

ROOT = Path(__file__).parent.parent
NOW = datetime(2026, 11, 14, 8, 0, tzinfo=UTC)
CONTENT: dict[str, Any] = {
    "written": "2026-11-14T03:10:00Z",
    "machines": [
        {"name": "web-01.example.net", "last_success": "2026-11-14T02:40:00Z"},
        {
            "name": "db-01.example.net",
            "last_success": "2026-11-12T03:41:00+01:00",
            "ips": ["192.0.2.21"],
            "attributes": {"job": "db-nightly"},
        },
        {"name": "app-02.example.net", "last_success": None},
        {"name": "old-01.example.net", "last_success": 1762992000},  # seconds: 2025-11-13
    ],
}


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(module, "now", lambda: NOW)


def write(tmp_path: Path, content: Any, name: str = "backups.json") -> Path:
    path = tmp_path / name
    if name.endswith(".json"):
        path.write_text(json.dumps(content), encoding="utf-8")
    else:
        path.write_text(yaml.safe_dump(content), encoding="utf-8")
    return path


def fetch(path: Path, **options: Any) -> dict[str, Record]:
    adapter = BackupFile("backups", {"file": path, **options})
    return {record.name: record for record in adapter.fetch()}


def error(path: Path, **options: Any) -> str:
    with pytest.raises(AdapterError) as info:
        fetch(path, **options)
    return info.value.reason


def test_is_registered() -> None:
    assert REGISTRY["backup-file"] is BackupFile


@pytest.mark.parametrize("name", ["backups.json", "backups.yaml"])
def test_json_and_yaml_say_the_same(name: str, tmp_path: Path) -> None:
    found = fetch(write(tmp_path, CONTENT, name))
    assert {n: r.state for n, r in found.items()} == {
        "web-01.example.net": "fresh",
        "db-01.example.net": "stale",
        "app-02.example.net": "never",
        "old-01.example.net": "stale",
    }
    db = found["db-01.example.net"]
    assert db.native_id == "backup:db-01.example.net"
    assert db.ips == ["192.0.2.21"]
    assert db.attributes == {
        "job": "db-nightly",
        "last_success": "2026-11-12T02:41:00+00:00",  # in UTC
        "age_hours": 53,
        "note": "last good backup 2 days 5 h ago",
    }
    assert found["web-01.example.net"].attributes["note"] == "last good backup 5 h ago"
    assert found["app-02.example.net"].attributes == {"note": "no good backup yet"}


def test_yaml_written_by_hand_reads_too(tmp_path: Path) -> None:
    path = tmp_path / "backups.yml"
    path.write_text(
        "written: 2026-11-14T03:10:00Z\n"
        "machines:\n"
        "  - name: web-01.example.net\n"
        "    last_success: 2026-11-14T07:20:00+01:00\n",
        encoding="utf-8",
    )
    web = fetch(path)["web-01.example.net"]
    # 07:20 at +01:00 is 06:20 UTC: 1 h 40 min before 08:00 UTC
    assert (web.state, web.attributes["note"]) == ("fresh", "last good backup 1 h ago")


def test_max_age_is_an_option(tmp_path: Path) -> None:
    found = fetch(write(tmp_path, CONTENT), max_age_hours=72)
    assert found["db-01.example.net"].state == "fresh"


def test_a_file_the_tool_stopped_writing_is_an_error(tmp_path: Path) -> None:
    reason = error(write(tmp_path, {**CONTENT, "written": "2026-11-12T03:10:00Z"}))
    assert "was written 2 days 4 h ago, longer than max_age_hours (26)" in reason
    assert "check that the backup tool still runs" in reason


@pytest.mark.parametrize(
    ("change", "says"),
    [
        ({"written": "2026-11-14T03:10:00"}, "timezone"),
        ({"written": "2026-11-14T11:10:00Z"}, "written is in the future; check its timezone"),
        (
            {"machines": [{"name": "a", "last_success": "2026-11-14T12:00:00Z"}]},
            "last_success of 'a' is in the future",
        ),
        ({"machines": [{"name": "a", "last_success": None}] * 2}, "'a' is listed twice"),
        ({"machines": [{"name": "a", "last_success": None, "size": 1}]}, "size"),
        ({"machines": [{"name": "a"}]}, "last_success"),
        ({"machines": [{"name": "a", "last_success": None, "ips": ["999.1.1.1"]}]}, "IP"),
        ({"machines": [], "password": "x"}, "password looks like a secret"),
    ],
    ids=[
        "no-tz",
        "future-file",
        "future-backup",
        "twice",
        "unknown-key",
        "no-last",
        "ip",
        "secret",
    ],
)
def test_a_broken_file_fails_loudly(change: dict[str, Any], says: str, tmp_path: Path) -> None:
    assert says in error(write(tmp_path, {**CONTENT, **change}))


def test_broken_json_names_the_position_only(tmp_path: Path) -> None:
    path = tmp_path / "backups.json"
    path.write_text('{"written": "2026-11-14T03:10:00Z",\n "machines": [s3cret]}', encoding="utf-8")
    reason = error(path)
    assert "line 2, column" in reason
    assert "s3cret" not in reason


def test_a_missing_file_says_which(tmp_path: Path) -> None:
    assert "cannot read the backup file" in error(tmp_path / "nope.json")


def test_the_example_file_is_valid() -> None:
    assert fetch(ROOT / "backups.example.json")


def test_rules_report_the_age_and_skip_what_is_not_backed_up(tmp_path: Path) -> None:
    path = write(tmp_path, CONTENT)
    machines = [
        {"native_id": "1", "name": "web-01.example.net"},
        {"native_id": "2", "name": "db-01.example.net"},
        {"native_id": "3", "name": "app-02.example.net"},
        {"native_id": "4", "name": "new-01.example.net"},
        {"native_id": "5", "name": "test-01.example.net"},
    ]
    config = Config.model_validate(
        {
            "source": "platform",
            "systems": {
                "platform": {"type": "test-records", "options": {"records": machines}},
                "backups": {"type": "backup-file", "options": {"file": str(path)}},
            },
            "rules": [
                {
                    "id": "backed-up",
                    "skip": "test-*",
                    "require": {"system": "backups", "state": "fresh"},
                }
            ],
        }
    )
    found = {f.asset: f for f in run(config).findings}
    assert "test-01.example.net" not in found
    assert found["web-01.example.net"].status is Status.OK
    assert found["new-01.example.net"].status is Status.MISSING
    db = found["db-01.example.net"]
    assert db.status is Status.UNHEALTHY
    assert db.detail == ("backups reports 'stale' (last good backup 2 days 5 h ago), wanted: fresh")
    assert found["app-02.example.net"].detail == (
        "backups reports 'never' (no good backup yet), wanted: fresh"
    )


def test_skip_takes_wildcards_and_ignores_case() -> None:
    rule = Rule.model_validate(
        {"id": "r", "skip": ["test-*", "BUILD-0?"], "require": {"system": "x"}}
    )

    def asset(name: str) -> Record:
        return Record(system="s", native_id=name, name=name)

    assert not applies(rule, asset("test-01"))
    assert not applies(rule, asset("build-07"))
    assert applies(rule, asset("web-01"))
