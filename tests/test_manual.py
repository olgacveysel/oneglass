"""The manual adapter: machines listed by hand in a YAML file (physical servers and the like)."""

from pathlib import Path
from typing import Any

import pytest

from oneglass.adapters import REGISTRY, AdapterError
from oneglass.adapters.manual import Manual
from oneglass.config import ConfigError
from oneglass.models import Record

MACHINES = Path(__file__).parent / "fixtures" / "manual" / "machines.yaml"


def adapter(file: Path = MACHINES) -> Manual:
    return Manual("manual", {"file": str(file)})


def machines() -> dict[str, Record]:
    return {record.name: record for record in adapter().fetch()}


def reason_of(text: str, tmp_path: Path) -> str:
    path = tmp_path / "machines.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(AdapterError) as info:
        adapter(path).fetch()
    return info.value.reason


def test_is_registered_as_manual() -> None:
    assert REGISTRY["manual"] is Manual


def test_machines_become_records() -> None:
    backup = machines()["backup-srv-01.example.net"]
    assert backup.native_id == "machine:backup-srv-01.example.net"
    assert (backup.ips, backup.macs, backup.state) == (
        ["203.0.113.41"],
        ["0C:C4:7A:AA:BB:01"],
        "running",
    )
    assert backup.attributes == {
        "location": "fsn-dc1",
        "role": "backup",
        "kind": "bare-metal",
        "running": True,
    }


def test_the_defaults() -> None:
    # a machine is bare metal and running unless the file says otherwise
    backend = machines()["backend-02.example.net"]
    assert backend.attributes == {"kind": "bare-metal", "running": True}


def test_a_machine_that_is_off() -> None:
    legacy = machines()["legacy-vm-07"]
    assert (legacy.state, legacy.attributes["running"], legacy.attributes["kind"]) == (
        "stopped",
        False,
        "vm",
    )


def test_the_documented_example_is_valid() -> None:
    example = Path(__file__).parent.parent / "machines.example.yaml"
    names = [record.name for record in adapter(example).fetch()]
    assert names == ["backup-srv-01.example.net", "db-phys-01.example.net", "legacy-vm-07"]


def test_no_machines(tmp_path: Path) -> None:
    path = tmp_path / "machines.yaml"
    path.write_text("machines: []\n", encoding="utf-8")
    assert adapter(path).fetch() == []


def test_a_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "nowhere.yaml"
    with pytest.raises(AdapterError) as info:
        adapter(missing).fetch()
    assert info.value.reason.startswith(f"cannot read the machines file {missing}: ")


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("", "is empty; write machines: [] for none"),
        (
            "machines: [{name: a, ip: [192.0.2.1]}]\n",
            "machines.0.ip: unknown key, check the spelling",
        ),
        ("machines: [{name: a}, {name: A}]\n", "machine 'A' is listed twice"),
        ("machines: [{name: a, ips: [192.0.2.300]}]\n", "machines.0.ips: not an IP address"),
        ("machines: [{name: a, macs: [not-a-mac]}]\n", "machines.0.macs: not a MAC address"),
        (
            "machines: [{name: a, kind: switch}]\n",
            "machines.0.kind: Input should be 'bare-metal' or 'vm'",
        ),
        ("machines: [{name: ''}]\n", "machines.0.name: String should have at least 1 character"),
        ("machines: [{name: a}\n", "cannot parse"),
        (
            "machines: [{name: a, attributes: {ipmi_password: x}}]\n",
            "machines[0].attributes.ipmi_password looks like a secret",
        ),
    ],
)
def test_mistakes_are_clear_errors(text: str, reason: str, tmp_path: Path) -> None:
    message = reason_of(text, tmp_path)
    assert reason in message
    assert "\n" not in message  # one line, like every other error


def test_the_file_option_is_required() -> None:
    with pytest.raises(ConfigError, match="file: Field required"):
        Manual("manual", {})


def test_unknown_options_are_rejected() -> None:
    options: dict[str, Any] = {"file": str(MACHINES), "path": "x"}
    with pytest.raises(ConfigError, match="path: unknown key"):
        Manual("manual", options)
