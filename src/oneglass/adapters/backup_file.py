"""Backup file: how fresh each machine's last good backup is, from a file the backup tool writes
after every run (JSON or YAML, the same content). For backup tools without an API Oneglass can
read, or with one it does not know: any tool or script that can write this file works.

Options:
  file           the file: relative to the config file, absolute, or starting with ~. A name
                 ending in .json is read as JSON, anything else as YAML (which also reads JSON)
  max_age_hours  how old the last good backup may be (default 26: a nightly job that runs a
                 little late is still fresh)

The file:

    {
      "written": "2026-11-14T03:10:00Z",
      "machines": [
        {"name": "web-01.example.net", "last_success": "2026-11-14T02:40:00Z"},
        {"name": "db-01.example.net", "last_success": "2026-11-12T02:41:00+01:00",
         "ips": ["192.0.2.21"]},
        {"name": "app-02.example.net", "last_success": null}
      ]
    }

  written        when the tool wrote the file
  name           required, unique (case does not matter)
  last_success   when the last successful backup ended; null for none yet. Times need a
                 timezone (Z or +01:00), or are seconds since 1970 (UTC)
  hostnames, ips, macs, uuids   optional, only to help matching
  attributes     optional, shown with the machine (job name, target, size)

It is read as strictly as the machines file: unknown keys, names listed twice, times without a
timezone or more than an hour in the future (a wrong timezone, most likely), malformed IPs or
MACs and anything that looks like a secret are errors that name the problem. A file written
longer than max_age_hours ago is an error too: the tool has stopped, which would otherwise
show as every machine going stale at once.

Each machine becomes a Record:
  native_id   backup:<name>
  state       fresh (last good backup within max_age_hours), stale (older) or never
  attributes  last_success (ISO 8601, UTC), age_hours, note ("last good backup 2 days 4 h
              ago", shown in the finding), and the attributes given

A rule: {system: backups, state: [fresh]}. Machines that are deliberately not backed up:
skip: [test-*] in the rule.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from ..config import describe_errors, describe_yaml_error, parse_yaml, secret_keys
from ..matching import norm_ip, norm_mac
from ..models import AttrValue, Record
from .base import Adapter, AdapterError, parse_options, register

FUTURE = timedelta(hours=1)  # clocks differ a little; more than this is a wrong timezone


def now() -> datetime:
    return datetime.now(UTC)


class BackupFileOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: Path
    max_age_hours: float = Field(default=26, gt=0)


class Backup(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    last_success: AwareDatetime | None
    hostnames: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    macs: list[str] = Field(default_factory=list)
    uuids: list[str] = Field(default_factory=list)
    attributes: dict[str, AttrValue] = Field(default_factory=dict)

    @field_validator("ips")
    @classmethod
    def _ips(cls, ips: list[str]) -> list[str]:
        if not all(norm_ip(ip) for ip in ips):
            raise ValueError("not an IP address")
        return ips

    @field_validator("macs")
    @classmethod
    def _macs(cls, macs: list[str]) -> list[str]:
        if not all(norm_mac(mac) for mac in macs):
            raise ValueError("not a MAC address")
        return macs


class BackupsFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    written: AwareDatetime
    machines: list[Backup]

    @model_validator(mode="after")
    def _unique_names(self) -> BackupsFile:
        seen: set[str] = set()
        for machine in self.machines:
            if machine.name.lower() in seen:
                raise ValueError(f"machine '{machine.name}' is listed twice")
            seen.add(machine.name.lower())
        return self


@register("backup-file")
class BackupFile(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, BackupFileOptions, options)

    def fetch(self) -> list[Record]:
        content = self._read()
        current = now()
        max_age = timedelta(hours=self.settings.max_age_hours)
        path = self.settings.file
        if current - content.written > max_age:
            raise AdapterError(
                self.name,
                f"{path} was written {_age(current - content.written)} ago, longer than "
                f"max_age_hours ({self.settings.max_age_hours:g}); check that the backup tool "
                "still runs and writes it",
            )
        times = [("written", content.written)] + [
            (f"last_success of '{m.name}'", m.last_success)
            for m in content.machines
            if m.last_success is not None
        ]
        for what, when in times:
            if when - current > FUTURE:
                raise AdapterError(
                    self.name, f"{path}: {what} is in the future; check its timezone"
                )
        return [self._record(m, current, max_age) for m in content.machines]

    def _record(self, machine: Backup, current: datetime, max_age: timedelta) -> Record:
        attributes: dict[str, AttrValue] = dict(machine.attributes)
        if machine.last_success is None:
            state = "never"
            attributes["note"] = "no good backup yet"
        else:
            age = max(current - machine.last_success, timedelta(0))
            state = "fresh" if age <= max_age else "stale"
            attributes["last_success"] = machine.last_success.astimezone(UTC).isoformat()
            attributes["age_hours"] = int(age.total_seconds() // 3600)
            attributes["note"] = f"last good backup {_age(age)} ago"
        return Record(
            system=self.name,
            native_id=f"backup:{machine.name}",
            name=machine.name,
            hostnames=machine.hostnames,
            ips=machine.ips,
            macs=machine.macs,
            uuids=machine.uuids,
            state=state,
            attributes=attributes,
        )

    def _read(self) -> BackupsFile:
        path = self.settings.file
        try:
            text = path.read_text(encoding="utf-8-sig")
            data = json.loads(text) if path.suffix.lower() == ".json" else parse_yaml(text)
        except OSError as exc:
            why = exc.strerror or type(exc).__name__
            raise AdapterError(self.name, f"cannot read the backup file {path}: {why}") from exc
        except UnicodeDecodeError as exc:
            raise AdapterError(self.name, f"{path} is not UTF-8 text; save it as UTF-8") from exc
        except json.JSONDecodeError as exc:  # the position only: the line could hold anything
            raise AdapterError(
                self.name,
                f"cannot parse {path}: {exc.msg} at line {exc.lineno}, column {exc.colno}",
            ) from exc
        except yaml.YAMLError as exc:
            raise AdapterError(
                self.name, f"cannot parse {path}: {describe_yaml_error(exc)}"
            ) from exc
        if data is None:
            raise AdapterError(self.name, f"{path} is empty")
        secrets = secret_keys(data)
        if secrets:
            raise AdapterError(
                self.name,
                f"{path}: {', '.join(secrets)} looks like a secret; secrets never go in this file",
            )
        try:
            return BackupsFile.model_validate(data)
        except ValidationError as exc:
            problems = "; ".join(line.strip() for line in describe_errors(exc).splitlines())
            raise AdapterError(self.name, f"invalid backup file {path}: {problems}") from exc


def _age(age: timedelta) -> str:
    """2 days 4 h, 5 h, 40 min."""
    minutes = int(age.total_seconds() // 60)
    if minutes < 60:
        return f"{minutes} min"
    hours = minutes // 60
    if hours < 48:
        return f"{hours} h"
    return f"{hours // 24} days {hours % 24} h"
