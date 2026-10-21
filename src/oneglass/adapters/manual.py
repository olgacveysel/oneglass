"""Manual: machines listed by hand in a YAML file, for what no platform reports: physical servers,
or VMs on a platform Oneglass does not read. Usually part of the source, next to the platforms:
source: [harvester, xcpng, hcloud, manual].

Options:
  file   the machines file: relative to the config file, absolute, or starting with ~

The file (keep it in git, so that every change is reviewed):

    machines:
      - name: backup-srv-01.example.net     # required, unique (case does not matter)
        kind: bare-metal                    # or vm; default bare-metal
        ips: [203.0.113.41]
        macs: ["0c:c4:7a:aa:bb:01"]
        hostnames: []
        uuids: []
        running: true                       # default true; false for a machine that is off
        attributes: {location: fsn-dc1, role: backup}

It is read on every run, as strictly as the config: unknown keys, names listed twice, malformed
IPs or MACs and anything that looks like a secret are errors. Since it is a source, an error
stops the run, as for any source that cannot be read. It is a list of machines, not a CMDB.

Each machine becomes a Record:
  native_id   machine:<name>
  state       running, or stopped when running is false
  attributes  the attributes given, kind, and running (true/false, as on every VM platform)
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from ..config import describe_errors, describe_yaml_error, parse_yaml, secret_keys
from ..matching import norm_ip, norm_mac
from ..models import AttrValue, Record
from .base import Adapter, AdapterError, parse_options, register


class ManualOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: Path


class Machine(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    kind: Literal["bare-metal", "vm"] = "bare-metal"
    hostnames: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    macs: list[str] = Field(default_factory=list)
    uuids: list[str] = Field(default_factory=list)
    running: bool = True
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


class MachinesFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    machines: list[Machine]

    @model_validator(mode="after")
    def _unique_names(self) -> MachinesFile:
        seen: set[str] = set()
        for machine in self.machines:
            if machine.name.lower() in seen:
                raise ValueError(f"machine '{machine.name}' is listed twice")
            seen.add(machine.name.lower())
        return self


@register("manual")
class Manual(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, ManualOptions, options)

    def fetch(self) -> list[Record]:
        return [_record(self.name, machine) for machine in self._read().machines]

    def _read(self) -> MachinesFile:
        path = self.settings.file
        try:
            data = parse_yaml(path.read_text(encoding="utf-8-sig"))
        except OSError as exc:
            why = exc.strerror or type(exc).__name__
            raise AdapterError(self.name, f"cannot read the machines file {path}: {why}") from exc
        except UnicodeDecodeError as exc:
            raise AdapterError(self.name, f"{path} is not UTF-8 text; save it as UTF-8") from exc
        except yaml.YAMLError as exc:
            raise AdapterError(
                self.name, f"cannot parse {path}: {describe_yaml_error(exc)}"
            ) from exc
        if data is None:
            raise AdapterError(self.name, f"{path} is empty; write machines: [] for none")
        secrets = secret_keys(data)
        if secrets:
            raise AdapterError(
                self.name,
                f"{path}: {', '.join(secrets)} looks like a secret; secrets never go in this file",
            )
        try:
            return MachinesFile.model_validate(data)
        except ValidationError as exc:
            problems = "; ".join(line.strip() for line in describe_errors(exc).splitlines())
            raise AdapterError(self.name, f"invalid machines file {path}: {problems}") from exc


def _record(system: str, machine: Machine) -> Record:
    return Record(
        system=system,
        native_id=f"machine:{machine.name}",
        name=machine.name,
        hostnames=machine.hostnames,
        ips=machine.ips,
        macs=machine.macs,
        uuids=machine.uuids,
        state="running" if machine.running else "stopped",
        attributes={**machine.attributes, "kind": machine.kind, "running": machine.running},
    )
