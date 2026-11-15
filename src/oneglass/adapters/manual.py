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

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..models import AttrValue, Record
from .base import Adapter, parse_options, register
from .files import IpList, MacList, load_file, unique_names


class ManualOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: Path


class Machine(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    kind: Literal["bare-metal", "vm"] = "bare-metal"
    hostnames: list[str] = Field(default_factory=list)
    ips: IpList = Field(default_factory=list)
    macs: MacList = Field(default_factory=list)
    uuids: list[str] = Field(default_factory=list)
    running: bool = True
    attributes: dict[str, AttrValue] = Field(default_factory=dict)


class MachinesFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    machines: list[Machine]

    @model_validator(mode="after")
    def _unique_names(self) -> MachinesFile:
        unique_names(machine.name for machine in self.machines)
        return self


@register("manual")
class Manual(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, ManualOptions, options)

    def fetch(self) -> list[Record]:
        return [_record(self.name, machine) for machine in self._read().machines]

    def _read(self) -> MachinesFile:
        return load_file(
            self.name,
            self.settings.file,
            MachinesFile,
            what="machines file",
            empty="; write machines: [] for none",
            json_by_suffix=False,
        )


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
