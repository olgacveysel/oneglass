"""Core data shapes.

Everything an adapter returns is a Record. Everything the engine reports is a Finding.
Keep this file small and boring: every other module depends on it.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field, model_validator

AttrValue = str | int | bool | list[str]


class Record(BaseModel):
    """One thing as one system sees it (a VM in NetBox, an agent in Wazuh, a host in Icinga2)."""

    system: str  # the name given to the system in the config, e.g. "wazuh"
    native_id: str  # the id inside that system; unique per source, e.g. "vm:5" (kind:id)
    name: str
    hostnames: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    macs: list[str] = Field(default_factory=list)
    uuids: list[str] = Field(default_factory=list)
    # Normalized health word. "present" means "it exists"; adapters may use richer words,
    # e.g. Wazuh: active / disconnected / never_connected. Rules say which words are acceptable.
    state: str = "present"
    attributes: dict[str, AttrValue] = Field(default_factory=dict)


class Status(StrEnum):
    OK = "ok"
    MISSING = "missing"  # the system has no record of this asset
    UNHEALTHY = "unhealthy"  # the system knows it, but not in an acceptable state
    AMBIGUOUS = "ambiguous"  # a record might be this asset, but could be another one
    ORPHAN = "orphan"  # the system knows a thing that is not in the source of truth
    UNAVAILABLE = "unavailable"  # the system could not be read, so its rules were skipped


class Severity(StrEnum):
    ERROR = "error"  # a real gap: fails the run
    WARNING = "warning"  # worth a look, e.g. an orphan: fails only with --fail-on warning


class Finding(BaseModel):
    rule_id: str
    status: Status
    severity: Severity | None = None  # None when ok; when not given, it follows from the status
    system: str
    asset: str  # name of the source asset (or of the orphan record); empty when unavailable
    # The source asset's id (<source>/<native id>; names need not be unique). Rule findings only.
    asset_id: str = ""
    detail: str = ""
    # How the record was tied to the asset (ok, unhealthy): uuid, mac, fqdn, ip, or short (weak)
    matched_by: str | None = None

    @model_validator(mode="after")
    def _default_severity(self) -> Finding:
        if self.severity is None and self.status is not Status.OK:
            self.severity = Severity.WARNING if self.status is Status.ORPHAN else Severity.ERROR
        return self
