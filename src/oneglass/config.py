"""Config file loading and validation. Secrets never live here: adapters read them from the
environment or from files (see CLAUDE.md)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .rules import Rule

RESERVED_RULE_IDS = {"orphan", "unavailable"}  # used by findings the engine makes itself


class ConfigError(Exception):
    pass


class SystemConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a typo must be an error, not silently ignored

    type: str  # which adapter to use, e.g. "netbox", "wazuh", "demo-source"
    options: dict[str, Any] = Field(default_factory=dict)


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str  # name of the system that is the source of truth
    systems: dict[str, SystemConfig]
    aliases: dict[str, str] = Field(default_factory=dict)
    rules: list[Rule] = Field(default_factory=list)
    orphans: list[str] = Field(default_factory=list)  # systems to check for unknown records

    @model_validator(mode="after")
    def _check_references(self) -> Config:
        if self.source not in self.systems:
            raise ValueError(f"source '{self.source}' is not defined under systems")
        others = set(self.systems) - {self.source}
        seen: set[str] = set()
        for rule in self.rules:
            if rule.id in RESERVED_RULE_IDS:
                raise ValueError(f"rule id '{rule.id}' is reserved; choose another id")
            if rule.id in seen:
                raise ValueError(f"rule id '{rule.id}' is used more than once")
            seen.add(rule.id)
            if rule.require.system not in others:
                raise ValueError(
                    f"rule '{rule.id}' requires system '{rule.require.system}', which is not a "
                    "defined system (or is the source itself)"
                )
        for name in self.orphans:
            if name not in others:
                raise ValueError(f"orphans: '{name}' is not a defined system (or is the source)")
        return self


def load_config(path: Path) -> Config:
    try:
        data = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"invalid config {path}:\n{exc}") from exc
