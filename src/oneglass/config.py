"""Config file loading and validation. Secrets never live here: adapters read them from the
environment or from files (see CLAUDE.md)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyNetwork,
    ValidationError,
    field_validator,
    model_validator,
)

from .rules import Rule

RESERVED_RULE_IDS = {  # ids of findings the engine makes
    "orphan",
    "unavailable",
    "ambiguous",
    "empty-source",
    "unused-rule",
}
DOMAIN = re.compile(r"[a-z0-9_-]+(\.[a-z0-9_-]+)*")
# System names and rule ids: they go into ids (<system>/<id>), metric labels and URLs
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")

# Keys that hold a secret. Keys ending in _env or _file only say where a secret is, which is fine.
SECRET_KEYS = {
    "token",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "client_secret",
    "private_key",
}
SECRET_SUFFIXES = ("_token", "_password", "_secret")
REFERENCE_SUFFIXES = ("_env", "_file")


class ConfigError(Exception):
    pass


def norm_domain(name: str) -> str:
    return name.strip().strip(".").lower()


def looks_secret(key: str) -> bool:
    key = key.strip().lower().replace("-", "_")
    if key.endswith(REFERENCE_SUFFIXES):
        return False
    return key in SECRET_KEYS or key.endswith(SECRET_SUFFIXES)


def secret_keys(value: Any, path: str = "") -> list[str]:
    """The path of every key under value (dicts and lists, any depth) that looks like a secret."""
    found: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            here = f"{path}.{key}" if path else str(key)
            if looks_secret(str(key)):
                found.append(here)
            found += secret_keys(item, here)
    elif isinstance(value, list):
        for i, item in enumerate(value):
            found += secret_keys(item, f"{path}[{i}]")
    return found


class SystemConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a typo must be an error, not silently ignored

    type: str  # which adapter to use, e.g. "netbox", "wazuh", "demo-source"
    options: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _no_secrets(cls, data: Any) -> Any:
        found = secret_keys(data)
        if found:
            looks = "looks like a secret" if len(found) == 1 else "look like secrets"
            raise ValueError(
                f"{', '.join(found)} {looks}. Secrets never go in the config file; read them from "
                "the environment or a file, e.g. token_env: NETBOX_TOKEN or "
                "token_file: /run/secrets/netbox"
            )
        return data


class MatchingConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # auto: match on short hostnames when nothing contradicts them; off: never (strict shops)
    short_names: Literal["auto", "off"] = "auto"
    # Networks whose addresses tell machines apart for nothing (NAT pools, VIP ranges). Added to
    # the built-in list: loopback, link-local, multicast and Docker's default bridge 172.17.0.0/16.
    ignore_ips: list[IPvAnyNetwork] = Field(default_factory=list)
    # A domain that stands for another in every system, e.g. {example.local: example.net} when
    # Icinga says web-01.example.local and the platforms web-01.example.net. Whole labels only;
    # an alias for a single host wins over it.
    domains: dict[str, str] = Field(default_factory=dict)

    @field_validator("domains")
    @classmethod
    def _domains(cls, domains: dict[str, str]) -> dict[str, str]:
        clean = {norm_domain(key): norm_domain(value) for key, value in domains.items()}
        # the messages name no domain: like every config error, they never repeat a value
        if not all(DOMAIN.fullmatch(name) for pair in clean.items() for name in pair):
            raise ValueError("every key and value must be a domain name, e.g. example.local")
        if any(key == value for key, value in clean.items()):
            raise ValueError("a domain is mapped to itself")
        if any(value in clean for value in clean.values()):
            raise ValueError(
                "a domain is mapped to one that is mapped again; map each one straight to the last"
            )
        return clean


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # The system, or the systems together, that list the machines (e.g. every VM platform)
    source: str | list[str]
    systems: dict[str, SystemConfig]
    aliases: dict[str, str] = Field(default_factory=dict)
    matching: MatchingConfig = Field(default_factory=MatchingConfig)
    rules: list[Rule] = Field(default_factory=list)
    orphans: list[str] = Field(default_factory=list)  # systems to check for unknown records

    @property
    def sources(self) -> list[str]:
        return [self.source] if isinstance(self.source, str) else list(self.source)

    @model_validator(mode="after")
    def _check_references(self) -> Config:
        for kind, names in (("system name", self.systems), ("rule id", [r.id for r in self.rules])):
            for name in names:
                if not NAME.fullmatch(name):
                    raise ValueError(
                        f"{kind} {name!r} must start with a letter or digit and hold only "
                        "letters, digits, '.', '_' and '-' (at most 63)"
                    )
        if not self.sources:
            raise ValueError("give at least one source")
        listed: set[str] = set()
        for name in self.sources:
            if name not in self.systems:
                raise ValueError(f"source '{name}' is not defined under systems")
            if name in listed:
                raise ValueError(f"source '{name}' is listed twice")
            listed.add(name)
        others = set(self.systems) - listed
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
                    "defined system (or is a source itself)"
                )
        for name in self.orphans:
            if name not in others:
                raise ValueError(f"orphans: '{name}' is not a defined system (or is a source)")
        return self


class ConfigLoader(yaml.SafeLoader):
    """YAML without the YAML 1.1 surprises. Only true and false are booleans; yes, off, 010,
    1:30, 52:54:00:12:34:56 or 2026-10-20 stay text instead of turning into a boolean, an octal or
    base-60 number, or a date. Plain integers and decimals are still numbers."""


# Start from the safe loader's rules without its booleans, numbers and dates, then add strict ones.
_SURPRISING = {
    "tag:yaml.org,2002:bool",
    "tag:yaml.org,2002:int",
    "tag:yaml.org,2002:float",
    "tag:yaml.org,2002:timestamp",
}
ConfigLoader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag not in _SURPRISING]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
ConfigLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), list("tf")
)
ConfigLoader.add_implicit_resolver(
    "tag:yaml.org,2002:int", re.compile(r"^[-+]?(?:0|[1-9][0-9]*)$"), list("-+0123456789")
)
ConfigLoader.add_implicit_resolver(
    "tag:yaml.org,2002:float", re.compile(r"^[-+]?[0-9]+\.[0-9]+$"), list("-+0123456789")
)


def parse_yaml(text: str) -> Any:
    return yaml.load(text, Loader=ConfigLoader)


def load_config(path: Path) -> Config:
    try:
        # always UTF-8, whatever the platform's code page; PyYAML skips a byte order mark
        data = parse_yaml(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ConfigError(f"cannot read {path}: it is not UTF-8 text; save it as UTF-8") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"cannot parse {path}: {describe_yaml_error(exc)}") from exc
    if data is None:
        raise ConfigError(f"invalid config {path}: the file is empty")
    try:
        config = Config.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"invalid config {path}:\n{describe_errors(exc)}") from exc
    _resolve_file_options(config, path.absolute().parent)
    return config


def _resolve_file_options(config: Config, folder: Path) -> None:
    """File options (file, token_file, ca_file, ...) relative to the config file, not to the
    folder Oneglass runs in, which differs under cron or a service; ~ is the home folder."""
    for system in config.systems.values():
        for key, value in system.options.items():
            if (key == "file" or key.endswith("_file")) and isinstance(value, str) and value:
                resolved = Path(value).expanduser()
                system.options[key] = str(resolved if resolved.is_absolute() else folder / resolved)


def describe_yaml_error(exc: yaml.YAMLError) -> str:
    # str(exc) quotes the broken line, which could hold a pasted secret: give the position only
    if isinstance(exc, yaml.MarkedYAMLError) and exc.problem_mark is not None:
        mark = exc.problem_mark
        return f"{exc.problem} at line {mark.line + 1}, column {mark.column + 1}"
    return "not valid YAML"


def describe_errors(exc: ValidationError) -> str:
    """One line per problem: where and what. Never the value, which could be a secret."""
    lines = []
    for error in exc.errors(include_url=False, include_context=False, include_input=False):
        where = ".".join(str(part) for part in error["loc"])
        if error["type"] == "extra_forbidden":
            what = "unknown key, check the spelling"
        else:
            what = error["msg"].removeprefix("Value error, ")
        lines.append(f"  {where}: {what}" if where else f"  {what}")
    return "\n".join(lines)
