"""What the adapters that read a file of their own share (manual, backup-file): reading it as
strictly as the config, and the checks on what a machine in it may say."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Annotated

import yaml
from pydantic import AfterValidator, BaseModel, ValidationError

from ..config import describe_errors, describe_yaml_error, parse_yaml, secret_keys
from ..matching import norm_ip, norm_mac
from .base import AdapterError


def _ips(ips: list[str]) -> list[str]:
    if not all(norm_ip(ip) for ip in ips):
        raise ValueError("not an IP address")
    return ips


def _macs(macs: list[str]) -> list[str]:
    if not all(norm_mac(mac) for mac in macs):
        raise ValueError("not a MAC address")
    return macs


IpList = Annotated[list[str], AfterValidator(_ips)]
MacList = Annotated[list[str], AfterValidator(_macs)]


def unique_names(names: Iterable[str]) -> None:
    """Raise ValueError for a name listed twice (case does not matter)."""
    seen: set[str] = set()
    for name in names:
        if name.lower() in seen:
            raise ValueError(f"machine '{name}' is listed twice")
        seen.add(name.lower())


def load_file[T: BaseModel](
    system: str, path: Path, model: type[T], *, what: str, empty: str, json_by_suffix: bool
) -> T:
    """The file at path as model, or an AdapterError that names the problem and never repeats
    the file's content. what: "machines file"; empty: what to say about an empty file;
    json_by_suffix: read a name ending in .json as JSON (exact positions in errors), anything
    else as YAML."""
    try:
        text = path.read_text(encoding="utf-8-sig")
        is_json = json_by_suffix and path.suffix.lower() == ".json"
        data = json.loads(text) if is_json else parse_yaml(text)
    except OSError as exc:
        why = exc.strerror or type(exc).__name__
        raise AdapterError(system, f"cannot read the {what} {path}: {why}") from exc
    except UnicodeDecodeError as exc:
        raise AdapterError(system, f"{path} is not UTF-8 text; save it as UTF-8") from exc
    except json.JSONDecodeError as exc:  # the position only: the line could hold anything
        raise AdapterError(
            system, f"cannot parse {path}: {exc.msg} at line {exc.lineno}, column {exc.colno}"
        ) from exc
    except yaml.YAMLError as exc:
        raise AdapterError(system, f"cannot parse {path}: {describe_yaml_error(exc)}") from exc
    if data is None:
        raise AdapterError(system, f"{path} is empty{empty}")
    secrets = secret_keys(data)
    if secrets:
        raise AdapterError(
            system,
            f"{path}: {', '.join(secrets)} looks like a secret; secrets never go in this file",
        )
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(line.strip() for line in describe_errors(exc).splitlines())
        raise AdapterError(system, f"invalid {what} {path}: {problems}") from exc
