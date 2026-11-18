"""The adapter contract. An adapter is read-only: it asks one system what it knows and returns
Records. It never changes anything in that system."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from pydantic import BaseModel, SecretStr, ValidationError

from ..config import ConfigError, describe_errors
from ..models import Record

REGISTRY: dict[str, type[Adapter]] = {}


class AdapterError(Exception):
    """A system could not be read. Says which system and what to check; never holds a secret."""

    def __init__(self, system: str, reason: str) -> None:
        super().__init__(f"{system}: {reason}")
        self.system = system
        self.reason = reason


class Adapter(ABC):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        self.name = name  # the name used in the config and in rules, e.g. "wazuh"
        self.options = options

    @abstractmethod
    def fetch(self) -> list[Record]:
        """Return every record this system knows. Read-only. Raise AdapterError on failure.

        A source adapter must give every record its own `native_id`. If the system numbers several
        kinds of objects separately (NetBox VMs and devices), prefix the kind: "vm:5", "device:5".
        """

    def read(self) -> list[Record]:
        """fetch(), as Oneglass calls it: an error that comes from an answer the adapter did not
        expect (a missing field, a list where an object should be, a record that does not
        validate) becomes an AdapterError that says so, instead of a bare Python error. The
        original stays attached as its cause, for --debug."""
        try:
            return self.fetch()
        except SHAPE_ERRORS as exc:
            lines = str(exc).strip().splitlines()
            what = f"{type(exc).__name__}: {lines[0]}" if lines else type(exc).__name__
            raise AdapterError(
                self.name,
                f"answered in a shape Oneglass does not expect ({what}); run with --debug and "
                "send the traceback",
            ) from exc


# What reading an answer of an unexpected shape raises; AdapterError, timeouts and the like are
# not among them, so they keep their own messages
SHAPE_ERRORS = (AttributeError, KeyError, TypeError, IndexError, ValidationError)


def register(type_name: str) -> Callable[[type[Adapter]], type[Adapter]]:
    def decorator(cls: type[Adapter]) -> type[Adapter]:
        if type_name in REGISTRY:  # never let one adapter silently replace another
            taken = REGISTRY[type_name]
            raise ValueError(
                f"adapter type '{type_name}' is already registered by "
                f"{taken.__module__}.{taken.__qualname__}"
            )
        REGISTRY[type_name] = cls
        return cls

    return decorator


def parse_options[T: BaseModel](system: str, model: type[T], options: Mapping[str, Any]) -> T:
    """Check an adapter's options; call it in __init__. Errors name the option, never its value."""
    try:
        return model.model_validate(options)
    except ValidationError as exc:
        raise ConfigError(f"system '{system}' options:\n{describe_errors(exc)}") from exc


def read_secret(system: str, name: str, env: str | None, file: Path | None) -> SecretStr | None:
    """The secret named by `<name>_env` (a variable) or `<name>_file` (a path), or None if neither
    is set. Call it from fetch(), so a missing secret makes only this system unavailable."""
    if env is not None:
        value = os.environ.get(env, "").strip()
        if not value:
            raise AdapterError(system, f"{name}_env names {env}, which is not set or empty")
        return SecretStr(value)
    if file is not None:
        try:
            value = file.read_text(encoding="utf-8-sig").strip()  # utf-8-sig: drop a BOM
        except UnicodeDecodeError as exc:
            raise AdapterError(system, f"{name}_file {file} is not UTF-8 text") from exc
        except OSError as exc:
            why = exc.strerror or type(exc).__name__
            raise AdapterError(system, f"cannot read {name}_file {file}: {why}") from exc
        if not value:
            raise AdapterError(system, f"{name}_file {file} is empty")
        return SecretStr(value)
    return None
