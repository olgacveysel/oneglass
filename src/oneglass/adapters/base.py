"""The adapter contract. An adapter is read-only: it asks one system what it knows and returns
Records. It never changes anything in that system."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Any

from ..models import Record

REGISTRY: dict[str, type[Adapter]] = {}


class Adapter(ABC):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        self.name = name  # the name used in the config and in rules, e.g. "wazuh"
        self.options = options

    @abstractmethod
    def fetch(self) -> list[Record]:
        """Return every record this system knows. Read-only. Raise a clear error on failure.

        A source adapter must give every record its own `native_id`. If the system numbers several
        kinds of objects separately (NetBox VMs and devices), prefix the kind: "vm:5", "device:5".
        """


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
