"""oneglass doctor: read every system of a config once, before the first real run, and say for
each whether it works. Nothing is matched or checked; like show, it only reads.

Errors are what stops a system from being read (a login, a certificate, a missing secret file).
Warnings are problems that raise no error: a system that answers with no records at all (many
answer an account that may not see anything with an empty list), and CHANGE-ME placeholders
still in the config file.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Literal

from .config import Config, ConfigError
from .engine import build_adapter, describe

PLACEHOLDER = "CHANGE-ME"
WORKERS = 4  # systems read at the same time: a slow or unreachable one holds up no other
EMPTY = (
    "no records at all: is that expected? An account that may not see anything often gets an "
    "empty list instead of an error"
)
EMPTY_BY_TYPE = {  # where an empty answer has a plainer cause
    "manual": "the machines file lists no machines yet",
    "backup-file": "the backup file lists no machines",
}


@dataclass(frozen=True)
class Diagnosis:
    system: str
    type: str
    role: Literal["source", "checked"]
    level: Literal["ok", "warning", "error"]
    message: str
    count: int | None  # records read; None when the system could not be read
    seconds: float


def diagnose(config: Config, clock: Callable[[], float] = time.monotonic) -> list[Diagnosis]:
    """Every system of the config, read once, in the config's order."""

    def one(name: str) -> Diagnosis:
        system = config.systems[name]
        role: Literal["source", "checked"] = "source" if name in config.sources else "checked"
        started = clock()
        try:
            records = build_adapter(config, name).fetch()
        except ConfigError as exc:
            message = _without_system(str(exc), name)
            return Diagnosis(name, system.type, role, "error", message, None, clock() - started)
        except Exception as exc:  # whatever stops it, the others are still read
            return Diagnosis(
                name, system.type, role, "error", describe(exc), None, clock() - started
            )
        seconds = clock() - started
        if not records:
            message = EMPTY_BY_TYPE.get(system.type, EMPTY)
            return Diagnosis(name, system.type, role, "warning", message, 0, seconds)
        noun = "record" if len(records) == 1 else "records"
        return Diagnosis(
            name, system.type, role, "ok", f"{len(records)} {noun}", len(records), seconds
        )

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        return list(pool.map(one, config.systems))


def _without_system(message: str, name: str) -> str:
    """A config error on one line, without the system's name, which the table shows anyway:
    "system 'x': unknown type" and "system 'x' options:\\n  url: Field required" alike."""
    for prefix in (f"system '{name}': ", f"system '{name}' options:"):
        message = message.removeprefix(prefix)
    return "; ".join(line.strip() for line in message.splitlines() if line.strip())


def placeholders(text: str) -> list[int]:
    """The numbers of the lines that still hold a CHANGE-ME placeholder outside a comment: a
    commented-out option, or a comment that explains the placeholders, changes nothing."""
    return [
        n
        for n, line in enumerate(text.splitlines(), start=1)
        if PLACEHOLDER in line.split("#", 1)[0]
    ]
