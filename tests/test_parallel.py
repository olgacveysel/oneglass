"""Systems are read a few at a time: a slow one holds up no other, and the results come out the
same as when they were read one by one."""

import threading
import time
from typing import Any

import pytest

from oneglass.adapters import REGISTRY, Adapter, AdapterError
from oneglass.config import Config
from oneglass.engine import WORKERS, RunError, run
from oneglass.models import Record

WEB = {"native_id": "1", "name": "web-01.example.net"}
running = 0
most = 0
lock = threading.Lock()


class Slow(Adapter):
    """Takes `seconds`, then returns WEB, or fails with `fail`."""

    def fetch(self) -> list[Record]:
        global running, most
        with lock:
            running += 1
            most = max(most, running)
        try:
            time.sleep(float(self.options.get("seconds", 0)))
            if self.options.get("fail"):
                raise AdapterError(self.name, str(self.options["fail"]))
            return [Record.model_validate({"system": self.name, **WEB})]
        finally:
            with lock:
                running -= 1


@pytest.fixture(autouse=True)
def slow(monkeypatch: pytest.MonkeyPatch) -> None:
    global most
    most = 0
    monkeypatch.setitem(REGISTRY, "test-slow", Slow)


def config(systems: dict[str, dict[str, Any]], source: str = "platform") -> Config:
    return Config.model_validate(
        {
            "source": source,
            "systems": {n: {"type": "test-slow", "options": o} for n, o in systems.items()},
            "rules": [{"id": f"in-{n}", "require": {"system": n}} for n in systems if n != source],
        }
    )


def test_slow_systems_are_read_at_the_same_time() -> None:
    systems = {"platform": {"seconds": 0.4}} | {f"s{i}": {"seconds": 0.4} for i in range(3)}
    started = time.monotonic()
    run(config(systems))
    assert time.monotonic() - started < 1.0  # one by one: 1.6 s
    assert most == 4


def test_never_more_than_workers_at_once() -> None:
    run(config({"platform": {}} | {f"s{i}": {"seconds": 0.05} for i in range(10)}))
    assert most == WORKERS


def test_results_keep_the_config_order_whoever_answers_first() -> None:
    # the first systems are the slowest: they finish last
    systems: dict[str, dict[str, Any]] = {"platform": {}} | {
        f"s{i}": {"seconds": 0.05 * (6 - i), "fail": f"s{i} down"} for i in range(6)
    }
    report = run(config(systems))
    assert [f.system for f in report.findings] == [f"s{i}" for i in range(6)]
    assert list(report.exceptions) == [f"s{i}" for i in range(6)]


def test_a_source_that_fails_still_stops_the_run() -> None:
    with pytest.raises(RunError, match="source 'platform' could not be read: gone"):
        run(config({"platform": {"fail": "gone"}, "other": {}}))
