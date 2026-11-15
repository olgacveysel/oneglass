"""Checks in the background for the web view: one every interval, and one on request (Check now),
never two at once and not more often than the cooldown allows. The config is read again for
every check, so edits to it and to the machines file need no restart. A check that fails keeps
the last good report on show, with the error next to it."""

from __future__ import annotations

import logging
import threading
import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass, replace

from ..config import Config, ConfigError
from ..engine import Report, RunError, describe, run

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class Snapshot:
    """What the web view shows: the latest good report, and how the latest check went."""

    report: Report | None = None  # None until a check succeeds
    config: Config | None = None  # the config that report was made with
    finished: float | None = None  # when that check ended (time.time())
    duration: float = 0.0  # how long it took, in seconds
    error: str = ""  # why the latest check failed; report is then an older one, or None
    failed_at: float | None = None
    running: bool = False


class Checker:
    def __init__(
        self,
        load: Callable[[], Config],
        *,
        interval: float,
        cooldown: float = 60.0,
        debug: bool = False,
        clock: Callable[[], float] = time.time,
        timer: Callable[[], float] = time.monotonic,
    ) -> None:
        self.interval = interval  # seconds between the end of one check and the next
        self.cooldown = cooldown  # seconds after a check before Check now is accepted
        self._load = load
        self._debug = debug
        self._clock = clock  # when things happen, for people and Prometheus
        self._timer = timer  # how long they take: a clock that never jumps
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._snapshot = Snapshot()
        self._last_end: float | None = None

    @property
    def snapshot(self) -> Snapshot:
        with self._lock:
            return self._snapshot

    def next_check(self) -> float | None:
        """When the next scheduled check starts, roughly; None before the first one ends."""
        with self._lock:
            return None if self._last_end is None else self._last_end + self.interval

    def request(self) -> bool:
        """Check now. False when a check is running, or one ended less than the cooldown ago."""
        with self._lock:
            if self._snapshot.running:
                return False
            if self._last_end is not None and self._clock() - self._last_end < self.cooldown:
                return False
            # running from now on, so that a second click before the check starts is refused too
            self._snapshot = replace(self._snapshot, running=True)
        self._wake.set()
        return True

    def check(self) -> None:
        """One check, in this thread."""
        with self._lock:
            self._snapshot = replace(self._snapshot, running=True)
        started = self._timer()
        try:
            config = self._load()
            report = run(config)
        except Exception as exc:  # whatever happens, the web view stays up and says why
            if isinstance(exc, ConfigError | RunError):
                error = str(exc)
            else:
                error = f"unexpected error: {describe(exc)}"
            self._show_traceback(exc)
            log.warning("check failed: %s", error)
            self._finish(replace(self.snapshot, error=error, failed_at=self._clock()))
            return
        for system, problem in report.exceptions.items():
            self._show_traceback(problem)
            log.warning("%s could not be read: %s", system, describe(problem))
        duration = self._timer() - started
        self._finish(Snapshot(report, config, self._clock(), duration))

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="oneglass-checks", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            # a check waiting on a slow system is left to end with the process
            self._thread.join(timeout=5)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.check()
            except Exception as exc:  # check() catches what a run raises; this is the rest
                log.exception("check failed unexpectedly")
                error = f"unexpected error: {describe(exc)}"
                # without this the page would say Checking... until the process ends
                self._finish(replace(self.snapshot, error=error, failed_at=self._clock()))
            self._wake.wait(self.interval)
            self._wake.clear()

    def _finish(self, snapshot: Snapshot) -> None:
        with self._lock:
            self._snapshot = replace(snapshot, running=False)
            self._last_end = self._clock()

    def _show_traceback(self, exc: BaseException) -> None:
        if self._debug:
            traceback.print_exception(exc)
