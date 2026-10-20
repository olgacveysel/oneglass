"""Shared test helpers: adapters that misbehave on purpose, and a config file writer."""

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from oneglass.adapters import REGISTRY, Adapter
from oneglass.models import Record


class Broken(Adapter):
    """A system that cannot be reached."""

    def fetch(self) -> list[Record]:
        raise ConnectionError("connection refused\nsecond line that must not be shown")


class BadOptions(Adapter):
    """An adapter that rejects its options when it is created, e.g. an unset token_env."""

    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        raise KeyError("NETBOX_TOKEN")

    def fetch(self) -> list[Record]:
        return []


class Empty(Adapter):
    """A system that answers, but knows nothing (e.g. a token that may not see any object)."""

    def fetch(self) -> list[Record]:
        return []


class DuplicateIds(Adapter):
    """A source that gives two machines the same id, like NetBox VM 5 and device 5 without a
    kind prefix. Option `copies` makes more of them."""

    def fetch(self) -> list[Record]:
        copies = int(self.options.get("copies", 1))
        return [
            Record(system=self.name, native_id=str(n), name=f"{host}-{n}.example.net")
            for n in range(5, 5 + copies)
            for host in ("web", "db")
        ]


class Records(Adapter):
    """Returns the records listed in its options: {records: [{native_id: "1", name: "web-01"}]}."""

    def fetch(self) -> list[Record]:
        return [Record.model_validate({"system": self.name, **r}) for r in self.options["records"]]


@pytest.fixture(autouse=True)
def test_adapters(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the misbehaving adapters available to every test; the registry is restored after."""
    monkeypatch.setitem(REGISTRY, "test-broken", Broken)
    monkeypatch.setitem(REGISTRY, "test-bad-options", BadOptions)
    monkeypatch.setitem(REGISTRY, "test-empty", Empty)
    monkeypatch.setitem(REGISTRY, "test-duplicate-ids", DuplicateIds)
    monkeypatch.setitem(REGISTRY, "test-records", Records)


@pytest.fixture
def write_config(tmp_path: Path) -> Callable[[str], Path]:
    def write(text: str) -> Path:
        path = tmp_path / "oneglass.yaml"
        path.write_text(text, encoding="utf-8")
        return path

    return write
