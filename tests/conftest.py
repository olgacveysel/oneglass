"""Shared test helpers: adapters that misbehave on purpose, and a config file writer."""

from collections.abc import Callable
from pathlib import Path

import pytest

from oneglass.adapters import REGISTRY, Adapter
from oneglass.models import Record


class Broken(Adapter):
    """A system that cannot be reached."""

    def fetch(self) -> list[Record]:
        raise ConnectionError("connection refused\nsecond line that must not be shown")


class Empty(Adapter):
    """A system that answers, but knows nothing (e.g. a token that may not see any object)."""

    def fetch(self) -> list[Record]:
        return []


@pytest.fixture(autouse=True)
def test_adapters(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the misbehaving adapters available to every test; the registry is restored after."""
    monkeypatch.setitem(REGISTRY, "test-broken", Broken)
    monkeypatch.setitem(REGISTRY, "test-empty", Empty)


@pytest.fixture
def write_config(tmp_path: Path) -> Callable[[str], Path]:
    def write(text: str) -> Path:
        path = tmp_path / "oneglass.yaml"
        path.write_text(text, encoding="utf-8")
        return path

    return write
