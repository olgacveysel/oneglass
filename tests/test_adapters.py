"""The adapter registry."""

import pytest

from oneglass.adapters import REGISTRY, Adapter, register
from oneglass.models import Record


class Impostor(Adapter):
    def fetch(self) -> list[Record]:
        return []


def test_a_taken_type_name_cannot_be_registered_again() -> None:
    # a third-party adapter must never silently replace another one
    original = REGISTRY["demo-wazuh"]
    with pytest.raises(
        ValueError,
        match="adapter type 'demo-wazuh' is already registered by oneglass.adapters.demo.DemoWazuh",
    ):
        register("demo-wazuh")(Impostor)
    assert REGISTRY["demo-wazuh"] is original
