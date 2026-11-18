"""An answer of a shape an adapter did not expect becomes an error that says so, wherever
Oneglass reads a system; every other error keeps its own message."""

from collections.abc import Iterator
from typing import Any

import httpx
import pytest
import respx

from oneglass.adapters import REGISTRY, Adapter, AdapterError
from oneglass.adapters.netbox import Netbox
from oneglass.config import Config
from oneglass.doctor import diagnose
from oneglass.engine import RunError, run
from oneglass.models import Record

SAYS = "answered in a shape Oneglass does not expect"


class Odd(Adapter):
    """Fails the way options.fail says."""

    def fetch(self) -> list[Record]:
        failures: dict[str, Exception] = {
            "key": KeyError("results"),
            "attribute": AttributeError("'str' object has no attribute 'get'"),
            "adapter": AdapterError(self.name, "HTTP 401 from GET /x: check the token"),
            "timeout": httpx.ReadTimeout("slow"),
        }
        kind = self.options.get("fail")
        if kind == "record":  # a record that does not validate
            return [Record.model_validate({"system": self.name, "native_id": 5})]
        if kind:
            raise failures[str(kind)]
        return [Record(system=self.name, native_id="1", name="web-01")]


@pytest.fixture(autouse=True)
def odd(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(REGISTRY, "test-odd", Odd)


def adapter(fail: str) -> Adapter:
    return Odd("nb", {"fail": fail})


@pytest.mark.parametrize(
    ("fail", "what"),
    [
        ("key", "(KeyError: 'results')"),
        ("attribute", "(AttributeError: 'str' object has no attribute 'get')"),
        ("record", "(ValidationError: "),
    ],
)
def test_an_unexpected_shape_says_so(fail: str, what: str) -> None:
    with pytest.raises(AdapterError) as info:
        adapter(fail).read()
    assert info.value.system == "nb"
    assert info.value.reason.startswith(f"{SAYS} {what}")
    assert info.value.reason.endswith("; run with --debug and send the traceback")
    assert info.value.__cause__ is not None  # the original, for --debug


def test_other_errors_keep_their_own_message() -> None:
    with pytest.raises(AdapterError, match="check the token") as info:
        adapter("adapter").read()
    assert SAYS not in info.value.reason
    with pytest.raises(httpx.ReadTimeout):
        adapter("timeout").read()


def config(fail: str, source_fails: bool = False) -> Config:
    return Config.model_validate(
        {
            "source": "platform",
            "systems": {
                "platform": {"type": "test-odd", "options": {"fail": fail if source_fails else ""}},
                "nb": {"type": "test-odd", "options": {"fail": fail}},
            },
            "rules": [{"id": "in-nb", "require": {"system": "nb"}}],
        }
    )


def test_check_shows_it_for_a_checked_system() -> None:
    [finding] = [f for f in run(config("key")).findings if f.rule_id == "unavailable"]
    assert f"could not read nb: {SAYS} (KeyError: 'results')" in finding.detail


def test_check_shows_it_for_a_source() -> None:
    with pytest.raises(RunError, match=f"source 'platform' could not be read: {SAYS}"):
        run(config("key", source_fails=True))


def test_doctor_shows_it() -> None:
    nb = next(d for d in diagnose(config("attribute")) if d.system == "nb")
    assert (nb.level, nb.message.split(" (")[0]) == ("error", SAYS)


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(base_url="https://netbox.example.net", assert_all_called=False) as router:
        yield router


def test_a_real_adapter_given_an_odd_answer(mock: respx.MockRouter) -> None:
    odd: dict[str, Any] = {"count": 1, "next": None, "results": ["web-01"]}  # names, not objects
    mock.get("/api/virtualization/virtual-machines/").respond(200, json=odd)
    mock.get("/api/dcim/devices/").respond(200, json={"count": 0, "next": None, "results": []})
    with pytest.raises(AdapterError) as info:
        Netbox("netbox", {"url": "https://netbox.example.net", "dns_names": False}).read()
    assert info.value.reason.startswith(f"{SAYS} (AttributeError: ")
