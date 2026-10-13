from oneglass.matching import Matcher, norm_mac
from oneglass.models import Record


def rec(system: str, native_id: str, name: str, **kw: object) -> Record:
    return Record(system=system, native_id=native_id, name=name, **kw)  # type: ignore[arg-type]


def test_mac_normalization() -> None:
    assert norm_mac("52-54-00-AA-BB-CC") == norm_mac("52:54:00:aa:bb:cc") == "52:54:00:aa:bb:cc"
    assert norm_mac("not a mac") == ""


def test_short_name_matches_fqdn_case_insensitively() -> None:
    matcher = Matcher([rec("nb", "1", "web-01.example.net")])
    match = matcher.match(rec("wazuh", "a", "WEB-01"))
    assert match.source_id == "1"
    assert match.reason == "short"


def test_uuid_beats_everything_else() -> None:
    sources = [
        rec("nb", "1", "alpha.example.net", uuids=["U-1"]),
        rec("nb", "2", "beta.example.net"),
    ]
    # the record's name says beta, but its UUID says alpha: the stronger evidence wins
    match = Matcher(sources).match(rec("x", "a", "beta.example.net", uuids=["u-1"]))
    assert match.source_id == "1"
    assert match.reason == "uuid"


def test_ip_matches_when_names_differ() -> None:
    matcher = Matcher([rec("nb", "1", "web-01.example.net", ips=["192.0.2.11"])])
    match = matcher.match(rec("x", "a", "totally-different", ips=["192.0.2.11/24"]))
    assert match.source_id == "1"
    assert match.reason == "ip"


def test_ambiguous_short_name_is_never_guessed() -> None:
    sources = [rec("nb", "p", "web-01.prod.example.net"), rec("nb", "d", "web-01.dev.example.net")]
    match = Matcher(sources).match(rec("wazuh", "a", "web-01"))
    assert match.source_id is None
    assert match.candidates == ["d", "p"]


def test_fqdn_resolves_what_short_name_cannot() -> None:
    sources = [rec("nb", "p", "web-01.prod.example.net"), rec("nb", "d", "web-01.dev.example.net")]
    match = Matcher(sources).match(rec("icinga", "a", "web-01.dev.example.net"))
    assert match.source_id == "d"
    assert match.reason == "fqdn"


def test_alias_maps_odd_names() -> None:
    sources = [rec("nb", "1", "prod-api-07.example.net")]
    matcher = Matcher(sources, aliases={"PRODAPI007": "prod-api-07.example.net"})
    assert matcher.match(rec("x", "a", "PRODAPI007")).source_id == "1"
    assert Matcher(sources).match(rec("x", "a", "PRODAPI007")).source_id is None


def test_unknown_record_has_no_match() -> None:
    match = Matcher([rec("nb", "1", "web-01.example.net")]).match(rec("x", "a", "stranger"))
    assert match.source_id is None
    assert match.candidates == []
