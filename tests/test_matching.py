from ipaddress import ip_network

from oneglass.matching import Matcher, identity, norm_mac
from oneglass.models import Record


def rec(system: str, native_id: str, name: str, **kw: object) -> Record:
    return Record(system=system, native_id=native_id, name=name, **kw)


def test_mac_normalization() -> None:
    assert norm_mac("52-54-00-AA-BB-CC") == norm_mac("52:54:00:aa:bb:cc") == "52:54:00:aa:bb:cc"
    assert norm_mac("not a mac") == ""


def test_short_name_matches_fqdn_case_insensitively() -> None:
    matcher = Matcher([rec("nb", "1", "web-01.example.net")])
    match = matcher.match(rec("wazuh", "a", "WEB-01"))
    assert match.source_id == "1"
    assert match.reason == "short"


def test_uuid_and_name_that_disagree_are_ambiguous() -> None:
    sources = [
        rec("nb", "1", "alpha.example.net", uuids=["U-1"]),
        rec("nb", "2", "beta.example.net"),
    ]
    # the record's UUID says alpha but its name says beta: one of them is wrong, so never guess
    match = Matcher(sources).match(rec("x", "a", "beta.example.net", uuids=["u-1"]))
    assert match.source_id is None
    assert match.candidates == ["1", "2"]
    assert match.conflict == (
        "conflicting evidence: uuid says alpha.example.net, name says beta.example.net"
    )


def test_uuid_decides_when_nothing_disagrees() -> None:
    sources = [
        rec("nb", "1", "alpha.example.net", uuids=["U-1"]),
        rec("nb", "2", "beta.example.net"),
    ]
    match = Matcher(sources).match(rec("x", "a", "renamed-vm", uuids=["u-1"]))
    assert (match.source_id, match.reason, match.conflict) == ("1", "uuid", "")


def test_uuids_on_both_sides_that_differ_are_a_conflict() -> None:
    sources = [rec("nb", "1", "web-01.example.net", uuids=["U-1"])]
    match = Matcher(sources).match(rec("x", "a", "web-01.example.net", uuids=["U-2"]))
    assert match.source_id is None
    assert match.candidates == ["1"]
    assert match.conflict == "conflicting evidence: name says web-01.example.net, uuid differs"


def test_macs_on_both_sides_that_differ_are_a_conflict() -> None:
    sources = [rec("nb", "1", "web-01.example.net", macs=["52:54:00:00:00:01"])]
    match = Matcher(sources).match(rec("x", "a", "WEB-01", macs=["52:54:00:00:00:99"]))
    assert match.source_id is None
    assert match.conflict == "conflicting evidence: short name says web-01.example.net, mac differs"


def test_an_ip_of_another_source_machine_is_a_conflict() -> None:
    sources = [
        rec("nb", "1", "web-01.example.net", ips=["10.0.0.5"]),
        rec("nb", "2", "db-01.example.net", ips=["10.0.0.6"]),
    ]
    match = Matcher(sources).match(rec("icinga", "a", "web-01.example.net", ips=["10.0.0.6"]))
    assert match.source_id is None
    assert match.candidates == ["1", "2"]
    assert match.conflict == (
        "conflicting evidence: name says web-01.example.net, ip says db-01.example.net"
    )


def test_an_ip_the_source_does_not_know_is_no_evidence() -> None:
    # Wazuh often sees an agent's NAT address; DHCP and extra interfaces do the same
    sources = [rec("nb", "1", "web-01.example.net", ips=["10.0.0.5"])]
    match = Matcher(sources).match(rec("wazuh", "a", "WEB-01", ips=["203.0.113.7"]))
    assert (match.source_id, match.reason) == ("1", "short")


def test_a_short_name_never_links_machines_whose_full_names_differ() -> None:
    # web-01.dev is not in the source; it must not count as coverage for web-01.prod
    sources = [rec("nb", "p", "web-01.prod.example.net")]
    match = Matcher(sources).match(rec("wazuh", "a", "web-01.dev.example.net"))
    assert match.source_id is None
    assert match.candidates == []


def test_a_short_name_still_matches_a_source_without_domain() -> None:
    sources = [rec("nb", "1", "web-01")]
    assert Matcher(sources).match(rec("x", "a", "web-01.example.net")).source_id == "1"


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


def test_a_hostname_that_is_an_ip_is_an_ip() -> None:
    # Icinga hosts are often named by their address
    record = rec("icinga", "a", "192.0.2.11")
    assert identity(record, {}) == {
        "uuid": set(),
        "mac": set(),
        "fqdn": set(),
        "ip": {"192.0.2.11"},
        "short": set(),
    }
    match = Matcher([rec("nb", "1", "web-01.example.net", ips=["192.0.2.11"])]).match(record)
    assert (match.source_id, match.reason) == ("1", "ip")


def test_ip_named_machines_do_not_share_a_short_name() -> None:
    # "10.0.0.5" and "10.0.0.6" used to share the short name "10"
    sources = [rec("nb", "1", "10.0.0.5"), rec("nb", "2", "10.0.0.6")]
    match = Matcher(sources).match(rec("icinga", "a", "10.0.0.7"))
    assert match.source_id is None
    assert match.candidates == []


def test_an_alias_can_name_an_ip_named_record() -> None:
    sources = [rec("nb", "1", "web-01.example.net")]
    matcher = Matcher(sources, aliases={"192.0.2.11": "web-01.example.net"})
    assert matcher.match(rec("icinga", "a", "192.0.2.11")).source_id == "1"


NOISE_IPS = ["127.0.0.1", "::1", "169.254.10.1", "fe80::1", "0.0.0.0", "224.0.0.1", "172.17.0.1"]


def test_ips_that_identify_no_machine_are_ignored() -> None:
    # loopback, link-local, unspecified, multicast and Docker's default bridge
    sources = [
        rec("nb", "A", "web-01.example.net", ips=["10.0.0.5"]),
        rec("nb", "B", "docker-01.example.net", ips=["10.0.0.6", *NOISE_IPS]),
    ]
    match = Matcher(sources).match(rec("x", "a", "something", ips=["10.0.0.5", *NOISE_IPS]))
    assert (match.source_id, match.reason) == ("A", "ip")


def test_an_ip_on_several_source_machines_is_ignored() -> None:
    # a keepalived VIP that NetBox lists on both nodes
    sources = [
        rec("nb", "A", "lb-01.example.net", ips=["10.0.0.1", "10.0.0.100"]),
        rec("nb", "B", "lb-02.example.net", ips=["10.0.0.2", "10.0.0.100"]),
    ]
    match = Matcher(sources).match(rec("x", "a", "LB-01", ips=["10.0.0.100"]))
    assert (match.source_id, match.reason) == ("A", "short")


def test_a_mac_on_several_source_machines_is_ignored() -> None:
    # a VRRP virtual MAC, or a cloned VM that kept its template's MAC
    shared = "00:00:5e:00:01:01"
    sources = [
        rec("nb", "A", "a.example.net", macs=[shared, "52:54:00:00:00:01"]),
        rec("nb", "B", "b.example.net", macs=[shared]),
    ]
    match = Matcher(sources).match(
        rec("x", "r", "x", macs=["00-00-5E-00-01-01", "52:54:00:00:00:01"])
    )
    assert (match.source_id, match.reason) == ("A", "mac")


def test_placeholder_macs_and_uuids_are_ignored() -> None:
    placeholders = {
        "macs": ["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01"],
        "uuids": ["00000000-0000-0000-0000-000000000000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"],
    }
    sources = [rec("nb", "A", "a.example.net", **placeholders), rec("nb", "B", "b.example.net")]
    match = Matcher(sources).match(rec("x", "r", "b.example.net", **placeholders))
    assert (match.source_id, match.reason) == ("B", "fqdn")


def test_more_networks_can_be_ignored() -> None:
    sources = [
        rec("nb", "A", "a.example.net", ips=["10.99.0.1"]),
        rec("nb", "B", "b.example.net", ips=["10.0.0.2"]),
    ]
    record = rec("x", "r", "r", ips=["10.99.0.1", "10.0.0.2"])
    assert Matcher(sources).match(record).candidates == ["A", "B"]
    match = Matcher(sources, ignore_ips=[ip_network("10.99.0.0/16")]).match(record)
    assert (match.source_id, match.reason) == ("B", "ip")


def test_short_names_can_be_switched_off() -> None:
    sources = [rec("nb", "1", "web-01.example.net")]
    strict = Matcher(sources, short_names=False)
    assert strict.match(rec("wazuh", "a", "WEB-01")).source_id is None
    assert strict.match(rec("icinga", "b", "web-01.example.net")).source_id == "1"


def test_unknown_record_has_no_match() -> None:
    match = Matcher([rec("nb", "1", "web-01.example.net")]).match(rec("x", "a", "stranger"))
    assert match.source_id is None
    assert match.candidates == []


def test_a_domain_mapping_matches_one_machine_under_two_domains() -> None:
    sources = [rec("nb", "1", "web-01.example.net")]
    record = rec("icinga", "a", "web-01.example.local")
    assert Matcher(sources).match(record).source_id is None  # the full names disagree
    match = Matcher(sources, domains={"example.local": "example.net"}).match(record)
    assert (match.source_id, match.reason) == ("1", "fqdn")


def test_a_domain_mapping_takes_whole_labels_only() -> None:
    sources = [rec("nb", "1", "web-01.example.net")]
    matcher = Matcher(sources, domains={"example.local": "example.net"}, short_names=False)
    assert matcher.match(rec("icinga", "a", "web-01.badexample.local")).source_id is None


def test_the_longest_mapped_domain_wins() -> None:
    sources = [rec("nb", "1", "db-01.prod.example.net"), rec("nb", "2", "db-01.example.net")]
    domains = {"local": "example.net", "prod.local": "prod.example.net"}
    assert Matcher(sources, domains=domains).match(rec("x", "a", "db-01.prod.local")).source_id == (
        "1"
    )


def test_an_alias_for_one_host_wins_over_the_domain_mapping() -> None:
    sources = [rec("nb", "1", "web-01.example.net"), rec("nb", "2", "legacy-web.example.net")]
    matcher = Matcher(
        sources,
        aliases={"web-01.example.local": "legacy-web.example.net"},
        domains={"example.local": "example.net"},
    )
    assert matcher.match(rec("icinga", "a", "web-01.example.local")).source_id == "2"
    assert matcher.match(rec("icinga", "b", "web-01.example.net")).source_id == "1"


def test_source_names_are_mapped_too() -> None:
    sources = [rec("nb", "1", "web-01.example.local")]
    matcher = Matcher(sources, domains={"example.local": "example.net"})
    assert matcher.match(rec("icinga", "a", "web-01.example.net")).source_id == "1"
