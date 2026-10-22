"""Config loading and validation: mistakes must be errors, never a silent "all clear"."""

from collections.abc import Callable
from ipaddress import ip_network
from pathlib import Path

import pytest

from oneglass.config import ConfigError, load_config, parse_yaml
from oneglass.engine import run

WriteConfig = Callable[[str], Path]

BASE = """
source: netbox
systems:
  netbox: {type: demo-source}
  icinga: {type: demo-icinga}
"""


@pytest.mark.parametrize(
    ("text", "key"),
    [
        (BASE + "rule:\n  - {id: r, require: {system: icinga}}\n", "rule"),
        (BASE + "orphan: [icinga]\n", "orphan"),
        ("source: netbox\nsystems:\n  netbox: {type: demo-source, option: {}}\n", "option"),
        (
            BASE + "rules:\n  - {id: r, apply_to: {role: prod}, require: {system: icinga}}\n",
            "apply_to",
        ),
        (BASE + "rules:\n  - {id: r, require: {system: icinga, states: [present]}}\n", "states"),
        (BASE + "matching: {ignore_ip: []}\n", "ignore_ip"),
    ],
    ids=["top level", "top level list", "system", "rule", "requirement", "matching"],
)
def test_unknown_keys_are_rejected(write_config: WriteConfig, text: str, key: str) -> None:
    with pytest.raises(ConfigError, match=rf"\b{key}\b"):
        load_config(write_config(text))


def test_duplicate_rule_ids_are_rejected(write_config: WriteConfig) -> None:
    text = (
        BASE
        + "rules:\n  - {id: r, require: {system: icinga}}\n  - {id: r, require: {system: icinga}}\n"
    )
    with pytest.raises(ConfigError, match="rule id 'r' is used more than once"):
        load_config(write_config(text))


@pytest.mark.parametrize("rule_id", ["orphan", "unavailable", "ambiguous"])
def test_rule_ids_used_by_the_engine_are_reserved(write_config: WriteConfig, rule_id: str) -> None:
    text = BASE + f"rules:\n  - {{id: {rule_id}, require: {{system: icinga}}}}\n"
    with pytest.raises(ConfigError, match=f"rule id '{rule_id}' is reserved"):
        load_config(write_config(text))


SECRET = "s3cr3t-do-not-print"


@pytest.mark.parametrize(
    "options",
    [
        f"{{token: {SECRET}}}",
        f"{{Password: {SECRET}}}",
        f"{{api-key: {SECRET}}}",
        f"{{client_secret: {SECRET}}}",
        f"{{auth: {{access_token: {SECRET}}}}}",
        f"{{headers: [{{private_key: {SECRET}}}]}}",
    ],
    ids=["token", "Password", "api-key", "client_secret", "nested", "in a list"],
)
def test_secrets_in_the_config_are_rejected(write_config: WriteConfig, options: str) -> None:
    text = f"source: netbox\nsystems:\n  netbox: {{type: demo-source, options: {options}}}\n"
    with pytest.raises(ConfigError) as info:
        load_config(write_config(text))
    message = str(info.value)
    assert "looks like a secret" in message
    assert "token_env" in message and "token_file" in message
    assert SECRET not in message


@pytest.mark.parametrize(
    "options", ["{token_env: NETBOX_TOKEN}", "{token_file: /run/secrets/netbox}", "{tokens: 3}"]
)
def test_secret_references_are_fine(write_config: WriteConfig, options: str) -> None:
    text = f"source: netbox\nsystems:\n  netbox: {{type: demo-source, options: {options}}}\n"
    load_config(write_config(text))


@pytest.mark.parametrize(
    "text",
    [
        # wrong type for options
        f"source: netbox\nsystems:\n  netbox: {{type: demo-source, options: {SECRET}}}\n",
        # misspelt key next to a value
        f"source: netbox\nsystems:\n  netbox: {{typ: {SECRET}}}\n",
        # the whole file is a string
        f"{SECRET}\n",
    ],
    ids=["wrong type", "unknown key", "not a mapping"],
)
def test_validation_errors_never_print_input_values(write_config: WriteConfig, text: str) -> None:
    with pytest.raises(ConfigError) as info:
        load_config(write_config(text))
    assert SECRET not in str(info.value)


def test_yaml_errors_give_the_position_but_not_the_line(write_config: WriteConfig) -> None:
    # PyYAML's own message quotes the broken line, which could hold a pasted token
    text = f'source: netbox\nsystems:\n  netbox: {{type: demo-source, options: {{x: "{SECRET}}}\n'
    with pytest.raises(ConfigError, match=r"line \d+, column \d+") as info:
        load_config(write_config(text))
    assert SECRET not in str(info.value)


def test_unknown_key_message_is_plain(write_config: WriteConfig) -> None:
    with pytest.raises(ConfigError) as info:
        load_config(write_config(BASE + "rule: []\n"))
    assert "  rule: unknown key, check the spelling" in str(info.value)


UMLAUT_CONFIG = (
    BASE + "rules:\n  - {id: r, description: Prüfung für Icinga, require: {system: icinga}}\n"
)


def test_config_is_read_as_utf8(tmp_path: Path) -> None:
    # Windows would otherwise decode with its locale code page (cp1252) and garble the text
    path = tmp_path / "oneglass.yaml"
    path.write_bytes(UMLAUT_CONFIG.encode("utf-8"))
    assert load_config(path).rules[0].description == "Prüfung für Icinga"


def test_utf8_with_byte_order_mark_is_fine(tmp_path: Path) -> None:
    # Notepad and PowerShell's Out-File -Encoding utf8 write one
    path = tmp_path / "oneglass.yaml"
    path.write_bytes(UMLAUT_CONFIG.encode("utf-8-sig"))
    assert load_config(path).rules[0].description == "Prüfung für Icinga"


def test_a_file_that_is_not_utf8_is_a_clear_error(tmp_path: Path) -> None:
    # Windows PowerShell 5.1 writes UTF-16 with `>`
    path = tmp_path / "oneglass.yaml"
    path.write_bytes(BASE.encode("utf-16"))
    with pytest.raises(ConfigError, match="is not UTF-8 text; save it as UTF-8"):
        load_config(path)


def test_an_empty_file_is_a_clear_error(write_config: WriteConfig) -> None:
    with pytest.raises(ConfigError, match="the file is empty"):
        load_config(write_config(""))


def test_short_names_default_to_auto(write_config: WriteConfig) -> None:
    assert load_config(write_config(BASE)).matching.short_names == "auto"


def test_short_names_off_survives_yaml(write_config: WriteConfig) -> None:
    # a bare `off` is text (YAML 1.1 would read it as false)
    text = BASE + "matching: {short_names: off}\n"
    assert load_config(write_config(text)).matching.short_names == "off"


def test_short_names_rejects_other_values(write_config: WriteConfig) -> None:
    with pytest.raises(
        ConfigError, match=r"matching\.short_names: Input should be 'auto' or 'off'"
    ):
        load_config(write_config(BASE + "matching: {short_names: sometimes}\n"))


def test_ignore_ips_are_networks(write_config: WriteConfig) -> None:
    config = load_config(
        write_config(BASE + "matching: {ignore_ips: [10.99.0.0/16, 'fd00::/8']}\n")
    )
    assert config.matching.ignore_ips == [ip_network("10.99.0.0/16"), ip_network("fd00::/8")]


def test_ignore_ips_must_be_networks(write_config: WriteConfig) -> None:
    with pytest.raises(ConfigError, match=r"matching\.ignore_ips\.1: ") as info:
        load_config(write_config(BASE + "matching: {ignore_ips: [10.99.0.0/16, 10.0.0.0/33]}\n"))
    assert "10.0.0.0/33" not in str(info.value)


def test_domain_mappings_are_normalized(write_config: WriteConfig) -> None:
    text = BASE + "matching: {domains: {Example.LOCAL.: .example.net, corp: corp.example.net}}\n"
    config = load_config(write_config(text))
    assert config.matching.domains == {"example.local": "example.net", "corp": "corp.example.net"}


@pytest.mark.parametrize(
    ("domains", "problem"),
    [
        ("{'exa mple.local': example.net}", "every key and value must be a domain name"),
        ("{example.local: ''}", "every key and value must be a domain name"),
        ("{'*.local': example.net}", "every key and value must be a domain name"),
        ("{example.net: Example.NET}", "a domain is mapped to itself"),
        ("{a.local: b.local, b.local: example.net}", "map each one straight to the last"),
    ],
)
def test_domain_mappings_must_make_sense(
    domains: str, problem: str, write_config: WriteConfig
) -> None:
    with pytest.raises(ConfigError, match=r"matching\.domains: ") as info:
        load_config(write_config(BASE + f"matching: {{domains: {domains}}}\n"))
    assert problem in str(info.value)


@pytest.mark.parametrize(
    ("text", "value"),
    [
        # YAML 1.1 would turn all of these into something else; they must stay text
        ("yes", "yes"),
        ("No", "No"),
        ("on", "on"),
        ("OFF", "OFF"),
        ("True", "True"),
        ("FALSE", "FALSE"),
        ("52:54:00:12:34:56", "52:54:00:12:34:56"),  # base 60: 41135085296
        ("1:30", "1:30"),  # base 60: 90
        ("010", "010"),  # octal: 8
        ("2026-10-20", "2026-10-20"),  # a date object
        # these keep their plain meaning
        ("true", True),
        ("false", False),
        ("30", 30),
        ("-5", -5),
        ("0", 0),
        ("2.5", 2.5),
        ("~", None),
        ("null", None),
        ("'yes'", "yes"),
    ],
)
def test_yaml_values_mean_what_they_look_like(text: str, value: object) -> None:
    assert parse_yaml(f"x: {text}") == {"x": value}


def test_the_source_can_be_a_list(write_config: WriteConfig) -> None:
    text = BASE.replace("source: netbox", "source: [netbox, icinga]")
    assert load_config(write_config(text)).sources == ["netbox", "icinga"]


def test_a_single_source_is_a_list_of_one(write_config: WriteConfig) -> None:
    assert load_config(write_config(BASE)).sources == ["netbox"]


@pytest.mark.parametrize(
    ("source", "message"),
    [
        ("[netbox, ghost]", "source 'ghost' is not defined under systems"),
        ("[netbox, netbox]", "source 'netbox' is listed twice"),
        ("[]", "give at least one source"),
    ],
)
def test_bad_source_lists_are_rejected(
    write_config: WriteConfig, source: str, message: str
) -> None:
    text = BASE.replace("source: netbox", f"source: {source}")
    with pytest.raises(ConfigError, match=message):
        load_config(write_config(text))


def test_a_rule_cannot_require_one_of_the_sources(write_config: WriteConfig) -> None:
    text = BASE.replace("source: netbox", "source: [netbox, icinga]")
    text += "rules: [{id: r, require: {system: icinga}}]\n"
    with pytest.raises(
        ConfigError, match="requires system 'icinga', which is not a defined system"
    ):
        load_config(write_config(text))


def test_two_systems_of_the_same_type_are_allowed(write_config: WriteConfig) -> None:
    text = """
source: netbox
systems:
  netbox: {type: demo-source}
  icinga-a: {type: demo-icinga}
  icinga-b: {type: demo-icinga}
rules:
  - {id: a, applies_to: {role: prod}, require: {system: icinga-a}}
  - {id: b, applies_to: {role: prod}, require: {system: icinga-b}}
"""
    report = run(load_config(write_config(text)))
    assert {(f.rule_id, f.asset) for f in report.gaps} == {
        ("a", "vault-01.example.net"),
        ("a", "db-01.example.net"),
        ("b", "db-01.example.net"),
        ("b", "vault-01.example.net"),
    }


def test_relative_file_options_are_relative_to_the_config_file(tmp_path: Path) -> None:
    # cron or a service may run Oneglass from another folder
    folder = tmp_path / "etc"
    folder.mkdir()
    path = folder / "oneglass.yaml"
    path.write_text(
        "source: nb\n"
        "systems:\n"
        "  nb: {type: manual, options: {file: machines.yaml}}\n"
        "  hc: {type: hetzner-cloud, options: {token_file: secrets/hcloud, ca_file: ca/x.crt}}\n",
        encoding="utf-8",
    )
    systems = load_config(path).systems
    assert systems["nb"].options["file"] == str(folder / "machines.yaml")
    assert systems["hc"].options["token_file"] == str(folder / "secrets" / "hcloud")
    assert systems["hc"].options["ca_file"] == str(folder / "ca" / "x.crt")


def test_a_home_folder_in_a_file_option(write_config: WriteConfig) -> None:
    text = "source: nb\nsystems:\n  nb: {type: manual, options: {file: ~/machines.yaml}}\n"
    options = load_config(write_config(text)).systems["nb"].options
    assert options["file"] == str(Path.home() / "machines.yaml")


def test_absolute_file_options_stay_as_they_are(write_config: WriteConfig, tmp_path: Path) -> None:
    absolute = str(tmp_path / "machines.yaml")
    text = f"source: nb\nsystems:\n  nb: {{type: manual, options: {{file: '{absolute}'}}}}\n"
    assert load_config(write_config(text)).systems["nb"].options["file"] == absolute


def test_a_relative_config_path_still_gives_absolute_file_options(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # oneglass check --config oneglass.yaml: the path must not depend on the folder later on
    (tmp_path / "oneglass.yaml").write_text(
        "source: nb\nsystems:\n  nb: {type: manual, options: {file: machines.yaml}}\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    options = load_config(Path("oneglass.yaml")).systems["nb"].options
    assert options["file"] == str(tmp_path / "machines.yaml")
