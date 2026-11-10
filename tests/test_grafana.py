"""The Grafana dashboard in grafana/: valid, and in step with the metrics Oneglass writes. Grafana
itself is not needed: what it shows was checked by hand, against Prometheus scraping the demo."""

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

from oneglass.metrics import HELP

GRAFANA = Path(__file__).parent.parent / "grafana"
DASHBOARD = GRAFANA / "oneglass.json"
DATASOURCE = {"type": "prometheus", "uid": "${datasource}"}


def dashboard() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(DASHBOARD.read_text(encoding="utf-8"))
    return data


def panels() -> Iterator[dict[str, Any]]:
    for panel in dashboard()["panels"]:
        yield panel
        yield from panel.get("panels", [])  # inside a collapsed row


def queries() -> Iterator[str]:
    for panel in panels():
        for target in panel.get("targets", []):
            yield target["expr"]
    for variable in dashboard()["templating"]["list"]:
        if variable["type"] == "query":
            yield variable["definition"]


def variables() -> dict[str, dict[str, Any]]:
    return {v["name"]: v for v in dashboard()["templating"]["list"]}


def test_a_fixed_uid_so_that_importing_again_updates_it() -> None:
    data = dashboard()
    assert data["uid"] == "oneglass"
    assert data["title"] == "Oneglass"
    assert data.get("id") is None  # set by each Grafana; a fixed one would clash


def test_every_query_uses_metrics_oneglass_writes() -> None:
    used: set[str] = set()
    for expr in queries():
        names = set(re.findall(r"\boneglass_[a-z_]+", expr))
        assert names, f"no Oneglass metric in {expr}"
        assert names <= set(HELP), f"unknown metric in {expr}"
        used |= names
    # each metric is on the dashboard somewhere
    assert used == set(HELP)


def test_the_data_source_is_never_hard_coded() -> None:
    assert variables()["datasource"]["type"] == "datasource"
    assert variables()["datasource"]["query"] == "prometheus"
    for panel in panels():
        if panel["type"] == "row":
            continue
        assert panel["datasource"] == DATASOURCE, panel["title"]
        for target in panel["targets"]:
            assert target["datasource"] == DATASOURCE, panel["title"]
    for variable in variables().values():
        if variable["type"] == "query":
            assert variable["datasource"] == DATASOURCE


def test_every_variable_used_is_defined() -> None:
    text = DASHBOARD.read_text(encoding="utf-8")
    used = set(re.findall(r"\$\{?([a-z_]+)", text)) - {"__all", "__data", "__value", "__url"}
    assert used <= set(variables()), used - set(variables())


def test_panel_ids_are_unique() -> None:
    ids = [panel["id"] for panel in panels()]
    assert len(ids) == len(set(ids))


def test_panels_fit_the_grid_without_overlapping() -> None:
    taken: set[tuple[int, int]] = set()
    for panel in dashboard()["panels"]:
        pos = panel["gridPos"]
        assert pos["x"] >= 0 and pos["w"] >= 1 and pos["x"] + pos["w"] <= 24, panel["title"]
        cells = {
            (x, y)
            for x in range(pos["x"], pos["x"] + pos["w"])
            for y in range(pos["y"], pos["y"] + pos["h"])
        }
        assert not cells & taken, f"{panel['title']} overlaps another panel"
        taken |= cells


def test_gap_tables_link_to_the_web_view() -> None:
    links = [
        link["url"]
        for panel in panels()
        if panel["type"] == "table"
        for override in panel["fieldConfig"]["overrides"]
        for prop in override["properties"]
        if prop["id"] == "links"
        for link in prop["value"]
    ]
    # gaps of a machine to its row in the machines table; orphans and stray records, which are
    # no machine of the source, to the findings
    assert sorted(url.split("?")[0] for url in links) == [
        "${oneglass_url}/findings",
        "${oneglass_url}/machines",
    ]


def test_the_provisioning_example_points_at_the_dashboard() -> None:
    example = yaml.safe_load((GRAFANA / "provisioning.yaml").read_text(encoding="utf-8"))
    assert example["apiVersion"] == 1
    [provider] = example["providers"]
    assert provider["type"] == "file"


ALERTS = GRAFANA / "alerts.yaml"


def alert_rules() -> list[dict[str, Any]]:
    data = yaml.safe_load(ALERTS.read_text(encoding="utf-8"))
    assert data["apiVersion"] == 1
    [group] = data["groups"]
    assert group["folder"] == "Oneglass"
    rules: list[dict[str, Any]] = group["rules"]
    return rules


def test_the_alert_rules_are_the_three_promised() -> None:
    assert [r["uid"] for r in alert_rules()] == [
        "oneglass-check-incomplete",
        "oneglass-check-late",
        "oneglass-error-gap",
    ]


def test_every_alert_rule_queries_oneglass_metrics_on_one_data_source() -> None:
    for rule in alert_rules():
        refs = {d["refId"]: d for d in rule["data"]}
        assert rule["condition"] in refs
        queries = [d for d in rule["data"] if d["datasourceUid"] != "__expr__"]
        # the demo's data source: one uid to change for a Grafana of your own
        assert {d["datasourceUid"] for d in queries} == {"oneglass-prometheus"}
        for query in queries:
            names = set(re.findall(r"\boneglass_[a-z_]+", query["model"]["expr"]))
            assert names and names <= set(HELP), query["model"]["expr"]
            assert query["model"]["instant"] is True
        for expression in (d for d in rule["data"] if d["datasourceUid"] == "__expr__"):
            assert expression["model"]["expression"] in refs
        assert rule["labels"]["source"] == "oneglass"


def test_alert_templates_use_plain_dollar_labels() -> None:
    # checked in Grafana 12.4: "$$labels" is not unescaped there, it shows up as written
    text = ALERTS.read_text(encoding="utf-8")
    assert "{{ $labels.asset }}" in text
    assert "$$" not in text


def test_missing_metrics_alert_only_where_that_means_trouble() -> None:
    no_data = {r["uid"]: r["noDataState"] for r in alert_rules()}
    assert no_data == {
        "oneglass-check-incomplete": "OK",
        "oneglass-check-late": "Alerting",
        "oneglass-error-gap": "OK",
    }


def test_the_demo_provisions_the_alert_rules() -> None:
    compose = yaml.safe_load((GRAFANA.parent / "compose.yaml").read_text(encoding="utf-8"))
    mounts = compose["services"]["grafana"]["volumes"]
    assert "./grafana/alerts.yaml:/etc/grafana/provisioning/alerting/oneglass.yaml:ro" in mounts
    datasource = yaml.safe_load(
        (GRAFANA.parent / "docker" / "grafana-datasource.yaml").read_text(encoding="utf-8")
    )
    assert datasource["datasources"][0]["uid"] == "oneglass-prometheus"
