"""Prometheus: which machines are scraped by one job (node_exporter, mysqld_exporter, ...) and
whether that scrape works, read with one query of the `up` metric.

Checked against https://prometheus.io/docs/prometheus/latest/querying/api/ in October 2026
(Prometheus 3.15). The query API also exists on Thanos, Grafana Mimir and Grafana Cloud, so the
adapter works there too; Prometheus' targets API does not.

Options, besides the shared ones in adapters/http.py:
  url            e.g. http://prometheus.example.net:9090 (Mimir: with its /prometheus prefix)
  job            the scrape job, default node; the query is then up{job="node"}
  query          a query of your own instead, e.g. up{job="node", env="prod"}; it must return
                 an instant vector of up-like series (value 1 = scraped fine)
  host_label     the label that names the machine, default instance. Change it when instance
                 names the exporter rather than the machine, e.g. with one central exporter.
  username       with password_env or password_file: basic auth (Prometheus' web config)
  token_env      or token_file: a bearer token, for a reverse proxy in front of Prometheus
Without these, no login is sent, which is common for a Prometheus inside the network. Its query
API only reads.

For node_exporter and mysqld_exporter, define two systems, e.g. prom-node (job: node) and
prom-mysql (job: mysql), and require state up from each in a rule.

Each series becomes a Record:
  native_id   target:<job>/<instance>
  name        the host in the host label, without port: web-01.example.net:9100 gives
              web-01.example.net, 192.0.2.11:9100 an IP, [2001:db8::1]:9100 an IPv6 address
  state       up (the scrape works) or down (up is 0). A machine without any series is not
              scraped at all, so it is missing.
  attributes  job, instance
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
from pydantic import SecretStr, model_validator

from ..models import Record
from .base import Adapter, AdapterError, parse_options, read_secret, register
from .http import Api, HttpOptions

PATH = "/api/v1/query"


class PrometheusOptions(HttpOptions):
    job: str = "node"
    query: str | None = None
    host_label: str = "instance"
    username: str | None = None
    password_env: str | None = None
    password_file: Path | None = None

    @model_validator(mode="after")
    def _one_login(self) -> PrometheusOptions:
        password = self.password_env is not None or self.password_file is not None
        if self.username is None:
            if password:
                raise ValueError("password_env or password_file needs a username")
            return self
        if not password:
            raise ValueError("a username needs password_env or password_file")
        if self.password_env is not None and self.password_file is not None:
            raise ValueError("set password_env or password_file, not both")
        if self.token_env is not None or self.token_file is not None:
            raise ValueError("use a username and password, or a token, not both")
        return self

    def login(self, system: str) -> tuple[str, SecretStr] | None:
        """Basic auth for Api(basic=...), or None. Call it from fetch()."""
        if self.username is None:
            return None
        password = read_secret(system, "password", self.password_env, self.password_file)
        if password is None:  # the validator makes sure that one of the two is set
            raise AdapterError(system, "set password_env or password_file")
        return self.username, password


@register("prometheus")
class Prometheus(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, PrometheusOptions, options)

    def fetch(self) -> list[Record]:
        query = self.settings.query or f"up{{job={json.dumps(self.settings.job)}}}"
        with Api(self.name, self.settings, basic=self.settings.login(self.name)) as api:
            # Prometheus answers a query it cannot run with 400 or 422 and an error envelope
            answer = api.get(PATH, {"query": query}, accept={400, 422})
        if isinstance(answer, dict) and answer.get("status") == "error":
            raise AdapterError(
                self.name,
                f"GET {PATH}: Prometheus rejected the query "
                f"({answer.get('errorType') or 'error'}); check job or query",
            )
        series = _instant_vector(answer)
        if series is None:
            raise AdapterError(
                self.name,
                f"GET {PATH}: the answer is not a list of series (an instant vector); "
                "check url and query",
            )
        return [self._record(one) for one in series]

    def _record(self, series: Any) -> Record:
        labels = series.get("metric") if isinstance(series, dict) else None
        if not isinstance(labels, dict) or not labels.get(self.settings.host_label):
            raise AdapterError(
                self.name,
                f"GET {PATH}: a series without the label {self.settings.host_label}; "
                "check host_label",
            )
        target = str(labels[self.settings.host_label])
        job = str(labels.get("job") or "")
        instance = str(labels.get("instance") or target)
        return Record(
            system=self.name,
            native_id=f"target:{job}/{instance}",
            name=host_of(target),
            state="up" if _is_one(series.get("value")) else "down",
            attributes={"job": job, "instance": instance},
        )


def _instant_vector(answer: Any) -> list[Any] | None:
    """The series of an instant-vector answer, or None for any other answer."""
    data = answer.get("data") if isinstance(answer, dict) else None
    if not isinstance(data, dict) or data.get("resultType") != "vector":
        return None
    series = data.get("result")
    return series if isinstance(series, list) else None


def host_of(target: str) -> str:
    """The machine in an instance label: web-01:9100 gives web-01, [2001:db8::1]:9100 gives
    2001:db8::1, a URL its host; a label without a port is the host itself."""
    target = target.strip()
    if "://" in target:
        return httpx.URL(target).host
    if target.startswith("[") and "]" in target:
        return target[1 : target.index("]")]
    if target.count(":") == 1:  # host:port; more colons is an IPv6 address without port
        return target.split(":")[0]
    return target


def _is_one(value: Any) -> bool:
    """A sample is [timestamp, "value"], the value as text: up is 1 when the scrape works."""
    try:
        return float(value[1]) == 1.0
    except (TypeError, ValueError, IndexError):
        return False
