"""Atlassian Assets (Jira Service Management Assets, formerly Insight) on Jira Cloud: the objects
an AQL query selects, e.g. every server and virtual machine.

Checked against the Assets REST API's OpenAPI spec and Atlassian's Cloud docs in October 2026:
POST /object/aql (the GET /aql/objects and navlist endpoints are deprecated), paged by startAt
and maxResults until isLast; the attribute names come in the answer's objectTypeAttributes.

Options, besides the shared ones in adapters/http.py:
  url                  the Jira site, e.g. https://example.atlassian.net (only to find the
                       Assets workspace; the objects come from api.atlassian.com)
  username             the Atlassian account's email
  password_env         or password_file: its API token (id.atlassian.com, Security, API tokens).
                       Tokens expire, a year by default.
  cloud_id             only with a scoped API token, which must go through
                       api.atlassian.com/ex/jira/<cloud id>; scope read:cmdb-object:jira (and
                       read:servicedesk-request for the workspace lookup)
  workspace_id         skips the lookup on the site
  aql                  which objects, default: objectType in ("Server", "Virtual Machine")
  hostname_attributes  attribute names, case does not matter; defaults: Hostname, FQDN, DNS Name
  ip_attributes        IP Address, IP
  mac_attributes       MAC Address
  status_attributes    Status, Operational status
  page_size            objects per request, default 50

The account reads with its own rights: give it the Assets "User" role and "Object schema users"
on the schema (that this is the least that reads through the API is not documented). Objects
the account may not see are silently left out, and would show up as missing.

Each object becomes a Record:
  native_id   object:<object key>, e.g. object:ITAM-101
  name        its label (the Name attribute, usually)
  hostnames, ips, macs  from the attributes above
  state       the first status value, in lowercase (e.g. in use), or present without one
  attributes  object_type, key, and status as Assets shows it
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from typing import Any

from pydantic import Field, field_validator

from ..models import AttrValue, Record
from .base import Adapter, AdapterError, parse_options, register
from .http import MAX_PAGES, Api, BasicAuthOptions

log = logging.getLogger(__name__)

API = "https://api.atlassian.com"
ID = re.compile(r"[A-Za-z0-9-]+")  # goes into the URL path as it is
HINTS = {
    401: "check the account email and API token (tokens expire; a scoped token also needs "
    "cloud_id)",
    403: "check what the user may read: the Object schema users role on the schema",
}


class AssetsOptions(BasicAuthOptions):
    cloud_id: str | None = None
    workspace_id: str | None = None
    aql: str = Field(default='objectType in ("Server", "Virtual Machine")', min_length=1)
    hostname_attributes: list[str] = Field(default_factory=lambda: ["Hostname", "FQDN", "DNS Name"])
    ip_attributes: list[str] = Field(default_factory=lambda: ["IP Address", "IP"])
    mac_attributes: list[str] = Field(default_factory=lambda: ["MAC Address"])
    status_attributes: list[str] = Field(default_factory=lambda: ["Status", "Operational status"])
    page_size: int = Field(default=50, gt=0)

    @field_validator("cloud_id", "workspace_id")
    @classmethod
    def _id(cls, value: str | None) -> str | None:
        if value is not None and not ID.fullmatch(value):
            raise ValueError("only letters, digits and dashes")
        return value


@register("atlassian-assets")
class AtlassianAssets(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, AssetsOptions, options)

    def fetch(self) -> list[Record]:
        login = self.settings.login(self.name)
        workspace = self.settings.workspace_id
        if workspace is None:
            with Api(self.name, self.settings, basic=login, hints=HINTS) as site:
                workspace = self._workspace(site)
        prefix = f"/ex/jira/{self.settings.cloud_id}" if self.settings.cloud_id else ""
        base = f"{API}{prefix}/jsm/assets/workspace/{workspace}/v1"
        options = self.settings.model_copy(update={"url": base})
        with Api(self.name, options, basic=login, hints=HINTS) as assets:
            return list(self._objects(assets))

    def _workspace(self, site: Api) -> str:
        answer = site.get("/rest/servicedeskapi/assets/workspace")
        values = answer.get("values") if isinstance(answer, dict) else None
        if not values:
            raise AdapterError(
                self.name,
                "the site has no Assets workspace; Assets comes with paid Jira and Jira Service "
                "Management plans",
            )
        workspace = str(values[0].get("workspaceId", ""))
        if not ID.fullmatch(workspace):
            raise AdapterError(self.name, "the site answered with no usable workspace id")
        return workspace

    def _objects(self, api: Api) -> Iterator[Record]:
        start = 0
        nameless = 0  # objects without key or id: they would all share one native id
        for _ in range(MAX_PAGES):
            page = api.post(
                "/object/aql",
                json={"qlQuery": self.settings.aql},
                params={
                    "startAt": start,
                    "maxResults": self.settings.page_size,
                    "includeAttributes": "true",
                },
            )
            if not isinstance(page, dict) or not isinstance(page.get("values"), list):
                raise AdapterError(self.name, "POST /object/aql: the answer has no list of objects")
            names = {
                str(a.get("id")): str(a.get("name", "")).lower()
                for a in page.get("objectTypeAttributes") or []
            }
            for obj in page["values"]:
                if obj.get("objectKey") or obj.get("id"):
                    yield self._record(obj, names)
                else:
                    nameless += 1
            start += len(page["values"])
            # isLast came as a string in Atlassian's own example: accept both
            if not page["values"] or str(page.get("isLast", page.get("last"))).lower() == "true":
                if nameless:
                    log.warning(
                        "%s: %d objects without a key or id were left out", self.name, nameless
                    )
                return
        raise AdapterError(self.name, f"still more objects after {MAX_PAGES} pages")

    def _record(self, obj: dict[str, Any], names: dict[str, str]) -> Record:
        values: dict[str, list[str]] = {}
        for attribute in obj.get("attributes") or []:
            name = names.get(str(attribute.get("objectTypeAttributeId")), "")
            for value in attribute.get("objectAttributeValues") or []:
                text = value.get("displayValue") or value.get("value")
                if text not in (None, ""):
                    values.setdefault(name, []).append(str(text).strip())

        def pick(attributes: list[str]) -> list[str]:
            return [v for a in attributes for v in values.get(a.lower(), [])]

        key = str(obj.get("objectKey") or obj.get("id", ""))
        statuses = pick(self.settings.status_attributes)
        attributes: dict[str, AttrValue] = {
            "object_type": str((obj.get("objectType") or {}).get("name", "")),
            "key": key,
        }
        if statuses:
            attributes["status"] = statuses[0]
        return Record(
            system=self.name,
            native_id=f"object:{key}",
            name=str(obj.get("label", "")),
            hostnames=pick(self.settings.hostname_attributes),
            ips=pick(self.settings.ip_attributes),
            macs=pick(self.settings.mac_attributes),
            state=statuses[0].lower() if statuses else "present",
            attributes=attributes,
        )
