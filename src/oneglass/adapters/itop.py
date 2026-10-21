"""iTop: the configuration items (CIs) of virtual machines, read through iTop's REST/JSON API.

Checked against the iTop 3.3.0 docs and source, and the 3.2 LTS docs, in October 2026 (REST API
version 1.4, in iTop since 2.7).

Options, besides the shared ones in adapters/http.py:
  url            iTop's root, e.g. https://itop.example.net or https://example.net/itop
  classes        the CI classes to read, default [VirtualMachine]; e.g. add Server
  username       with password_env or password_file: an iTop user (basic auth), or
  token_env      or token_file: a personal token (iTop 3.1 and later, if tokens are enabled)
  page_size      CIs per request, default 500

The user needs two profiles: "REST Services User", which allows the REST API at all, and one
that only reads, since no standard profile is read-only. iTop's docs have one, "Read-Only No
Portal Access" (read and bulk read on every class). Do not limit the user to some organizations:
iTop then silently leaves out the CIs of the others, which would show up as missing.

Obsolete CIs are read too, with state obsolete. A rule such as require: {system: itop, state:
[production, implementation]} then shows a running VM whose only CI is obsolete as unhealthy.

Each CI becomes a Record:
  native_id   ci:<class>::<key>
  name        name. iTop does not keep names unique (only per organization and host), so the
              same name twice is ambiguous for the other systems.
  ips         managementip
  state       status: production, implementation, stock or obsolete
  attributes  class, status, organization, virtual_host, os_family
"""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import Field, field_validator, model_validator

from ..models import AttrValue, Record
from .base import Adapter, AdapterError, parse_options, register
from .http import MAX_PAGES, Api, LoginOptions

PATH = "/webservices/rest.php"
FIELDS = "name,managementip,status,organization_name,virtualhost_name,osfamily_name"
CLASS_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]*")  # it goes into an OQL query as it is
ERRORS = {  # iTop answers with HTTP 200 and one of these codes in the body
    1: "iTop refused the login or the read (code 1); check the user or token, its REST Services "
    "User profile and its read rights",
    10: "iTop does not speak REST API 1.4 (code 10); it needs iTop 2.7 or later",
    100: "iTop could not answer (code 100); check classes, and iTop's log",
}


class ItopOptions(LoginOptions):
    classes: list[str] = Field(default_factory=lambda: ["VirtualMachine"])
    page_size: int = Field(default=500, gt=0)

    @field_validator("classes")
    @classmethod
    def _class_names(cls, classes: list[str]) -> list[str]:
        if not classes:
            raise ValueError("give at least one class")
        if not all(CLASS_NAME.fullmatch(name) for name in classes):
            raise ValueError("use iTop class names such as VirtualMachine or Server")
        return classes

    @model_validator(mode="after")
    def _login_required(self) -> ItopOptions:
        if self.username is None and self.token_env is None and self.token_file is None:
            raise ValueError(
                "set username with password_env or password_file, or token_env or token_file"
            )
        return self


@register("itop")
class Itop(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, ItopOptions, options)

    def fetch(self) -> list[Record]:
        login = self.settings.login(self.name)
        with Api(self.name, self.settings, basic=login, token_header="Auth-Token") as api:
            return [record for name in self.settings.classes for record in self._read(api, name)]

    def _read(self, api: Api, class_name: str) -> list[Record]:
        size = self.settings.page_size
        records: list[Record] = []
        for page in range(1, MAX_PAGES + 1):
            request = {
                "operation": "core/get",
                "class": class_name,
                "key": f"SELECT {class_name}",
                "output_fields": FIELDS,
                "limit": size,
                "page": page,
            }
            answer = api.post(f"{PATH}?version=1.4", data={"json_data": json.dumps(request)})
            cis = self._objects(answer)
            records += [self._record(ci) for ci in cis]
            # fewer than asked for: the last page. More: this iTop ignores paging and sent all.
            if len(cis) != size:
                return records
        raise AdapterError(
            self.name, f"POST {PATH}: still more pages after {MAX_PAGES}; paging does not end"
        )

    def _objects(self, answer: Any) -> list[Any]:
        if not isinstance(answer, dict) or "code" not in answer:
            raise AdapterError(self.name, f"POST {PATH}: the answer is not iTop's; check url")
        code = answer["code"]
        if code != 0:
            hint = ERRORS.get(code, f"iTop answered with error code {code}; check url")
            raise AdapterError(self.name, f"POST {PATH}: {hint}")
        objects = answer.get("objects") or {}  # null when nothing matches
        if not isinstance(objects, dict):
            raise AdapterError(self.name, f"POST {PATH}: the answer is not iTop's; check url")
        return list(objects.values())

    def _record(self, ci: Any) -> Record:
        fields = ci.get("fields") if isinstance(ci, dict) else None
        if not isinstance(fields, dict) or not ci.get("key") or not fields.get("name"):
            raise AdapterError(self.name, f"POST {PATH}: a CI without key or name; check url")
        class_name = str(ci.get("class") or "")
        status = str(fields.get("status") or "none")
        attributes: dict[str, AttrValue] = {"class": class_name, "status": status}
        for key, field in (
            ("organization", "organization_name"),
            ("virtual_host", "virtualhost_name"),
            ("os_family", "osfamily_name"),
        ):
            if fields.get(field):
                attributes[key] = str(fields[field])
        ip = str(fields.get("managementip") or "").strip()
        return Record(
            system=self.name,
            native_id=f"ci:{class_name}::{ci['key']}",
            name=str(fields["name"]),
            ips=[ip] if ip else [],
            state=status,
            attributes=attributes,
        )
