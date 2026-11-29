"""Shared HTTP plumbing for adapters: timeouts, TLS, credentials, paging and errors in one place,
so that every adapter gets them right.

It is read-only: there is no put, patch or delete. post() exists only for APIs that read through
POST (iTop's core/get, Wazuh's login); sign_out() only ends the session sign_in() started.

Options every HTTP adapter accepts (list them in the adapter's docstring too):
  url         base URL of the API, e.g. https://netbox.example.net
  token_env   name of an environment variable that holds the API token
  token_file  path of a file that holds the API token, e.g. a Docker or systemd secret
  timeout     seconds to wait for each answer (default 30)
  verify_tls  false turns certificate checks off and warns on every run (default true)
  ca_file     CA bundle for an internal CA; the better fix than verify_tls: false. Without it the
              certifi bundle is used, not the operating system's certificate store.

An adapter extends HttpOptions with its own options, checks them when it is created and reads
when it fetches:

    class NetboxOptions(HttpOptions):
        tag: str | None = None

    @register("netbox")
    class Netbox(Adapter):
        def __init__(self, name: str, options: dict[str, Any]) -> None:
            super().__init__(name, options)
            self.settings = parse_options(name, NetboxOptions, options)

        def fetch(self) -> list[Record]:
            with Api(self.name, self.settings, scheme="Token") as api:
                return [to_record(vm) for vm in api.follow_next("/api/virtualization/...")]
"""

from __future__ import annotations

import logging
import ssl
from collections.abc import Callable, Collection, Iterator, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

from .base import AdapterError, read_secret

log = logging.getLogger(__name__)

MAX_PAGES = 10_000  # a paged list longer than this is a server that never stops


class HttpOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")  # a typo such as verify_ssl must be an error

    url: str
    token_env: str | None = None
    token_file: Path | None = None
    timeout: float = Field(default=30, gt=0)
    verify_tls: bool = True
    ca_file: Path | None = None

    @field_validator("url")
    @classmethod
    def _http_url(cls, url: str) -> str:
        try:
            parsed = httpx.URL(url)
        except httpx.InvalidURL:
            parsed = httpx.URL()
        if parsed.scheme not in ("http", "https") or not parsed.host:
            raise ValueError("must start with https:// (or http://) and name a host")
        if parsed.query or parsed.fragment:
            raise ValueError(
                "must not contain ?... or #...; a key there would be stored in the config"
            )
        if parsed.userinfo:
            raise ValueError(
                "must not contain a user name or password; use token_env or token_file"
            )
        return url

    @model_validator(mode="after")
    def _consistent(self) -> HttpOptions:
        if self.token_env is not None and self.token_file is not None:
            raise ValueError("set token_env or token_file, not both")
        if self.ca_file is not None and not self.verify_tls:
            raise ValueError("ca_file has no effect with verify_tls: false; drop one of them")
        return self


class BasicAuthOptions(HttpOptions):
    """HttpOptions for systems that sign in with a user name and a password (Icinga, Robot)."""

    username: str
    password_env: str | None = None
    password_file: Path | None = None

    @model_validator(mode="after")
    def _password_not_token(self) -> BasicAuthOptions:
        if self.token_env is not None or self.token_file is not None:
            raise ValueError("this system signs in with username and password_env or password_file")
        if (self.password_env is None) == (self.password_file is None):
            raise ValueError("set password_env or password_file (one of them)")
        return self

    def login(self, system: str) -> tuple[str, SecretStr]:
        """The user name and the password, for Api(basic=...). Call it from fetch()."""
        password = read_secret(system, "password", self.password_env, self.password_file)
        if password is None:  # the validator makes sure that one of the two is set
            raise AdapterError(system, "set password_env or password_file")
        return self.username, password


class LoginOptions(HttpOptions):
    """HttpOptions for systems that take basic auth or a token, or no login (Prometheus, iTop):
    username with password_env or password_file, or token_env or token_file."""

    username: str | None = None
    password_env: str | None = None
    password_file: Path | None = None

    @model_validator(mode="after")
    def _one_login(self) -> LoginOptions:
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
        """Basic auth for Api(basic=...), or None without a username. Call it from fetch()."""
        if self.username is None:
            return None
        password = read_secret(system, "password", self.password_env, self.password_file)
        if password is None:  # the validator makes sure that one of the two is set
            raise AdapterError(system, "set password_env or password_file")
        return self.username, password


class Api:
    """A read-only HTTP client for one system; use it as a context manager. Every failure is an
    AdapterError that names the system, says what to check, and never holds a secret."""

    def __init__(
        self,
        system: str,
        options: HttpOptions,
        *,
        scheme: str = "Bearer",
        basic: tuple[str, SecretStr] | None = None,
        token_header: str | None = None,
        hints: Mapping[int, str] | None = None,
        token: SecretStr | None = None,
    ) -> None:
        """scheme: how the token goes in Authorization (Bearer, Token). token_header: a header
        of its own for the token instead, without scheme (iTop: Auth-Token). hints: what to
        check on a 401 or 403, when the system can say it better than the general words.
        token: one the adapter has read already (to pick the scheme by it); else token_env or
        token_file is read here."""
        self.system = system
        self.timeout = options.timeout
        self._base = str(httpx.URL(options.url).copy_with(query=None, fragment=None))
        self._secrets: list[str] = []  # revealed for a header: masked in every error message
        self._hints = {401: "check the token", 403: "check what the token may read"}
        headers = {"Accept": "application/json"}
        if token is None:
            token = read_secret(system, "token", options.token_env, options.token_file)
        if token is not None:
            if token_header is not None:
                headers[token_header] = self._reveal(token)
            else:
                headers["Authorization"] = f"{scheme} {self._reveal(token)}"
        auth = None
        if basic is not None:
            auth = httpx.BasicAuth(basic[0], self._reveal(basic[1]))
            self._hints = {
                401: "check the username and password",
                403: "check what the user may read",
            }
        self._own_hints = dict(hints or {})  # the adapter's words win over the general ones
        self._hints.update(self._own_hints)
        if httpx.URL(options.url).scheme == "http" and (token is not None or basic is not None):
            secret = "password" if basic is not None else "token"
            log.warning("%s: url is http://, so the %s travels unencrypted", system, secret)
        self._client = httpx.Client(
            base_url=options.url,
            headers=headers,
            auth=auth,
            timeout=options.timeout,
            verify=self._verify(options),
            follow_redirects=False,  # a redirect could carry the token to another host
        )

    def __enter__(self) -> Api:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._client.close()

    def authorize(
        self, token: SecretStr, scheme: str = "Bearer", header: str = "Authorization"
    ) -> None:
        """Use a token obtained at run time, e.g. the JWT Wazuh returns after login. header:
        a header of its own for it instead, without scheme (vCenter: vmware-api-session-id)."""
        value = self._reveal(token)
        self._client.headers[header] = f"{scheme} {value}" if header == "Authorization" else value

    def sign_in(self, path: str, basic: tuple[str, SecretStr]) -> Any:
        """POST to a login endpoint with basic auth for this one request, for APIs that hand out
        a token that way (Wazuh); pass the token to authorize() for the requests after it."""
        self._hints = {
            401: "check the username and password",
            403: "check what the user may read",
            **self._own_hints,
        }
        auth = httpx.BasicAuth(basic[0], self._reveal(basic[1]))
        return self._request("POST", path, (), auth=auth)

    def sign_out(self, path: str) -> None:
        """End the session sign_in() started (vCenter: DELETE /api/session), so that sessions
        do not pile up until the server refuses new ones. The only DELETE there is: it ends
        Oneglass' own session and changes nothing else. Best effort: a failure is ignored."""
        try:
            self._client.request("DELETE", path)
        except httpx.HTTPError:
            pass

    def get(
        self, path: str, params: Mapping[str, Any] | None = None, *, accept: Collection[int] = ()
    ) -> Any:
        """GET a path under url and return the decoded JSON. For a status in `accept` (e.g. a 404
        that means "nothing there"), return the answer instead of raising: JSON, or None."""
        return self._request("GET", path, accept, params=params)

    def try_get(
        self, path: str, params: Mapping[str, Any] | None = None, *, accept: Collection[int]
    ) -> tuple[int | None, Any]:
        """GET for a request whose failure is not the whole system's (one guest of a cluster):
        (status, answer) for a status in `accept` (answer as in get()) or a success, and
        (None, None) when the server does not answer in time or cannot be reached. Anything
        else raises as in get()."""
        try:
            return self._exchange("GET", path, accept, params=params)
        except _Unreachable:
            return None, None

    def post(
        self,
        path: str,
        *,
        json: Any = None,
        data: Mapping[str, Any] | None = None,
        params: Mapping[str, Any] | None = None,
    ) -> Any:
        """POST, for APIs that read through POST only. Never use it to change anything."""
        return self._request("POST", path, (), json=json, data=data, params=params)

    def follow_next(
        self,
        path: str,
        *,
        items: str = "results",
        next_link: str = "next",
        params: Mapping[str, Any] | None = None,
        max_pages: int = MAX_PAGES,
    ) -> Iterator[Any]:
        """The items of a list whose pages link to the next one (NetBox: results, next)."""
        query: Any = params
        for _ in range(max_pages):
            page = self.get(path, query)
            yield from self._list(page, items, path)
            link = page.get(next_link) if isinstance(page, dict) else None
            if not link:
                return
            path, query = self._on_this_server(str(link))
        raise self._error(f"GET {path}: still more pages after {max_pages}; paging does not end")

    def by_offset(
        self,
        path: str,
        *,
        items: str,
        total: str,
        limit: int = 500,
        params: Mapping[str, Any] | None = None,
        max_pages: int = MAX_PAGES,
        check: Callable[[Any], None] | None = None,
    ) -> Iterator[Any]:
        """The items of a list paged by offset and limit (Wazuh: data.affected_items and
        data.total_affected_items). Items, total: dotted paths into the answer. check, if given,
        sees every page first and raises AdapterError for one that must not be used."""
        offset = 0
        for _ in range(max_pages):
            page = self.get(path, {**(params or {}), "offset": offset, "limit": limit})
            if check is not None:
                check(page)
            batch = self._list(page, items, path)
            yield from batch
            offset += len(batch)
            count = dig(page, total)
            # a server may return fewer than asked for (it caps the limit): go by the total
            if not batch or (isinstance(count, int) and offset >= count):
                return
        raise self._error(f"GET {path}: still more pages after {max_pages}; paging does not end")

    def by_page(
        self,
        path: str,
        *,
        items: str,
        next_page: str,
        per_page: int = 50,
        params: Mapping[str, Any] | None = None,
        max_pages: int = MAX_PAGES,
    ) -> Iterator[Any]:
        """The items of a list paged by page number (Hetzner Cloud: servers and
        meta.pagination.next_page, null on the last page). Dotted paths into the answer."""
        number: Any = 1
        for _ in range(max_pages):
            page = self.get(path, {**(params or {}), "page": number, "per_page": per_page})
            yield from self._list(page, items, path)
            number = dig(page, next_page)
            if number is None:
                return
        raise self._error(f"GET {path}: still more pages after {max_pages}; paging does not end")

    def by_continue(
        self,
        path: str,
        *,
        items: str = "items",
        params: Mapping[str, Any] | None = None,
        limit: int = 500,
        max_pages: int = MAX_PAGES,
    ) -> list[Any]:
        """All items of a Kubernetes list, paged with limit and continue (Harvester). A continue
        token expires after about 5 minutes (410); the list is then read once more from the
        start, since continuing would mix two snapshots. That is why this returns a list."""
        for _ in range(2):
            found = self._one_pass(path, items, params, limit, max_pages)
            if found is not None:
                return found
        raise self._error(
            f"GET {path}: the list kept changing while it was read (continue token expired "
            "twice); run again"
        )

    def _one_pass(
        self,
        path: str,
        items: str,
        params: Mapping[str, Any] | None,
        limit: int,
        max_pages: int,
    ) -> list[Any] | None:
        """One read of a Kubernetes list, or None if its continue token expired."""
        found: list[Any] = []
        token: str | None = None
        for _ in range(max_pages):
            query: dict[str, Any] = {**(params or {}), "limit": limit}
            if token:
                query["continue"] = token
            page = self.get(path, query, accept={410} if token else ())
            if token and (
                page is None or (isinstance(page, dict) and page.get("kind") == "Status")
            ):
                return None
            found += self._list(page, items, path)
            token = dig(page, "metadata.continue") or None
            if token is None:
                return found
        raise self._error(f"GET {path}: still more pages after {max_pages}; paging does not end")

    def _request(self, method: str, path: str, accept: Collection[int], **kwargs: Any) -> Any:
        return self._exchange(method, path, accept, **kwargs)[1]

    def _exchange(
        self, method: str, path: str, accept: Collection[int], **kwargs: Any
    ) -> tuple[int, Any]:
        """The status and decoded JSON of a request; an AdapterError for anything else."""
        where = f"{method} {path.split('?')[0]}"  # a query string can hold secrets: never shown
        try:
            response = self._client.request(method, path, **kwargs)
        except httpx.TimeoutException as exc:
            raise self._error(
                f"no answer to {where} within {self.timeout:g}s; check url, or raise timeout",
                _Unreachable,
            ) from exc
        except httpx.ConnectError as exc:
            if "mismatch, certificate is not valid for" in str(exc):
                raise self._error(
                    f"the TLS certificate of {self._base} is made out to another name; "
                    "use the name in the certificate in url"
                ) from exc
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                raise self._error(
                    f"the TLS certificate of {self._base} could not be verified; "
                    "set ca_file to your CA bundle"
                ) from exc
            raise self._error(
                f"cannot connect to {self._base}: {_first_line(exc)}", _Unreachable
            ) from exc
        except httpx.HTTPError as exc:
            raise self._error(f"{where} failed: {type(exc).__name__}: {_first_line(exc)}") from exc
        status = response.status_code
        if status in accept:
            try:
                return status, response.json()
            except ValueError:
                return status, None
        if response.is_redirect:
            raise self._error(
                f"HTTP {status} from {where}: the server redirects; "
                "set url to where it redirects to"
            )
        if status in (401, 403):
            raise self._error(f"HTTP {status} from {where}: {self._hints[status]}")
        if status == 404:
            raise self._error(
                f"HTTP 404 from {where}: check url, and that this API version has that path"
            )
        if status == 429:
            raise self._error(
                f"HTTP 429 from {where}: rate limited; run less often, or try again later"
            )
        if response.is_error:
            raise self._error(f"HTTP {status} from {where}")
        try:
            return status, response.json()
        except ValueError as exc:
            raise self._error(f"{where} did not return JSON; check url") from exc

    def _list(self, page: Any, items: str, path: str) -> list[Any]:
        found = dig(page, items)
        if not isinstance(found, list):
            raise self._error(f"GET {path}: the answer has no list at '{items}'; check url")
        return found

    def _on_this_server(self, link: str) -> tuple[str, httpx.QueryParams]:
        """Follow a next link on the configured server only. NetBox behind a TLS proxy often
        links to http://; followed as is, that would send the token unencrypted, or elsewhere."""
        url = httpx.URL(link)
        path = url.path
        base_path = self._client.base_url.path  # httpx keeps it with a trailing slash
        if path.startswith(base_path):
            path = "/" + path[len(base_path) :]  # relative to url, like the paths adapters pass
        return path, url.params

    def _verify(self, options: HttpOptions) -> ssl.SSLContext | bool:
        if not options.verify_tls:
            log.warning(
                "%s: TLS verification is off (verify_tls: false); anyone on the network path "
                "can read the token and change the answers",
                self.system,
            )
            return False
        if options.ca_file is None:
            return True
        try:
            return ssl.create_default_context(cafile=str(options.ca_file))
        except (OSError, ssl.SSLError) as exc:
            raise self._error(f"cannot load ca_file {options.ca_file}: {_first_line(exc)}") from exc

    def _reveal(self, secret: SecretStr) -> str:
        value = secret.get_secret_value()
        self._secrets += [value, quote(value, safe="")]
        return value

    def _error(self, reason: str, kind: type[AdapterError] = AdapterError) -> AdapterError:
        for secret in self._secrets:  # the last line of defense: messages are built without them
            reason = reason.replace(secret, "***")
        return kind(self.system, reason)


class _Unreachable(AdapterError):
    """No answer in time, or no connection: what try_get() turns into (None, None)."""


def dig(data: Any, dotted: str) -> Any:
    """Follow a dotted path such as "meta.pagination.next_page"; None when a step is missing."""
    for key in dotted.split("."):
        if not isinstance(data, dict) or key not in data:
            return None
        data = data[key]
    return data


def _first_line(exc: BaseException) -> str:
    lines = str(exc).strip().splitlines()
    return lines[0] if lines else type(exc).__name__
