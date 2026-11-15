"""The web view's pages: the overview, machines (one row per machine, one column per rule), one
machine, findings and orphans. HTML rendered on the server; filters are GET forms, and the only
POST is Check now. With JavaScript, htmx (vendored in static/) fetches only a filter's results
and polls while a check runs; without it every page works the same. Jinja2 escapes everything
the systems report."""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable, Collection
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, Query, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import __version__
from ..config import Config
from ..engine import Report, describe, why_empty
from ..metrics import exposition, failed_run
from ..models import Finding, Severity, Status
from ..suggest import render
from .checker import Checker

HERE = Path(__file__).parent

HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; "
        "img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
PROMETHEUS_TEXT = "text/plain; version=0.0.4; charset=utf-8"

# What a cell of the machines table says: a finding's status, or why there is none
CELLS = {
    "ok": "ok",
    "missing": "missing",
    "unhealthy": "unhealthy",
    "ambiguous": "ambiguous",
    "unavailable": "?",
    "na": "–",
}
STATUS_LABELS = [status.value for status in Status]
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def host_name(header: str) -> str:
    """The name in a Host header, without port: example.net:8080 -> example.net,
    [::1]:8080 -> ::1."""
    header = header.strip().lower()
    if header.startswith("["):
        return header[1 : header.find("]")] if "]" in header else ""
    return header.rsplit(":", 1)[0] if header.count(":") == 1 else header


def clock(ts: float | None) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else ""


def hm(ts: float | None) -> str:
    return time.strftime("%H:%M", time.localtime(ts)) if ts else ""


def ago(ts: float | None) -> str:
    if not ts:
        return ""
    minutes = max(0, int(time.time() - ts)) // 60
    if minutes < 1:
        return "just now"
    if minutes < 60:
        return f"{minutes} min ago"
    if minutes < 48 * 60:
        return f"{minutes // 60} h ago"
    return f"{minutes // (24 * 60)} days ago"


def matches(text: str, *values: str) -> bool:
    """Whether the filter text is part of any value, ignoring case; empty matches everything."""
    needle = text.strip().lower()
    return not needle or any(needle in value.lower() for value in values)


def create_app(
    checker: Checker,
    *,
    url_prefix: str = "",
    background: bool = True,
    allowed_hosts: Collection[str] = (),
) -> FastAPI:
    """The web app. url_prefix: the path a reverse proxy serves it under (and strips), e.g.
    /oneglass. background: start the checker's schedule with the app (tests check by hand).
    allowed_hosts: host names it answers to besides localhost, 127.0.0.1 and ::1, e.g. the
    reverse proxy's name. Any other Host header gets a 400: without a login of its own, the
    web view must not answer a page that renamed itself to 127.0.0.1 (DNS rebinding)."""
    hosts = {*LOCAL_HOSTS, *(h.lower() for h in allowed_hosts)}

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if background:
            checker.start()
        try:
            yield
        finally:
            if background:
                checker.stop()

    app = FastAPI(
        title="Oneglass", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
    )
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.filters["clock"] = clock
    templates.env.filters["hm"] = hm
    templates.env.filters["ago"] = ago
    templates.env.globals.update(prefix=url_prefix, version=__version__, CELLS=CELLS)

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if host_name(request.headers.get("host", "")) not in hosts:
            response: Response = PlainTextResponse(
                "this host name is not allowed; start oneglass serve with --allowed-host\n",
                400,
            )
            response.headers.update(HEADERS)
            return response
        response = await call_next(request)
        response.headers.update(HEADERS)
        if not request.url.path.startswith("/static/"):  # the proxy strips url_prefix
            response.headers["Cache-Control"] = "no-store"  # machine names, IPs and gaps
        return response

    def page(request: Request, name: str, status_code: int = 200, **context: Any) -> HTMLResponse:
        context = {
            "snap": checker.snapshot,
            "next_check": checker.next_check(),
            "page": name.removesuffix(".html"),
            **context,
        }
        template = templates.get_template(name)
        # htmx asks for the results of a filter only; a reload or the back button gets the page
        partial = (
            request.headers.get("hx-request") == "true"
            and request.headers.get("hx-history-restore-request") != "true"
            and "results" in template.blocks
        )
        if partial:
            ctx = template.new_context({"request": request, **context})
            response = HTMLResponse("".join(template.blocks["results"](ctx)), status_code)
        else:
            response = templates.TemplateResponse(request, name, context, status_code=status_code)
        response.headers["Vary"] = "HX-Request"  # a cache must not serve one for the other
        return response

    def latest() -> tuple[Report, Config] | None:
        snap = checker.snapshot
        if snap.report is None or snap.config is None:
            return None
        return snap.report, snap.config

    @app.get("/metrics")
    def metrics() -> PlainTextResponse:
        """The latest check for Prometheus, as check --format prometheus writes it."""
        snap = checker.snapshot
        if snap.error:  # like a cron run that stopped: old gaps must not look current
            text = failed_run(snap.failed_at or time.time())
        elif snap.report is not None and snap.config is not None and snap.finished is not None:
            text = exposition(snap.report, snap.config, snap.finished, snap.duration)
        else:  # no data yet: the scrape fails (up 0) until the first check ends
            return PlainTextResponse("no check has finished yet\n", 503)
        return PlainTextResponse(text, media_type=PROMETHEUS_TEXT)

    @app.get("/favicon.ico")
    def favicon() -> FileResponse:  # browsers ask for it whatever the page says
        return FileResponse(HERE / "static" / "oneglass-favicon.svg", media_type="image/svg+xml")

    # HEAD too: uptime checks and proxies use it (Icinga can watch Oneglass itself)
    @app.api_route("/", methods=["GET", "HEAD"], response_class=HTMLResponse)
    def overview(request: Request, check: str = "") -> HTMLResponse:
        if (found := latest()) is None:
            return page(request, "waiting.html", check=check)
        report, config = found
        failed = report.exceptions
        rules = []
        by_rule = report.counts_by_rule()
        for rule in config.rules:
            counts = by_rule.get(rule.id, Counter())
            rules.append(
                {
                    "rule": rule,
                    "checks": counts.total(),
                    "counts": counts,
                    "skipped": rule.require.system in failed,
                }
            )
        systems = [
            {
                "name": name,
                "type": system.type,
                "machines": report.sources.get(name),
                "error": describe(failed[name]) if name in failed else "",
            }
            for name, system in config.systems.items()
        ]
        errors = sum(f.severity is Severity.ERROR for f in report.gaps)
        return page(
            request,
            "overview.html",
            check=check,
            rules=rules,
            systems=systems,
            errors=errors,
            warnings=len(report.gaps) - errors,
            empty=why_empty(config, report),
        )

    @app.get("/machines", response_class=HTMLResponse)
    def machines(
        request: Request, q: str = "", source: str = "", gaps: bool = False
    ) -> HTMLResponse:
        if (found := latest()) is None:
            return page(request, "waiting.html")
        report, config = found
        by_asset: dict[str, dict[str, Finding]] = {}
        for f in report.findings:
            if f.asset_id:
                by_asset.setdefault(f.asset_id, {})[f.rule_id] = f
        rows = []
        for asset in report.assets:
            record = asset.record
            system = str(record.attributes.get("source_system", ""))
            if source and system != source:
                continue
            if not matches(q, record.name, *record.hostnames, *record.ips):
                continue
            findings = by_asset.get(record.native_id, {})
            count = sum(f.status is not Status.OK for f in findings.values())
            if gaps and not count:
                continue
            cells = []
            for rule in config.rules:
                finding = findings.get(rule.id)
                if finding is not None:
                    cells.append((finding.status.value, finding.detail or finding.status.value))
                elif rule.require.system in report.exceptions:
                    cells.append(("unavailable", f"{rule.require.system} could not be read"))
                else:
                    cells.append(("na", "the rule does not apply to this machine"))
            rows.append({"asset": asset, "source": system, "cells": cells, "gaps": count})
        return page(
            request,
            "machines.html",
            rows=rows,
            total=len(report.assets),
            rules=config.rules,
            sources=config.sources,
            q=q,
            source=source,
            gaps=gaps,
        )

    @app.get("/machine", response_class=HTMLResponse)
    def machine(request: Request, asset_id: Annotated[str, Query(alias="id")] = "") -> HTMLResponse:
        if (found := latest()) is None:
            return page(request, "waiting.html")
        report, config = found
        asset = next((a for a in report.assets if a.record.native_id == asset_id), None)
        if asset is None:
            return page(request, "not_found.html", status_code=404)
        seen = {s.system for s in asset.matched} | {s.system for s in asset.ambiguous}
        others = [name for name in config.systems if name not in config.sources]
        return page(
            request,
            "machine.html",
            asset=asset,
            findings=[f for f in report.findings if f.asset_id == asset_id],
            nowhere=[n for n in others if n not in seen and n not in report.exceptions],
            unreadable=[n for n in others if n in report.exceptions],
            suggestions=[s for s in report.suggestions if asset_id in s.machines],
        )

    @app.get("/findings", response_class=HTMLResponse)
    def findings(
        request: Request,
        status: str = "",
        rule: str = "",
        system: str = "",
        severity: str = "",
        q: str = "",
        ok: bool = False,
    ) -> HTMLResponse:
        if (found := latest()) is None:
            return page(request, "waiting.html")
        report, config = found
        rows = [
            f
            for f in report.findings
            if (ok or status == "ok" or f.status is not Status.OK)
            and (not status or f.status.value == status)
            and (not rule or f.rule_id == rule)
            and (not system or f.system == system)
            and (not severity or (f.severity is not None and f.severity.value == severity))
            and matches(q, f.asset, f.detail)
        ]
        rule_ids = [r.id for r in config.rules]
        rule_ids += sorted({f.rule_id for f in report.findings} - set(rule_ids))
        return page(
            request,
            "findings.html",
            rows=rows,
            statuses=STATUS_LABELS,
            rule_ids=rule_ids,
            systems=list(config.systems),
            severities=[s.value for s in Severity],
            filters={"status": status, "rule": rule, "system": system, "severity": severity},
            q=q,
            ok=ok,
        )

    @app.get("/orphans", response_class=HTMLResponse)
    def orphans(request: Request, system: str = "", q: str = "") -> HTMLResponse:
        if (found := latest()) is None:
            return page(request, "waiting.html")
        report, config = found
        rows = [
            o
            for o in report.orphans
            if (not system or o.system == system)
            and matches(q, o.record.name, *o.record.hostnames, *o.record.ips)
        ]
        suggested = {r for s in report.suggestions for r in s.records}
        return page(
            request,
            "orphans.html",
            rows=rows,
            systems=config.orphans,
            system=system,
            q=q,
            suggested=suggested,
        )

    @app.get("/suggestions", response_class=HTMLResponse)
    def suggestions(request: Request) -> HTMLResponse:
        if (found := latest()) is None:
            return page(request, "waiting.html")
        report, _ = found
        names = {a.record.native_id: a.record.name for a in report.assets}
        return page(
            request,
            "suggestions.html",
            suggestions=report.suggestions,
            yaml=render(report.suggestions),
            names=names,
        )

    @app.get("/status")
    def status() -> Response:
        """Polled by the page while a check runs: nothing to do until it ends, then a reload."""
        snap = checker.snapshot
        if snap.running or (snap.report is None and not snap.error):
            return Response(status_code=204)
        return Response(status_code=200, headers={"HX-Refresh": "true"})

    @app.post("/check")
    def check_now(request: Request) -> Response:
        # A page elsewhere must not make browsers start checks; curl sends no such header
        if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
            return PlainTextResponse("Check now only works from Oneglass' own pages", 403)
        started = checker.request()
        return RedirectResponse(
            f"{url_prefix}/?check={'started' if started else 'busy'}", status_code=303
        )

    return app
