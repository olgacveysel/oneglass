# Oneglass: instructions for Claude Code

## What this is

Oneglass shows what is covered and what is missing across a team's infrastructure tools. One system,
or several together (for example NetBox, or every VM platform: Harvester, XCP-ng, Hetzner), is
the **source of truth**: the list of machines that exist or should exist. Oneglass
reads every other system (Wazuh, Icinga2, iTop, a hypervisor, backups) and reports gaps:
**missing**, **unhealthy**, **ambiguous**, **orphan**. Audience: sysadmins and small ops teams who run
open-source and self-hosted stacks. It must be easy to try, easy to trust, easy to extend.

## Hard rules (never break these)

1. **Read-only.** Adapters only read. Never create, update or delete anything in a system Oneglass
   reads. No write-back features, even optional ones.
2. **Secrets.** Never put secrets in config files, code, tests, logs, or error messages. Adapters read
   them from environment variables (`token_env: NAME`) or files (`token_file: /path`). Never print a
   token, even in debug output. TLS verification is on by default; turning it off needs an explicit
   option and a warning.
3. **No network in tests.** Mock HTTP with `respx`. Tests must run offline.
4. **Never use production credentials** while developing. Use mock responses or a test instance.
5. **Never guess identity.** If a record could be two different machines, report AMBIGUOUS. A wrong
   guess hides a real gap, which is worse than asking the user to add an alias.

## Stack and commands

Python 3.12. Typer (CLI), pydantic v2 (models and config), httpx (HTTP), PyYAML, rich (tables).
Web view: FastAPI + Jinja2, uvicorn, and htmx vendored as one file (no CDN). **No React, no
JavaScript build step, no inline scripts.** No database until there is a clear need (then SQLite).

[uv](https://docs.astral.sh/uv/) manages Python 3.12 and the tools; `uv.lock` pins every version
and CI uses the same lock. Install uv once:

- Windows: `winget install --id astral-sh.uv -e --source winget` (then open a new terminal)
- Linux/macOS: `curl -LsSf https://astral.sh/uv/install.sh | sh` (or your package manager)

The commands are the same on Windows (PowerShell), Linux and macOS:

```bash
uv sync                          # .venv with Python 3.12 and the dev tools pinned in uv.lock
uv run pytest -q                 # tests
uv run ruff check .              # lint
uv run ruff format --check .     # formatting
uv run mypy src tests            # strict, tests included
uv run oneglass check --demo     # try it with built-in demo data
uv run oneglass show wazuh --demo  # what one system returns, without rules or matching
uv run oneglass serve --demo     # the web view on http://127.0.0.1:8080
uv run oneglass suggest --demo   # aliases and domain mappings to copy into the config
uv run oneglass doctor --demo    # every system read once: works, cannot be read, or empty
uv run oneglass collect -c oneglass.example.yaml   # doctor + check in one Markdown file
```

All four checks (pytest, ruff check, ruff format, mypy) must pass before any change is finished.
After changing dependencies in `pyproject.toml`, run `uv lock` and commit `uv.lock`; CI runs
`uv sync --locked` and fails on a stale lock.

Repository: github.com/olgacveysel/oneglass (private). Every change goes on a branch and through a
pull request; CI (`.github/workflows/ci.yml`: the four checks on Ubuntu and Windows, and a Docker
build that runs the image, with the Compose file checked) must be green before it is merged. After a merge, CI
publishes the image to ghcr.io/olgacveysel/oneglass (private), tagged `main` and `sha-<commit>`. Dependabot opens weekly
pull requests for the Actions and for uv.lock; review them like any other change.

Without uv, versions come from PyPI instead of the lock, and `--group` needs pip 25.1 or later:

```bash
# Linux/macOS
python3.12 -m venv .venv
.venv/bin/python -m pip install -U pip
.venv/bin/python -m pip install -e . --group dev
# Windows PowerShell
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install -U pip
.venv\Scripts\python -m pip install -e . --group dev
```

Then run the tools from the venv, e.g. `.venv/bin/pytest -q` (Windows: `.venv\Scripts\pytest -q`).

## Exit codes and severity

`oneglass check` is meant for cron and CI, so the exit code is part of the interface:

| Exit | Meaning |
|------|---------|
| 0 | no finding at or above `--fail-on` (default `error`) |
| 1 | gaps: at least one finding at or above `--fail-on` |
| 2 | the run could not complete: bad config, a system could not be read (`unavailable`; the rest is still reported), nothing was checked (override: `--allow-empty`), or an unexpected error |

Errors print one line on stderr naming the system; `--debug` adds tracebacks. Every gap has a
severity:

- **error**: `missing`, `unhealthy`, `unavailable`, and `ambiguous` when a rule depends on it.
- **warning**: `orphan`, and an `ambiguous` record that no rule depends on (rule id `ambiguous`).
  These fail the run only with `--fail-on warning`; orphans are often test hosts, and failing cron
  on them trains people to ignore the tool.

## Layout

```
src/oneglass/
  models.py      Record, Finding, Status, Severity  (small and boring; everything depends on it)
  matching.py    Matcher: which record is the same machine as a source asset
  rules.py       Rule, Requirement, applies(), evaluate_rule()
  config.py      Config, load_config(), the strict YAML loader, secret checks
  engine.py      run(): fetch (fetch_all: 4 systems at a time), match, evaluate -> Report
  cli.py         Typer commands: check (exit codes: see above), show (one system's records),
                 serve (the web view), suggest (aliases to copy into the config)
  metrics.py     the report as Prometheus text format (check --format prometheus, /metrics)
  suggest.py     aliases and domain mappings to propose (oneglass suggest, the web view)
  doctor.py      diagnose(): every system read once, 4 at a time (oneglass doctor)
  collect.py     collect(): doctor, a check and warnings as Markdown, secrets masked
  web/           oneglass serve: FastAPI + Jinja2, server-rendered HTML; htmx (static/) for filters
    checker.py   Checker: a check every interval and on Check now, the latest Snapshot
    app.py       create_app(): the pages (overview, machines, machine, findings, orphans),
                 /metrics
    templates/   Jinja2 templates (autoescaped); static/ holds the CSS and the icon
  adapters/
    base.py      Adapter (abstract), REGISTRY, @register, AdapterError, parse_options, read_secret
    http.py      HttpOptions and Api: the read-only HTTP client every HTTP adapter uses
    demo.py      demo adapters with made-up data and planted gaps
    manual.py    machines listed by hand in a YAML file (machines.example.yaml), no HTTP
    files.py     load_file() and IP/MAC checks shared by the file adapters (manual, backup-file)
tests/           pytest; mirror the module names
grafana/         the dashboard (classic JSON, schemaVersion 41), a provisioning example and
                 alert rules (alerts.yaml); tests/test_grafana.py keeps their queries on
                 metrics.HELP
Dockerfile       the image (uv, locked deps only, non-root); compose.yaml: the demo with
                 Prometheus and Grafana, its configs in docker/; tests/test_docker.py
docs/ROADMAP.md  milestones
```

## Core concepts

- **Record**: one thing as one system sees it. Identity fields: `uuids`, `macs`, `hostnames`, `ips`.
  `state` is a normalized word. `"present"` means "exists"; adapters may use richer words (Wazuh:
  `active`, `disconnected`, `never_connected`, `pending`). `attributes` carries extra facts the
  rules can filter on (role, environment, status).
- **Matcher**: strongest evidence first: uuid, mac, fqdn, ip, short hostname. The first level with any
  candidate decides: several candidates is ambiguous; one is a match only if nothing on the record
  contradicts it (another identifier pointing elsewhere, or a UUID/MAC both sides have but do not
  share), otherwise it is ambiguous with "conflicting evidence". Values that cannot tell machines
  apart (loopback, placeholders, anything several source machines share) are ignored. Config
  `aliases` map odd names to the name the source uses; `matching` sets `short_names`,
  `ignore_ips` and `domains` (a whole domain that stands for another; an alias wins over it).
- **Suggestions** (`suggest.py`, `Report.suggestions`, `oneglass suggest`, the web view's
  Suggestions page): aliases and domain mappings proposed from names only, for a person to copy
  into the config. Never applied, never from an IP alone, none for conflicting evidence.
- **Rule**: for every source asset where `applies_to` matches, the system in `require.system`
  must have a record whose state is in `require.state`. The default, `present`, accepts a record
  in any state; `state: up` asks for that state. `applies_to` keys are attributes, except `name`
  (the machine's own name); values compare case-insensitively with `*` and `?` as wildcards, so
  `name: "db*"` picks the database servers. A machine without that attribute does not match.
- **Several sources**: `source: [harvester, xcpng, hcloud]` makes them one list. Source ids are
  prefixed with their system inside the engine, and every source machine has the attribute
  `source_system`. A machine listed by two sources is ambiguous everywhere, so the engine warns.
  Machines no platform reports (physical servers) come from the `manual` adapter's file, as one
  more source. Relative `file` and `*_file` options are relative to the config file.
- **Finding**: `ok`, `missing`, `unhealthy`, `ambiguous`, `orphan` (a system knows something the
  source does not), or `unavailable` (the system could not be read). Each gap has a `severity`;
  findings that rest on a match say how in `matched_by` (`short` is weak evidence).
- **Report**: the findings, plus `assets` (every source machine with the records each system tied
  to it, `matched`, and the records that could be it, `ambiguous`) and `orphans` (the records
  themselves). Rule findings carry `asset_id`, the machine's `<source>/<native id>`, since names
  need not be unique. The web view and `--format json` show these.
- **Config YAML**: only lowercase `true`/`false` are booleans and only plain integers and decimals
  are numbers; `yes`, `off`, `010`, `52:54:00:12:34:56` or `2026-10-20` stay text.

## Adding an adapter (checklist)

1. New file `src/oneglass/adapters/<name>.py`, about 100 to 150 lines. One class, `@register("<type>")`.
2. `fetch()` returns `list[Record]`, read-only. Fill as many identity fields as the system offers.
   A source adapter gives every record a unique `native_id`, prefixed by kind: `vm:5`, `device:5`.
   A VM platform also sets the attribute `running` (true/false): it is the one key that rules can
   use across all platforms, whose own state words differ.
3. HTTP APIs: use `adapters/http.py` (its docstring has a complete example), not httpx directly.
   Extend `HttpOptions` with the adapter's own options and check them in `__init__` with
   `parse_options`; create the `Api` in `fetch()`. It brings timeouts, TLS, paging (`follow_next`,
   `by_offset`), credentials and safe errors. Anything else that fails: raise `AdapterError`.
4. Credentials only from `token_env` / `token_file` (other secrets: `<name>_env` / `<name>_file`
   with `read_secret`, called from `fetch()`); document every option in the module docstring.
5. Tests with `respx` using realistic sample responses saved under `tests/fixtures/<name>/`. Cover:
   normal case, empty result, pagination, auth failure, a record with missing fields.
6. Import the module in `adapters/__init__.py` so it registers.
7. Add the system to `oneglass.example.yaml` comments and to README's supported list.

Done: `hetzner-cloud`, `hetzner-robot`, `icinga2`, `xen-orchestra`, `harvester`, `prometheus`,
`wazuh`, `itop`, `atlassian-assets`, `netbox`, `zabbix`, `proxmox`, `vcenter`, `patchmon` and `backup-file` (their module docstrings record what was
checked and when). Each was built from the system's current official docs, read first; do the
same for every new adapter. NetBox notes, checked against its docs and source (4.7) in 2026:
- NetBox: `/api/virtualization/virtual-machines/` and `/api/dcim/devices/` (trailing slash, or a
  302). Tokens: `Bearer nbt_...` (v2, 4.5+) or `Token <key>` (v1, deprecated, gone in 5.0); a
  token's user without view rights gets 200 with an empty list. Paging: `next` link, `limit` is
  capped at 1000 silently. Use `fields=` (4.0+) for light answers; never pin a version in `Accept`
  (406). Device `name` can be null; VM names are unique per cluster only; the role field is `role`;
  MACs are separate objects since 4.2; no UUID field (custom field). Target 4.2 and later.
- Zabbix (7.0 docs, 2026): JSON-RPC POST to `<frontend>/api_jsonrpc.php`; errors come as an
  `error` object in a 200, always check the body. Token in `Authorization: Bearer` (6.4+); the
  `auth` property is gone in 7.2, `selectGroups` too (use `selectHostGroups`). Values are strings.
  No offset paging: one host.get. Agent availability is per interface (`available`), plus the
  host's `active_available` for active checks; `status` 1 is disabled, `flags` 4 discovered.
- Proxmox VE (8 and 9, sources read 2026): `Authorization: PVEAPIToken=USER@REALM!ID=SECRET`;
  `/cluster/resources?type=vm` lists every guest (template 1 = template, status unknown = node
  down); config per guest at its own node. PVEAuditor reads configs; the guest agent needs
  VM.GuestAgent.Audit (9, in PVEAuditor) or VM.Monitor (8, not in it). Agent errors are 500s,
  an offline node 595. Every 401 costs 3 s: never retry one.
- vCenter (vSphere Automation API reference 8.0 U3 and 9.0, 2026): POST /api/session (basic)
  gives a bare JSON string, sent back as `vmware-api-session-id`; DELETE /api/session at the
  end (Api.sign_out: 200 sessions per user). /api/vcenter/vm lists at most 4000 and has no
  paging: list per host. Templates are not listed (a stray one: 404). Guest calls answer 503
  without VMware Tools. bios_uuid is the raw form; guests on SMBIOS 2.6+ (Windows, Linux on
  hardware 13+) report the first three groups byte-swapped: give both (byte_swapped_uuid).
- PatchMon (v2.1.8 source, 2026): integration API `/api/v1/api/hosts?include=stats`, one
  call, no paging; Basic auth with an API credential's key and secret (scopes host:get,
  host:delete: give only get). Agent X-API-ID/KEY are agents' own: never use them.
  `last_update` is RFC 3339 UTC and NOT NULL (the enrolment time for a pending host: go by
  status pending); `status` never turns inactive, `effective_status` does (2.0.3+).

## Conventions

- Type hints everywhere; mypy strict must stay green. Small functions, plain names.
- Prefer boring and readable over clever. No new dependency without saying why and asking first.
- Errors are for humans: say which system, what failed, and what to check next.
- Output must be useful to scripts: `--format json`, and exit codes as documented above.
- Keep each change small and focused. Do not refactor unrelated code.
- When you finish, summarize in plain language: what changed, why, how to test it, and anything risky.

## Non-goals

Not a CMDB. Not a provisioning tool. Not a monitoring system. No write-back to any system. No agents
installed on servers. No SaaS component.

## Current milestone

See `docs/ROADMAP.md`. M1, real read-only adapters: Hetzner Cloud, Hetzner Robot, Icinga 2, Xen
Orchestra (XCP-ng), Harvester, Prometheus, Wazuh, iTop, Atlassian Assets, NetBox, Zabbix and Proxmox
VE are done, with `oneglass show`, Prometheus metrics output and a hand-written machines list
(`manual`).
M2's web view (`oneglass serve`, HTMX filters, alias suggestions) is done. Next: the first run
on the real systems whenever the accounts are ready.
