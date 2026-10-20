# Oneglass: instructions for Claude Code

## What this is

Oneglass shows what is covered and what is missing across a team's infrastructure tools. One system
(for example NetBox) is the **source of truth**: the list of machines that should exist. Oneglass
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

Python 3.12. Typer (CLI), pydantic v2 (models and config), httpx (HTTP), PyYAML. Later: Textual (TUI),
FastAPI + Jinja2 + HTMX (web view), prometheus_client (metrics). **No React, no JavaScript build
step.** No database until there is a clear need (then SQLite).

```bash
uv sync                          # .venv with Python 3.12 and the dev tools pinned in uv.lock
uv run pytest -q                 # tests
uv run ruff check . && uv run ruff format --check .
uv run mypy src tests            # strict, tests included
uv run oneglass check --demo     # try it with built-in demo data
```

All four checks (pytest, ruff check, ruff format, mypy) must pass before any change is finished.

## Layout

```
src/oneglass/
  models.py      Record, Finding, Status        (small and boring; everything depends on it)
  matching.py    Matcher: which record is the same machine as a source asset
  rules.py       Rule, Requirement, applies(), evaluate_rule()
  config.py      Config, load_config()
  engine.py      run(): fetch, match, evaluate -> Report
  cli.py         Typer commands (exit 0 = no gaps, 1 = gaps, 2 = error)
  adapters/
    base.py      Adapter (abstract), REGISTRY, @register
    demo.py      demo adapters with made-up data and planted gaps
tests/           pytest; mirror the module names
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
  `aliases` map odd names to the name the source uses; `matching` sets `short_names` and
  `ignore_ips`.
- **Rule**: for every source asset where `applies_to` matches, the system in `require.system` must
  have a record whose state is in `require.state` (default `["present"]`).
- **Finding**: `ok`, `missing`, `unhealthy`, `ambiguous`, or `orphan` (a system knows something the
  source does not).

## Adding an adapter (checklist)

1. New file `src/oneglass/adapters/<name>.py`, about 100 to 150 lines. One class, `@register("<type>")`.
2. `fetch()` returns `list[Record]`, read-only. Fill as many identity fields as the system offers.
3. Page through large results. Set timeouts. Raise a clear error with the system name on failure.
4. Credentials from `options` (`token_env` / `token_file`); document every option in a module
   docstring.
5. Tests with `respx` using realistic sample responses saved under `tests/fixtures/<name>/`. Cover:
   normal case, empty result, pagination, auth failure, a record with missing fields.
6. Import the module in `adapters/__init__.py` so it registers.
7. Add the system to `oneglass.example.yaml` comments and to README's supported list.

Starting points for the first real adapters. These are from memory, so **verify against the current
official docs before implementing**:
- NetBox (source): REST `/api/virtualization/virtual-machines/` and `/api/dcim/devices/`, token auth,
  paginated (`next` link). Map custom fields or tags to `attributes`.
- Wazuh: manager API, authenticate for a JWT, then list agents; agent `status` becomes `state`.
- Icinga2: API `/v1/objects/hosts` (port 5665), basic auth or client certificate.
- iTop: REST `webservices/rest.php` with `core/get` on classes such as `VirtualMachine`.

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

See `docs/ROADMAP.md`. Next: M1, real read-only adapters (NetBox, Wazuh, Icinga2, iTop).
