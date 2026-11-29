<p align="center">
  <img src="assets/oneglass-mark.svg" alt="Oneglass" width="120">
</p>

<h1 align="center">oneglass</h1>
<p align="center">One view of what's covered, and what's missing.</p>

> **Status: pre-alpha.** The first real adapters (Hetzner Cloud, Hetzner Robot, Icinga 2, Xen
> Orchestra, Harvester, Prometheus, Wazuh, iTop, Atlassian Assets, NetBox, Zabbix, Proxmox
> VE, VMware vCenter, PatchMon, a backup file, and a hand-written machines list) are tested against answers shaped after their documentation, not yet against
> live systems. The first live run is next, see [docs/ROADMAP.md](docs/ROADMAP.md).

Every new server has to be added to a handful of tools: your inventory (NetBox, a CMDB), monitoring,
a SIEM or EDR, backups. It is easy to miss one, and nothing tells you. Oneglass treats one system, or
several together (say all your VM platforms), as the source of truth: the machines that exist or
should exist. It asks every other system what it knows, and shows you the gaps:

- **missing**: the machine is not in that system at all
- **unhealthy**: it is there, but not in an acceptable state (for example a Wazuh agent that is disconnected)
- **ambiguous**: a record might be this machine or another one; Oneglass never guesses
- **orphan**: a system knows a machine that your source of truth does not

Oneglass is **read-only**. It never changes anything in the systems it reads.

## Try it (no real systems needed)

With [uv](https://docs.astral.sh/uv/) installed (Windows: `winget install --id astral-sh.uv -e`),
the same two commands work on Windows, Linux and macOS:

```bash
uv sync
uv run oneglass check --demo
```

The demo uses made-up machines with deliberate gaps. `oneglass check --config oneglass.example.yaml`
does the same from a config file you can copy and edit. To see what a single system returns, for
example while you set it up, use `oneglass show <system>`: `uv run oneglass show wazuh --demo`.
Before the first real run, `oneglass doctor --config oneglass.yaml` reads every system once and
says which work, which cannot be read and why, and which answered with nothing at all (often an
account that may not see anything), and lists the `CHANGE-ME` placeholders left in the config.
`oneglass collect --config oneglass.yaml` writes all of that and a check's results to one
Markdown file (`oneglass-report.md`) to read and send to whoever helps with the setup; it
masks every secret Oneglass can find, but keeps machine names and IPs.

It works in cron and CI: exit code `0` means no gaps, `1` means gaps were found, and `2` means the
run could not complete (a config error, a system that could not be read, or nothing to check).
Orphans are warnings and only fail the run with `--fail-on warning`. `--format json` gives output
for scripts: every finding, and every machine with the records each system tied to it (and how:
UUID, MAC, name, IP), or that could be it.

**With Docker**, the demo comes with Prometheus and Grafana and the dashboard ready:

```bash
docker compose up --build
```

Then open http://127.0.0.1:3000 for Grafana and http://127.0.0.1:8080 for the web view.
Everything listens on this machine only; `docker compose down -v` removes it again, history
included. A port already taken: `ONEGLASS_PORT=18080 docker compose up --build` (also
`PROMETHEUS_PORT`, `GRAFANA_PORT`; then set the dashboard's Oneglass web view box to the new
address for its links). Every merge to `main` publishes the image to GitHub's registry (private);
[docs/deploy.md](docs/deploy.md#docker) shows how a server pulls it and runs it with a real
config.

## Web view

```bash
uv run oneglass serve --demo        # or --config oneglass.yaml
```

Then open http://127.0.0.1:8080. It checks every 15 minutes (`--interval`) and has a Check now
button. Its pages:

- the overview: coverage per rule, and which systems could be read
- machines: one row per machine, one column per rule, so a gap stands out
- each machine: what every system has of it, how it was matched, and why a record is ambiguous
- findings and orphans, with filters

Plain HTML rendered by Oneglass; with JavaScript the filters update without reloading the page
(htmx, served by Oneglass itself), and without it everything works the same. It has no login of its own and listens only on 127.0.0.1; for a team,
put a reverse proxy with a login in front. [docs/deploy.md](docs/deploy.md) shows a systemd
service and an nginx setup.

## Results in Prometheus and Grafana

Two ways to get the results into Prometheus; use one, since both at once count every gap twice:

- **Scrape the web view.** `oneglass serve` has the latest check at `/metrics`.
  [docs/deploy.md](docs/deploy.md#prometheus) shows the scrape config.
- **Or write a file from cron**, without the web view: `--format prometheus --output FILE`
  writes the same metrics for the textfile collector of node_exporter or windows_exporter. The
  file is replaced in one step, for example every 15 minutes:

  ```bash
  uv run oneglass check --config oneglass.yaml --format prometheus --output /var/lib/node_exporter/textfile_collector/oneglass.prom
  ```

Either way, a check that stops says `oneglass_run_complete 0` and nothing else, so old gaps
never look current. In Grafana, for example:

- coverage per rule: `oneglass_ok / oneglass_checks`
- a table of what is missing: `oneglass_gap{severity="error"}`
- an alert when a check did not complete or is late: `oneglass_run_complete == 0` or
  `time() - oneglass_last_run_timestamp_seconds > 3600`
- how long checks take, to spot a slow system: `oneglass_check_duration_seconds`

Prometheus keeps the history, so you can see coverage over time.

**A ready dashboard:** [grafana/oneglass.json](grafana/oneglass.json), for Grafana 12 and newer.
In Grafana, Dashboards → New → Import, and upload the file. It shows the status of the checks,
coverage per rule now and over time, a table of what is missing and one of warnings, and which
systems could be read. It uses your first Prometheus data source (its Data source menu picks
another). The machines in its tables link to the web view, at http://127.0.0.1:8080 unless you
set your address in its Oneglass web view box and save the dashboard with that value. Importing
a newer version replaces it. To manage it through files instead:
[grafana/provisioning.yaml](grafana/provisioning.yaml).

**Ready alert rules:** [grafana/alerts.yaml](grafana/alerts.yaml), provisioned like the dashboard:
a check that could not read every system, no finished check for over an hour (or no metrics at
all), and one alert per error gap, so a notification names the machines that are new. Set your
Prometheus data source's uid in it (the file says where), and route `source=oneglass` to a
contact point. The Compose demo loads them; Alerting → Alert rules shows them firing.

## How it works

1. **Adapters** read one system each and return normalized records.
2. **Matching** decides which record is the same machine as a source asset (UUID, MAC, FQDN, IP,
   then short hostname). When a record could be several machines, or its evidence contradicts
   itself (the name says one machine, the IP another), it is reported as ambiguous, never guessed.
3. **Rules** say what must be true, e.g. "every production machine has an active Wazuh agent".
   `applies_to` picks the machines (by attributes, or `name` with wildcards), and `skip`
   leaves some out by name: `skip: [test-*]` for machines that are not backed up on purpose.
4. **Findings** list what is missing, unhealthy, ambiguous or orphaned.
   A source that returned no machines is an error (`empty-source`), and a rule that applies
   to no machine a warning (`unused-rule`): a check that checked less than it seems never
   looks clean.

**When systems name a machine differently**, Oneglass suggests what to add to the config, and
never applies it itself. `uv run oneglass suggest --config oneglass.yaml` (or the web view's
Suggestions page) proposes an alias when a record shares its short name with exactly one machine
that system has no record of (`web-01.example.local: web-01.example.net`), and a domain mapping
when several do (`matching: {domains: {example.local: example.net}}`). A record that could be
several machines gets one alias per machine, to choose from. Suggestions come from names only,
and records whose evidence contradicts itself get none: there the data needs fixing.

## Supported systems

Every system can be the source of truth or one of the systems checked against it.

| Type | System | What it reads | Credentials |
|------|--------|---------------|-------------|
| `hetzner-cloud` | Hetzner Cloud, one project | cloud servers: name, IPs, private MACs, status, labels | API token with **Read** permission |
| `hetzner-robot` | Hetzner Robot | dedicated servers: name, IPs, status, cancelled | webservice user and password (cannot be made read-only; see the adapter's docs) |
| `icinga2` | Icinga 2 | hosts: name, address, state (up, down, unreachable, pending), groups | API user with only `objects/query/Host` (read-only) |
| `zabbix` | Zabbix 7.0 and later | hosts: name, visible name, interface IPs and DNS names, inventory MACs, state (available, unavailable, unknown, disabled), maintenance, groups, tags | API token of a user whose role allows only `host.get`, with Read on the host groups |
| `netbox` | NetBox 4.2 and later | virtual machines and devices: name, primary IPs, DNS names, status, site, role, tenant, platform, tags; a UUID custom field if you keep one; NetBox filters | a token without write rights, whose user may only view VMs, devices and IP addresses |
| `proxmox` | Proxmox VE 8 and 9 | VMs and containers of the cluster: name, SMBIOS UUID, IPs (config, guest agent, containers), MACs, status, node, pool, tags; the nodes too if asked | API token with the built-in **PVEAuditor** role on `/` |
| `vcenter` | VMware vCenter 8 and 9 (not standalone ESXi) | VMs of every host and cluster: name, BIOS UUID (in both byte orders), MACs, hostname and IPs (VMware Tools), power state, host, cluster | user with the built-in **Read-only** role at the vCenter root, propagated |
| `xen-orchestra` | XCP-ng, through Xen Orchestra (XOA) | VMs of every pool: name, UUID, IPs (guest tools), MACs, power state, pool, tags | user with the built-in **Read only** role (XOA: Essential+ bundle) |
| `harvester` | SUSE Harvester | VMs of the cluster: name, hostname, firmware UUID, IPs (guest agent), MACs, status, labels | ServiceAccount token that may only get and list VMs |
| `prometheus` | Prometheus (also Thanos, Mimir, Grafana Cloud) | machines scraped by one job (`up{job=...}`): host, up or down | none, basic auth, or a token for a proxy; the query API only reads |
| `patchmon` | PatchMon 2.1 and later | hosts with a PatchMon agent: name, IP, OS, groups, when the agent last reported: reporting (within `max_age_hours`, default 24), stale or pending (never reported); pending and security updates as attributes | API credential (key and secret) with only the scope **host: get** |
| `wazuh` | Wazuh server API | agents: name, IP (not shared NAT addresses), status (active, disconnected, never_connected, pending), groups | API user with the built-in `agents_readonly` role |
| `atlassian-assets` | Atlassian Assets (Jira Cloud) | objects an AQL query selects (default: servers and VMs): name, hostname, IPs, MACs, status; attribute names configurable | Atlassian account email and API token; the Object schema users role on the schema |
| `itop` | iTop | CIs of virtual machines (or other classes): name, management IP, status (production, implementation, stock, obsolete), organization | user with REST Services User plus a read-only profile, or a personal token |
| `backup-file` | any backup tool that writes a small JSON or YAML file | per machine, when the last good backup ended: fresh, stale (older than `max_age_hours`, default 26) or never; a file the tool stopped writing is an error | none; the tool writes the file ([backups.example.json](backups.example.json)) |
| `manual` | machines listed by hand | a YAML file of machines no platform reports (physical servers): name, kind, IPs, MACs, UUIDs, running, attributes | none; keep the file in git |
| `demo-*` | built-in demo data | made-up machines with planted gaps | none |

Physical servers, or VMs on a platform Oneglass does not read, go in a machines file
([machines.example.yaml](machines.example.yaml)) that is part of the source:
`source: [harvester, xcpng, hcloud, manual]`. Every rule then checks them like any VM.

**Backups** of a tool Oneglass cannot read directly: let the tool (or a script after it)
write a small file after every run, JSON or YAML, with each machine's last good backup
([backups.example.json](backups.example.json)); the `backup-file` system reads it, and a
rule `{system: backups, state: [fresh]}` reports machines whose backup is stale or missing,
with its age.

Credentials always come from an environment variable
(`token_env`, `password_env`) or a file (`token_file`, `password_file`), never from the config.

## Contributing

Adapters are small (about 100 lines) and the best way to help. See [CLAUDE.md](CLAUDE.md) for the
architecture and the adapter checklist.

## License

To be decided before the first release.
