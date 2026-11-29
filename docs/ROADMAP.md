# Roadmap

Each milestone ends with: tests green, `oneglass check` works end to end, README updated.

## M0: skeleton (done)
Core models, identity matching, rule engine, config, CLI (`check`, JSON output, exit codes), demo
adapters with planted gaps, tests, strict typing.

## M1: first real adapters (read-only)
Done: Hetzner Cloud, Hetzner Robot, Icinga 2, Xen Orchestra (XCP-ng), Harvester, Prometheus,
Wazuh, iTop, Atlassian Assets (Jira Cloud), NetBox (4.2 and later), Zabbix (7.0 and later), Proxmox VE (8 and 9), VMware vCenter (8 and 9), PatchMon (2.1 and later) and backup freshness
from a file any backup tool can write (`backup-file`), tested against answers
shaped after their docs; the first run on live systems is still to come. Several systems can be
the source together. Also done: `oneglass show` to set up one system at a time, `oneglass
doctor` to check them all before the first run, Prometheus metrics output (`--format prometheus
--output FILE`, for the textfile collector), and machines listed by hand in a YAML file (the
`manual` adapter, for physical servers). Next: the first run on the real systems; fix
identity-matching surprises.

## M2: see it
Done: the web view, `oneglass serve` (FastAPI + Jinja2, server-rendered HTML): overview,
a machines table with a column per rule, a page per machine, findings and orphans with filters,
a check every 15 minutes and Check now, `/metrics` for Prometheus; deployment notes in
docs/deploy.md. Also done: suggestions for aliases and domain mappings (`oneglass suggest`, a
Suggestions page), and `matching.domains` for one machine under two domains, and HTMX for
filters without reloading (vendored, no inline scripts; works without JavaScript). Dropped:
editing the machines file from the browser (the web view stays read-only, and the file is
reviewed in git) and a Textual TUI (the web view and `oneglass show` cover it).

## Next steps, in order
1. The first run on the real systems (accounts and secrets first; Harvester once its token is
   there); fix what it finds.
2. Done: the GitHub repository (private) and CI, green on Ubuntu and Windows from the first run,
   with a Docker build and Dependabot; the image is published to ghcr.io from main.
3. Whatever the live run shows matters most.

## M3: wider coverage and packaging
Done: a ready Grafana dashboard (grafana/oneglass.json, Grafana 12 and newer) and alert rules
(grafana/alerts.yaml); a Dockerfile, and `compose.yaml` with Oneglass, Prometheus and Grafana on
the demo data, so `docker compose up` works with no real systems; the image, published to
ghcr.io (private) on every merge to main once CI has seen it start. Next: more sources and
targets (libvirt).

## M4: community
Plugin entry points so third parties can ship adapters. Contributor guide. Optional: results from a
host-audit tool (for example Nöbet) as just another system.

## Known limits to address
- An IP the source does not know is no evidence either way. A record seen only through a NAT
  address therefore matches by name or not at all.
- Docker's default bridge (172.17.0.0/16) is always ignored. A network that really uses it loses
  IP evidence there (names still match); `matching.ignore_ips` can add networks, not remove one.
- Differing UUIDs are now a conflict. Some tools report SMBIOS UUIDs with the first three groups
  byte-swapped (seen with VMware); hypervisor adapters must normalize byte order. The vCenter
  adapter gives both forms; for other systems, verify before relying on UUIDs.
- A machine listed by two sources (an XCP-ng host that is also a Hetzner Robot server) is
  ambiguous in every system. The engine warns; merging such duplicates is not supported yet, so
  list each machine in one source only.
- Hetzner reports IPv6 only as /64 networks, so IPv6 is not used to match Hetzner servers.
- Hetzner documents no read-only Robot webservice user: the password Oneglass needs could change
  servers. Oneglass only sends GET requests; keep the password where only it can read it.
- Each run is a fresh snapshot. Oneglass keeps no history itself; with `--format prometheus`,
  Prometheus keeps it.
