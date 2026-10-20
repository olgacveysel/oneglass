<p align="center">
  <img src="assets/oneglass-mark.svg" alt="Oneglass" width="120">
</p>

<h1 align="center">oneglass</h1>
<p align="center">One view of what's covered, and what's missing.</p>

> **Status: pre-alpha.** Only built-in demo adapters exist so far. Real adapters (NetBox, Wazuh,
> Icinga2, iTop) are the next milestone, see [docs/ROADMAP.md](docs/ROADMAP.md).

Every new server has to be added to a handful of tools: your inventory (NetBox, a CMDB), monitoring,
a SIEM or EDR, backups. It is easy to miss one, and nothing tells you. Oneglass treats one system as
the source of truth, asks every other system what it knows, and shows you the gaps:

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
does the same from a config file you can copy and edit.

It works in cron and CI: exit code `0` means no gaps, `1` means gaps were found, and `2` means the
run could not complete (a config error, a system that could not be read, or nothing to check).
Orphans are warnings and only fail the run with `--fail-on warning`. `--format json` gives output
for scripts.

## How it works

1. **Adapters** read one system each and return normalized records.
2. **Matching** decides which record is the same machine as a source asset (UUID, MAC, FQDN, IP,
   then short hostname). When a record could be several machines, or its evidence contradicts
   itself (the name says one machine, the IP another), it is reported as ambiguous, never guessed.
3. **Rules** say what must be true, e.g. "every production machine has an active Wazuh agent".
4. **Findings** list what is missing, unhealthy, ambiguous or orphaned.

## Contributing

Adapters are small (about 100 lines) and the best way to help. See [CLAUDE.md](CLAUDE.md) for the
architecture and the adapter checklist.

## License

To be decided before the first release.
