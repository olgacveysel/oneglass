# Running the web view

`oneglass serve` runs a check every 15 minutes (`--interval`), serves the results as web pages,
and has a **Check now** button (at most one check a minute). It reads the config again for
every check, so edits to it and to the machines file need no restart.

It has **no login of its own**. It listens on `127.0.0.1:8080` by default, so only the machine
it runs on can reach it. For a team, put a reverse proxy with a login in front (below). Starting
it on another address works, with a warning.

## Anywhere: the generic way

Any machine with [uv](https://docs.astral.sh/uv/) and the repository works:

```bash
uv sync --locked --no-dev
uv run oneglass serve --config /path/to/oneglass.yaml
```

Then open http://127.0.0.1:8080. Anything that starts a command and restarts it when it stops
can keep it running: a systemd service (below), supervisord, a container, or a terminal for a
quick look. Errors go to stderr: a check that failed, a system that could not be read. Add
`--debug` for tracebacks. Options: `oneglass serve --help`.

## Linux: a systemd service

1. A system user, and the repository in its home. The repository is private: clone it with a
   fine-grained GitHub token for this repository only, with read access to Contents and an
   expiry date, typed as the password when git asks (it is not saved):

   ```bash
   sudo git clone https://github.com/olgacveysel/oneglass.git /opt/oneglass
   sudo useradd --system --home-dir /opt/oneglass --shell /usr/sbin/nologin oneglass
   sudo chown -R oneglass: /opt/oneglass
   cd /opt/oneglass && sudo -u oneglass uv sync --locked --no-dev
   ```

   To update: `sudo -u oneglass git -C /opt/oneglass pull` (with the token again), the `uv sync`
   line, and `sudo systemctl restart oneglass`. With Docker there is nothing to clone (below).

2. The config, the machines file and the secrets in `/etc/oneglass`, readable by the service
   and nobody else. One secret per file, a single line:

   ```bash
   sudo install -d -m 0750 -o root -g oneglass /etc/oneglass /etc/oneglass/secrets
   sudo install -m 0640 -o root -g oneglass oneglass.yaml machines.yaml /etc/oneglass/
   sudo install -m 0640 -o root -g oneglass hcloud-token /etc/oneglass/secrets/
   ```

   In the config, `token_file: secrets/hcloud-token` and `file: machines.yaml` are relative to
   the config file. Check each system once: `sudo -u oneglass /opt/oneglass/.venv/bin/oneglass
   show hcloud --config /etc/oneglass/oneglass.yaml`.

3. `/etc/systemd/system/oneglass.service`:

   ```ini
   [Unit]
   Description=Oneglass web view
   After=network-online.target
   Wants=network-online.target

   [Service]
   User=oneglass
   Group=oneglass
   ExecStart=/opt/oneglass/.venv/bin/oneglass serve --config /etc/oneglass/oneglass.yaml
   Restart=on-failure
   RestartSec=10
   Environment=PYTHONDONTWRITEBYTECODE=1
   # Oneglass only reads: no writes, no privileges
   NoNewPrivileges=yes
   ProtectSystem=strict
   ProtectHome=yes
   PrivateTmp=yes
   PrivateDevices=yes
   ProtectKernelTunables=yes
   ProtectKernelModules=yes
   ProtectControlGroups=yes
   RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
   CapabilityBoundingSet=
   LockPersonality=yes

   [Install]
   WantedBy=multi-user.target
   ```

4. Start it, and follow what it says:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now oneglass
   journalctl -u oneglass -f
   ```

## Docker

The image runs `oneglass serve` as a non-root user (uid 999), with only the locked
dependencies. CI publishes it after every merge to `main`, once every check passed, as
`ghcr.io/olgacveysel/oneglass`, tagged `main` (the latest) and `sha-<commit>` (that commit, for
good). It is private like the repository, so the server needs a token to pull it:

1. On GitHub: Settings → Developer settings → Personal access tokens → Tokens (classic), a new
   token with only `read:packages` (GitHub's registry takes no fine-grained tokens), and an
   expiry date. Save it on the server in a file only root reads, e.g. `/root/ghcr-token`.
2. On the server, log in once, then pull:

   ```bash
   sudo docker login ghcr.io -u olgacveysel --password-stdin < /root/ghcr-token
   sudo docker pull ghcr.io/olgacveysel/oneglass:main
   ```

3. Check the config with it before running the web view (the group number is explained below):

   ```bash
   sudo docker run --rm -v /etc/oneglass:/etc/oneglass:ro --group-add 998 \
     ghcr.io/olgacveysel/oneglass:main doctor --config /etc/oneglass/oneglass.yaml
   ```

To send someone everything about a run (versions, the config without where secrets are
kept, doctor's table, every gap, orphans, warnings; known secrets masked), write it to a
folder of your own, which the container sees as `/out`. The file is readable by its owner
only; it still names machines, IPs and user names, so read it before sending it:

```bash
mkdir -p ~/oneglass-report
sudo docker run --rm -v /etc/oneglass:/etc/oneglass:ro -v ~/oneglass-report:/out \
  --group-add 998 --user "$(id -u)" \
  ghcr.io/olgacveysel/oneglass:main collect --config /etc/oneglass/oneglass.yaml \
  --output /out/oneglass-report.md
```

To update, pull again and restart (`docker compose pull && docker compose up -d`). To stay on
one version, use a `sha-` tag instead of `main`; the package page on GitHub lists them. Without
the registry, build it from the repository instead: `docker build -t oneglass:0.0.1 .`.

It reads `/etc/oneglass/oneglass.yaml`. Mount the folder with the config, the machines file
and the secrets read-only; relative paths in the config are relative to the config file, so
they work the same in the container. The container user reads the files through a group: create
one on the host (`sudo groupadd --system oneglass`), give it the files (`sudo chgrp -R oneglass
/etc/oneglass`, folders 0750, files 0640), and add its number to the container:

```yaml
services:
  oneglass:
    image: ghcr.io/olgacveysel/oneglass:main
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"     # for the reverse proxy and Prometheus on this machine
    volumes:
      - /etc/oneglass:/etc/oneglass:ro
    group_add:
      - "998"                     # the oneglass group's number: getent group oneglass
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
```

Inside the container it has to listen on every address to be reachable at all, so it warns
that it has no login; publish the port on 127.0.0.1 as above, and keep it 8080 inside the
container, where the image's health check looks. To try one system without Compose: `docker run --rm -v
/etc/oneglass:/etc/oneglass:ro --group-add 998 ghcr.io/olgacveysel/oneglass:main show hcloud
--config /etc/oneglass/oneglass.yaml`.

## A reverse proxy with a login

nginx with TLS and basic auth (`htpasswd` comes with `apache2-utils` or `httpd-tools`):

```bash
sudo htpasswd -c /etc/nginx/oneglass.htpasswd alice
```

```nginx
server {
    listen 443 ssl;
    server_name oneglass.example.net;
    ssl_certificate     /etc/ssl/certs/oneglass.crt;
    ssl_certificate_key /etc/ssl/private/oneglass.key;

    auth_basic           "Oneglass";
    auth_basic_user_file /etc/nginx/oneglass.htpasswd;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;    # then: oneglass serve --allowed-host oneglass.example.net
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Under a path of an existing site instead, let the proxy strip the path and tell Oneglass about
it, so that its links keep the path:

```nginx
location /oneglass/ {
    proxy_pass http://127.0.0.1:8080/;   # the trailing / strips /oneglass
}
```

```bash
oneglass serve --config /etc/oneglass/oneglass.yaml --url-prefix /oneglass
```

Oneglass answers only to the host names localhost, 127.0.0.1 and ::1, and to those given
with `--allowed-host` (repeat it for more); any other `Host` header gets a 400. A proxy that
passes its own name on, as above, needs it: `oneglass serve --config ... --allowed-host
oneglass.example.net`. Without a login of its own, the web view must not answer a web page
that pretends to be 127.0.0.1 (DNS rebinding).

For single sign-on (Keycloak, Entra ID, Google), put
[oauth2-proxy](https://oauth2-proxy.github.io/oauth2-proxy/) or your proxy's OIDC support in
place of basic auth; Oneglass needs nothing for it.

## Prometheus

`/metrics` has the latest check in Prometheus' text format, the same metrics as
`oneglass check --format prometheus` (see the README for queries). Scrape it instead of writing
the file from cron, not as well: both would count every gap twice. Before the first check
ends it answers 503, so the scrape counts as down for that minute; after a failed check it says
only `oneglass_run_complete 0`.

Prometheus on the same machine scrapes it directly:

```yaml
scrape_configs:
  - job_name: oneglass
    scrape_interval: 1m              # results change once per check; more often adds nothing
    static_configs:
      - targets: ["127.0.0.1:8080"]
```

From elsewhere, through the reverse proxy and its login, with a user of its own
(`sudo htpasswd /etc/nginx/oneglass.htpasswd prometheus`):

```yaml
scrape_configs:
  - job_name: oneglass
    scrape_interval: 1m
    scheme: https
    metrics_path: /metrics           # /oneglass/metrics under a path
    basic_auth:
      username: prometheus
      password_file: /etc/prometheus/oneglass-password
    static_configs:
      - targets: ["oneglass.example.net"]
```

## Watching Oneglass itself

`/` answers GET and HEAD. Icinga can watch it like any web page, for example with `check_http`
on the proxy's address. With Prometheus scraping it, `up{job="oneglass"} == 0` says the web
view is down, and `oneglass_run_complete == 0` that a check failed.
