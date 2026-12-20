# Daygle SSH honeypot

A decoy SSH service that records every connection and credential attempt, with
a FastAPI dashboard for reading, exporting and pruning that history. It runs as
one container with the SQLite database and decoy host key on a volume.

## Quick start (Debian 13)

Install Docker first. Docker's official apt repository:

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian trixie stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker $USER && newgrp docker
```

Or Docker's convenience script (same result, fewer steps):

```bash
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER && newgrp docker
```

Then clone and run:

```bash
cd ~
git clone https://github.com/daygle/ssh_honeypot
cd ssh_honeypot
```

The honeypot takes host port **22**. Before starting it, move your real SSH daemon off 22 (keep your current SSH session open the whole time):

```bash
sudo vi /etc/ssh/sshd_config      # set: Port 2222
sudo systemctl restart ssh
sudo ufw allow 2222/tcp            # if you use a firewall
ssh -p 2222 youruser@your-server    # verify from a second terminal
```

Only then start the honeypot:

```bash
docker compose up -d --build
docker compose logs -f
```

The `sudo` commands above are host administration: installing Docker, editing `sshd_config`, loading firewall rules. Everything else runs as your normal user, as the quick start clones into `$HOME/ssh_honeypot`. Once the `docker` group is applied, `docker compose` needs no `sudo` - the daemon binds port 22 on the container's behalf, so root gains nothing there. `newgrp docker` switches the current shell to the new group; logging in again does the same for later shells.

Dashboard: `http://your-server:8080`.

Stop / remove:

```bash
docker compose down
docker compose down -v
```

## Updating

Pull the new code and rebuild the image:

```bash
cd ~/ssh_honeypot
git pull
docker compose build
docker compose up -d
```

The rebuild is the part people skip. `docker compose restart` reuses the image
that is already built, so it keeps running the old code - and after a
`requirements.txt` bump it keeps running the old dependencies too. Only
`docker compose build` picks up a new Dockerfile, changed app code or new pins.

Recorded events live in the `daygle-data` volume and survive the recreate.
Database startup applies any pending schema migrations (tracked in SQLite's
`PRAGMA user_version`) without changing existing event records. A database
written by a newer build is refused rather than opened with the wrong
assumptions; upgrade the app or restore a matching backup.

Confirm the new version actually came up:

```bash
curl -s localhost:8080/healthz
docker compose logs | grep "honeypot listening on"
```

`/healthz` is not enough on its own - it reports ok whenever the web process
answers, and a honeypot that failed to bind its port still answers. The
`honeypot listening on` line is what proves the decoy is listening.

To roll back, check out the previous commit and rebuild:

```bash
git log --oneline -3         # find the sha you want
git checkout <sha>
docker compose build && docker compose up -d
```

That rollback works within one schema version. Once a migration has run, the
older build refuses the database ("schema version is newer than this build
supports") rather than opening it with the wrong assumptions, so going back
across a migration means restoring a copy of the file - not rebuilding an old
image. Before it applies any pending migration the app writes
`backups/honeypot-pre-v<N>-<timestamp>.db` next to the other backups (rotated
with `BACKUP_KEEP`), and that file is what you restore with
`python -m app.maintenance restore --input ... --yes`. Keep a copy off the
host: without it there is no way back from a migration you regret.

## Port 22 cutover and first run

1. Move real sshd to 2222 and verify a login on the new port from a second terminal.
2. On the Debian 13 host, run `docker compose up -d --build` as your normal user.
3. On the first run, open `http://your-server:8080` and create the admin account at `/setup`. Setup needs no token from the machine itself or a private-network address (`SETUP_TRUST_LOCAL_NETWORK=1`, the default) and stores a salted PBKDF2 hash in the database. From a public address setup instead requires the one-time token in the data volume (`docker compose exec daygle-ssh-honeypot cat /data/setup_token`), opened as `http://your-server:8080/setup?key=<token>`; that file is mode 0600, its token expires after `SETUP_TOKEN_TTL_MINUTES` (24 hours by default), and the next start after it expires writes a new one. Setup closes as soon as an account exists, including on installs upgraded from before this feature, so you never have to edit environment variables to create one. Use HTTPS if accessing the setup page remotely.
4. After setup, sign in with that account at `http://your-server:8080`; use **Sign out** in the top nav, or in the settings drawer when the nav is collapsed on a phone, to end the session. To read the IP list open `http://your-server:8080/ssh-blocklist.txt`; it needs no sign-in. A firewall can also consume the `blocklist` CLI (see [Blocklist enforcement](#blocklist-enforcement)).

## Development

Without Docker, the app runs as a normal user with a high port for the decoy listener:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest --cov=app            # DB, honeypot and dashboard tests
ruff check app tests
bandit -q -r app -ll
pip-audit -r requirements.txt
HONEYPOT_PORT=2222 python -m app
```

## Configuration

Environment variables (set under `environment:` in `docker-compose.yml`):

| Variable | Default | Purpose |
|---|---|---|
| `HONEYPOT_HOST` | `0.0.0.0` | Address the decoy SSH service binds to |
| `HONEYPOT_PORT` | `22` | Port the decoy SSH service listens on |
| `HONEYPOT_BANNER` | `OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` | Banner shown to scanners, without the `SSH-2.0-` prefix (asyncssh adds that) |
| `HONEYPOT_ENABLED` | `1` | Set `0` to run the dashboard alone |
| `WEB_HOST` | `0.0.0.0` | Address the dashboard binds to |
| `WEB_PORT` | `8080` | Dashboard port (`PORT` is also accepted, for hosts that inject it) |
| `DATA_DIR` | `/data` in Docker, `./data` otherwise | Where SQLite + host key are stored |
| `DB_PATH` | `$DATA_DIR/honeypot.db` | SQLite database file |
| `HOST_KEY_PATH` | `$DATA_DIR/host_key` | Decoy SSH host key (generated on first start) |
| `WEB_ADMIN_USER` | unset | Optional fallback account that skips first-run setup; also accepted for API Basic auth |
| `WEB_ADMIN_PASS` | unset | Password for that fallback account; use a long, unique password |
| `DATE_FORMAT` | `%Y-%m-%d %H:%M:%S %Z` | Default date/time display format |
| `RELATIVE_FORMAT` | `compact` | Default relative-time style: `compact` or `verbose` |
| `SETUP_TOKEN_TTL_MINUTES` | `1440` | How long the one-time setup link stays valid |
| `SETUP_TRUST_LOCAL_NETWORK` | `1` | Allow first-run setup without a token from loopback, private or link-local addresses; set `0` to always require the token |
| `STORE_CREDENTIALS` | `1` | Set `0` to store `[redacted]` instead of captured passwords/public-key fingerprints |
| `AUTH_FAILURE_LIMIT` | `10` | Failed dashboard logins per source IP before `429` |
| `AUTH_FAILURE_WINDOW_SECONDS` | `300` | Throttle window for failed logins |
| `AUTH_CACHE_SECONDS` | `60` | Cache lifetime for successful Basic-auth headers |
| `SESSION_TTL_HOURS` | `12` | How long a dashboard sign-in lasts before the session expires |
| `PASSWORD_MIN_LENGTH` | `12` | Default minimum dashboard admin password length at setup and on change (clamped to 8–128); the dashboard settings drawer can override it and saves the value in the database |
| `RETENTION_AUTO_PURGE` | `1` | Enforce the retention window and disk guard in the background (upgraded databases default to a 0-day window until configured) |
| `RETENTION_CHECK_MINUTES` | `60` | Background retention interval |
| `DB_MAX_MB` | `1024` | Delete oldest events above this database size (0 disables) |
| `MIN_FREE_MB` | `256` | Delete oldest events when free disk drops below this (0 disables) |
| `EVENT_QUEUE_SIZE` | `10000` | Bounded DB write queue; excess events are dropped and counted |
| `HONEYPOT_MAX_CONNECTIONS` | `256` | Concurrent connections accepted by the decoy |
| `HONEYPOT_MAX_PER_IP` | `20` | Concurrent decoy connections per source IP |
| `DASHBOARD_IP_LIMIT` | `200` | Per-IP rows rendered on the dashboard |
| `API_IP_LIMIT` | `5000` | Maximum `/api/ips` page size |
| `BACKUP_KEEP` | `0` | Default `--keep` for `maintenance.py backup`: how many auto-named backups to retain (0 keeps all) |
| `BLOCKLIST_MIN_EVENTS` | `5` | Events required inside the window before an address is listed by the blocklist command |
| `BLOCKLIST_WINDOW_HOURS` | `24` | Window for that count (0 = all recorded history) |
| `BLOCKLIST_MAX_IPS` | `10000` | Maximum addresses emitted by one blocklist run |
| `TRUSTED_PROXIES` | unset | Comma-separated proxy IPs/CIDRs allowed to set `X-Forwarded-For`; required for first-run setup to trust the real client address |

On a fresh install, open `/setup` from the server or a private-network machine
and create the admin username and password there; no token is needed from those
addresses, and the form stores a salted PBKDF2 hash. From a public address the
same form needs the one-time token in `DATA_DIR/setup_token`; keep that link
private and use HTTPS while creating the account. Databases from before this
setup feature keep their current access settings and are also handed a one-time
setup token, so an account can be created whenever you are ready. For
Docker Compose, you can alternatively provide `WEB_ADMIN_USER` and
`WEB_ADMIN_PASS` in the environment before `docker compose up -d`; configured
credentials skip setup.

After setup, the dashboard, stats, IP feed, and CSV export require signing in
at `/login` with that account. The browser holds an HttpOnly session cookie
(SameSite=Lax, `Secure` when served over HTTPS) that expires after
`SESSION_TTL_HOURS`; **Sign out** in the top bar deletes the server-side
session. API clients can keep using HTTP Basic auth with the same credentials.
Individual events, all events for an IP, and the complete event history can
then be deleted from the dashboard. The retention window — how many days to keep
events before they become purge candidates — is configured in the dashboard
settings drawer (**Settings** in the nav) and is persisted in the SQLite
database, so it survives restarts and applies to all admins. By default a fresh
install keeps events for 30 days and enforces that window in the background
every hour (`RETENTION_AUTO_PURGE=1`); tick **Keep every event** to disable age-based
purging and keep every event. Databases upgraded from an earlier version start
with automatic retention off (window 0) so an upgrade never deletes existing
history; set a window in the dashboard settings to opt in. While a window is
set, the disk guard also deletes the oldest events when the database exceeds
`DB_MAX_MB` or free space falls below `MIN_FREE_MB`; with the window at 0 no
automatic deletion runs at all. The dashboard's Purge now remains available for
an immediate manual purge. Keep the
site behind HTTPS when exposing it beyond a trusted network. Date/time format, timezone, and relative-time selections are
saved in that browser's local storage and apply to dashboard displays only;
stored timestamps and CSV exports remain UTC.

Captured usernames and banners are capped at 512 characters, and CSV exports prefix cells that would be evaluated as spreadsheet formulas with `'`.

### Dashboard settings

**Settings** in the top navigation opens the settings drawer; on screens under
720px the nav links are hidden, and **Settings**, which stays in the nav, is
the entry point.
`/#settings` opens the drawer directly, so it can be bookmarked or linked, and
closing it drops the hash again. While it is open the page behind it is marked
`inert`, so keyboard and screen-reader focus stay inside the drawer.

![Settings drawer](docs/settings-drawer.png)

- **Appearance** - date/time format, time zone and relative-time style. These are
  stored in this browser's local storage, so every device keeps its own.
- **Data** - the retention window. Type a number of days, or tick **Keep every
  event** to store the 0 that turns age-based purging off. Saving a *shorter*
  window asks for confirmation and reports how many events would become purge
  candidates, because the background check - not the save - does the deletion.
  **Purge now** deletes immediately and reports how many rows went.
- **Server** - read-only facts about the deployment: honeypot port, database
  path, Python version and uptime, whether first-run setup trusts the local
  network, whether a setup token is on disk, how many `TRUSTED_PROXIES` are
  configured, whether auto-purge runs, and the newest admin actions.
- **Session** - who is signed in, **Change password**, **Sign out everywhere**
  and **Sign out**. Changing the password asks for the current one, stores a new
  salted PBKDF2 hash and revokes every session, so a copied cookie stops working
  as soon as the password rotates. Installs that use `WEB_ADMIN_USER` and
  `WEB_ADMIN_PASS` are told to change those instead, since there is no stored
  account to rotate. **Minimum password length** sets how many characters the
  admin password needs at first-run setup and on change (8 to 128). The value is
  saved in the database like the retention window, and `PASSWORD_MIN_LENGTH` is
  the default until one is saved. **Save length** applies it at once to the
  change-password fields and shows a status line.

Retention changes, purges, "Delete All Records", password changes, minimum
password length changes and "Sign out everywhere" are appended to the
`admin_actions` table with the acting
username and a short detail. Deletions nobody clicked on are recorded too: the
hourly retention sweep writes `retention_purged` with the actor `retention`, and
`maintenance.py purge`, `prune` and `restore` write theirs with the actor
`cli:<user>` - so a cron job that empties the feed shows up in the same list as
a change made from the drawer. The newest five are listed in the Server group,
so events that disappear during a retention window can be attributed
afterwards.
The table keeps its newest 500 rows: the cap is applied on every write (and
repeated by the hourly background check), so the audit trail cannot grow
without bound whether or not event retention is switched off.

### Credential storage

Passwords and public-key fingerprints are recorded by default so the dashboard
shows what attackers tried. Set `STORE_CREDENTIALS=0` on shared or regulated
hosts: usernames, timestamps and connection metadata are still recorded, and
credential details are stored as `[redacted]`. CSV exports follow the same
policy.

### Monitoring

Four unauthenticated probes are available for orchestration and monitoring:

- `GET /healthz` - the process is up.
- `GET /readyz` - the database answers; the body also reports `honeypot` and
  `pending_writes`. It returns `503` only when the database is unavailable.
- `GET /status.json` - a small status summary with uptime, database and
  honeypot state, pending writes, and aggregate event, IP and last-seen counts.
  It returns `503` when the database is unavailable.
- `GET /metrics` - Prometheus text format with counters
  (`daygle_events_recorded_total`, `daygle_events_dropped_total`,
  `daygle_connections_rejected_total`, `daygle_retention_deleted_total`,
  `daygle_http_requests_total`, `daygle_auth_failures_total`) and gauges
  (`daygle_active_connections`, `daygle_event_writes_pending`,
  `daygle_database_size_bytes`, `daygle_disk_free_bytes`,
  `daygle_events_total`, `daygle_auth_attempts_total`,
  `daygle_unique_ips_total`, `daygle_database_up`, `daygle_uptime_seconds`).

These endpoints expose aggregates only, never event rows. Restrict them at the
reverse proxy if the dashboard is public.

### Blocklist enforcement

The recorded events can drive a host firewall. The firewall path is the
maintenance CLI, run on the Docker host:

- `python -m app.maintenance blocklist` emits the filtered list as plain text
  (one address per line) or JSON with per-IP counts. `--min-events` and
  `--window-hours` default to `BLOCKLIST_MIN_EVENTS` and `BLOCKLIST_WINDOW_HOURS`.
- `deploy/blocklist-sync.sh` runs that command inside the container on a timer
  and applies the result to an nftables set (setup below). It needs no open HTTP
  port and no dashboard credentials.

`GET /ssh-blocklist.txt` is a public plain-text feed and needs no password. It
returns every address ever seen, or the threshold-filtered list with
`?min_events=5&window_hours=24`. Add `?format=fail2ban`, `iptables`, `nftables`
or `json` for those formats; fail2ban and firewall formats merge adjacent
addresses into CIDR ranges. Allowlisted addresses and subnet blocks are left
out of the feed and exports. Restrict it at the reverse proxy if you do not
want it public. The list holds only addresses that already reached the host.

Only globally routable IPv4 addresses are emitted. Invalid rows, IPv6 and
private, loopback or documentation ranges are dropped before rendering, so a
feed cannot lock you out of your own host; `--include-reserved` overrides this
for lab use.

To apply it with nftables on the Docker host:

```bash
sudo nft add table inet filter      # only if you do not already have one
sudo nft add set inet filter daygle_blocklist '{ type ipv4_addr; }'
sudo nft add rule inet filter input ip saddr @daygle_blocklist drop
```

Then install the refresh job, which rebuilds the set every five minutes. Run this from the checkout: the `sed` rewrites the unit's `COMPOSE_DIR` and `ExecStart` to `$HOME/ssh_honeypot`, so change that path if you cloned somewhere else.

```bash
sudo cp deploy/daygle-blocklist.service deploy/daygle-blocklist.timer /etc/systemd/system/
sudo sed -i "s#/opt/ssh_honeypot#$HOME/ssh_honeypot#g" /etc/systemd/system/daygle-blocklist.service
sudo systemctl daemon-reload
sudo systemctl enable --now daygle-blocklist.timer
```

`deploy/blocklist-sync.sh` asks the container for the filtered list, validates
every line again and replaces the set in one `nft -f` transaction. It creates
the set on first run but never adds the `drop` rule itself. Tune it with
`MIN_EVENTS`, `WINDOW_HOURS`, `FAMILY_TABLE` and `SET_NAME` in the service file.
Keep the threshold high enough that ordinary scanners still reach the decoy:
blocking an address also stops collecting data from it.

### Reverse proxy with TLS

Do not expose port `8080` directly. The bundled [`deploy/Caddyfile`](deploy/Caddyfile)
terminates TLS and forwards to the app:

```bash
DOMAIN=honeypot.example.com \
  docker compose -f docker-compose.yml -f deploy/compose.tls.yml up -d
```

Caddy obtains a certificate automatically for a public domain and sets HSTS and
the other security headers. The overlay sets `TRUSTED_PROXIES=172.16.0.0/12` so
auth throttling and request logs see the real client address from
`X-Forwarded-For`; adjust it if your Docker network uses a different range. The
TLS overlay requires Docker Compose 2.24.4 or newer. It keeps SSH on port 22
and removes the direct host mapping for dashboard port 8080.

**Always list your proxy in `TRUSTED_PROXIES`.** First-run setup trusts loopback
and private-network clients so a new install needs no token, and it decides that
from the client address. A proxy that forwards to the dashboard over loopback or
a private address also sends `X-Forwarded-For`; a forwarded request from a peer
that is not in `TRUSTED_PROXIES` is treated as an unknown origin, so `/setup`
falls back to requiring the one-time token instead of trusting the proxy's
address. Listing the proxy's address or network makes the real client address
count: a public visitor needs the token, a private one does not. The dashboard
resolves `X-Forwarded-For` itself and starts uvicorn with its own proxy-header
handling off, so the header never sets the client address unless the peer is
listed in `TRUSTED_PROXIES`.

### Maintenance CLI

Run maintenance without the web server:

```bash
python -m app.maintenance stats
python -m app.maintenance backup --keep 7
python -m app.maintenance vacuum
python -m app.maintenance purge --days 30 --yes
python -m app.maintenance prune
python -m app.maintenance cleanup --yes
python -m app.maintenance restore --input /data/backups/honeypot.db --yes
python -m app.maintenance blocklist --min-events 5 --window-hours 24
```

`prune` caps the `admin_actions` audit log at its newest 500 rows (`--keep`
overrides that). Nothing needs to be scheduled for this: the table is capped on
every write, and the hourly retention check repeats the cap, whatever
`RETENTION_AUTO_PURGE` is set to. `prune` is there for trimming a table that
grew some other way - a restored backup, or a database from an older version -
and prints `{"keep": 500, "pruned": N}` so you can see what went.

`cleanup` deletes event rows whose IP is not a valid IPv4 or IPv6 address
(`unknown`, empty strings, malformed text) and prints `{"removed": N}`. Startup
migration 3 already removes those rows (after the usual pre-migration backup);
run `cleanup` if a restored backup or an old database brought them back.

`purge`, `prune`, `cleanup` and `restore` append their own row to `admin_actions` (actor
`cli:<user>`), so a deletion made by cron is listed in the dashboard's Server
group like one made from the drawer. `backup` does not - it destroys nothing.

In Docker, prefix the commands with `docker compose exec daygle-ssh-honeypot`.
Backups use SQLite's online backup API and are safe while the app runs.
`--keep N` rotates the auto-named `honeypot-*.db` files in the destination
directory, keeping the newest N (default keeps everything; set `BACKUP_KEEP` to
change that). `restore` checks the source's SQLite integrity and honeypot tables
before replacing the live database, copies beside it and renames into place, and
re-applies pending migrations afterwards. Stop the container before `restore`
so no other connection is holding the old file.

A cron job keeps backups current, for example every six hours:

```cron
0 */6 * * * cd /path/to/checkout && docker compose exec -T daygle-ssh-honeypot python -m app.maintenance backup --keep 7
```

Copy the backups off the host as well - a backup on the same disk does not
survive disk loss.
