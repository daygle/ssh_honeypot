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

Open `http://<server-LAN-IP>:8080/setup` on the LAN. For example, a server at
`192.168.1.10` uses `http://192.168.1.10:8080/setup`. Use HTTPS or an SSH
tunnel before sending secrets across a network you cannot fully trust.

**Keep the management port off the internet.** Set `DASHBOARD_BIND_IP` in
`.env` to the server's LAN IPv4 address before starting Compose. Otherwise
Docker publishes 8080 on all IPv4 interfaces. Allow TCP 8080 only from your
management subnet at the router and Docker-aware host firewall. Never forward
8080 from the WAN. The web app also filters source addresses, but NAT and
proxies can obscure them. These restrictions do not change SSH on port 22.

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

With the [TLS overlay](#reverse-proxy-with-tls), open the dashboard at your
domain instead of the first command. Port 8080 is not published there.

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
3. Read the one-time token with `docker compose exec daygle-ssh-honeypot cat /data/setup_token`. Paste it into the form at `/setup`, then create your administrator account. Existing installations without an account also require this step. Old token URLs no longer work.
4. After setup, sign in with that account at `http://your-server:8080`; use **Sign out** in the top nav, or under **Settings → Security**, to end the session. To read the IP list open `http://your-server:8080/ssh-blocklist.txt`; it needs no sign-in. A firewall can also consume the `blocklist` CLI (see [Blocklist enforcement](#blocklist-enforcement)).

## Container limits

Compose caps what the containers can use, so a flood on port 22 cannot starve
the host. Set these in `.env` to change the honeypot's limits:

| Variable | Default | Purpose |
|---|---|---|
| `HONEYPOT_MEMORY` | `512m` | Memory limit. Normal use is around 100 MB |
| `HONEYPOT_CPUS` | `1.0` | CPU cores. Must not exceed what the host has |

If the memory limit is reached, Docker restarts the container. Raise it if you
raise `HONEYPOT_MAX_CONNECTIONS`. Backup downloads and vacuum write a temporary
copy of the database to the `daygle-data` volume, so they need that much free
disk space.

## IPv6

Compose gives the containers an IPv6 network, so IPv6 attackers are recorded
under their own address. Without it, Docker relays them all through its gateway
(`172.x.0.1`), and the LAN filter would treat IPv6 visitors behind the TLS proxy
as local. The blocklist still covers IPv4 only.

This needs Docker Engine 27 or later. If the host's kernel has IPv6 disabled and
Compose cannot create the network, set `HONEYPOT_IPV6=false` in `.env`.
Otherwise leave it unset: setting it also makes the TLS overlay listen on IPv4
only, so that relayed visitors cannot pass the LAN filter.

Updating as usual recreates the network. If your Compose version refuses to, run
`docker compose down` first; that keeps the recorded events.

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

The `.txt` requirements files pin every package, including indirect ones, with
hashes for Linux and macOS. To change a dependency, edit the matching `.in` file
and regenerate all three (a test checks that they agree):

```bash
pip install pip-tools
for name in requirements requirements-dev requirements-browser; do
  pip-compile --generate-hashes --strip-extras --allow-unsafe -o $name.txt $name.in
done
```

A push to `main` or a `v*` tag publishes the image to GHCR, but only after the
tests, scans and container checks in `ci.yml` have passed.

## Configuration

Environment variables (set under `environment:` in `docker-compose.yml`):

| Variable | Default | Purpose |
|---|---|---|
| `HONEYPOT_HOST` | empty | Address the decoy SSH service binds to; empty means every IPv4 and IPv6 address |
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
| `SETUP_TRUST_LOCAL_NETWORK` | `0` | Leave disabled to require the one-time token even on the LAN |
| `WEB_LAN_ONLY` | `1` | Limit all HTTP endpoints to loopback, RFC 1918 IPv4 and IPv6 unique-local addresses |
| `DASHBOARD_BIND_IP` | `0.0.0.0` | Compose host binding for TCP 8080. Prefer the server's LAN IP |
| `ALLOW_LEGACY_PUBLIC_DASHBOARD` | `0` | Compatibility option for old databases without accounts. Enabling it exposes recorded data to anyone who can reach the dashboard |
| `STORE_CREDENTIALS` | `1` | Set `0` to store `[redacted]` instead of captured passwords/public-key fingerprints |
| `AUTH_FAILURE_LIMIT` | `10` | Failed dashboard logins per source IP before `429` |
| `AUTH_FAILURE_WINDOW_SECONDS` | `300` | Throttle window for failed logins |
| `AUTH_CACHE_SECONDS` | `60` | Cache lifetime for successful Basic-auth headers |
| `SESSION_TTL_HOURS` | `12` | How long a dashboard sign-in lasts before the session expires |
| `PASSWORD_MIN_LENGTH` | `12` | Default minimum dashboard admin password length at setup and on change (clamped to 8–128); the Security section of Settings can override it and saves the value in the database |
| `RETENTION_AUTO_PURGE` | `1` | Enforce the retention window and disk guard in the background (upgraded databases default to a 0-day window until configured) |
| `RETENTION_CHECK_MINUTES` | `60` | Background retention interval |
| `DB_MAX_MB` | `1024` | Delete oldest events while the data in the database exceeds this (0 disables) |
| `MIN_FREE_MB` | `256` | Delete oldest events when free disk plus reusable database space drops below this (0 disables) |
| `EVENT_QUEUE_SIZE` | `10000` | Bounded DB write queue; excess events are dropped and counted |
| `HONEYPOT_MAX_CONNECTIONS` | `256` | Concurrent connections accepted by the decoy |
| `HONEYPOT_MAX_PER_IP` | `20` | Concurrent decoy connections per IPv4 address or IPv6 /64 |
| `DASHBOARD_IP_LIMIT` | `200` | Per-IP rows rendered on the dashboard |
| `API_IP_LIMIT` | `5000` | Maximum `/api/ips` page size |
| `BACKUP_KEEP` | `0` | Default `--keep` for `maintenance.py backup`: how many auto-named backups to retain (0 keeps all) |
| `BLOCKLIST_MIN_EVENTS` | `5` | Events required inside the window before an address is listed by the blocklist command |
| `BLOCKLIST_WINDOW_HOURS` | `24` | Window for that count (0 = all recorded history) |
| `BLOCKLIST_MAX_IPS` | `10000` | Maximum addresses emitted by one blocklist run |
| `TRUSTED_PROXIES` | unset | Comma-separated proxy IPs/CIDRs allowed to set `X-Forwarded-For`; required for first-run setup to trust the real client address |

The setup token is stored in `DATA_DIR/setup_token` with mode 0600 and
expires after 24 hours by default. Restart after expiry to generate a new
token. Submit it in the form, never in a URL. The account uses a salted
PBKDF2 password hash. Providing both `WEB_ADMIN_USER` and `WEB_ADMIN_PASS`
before startup skips enrollment.

After setup, the dashboard, stats, IP feed, and CSV export require signing in
at `/login` with that account. The browser holds an HttpOnly session cookie
(SameSite=Lax, `Secure` when served over HTTPS) that expires after
`SESSION_TTL_HOURS`; **Sign out** in the top bar deletes the server-side
session. API clients can keep using HTTP Basic auth with the same credentials.
Individual events, all events for an IP, and the complete event history can
then be deleted from the dashboard. The retention window — how many days to keep
events before they become purge candidates — is configured in the dashboard
under **System → Data Retention** and is persisted in the SQLite
database, so it survives restarts and applies to all admins. By default a fresh
install keeps events for 30 days and enforces that window in the background
every hour (`RETENTION_AUTO_PURGE=1`); tick **Keep every event** to disable age-based
purging and keep every event. Databases upgraded from an earlier version start
with automatic retention off (window 0) so an upgrade never deletes existing
history; set a window on the System page to opt in. While a window is
set, the disk guard also deletes the oldest events when the stored data exceeds
`DB_MAX_MB` or free space falls below `MIN_FREE_MB`; with the window at 0 no
automatic deletion runs at all. Deleting events does not shrink the database
file: SQLite reuses the freed space for new events, and the guard counts it as
free. Large deletions run in small batches so attackers are still recorded
meanwhile; millions of events can take a few minutes. Use **System → Vacuum database** to return it to the disk. If something
else fills the disk and deleting events could not free enough, the guard keeps
the history and logs a warning. The dashboard's Purge now remains available for
an immediate manual purge. Keep the
site behind HTTPS when exposing it beyond a trusted network. Date/time format, timezone, and relative-time selections are
saved in that browser's local storage and apply to dashboard displays only;
stored timestamps and CSV exports remain UTC.

Captured usernames and banners are capped at 512 characters, and CSV exports prefix cells that would be evaluated as spreadsheet formulas with `'`.

### Dashboard navigation

On smaller screens, open **Menu** to switch pages. Each page and tab has
a bookmarkable URL. IP links open the source timeline and incident report.

| Page | What to find there |
| --- | --- |
| Overview (`/`) | Connection counts, attack trends, top offenders and hourly probe volume |
| Activity (`/activity`) | Live events, filters, CSV export and bulk actions |
| Sessions (`/sessions`) | Up to 50 recent bursts grouped by source IP, with duration, samples and links to investigate. A gap over 10 minutes separates bursts within the latest 3,000 events. |
| Credentials (`/credentials`) | **Attempts** opens the searchable table. **Summary** shows the top guesses and links to matching attempts. |
| Blocklist (`/feed`) | **Blocked IPs** previews the configured list and retains the observed source feed. **Rules** manages manual blocks, allowlists and subnets. **Configuration** changes thresholds without restarting SSH. |
| System (`/system`) | Listener and database status, retention, backups, integrity checks, vacuum and audit history |
| Settings (`/settings`) | Appearance, SSH port and banner, password policy and session controls |

**Export filtered list** downloads the current configured firewall candidates
from `/feed/export`. Your firewall must import the list to enforce it.
The raw `/ssh-blocklist.txt` endpoint retains its existing behavior.

### System and account controls

- **Appearance** - date/time format, time zone and relative-time style. These are
  stored in this browser's local storage, so every device keeps its own.
- **Data Retention** - the retention window. Type a number of days, or tick **Keep every
  event** to store the 0 that turns age-based purging off. Saving a *shorter*
  window asks for confirmation and reports how many events would become purge
  candidates, because the background check - not the save - does the deletion.
  **Purge now** deletes immediately and reports how many rows went.
- **System Status** - read-only facts about the deployment: honeypot port, database
  path, Python version and uptime, whether first-run setup trusts the local
  network, whether a setup token is on disk, how many `TRUSTED_PROXIES` are
  configured and whether auto-purge runs.
- **Security** - who is signed in, **Change password**, **Sign out everywhere**
  and **Sign out**. Changing the password asks for the current one, stores a new
  salted PBKDF2 hash and revokes every session, so a copied cookie stops working
  as soon as the password rotates. Installs that use `WEB_ADMIN_USER` and
  `WEB_ADMIN_PASS` are told to change those instead, since there is no stored
  account to rotate; those installs end every session when the app restarts. **Minimum password length** sets how many characters the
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
a change made from the dashboard. The newest 50 appear in **System → Audit Log**,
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

`GET /ssh-blocklist.txt` is an unauthenticated plain-text feed within the allowed network and needs no password. It
returns every address ever seen, or the threshold-filtered list with
`?min_events=5&window_hours=24`. Add `?format=fail2ban`, `iptables`, `nftables`
or `json` for those formats; fail2ban and firewall formats merge adjacent
addresses into CIDR ranges, so an nftables set needs `flags interval`. Subnet
blocks are included; allowlisted addresses, and any subnet block that overlaps
one, are left out. Restrict it at the reverse proxy if you do not
want it public. The list holds only addresses that already reached the host.

Only globally routable IPv4 addresses are emitted. Invalid rows, IPv6 and
private, loopback or documentation ranges are dropped before rendering, so a
feed cannot lock you out of your own host. A subnet block that contains such a
range (`192.0.0.0/8` contains `192.168.0.0/16`) is refused; `--include-reserved` overrides this
for lab use.

To apply it with nftables on the Docker host:

```bash
sudo nft add table inet filter      # only if you do not already have one
sudo nft add set inet filter daygle_blocklist '{ type ipv4_addr; flags interval; auto-merge; }'
sudo nft add rule inet filter input ip saddr @daygle_blocklist drop
```

Sets created before subnet blocks were supported lack `flags interval;
auto-merge;`. The sync script keeps filling them with single addresses and
reports each subnet it skips. To upgrade, delete the `drop` rule and the set
(`sudo nft -a list chain inet filter input` shows the rule's handle), then run
the commands above.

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
terminates TLS and forwards to the app. Add these lines to `.env`, with your own
domain, then run `docker compose up -d`:

```
COMPOSE_FILE=docker-compose.yml:deploy/compose.tls.yml
DOMAIN=honeypot.example.com
```

Keep both lines in `.env` rather than on the command line. Every other
`docker compose` command in this README, updates included, then uses the overlay
too. An update without it publishes port 8080 again and the domain answers 403.

Caddy obtains a certificate automatically for a public domain and sets HSTS and
the other security headers. The overlay sets `TRUSTED_PROXIES=172.16.0.0/12` so
the LAN filter and auth throttling see the real client address from
`X-Forwarded-For`; adjust it if your Docker network uses a different range.
Request logs show Caddy's address instead. The
TLS overlay requires Docker Compose 2.24.4 or newer. It keeps SSH on port 22
and removes the direct host mapping for dashboard port 8080.

List only the actual reverse proxy in `TRUSTED_PROXIES`. The bundled overlay
assumes a Docker bridge in `172.16.0.0/12`. Narrow this to the proxy address
where possible. Configure the proxy to overwrite client-supplied forwarding
headers. Missing or invalid client addresses from a trusted proxy are denied.
The TLS overlay keeps the LAN restriction. Use split DNS for LAN access via
a domain. You can close port 443 to the internet, but keep port 80 open:
the certificate authority must reach one of them to issue and renew the
certificate. Port 80 only answers those checks and redirects to HTTPS.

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
`cli:<user>`), so a deletion made by cron is listed in the System audit
log alongside dashboard deletions. `backup` does not - it destroys nothing.

In Docker, prefix the commands with `docker compose exec daygle-ssh-honeypot`.
Backups use SQLite's online backup API and are safe while the app runs.
`--keep N` rotates the auto-named `honeypot-*.db` files in the destination
directory, keeping the newest N (default keeps everything; set `BACKUP_KEEP` to
change that). `restore` checks the source's SQLite integrity and honeypot tables
before replacing the live database, copies beside it and renames into place, and
re-applies pending migrations afterwards. It also ends every dashboard session,
because the backup may hold ones that were since signed out. Stop the container before `restore`
so no other connection is holding the old file.

A cron job keeps backups current, for example every six hours:

```cron
0 */6 * * * cd /path/to/checkout && docker compose exec -T daygle-ssh-honeypot python -m app.maintenance backup --keep 7
```

Copy the backups off the host as well - a backup on the same disk does not
survive disk loss.
