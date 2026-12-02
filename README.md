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
git clone <this repo> ssh_honeypot && cd ssh_honeypot
```

The honeypot takes host port **22**. Before starting it, move your real SSH daemon off 22 (keep your current SSH session open the whole time):

```bash
sudo nano /etc/ssh/sshd_config      # set: Port 2222
sudo systemctl restart ssh
sudo ufw allow 2222/tcp             # if you use a firewall
ssh -p 2222 youruser@your-server    # verify from a second terminal
```

Only then start the honeypot:

```bash
docker compose up -d --build   # from the ssh_honeypot checkout
docker compose logs -f
```

Run it as a normal user, not root: with Docker group membership on the Debian 13 host, the container binds port 22 itself, and running as root offers no advantage and exposes you to a real lockout if you turn on port 22 without moving sshd.

Dashboard: `http://your-server:8080`.

Stop / remove:

```bash
docker compose down          # keeps the data volume
docker compose down -v       # also wipes recorded history
```

## Updating

Pull the new code and rebuild the image:

```bash
cd ssh_honeypot
git pull
docker compose build         # required: a restart alone keeps the old image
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

## What to run before starting

1. Move real sshd to 2222 and verify a login on the new port from a second terminal.
2. On the Debian 13 host, run `docker compose up -d --build` as your normal user.
3. On the first run, read the one-time setup token from the data volume (`docker compose exec daygle-ssh-honeypot cat /data/setup_token`) and open `http://your-server:8080/setup?key=<token>` from a trusted network. The file is mode 0600 and the token expires after `SETUP_TOKEN_TTL_MINUTES` (24 hours by default); restart the app to issue a fresh one. Create the admin account there before using the dashboard. Use HTTPS if accessing the setup page remotely.
4. After setup, sign in at `http://your-server:8080`; for the IP list use `http://your-server:8080/ssh-blocklist.txt`.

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
| `WEB_PORT` | `8080` | Dashboard port |
| `DATA_DIR` | `/data` in Docker, `./data` otherwise | Where SQLite + host key are stored |
| `DB_PATH` | `$DATA_DIR/honeypot.db` | SQLite database file |
| `HOST_KEY_PATH` | `$DATA_DIR/host_key` | Decoy SSH host key (generated on first start) |
| `WEB_ADMIN_USER` | unset | Enables dashboard login and authenticated record deletion/purge |
| `WEB_ADMIN_PASS` | unset | Password for the dashboard account; use a long, unique password |
| `DATE_FORMAT` | `%Y-%m-%d %H:%M:%S %Z` | Default date/time display format |
| `RELATIVE_FORMAT` | `compact` | Default relative-time style: `compact` or `verbose` |
| `SETUP_TOKEN_TTL_MINUTES` | `1440` | How long the one-time setup link stays valid |
| `STORE_CREDENTIALS` | `1` | Set `0` to store `[redacted]` instead of captured passwords/public-key fingerprints |
| `AUTH_FAILURE_LIMIT` | `10` | Failed dashboard logins per source IP before `429` |
| `AUTH_FAILURE_WINDOW_SECONDS` | `300` | Throttle window for failed logins |
| `AUTH_CACHE_SECONDS` | `60` | Cache lifetime for successful Basic-auth headers |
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
| `BLOCKLIST_MIN_EVENTS` | `5` | Events required inside the window before an address is listed by the firewall feed |
| `BLOCKLIST_WINDOW_HOURS` | `24` | Window for that count (0 = all recorded history) |
| `BLOCKLIST_MAX_IPS` | `10000` | Maximum addresses emitted by one blocklist run |
| `TRUSTED_PROXIES` | unset | Comma-separated proxy IPs/CIDRs allowed to set `X-Forwarded-For` |

On a fresh install, open the first-run setup link printed in the app logs and
create the admin username and password in its one-time setup form. Passwords
are stored as salted PBKDF2 hashes. Keep the initial setup link private and use
HTTPS or a trusted private network while creating the account. Databases from
before this setup feature keep their current access settings. For Docker
Compose, you can alternatively provide `WEB_ADMIN_USER` and `WEB_ADMIN_PASS`
in the environment before `docker compose up -d`; configured credentials skip setup.

After setup, the dashboard, stats, IP feed, and CSV export require the same
HTTP Basic login; the browser prompts for the configured credentials.
Individual events, all events for an IP, and the complete event history can
then be deleted from the dashboard. The retention window — how many days to keep
events before they become purge candidates — is configured in the dashboard
settings panel (the gear button in the top bar) and is persisted in the SQLite
database, so it survives restarts and applies to all admins. By default a fresh
install keeps events for 30 days and enforces that window in the background
every hour (`RETENTION_AUTO_PURGE=1`); set the window to 0 to disable age-based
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

### Credential storage

Passwords and public-key fingerprints are recorded by default so the dashboard
shows what attackers tried. Set `STORE_CREDENTIALS=0` on shared or regulated
hosts: usernames, timestamps and connection metadata are still recorded, and
credential details are stored as `[redacted]`. CSV exports follow the same
policy.

### Monitoring

Three unauthenticated probes are available for orchestration and monitoring:

- `GET /healthz` - the process is up.
- `GET /readyz` - the database answers; the body also reports `honeypot` and
  `pending_writes`. It returns `503` only when the database is unavailable.
- `GET /metrics` - Prometheus text format with counters
  (`daygle_events_recorded_total`, `daygle_events_dropped_total`,
  `daygle_http_requests_total`, `daygle_auth_failures_total`) and gauges
  (active connections, pending writes, database size, free disk).

These endpoints expose aggregates only, never event rows. Restrict them at the
reverse proxy if the dashboard is public.

### Blocklist enforcement

The recorded events can drive a host firewall:

- `GET /ssh-blocklist.txt` returns every address ever seen. Add
  `?min_events=5&window_hours=24` to receive only addresses that crossed a
  threshold, which is what a firewall should consume.
- `python -m app.maintenance blocklist` emits the same filtered list as plain
  text (one address per line) or JSON with per-IP counts.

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

Then install the refresh job, which rebuilds the set every five minutes:

```bash
sudo cp deploy/daygle-blocklist.service deploy/daygle-blocklist.timer /etc/systemd/system/
sudo sed -i 's#/opt/ssh_honeypot#/path/to/your/checkout#' /etc/systemd/system/daygle-blocklist.service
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
base compose file still publishes `8080`, so firewall it or remove that mapping
when using the proxy.

### Maintenance CLI

Run maintenance without the web server:

```bash
python -m app.maintenance stats
python -m app.maintenance backup --keep 7
python -m app.maintenance vacuum
python -m app.maintenance purge --days 30 --yes
python -m app.maintenance restore --input /data/backups/honeypot.db --yes
python -m app.maintenance blocklist --min-events 5 --window-hours 24
```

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
