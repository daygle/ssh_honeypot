# Security Policy

## Supported Versions

Only the latest code on the `main` branch is supported. There are no long-term
supported releases - deploy from `main` (or the published
`ghcr.io/daygle/ssh_honeypot` image) to stay current.

## Reporting a Vulnerability

Please report security issues privately. Do not open a public GitHub issue for an
undisclosed vulnerability.

- Preferred: GitHub's private vulnerability reporting ("Security" tab -> "Report
  a vulnerability" on this repository).
- If that is unavailable, open a GitHub issue asking for a private contact
  channel and one will be provided.

Please include a description of the issue, steps to reproduce, the affected
component (honeypot, dashboard, Docker setup) and any suggested fix.

## What to Expect

- No guaranteed response time, because this is a small project.
- A fix or mitigation plan for confirmed issues, as soon as we can.
- Coordinated disclosure: please allow time for a fix before publishing details.

## Scope Notes

This project is a honeypot, so some behaviours look like security issues but are
intentional:

- The decoy SSH service never authenticates anyone and never opens a shell - all
  credentials are rejected and only recorded as evidence.
- A fresh install requires first-run admin setup, after which the dashboard and
  data exports are protected by a sign-in page and a server-side session cookie.
  Upgraded databases without an account also require setup by default.
  The blocklist, status, metrics and health endpoints do not require a login.
  The LAN filter covers all HTTP routes. Limit dashboard access to a trusted
  management subnet and use TLS or a tunnel for sensitive traffic. NAT or a
  misconfigured proxy can hide an external client behind a private address.
  Run the decoy on a dedicated isolated host or VM, deny new outbound
  connections and prevent access to other LAN services and cloud metadata.
  SSH and the dashboard share a process and data volume. A process compromise
  could expose both, even with authentication controls.
- Recorded usernames and passwords are attacker guesses. Treat exports as
  sensitive data. Set `STORE_CREDENTIALS=0` to keep only usernames and
  connection metadata; credential details are then stored as `[redacted]`.
- The dashboard throttles failed sign-ins, Basic-auth attempts and wrong current
  passwords on a password change per source IP, and caches successful Basic headers
  briefly. `TRUSTED_PROXIES` must list your reverse proxy, otherwise every request appears to come from the proxy address.
- Session cookies hold a random token; only its SHA-256 hash is stored in SQLite.
  Sessions expire after `SESSION_TTL_HOURS` (12 by default), signing out deletes
  the row, and the cookie is HttpOnly with `SameSite=Lax` (plus `Secure` when the
  request arrives over HTTPS). Changing the admin password requires the current
  password, stores a new salted PBKDF2 hash and revokes every session, and
  "Sign out everywhere" deletes every session row, so both end a stolen cookie.
  An install that signs in with `WEB_ADMIN_USER`/`WEB_ADMIN_PASS` has no stored
  account to rotate; those credentials must be changed in the environment, and
  the restart that applies them ends every session.
- Actions that change or delete data - retention window changes, "Purge now",
  "Delete All Records", password changes and "Sign out everywhere" from the
  dashboard, the hourly retention sweep (actor `retention`) and
  `maintenance purge`, `prune` and `restore` (actor `cli:<user>`) - are appended
  to the `admin_actions` table with the acting username. The newest 50 are
  shown in the System audit log so missing events can be attributed to an admin,
  a cron job or the background retention check. The table is capped at its newest 500 rows on every write, and again by the background
  check, so the audit trail cannot fill the database even with event retention
  switched off.
- `/healthz`, `/readyz`, `/status.json` and `/metrics` are unauthenticated and
  expose aggregate counts only, never event rows. Restrict them at the proxy if
  needed.
- All clients need the one-time setup token by default. Enter it into the
  setup form over a secure connection. URLs can appear in browser history
  and access logs. Keep tokenless enrollment and legacy public access disabled.
  The token file at `DATA_DIR/setup_token`, the database and its backups have
  mode 0600. The token expires after `SETUP_TOKEN_TTL_MINUTES` and is removed on successful setup.
- `maintenance.py blocklist` (the firewall path, driven by
  `deploy/blocklist-sync.sh`) and the public `/ssh-blocklist.txt` feed
  parse addresses with Python's `ipaddress` and emit only globally routable IPv4, so
  attacker-influenced rows can neither inject firewall syntax nor cause private
  or loopback ranges to be blocked. The optional host-side sync script runs as
  root, manages one nftables set and flushes only that set.
- `maintenance.py restore` runs a read-only `integrity_check` and requires the
  events table before replacing the live database, and copies the file beside it
  before renaming, so a bad or interrupted restore cannot truncate live data.
- The container is deliberately hardened: unprivileged user, read-only
  filesystem, dropped capabilities, `no-new-privileges` and memory, CPU and
  process limits.

Out of scope:

- Denial-of-service against the honeypot port itself.
- Reports that the decoy SSH service "accepts connections" or "shows a login
  prompt" - that is the design.
- Issues in third-party dependencies with no demonstrated impact on this
  project. Those are best reported upstream; Dependabot tracks our dependencies.

## Dependency Updates

Dependabot opens weekly update PRs for the Python, Docker and GitHub Actions
dependencies. Python packages are pinned with hashes, the base image by digest
and the actions by commit. CI runs `ruff`, `bandit`, `pip-audit`, an image scan
and the test suite with a coverage floor. An image is published only after all
of them pass, and includes provenance and an SBOM. The image scan fails on
critical vulnerabilities that have a released fix and lists the others. Vulnerabilities in
dependencies that affect this project can also be reported through the private
channel above.
