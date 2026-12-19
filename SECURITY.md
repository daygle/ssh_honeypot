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

- Acknowledgement within 7 days.
- A fix or mitigation plan for confirmed issues, typically within 30 days.
- Coordinated disclosure: please allow time for a fix before publishing details.

## Scope Notes

This project is a honeypot, so some behaviours look like security issues but are
intentional:

- The decoy SSH service never authenticates anyone and never opens a shell - all
  credentials are rejected and only recorded as evidence.
- A fresh install requires first-run admin setup, after which the dashboard and
  data exports are protected by a sign-in page and a server-side session cookie.
  The only exception is `/ssh-blocklist.txt`, a public plain-text list of
  blocking candidates that needs no sign-in; restrict it at the reverse proxy if
  you do not want it public.
  Databases from before that feature with no admin credentials remain
  unauthenticated (they contain honeypot telemetry only) until an account is
  created through their one-time setup link. If you expose the dashboard
  publicly, put it behind a reverse proxy with TLS and access control as
  described in the README.
- Recorded usernames and passwords are attacker guesses. Treat exports as
  sensitive data. Set `STORE_CREDENTIALS=0` to keep only usernames and
  connection metadata; credential details are then stored as `[redacted]`.
- The dashboard throttles failed sign-ins and Basic-auth attempts per source IP
  and caches successful Basic headers briefly. `TRUSTED_PROXIES` must list your
  reverse proxy, otherwise every request appears to come from the proxy address.
- Session cookies hold a random token; only its SHA-256 hash is stored in SQLite.
  Sessions expire after `SESSION_TTL_HOURS` (12 by default), signing out deletes
  the row, and the cookie is HttpOnly with `SameSite=Lax` (plus `Secure` when the
  request arrives over HTTPS). Changing the admin password requires the current
  password, stores a new salted PBKDF2 hash and revokes every session, and
  "Sign out everywhere" deletes every session row, so both end a stolen cookie.
  An install that signs in with `WEB_ADMIN_USER`/`WEB_ADMIN_PASS` has no stored
  account to rotate; those credentials must be changed in the environment.
- Actions that change or delete data - retention window changes, "Purge now",
  "Delete All Records", password changes and "Sign out everywhere" from the
  dashboard, the hourly retention sweep (actor `retention`) and
  `maintenance purge`, `prune` and `restore` (actor `cli:<user>`) - are appended
  to the `admin_actions` table with the acting username. The newest five are
  shown in the settings drawer's Server group so missing events can be attributed
  to an admin, a cron job or the background retention check. The table is
  capped at its newest 500 rows on every write, and again by the background
  check, so the audit trail cannot fill the database even with event retention
  switched off.
- `/healthz`, `/readyz`, `/status.json` and `/metrics` are unauthenticated and
  expose aggregate counts only, never event rows. Restrict them at the proxy if
  needed.
- First-run setup is open without a token only to loopback, private and
  link-local client addresses (resolved through `TRUSTED_PROXIES` when set), so
  the first visitor from the internet cannot claim the account; set
  `SETUP_TRUST_LOCAL_NETWORK=0` to require the token from every address. A
  request that carries `X-Forwarded-For` from a peer outside `TRUSTED_PROXIES`
  is treated as an unknown origin and never as local, so a reverse proxy that is
  not listed cannot expose the setup form. The
  token itself is written to `DATA_DIR/setup_token` with mode 0600, expires
  after `SETUP_TOKEN_TTL_MINUTES`, and is never printed to logs or included in
  redirects. It is issued whenever the install has no dashboard account,
  including databases upgraded from before the setup feature.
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
  filesystem, dropped capabilities and `no-new-privileges`.

Out of scope:

- Denial-of-service against the honeypot port itself.
- Reports that the decoy SSH service "accepts connections" or "shows a login
  prompt" - that is the design.
- Issues in third-party dependencies with no demonstrated impact on this
  project. Those are best reported upstream; Dependabot tracks our dependencies.

## Dependency Updates

Dependabot opens weekly update PRs for the Python, Docker and GitHub Actions
dependencies. Requirements are pinned to exact versions for reproducible builds.
CI runs `ruff`, `bandit`, `pip-audit` and the test suite with a coverage floor,
and published images include provenance and an SBOM. Vulnerabilities in
dependencies that affect this project can also be reported through the private
channel above.
