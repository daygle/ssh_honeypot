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
  data exports are protected by HTTP Basic auth. Databases from before that
  feature with no admin credentials configured remain unauthenticated (they
  contain honeypot telemetry only). If you expose the dashboard publicly, put it
  behind a reverse proxy with TLS and access control as described in the README.
- Recorded usernames and passwords are attacker guesses. Treat exports as
  sensitive data. Set `STORE_CREDENTIALS=0` to keep only usernames and
  connection metadata; credential details are then stored as `[redacted]`.
- The dashboard throttles failed Basic-auth attempts per source IP and caches
  successful headers briefly. `TRUSTED_PROXIES` must list your reverse proxy,
  otherwise every request appears to come from the proxy address.
- `/healthz`, `/readyz` and `/metrics` are unauthenticated and expose aggregate
  counts only, never event rows. Restrict them at the proxy if needed.
- The one-time setup token is written to `DATA_DIR/setup_token` with mode 0600,
  expires after `SETUP_TOKEN_TTL_MINUTES`, and is never printed to logs or
  included in redirects. Read it from the file to open the setup form.
- `maintenance.py blocklist` (and `/ssh-blocklist.txt?min_events=...`) parse
  addresses with Python's `ipaddress` and emit only globally routable IPv4, so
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
