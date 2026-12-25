#!/bin/sh
# Refresh the honeypot's nftables blocklist from the event database.
#
# Run on the Docker host as root; deploy/daygle-blocklist.timer does that every
# five minutes. The list is generated inside the container and only globally
# routable IPv4 addresses and subnets are emitted, so private and loopback ranges
# cannot be blocked by accident.
#
# One-time set-up (the script creates the set, but not the rule):
#
#   nft add rule inet filter input ip saddr @daygle_blocklist drop
#
# Adjust FAMILY_TABLE and SET_NAME if your ruleset uses different names.
set -eu

COMPOSE_DIR="${COMPOSE_DIR:-/opt/ssh_honeypot}"
SERVICE="${SERVICE:-daygle-ssh-honeypot}"
FAMILY_TABLE="${FAMILY_TABLE:-inet filter}"
SET_NAME="${SET_NAME:-daygle_blocklist}"
MIN_EVENTS="${MIN_EVENTS:-5}"
WINDOW_HOURS="${WINDOW_HOURS:-24}"

list=$(mktemp)
cleanup() {
  rm -f "$list"
}
trap cleanup EXIT INT TERM

docker compose --project-directory "$COMPOSE_DIR" exec -T "$SERVICE" \
  python -m app.maintenance blocklist \
  --min-events "$MIN_EVENTS" --window-hours "$WINDOW_HOURS" >"$list"

nft list table "$FAMILY_TABLE" >/dev/null 2>&1 || nft add table "$FAMILY_TABLE"
if ! nft list set "$FAMILY_TABLE" "$SET_NAME" >/dev/null 2>&1; then
  # Subnet blocks need an interval set; auto-merge accepts an address that a
  # subnet in the same list already covers.
  nft add set "$FAMILY_TABLE" "$SET_NAME" '{ type ipv4_addr; flags interval; auto-merge; }'
fi

# A set created by an older version holds single addresses only. One subnet would
# make nft reject the whole transaction, so leave subnets out and say so.
subnets=no
if nft list set "$FAMILY_TABLE" "$SET_NAME" | grep -q 'auto-merge'; then
  subnets=yes
fi

{
  echo "flush set $FAMILY_TABLE $SET_NAME"
  while IFS= read -r ip; do
    [ -n "$ip" ] || continue
    # The CLI emits validated IPv4 only; refuse anything else rather than feed
    # an unexpected token to the firewall parser.
    case "$ip" in
      *[!0-9./]* | */*/*)
        echo "blocklist-sync: refusing unexpected entry" >&2
        continue
        ;;
      */*)
        if [ "$subnets" = no ]; then
          echo "blocklist-sync: skipping subnet $ip: recreate set $SET_NAME with 'flags interval; auto-merge;'" >&2
          continue
        fi
        ;;
    esac
    echo "add element $FAMILY_TABLE $SET_NAME { $ip }"
  done <"$list"
} | nft -f -
