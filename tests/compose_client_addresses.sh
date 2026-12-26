#!/usr/bin/env bash
# Start docker-compose.yml with IMAGE and check that an IPv4 and an IPv6 client
# are recorded under their own addresses. Needs root, Docker and free port 2222.
set -euo pipefail

IMAGE=${1:?usage: $0 IMAGE}
cd "$(dirname "$0")/.."
override=$(mktemp --suffix .yml)
compose=(docker compose -p addresscheck -f docker-compose.yml -f "$override")

cleanup() {
  "${compose[@]}" down --volumes >/dev/null 2>&1 || true
  ip netns del hpclient 2>/dev/null || true
  rm -f "$override"
}
trap cleanup EXIT

cat >"$override" <<EOF
services:
  daygle-ssh-honeypot:
    image: $IMAGE
    container_name: addresscheck
    ports: !override ["2222:22"]
EOF

ip netns add hpclient
ip link add hpveth0 type veth peer name hpveth1 netns hpclient
ip addr add 198.18.0.1/24 dev hpveth0
ip addr add 2001:db8:1::1/64 dev hpveth0 nodad
ip link set hpveth0 up
ip -n hpclient addr add 198.18.0.2/24 dev hpveth1
ip -n hpclient addr add 2001:db8:1::2/64 dev hpveth1 nodad
ip -n hpclient link set hpveth1 up

"${compose[@]}" --progress quiet up --detach --no-build --wait
for host in 198.18.0.1 2001:db8:1::1; do
  banner=$(ip netns exec hpclient timeout 20 bash -c "exec 3<>/dev/tcp/$host/2222; head -c 8 <&3") || true
  if [ "$banner" != "SSH-2.0-" ]; then
    echo "no SSH banner from $host" >&2
    exit 1
  fi
done
sleep 2

recorded=$(docker exec addresscheck python -c 'import sqlite3
rows = sqlite3.connect("/data/honeypot.db").execute("SELECT DISTINCT ip FROM events ORDER BY ip")
print(*(row[0] for row in rows))')
expected="198.18.0.2 2001:db8:1::2"
if [ "$recorded" != "$expected" ]; then
  echo "recorded '$recorded' instead of '$expected'" >&2
  exit 1
fi
echo "recorded: $recorded"
