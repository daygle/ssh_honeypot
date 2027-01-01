#!/usr/bin/env bash
# Start docker-compose.yml with the TLS overlay and IMAGE, and check who reaches
# the dashboard over HTTPS. Needs root, Docker and free ports 2223 and two local ports.
set -euo pipefail

IMAGE=${1:?usage: $0 IMAGE}
cd "$(dirname "$0")/.."
unset DOMAIN HONEYPOT_IPV6
override=$(mktemp --suffix .yml)
compose=(docker compose -p tlscheck --env-file /dev/null
  -f docker-compose.yml -f deploy/compose.tls.yml -f "$override")

cleanup() {
  DOMAIN=localhost "${compose[@]}" down --volumes >/dev/null 2>&1 || true
  ip netns del hptls 2>/dev/null || true
  rm -f "$override"
}
trap cleanup EXIT

# Let Docker pick free local ports for Caddy. Hosted runners often already use
# port 443, and this test only needs to avoid clashing with the runner.
read -r TLS_HTTP_PORT TLS_HTTPS_PORT < <(python3 -c 'import socket; ss=[socket.socket() for _ in range(2)]; [s.bind(("127.0.0.1", 0)) for s in ss]; print(*(s.getsockname()[1] for s in ss)); [s.close() for s in ss]')
export TLS_HTTP_PORT TLS_HTTPS_PORT

cat >"$override" <<EOF
services:
  daygle-ssh-honeypot:
    image: $IMAGE
    container_name: tlscheck
    ports: !override ["2223:22"]
  caddy:
    container_name: tlscheck-caddy
    ports: !override
      - "\${HONEYPOT_IPV6:+0.0.0.0:}${TLS_HTTP_PORT}:80"
      - "\${HONEYPOT_IPV6:+0.0.0.0:}${TLS_HTTPS_PORT}:443"
EOF

if message=$("${compose[@]}" config --quiet 2>&1) || [[ $message != *"set DOMAIN in .env"* ]]; then
  echo "a missing DOMAIN was not reported: $message" >&2
  exit 1
fi
export DOMAIN=localhost

# One client with a LAN and an internet address for each IP version.
ip netns add hptls
ip link add hptls0 type veth peer name hptls1 netns hptls
ip link set hptls0 up
ip -n hptls link set hptls1 up
for net in 192.168.231. 198.18.1.; do
  ip addr add "${net}1/24" dev hptls0
  ip -n hptls addr add "${net}2/24" dev hptls1
done
for net in fd5e:21c7:4a0b:: 2001:db8:231::; do
  ip addr add "${net}1/64" dev hptls0 nodad
  ip -n hptls addr add "${net}2/64" dev hptls1 nodad
done

# Print the HTTPS status for a visit to each server address, 000 for no answer.
visit() {
  local host status
  for host in 192.168.231.1 198.18.1.1 '[fd5e:21c7:4a0b::1]' '[2001:db8:231::1]'; do
    status=$(ip netns exec hptls curl --insecure --silent --max-time 15 --output /dev/null \
      --write-out '%{http_code}' --resolve "localhost:$TLS_HTTPS_PORT:$host" "https://localhost:$TLS_HTTPS_PORT/healthz") || true
    printf '%s ' "$status"
  done
}

check() {
  local expected=$1 seen
  "${compose[@]}" --progress quiet up --detach --no-build --wait
  for _ in $(seq 1 15); do
    seen=$(visit)
    if [ "$seen" = "$expected" ]; then break; fi
    sleep 2
  done
  echo "HONEYPOT_IPV6=${HONEYPOT_IPV6:-unset}: LAN and internet over IPv4, then IPv6: $seen"
  [ "$seen" = "$expected" ]
}

check "200 403 200 403 "
"${compose[@]}" --progress quiet down
# Without container IPv6 the overlay must not answer on IPv6 at all.
export HONEYPOT_IPV6=false
check "200 403 000 000 "
