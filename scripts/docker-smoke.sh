#!/usr/bin/env bash
# Builds the production image and checks that the container does what the documentation promises.
# Everything it starts is removed again.
set -euo pipefail
cd "$(dirname "$0")/.."

project=kale-smoke-$$
export COMPOSE_PROFILES=demo COMPOSE_PROJECT_NAME=$project
KALE_PORT=$((20000 + RANDOM % 20000))
export KALE_PORT
base=http://127.0.0.1:$KALE_PORT
live=$project-live
broker=$project-broker
unraid=$project-unraid
work=$(mktemp -d)
cleanup() {
  docker compose --profile demo down --volumes --timeout 5 >/dev/null 2>&1 || true
  docker rm --force --volumes "$live" "$broker" "$project-readme" "$unraid-true" "$unraid-false" >/dev/null 2>&1 || true
  docker volume rm --force "$unraid-true" "$unraid-false" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

fail() {
  echo "FAILED: $*" >&2
  docker compose logs --tail 40 >&2 || true
  exit 1
}
check() {
  local what=$1
  shift
  "$@" >/dev/null 2>&1 || fail "$what"
  echo "ok  $what"
}
inside() { docker compose exec -T demo "$@"; }

docker compose build --quiet
docker compose up -d --wait --wait-timeout 120 >/dev/null 2>&1 || fail "the demo becomes healthy"
echo "ok  the demo becomes healthy"
check "the panel is served" grep -q '<div id="root">' <(curl -fsS "$base/")
check "the API answers" grep -q '"demo":true' <(curl -fsS "$base/api/health")
check "the fonts come from the container" curl -fsS -o /dev/null "$base/fonts/commissioner-latin.woff2"
check "the health command works" inside kaled health
check "it runs without root" test "$(inside id -u)" != 0
check "it runs on Debian bookworm" grep -q bookworm <(inside cat /etc/os-release)
check "the image cannot be modified" sh -c "! docker compose exec -T demo touch /usr/share/kale/x"
check "nftables is on board" inside nft --version
check "iptables is on board" inside iptables --version
check "the ledger verifies" grep -q '"ok":true' <(curl -fsS -X POST "$base/api/ledger/verify")
docker compose run --rm --no-deps -T demo drill >/dev/null 2>&1 || fail "the drill passes in the container"
echo "ok  the drill passes in the container"

# Live mode, with the same restrictions as in docker-compose.yml but in a network of its own, so
# that the firewall it changes is only the container's.
umask 077
mkdir "$work/etc" "$work/secrets"
for secret in camera_password mqtt_password ha_token; do echo smoke > "$work/secrets/$secret"; done
docker run --rm --user 0:0 -v "$PWD/config:/etc/kale:ro" -v "$work/secrets:/run/secrets:ro" kale-brain:local \
  --config /etc/kale/kale.example.toml check-config >/dev/null || fail "the example configuration is valid"
echo "ok  the example configuration is valid"
cat > "$work/etc/kale.toml" <<'TOML'
[server]
listen = "0.0.0.0:5253"
tls = "self-signed"
[network]
interface = "eth0"
[enforcement]
driver = "nftables"
# KALE refuses to touch the firewall before it knows whom it must never block.
[[devices]]
id = "laptop"
name = "Laptop"
class = "laptop"
mac = "02:00:00:00:00:21"
trust = "admin"
[[devices]]
id = "tv"
name = "TV"
class = "smart_tv"
mac = "02:00:00:00:00:51"
ip = "192.168.1.51"
TOML
port=$((KALE_PORT + 1))
docker run -d --name "$live" -p "127.0.0.1:$port:5253" --user 0:0 --read-only --tmpfs /tmp --tmpfs /run \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add DAC_OVERRIDE --cap-add FOWNER \
  --security-opt no-new-privileges:true -v "$work/etc:/etc/kale:ro" -e KALE_CONFIG=/etc/kale/kale.toml \
  kale-brain:local run >/dev/null
token=
for _ in $(seq 1 60); do
  token=$(docker logs "$live" 2>&1 | sed -n 's/.*#token=\([A-Za-z0-9_-]*\).*/\1/p' | head -n 1)
  [ -n "$token" ] && docker exec "$live" kaled health >/dev/null 2>&1 && break
  sleep 0.5
done
[ -n "$token" ] || { docker logs "$live" >&2; fail "live mode starts with TLS and prints a sign-in link"; }
echo "ok  live mode starts with TLS and prints a sign-in link"
command() {
  curl -kfsS -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    "https://127.0.0.1:$port/api/command" -d "$1"
}
rules() { docker exec "$live" nft list ruleset; }
check "live mode listens on the wire" sh -c "! docker logs $live 2>&1 | grep -iE 'capture.*(fail|denied|not permitted)'"
command '{"type":"enforce","action":{"type":"quarantine"},"device":"tv","ttl_s":120}' || fail "a quarantine is accepted"
grep -q "02:00:00:00:00:51" <(rules) || { rules >&2; fail "the quarantine is in the kernel's firewall"; }
echo "ok  the quarantine is in the kernel's firewall"
block=$(curl -kfsS -H "Authorization: Bearer $token" "https://127.0.0.1:$port/api/snapshot" \
  | sed -n 's/.*"blocks":\[{"id":"\([^"]*\)".*/\1/p')
command "{\"type\":\"release\",\"action\":\"$block\"}" || fail "the block is released"
! grep -q "02:00:00:00:00:51" <(rules) || fail "the release removes it from the firewall"
echo "ok  the release removes it from the firewall"
docker exec "$live" kaled verify >/dev/null || fail "the ledger of the live service verifies"
echo "ok  the ledger of the live service verifies"

# The command in the README: no files, no key, only this machine.
readme=$project-readme
panel=$((KALE_PORT + 2))
docker run -d --name "$readme" -p "127.0.0.1:$panel:5253" -e KALE_DEMO=true -e KALE_LISTEN=0.0.0.0:5253 \
  kale-brain:local >/dev/null
for _ in $(seq 1 120); do
  curl -fsS -o /dev/null "http://127.0.0.1:$panel/api/health" 2>/dev/null && break
  sleep 0.5
done
grep -q '"demo":true' <(curl -fsS "http://127.0.0.1:$panel/api/snapshot") || fail "the command in the README starts the demo"
echo "ok  the command in the README starts the demo"

# The Unraid template, turned into a command the way Unraid does it, with the empty folders that
# Unraid creates. The first start has to be harmless: it writes a configuration and only watches.
for twin in true false; do
  panel=$((panel + 1))
  mkdir "$work/unraid-$twin"
  arguments=()
  while IFS= read -r argument; do arguments+=("$argument"); done < <(
    bun tools/unraid-template.ts command "Name=$unraid-$twin" Repository=kale-brain:local Network=bridge \
      "5253=127.0.0.1:$panel" "KALE_DEMO=$twin" "/etc/kale=$work/unraid-$twin" "/run/secrets=$work/secrets" \
      "/var/lib/kale=$unraid-$twin"
  )
  docker run -d "${arguments[@]}" >/dev/null || fail "Unraid starts the template with KALE_DEMO=$twin"
  link=
  for _ in $(seq 1 120); do
    link=$(docker logs "$unraid-$twin" 2>&1 | sed -n 's/.*#token=\([A-Za-z0-9_-]*\).*/\1/p' | head -n 1)
    [ -n "$link" ] && break
    sleep 0.5
  done
  [ -n "$link" ] || { docker logs "$unraid-$twin" >&2; fail "the template prints a sign-in link with KALE_DEMO=$twin"; }
  curl -fsS -H "Authorization: Bearer $link" "http://127.0.0.1:$panel/api/snapshot" >"$work/snapshot.json"
  grep -q "\"demo\":$twin" "$work/snapshot.json" || fail "the template runs the right profile with KALE_DEMO=$twin"
  curl -fsS -o /dev/null "http://127.0.0.1:$panel/api/snapshot" 2>/dev/null \
    && fail "the panel opens without a key with KALE_DEMO=$twin"
  echo "ok  the Unraid template runs $($twin && echo "the simulated house" || echo "a real house") and asks for the key"
done
grep -qx 'driver = "dry-run"' "$work/unraid-false/kale.toml" || fail "the first configuration is a dry-run"
grep -q '"drivers":\["dry-run"\]' "$work/snapshot.json" || fail "nothing but the dry-run is active"
grep -qx 'interface = "eth0"' "$work/unraid-false/kale.toml" || fail "the first configuration knows the network"
[ "$(grep -c '^trust = "admin"' "$work/unraid-false/kale.toml")" = 2 ] || fail "gateway and server are protected"
[ ! -e "$work/unraid-true/kale.toml" ] || fail "the simulated house writes no configuration"
echo "ok  the first start writes a configuration that only watches"
docker exec "$unraid-false" nft list ruleset >/dev/null 2>&1 && fail "the container could change a firewall"
echo "ok  the container is not allowed to change a firewall"
docker restart "$unraid-false" >/dev/null
for _ in $(seq 1 60); do
  docker exec "$unraid-false" kaled health >/dev/null 2>&1 && break
  sleep 0.5
done
docker exec "$unraid-false" kaled health >/dev/null || fail "it starts again with the file it wrote"
echo "ok  it starts again with the file it wrote"
docker exec "$unraid-false" grep -q '"inventory_until":[0-9]' /var/lib/kale/state.json \
  || fail "the first day counts as an inventory, also after a restart"
echo "ok  the first day counts as an inventory, also after a restart"

# The broker lets in who knows the password, and nobody else.
docker build --quiet -t kale-brain/mosquitto:local infra/docker/mosquitto >/dev/null
docker run -d --name "$broker" --read-only --tmpfs /tmp --tmpfs /run/mosquitto --cap-drop ALL --cap-add CHOWN \
  --cap-add DAC_OVERRIDE --cap-add SETGID --cap-add SETUID --security-opt no-new-privileges:true \
  -v "$work/secrets:/run/secrets:ro" kale-brain/mosquitto:local >/dev/null
for _ in $(seq 1 40); do
  docker exec "$broker" healthy.sh >/dev/null 2>&1 && break
  sleep 0.25
done
docker exec "$broker" healthy.sh >/dev/null 2>&1 || { docker logs "$broker" >&2; fail "the broker accepts its user"; }
echo "ok  the broker accepts its user"
check "the broker refuses strangers" \
  sh -c "! docker exec $broker mosquitto_pub -h 127.0.0.1 -t x -m x && ! docker exec $broker mosquitto_pub -h 127.0.0.1 -u kale -P wrong -t x -m x"
check "the broker gave up root" \
  sh -c "docker exec $broker sh -c 'grep -l ^mosquitto /proc/[0-9]*/comm | head -n 1 | xargs dirname | xargs stat -c %U' | grep -qx mosquitto"
