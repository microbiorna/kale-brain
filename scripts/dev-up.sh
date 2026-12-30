#!/usr/bin/env bash
# Builds what is missing and starts KALE on the digital twin: http://127.0.0.1:5253
#   ./scripts/dev-up.sh                     demo with cargo and bun, or in Docker without them
#   ./scripts/dev-up.sh --background        gives the terminal back, ./scripts/dev-down.sh stops it
#   ./scripts/dev-up.sh --docker            demo in Docker
#   ./scripts/dev-up.sh --listen 0.0.0.0:8080 --require-auth     anything else goes to kaled
set -euo pipefail
cd "$(dirname "$0")/.."

say() { printf '\033[1m%s\033[0m\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

# Homebrew keeps rustup out of the way.
if ! have cargo && [ -x /opt/homebrew/opt/rustup/bin/cargo ]; then
  export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
fi

background=false
docker=false
case ${1:-} in
  --background) background=true && shift ;;
  --docker) docker=true && shift ;;
esac

if $docker || ! have cargo || ! have bun; then
  if ! have docker; then
    echo "Install Rust (https://rustup.rs) and Bun (https://bun.sh), or Docker." >&2
    exit 1
  fi
  say "Starting the demo in Docker. The first build takes several minutes."
  COMPOSE_PROFILES=demo docker compose up -d --build --wait
  say "KALE is awake: http://127.0.0.1:${KALE_PORT:-5253}   stop it with: docker compose --profile demo down"
  exit 0
fi

pid_file=data/dev/kaled.pid
log=data/dev/kaled.log
if $background && [ -f "$pid_file" ] && kill -0 "$(cat "$pid_file")" 2>/dev/null; then
  echo "KALE already runs in the background (process $(cat "$pid_file")). Stop it with ./scripts/dev-down.sh" >&2
  exit 1
fi

say "Building the dashboard"
(cd apps/dashboard && bun install --frozen-lockfile --silent && bun run build)
say "Building the service (several minutes the first time)"
cargo build --release --locked -p kale-server
if ! $background; then
  say "Starting the digital twin. Stop it with Ctrl-C."
  exec target/release/kaled run --demo --data data/dev "$@"
fi

say "Starting the digital twin in the background"
mkdir -p data/dev
# With job control the service gets a process group of its own and outlives this terminal.
set -m
NO_COLOR=1 nohup target/release/kaled run --demo --data data/dev "$@" >"$log" 2>&1 </dev/null &
pid=$!
set +m
echo "$pid" >"$pid_file"
address=
for _ in $(seq 1 240); do
  # The sign-in link if there is one, otherwise the plain address.
  address=$(sed -n -e 's/.*sign in here: \([^ ]*\).*/\1/p' -e 's/.*is awake.* url=\([^ ]*\).*/\1/p' "$log" | tail -n 1)
  [ -n "$address" ] && break
  if ! kill -0 "$pid" 2>/dev/null; then
    tail -n 20 "$log" >&2
    rm -f "$pid_file"
    exit 1
  fi
  sleep 0.25
done
[ -n "$address" ] || { echo "KALE does not answer, see $log" >&2; exit 1; }
say "KALE is awake: $address"
echo "process $pid, log $log, stop it with ./scripts/dev-down.sh"
