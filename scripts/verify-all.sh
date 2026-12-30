#!/usr/bin/env bash
# Runs every quality gate and prints one table at the end. Exits with an error if any gate fails.
#   ./scripts/verify-all.sh            everything
#   ./scripts/verify-all.sh --quick    without the long soak run and without Docker
# Logs are kept in target/verify/.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

quick=false
[ "${1:-}" = "--quick" ] && quick=true
have() { command -v "$1" >/dev/null 2>&1; }
if ! have cargo && [ -x /opt/homebrew/opt/rustup/bin/cargo ]; then
  export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
fi
for tool in cargo bun; do
  have "$tool" || { echo "$tool is required" >&2; exit 1; }
done

logs=target/verify
mkdir -p "$logs"
rm -f "$logs"/*.log
table=""
failed=0

gate() {
  local id=$1 title=$2 start end code
  shift 2
  printf '%-58s' "$title"
  start=$(date +%s)
  "$@" >"$logs/$id.log" 2>&1
  code=$?
  end=$(date +%s)
  if [ $code -eq 0 ]; then
    printf ' ok    %4ss\n' $((end - start))
    table="$table$(printf 'PASS  %-56s %5ss' "$title" $((end - start)))
"
  else
    printf ' FAIL  %4ss   %s\n' $((end - start)) "$logs/$id.log"
    tail -n 25 "$logs/$id.log" | sed 's/^/      /'
    table="$table$(printf 'FAIL  %-56s %5ss' "$title" $((end - start)))
"
    failed=$((failed + 1))
  fi
}
skip() {
  printf '%-58s skipped (%s)\n' "$1" "$2"
  table="$table$(printf 'SKIP  %-56s %s' "$1" "$2")
"
}
dashboard() { (cd apps/dashboard && "$@"); }

# Nothing unfinished, nothing pretended.
no_unfinished_work() {
  # No \b here: it is a word boundary for GNU and the letter b for the regex library of macOS.
  local words='(^|[^A-Za-z0-9_])(TODO|FIXME|XXX|HACK|stub|dummy|lorem ipsum)([^A-Za-z0-9_]|$)|unimplemented!|todo!|not implemented|placeholder'
  # The HTML attribute and its CSS selector are the only honest uses of the last word.
  ! git grep -nIiE "$words" -- crates apps/dashboard/src apps/dashboard/e2e infra config scripts/dev-up.sh \
      docker-compose.yml ':!*.json' ':!*.lock' \
    | grep -vE 'placeholder=\{|::placeholder'
}

# The bundle may name the W3C and React's error page, but there is nothing in it to load from outside.
nothing_from_outside() {
  local found
  found=$(grep -rhoE "(https?|wss?)://[A-Za-z0-9.-]+" apps/dashboard/dist --include='*.js' --include='*.css' --include='*.html' \
    | sort -u | grep -vE '^http://www\.w3\.org$|^https://react\.dev$|^http://kale\.invalid$')
  if [ -n "$found" ]; then
    printf 'outside addresses in the bundle:\n%s\n' "$found"
    return 1
  fi
}

compose_is_valid() {
  local profile
  for profile in demo live mqtt live,mqtt; do
    COMPOSE_PROFILES=$profile docker compose config --quiet || return 1
  done
}

workflows_are_valid() { docker run --rm --network none -v "$PWD:/repo:ro" -w /repo rhysd/actionlint:1.7.12; }

# Every relative link in the documentation leads somewhere.
links_work() {
  local file target broken=0
  while IFS= read -r file; do
    while IFS= read -r target; do
      case $target in http://* | https://* | '#'*) continue ;; esac
      if [ ! -e "$(dirname "$file")/${target%%#*}" ]; then
        echo "$file: $target"
        broken=1
      fi
    done < <(grep -oE '\]\([^)]+\)' "$file" | sed 's/^](//; s/)$//')
  done < <(git ls-files --cached --others --exclude-standard '*.md')
  return $broken
}

# Keys, passwords and the settings of a real house stay out of the repository, today and in history.
nothing_secret() {
  local found name
  found=$(git log --all --pretty=format: --name-only --diff-filter=AR | sort -u \
    | grep -E '\.(pem|key|p12|pfx|jks|kdbx)$|^config/(kale\.toml|blocklist\.txt|secrets/.+)$|^data/' \
    | grep -vx 'config/secrets/README.md')
  if [ -n "$found" ]; then
    printf 'files that should never have been committed:\n%s\n' "$found"
    return 1
  fi
  if git grep -nIE -- '-----BEGIN [A-Z ]*PRIVATE KEY|(^|[^A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{24,}|xox[abprs]-[A-Za-z0-9-]{10,})|(^|[^A-Za-z])/(Users|home)/[a-z]+/' \
      -- . ':!scripts/verify-all.sh' ':!*.lock'; then
    return 1
  fi
  for name in config/kale.toml config/secrets/ha_token config/tls/server.key config/tls/cert.pem data/dev/keys/vault.key; do
    git check-ignore -q "$name" || { echo "git would accept $name"; return 1; }
  done
}

known_vulnerabilities() { cargo audit --deny warnings && dashboard bun audit; }
online() { curl -fsS -m 8 -o /dev/null https://index.crates.io/config.json 2>/dev/null; }

gate fmt "Rust formatting" cargo fmt --all --check
gate clippy "Rust lints, no warnings allowed" cargo clippy --workspace --all-targets --locked -- -D warnings
gate test "Rust tests: correlation, crypto, network, twin, API" cargo test --workspace --locked
gate release "Release build" cargo build --release --locked -p kale-server
gate drill "Drill: four scenarios against the shipped rules" target/release/kaled drill
gate install "Dashboard dependencies, exactly as locked" dashboard bun install --frozen-lockfile
gate typecheck "Dashboard types" dashboard bun run typecheck
gate lint "Dashboard lints, no warnings allowed" dashboard bun run lint
gate unit "Dashboard unit tests" dashboard bun run test
gate build "Dashboard build" dashboard bun run build
gate outside "No outside addresses in the bundle" nothing_from_outside
gate browser "Chromium for the end-to-end tests" dashboard bun --bun playwright install chromium
gate e2e "End-to-end tests in Chromium" dashboard bun run e2e
gate unfinished "No unfinished or pretended code" no_unfinished_work
gate links "Links in the documentation" links_work
gate secrets "No keys, passwords or private settings in git" nothing_secret
gate unraid "Unraid template: rules of Community Applications" bun tools/unraid-template.ts check
if ! have cargo-audit; then
  skip "Known vulnerabilities in dependencies" "cargo-audit is not installed"
elif ! online; then
  skip "Known vulnerabilities in dependencies" "offline"
else
  gate audit "Known vulnerabilities in dependencies" known_vulnerabilities
fi
if have shellcheck; then
  gate shell "Shell scripts" shellcheck scripts/*.sh infra/docker/mosquitto/*.sh
else
  skip "Shell scripts" "shellcheck is not installed"
fi

if $quick; then
  skip "Soak: 750 unseen days and attacks" "--quick"
  skip "Docker gates" "--quick"
else
  gate soak "Soak: 750 unseen days and attacks" \
    cargo test --release --locked -p kale-sim --test scenarios soak -- --ignored --nocapture
  if have docker && docker info >/dev/null 2>&1; then
    gate compose "docker compose configuration" compose_is_valid
    gate workflows "Workflows for GitHub" workflows_are_valid
    gate kernel "Real Linux kernel: nftables, iptables, capture, MQTT" ./scripts/linux-integration.sh
    gate image "Production image: build and smoke test" ./scripts/docker-smoke.sh
  else
    skip "Docker gates" "docker is not running"
  fi
fi

printf '\n%s\n' "$table"
if [ $failed -gt 0 ]; then
  echo "$failed gate(s) failed. Logs: $logs/"
  exit 1
fi
echo "All gates passed."
