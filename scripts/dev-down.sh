#!/usr/bin/env bash
# Stops the KALE that ./scripts/dev-up.sh --background started, and nothing else.
set -euo pipefail
cd "$(dirname "$0")/.."

pid_file=data/dev/kaled.pid
pid=$(cat "$pid_file" 2>/dev/null || true)
program=
if [ -n "$pid" ]; then program=$(ps -p "$pid" -o comm= || true); fi
# The system may have given the number to another program since.
case $program in
  *kaled) ;;
  *)
    rm -f "$pid_file"
    echo "KALE is not running in the background."
    exit 0
    ;;
esac
kill "$pid"
for _ in $(seq 1 100); do
  if ! kill -0 "$pid" 2>/dev/null; then
    rm -f "$pid_file"
    echo "KALE stopped."
    exit 0
  fi
  sleep 0.1
done
echo "Process $pid does not stop." >&2
exit 1
