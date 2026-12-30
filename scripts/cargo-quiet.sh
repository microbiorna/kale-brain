#!/usr/bin/env bash
# Runs cargo and keeps only what matters: failures, assertion messages and totals.
set -uo pipefail
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cargo "$@" 2>&1 | grep -vE "^\s*(Compiling|Checking|Downloaded|Downloading|Finished|Running|Doc-tests|Locking|Updating|Blocking|Adding)|workspace depend|cargo::unused|^\s+--> Cargo.toml|^warning: workspace|^test .* ok$|^running [0-9]+ test|^\s*$|^help: consider removing the workspace|^[0-9]+ \| [a-z0-9-]+ = |^\s+\| \^+$|^\s+\|$"
exit "${PIPESTATUS[0]}"
