#!/usr/bin/env bash
# Runs the tests that need a real Linux kernel, firewall, resolver and MQTT broker inside a
# throwaway container. The container has its own network namespace, so nothing on the host is
# touched. Also lints the Linux-only code that a macOS build never sees.
set -euo pipefail
cd "$(dirname "$0")/.."

image=kale-brain/integration:local
docker build -q -t "$image" -f infra/docker/integration.Dockerfile infra/docker >/dev/null
docker run --rm --privileged \
  -e CARGO_TARGET_DIR=/target -e CARGO_TERM_COLOR=never -e CARGO_PROFILE_DEV_DEBUG=0 \
  -v "$PWD":/src:ro -v kale-integration-target:/target -v kale-integration-cargo:/usr/local/cargo/registry \
  "$image" bash -ec '
    cargo clippy --locked -q -p kale-net -p kale-physical --tests -- -D warnings
    cargo test --locked -p kale-net --test linux_kernel -- --ignored --test-threads=1
    cargo test --locked -p kale-physical --test mosquitto -- --ignored
  '
