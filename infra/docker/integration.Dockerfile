# The toolchain matches rust-toolchain.toml.
# Toolbox for tests that need a real Linux kernel, firewall, resolver and broker.
FROM rust:1-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential cmake pkg-config ca-certificates nftables iptables iproute2 iputils-ping \
      unbound dnsutils mosquitto mosquitto-clients \
    && rm -rf /var/lib/apt/lists/* \
    && rustup toolchain install 1.101.0 --profile minimal --component clippy --component rustfmt
WORKDIR /src
