# KALE-BRAIN in one image: service, digital twin and dashboard. Everything runs on Debian bookworm.
#   docker build -t kale-brain:local -f infra/docker/Dockerfile .
# For another architecture add --platform linux/amd64 or linux/arm64. Nothing is emulated except the
# package installation of the last stage: compilers run on the machine that builds.

# Bun publishes its images on Debian 13 only. The single binary runs on bookworm just as well.
FROM --platform=$BUILDPLATFORM oven/bun:1.5.0-slim AS bun

FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS dashboard
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
WORKDIR /src
COPY apps/dashboard/package.json apps/dashboard/bun.lock ./
RUN bun install --frozen-lockfile --production
COPY apps/dashboard/ ./
RUN bun run build

FROM --platform=$BUILDPLATFORM rust:1-slim-bookworm AS server
ARG BUILDARCH TARGETARCH
RUN case $TARGETARCH in \
      amd64) echo x86_64-unknown-linux-gnu x86_64-linux-gnu x86-64-linux-gnu ;; \
      arm64) echo aarch64-unknown-linux-gnu aarch64-linux-gnu aarch64-linux-gnu ;; \
      *) echo "KALE is built for amd64 and arm64, not for $TARGETARCH" >&2; exit 1 ;; \
    esac > /target-names
RUN read -r _ _ package < /target-names \
    && apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake pkg-config \
         $([ "$TARGETARCH" = "$BUILDARCH" ] || echo "g++-$package libc6-dev-$TARGETARCH-cross") \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
RUN read -r triple _ < /target-names && rustup toolchain install && rustup target add "$triple"
COPY crates crates
RUN --mount=type=cache,id=kale-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=kale-target,target=/src/target \
    read -r triple gnu _ < /target-names \
    && name=$(echo "$triple" | tr - _) \
    && export "CC_$name=$gnu-gcc" "CXX_$name=$gnu-g++" "AR_$name=$gnu-ar" \
         "CARGO_TARGET_$(echo "$name" | tr a-z A-Z)_LINKER=$gnu-gcc" \
    && cargo build --release --locked --target "$triple" -p kale-server \
    && install -m 0755 "target/$triple/release/kaled" /usr/local/bin/kaled

# The licences of everything inside, which have to travel with it.
FROM server AS notices
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
COPY --from=dashboard /src/package.json apps/dashboard/package.json
COPY --from=dashboard /src/node_modules apps/dashboard/node_modules
COPY tools/third-party-notices.ts tools/
RUN --mount=type=cache,id=kale-registry,target=/usr/local/cargo/registry \
    read -r triple _ < /target-names \
    && bun tools/third-party-notices.ts "$triple" > /THIRD-PARTY-NOTICES.txt

# Only the files, for the archives that scripts/build-release.sh makes.
FROM scratch AS files
COPY --from=server /usr/local/bin/kaled /kaled
COPY --from=dashboard /src/dist /dashboard
COPY --from=notices /THIRD-PARTY-NOTICES.txt /

FROM debian:bookworm-slim
LABEL org.opencontainers.image.title="KALE-BRAIN" \
      org.opencontainers.image.description="Local cyber-physical security brain" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"
# nftables and iptables enforce blocks on this machine, ssh does so on a router.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates iptables nftables openssh-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --user-group --home-dir /var/lib/kale --shell /usr/sbin/nologin kale \
    && install -d -o kale -g kale -m 0700 /var/lib/kale
COPY --from=server /usr/local/bin/kaled /usr/local/bin/kaled
COPY --from=dashboard /src/dist /usr/share/kale/dashboard
COPY --from=notices /THIRD-PARTY-NOTICES.txt /usr/share/doc/kale/
COPY LICENSE /usr/share/doc/kale/
ENV KALE_DATA_DIR=/var/lib/kale \
    KALE_DASHBOARD_DIR=/usr/share/kale/dashboard
USER kale
VOLUME /var/lib/kale
EXPOSE 5253
HEALTHCHECK --interval=30s --timeout=8s --start-period=60s CMD ["kaled", "health"]
ENTRYPOINT ["kaled"]
CMD ["run"]
