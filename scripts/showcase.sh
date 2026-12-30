#!/usr/bin/env bash
# Takes every picture and animation in docs/assets again, from a real kaled on the digital twin.
#   ./scripts/showcase.sh             everything, about six minutes
#   ./scripts/showcase.sh pictures    only the still pictures
# Needs Rust, Bun and Docker. The media tools stay in a small Debian image of their own.
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v cargo >/dev/null 2>&1 && [ -x /opt/homebrew/opt/rustup/bin/cargo ]; then
  export PATH="/opt/homebrew/opt/rustup/bin:$PATH"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cargo build --release --locked -p kale-server
(
  cd apps/dashboard
  bun install --frozen-lockfile --silent
  bun run build
  bun --bun playwright install chromium
  SHOWCASE=${1:-} bun --bun run scripts/showcase.ts "$work/pictures" "$work/frames"
)

docker build -q -t kale-brain/media:local - >/dev/null <<'DOCKERFILE'
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ffmpeg pngquant webp \
    && rm -rf /var/lib/apt/lists/*
DOCKERFILE
# WebP for the README, MP4 for sites that do not take animated WebP. Flat colours and sharp letters
# are smaller without loss than with it.
docker run --rm --network none -v "$work:/work" kale-brain/media:local sh -ec '
  cd /work/pictures
  pngquant --force --ext .png --speed 1 --quality 90-100 --strip ./*.png
  for lang in en tr; do
    [ -d /work/frames/$lang ] || continue
    suffix=; [ $lang = en ] || suffix=-$lang
    ms=$(cat /work/frames/$lang/frame-ms)
    cd /work/frames/$lang
    img2webp -loop 0 -lossless -q 60 -m 6 -d "$ms" 0*.png -o /work/pictures/demo-attack$suffix.webp >/dev/null
    ffmpeg -loglevel error -y -framerate "$((1000 / ms))" -i %04d.png -vf "scale=trunc(iw/2)*2:trunc(ih/2)*2" \
      -c:v libx264 -preset veryslow -crf 21 -pix_fmt yuv420p -movflags +faststart /work/pictures/demo-attack$suffix.mp4
  done
'
mkdir -p docs/assets
cp "$work"/pictures/* docs/assets/
wc -c docs/assets/*
