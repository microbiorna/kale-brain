#!/usr/bin/env bash
# Builds everything a release consists of into deploy/release/ and publishes nothing.
#   ./scripts/build-release.sh              for amd64 and arm64
#   ./scripts/build-release.sh arm64        for one of them
# Needs Docker.
set -euo pipefail
cd "$(dirname "$0")/.."

out=deploy/release
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
commit=$(git rev-parse --short=12 HEAD)
[ -z "$(git status --porcelain)" ] || commit="$commit, modified"
tags=$(git tag --points-at HEAD 'v*')
if [ -n "$tags" ] && ! grep -qx "v$version" <<<"$tags"; then
  echo "This commit is tagged $tags, but Cargo.toml says $version." >&2
  exit 1
fi
archs=("$@")
[ ${#archs[@]} -gt 0 ] || archs=(amd64 arm64)

work=$(mktemp -d)
cleanup() {
  rm -rf "$work"
  docker image rm --force "kale-brain:$version" >/dev/null 2>&1 || true
}
trap cleanup EXIT
rm -f "$out"/kale-brain* "$out"/SHA256SUMS
say() { printf '\033[1m%s\033[0m\n' "$*"; }
build() {
  docker buildx build --quiet --provenance=false --platform "linux/$arch" -f infra/docker/Dockerfile \
    --label "org.opencontainers.image.version=$version" --label "org.opencontainers.image.revision=$commit" "$@" . >/dev/null
}

for arch in "${archs[@]}"; do
  say "$version for $arch"
  build --target files --output "type=local,dest=$work/files-$arch"
  folder=$work/pack/kale-brain-$version-linux-$arch
  mkdir -p "$folder/config/secrets" "$folder/docs" "$folder/unraid"
  cp -R "$work/files-$arch/." "$folder/"
  cp LICENSE deploy/release/README.md docker-compose.yml .env infra/systemd/kaled.service "$folder/"
  cp -R docs/en docs/tr "$folder/docs/"
  cp -R config/kale.example.toml config/rules.d "$folder/config/"
  cp config/secrets/README.md "$folder/config/secrets/"
  sed "s|<Repository>[^<]*<|<Repository>kale-brain:$version<|" deploy/unraid/kale-brain.xml >"$folder/unraid/kale-brain.xml"
  printf 'KALE-BRAIN %s\nlinux/%s\ncommit %s\n' "$version" "$arch" "$commit" >"$folder/VERSION"

  image=$out/kale-brain-$version-image-linux-$arch.tar.gz
  build --tag "kale-brain:$version" --output "type=docker,dest=$work/image.tar"
  gzip -n -9 <"$work/image.tar" >"$image"

  # The archive has to work on a machine that has never seen the source code.
  docker load --quiet --input "$image" >/dev/null
  inside() { docker run --rm --network none --platform "linux/$arch" "kale-brain:$version" "$@"; }
  [ "$(inside --version)" = "kaled $version" ] || { echo "the image does not say it is $version" >&2; exit 1; }
  inside drill | grep -E '^(PASS|FAIL)'
done

# GNU tar with fixed order, owner and time: the same commit always gives the same archive.
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$work/pack:/in:ro" -v "$PWD/$out:/out" \
  -e "STAMP=$(git log -1 --format=%ct)" debian:bookworm-slim sh -ec '
    cd /in
    for folder in *; do
      tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$STAMP" -c "$folder" | gzip -n -9 >"/out/$folder.tar.gz"
    done
    cd /out
    sha256sum kale-brain* >SHA256SUMS
  '
say "$out"
cat "$out/SHA256SUMS"
du -h "$out"/kale-brain*
