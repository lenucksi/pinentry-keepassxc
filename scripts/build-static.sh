#!/usr/bin/env bash
# Builds a static binary for this machine's architecture, without the glibc of
# the build host, and <output file>.cdx.json, the list of the crates in it:
# build-static.sh <output file>
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
# renovate: the only place that names this image
image=docker.io/library/rust:alpine@sha256:b9969a2315e544f778bf37105059d408e975f4531f409e5177c65094a053f08d
target=$(mktemp -d)
trap 'rm -rf "$target"' EXIT
podman run --rm --memory=4g -v "$repo:/work:ro,z" -w /work -v "$target:/target:z" \
  -e CARGO_HOME=/target/cargo -e CARGO_TARGET_DIR=/target \
  "$image" sh -c 'apk add --no-cache musl-dev cargo-cyclonedx >/dev/null &&
    cargo build --release --locked &&
    # It writes next to Cargo.toml, and /work is read-only.
    mkdir /target/sbom && cp -r Cargo.toml Cargo.lock src /target/sbom && cd /target/sbom &&
    cargo cyclonedx --format json --target "$(rustc --print host-tuple)" --override-filename sbom'
install -D -m 755 "$target/release/pinentry-keepassxc" "$1"
install -m 644 "$target/sbom/sbom.json" "$1.cdx.json"
if grep -q '=>' <<<"$(ldd "$1" 2>&1)"; then
  echo "build-static: $1 needs shared libraries" >&2
  exit 1
fi
