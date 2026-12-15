#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cache=${XDG_CACHE_HOME:-$HOME/.cache}/pinentry-keepassxc
mkdir -p "$cache/target" "$HOME/.cargo/registry" "$HOME/.cargo/git"
exec podman run --rm --userns=keep-id \
  --cpus="$(awk -v n="$(nproc)" 'BEGIN{printf "%.1f", n*0.6}')" --memory=4g \
  -v "$repo:/work:z" -w /work -v "$cache/target:/target:z" \
  -v "$HOME/.cargo/registry:/home/dev/.cargo/registry:z" \
  -v "$HOME/.cargo/git:/home/dev/.cargo/git:z" \
  -v "$HOME/.local/bin:/tools:ro" -e CARGO_TARGET_DIR=/target \
  pinentry-keepassxc-dev:1 "$@"
