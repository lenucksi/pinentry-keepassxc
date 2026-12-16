#!/usr/bin/env bash
# Runs a command in the gate image: dev.sh <command> [argument...]
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cache=${XDG_CACHE_HOME:-$HOME/.cache}/pinentry-keepassxc
mkdir -p "$cache/target" "$HOME/.cargo/registry" "$HOME/.cargo/git"

# Hooks run side by side and share the downloads, so they need cargo's locks for them too.
locks=("$HOME/.cargo/.package-cache" "$HOME/.cargo/.package-cache-mutate")
touch "${locks[@]}"

# The files of a linked worktree point to the repository it belongs to.
mounts=()
common=$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir)
[[ $common == "$repo"/* ]] || mounts+=(-v "$common:$common:ro")

# The user in the image has the id 1000; the one outside may have another.
exec podman run --rm --pull=never --userns=keep-id:uid=1000,gid=1000 \
  --cpus="$(awk -v n="$(nproc)" 'BEGIN{printf "%.1f", n*0.6}')" --memory=4g \
  -v "$repo:/work:z" -w /work -v "$cache/target:/target:z" \
  -v "$HOME/.cargo/registry:/home/dev/.cargo/registry:z" \
  -v "$HOME/.cargo/git:/home/dev/.cargo/git:z" \
  -v "${locks[0]}:/home/dev/.cargo/.package-cache:z" \
  -v "${locks[1]}:/home/dev/.cargo/.package-cache-mutate:z" \
  "${mounts[@]}" -e CARGO_TARGET_DIR=/target \
  pinentry-keepassxc-dev:2 "$@"
