#!/usr/bin/env bash
# Plays the scenes of scripts/demo/drive.py on a real GNOME desktop in a
# container, checks what they do, and writes pictures and a video.
#   record-demo.sh <output directory> [scene...]
# WRAPPER=<binary> tests another build. No network, nothing of the user's.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
image=pinentry-keepassxc-demo:1
mkdir -p "$1"
out=$(cd "$1" && pwd)
shift
[ $# -gt 0 ] || set -- sign tray window create busy

if [ -z "${WRAPPER:-}" ]; then
  bash "$repo/scripts/dev.sh" cargo build --release --locked
  WRAPPER=${XDG_CACHE_HOME:-$HOME/.cache}/pinentry-keepassxc/target/release/pinentry-keepassxc
fi

# GNOME loads every picture in a sandbox of its own, and that needs /proc
# unmasked. The container has no network and only these mounts.
for scene in "$@"; do
  echo "== $scene"
  timeout 240 podman run --rm --init --pull=never --userns=keep-id:uid=1000,gid=1000 --network=none \
    --cpus="${CPUS:-2}" --memory=4g --security-opt label=disable --security-opt unmask=ALL \
    -v "$repo/scripts/demo:/demo:ro" -v "$repo/tests/fixtures/database.xml:/database.xml:ro" \
    -v "$(realpath "$WRAPPER"):/wrapper:ro" -v "$out:/out" \
    "$image" bash /demo/session.sh "$scene"
done
