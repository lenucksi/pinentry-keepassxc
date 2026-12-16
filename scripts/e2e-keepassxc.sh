#!/usr/bin/env bash
# Builds the wrapper in the gate image and runs it next to a real KeePassXC in
# its own container: no network, no host socket, nothing of the user's.
# e2e-keepassxc.sh [wrapper binary] tests another build.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
if [ -z "${1:-}" ]; then
  bash "$repo/scripts/dev.sh" cargo build --release --locked
  set -- "${XDG_CACHE_HOME:-$HOME/.cache}/pinentry-keepassxc/target/release/pinentry-keepassxc"
fi
wrapper=$(realpath "$1")
exec podman run --rm --pull=never --userns=keep-id:uid=1000,gid=1000 --network=none \
  --cpus="$(awk -v n="$(nproc)" 'BEGIN{printf "%.1f", n*0.6}')" --memory=2g \
  -v "$repo/tests:/tests:ro,z" -v "$wrapper:/wrapper:ro,z" \
  pinentry-keepassxc-e2e:1 bash /tests/e2e-keepassxc.sh /wrapper
