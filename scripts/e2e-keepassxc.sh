#!/usr/bin/env bash
# Builds the wrapper in the gate image and runs it next to a real KeePassXC in
# its own container: no network, no host socket, nothing of the user's.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
target=${XDG_CACHE_HOME:-$HOME/.cache}/pinentry-keepassxc/target
bash "$repo/scripts/dev.sh" cargo build --release --locked
wrapper=${1:-$target/release/pinentry-keepassxc}
exec podman run --rm --pull=never --userns=keep-id --network=none \
  --cpus="$(awk -v n="$(nproc)" 'BEGIN{printf "%.1f", n*0.6}')" --memory=2g \
  -v "$repo/tests:/tests:ro,z" -v "$wrapper:/wrapper:ro,z" \
  pinentry-keepassxc-e2e:1 bash /tests/e2e-keepassxc.sh /wrapper
