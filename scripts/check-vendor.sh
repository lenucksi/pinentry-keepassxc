#!/usr/bin/env bash
# Fails when notify-rust has a newer release than the patched copy in vendor/:
# cargo audit and Renovate do not look there, so somebody has to.
set -euo pipefail
cd "$(dirname "$0")/.."
ours=$(sed -n '/^\[package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' vendor/notify-rust/Cargo.toml)
newest=$(curl -sSf https://index.crates.io/no/ti/notify-rust |
  jq -rs 'map(select(.yanked | not) | .vers | select(test("-") | not))[]' | sort -V | tail -n 1)
if [ "$newest" != "$ours" ]; then
  echo "notify-rust $newest is out, vendor/ has $ours with our fix." >&2
  echo "If it contains https://github.com/hoodie/notify-rust/pull/298, remove vendor/ and" >&2
  echo "the [patch.crates-io] section in Cargo.toml. If not, move the fix to the new version." >&2
  exit 1
fi
echo "ok: notify-rust $ours is the newest release"
