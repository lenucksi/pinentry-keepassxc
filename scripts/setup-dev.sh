#!/usr/bin/env bash
# Prepares a fresh checkout: builds the images the gates run in and switches the
# git hooks on. Installs nothing on the host; it names what is missing.
set -euo pipefail
cd "$(dirname "$0")/.."

missing=0
need() {
  command -v "$1" >/dev/null && return
  echo "missing: $1 ($2)" >&2
  missing=1
}
need podman "Fedora: sudo dnf install podman, Debian: sudo apt install podman"
need prek "uv tool install 'prek>=0.5', or cargo install prek"
[ "$missing" = 0 ] || exit 1

# dev.sh and the tests name the tags, so read them there.
for image in dev e2e demo; do
  tag=$(grep -rhoE "pinentry-keepassxc-$image:[0-9]+" scripts | sort -u)
  podman build -t "$tag" -f "containers/$image.Containerfile" .
done

# The hooks of this repository are files in it, so nothing is copied to .git.
git config core.hooksPath .githooks
echo "ready: pre-commit and pre-push run the gates; run them now with .githooks/gate"
