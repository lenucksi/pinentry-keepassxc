#!/usr/bin/env bash
# Copies a recording to docs/images: update-images.sh <output of record-demo.sh>
set -euo pipefail
from=$(cd "$1" && pwd)
to=$(cd "$(dirname "$0")/../docs/images" && pwd)
cp "$from"/{unlock,access-request,create-entry,enter-passphrase,left-open,other-request}.png "$to/"
cp "$from/sign.webm" "$to/"
# The README shows a GIF, because GitHub plays no video from a repository there.
podman run --rm --pull=never --network=none --userns=keep-id:uid=1000,gid=1000 --memory=2g \
  --security-opt label=disable -v "$from:/in:ro" -v "$to:/out" pinentry-keepassxc-demo:1 \
  ffmpeg -v error -y -i /in/sign.webm -filter_complex \
  'fps=8,scale=800:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96[p];[b][p]paletteuse=dither=none:diff_mode=rectangle' \
  /out/sign.gif
