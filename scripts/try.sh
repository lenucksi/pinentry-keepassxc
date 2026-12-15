#!/usr/bin/env bash
# One request, as gpg-agent would send it, without gpg and without printing the
# passphrase: try.sh <keygrip> [wrapper binary]
set -euo pipefail
grip=${1:?usage: try.sh <keygrip> [wrapper binary]}
wrapper=${2:-${XDG_CACHE_HOME:-$HOME/.cache}/pinentry-keepassxc/target/release/pinentry-keepassxc}
printf 'OPTION owner=%s/%s host\nSETDESC Test request:%%0Ascripts/try.sh\nSETKEYINFO n/%s\nGETPIN\nBYE\n' \
  "$$" "$(id -u)" "$grip" | "$wrapper" |
  sed -n 's/^D .*/received/p; s/^ERR .*/refused/p'
