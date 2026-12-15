#!/usr/bin/env bash
# One request, as gpg-agent would send it, without gpg and without printing the
# passphrase: try.sh [keygrip] [wrapper binary]. The default is your only key.
set -euo pipefail
if [ -z "${1:-}" ]; then
  keys=$(gpg --batch --list-secret-keys --with-colons --with-keygrip | awk -F: '
    $1 == "sec" { grip = ""; named = 0 }
    $1 == "grp" && grip == "" { grip = $10 }
    $1 == "uid" && !named { print grip, $10; named = 1 }')
  if [ "$(grep -c . <<<"$keys")" != 1 ]; then
    echo "usage: try.sh <keygrip> [wrapper binary]" >&2
    echo "${keys:-no secret keys}" >&2
    exit 2
  fi
  echo "key: $keys" >&2
  set -- "${keys%% *}" "${2:-}"
fi
grip=$1
wrapper=${2:-${XDG_CACHE_HOME:-$HOME/.cache}/pinentry-keepassxc/target/release/pinentry-keepassxc}
printf 'OPTION owner=%s/%s host\nSETDESC Test request:%%0Ascripts/try.sh\nSETKEYINFO n/%s\nGETPIN\nBYE\n' \
  "$$" "$(id -u)" "$grip" | "$wrapper" |
  sed -n 's/^D .*/received/p; s/^ERR .*/refused/p'
