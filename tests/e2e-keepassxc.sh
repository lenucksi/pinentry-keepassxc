#!/usr/bin/env bash
# The wrapper against a real KeePassXC. A fake server written by the same hand
# as the client repeats its mistakes; this is the test that cannot.
# Runs inside containers/e2e.Containerfile: e2e-keepassxc.sh <wrapper binary>
set -euo pipefail
wrapper=$1
fixtures=$(cd "$(dirname "$0")" && pwd)/fixtures
grip=0123456789ABCDEF0123456789ABCDEF01234567
id_key=$(sed -n '/KPXC_BROWSER_e2e/{n;s/.*<Value>\(.*\)<\/Value>.*/\1/p}' "$fixtures/database.xml")

# Short on purpose: a unix socket path may not exceed 108 bytes.
dir=$(mktemp -d /tmp/kpxc.XXXXXX)
keepassxc_pid=
cleanup() {
  [ -z "$keepassxc_pid" ] || kill "$keepassxc_pid" 2>/dev/null || true
  wait 2>/dev/null || true
  rm -rf "$dir"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $1" >&2
  cat "$dir"/*.log >&2 || true
  exit 1
}

export XDG_RUNTIME_DIR=$dir/run XDG_CONFIG_HOME=$dir/config HOME=$dir/home
mkdir -m 700 "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME" "$HOME"
cp "$fixtures/keepassxc.ini" "$dir/keepassxc.ini"
printf '{"id":"e2e","idKey":"%s"}' "$id_key" >"$XDG_CONFIG_HOME/pinentry-keepassxcrc"

keepassxc-cli import --set-key-file "$dir/key" "$fixtures/database.xml" "$dir/db.kdbx" \
  >"$dir/import.log" 2>&1 || fail "cannot import the fixture"
keepassxc --config "$dir/keepassxc.ini" --localconfig "$dir/local.ini" \
  --keyfile "$dir/key" "$dir/db.kdbx" >"$dir/keepassxc.log" 2>&1 &
keepassxc_pid=$!

socket=
for _ in $(seq 60); do
  socket=$(find "$XDG_RUNTIME_DIR" -type s -name '*BrowserServer' -print -quit)
  [ -z "$socket" ] || break
  sleep 0.5
done
[ -n "$socket" ] || fail "KeePassXC opened no browser socket"

# The wait covers the moment between the socket and the opened database.
getpin() {
  printf 'SETKEYINFO n/%s\nGETPIN\nBYE\n' "$1" |
    PINENTRY_KEEPASSXC_PINENTRY=/nonexistent PINENTRY_KEEPASSXC_LAUNCH=/bin/true \
      PINENTRY_KEEPASSXC_WAIT_SECS="$2" timeout 30 "$wrapper" 2>"$dir/wrapper.log"
}

out=$(getpin "$grip" 10) || fail "GETPIN for a known key did not finish"
grep -qx 'D dummy 100%25 secret' <<<"$out" || fail "wrong passphrase reply: $out"

out=$(getpin "FFFF${grip:4}" 0) || fail "GETPIN for an unknown key did not finish"
grep -q '^ERR ' <<<"$out" || fail "an unknown key was not refused: $out"
grep -q 'No logins found' "$dir/wrapper.log" || fail "KeePassXC did not answer the lookup"

echo "ok: $(keepassxc --version), known key, unknown key"
