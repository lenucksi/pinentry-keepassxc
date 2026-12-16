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
# The container takes the processes with it; only the files need a hand.
trap 'rm -rf "$dir"' EXIT

fail() {
  echo "FAIL: $1" >&2
  tail -n 30 "$dir"/*.log >&2 || true
  exit 1
}

export XDG_RUNTIME_DIR=$dir/run XDG_CONFIG_HOME=$dir/config HOME=$dir/home
mkdir -m 700 "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME" "$HOME"
cp "$fixtures/keepassxc.ini" "$dir/keepassxc.ini"
printf '{"id":"e2e","idKey":"%s"}' "$id_key" >"$XDG_CONFIG_HOME/pinentry-keepassxcrc"

eval "$(dbus-daemon --session --fork --print-address | sed 's/^/export DBUS_SESSION_BUS_ADDRESS=/; s/=unix/="unix/; s/$/"/')"
python3 "$(dirname "$0")/notifications.py" "$dir/cards.log" "$dir/click" 2>"$dir/notifications.log" &
for _ in $(seq 50); do
  grep -qs '^ready' "$dir/cards.log" && break
  sleep 0.1
done
grep -qs '^ready' "$dir/cards.log" || fail "no notification service"

keepassxc-cli import --set-key-file "$dir/key" "$fixtures/database.xml" "$dir/db.kdbx" \
  >"$dir/import.log" 2>&1 || fail "cannot import the fixture"
start=(keepassxc --config "$dir/keepassxc.ini" --localconfig "$dir/local.ini")
printf '#!/bin/sh\nexec %s --keyfile %s %s >>%s 2>&1\n' \
  "${start[*]}" "$dir/key" "$dir/db.kdbx" "$dir/keepassxc.log" >"$dir/launch"
chmod +x "$dir/launch"

# A process with the given name, for the wrapper to find in /proc.
program() {
  cp /usr/bin/sleep "$dir/$1"
  "$dir/$1" 600 &
  owner=$!
}

# A gpg that knows the throwaway keys of the fixture: gpg itself is not in here.
john=45E5F2382166773779DC3385E50FC75888802196
john_decrypt=DBF173EA25854972C467E4E97D0A61E79E11AD00
mkdir "$dir/bin"
printf '#!/bin/sh\nexec cat %s\n' "$fixtures/keys.txt" >"$dir/bin/gpg"
chmod +x "$dir/bin/gpg"

# How many entries the saved database has for John's key, and what is in them.
john_entries() {
  keepassxc-cli export --quiet --format csv --no-password --key-file "$dir/key" "$dir/db.kdbx" |
    grep -F "gpg://$john.key" || true
}

# getpin <keygrip> [buttons to click]: the agent's side of one request.
getpin() {
  local grip=$1
  shift
  printf '%s\n' "$@" >"$dir/click"
  printf 'OPTION owner=%s/1000 host\nSETDESC Enter:%%0A"John"\nSETKEYINFO n/%s\nGETPIN\nBYE\n' \
    "$owner" "$grip" |
    PATH="$dir/bin:$PATH" PINENTRY_KEEPASSXC_PINENTRY="$dir/${dialog:-absent}" PINENTRY_KEEPASSXC_LAUNCH="$dir/launch" \
      timeout 40 env --default-signal=INT "$wrapper" 2>>"$dir/wrapper.log"
}
passphrase='D dummy 100%25 secret'
cancelled='ERR 83886179 cancelled'
cards() { grep -c '^card' "$dir/cards.log" || true; }

# When gpg goes away, gpg-agent sends SIGINT to the pinentry. Waits for a line in
# the log of cards first. (A background job ignores SIGINT, hence env above.)
interrupt_after() {
  for _ in $(seq 50); do
    grep -q "$1" "$dir/cards.log" && break
    sleep 0.1
  done
  sleep 1
  kill -INT "$(grep -lx wrapper /proc/[0-9]*/comm 2>/dev/null | head -n 1 | cut -d/ -f3)"
}

# A dialog that opens and is never answered.
cat >"$dir/silent" <<END
#!/bin/sh
echo 'OK ready'
while read -r line; do
  case \$line in
    GETPIN*) echo \$\$ >"$dir/silent.pid"; exec sleep 600 ;;
    *) echo OK ;;
  esac
done
END
chmod +x "$dir/silent"

program claude

# A locked database asks for an unlock; Reject ends the request.
"${start[@]}" "$dir/db.kdbx" >"$dir/locked.log" 2>&1 &
locked=$!
for _ in $(seq 60); do
  [ -z "$(find "$XDG_RUNTIME_DIR" -type s -name '*BrowserServer')" ] || break
  sleep 0.5
done
out=$(getpin "$grip" reject) || fail "locked: the request did not finish"
grep -qx "$cancelled" <<<"$out" || fail "locked: not cancelled: $out"
grep -q '^card .*unlock KeePassXC .*claude (pid .*John' "$dir/cards.log" ||
  fail "locked: the card does not say who asks for which key"

# The program gave up, and gpg-agent interrupts: the card must not stay behind.
: >"$dir/cards.log"
getpin "$grip" >/dev/null &
request=$!
interrupt_after 'unlock KeePassXC'
wait "$request" || true
grep -q '^close' <<<"$(tail -n 1 "$dir/cards.log")" || fail "interrupted: the card stayed on the screen"

kill "$locked"
wait "$locked" 2>/dev/null || true

# KeePassXC is closed: the request blocks, Unlock starts it, the key arrives.
out=$(getpin "$grip" unlock) || fail "closed: the request did not finish"
grep -qx "$passphrase" <<<"$out" || fail "closed: wrong reply: $out"

# Remembered for this program: no card, no dialog.
before=$(cards)
out=$(getpin "$grip") || fail "allowed: the request did not finish"
grep -qx "$passphrase" <<<"$out" || fail "allowed: wrong reply: $out"
[ "$before" = "$(cards)" ] || fail "allowed: an unexpected card"

# No entry: the card names the URL to create.
out=$(getpin "FFFF${grip:4}" reject) || fail "missing: the request did not finish"
grep -qx "$cancelled" <<<"$out" || fail "missing: not cancelled: $out"
grep -q "^card .*gpg://FFFF${grip:4}.key" "$dir/cards.log" || fail "missing: no URL on the card"

# The same while the pinentry dialog is open: it goes too.
dialog=silent getpin "FFFF${grip:4}" type >/dev/null &
request=$!
interrupt_after 'click [0-9]* type'
wait "$request" || true
! kill -0 "$(cat "$dir/silent.pid")" 2>/dev/null || fail "interrupted: the dialog stayed on the screen"

# Create entry: one entry for the whole key, found through the keygrip of its
# subkey, empty, and no access dialog while the user fills it in.
out=$(getpin "$john_decrypt" create reject) || fail "create: the request did not finish"
grep -qx "$cancelled" <<<"$out" || fail "create: not cancelled: $out"
grep -q '^card .*enter the passphrase in KeePassXC.*Suggested title: GPG john@example.org' "$dir/cards.log" || fail "create: no instructions"
grep -q '"john@example.org 43486EE9BD94F25337E37213C4821091774BFD37","","gpg://' <<<"$(john_entries)" ||
  fail "create: wrong entry: $(john_entries)"
# The next request finds it: KeePassXC asks for access and there is no second one.
before=$(grep -c 'no usable KeePassXC entry' "$dir/cards.log")
getpin "$john" create >"$dir/second.out" &
request=$!
sleep 4
kill -0 "$request" 2>/dev/null || fail "second: did not wait for the dialog: $(cat "$dir/second.out")"
[ "$before" = "$(grep -c 'no usable KeePassXC entry' "$dir/cards.log")" ] || fail "second: entry not found"
[ "$(john_entries | wc -l)" = 1 ] || fail "second: $(john_entries | wc -l) entries"
kill "$owner"
wait "$owner" 2>/dev/null || true
wait "$request" || fail "second: did not notice that the program is gone"
# Only a restart closes that dialog without a click.
server=$(grep -lx keepassxc /proc/[0-9]*/comm 2>/dev/null | cut -d/ -f3)
kill "$server"
until ! [ -e "/proc/$server" ] || grep -qs "^State:.*Z" "/proc/$server/status"; do sleep 0.2; done
program claude
out=$(getpin "$grip" unlock) || fail "restart: the request did not finish"
grep -qx "$passphrase" <<<"$out" || fail "restart: wrong reply: $out"

# Not remembered for another program: KeePassXC opens its dialog and the request
# blocks on it, until the program gives up.
program other
getpin "$grip" >"$dir/other.out" &
request=$!
sleep 5
kill -0 "$request" 2>/dev/null || fail "other: did not wait for the dialog: $(cat "$dir/other.out")"
grep -q '^card .*answer in KeePassXC .*other (pid' "$dir/cards.log" || fail "other: no hint"
kill "$owner"
wait "$owner" 2>/dev/null || true
wait "$request" || fail "other: did not notice that the program is gone"
grep -qx "$cancelled" "$dir/other.out" || fail "other: not cancelled"
grep -q '^card .*request ended.*Deny All.*other (pid.* \[\]$' <<<"$(tail -n 1 "$dir/cards.log")" ||
  fail "other: nothing explains the access request that stays open"
grep -q '^close' <<<"$(tail -n 2 "$dir/cards.log" | head -n 1)" || fail "other: the hint stayed on the screen"

# That dialog is still open and KeePassXC allows only one: say so, do not hang.
program third
out=$(getpin "$grip" reject) || fail "busy: the request did not finish"
grep -qx "$cancelled" <<<"$out" || fail "busy: not cancelled: $out"
grep -q '^card .*another access request is open in KeePassXC .*third (pid' "$dir/cards.log" ||
  fail "busy: no card"

grep -q 'waiting: No logins found' "$dir/wrapper.log" || fail "the log does not say what it waits for"
! grep -q 'Failed to read proxy message' "$dir/keepassxc.log" || fail "KeePassXC complains about our messages"

echo "ok: $(keepassxc --version): locked, closed, allowed, missing, interrupted, create, other program, busy"
