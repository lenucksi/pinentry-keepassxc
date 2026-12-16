#!/usr/bin/env bash
# Runs inside containers/demo.Containerfile: session.sh <scene>. A GNOME session
# without a screen, a real KeePassXC and a real gpg with throwaway keys.
set -euo pipefail
scene=$1
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d /tmp/demo.XXXXXX)
export HOME=/home/john XDG_RUNTIME_DIR=$dir/run GNUPGHOME=$dir/gnupg LANG=C.UTF-8
export XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=GNOME WAYLAND_DISPLAY=demo
mkdir -m 700 "$XDG_RUNTIME_DIR" "$GNUPGHOME"
passphrase='throwaway passphrase'
password='demo'

# One bus for the session, one that stands in for the system bus.
DBUS_SYSTEM_BUS_ADDRESS=$(dbus-daemon --session --fork --print-address)
DBUS_SESSION_BUS_ADDRESS=$(dbus-daemon --session --fork --print-address)
export DBUS_SYSTEM_BUS_ADDRESS DBUS_SESSION_BUS_ADDRESS

key() {
  gpg --batch --quiet --pinentry-mode loopback --passphrase "$passphrase" \
    --quick-generate-key "$1" ed25519 sign never 2>>"$dir/gpg.log"
}
field() { gpg --batch --with-colons --with-keygrip --list-keys "$2" | awk -F: -v kind="$1" '$1 == kind { print $10; exit }'; }
key 'John Example <john@example.org>'
key 'John Example (backup key) <backup@example.org>'

# The database: the association from the fixture and an entry for the first key.
printf '%s\n%s\n' "$password" "$password" |
  keepassxc-cli import --set-password /database.xml "$dir/Passwords.kdbx" >"$dir/cli.log" 2>&1
id_key=$(sed -n '/KPXC_BROWSER_e2e/{n;s/.*<Value>\(.*\)<\/Value>.*/\1/p}' /database.xml)
mkdir -p "$HOME/.config"
printf '{"id":"e2e","idKey":"%s"}' "$id_key" >"$HOME/.config/pinentry-keepassxcrc"
chmod 600 "$HOME/.config/pinentry-keepassxcrc"
printf '%s\n%s\n' "$password" "$passphrase" |
  keepassxc-cli add --password-prompt --username "john@example.org $(field fpr john@example.org)" \
    --url "gpg://$(field grp john@example.org).key" "$dir/Passwords.kdbx" 'GPG john@example.org' \
    >>"$dir/cli.log" 2>&1

cat >"$dir/keepassxc.ini" <<END
[General]
UpdateCheckMessageShown=true
[Browser]
Enabled=true
UpdateBinaryPath=false
[GUI]
ApplicationTheme=light
CheckForUpdates=false
MinimizeToTray=true
MinimizeOnClose=true
ShowTrayIcon=true
END
start="keepassxc --config $dir/keepassxc.ini --localconfig $dir/local.ini"
cat >"$dir/locked" <<END
#!/bin/sh
exec $start $dir/Passwords.kdbx >>$dir/keepassxc.log 2>&1
END
cat >"$dir/unlocked" <<END
#!/bin/sh
echo '$password' | exec $start --pw-stdin $dir/Passwords.kdbx >>$dir/keepassxc.log 2>&1
END
cat >"$dir/pinentry" <<END
#!/bin/sh
exec /wrapper "\$@" 2>>$dir/wrapper.log
END
chmod +x "$dir/locked" "$dir/unlocked" "$dir/pinentry"
export PINENTRY_KEEPASSXC_LAUNCH=$dir/locked
cat >"$GNUPGHOME/gpg-agent.conf" <<END
pinentry-program $dir/pinentry
default-cache-ttl 0
max-cache-ttl 0
END
# The agent that made the keys has not read this file.
gpgconf --kill gpg-agent

git config --global user.name 'John Example'
git config --global user.email john@example.org
git config --global init.defaultBranch main
git init -q "$HOME/project"
echo '# Project' >"$HOME/project/README.md"
git -C "$HOME/project" add README.md
cat >"$HOME/.bashrc" <<'END'
PS1='\[\e[1;32m\]john@demo\[\e[0m\]:\W$ '
END

pipewire >"$dir/pipewire.log" 2>&1 &
sleep 1
wireplumber >"$dir/wireplumber.log" 2>&1 &
gnome-shell --headless --unsafe-mode --wayland --no-x11 --virtual-monitor 1280x800 \
  --wayland-display demo >"$dir/shell.log" 2>&1 &

if ! DEMO_DIR=$dir DEMO_PASSWORD=$password python3 "$here/drive.py" "$scene"; then
  tail -n 8 "$dir"/{wrapper,keepassxc}.log >&2
  exit 1
fi
