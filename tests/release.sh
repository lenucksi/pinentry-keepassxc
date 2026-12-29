#!/usr/bin/env bash
# When scripts/release-version.sh releases what, and which notes come with it, in
# a throwaway repository. cargo audit is replaced: it finds every id that stands
# in the lock file.
set -euo pipefail
scripts=$(cd "$(dirname "$0")/../scripts" && pwd)
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"

mkdir bin
cat >bin/cargo-audit <<'E2'
#!/usr/bin/env bash
file=${!#}
grep -q broken "$file" && exit 2
grep -o 'RUSTSEC-[0-9-]*' "$file" |
  jq -Rn '{lockfile: {"dependency-count": 3}, vulnerabilities: {list: [inputs | {advisory: {id: .}}]}}'
E2
# The release job installs cargo-audit without cargo.
printf '#!/bin/sh\nexit 127\n' >bin/cargo
chmod +x bin/*
export PATH=$dir/bin:$PATH

git init -q .
git config user.name test
git config user.email test@example.org
state() { # <version> <what the lock file contains>
  printf '[package]\nname = "pinentry-keepassxc"\nversion = "%s"\n\n[dependencies]\nversion = "9.9.9"\n' "$1" >Cargo.toml
  printf '%s\n\n[[package]]\nname = "pinentry-keepassxc"\nversion = "%s"\n' "$2" "$1" >Cargo.lock
  git add Cargo.toml Cargo.lock
  git commit -q --allow-empty -m state
}
expect() { # <case> <expected output, | for a new line>
  local got
  got=$(bash "$scripts/release-version.sh" 2>"$dir/error" | paste -sd '|') || got=error
  [ "$got" = "$2" ] || {
    echo "FAIL: $1: expected '$2', got '$got' $(cat "$dir/error")" >&2
    exit 1
  }
}

state 0.5.0 'RUSTSEC-1'
expect "first release" '0.5.0|declared'
git tag v0.5.0
expect "nothing new" ''
expect "known to both" ''
state 0.5.0 'clean'
expect "fixed on main" '0.5.1|security RUSTSEC-1'
bash "$scripts/set-version.sh" 0.5.1
grep -q '^version = "9.9.9"' Cargo.toml || {
  echo "FAIL: set-version.sh changed a dependency" >&2
  exit 1
}
git commit -qam release
git tag v0.5.1
git reset -q --hard HEAD~1
expect "already released" ''
state 0.5.0 'RUSTSEC-2'
expect "new on main only" ''
state 0.5.0 'broken'
expect "audit cannot read the file" error
state 0.4.9 'clean'
expect "older than the last release" error
state 0.6.0 'clean'
expect "declared again" '0.6.0|declared'

printf '# Changelog\n\n## [Unreleased]\n\n## [0.6.0] - 2026-01-01\n\n- New.\n\n## [0.5.0] - 2025-01-01\n\n- Old.\n\n[0.5.0]: https://example.org\n' >CHANGELOG.md
[ "$(bash "$scripts/release-notes.sh" 0.6.0 | tr -d '\n')" = "- New." ] || { echo "FAIL: notes" >&2 && exit 1; }
[ "$(bash "$scripts/release-notes.sh" 0.5.0 | tr -d '\n')" = "- Old." ] || { echo "FAIL: last notes" >&2 && exit 1; }
! bash "$scripts/release-notes.sh" 0.7.0 2>/dev/null || { echo "FAIL: notes without a section" >&2 && exit 1; }
grep -q 'advisories/RUSTSEC-1.html' <<<"$(bash "$scripts/release-notes.sh" 0.5.1 security RUSTSEC-1)" || { echo "FAIL: security notes" >&2 && exit 1; }
echo "ok: release version and notes"
