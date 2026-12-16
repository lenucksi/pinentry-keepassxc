#!/usr/bin/env bash
# Prints the notes of a release: release-notes.sh <version> [security <id>...]
# A declared version takes them from CHANGELOG.md and fails without a section.
set -euo pipefail
version=$1
if [ "${2:-}" = security ]; then
  shift 2
  echo "This release only updates dependencies. Version ${LAST:-before} contains these known vulnerabilities:"
  echo
  for id in "$@"; do echo "- [$id](https://rustsec.org/advisories/$id.html)"; done
  echo
  echo "Made automatically after all tests passed, see docs/security.md."
  exit 0
fi
notes=$(awk -v head="## [$version]" '
  index($0, head) == 1 { on = 1; next }
  on && (/^## \[/ || /^\[[^]]*\]: /) { exit }
  on' CHANGELOG.md)
grep -q '[^[:space:]]' <<<"$notes" || {
  echo "release-notes: CHANGELOG.md has no section for $version" >&2
  exit 1
}
# Relative links do not work on the page of a release.
printf '%s\n' "${notes//](docs\//](https://github.com/Lenucksi/pinentry-keepassxc/blob/v$version/docs/}"
