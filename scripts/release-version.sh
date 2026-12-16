#!/usr/bin/env bash
# Prints the version to release from the checked out commit, or nothing:
#   * the version in Cargo.toml, if it has no tag yet;
#   * the next patch version, if the last release contains a known vulnerability
#     that this commit does not. The fix can come from any update, also from one
#     of an indirect dependency, so the lock files are compared and not the PRs.
# The second line is the reason, for the release notes. Needs all tags.
set -euo pipefail

version_in() { sed -n '/^\[package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$1"; }

# The ids that cargo audit reports for a lock file, one per line. An empty report
# is only believed when cargo audit says that it read the file.
vulnerable() {
  local report
  report=$(${AUDIT:-cargo audit} --json --file "$1" || true)
  jq -e '.lockfile."dependency-count" > 0' >/dev/null <<<"$report" || {
    echo "release-version: cargo audit did not read $1" >&2
    return 1
  }
  jq -r '.vulnerabilities.list[].advisory.id' <<<"$report" | sort -u
}

declared=$(version_in Cargo.toml)
last=$(git tag --list 'v[0-9]*' --sort=-version:refname | head -n 1)
if [ -z "$(git tag --list "v$declared")" ]; then
  if [ -n "$last" ] && [ "$(printf '%s\n' "${last#v}" "$declared" | sort -V | tail -n 1)" != "$declared" ]; then
    echo "release-version: $declared in Cargo.toml is older than the release $last" >&2
    exit 1
  fi
  printf '%s\ndeclared\n' "$declared"
  exit 0
fi

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
git show "$last:Cargo.lock" >"$dir/Cargo.lock"
vulnerable "$dir/Cargo.lock" >"$dir/released"
vulnerable Cargo.lock >"$dir/now"
fixed=$(comm -23 "$dir/released" "$dir/now" | paste -sd ' ')
[ -n "$fixed" ] || exit 0
IFS=. read -r major minor patch <<<"${last#v}"
printf '%s.%s.%s\nsecurity %s\n' "$major" "$minor" "$((patch + 1))" "$fixed"
