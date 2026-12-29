#!/usr/bin/env bash
# Fails when a direct dependency has a new major version. Renovate merges the
# rest, and cargo outdated has no option to tell them apart.
set -euo pipefail
majors=$(cargo outdated --root-deps-only --format json |
  jq -r '.dependencies[] | select(.latest != "---" and .latest != .compat) | "\(.name) \(.project) -> \(.latest)"')
[ -z "$majors" ] || {
  printf 'New major versions:\n%s\n' "$majors" >&2
  exit 1
}
