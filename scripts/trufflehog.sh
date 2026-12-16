#!/usr/bin/env bash
# Runs trufflehog and names the place of each finding, never the secret: the log
# of a public CI run is public. Runs in the gate image: trufflehog.sh <arguments>
# Without verification, because that sends a finding to the service it belongs to.
set -euo pipefail
found=$(mktemp)
trap 'rm -f "$found"' EXIT
status=0
trufflehog "$@" --json --no-update --no-verification --fail >"$found" || status=$?
jq -r '.SourceMetadata.Data | to_entries[0].value as $at
  | "\($at.file):\($at.line // 0) \($at.commit // "")"' "$found" | sort -u
exit "$status"
