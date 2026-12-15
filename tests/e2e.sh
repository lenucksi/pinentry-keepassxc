#!/usr/bin/env bash
set -euo pipefail
out=$(printf 'SETKEYINFO ABC\nGETPIN\nBYE\n' | env XDG_RUNTIME_DIR=/tmp/e2e-empty "$1")
grep -q '^OK Pleased to meet you' <<<"$out"
grep -q '^ERR ' <<<"$out"
