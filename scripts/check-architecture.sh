#!/usr/bin/env bash
set -euo pipefail

# `! grep` does not trip errexit, so each rule fails on its own.
forbid() {
  local pattern=$1
  shift
  if grep -n "$pattern" "$@"; then
    echo "architecture: '$pattern' is not allowed there" >&2
    exit 1
  fi
}

forbid 'std::fs\|std::process' src/state.rs
# The flow and the agent side reach KeePassXC and the desktop through modules.
forbid 'UnixStream\|notify_rust' src/approval.rs src/requester.rs src/assuan.rs
forbid 'notify_rust\|crate::approval\|crate::prompt' src/keepassxc.rs
