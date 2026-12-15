#!/usr/bin/env bash
set -euo pipefail
! grep -n 'std::fs\|std::process' src/state.rs
