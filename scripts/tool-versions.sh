#!/usr/bin/env bash
# Prints the version of every tool in the gate image: they are not pinned, so a
# gate that suddenly turns red has to show what changed.
set -euo pipefail
show() { printf '%-14s %s\n' "$1" "$(grep -m 1 -o '[0-9][0-9]*\.[0-9][0-9.]*' <<<"$("$@" 2>&1)")"; }
show rustc --version
show cargo-audit --version
show cargo-llvm-cov llvm-cov --version
show cargo-outdated outdated --version
show jscpd --version
show gitleaks version
show trufflehog --version
show shellcheck --version
show shfmt --version
show ruff --version
show actionlint --version
show zizmor --version
show hadolint --version
