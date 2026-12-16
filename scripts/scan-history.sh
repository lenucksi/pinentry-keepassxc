#!/usr/bin/env bash
# Looks for secrets in every commit since the fork: a secret that a later commit
# removes is still published. Runs in the gate image: scan-history.sh <scanner>
set -euo pipefail
fork=6de6a8f1244cbeae1d7ab5f520e3c52a80fa8080
if ! git cat-file -e "$fork^{commit}" 2>/dev/null; then
  echo "history: the clone does not reach back to $fork, fetch all of it" >&2
  exit 1
fi
case $1 in
gitleaks)
  gitleaks git --redact --config .gitleaks.toml --log-opts="$fork..HEAD" .
  ;;
trufflehog)
  # A clone, because it cannot read a linked worktree.
  copy=$(mktemp -d)
  git clone --quiet "file://$PWD" "$copy"
  bash scripts/trufflehog.sh git "file://$copy" --since-commit "$fork"
  ;;
*)
  echo "usage: scan-history.sh gitleaks|trufflehog" >&2
  exit 2
  ;;
esac
