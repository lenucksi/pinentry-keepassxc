#!/usr/bin/env bash
# Writes a version to Cargo.toml and Cargo.lock: set-version.sh <version>
set -euo pipefail
[[ $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "usage: set-version.sh <major.minor.patch>" >&2
  exit 2
}
sed -i '/^\[package\]/,/^\[/s/^version = ".*"$/version = "'"$1"'"/' Cargo.toml
sed -i '/^name = "pinentry-keepassxc"$/{n;s/^version = ".*"$/version = "'"$1"'"/}' Cargo.lock
