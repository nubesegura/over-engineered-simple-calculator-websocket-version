#!/usr/bin/env bash
# Install the pinned actionlint release into a directory, after verifying the tarball against a
# literal SHA-256 pinned in the repository.
# Usage: install_actionlint.sh <version> <sha256-of-linux-amd64-tarball> <target-dir>.
# ACTIONLINT_BASE_URL overrides the release download URL (used to test this script offline).
set -euo pipefail

version=${1:?version, for example 1.7.12}
expected=${2:?expected SHA-256 of the tarball (64 lowercase hex characters)}
target=${3:?target directory}
base=${ACTIONLINT_BASE_URL:-https://github.com/rhysd/actionlint/releases/download/v${version}}
tarball="actionlint_${version}_linux_amd64.tar.gz"

if ! [[ "$expected" =~ ^[0-9a-f]{64}$ ]]; then
  echo "::error::Expected SHA-256 must be 64 lowercase hex characters"
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsSL --retry 3 --max-time 60 -o "$work/$tarball" "$base/$tarball"
actual=$(sha256sum "$work/$tarball" | awk '{ print $1 }')
if [ "$expected" != "$actual" ]; then
  echo "::error::Checksum mismatch for $tarball"
  exit 1
fi
mkdir -p "$target"
tar -xzf "$work/$tarball" -C "$target" actionlint
echo "actionlint $version installed in $target"
