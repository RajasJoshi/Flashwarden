#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Pack a built flashwarden binary for a release:
#
#   packaging/release/make-tarball.sh target/x86_64-unknown-linux-musl/release/flashwarden x86_64 dist/
#
# Writes dist/flashwarden-VERSION-ARCH-linux.tar.gz with the binary, the
# licence, the README, the changelog and the example settings files.
set -euo pipefail
binary=$(realpath "$1")
arch=$2
out=$(realpath "${3:-.}")
top=$(cd "$(dirname "$0")/../.." && pwd)

version=$("$binary" --version)
[ -n "$version" ] || { echo "$binary printed no version" >&2; exit 1; }
name="flashwarden-$version-$arch-linux"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/$name"
install -m 0755 "$binary" "$stage/$name/flashwarden"
install -m 0644 "$top"/LICENSE "$top"/README.md "$top"/CHANGELOG.md "$top"/*.example.yaml "$stage/$name/"
mkdir -p "$out"
# Same bytes for the same input: fixed owner, order and times.
tar --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@${SOURCE_DATE_EPOCH:-0}" -C "$stage" -cf - "$name" | gzip -9n > "$out/$name.tar.gz"
echo "$out/$name.tar.gz"
