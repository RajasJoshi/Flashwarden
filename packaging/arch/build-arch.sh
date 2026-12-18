#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build the Arch package from a local sdist inside an archlinux:base-devel
# container (as the release workflow does):
#
#   packaging/arch/build-arch.sh dist/flashwarden-X.tar.gz OUTDIR
#
# Writes OUTDIR/flashwarden-X-1-any.pkg.tar.zst and OUTDIR/PKGBUILD with the
# version and the sdist's sha256 filled in.
set -euo pipefail
sdist=$(realpath "$1")
out=$(realpath "${2:-.}")
here=$(cd "$(dirname "$0")" && pwd)
version=$(basename "$sdist" | sed -n 's/^flashwarden-\(.*\)\.tar\.gz$/\1/p')
[ -n "$version" ] || { echo "not a flashwarden sdist: $sdist" >&2; exit 1; }
sum=$(sha256sum "$sdist" | cut -d' ' -f1)

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
sed -e "s/^pkgver=.*/pkgver=$version/" -e "s/SDIST_SHA256/$sum/" "$here/PKGBUILD" > "$work/PKGBUILD"
cp "$sdist" "$work/"
chmod -R a+rwX "$work"
mkdir -p "$out"

docker run --rm -v "$work:/build" archlinux:base-devel bash -euo pipefail -c '
  pacman -Syu --noconfirm --needed python python-yaml python-build python-installer \
    python-setuptools python-wheel python-pytest >/dev/null
  useradd -m builder
  chown -R builder /build
  cd /build && su builder -c "makepkg --noconfirm --cleanbuild" >&2
  namcap ./*.pkg.tar.zst 2>/dev/null || true
'
cp "$work"/*.pkg.tar.zst "$work/PKGBUILD" "$out/"
ls "$out"/*.pkg.tar.zst
