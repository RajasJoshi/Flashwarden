#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build the Arch package from the release tarballs inside an
# archlinux:base-devel container (as the release workflow does):
#
#   packaging/arch/build-arch.sh dist/flashwarden-X-x86_64-linux.tar.gz \
#       dist/flashwarden-X-aarch64-linux.tar.gz OUTDIR
#
# Writes OUTDIR/flashwarden-X-1-x86_64.pkg.tar.zst and OUTDIR/PKGBUILD with
# both tarballs' sha256 filled in.
set -euo pipefail
x86=$(realpath "$1")
arm=$(realpath "$2")
out=$(realpath "${3:-.}")
here=$(cd "$(dirname "$0")" && pwd)

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
"$here/fill-pkgbuild.sh" "$x86" "$arm" > "$work/PKGBUILD"
cp "$x86" "$work/"
chmod -R a+rwX "$work"
mkdir -p "$out"

docker run --rm -v "$work:/build" archlinux:base-devel bash -euo pipefail -c '
  pacman -Syu --noconfirm >/dev/null
  useradd -m builder
  chown -R builder /build
  cd /build && su builder -c "makepkg --noconfirm --cleanbuild" >&2
  namcap ./*.pkg.tar.zst 2>/dev/null || true
'
cp "$work"/*.pkg.tar.zst "$work/PKGBUILD" "$out/"
ls "$out"/*.pkg.tar.zst
