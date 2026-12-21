#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Print packaging/arch/PKGBUILD with the release tarballs' sha256 filled in,
# after checking that their version is the PKGBUILD's pkgver:
#
#   packaging/arch/fill-pkgbuild.sh flashwarden-X-x86_64-linux.tar.gz flashwarden-X-aarch64-linux.tar.gz
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
pkgver=$(sed -n 's/^pkgver=//p' "$here/PKGBUILD")
for file in "$1" "$2"; do
  case $(basename "$file") in
    "flashwarden-$pkgver-x86_64-linux.tar.gz"|"flashwarden-$pkgver-aarch64-linux.tar.gz") ;;
    *) echo "$file is not a flashwarden $pkgver release tarball" >&2; exit 1 ;;
  esac
done
sed -e "s/X86_64_SHA256/$(sha256sum "$1" | cut -d' ' -f1)/" \
    -e "s/AARCH64_SHA256/$(sha256sum "$2" | cut -d' ' -f1)/" "$here/PKGBUILD"
