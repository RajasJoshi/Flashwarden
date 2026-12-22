#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build flashwarden_<version>_<arch>.deb from a release binary (a static
# binary, so it runs on any Debian or Ubuntu of that architecture):
#
#   packaging/deb/build-deb.sh target/x86_64-unknown-linux-musl/release/flashwarden amd64 dist/
#
# ARCH is Debian's name: amd64 or arm64. Set FLASHWARDEN_MAINTAINER to
# "Name <email>" for the Maintainer field.
set -euo pipefail

binary=$(realpath "$1")
arch=$2
out=$(realpath "${3:-.}")
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
maintainer=${FLASHWARDEN_MAINTAINER:-Rajas Joshi}

case $arch in amd64|arm64) ;; *) echo "arch must be amd64 or arm64, not $arch" >&2; exit 1 ;; esac
version=$("$binary" --version)
[ -n "$version" ] || { echo "$binary printed no version" >&2; exit 1; }

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
root="$stage/root"
doc="$root/usr/share/doc/flashwarden"
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$doc/examples"

install -m 0755 "$binary" "$root/usr/bin/flashwarden"
install -m 0644 "$here/copyright" "$doc/copyright"
install -m 0644 "$top/README.md" "$doc/README.md"
install -m 0644 "$top"/*.example.yaml "$doc/examples/"
gzip -9n -c "$top/CHANGELOG.md" > "$doc/changelog.gz"
{
  echo "flashwarden ($version) unstable; urgency=medium"
  echo
  echo "  * Built from the Flashwarden $version release; see changelog.gz."
  echo
  echo " -- $maintainer  $(date -R -d "@${SOURCE_DATE_EPOCH:-$(date +%s)}")"
} | gzip -9n > "$doc/changelog.Debian.gz"

size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
cat > "$root/DEBIAN/control" <<CONTROL
Package: flashwarden
Version: $version
Architecture: $arch
Maintainer: $maintainer
Installed-Size: $size
Recommends: make, gcc-arm-none-eabi, libnewlib-arm-none-eabi, binutils-arm-none-eabi, cppcheck, clang-tidy, git
Suggests: cmake, ninja-build, bear, curl
Section: devel
Priority: optional
Homepage: https://github.com/RajasJoshi/flashwarden
Description: firmware SBOM and code checks for microcontrollers
 Flashwarden writes SPDX 3.0.1 SBOMs from STM32CubeIDE, Make, CMake and
 Zephyr builds, using the linker map and dependency files as evidence, and
 checks them against the official SPDX 3.0.1 JSON schema. Its check command
 builds a CubeIDE, Make or CMake project, checks the SBOM and runs cppcheck,
 clang-tidy, compiler warnings and stack usage on your code.
CONTROL

# File permissions as dpkg expects them, whatever the umask was.
find "$root" -type d -exec chmod 0755 {} +
find "$root/usr/share" -type f -exec chmod 0644 {} +

mkdir -p "$out"
deb="$out/flashwarden_${version}_${arch}.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb" >/dev/null
echo "$deb"
