#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build flashwarden_<version>_all.deb from the wheel, for Debian 12+ and
# Ubuntu 22.04+. spdx-python-model (pure Python, Apache-2.0; not packaged by
# Debian) is carried in /usr/lib/flashwarden/vendor for the SPDX check.
#
#   packaging/deb/build-deb.sh dist/flashwarden-X-py3-none-any.whl \
#       spdx_python_model-0.0.6-py3-none-any.whl dist/
#
# Set FLASHWARDEN_MAINTAINER to "Name <email>" for the Maintainer field.
set -euo pipefail

wheel=$(realpath "$1")
spdx_wheel=$(realpath "$2")
out=$(realpath "${3:-.}")
here=$(cd "$(dirname "$0")" && pwd)
maintainer=${FLASHWARDEN_MAINTAINER:-Rajas Joshi}

name=$(basename "$wheel")
version=$(echo "$name" | sed -n 's/^flashwarden-\([^-]*\)-py3-none-any\.whl$/\1/p')
[ -n "$version" ] || { echo "not a flashwarden wheel: $name" >&2; exit 1; }
spdx_version=$(basename "$spdx_wheel" | sed -n 's/^spdx_python_model-\([^-]*\)-.*\.whl$/\1/p')
[ -n "$spdx_version" ] || { echo "not a spdx-python-model wheel: $spdx_wheel" >&2; exit 1; }

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
root="$stage/root"
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/lib/python3/dist-packages" \
         "$root/usr/lib/flashwarden/vendor" "$root/usr/share/doc/flashwarden"

python3 -m zipfile -e "$wheel" "$root/usr/lib/python3/dist-packages/"
python3 -m zipfile -e "$spdx_wheel" "$root/usr/lib/flashwarden/vendor/"
find "$root/usr/lib" -name '__pycache__' -prune -exec rm -rf -- {} +

cat > "$root/usr/bin/flashwarden" <<'PY'
#!/usr/bin/python3
import sys
from flashwarden.cli import main
sys.exit(main())
PY
chmod 0755 "$root/usr/bin/flashwarden"

sed -e "s/@SPDX_VERSION@/$spdx_version/" "$here/copyright" > "$root/usr/share/doc/flashwarden/copyright"
{
  echo "flashwarden ($version) unstable; urgency=medium"
  echo
  echo "  * Built from the Flashwarden $version release; see CHANGELOG.md upstream."
  echo
  echo " -- $maintainer  $(date -R -d "@${SOURCE_DATE_EPOCH:-$(date +%s)}")"
} | gzip -9n > "$root/usr/share/doc/flashwarden/changelog.Debian.gz"

# Python writes __pycache__ next to the modules at run time; remove it with the package.
cat > "$root/DEBIAN/prerm" <<'SH'
#!/bin/sh
set -e
for dir in /usr/lib/flashwarden /usr/lib/python3/dist-packages/flashwarden; do
  [ -d "$dir" ] && find "$dir" -name __pycache__ -type d -prune -exec rm -rf {} +
done
exit 0
SH
chmod 0755 "$root/DEBIAN/prerm"

size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
cat > "$root/DEBIAN/control" <<CONTROL
Package: flashwarden
Version: $version
Architecture: all
Maintainer: $maintainer
Installed-Size: $size
Depends: python3 (>= 3.10), python3-yaml
Recommends: make, gcc-arm-none-eabi, libnewlib-arm-none-eabi, binutils-arm-none-eabi, cppcheck, clang-tidy, git
Suggests: cmake, ninja-build, bear
Section: devel
Priority: optional
Homepage: https://github.com/RajasJoshi/flashwarden
Description: firmware SBOM and code checks for microcontrollers
 Flashwarden writes SPDX 3.0.1 SBOMs from STM32CubeIDE, Make, CMake and
 Zephyr builds, using the linker map and dependency files as evidence. Its
 check command builds a CubeIDE, Make or CMake project, checks the SBOM and
 runs cppcheck, clang-tidy, compiler warnings and stack usage on your code.
CONTROL

# File permissions as dpkg expects them, whatever the umask was.
find "$root" -type d -exec chmod 0755 {} +
find "$root/usr" -type f ! -path '*/usr/bin/*' -exec chmod 0644 {} +

mkdir -p "$out"
deb="$out/flashwarden_${version}_all.deb"
dpkg-deb --root-owner-group -Zxz --build "$root" "$deb" >/dev/null
echo "$deb"
