# Flashwarden

[![CI](https://github.com/RajasJoshi/flashwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/RajasJoshi/flashwarden/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue.svg)](LICENSE)
![Rust, one static binary](https://img.shields.io/badge/rust-static%20binary-blue.svg)

Firmware SBOM and security tooling for microcontrollers.

Flashwarden makes SPDX 3.0.1 SBOMs for MCU firmware from the build itself:
every compiled file, the library it belongs to, and whether it reached the
linked image. It can also write the SBOM as CycloneDX 1.6 for
Dependency-Track, look up known vulnerabilities (CVEs) of its components in
the NVD and OSV, and write VEX statements that use the linker map to tell
which vulnerabilities reach the image; see
[Known vulnerabilities and VEX](#known-vulnerabilities-and-vex).

Handles **C firmware, bare metal or FreeRTOS, built with STM32CubeIDE managed
builds, Makefiles or CMake** (STM32CubeMX's Makefile and CMake projects
included), and **Zephyr** build folders, and (0.7.0) **Linux images built
with Yocto, Buildroot or (0.7.2) OpenWrt**; see
[Linux images](#linux-images-yocto-buildroot-and-openwrt). A product with
several parts, such as an OpenWrt router with an MCU beside it, gets one SBOM
with `flashwarden merge`; see [Products with several parts](#products-with-several-parts-072).
`flashwarden check` builds the
project, writes and checks its SBOM and runs code checks (compiler warnings,
cppcheck with optional MISRA, clang-tidy, complexity, stack usage), locally or
as a GitHub Action; see [Firmware check](#firmware-check).

Flashwarden was called MCUSBOM up to 0.3.4; see [Coming from MCUSBOM](#coming-from-mcusbom).

## Install

Flashwarden is one static binary for Linux (x86_64 and aarch64) with nothing
else to install. Download a file from the
[releases page](https://github.com/RajasJoshi/flashwarden/releases):

| File | Install |
| --- | --- |
| `flashwarden-0.7.2-x86_64-linux.tar.gz` (or `aarch64`) | unpack it and put `flashwarden` on your `PATH`, such as in `~/.local/bin` |
| `flashwarden_0.7.2_amd64.deb` (or `arm64`; Debian, Ubuntu) | `sudo apt install ./flashwarden_0.7.2_amd64.deb` |
| `flashwarden-0.7.2-1-x86_64.pkg.tar.zst` (Arch Linux) | `sudo pacman -U flashwarden-0.7.2-1-x86_64.pkg.tar.zst` |
| `PKGBUILD` (Arch Linux, x86_64 or aarch64) | `makepkg -si` in a folder with only that file |

The .deb and Arch packages install `/usr/bin/flashwarden`; the tools
`flashwarden check` runs are suggested dependencies (`make`, the Arm GNU
toolchain, `cppcheck`, `clang-tidy`/`clang`). Each release lists its files'
SHA-256 in `SHA256SUMS`, and their build provenance can be checked with
`gh attestation verify FILE --repo RajasJoshi/flashwarden`.

To build it yourself, with Rust installed ([rustup](https://rustup.rs); on
Arch `sudo pacman -S rustup` and `rustup default stable`):

```sh
cargo install --locked --git https://github.com/RajasJoshi/flashwarden --tag v0.7.2 flashwarden-cli
```

or `cargo install --locked --path crates/flashwarden-cli` in a clone. Both put
`flashwarden` in `~/.cargo/bin`. Flashwarden is not on crates.io or the AUR
yet. Up to 0.4.0 Flashwarden was a Python package; see
[Coming from 0.4 (Python)](#coming-from-04-python).

## Use

Build your firmware first, with a linker map (CubeIDE: enable it in the
build settings; Make or CMake: link with `-Wl,-Map=<name>.map`), then:

```sh
flashwarden scan --cubeide path/to/project --config Release -o out/
flashwarden scan --zephyr path/to/build -o out/     # sysbuild: one SBOM per image
flashwarden scan --make path/to/project -o out/     # needs compile_commands.json, see below
flashwarden scan --cmake path/to/build -o out/      # the CMake build folder
flashwarden scan --cubeide . --config Release --strict --variant eu-868 --build-id "$CI_RUN" -o out/
flashwarden scan --yocto path/to/build --cve -o out/    # a Yocto image, see Linux images
flashwarden scan --buildroot path/to/output --cve -o out/
flashwarden scan --openwrt path/to/openwrt --cve -o out/   # OpenWrt's own SBOM, see OpenWrt
```

| Output | Contents |
| --- | --- |
| `firmware.spdx.json` | The SBOM: packages, versions, licences, dependencies, image hashes. No source file names. |
| `summary.md` | Table of components and warnings |
| `evidence.json` | Every compiled file with its hash, whether it reached the image, and where its component's version came from (`version_from`, `version_detail`). Keep it private. |
| `scan.json` | What `summary.md` says, as data, for scripts and CI |
| `firmware.cdx.json` | With `--cyclonedx` or `--cve`: the SBOM as CycloneDX 1.6 JSON |
| `firmware.vex.cdx.json`, `firmware.openvex.json` | With `--cve`: the VEX statements, as CycloneDX 1.6 and OpenVEX 0.2.0 |

| Option | Meaning |
| --- | --- |
| `--include-files` | Also list every source file in the SBOM |
| `--image FILE` | Another file you ship, such as the signed binary |
| `--settings FILE` | Settings file; default `flashwarden.yaml` in the project, see `flashwarden.example.yaml` |
| `--build-dir DIR` | CubeIDE build folder, if it is not `<project>/<config>`; with `--make`, the folder with the objects, map and ELF, if not the project folder |
| `--compile-commands FILE` | With `--make` or `--cmake`: `compile_commands.json`, if it is not in the project (Make) or build folder (CMake) |
| `--map FILE`, `--elf FILE` | With `--make` or `--cmake`: the linker map and the ELF, if they are not found (see [Make and CMake](#make-and-cmake)) |
| `--path-map OLD=NEW` | Scan a build made on another machine |
| `--strict` | Fail (exit 3) on an unknown version, an unclassified file, a component named only from its folder or file name, or missing evidence |
| `--variant NAME` | Product variant, such as `eu-868`; overrides `variant` in `flashwarden.yaml` |
| `--build-id ID` | Your build ID, such as the CI run; default is the ELF's GNU build ID, else `sha256:` and the ELF's hash |
| `--supplier`, `--contact`, `--license` | Override the supplier, contact and your code's licence from the yaml files |
| `--defaults FILE` | Your defaults file, if not `~/.config/flashwarden/defaults.yaml` |
| `--no-defaults` | Ignore your defaults file and your library folder for this scan |
| `--libraries PATH` | A library file, or a folder of them, such as one your team shares; used beside your own (repeatable) |
| `--repo NAME=URL\|DIR` | Compare the copied library `NAME` with that git repository's history (see [Matching a copy with its upstream repository](#matching-a-copy-with-its-upstream-repository)); repeatable |
| `--repo-ref NAME=REF` | The branch, tag or commit of `NAME`'s repository to read (default: its `HEAD`) |
| `--supplier-sbom FILE` | A supplier's own SBOM, such as ST's `sbom_cdx.json` (CycloneDX JSON), used for the versions and identifiers of its components (see [Supplier SBOMs](#supplier-sboms)); repeatable |
| `--no-supplier-sboms` | Read no supplier SBOM, not even one `flashwarden.yaml` names or the STM32Cube package folder holds |
| `--cyclonedx` | Also write the SBOM as CycloneDX 1.6 (`firmware.cdx.json`) |
| `--cve` | Look up known vulnerabilities and write VEX (see [Known vulnerabilities and VEX](#known-vulnerabilities-and-vex)); implies `--cyclonedx` |
| `--cve-offline` | Use only cached lookups and `--cve-data`, no network; implies `--cve` |
| `--cve-data FILE` | Vulnerability data you downloaded: NVD API 2.0 JSON, OSV JSON, or a folder of OSV files; implies `--cve` (repeatable) |
| `--cve-source nvd\|osv` | Ask only this online source (repeatable; default both) |

Exit codes: `0` complete, `1` error, `2` SBOM written but evidence is missing,
`3` `--strict` check failed (all files are still written; the reasons are in
`summary.md` and on stderr).

### Make and CMake

For a Makefile or CMake project, Flashwarden reads the same evidence as for
CubeIDE: every compile command, the `.d` dependency files the compiler writes
(headers) and the linker map (what reached the image). The compile commands
come from `compile_commands.json`:

- **CMake**: configure with `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON` (or
  `set(CMAKE_EXPORT_COMPILE_COMMANDS ON)` in `CMakeLists.txt`) and give the
  build folder: `flashwarden scan --cmake build/`. The project folder, name and
  build type come from `CMakeCache.txt`. Makefile and Ninja generators both
  work (with Ninja the headers come from `.ninja_deps`).
- **Make**: record the build with [Bear](https://github.com/rizsotto/Bear)
  (`bear -- make`, on Arch `sudo pacman -S bear`), or let
  `flashwarden check --make .` write the file from a dry run of make. Then
  `flashwarden scan --make .` (or `--compile-commands FILE`).

The compiler must write dependency files (`-MMD` or `-MD`; CMake does this by
itself, STM32CubeMX's Makefiles too), or the headers of those files are
unknown and a warning says so. The linker map is found in the build folder
(the one that names the most of the build's objects); give `--map` and
`--elf` when there are several. Objects in static libraries the project builds
(`libdrivers.a(uart.o)`) count as their source files; other archives, such as
newlib or a vendor's prebuilt library, are listed as libraries, as for
CubeIDE. A CubeMX `.ioc` next to the Makefile or `CMakeLists.txt` gives the
HAL and CMSIS versions, as for CubeIDE. The SBOM's build element records the
build system, the CPU from `-mcpu` and the defines every file was compiled
with (with `--include-files`).

[`examples/make-cmake-f3-demo/`](examples/make-cmake-f3-demo/) is a small
project that builds both ways:

```fish
cd examples/make-cmake-f3-demo
bear -- make; and flashwarden scan --make . -o out-make/
cmake -B cmake-build -DCMAKE_TOOLCHAIN_FILE=cmake/gcc-arm-none-eabi.cmake
cmake --build cmake-build; and flashwarden scan --cmake cmake-build -o out-cmake/
```

## Linux images: Yocto, Buildroot and OpenWrt

A Linux image has no linker map; its build system already records what went
into it. `scan --yocto` and `scan --buildroot` read those records, with no extra
build step for Yocto and one `make show-info` for Buildroot, and write the same
files as for firmware: `firmware.spdx.json`, `summary.md`, `evidence.json`,
`scan.json` and, with `--cyclonedx` or `--cve`, `firmware.cdx.json` and the VEX
files. The image is the root element (SPDX purpose `operatingSystem`,
CycloneDX type `operating-system`), the kernel is marked as the operating
system and boot loaders (U-Boot, TF-A, OP-TEE, imx-boot ...) as firmware.

```sh
# Yocto: after bitbake <image>; the build folder (where conf/ and tmp/ are),
# TMPDIR, its deploy folder, or an image's license.manifest
flashwarden scan --yocto build/ --yocto-image core-image-minimal --cve -o out/

# Buildroot: in the Buildroot tree (add O=... for an output folder)
make show-info > output/show-info.json
flashwarden scan --buildroot output/ --cve -o out/
```

| Option | What it does |
| --- | --- |
| `--yocto BUILD` | Yocto build folder, TMPDIR, deploy folder or `license.manifest` |
| `--yocto-image NAME` | The image, with or without the machine (default: the only one, else the newest, with a warning) |
| `--yocto-cve FILE` | The `cve-check` or `vex` class's JSON for the image, if it is not in `deploy/images/<machine>/` |
| `--buildroot OUTPUT` | Buildroot output folder (`O=`), or a Buildroot tree built in place |
| `--show-info FILE` | `make show-info`'s JSON, if it is not `show-info.json` in the output folder |
| `--yocto-spdx FILE` | Yocto's SPDX 3 document for the image, if it is not in `deploy/images/<machine>/` (0.7.1) |
| `--no-yocto-spdx` | Do not read Yocto's SPDX documents (0.7.1) |
| `--kernel-sources FILE` | The files the kernel was compiled from, one path per line, relative to the kernel source tree (0.7.1) |
| `--kernel-vulns DIR` | A clone of the kernel CNA's vulns repository, to read kernel CVE records from your disk (0.7.1) |

What is read, and why:

- **Yocto `license.manifest`** (always written, in
  `tmp/deploy/licenses/<image>/`): every package in the image with its recipe,
  version and licence. Packages are grouped by recipe, so a component is a
  recipe (busybox) with its packages listed (busybox, busybox-syslog);
  package groups are left out. `image_license.manifest` beside it adds the
  kernel and boot loader deployed beside the root file system.
- **Yocto `cve-check` or `vex` JSON** (`deploy/images/<machine>/<image>.json`,
  written when `INHERIT += "vex"` or `INHERIT += "cve-check"` is in
  `local.conf`): the CPE products of each recipe (`CVE_PRODUCT`, which can
  name several, such as curl's `haxx:curl` and `haxx:libcurl`; all are looked
  up) and what the recipes record: **Patched** by a patch (`fixed`, naming the
  patch), **Ignored** (`CVE_STATUS`: `not_affected` with Yocto's reason;
  `not-applicable-config` and `not-applicable-platform` map to
  `vulnerable_code_not_present`, `cpe-incorrect` to `component_not_present`;
  others such as `disputed` have no VEX justification and say why in the
  impact statement) and **Unpatched**. Without the JSON each recipe's CPE
  product is its name with any vendor, as Yocto does when `CVE_PRODUCT` is not
  set, and the scan says so.
- **Yocto's SPDX 3 document** (0.7.1; `create-spdx`, on by default:
  `deploy/images/<machine>/<image>.rootfs.spdx.json`, or the
  `.sbom-cve-check.spdx.json` that sbom-cve-check writes): for the recipes
  `license.manifest` lists, their CPEs (used when no CVE JSON names them),
  package URLs, supplier, download location and Yocto's VEX statements (they
  come before the CVE JSON's statuses), and the Rust crates they download.
  Yocto 6.0 writes SPDX 3 only; SPDX 2.2 output is not read.
- **Yocto 6.0's sbom-cve-check** (0.7.1): `bitbake-config-build enable-fragment
  core/yocto/sbom-cve-check` writes `<image>.rootfs.sbom-cve-check.yocto.json`,
  read like the cve-check JSON.
- **Buildroot `make show-info`**: each target package with its version,
  licences, `cpe-id`, `IGNORE_CVES` (stated as `not_affected`, by Buildroot),
  download location and dependencies (SPDX `dependsOn`). Host packages are
  left out. Without it, `legal-info/manifest.csv` gives packages, versions,
  licences and sources, but no CPEs, so no vulnerabilities can be looked up.
- **The processor**: Yocto's cross compiler recipe (`gcc-cross-<arch>`),
  Buildroot's `BR2_ARCH` in `.config`. A CPE criterion for another processor
  (target_hw `x64` for an aarch64 image) does not match.

Vulnerabilities are looked up as for firmware: in the NVD by CPE, with
`--cve-offline` and `--cve-data`, and no bundled database. Yocto versions such
as `6.6.52+git` are compared as `6.6.52`, as Yocto's own check does. A
recipe's patch or `CVE_STATUS`, or Buildroot's `IGNORE_CVES`, decides a match
(statements say `by Yocto` or `by Buildroot`); one Yocto reports unpatched but
the records here do not put in range is under investigation. Licence names
(`GPLv2`, `GPL-2.0+`, `GPL-2.0-with-GCC-exception`, Buildroot's `GPL-2.0+
(programs), LGPL-2.1+ (libraries)`) become SPDX expressions; names that are not
SPDX IDs become `LicenseRef-` and the SBOM keeps the original text.

`flashwarden.yaml` in the build folder (or `--settings`) works as for
firmware for `supplier`, `contact`, `product`, `version`, `variant`,
`overrides` (by component name, which is the recipe for Yocto and the package
for Buildroot: version and licence) and `vex`.
The build ID is `--build-id`, else the SHA-256 of the first root file system
image. Without `NVD_API_KEY` the NVD allows one request every 6 seconds and an
image needs one lookup per CPE product, so the first `--cve` run of a large
image can take many minutes; answers are cached for 24 hours.

### The kernel's compiled sources (0.7.1)

A kernel's known vulnerabilities are matched by version, but most of them are
in code the kernel configuration does not compile. The kernel's CVE Numbering
Authority lists, for each CVE it publishes, the files the fix changes. A
kernel CVE whose files are none of the files the kernel was compiled from is
`not_affected` (`vulnerable_code_not_present`), and the statement names the
files; one with a compiled file stays affected and names that file. Yocto's
own `scripts/contrib/improve_kernel_cve_report.py` uses the same rule.

The compiled files come from, first found:

1. `--kernel-sources FILE`, one path per line (`drivers/net/tun.c`);
2. Yocto's SPDX for the kernel recipe, with
   `SPDX_INCLUDE_COMPILED_SOURCES:pn-<kernel recipe> = "1"` in `local.conf`.
   Use the kernel recipe's own name (`linux-yocto`, `linux-imx`, ...). Yocto
   reads the list from the kernel's debug information, so the kernel needs
   `CONFIG_DEBUG_INFO`;
3. the kbuild `.cmd` files in the kernel build folder: Buildroot's
   `output/build/linux-<version>/` (scan before `make clean`), Yocto's
   kernel build folder in `tmp/work`. `rm_work` removes it, so for Yocto
   either keep the kernel's work folder (`RM_WORK_EXCLUDE += "<kernel recipe>"`)
   or use the SPDX setting.

The CVE records come from `--kernel-vulns DIR`, a clone of
`https://git.kernel.org/pub/scm/linux/security/vulns.git` (fast, offline),
else from CVE.org, one request per kernel CVE in range, cached for 24 hours.
A CVE with no file list (older CVEs not published by the kernel CNA) is left
as matched, with a warning. A header counts as compiled when a compiled file
includes it.

### Rust crates (0.7.1)

Each crates.io crate a recipe or package uses becomes a component with a
`pkg:cargo` package URL, a dependency from the recipe or package, and an OSV
(crates.io, RustSec) lookup. The crates come from Yocto's SPDX (crate://
downloads and pkg:cargo package URLs), else the `Cargo.lock` in the work
folder of a recipe built with cargo, or in Buildroot's
`output/build/<pkg>-<version>/`. A `Cargo.lock` lists every crate the build
could use, build-only ones too. Crates from git or other registries are left
out with a warning, and crates have no licence in the SBOM.

### OpenWrt (0.7.2)

OpenWrt writes its own SBOM, so `scan --openwrt` reads it as the source, as
it reads a supplier's SBOM, and adds what OpenWrt does not: the vulnerability
lookups and VEX, the kernel's compiled sources, and SPDX 3 and CycloneDX 1.6
output. With **Create CycloneDX SBOM JSON** (`CONFIG_JSON_CYCLONEDX_SBOM` in
Global build settings; OpenWrt 24.10 and later, on by default only for
OpenWrt's release builders, `BUILDBOT`) the image build writes
`bin/targets/<target>/<subtarget>/<image>.bom.cdx.json`: every package in the
image with its version, licence (`PKG_LICENSE`), CPE (`PKG_CPE_ID`) and
type, and the kernel.

```sh
# the build tree, after make (with CONFIG_JSON_CYCLONEDX_SBOM=y)
flashwarden scan --openwrt ~/openwrt --cve -o out/
# one of several images in bin/targets/<target>/<subtarget>/
flashwarden scan --openwrt ~/openwrt --openwrt-profile bananapi_bpi-r4 --cve -o out/
# an image's SBOM on its own (no build tree)
flashwarden scan --openwrt openwrt-24.10.0-mediatek-filogic-bananapi_bpi-r4.bom.cdx.json --cve -o out/
```

| Option | What it does |
| --- | --- |
| `--openwrt BUILD` | The OpenWrt build tree, a target folder (`bin/targets/<target>/<subtarget>`), or an image's `.bom.cdx.json` or `.manifest` |
| `--openwrt-profile NAME` | The image, by profile or whole name (default: the only one, else the newest, with a warning) |
| `--openwrt-sbom FILE` | OpenWrt's SBOM of the image, if it is not in the target folder |

What is read:

- **The image's SBOM**: OpenWrt's CPEs are CPE 2.2 names
  (`cpe:/a:openssl:openssl:3.0.15`) and are written as CPE 2.3; OpenWrt 24.10
  splits a licence expression into names (`GPL-2.0-or-later`, `OR`, `MIT`),
  which are joined again; names that only list licences (`GPL-2.0+ MIT`)
  become `AND`. Kernel modules (`kmod-*`) carry the kernel's version and no
  CPE: their vulnerabilities are the kernel's.
- **Without the SBOM** (the option off): the image's `.manifest` (always
  written; each installed package and its version) with `tmp/.packageinfo`
  (each package's licence, CPE and category), which is what OpenWrt's own
  script reads to write the SBOM, so the result is the same. With the
  manifest alone packages have no licences or CPEs, and only the kernel is
  looked up.
- **`tmp/.packageinfo`**, when the build tree is there: the packages'
  dependencies (SPDX `dependsOn`).
- **`profiles.json`** in the target folder: the target, OpenWrt version and
  processor (else `CONFIG_ARCH` in `.config`).
- **The kernel build folder**, `build_dir/target-*/linux-<target>_<subtarget>/linux-<version>/`:
  its kbuild `.cmd` files, for [the kernel's compiled sources](#the-kernels-compiled-sources-071)
  (`--kernel-sources` and `--kernel-vulns` work as for Yocto and Buildroot).

The package feeds' `Packages.bom.cdx.json` list every package built for a
feed, not what is in an image; they are read only when given, with a warning.
OpenWrt has no record of patched or ignored CVEs, so every match comes from
the lookups; `vex:` entries in `flashwarden.yaml` (beside the build tree, or
`--settings`) say what you know.

Not yet read: buildhistory and the files inside packages; Buildroot's
`pkg-stats` and `utils/generate-cyclonedx` (made from the same show-info).
`flashwarden check` and the GitHub Action do not build Yocto, Buildroot or
OpenWrt images.

## Products with several parts (0.7.2)

A device often runs more than one image: a router's OpenWrt image and the
firmware of an MCU beside it. Scan each part with `--cyclonedx` or `--cve`,
then merge the scans into one SBOM for the product:

```sh
flashwarden scan --openwrt ~/openwrt --cve -o out-router/
flashwarden scan --cubeide mcu/ --config Release --cve -o out-mcu/
flashwarden merge out-router/ out-mcu/ --product "Gateway X" --product-version 2.1 -o out-product/
```

| Output | Contents |
| --- | --- |
| `product.cdx.json` | CycloneDX 1.6: the product (type `device`), each part as a component holding its own components, and their dependencies |
| `product.vex.cdx.json` | Every part's vulnerabilities, each pointing into `product.cdx.json` (BOM-Links) |
| `product.openvex.json` | Every part's OpenVEX statements, with the part in `product.cdx.json` as the product |
| `summary.md` | Each part with its components and its affected and under-investigation vulnerabilities |

A part's bom-refs keep their names under the part's (`openwrt-...-bananapi-bpi-r4/linux-libopenssl3`).
`--supplier` names the product's supplier, else the parts' if they agree. A part
can also be a CycloneDX JSON file. Each part's SPDX document stays as it is,
as the record of its own build; the merge writes no SPDX.

## Firmware check

`flashwarden check` runs everything a firmware change should pass, on one
STM32CubeIDE, Make or CMake project:

1. **Build**: CubeIDE projects with `make` from the makefiles CubeIDE
   generates in `Release/` (no CubeIDE needed); Make projects with
   `make -B`; CMake build folders with `cmake --build --clean-first`. Every
   file is compiled again, so GCC's warnings and `-fstack-usage` data are
   collected.
2. **SBOM**: the same scan as `flashwarden scan`, into `sbom/`.
3. **SPDX check** of the SBOM against the official SPDX 3.0.1 JSON schema,
   bundled in Flashwarden, and its references (offline). Where the Python
   package spdx-python-model is installed, it checks the SBOM too.
4. **Licences** of third-party components in the image against your deny and
   review lists.
5. **Code checks on the files the build compiled**, by default only your own
   (vendor code such as HAL, CMSIS and FreeRTOS is left out):
   cppcheck (optionally its MISRA C:2012 addon), clang-tidy, a cognitive
   complexity limit per function and the largest stack frames.

```fish
cd ~/firmware/f3-app                              # the folder with .cproject
flashwarden check --cubeide . --config Release    # build and check
flashwarden check --cubeide . --no-build          # check what CubeIDE just built

cd ~/firmware/f4-make                             # the folder with the Makefile
flashwarden check --make .                        # make -B, then check

cd ~/firmware/f4-cmake                            # the folder with CMakeLists.txt
flashwarden check --cmake build --source .        # configures build/ if it is new
flashwarden check --cmake build --no-build        # check what is built in build/
```

For **Make**, the compile commands come from a dry run (`make -n -B`; nothing
is built twice) and are written to `compile_commands.json` in the output;
`--compile-commands FILE` uses a Bear file instead, and `--target` names the
make goal. For **CMake**, `--source` configures a new build folder with
`-DCMAKE_EXPORT_COMPILE_COMMANDS=ON` and the policy's `build.cmake_args`
(such as `-DCMAKE_TOOLCHAIN_FILE=cmake/arm-none-eabi.cmake`); an existing
folder is reconfigured only to turn the compile commands on, if they are off.
The policy, `flashwarden.yaml` and `.clang-tidy` are read from the source
folder. `--map` and `--elf` are passed to the scan, and so are `--repo
NAME=URL|DIR`, `--repo-ref NAME=REF`, `--supplier-sbom FILE` and
`--no-supplier-sboms`, which work as in `flashwarden scan`.

It writes `flashwarden-check/` (`-o` changes it): `report.md`, `report.json`,
`findings.sarif` (for GitHub code scanning or an IDE), `build.log`,
`compile_commands.json` and `sbom/`. Exit codes: `0` passed, `4` failed (the
reasons are at the top of `report.md`), `1` error.

Tools: `make` (and `cmake` for CMake projects) and `arm-none-eabi-gcc` (with newlib) to build; `cppcheck`,
`clang-tidy` for the checks. A missing check tool is
skipped with a note; `--require-tools` fails instead (CI does this). On Arch:
`sudo pacman -S make arm-none-eabi-gcc arm-none-eabi-newlib cppcheck clang`.

**What fails** is set in `flashwarden-check.yaml` in the project folder (next
to `.cproject`, the Makefile or `CMakeLists.txt`); every
key is in [`flashwarden-check.example.yaml`](flashwarden-check.example.yaml).
By default a failed build, an incomplete SBOM, an SBOM that fails the SPDX 3.0.1 check,
a denied licence and new cppcheck errors fail the check; everything else is
reported. **Existing findings** need not block you: run once with
`--write-baseline flashwarden-baseline.json`, commit the file and set
`baseline: flashwarden-baseline.json`; from then on only new findings count
(matched by tool, rule, file and message, not line numbers).

**MISRA**: `cppcheck: {misra: true}` runs cppcheck's MISRA C:2012 addon. The
rule texts are MISRA's copyright, so findings show only rule numbers unless
you point `misra_rules` at a rule texts file you have a licence for. This is a
helper, not a compliance claim.

**GCC from CubeIDE vs CI**: CubeIDE adds `-fcyclomatic-complexity`, which only
ST's GCC knows; the check drops it for other compilers. Use the same GCC
release in CI as in CubeIDE: `arm-none-eabi-gcc --version` in CubeIDE's
toolchain folder, or the toolchain entry in `.cproject`, shows which.

### Commit the generated makefiles

CI builds from the makefiles CubeIDE generates, so they go into git. Build the
Release configuration in CubeIDE once, then add the lines in
[`examples/firmware-repo/gitignore-cubeide`](examples/firmware-repo/gitignore-cubeide)
to your `.gitignore` (they keep `Release/makefile`, `objects.list` and the
`.mk` files and ignore the build outputs) and commit them. Build again in
CubeIDE and commit whenever you change build settings or add source folders.

The makefiles hold absolute paths from your machine, such as the linker
script in your workspace. The check maps them to the checkout by itself when
the file is found under the project (the note in `report.md` says what it
mapped); otherwise give `--path-map /home/you/STM32CubeIDE/workspace/f3=.`.
The makefiles are put back as they were after the run.

### In GitHub Actions

This repository is also a GitHub Action. Copy
[`examples/firmware-repo/.github/workflows/firmware-check.yml`](examples/firmware-repo/.github/workflows/firmware-check.yml)
into your firmware repository and pin it to a release commit. The action
installs the Arm toolchain (`arm-toolchain`, default `14.3.Rel1`, through
carlosperate/arm-none-eabi-gcc-action, or `apt` for Ubuntu's GCC 13), make,
cppcheck, clang-tidy and Flashwarden (`install`: by default the static binary
of the action's version from its GitHub release, checked against the
release's `SHA256SUMS`; built with cargo from the action's checkout when
there is no release for it, or always with `install: source`), runs the check, puts `report.md` in the
job summary, adds findings as annotations on the changed lines and uploads the
reports and the SBOM as the `flashwarden-check` artifact. `evidence.json` is
left out of the artifact (it lists your files and hashes) unless
`upload-evidence: "true"`. With `sarif: "true"` findings also go to code
scanning. Inputs: `build-system` (`cubeide`, `make` or `cmake`), `project`
(the project folder, or the CMake build folder), `source` (CMake: the folder
with `CMakeLists.txt`), `target`, `config`, `policy`, `path-map`, `baseline`,
`repo` and `repo-ref` (`NAME=URL` and `NAME=REF` lines, as `--repo` and
`--repo-ref`), `supplier-sbom` (SBOM files, one per line), `cyclonedx`
(`"true"`: also write `firmware.cdx.json`), `cve` (`"true"`: look up known
vulnerabilities and write VEX; put an NVD API key in the job's `NVD_API_KEY`
environment variable from a secret to make it faster), `cve-data` (data files,
one per line),
`build-id`, `arm-toolchain`, `output`, `artifact-name`, `upload-evidence`,
`sarif`, `fail`, `install`; `python-version` is still accepted but no longer
used. Outputs: `result`, `exit-code`, `sbom`, `report`, and `cyclonedx` and
`vex` (paths, empty when not written). For
CMake it also installs `cmake` and Ninja. A Make or CMake project needs no
generated files in git: the workflow builds it from its own Makefile or
`CMakeLists.txt`:

```yaml
      - uses: RajasJoshi/flashwarden@FLASHWARDEN_COMMIT_SHA
        with:
          build-system: cmake
          project: build             # the build folder the check configures
          source: .                  # the folder with CMakeLists.txt
```

### Git and SHA-256 repositories

The SBOM records the commit from `git rev-parse HEAD` in full, so SHA-1 (40
characters) and SHA-256 repositories (`git init --object-format=sha256`, 64
characters) both work; the version comes from `git describe --tags --always`.
In CI, check out with `fetch-depth: 0` so tags are there.

### From a program

For scripts, or a GUI later, the `flashwarden` library crate runs the same
code and returns JSON (`serde_json::Value`); its `*_json` functions take the
options as JSON too, so a Tauri or other front end can pass them through:

```rust
use flashwarden::api;
let report = api::check_json(r#"{"project": "path/to/project", "output": "check-out"}"#);
let report = api::check_json(r#"{"kind": "cmake", "project": "build", "source": ".", "output": "check-out"}"#);
let sbom = api::scan_json(r#"{"cubeide": "path/to/project", "config": "Release", "output": "out"}"#);
let sbom = api::scan_json(r#"{"cmake": "path/to/build", "output": "out"}"#);   // or "make": "path/to/project"
let problems = api::validate(std::path::Path::new("out/firmware.spdx.json"));
```

`check` returns what `report.json` holds and `scan` returns
`{"code": 0|2|3, "results": [scan.json, ...]}`; an error comes back as
`{"error": "..."}`. The option names are the command line's long options
with `_` for `-` (`compile_commands`, `no_defaults`, `path_map` as a list).
`api::scan()` and `api::check()` take the same options as Rust structs
(`commands::ScanOptions`, `check::CheckOptions`). Add the crate with
`flashwarden = { git = "https://github.com/RajasJoshi/flashwarden", tag = "v0.7.2" }`.

`flashwarden validate FILE...` checks any SPDX 3.0.1 JSON-LD file the same
way the check does (exit code 1 if one fails).

`flashwarden scan` now also writes `scan.json` (format `flashwarden-scan/1`):
the components with versions, licences and where each came from.

## Your defaults and your library list

Most projects need no `flashwarden.yaml`. Details that are the same in every
project live in your config folder, `~/.config/flashwarden/` (or
`$XDG_CONFIG_HOME/flashwarden/`), and every scan uses them.

**`defaults.yaml`**: see `defaults.example.yaml`.

```yaml
supplier: Example Drives GmbH
contact: firmware@example.com
license: LicenseRef-Proprietary        # licence of your own code
copyright_holders: [Example Drives]    # names that mean "ours"
# libraries: [~/team-sbom/libraries]   # library lists to use; default: ./libraries
```

A project's `flashwarden.yaml` overrides `supplier`, `contact` and `license`, and
`--supplier`, `--contact` and `--license` override both. `copyright_holders`
from both files count. `summary.md` says where each value came from.

**Library list**: libraries you copy into projects, described once. Each file
in `~/.config/flashwarden/libraries/` describes one library (see
`library.example.yaml`); a file can also hold several under `libraries:`. A
scan recognises a library in any project:

- by **folder name**: a folder, anywhere in the project, whose name is in its
  `folders` (default: its name). Case does not matter. Inside a folder that
  holds several, the nearest one counts.
- by **file hashes**: at least two of its compiled files (one, for a one-file
  library) have a recorded SHA-256, and they make up at least half the compiled
  files under their folder. This finds a copy whose folder was renamed or whose
  files were moved.

The component then takes the list's name, version, supplier, licence, PURL,
CPE, `source` and `copied_on`, with evidence level `declared`. A folder found
by name whose files match none of the recorded hashes is a warning. A library
the project's own `vendored` entries name (by name or by path) is left to
them: the project wins. `summary.md` lists which libraries were found, where,
how, whether they were used, and whether the folder changed since it was
recorded.

**Modified copies.** A compiled file whose path the library list records but
whose content is none of the recorded ones makes the component a modified
copy: `summary.md` lists it under "Modified copies" with the changed files,
`scan.json` gives the component a `modified` object (`against`, `files`,
`compared`), `evidence.json` marks those files `"modified": true`, and the SBOM
says so in the package's source information and an annotation. The same goes
for files changed from the upstream commit a copy matches (see below). Compiled
files the list does not record at all are counted in a note instead: run
`flashwarden library` again to add them.

**Changed since recorded.** Each scan also compares the library's whole
folder, compiled or not, with the list. A recorded file with other content is
always reported. For a library recorded with `--folder`, the list also keeps a
digest of the whole folder (`folder_sha256`), so files added to or missing
from the folder are reported too, and a folder identical to a recorded copy
shows as `unchanged`. A change is a warning that names the files; record the
folder again if the change is meant to stay. (A library recorded with
`--evidence` lists only compiled files, so files added there are not news.)

To record a library's hashes, from its folder in a project or from a scan:

```fish
flashwarden library c_lib --folder ~/work/Application/Middlewares/Third_Party/c_lib \
    --source https://git.example.com/c_lib --copied-on 2021-03 --license LicenseRef-Proprietary
flashwarden library ntc_lib --evidence out/evidence.json   # the files of component ntc_lib
```

This writes `~/.config/flashwarden/libraries/c_lib.yaml` (`-o` for another file).
Running it again on another project's copy adds that copy's hashes and keeps
the details; `--replace` starts the hashes over. With `--evidence`, only files
the build compiled are recorded and the folder name defaults to the library's
name; add `--folder-name ctr_lib` for others.

**Binary-only libraries.** A vendor library that comes as a `.a` file (or an
object file) with no source is recorded by its file name and SHA-256:

```fish
flashwarden library vendor_dsp --archive ~/vendor/lib/libvendor_dsp.a \
    --version 4.1 --supplier "Vendor Inc" --license LicenseRef-Vendor-EULA
```

The library file then has `archives:` (file name: SHA-256) and no folder
names. When the linker uses a library or object file with that SHA-256, the
scan names it from your list, with its version, supplier, licence and
identifiers (evidence `declared`). A file of the same name with another
SHA-256 is a warning (another build of it), and is not named.

A team can keep a shared library folder in git and point to it with
`libraries:` in `defaults.yaml` or `--libraries PATH`. Two libraries of the same
name in the lists in use are an error.

### Matching a copy with its upstream repository

When you know (or suspect) which git repository a library was copied from,
name it and Flashwarden places the copy in that repository's history, the same
way it compares FreeModbus and libopencm3 with their bundled fingerprints, but
for any repository and only when you ask. Nothing is downloaded otherwise and
no database is kept: a URL is cloned (bare) into
`~/.cache/flashwarden/repos/` (`$XDG_CACHE_HOME/flashwarden/repos/`) and
fetched again on later runs; a local clone is read as it is.

```fish
flashwarden library c_lib --folder ~/work/Application/third_party/c_lib \
    --repo https://git.example.com/firmware/c_lib.git
flashwarden library freemodbus --folder Middlewares/freemodbus \
    --repo https://github.com/cwalter-at/freemodbus --ref master
flashwarden scan --cubeide Application/ --config Release \
    --repo FreeModbus=https://github.com/cwalter-at/freemodbus -o out/
```

With `flashwarden library ... --repo`, a confident match (at least 3 files and
80% of those that exist upstream, current at the same commit) is recorded in
the library file: `commit` (the first upstream commit at which the copy's
files were all current), `repo`, and, where they are not set yet, `version`
(the release tag in range, without a leading `v`), `source`, `license` (from
the repository's LICENSE or COPYING file at that commit) and, for GitHub
repositories, `purl` (`pkg:github/OWNER/REPO@TAG`, or `@COMMIT` with no
release). Files of the copy that differ from that commit go under `modified`,
so every later scan reports the copy as modified. Without a confident match,
the comparison is printed and nothing is recorded from it. `--ref` reads
another branch or tag; by default the repository's `HEAD` and its main line.

With `flashwarden scan --repo NAME=URL`, the component named `NAME` (case does
not matter; the name in `summary.md`, or a library key such as `freemodbus`)
is compared with that repository instead of any bundled fingerprints. A
confident match gives the version as above (evidence level `inferred`), the
upstream commit (`upstream_commit` in `scan.json`), a download address and, if
the component states no licence, the repository's. A component whose version
is already known keeps it; the comparison then only adds the commit and marks
changed files. A `--repo` name that matches no copied library is a warning.

Private repositories work as `git` itself works for you (SSH keys, a
credential helper). An address with a user name or password in it is recorded
without them.

## Settings file

See `flashwarden.example.yaml`. Everything in `defaults.yaml` can be set here for
one project, as can `license`, the licence of your own code. Besides your own components, overrides and extra
images, it can hold:

- **`vendored`**: third-party trees by path, with name, version, supplier,
  licence, PURL and CPE. A file under a listed path belongs to that component,
  even under a broader first-party path. A library recognised deeper inside it
  (Mbed TLS bundled in a vendor SDK, say) is still reported on its own. Where
  you leave the version out, it is read from the tree's files or git, then
  inferred from upstream fingerprints (see below). A path that does not exist,
  or that no compiled file falls under, is a warning.

  For a library copied in with no version, give `source` (the upstream address
  or where you got it) and `copied_on` (`"2021"`, `"2021-03"` or `"2021-03-04"`,
  in quotes) instead. The SBOM records where it came from, and the component is
  listed under "Check by hand for known vulnerabilities", since no CVE database
  can be matched to it without a version. `--strict` accepts such a component.
- **`opaque`**: binaries the build cannot show, such as a radio stack or a
  bootloader flashed on its own: name, version, supplier, SHA-256 (or `file`,
  hashed for you), `source` (text or URL), licence, `support_end` and `shipped`
  (`in-image` or `separately`). With `file`, the declared SHA-256 is checked
  against it; a mismatch counts as missing evidence. When `file` is a library
  the linker used, the entry describes that library instead of adding a second
  one. An entry with only `sha256` describes the linked library or object file
  with that SHA-256, wherever it sits (handy in CI, where paths differ).
- **`out_of_scope`**: folders whose compiled files are not part of the product,
  such as unit tests or host tools built with the firmware, each a path
  (relative to the file) or `{path: Tests/, reason: unit tests}`. Their
  compiled files that are not in the image are left out of the SBOM, of
  `evidence.json` and, with the default `scope: first-party`, of `check`'s
  code checks; `summary.md` lists the folders
  under "Left out of scope" and the SBOM notes them. Files of such a folder
  that are in the image stay in the SBOM, with a warning, since leaving them
  out would make the SBOM wrong. A folder with no compiled file is a warning.
- **`supplier_sboms`**: supplier SBOM files, relative to the file (see
  [Supplier SBOMs](#supplier-sboms)).
- **`variant`**: the product variant.
- **`copyright_holders`**: names in copyright lines that mean the code is yours
  (your company, your own name). A folder of your code whose copyright lines name
  anyone else is a warning.

## Evidence levels

Every component carries one, in the SBOM, `summary.md` and `evidence.json`:

| Level | Meaning |
| --- | --- |
| `observed` | Name and version read by the tool: the library's own files, build metadata, git, the ELF, or the CubeMX `.ioc` |
| `declared` | Name or version taken from `flashwarden.yaml` or your library list |
| `supplier` | Version is the one the supplier's own SBOM states for it (ST's `sbom_cdx.json`), not read from its files |
| `package` | Version is that of the firmware package or generator the `.ioc` names (STM32Cube FW package, STM32CubeMX), or read from the package's own copy of the driver (`version_from: package-files`), not from the component's own files |
| `inferred` | Version worked out by comparing the files with upstream history; confirm it and set it in `flashwarden.yaml` |
| `partial` | Version unknown, or named only from its folder or file name |
| `none` | Unclassified files |

`--strict` fails on `partial` and `none`, and on missing evidence. Before
0.3.4, versions from the `.ioc` were reported as `observed`; they are now
`package`.

## How the new fields appear in SPDX 3.0.1

| Field | SPDX |
| --- | --- |
| Opaque SHA-256 | `verifiedUsing` Hash on the package |
| Opaque source | `software_downloadLocation` if it is a URL, else `software_sourceInfo` |
| Opaque licence, vendored licence | `hasDeclaredLicense` relationship |
| Support end date | `validUntilTime` (end of that day, UTC), plus an annotation `end of support: DATE`. SPDX has no field for end of support; `validUntilTime` means "when its use must be reassessed", the closest fit |
| Shipped separately | `hasPrerequisite` from the firmware, instead of `contains` |
| Where a copy came from (`source`, `copied_on`) | `software_downloadLocation` if `source` is a URL, else `software_sourceInfo`; `software_sourceInfo` also says "copied on DATE"; plus an annotation `origin: …` |
| CVE check by hand | Annotation `CVE check: by hand. …` on a third-party component with no version, saying why and what to look at. An inferred version gets `CVE check: automatic, against an inferred version; confirm the version first` |
| Evidence level | Annotation `evidence level: LEVEL; name from: …; version from: …`. SPDX has no field for this |
| Build ID | `build_buildId` on the `build_Build` element, whose `hasOutput` files carry the image hashes; also an annotation on the firmware with the ELF's SHA-256 |
| Variant | Build parameter `variant`, an annotation `variant: NAME` on the firmware, and the document name. SPDX has no variant field |

## Licences

A component's declared licence is built from the files that reach the image:

- a source file counts when the linker map shows bytes of it in the image;
- a header counts when a source file that reaches the image includes it;
- without a linker map, every file counts, since nothing is known to be left out;
- if nothing of a component is in the image, all its files count.

Licences are read from SPDX lines and from licence texts (LGPL and GPL with
their version and "or later", BSD 2-, 3- and 4-clause, MIT, Apache-2.0, Zlib).
When a component's files state none, the known licence of that package is
recorded as the concluded licence: Apache-2.0 for CMSIS Core, Device, DSP and
the CMSIS-RTOS wrapper, LGPL-3.0-or-later for libopencm3, BSD-3-Clause for
FreeModbus, GPL-3.0-or-later for GCC, and GPL-3.0-or-later with the GCC runtime
exception for libgcc and libstdc++. newlib has several BSD-style licences and
gets a note instead. The "Licence from" column in `summary.md`, the annotation
`licence from: …` in the SBOM and `license_from` in `evidence.json` say which:
`flashwarden.yaml`, `files`, `LICENSE file`, `known package` or `not stated`.
Copyright lines go into `software_copyrightText` for third-party components.

A licence found only in files left out of the image is not in the declared
licence. It is listed as a warning in `summary.md`, with up to three file names,
and as an annotation in the SBOM without file names.

## Configuration templates

Some libraries ship a configuration header that you copy into your own code and
edit: `FreeRTOSConfig.h`, `lwipopts.h`, `ffconf.h`, `tusb_config.h`,
`mbedtls_config.h` and `lv_conf.h`. When such a file still carries the
library's header (Amazon's for FreeRTOS, for example), it is classed
"FreeRTOS configuration template, holds your settings". It stays in your
component, but its licence and copyright lines are the library's: they do not
set your code's licence and do not trigger the "someone else's copyright"
warning. `summary.md` lists these files under the folder table. A file of that
name that you wrote yourself, without the library's header, is plain code of
yours.

If your own files state no licence, `summary.md` says so and suggests setting
one with an override (`LicenseRef-Proprietary` for closed code, for example).

## Versions inferred from upstream history

libopencm3 and FreeModbus carry no version in their files. When one of them is
found with no version, its files are compared with fingerprints of the upstream
git history, bundled with Flashwarden, so this works offline:

- FreeModbus from https://github.com/cwalter-at/freemodbus (its history starts
  at the 1.6.0 import; release 1.6.0);
- libopencm3 from https://github.com/libopencm3/libopencm3 (one release tag,
  v0.8.0; later code is placed by commit).

Each file is compared twice: as text (line endings and trailing spaces
ignored) and as code (comments, `#include` lines and all spaces ignored, so
moved include paths and reformatting still match). The tool finds the stretch
of upstream history that the most files match. When at least 3 files and 80% of
the comparable ones match there, and a release falls in that stretch, that
release becomes the version, with evidence level `inferred`, a warning to
confirm it, and the PURL set to that tag. When the copy matches only commits
after the last release, the commit range is given instead and the version
stays unknown. With no confident match, the component goes to "Check by hand".
Files that differ from that upstream state are counted in a note, as likely
local changes.

To add a library, or to refresh the bundled data, clone the official
repositories and build your own file:

```sh
git clone --bare https://github.com/libopencm3/libopencm3 libopencm3.git
flashwarden fingerprints --repo libopencm3=libopencm3.git \
    --url libopencm3=https://github.com/libopencm3/libopencm3 -o mine.json.gz
flashwarden scan --cubeide . --fingerprints mine.json.gz -o out/
```

The key (`libopencm3`) is the library's key in the SBOM, or the component's
name. `--no-fingerprints` turns the comparison off. To compare a copy with a
repository just once, without a fingerprint file, use `--repo` (see
[Matching a copy with its upstream repository](#matching-a-copy-with-its-upstream-repository)).

## Check by hand

`summary.md` has a section "Check by hand for known vulnerabilities" listing
every third-party component with no version, with what is known: where it was
copied from and when, the upstream commits its files match, or that nothing is
recorded. `evidence.json` has `cve_check` (`automatic`, `by hand`, or none for
your own code) and `origin` for each component.

## STM32 versions from the .ioc

Projects that use only LL drivers have no HAL version macro. When the HAL/LL
driver or CMSIS Device files give no version, the version of the firmware
package in the `.ioc` (`ProjectManager.FirmwarePackage`, such as
`STM32Cube FW_F3 V1.11.5`) is used, with the PURL
`pkg:github/STMicroelectronics/STM32CubeF3@v1.11.5`. This is the package's
version, not the driver's own number. `version from: ioc` in the SBOM,
`version_from: ioc` in `evidence.json` and the evidence level `package` say so.
A version read from the files always wins, and a package of another family is
ignored.

The CMSIS-RTOS2 (and CMSIS-RTOS) wrapper for FreeRTOS ships in the same
package, inside FreeRTOS's folder, and its files carry no version. When it sits
there (FreeRTOS's `tasks.c` or `include/task.h` beside its folder), it takes the
package version the same way, with the PURL
`pkg:github/STMicroelectronics/STM32CubeF3@v1.12.0` and a `descendantOf`
relationship to CMSIS-FreeRTOS. Arm's own version of the files is still not
known; a note says so, and whether the `.ioc` enables FreeRTOS. A wrapper
elsewhere keeps no version.

## Supplier SBOMs

ST puts a CycloneDX SBOM, `sbom_cdx.json`, at the root of each STM32Cube
firmware package (STM32CubeF3, F4, C0, H5, U5, WBA, N6 and others, as published
on GitHub and in the package download). It lists the versions of the drivers
in the package, such as `STM32F3xx_HAL_Driver 1.5.9` and `STM32F3xx CMSIS
2.3.9`, which an LL-only project's files do not state. ST publishes no SPDX
SBOM; Flashwarden reads CycloneDX JSON (1.4 to 1.6) from any supplier.

Where Flashwarden finds it:

1. `--supplier-sbom FILE` (repeatable), on `scan` and `check`.
2. `supplier_sboms:` in `flashwarden.yaml`.
3. On its own: when the `.ioc` names `STM32Cube FW_F3 V1.12.0`, the package
   folder `STM32Cube_FW_F3_V1.12.0` in your STM32Cube repository (the folder
   STM32CubeIDE and STM32CubeMX download packages into:
   `$STM32CUBE_REPOSITORY`, else `~/STM32Cube/Repository`). Without it, the scan
   prints a note saying where to get the file.

`--no-supplier-sboms` turns all three off.

How it is used. A supplier SBOM is the supplier's claim, not evidence of what
you compiled, so:

- An SBOM for another package than the `.ioc` names (another family or
  version) is not used, with a warning.
- A version read from a component's own files always wins. If the SBOM
  disagrees with one, it is not used to set any version in that scan, with a
  warning that it may be out of date. (ST's SBOM in STM32CubeF3 1.12.0 says
  HAL 1.5.8 and CMSIS Device 2.3.8, while the package ships 1.5.9 and 2.3.9.)
- The STM32 HAL/LL driver and CMSIS Device take the SBOM's version when their
  files state none, instead of the package version from the `.ioc` (evidence
  `supplier`, `version_from: supplier-sbom`), with the PURL of ST's own
  repository for the driver (`pkg:github/STMicroelectronics/stm32f3xx-hal-driver@v1.5.9`).
- When the STM32Cube package folder itself is on your machine, the version
  macros in its own copy of the driver (`stm32f3xx_hal.c`, `stm32f3xx.h`) are
  read and preferred, as long as every file of your copy that the package has
  is identical to the package's (`version_from: package-files`, evidence
  `package`). This also works when the package has no SBOM.
- Other components the SBOM names (FreeRTOS, FatFs, lwIP, Mbed TLS, ThreadX,
  MCUboot) are compared with: a matching version adds the SBOM's PURL and CPE
  where the component has none; their versions are never set from it. CMSIS_5
  is noted only, since its pack version is not the CMSIS-Core version.
- A component with no licence takes the SBOM's (ST's licence agreements as
  `LicenseRef-ST-SLA0044` and so on).

`summary.md` names each supplier SBOM and what it was used for, `scan.json`
has `supplier_sboms` and a component's `supplier_sbom` entry, and the SBOM
notes the file's name and SHA-256.

## Binary-only components

Prebuilt libraries and object files the linker used, and binaries declared
under `opaque`, have no source in the build. `summary.md` lists them under
"Binary-only components" with file, SHA-256, version and where they are
declared (`flashwarden.yaml`, your library list, or not declared); `scan.json`
marks them `binary_only` with `sha256` and `declared_by`, and the SBOM notes
that a vulnerability check can match only their declared version and
identifiers, not what of them is linked. Toolchain libraries (libgcc, newlib,
libstdc++) are named and versioned from the toolchain instead.

## Known vulnerabilities and VEX

```sh
flashwarden scan --cubeide . --config Release --cyclonedx -o out/   # CycloneDX 1.6 too
flashwarden scan --cubeide . --config Release --cve -o out/         # look up CVEs, write VEX
flashwarden scan --cubeide . --config Release --cve-offline -o out/ # from the cache only
flashwarden check --cubeide . --cve                                  # the same in a check
```

`--cyclonedx` writes `firmware.cdx.json` beside the SPDX document: a
CycloneDX 1.6 BOM with each component's PURL, CPE, hashes, licence, supplier,
dependencies, upstream (pedigree) and Flashwarden's own markings as
properties (`flashwarden:cve_check` `automatic` or `by hand`,
`flashwarden:binary_only`, `flashwarden:evidence`, bytes linked, origin). The
same build gives the same document. `flashwarden validate` checks CycloneDX
1.6 files against the official schema (bundled) as well as SPDX files.

`--cve` (implies `--cyclonedx`) looks up known vulnerabilities for every
third-party and toolchain component:

- **NVD**, by the component's CPE: one query per vendor and product (all its
  CVEs), with the version ranges compared here. For FreeRTOS that is
  `amazon:freertos`; for the toolchain, `gnu:gcc` (the compiler) and
  `newlib_project:newlib` (newlib's C and maths libraries). Without an API key the NVD allows 5 requests in 30
  seconds, so Flashwarden waits 6 seconds between them; with a key in
  `NVD_API_KEY` (free, from https://nvd.nist.gov/developers/request-an-api-key)
  it waits less. The key is passed to curl on standard input, not on its
  command line.
- **OSV**, by the component's GitHub repository and release tag (from its
  PURL), or by the upstream commit a copy matched with `--repo`. OSV has few
  records for embedded C libraries; the NVD has most of them.

There is no bundled vulnerability database. Answers are cached in
`$XDG_CACHE_HOME/flashwarden/vulnerabilities` (else
`~/.cache/flashwarden/vulnerabilities`) and asked again after 24 hours; when a
source cannot be reached the cache is used, with a note. `--cve-offline` uses
only the cache and `--cve-data`, never the network. `--cve-data FILE` takes
data you downloaded yourself, for machines with no internet: NVD API 2.0
answers or 2.0 data feeds, OSV records (one, a list, or `{"vulns": [...]}`),
or a folder of OSV files, such as one of OSV's ecosystem archives unpacked.
Online lookups use `curl`. `FLASHWARDEN_NVD_URL` and `FLASHWARDEN_OSV_URL`
point them at a mirror.

Each vulnerability matched to a component becomes a VEX statement: affected,
not affected (with a justification), under investigation ("to check" in
`summary.md`) or fixed. Flashwarden decides what the build evidence can show:

- For some known vulnerabilities in embedded libraries,
  `crates/flashwarden/data/vex-hints.json` names the source files the
  vulnerable code is in. If one of them is linked into the image, the
  vulnerability is **affected**; if they are compiled but not linked, or not
  part of the build, it is **not affected** (`vulnerable_code_not_present`).
  For FreeRTOS 10.0.1 that makes CVE-2021-31571 (`queue.c`) and CVE-2021-32020
  (`heap_4.c`) affected and CVE-2021-31572 (`stream_buffer.c`, not linked) not
  affected, and the 2018 FreeRTOS+TCP vulnerabilities not affected when
  FreeRTOS+TCP is not in the build.
- Some FreeRTOS vulnerabilities only affect ports that use the MPU (memory
  protection unit), such as CVE-2024-28115, CVE-2026-77234 and CVE-2026-77237.
  `vex-hints.json` marks them with `mpu`; a FreeRTOS record the hints do not
  list counts too when its description says only MPU ports are affected. The
  linker map says which port is in the image: a port without the MPU (such as
  `portable/GCC/ARM_CM4F`) with no MPU wrapper code linked makes them **not
  affected**; an MPU port (`*_MPU`) or linked MPU wrappers make them
  **affected**; an ARMv8-M port (`ARM_CM23`, `ARM_CM33` ...) goes by
  `configENABLE_MPU` in `FreeRTOSConfig.h`, and is **under investigation** when
  it is not set. A record that also needs a setting (CVE-2026-77237 needs
  `configUSE_QUEUE_SETS` 1) is not affected when `FreeRTOSConfig.h` turns it
  off or leaves it at FreeRTOS's default. With no linker map they are under
  investigation.
- A component that is compiled but none of it linked: not affected.
- GCC is the compiler, not code in the image: a GCC record in range is **under
  investigation**, to check whether it changes the code generated for your
  target. libgcc and libstdc++ come with GCC and are not looked up again. A
  CPE criterion for another processor (such as `arm64`) does not match, and a
  record whose range is a date rather than a version is under investigation.
- Binary-only components (prebuilt libraries, `opaque` entries) and
  components with no version: **under investigation**, never clean. A
  component with no version gets every known vulnerability of its product to
  check.
- Otherwise: **affected**, since its version is in the affected range, with
  the version that fixes it when the record says.

Your verdicts go in `flashwarden.yaml` and override Flashwarden's, with a
reason that goes into every VEX file:

```yaml
vex:
  - id: CVE-2021-31571
    component: FreeRTOS-Kernel   # optional: default every component it matches
    status: not_affected         # affected, not_affected, under_investigation, fixed
    justification: vulnerable_code_cannot_be_controlled_by_adversary
    reason: every queue is created at start-up with constant sizes
  - id: CVE-2021-32020
    status: fixed
    reason: the 10.4.3 bounds checks are back-ported into our heap_4.c
```

`justification` (only with `not_affected`) is one of OpenVEX's
`component_not_present`, `vulnerable_code_not_present`,
`vulnerable_code_not_in_execute_path`,
`vulnerable_code_cannot_be_controlled_by_adversary`,
`inline_mitigations_already_exist`, or a CycloneDX one (`code_not_present`,
`code_not_reachable`, `requires_configuration`, ...), which is mapped. An
entry with a `component` that no source lists is stated anyway, for example a
vulnerability you found yourself.

The statements are written three ways: `summary.md` ("Known vulnerabilities",
with what was looked up and how), `scan.json` (`vulnerabilities`), and the
VEX files `firmware.vex.cdx.json` (CycloneDX 1.6; its components carry the
bom-refs of `firmware.cdx.json`) and `firmware.openvex.json` (OpenVEX 0.2.0).
Components that could not be looked up are listed as such, not as clean.

`flashwarden check --cve` (or `vulnerabilities: check: true` in
`flashwarden-check.yaml`) adds a `vulnerabilities` step and a section in
`report.md`; each affected vulnerability is an error finding and each one to
check a warning, in `report.json` and `findings.sarif`. The check fails on them
only when the policy says so: `fail_on: vulnerabilities: affected` (or
`under_investigation`, for affected and to check).

### Dependency-Track

Upload the BOM, then the VEX, to a project (`DT_URL`, `DT_API_KEY` and
`PROJECT_UUID` are yours; the API key needs the BOM_UPLOAD and
VULNERABILITY_ANALYSIS permissions). This is optional; Flashwarden itself
uploads nothing:

```sh
curl -fsS -X POST "$DT_URL/api/v1/bom" -H "X-Api-Key: $DT_API_KEY" \
  -F "project=$PROJECT_UUID" -F "bom=@out/firmware.cdx.json"
# after Dependency-Track has processed the BOM:
curl -fsS -X POST "$DT_URL/api/v1/vex" -H "X-Api-Key: $DT_API_KEY" \
  -F "project=$PROJECT_UUID" -F "vex=@out/firmware.vex.cdx.json"
```

Dependency-Track matches vulnerabilities itself, from the CPEs and PURLs in the
BOM; the VEX upload sets its analysis of those it also finds.

## What is detected

By folder and marker files: STM32 HAL/LL, CMSIS Core and Device, OpenBLT,
MCUboot and ST's fork, FreeRTOS-Kernel, the CMSIS-RTOS2 wrapper for FreeRTOS,
ThreadX, TinyUSB, FatFs, uIP, lwIP, Mbed TLS, FreeModbus, libopencm3, ST USB
libraries, Zephyr and its modules (with the CPE and PURL they declare), and
folders under `third_party/`.

By what the files say, wherever they sit (even inside your own folders):
libopencm3, FreeModbus, lwIP, Mbed TLS, TinyUSB, FatFs, SEGGER RTT and
SystemView, CMSIS-DSP, nanopb, cJSON, littlefs and mpaland printf. A library
that fills a folder takes the folder; one mixed in with other files is taken
file by file, with a warning to declare its folder under `vendored`. ST's
generated files without USER CODE sections (startup, system, syscalls, sysmem)
become "STM32CubeMX generated files", with the CubeMX version from the `.ioc`.

From the link: GCC as a build tool, libgcc, newlib (libc, libm, libnosys,
rdimon), libstdc++, CMSIS-DSP prebuilt libraries, other prebuilt libraries,
toolchain startup objects, and object files linked with no source (each its own
component, with a warning to declare it under `opaque`).

`summary.md` lists your own code by folder, with files, bytes linked, licences
and copyright lines, so a library copied into your tree stands out. A folder of
your code is a warning when it carries a GPL licence or someone else's copyright
lines, or sits under `Drivers/`, `Middlewares/` or `third_party/` without being a
library Flashwarden knows.

## Limits

- Recognising a library by its files needs its licence header or name in the
  first part of the file. A library with no header, renamed throughout, is
  still counted as your code; the "Your code by folder" table is there to catch
  it.
- libopencm3, FreeModbus and the CMSIS-RTOS wrapper carry no version in their
  files. libopencm3 and FreeModbus versions are inferred from upstream history
  when the files match well enough; the CMSIS-RTOS wrapper takes the STM32Cube
  package version from the `.ioc` (see above). Otherwise the version stays
  unknown unless you set it in `flashwarden.yaml` or your library list.
- The library list trusts what you wrote in it. Recognition by folder name alone
  takes any folder of that name; give the library a distinctive folder name, or
  record its hashes so a different copy shows up as a warning.
- Upstream fingerprints cover only FreeModbus and libopencm3, and only their
  history as published in their official repositories (FreeModbus from 1.6.0
  on; libopencm3 has a single release tag). Other libraries are compared only
  if you build fingerprints for them. A copy heavily edited or reorganised file
  by file may match nothing; it then goes to "Check by hand".
- An inferred version is a best match, not proof. Confirm it before relying on
  it for CVE matching. The same holds for a commit and release recorded by
  `flashwarden library --repo`.
- `--repo` reads one branch's main line (first parents). A copy taken from a
  side branch or a release branch is found only with `--ref` naming it. A
  library whose upstream repository has no tags gets a commit but no version.
- Modified-copy marking compares files with what was recorded, or with the
  upstream commit matched; it says which files differ, not how, or whether a
  change matters for security.
- Opaque components are taken on your word. Only the SHA-256 of `file` is
  checked, when you give one.
- A supplier SBOM is taken on the supplier's word for the drivers whose files
  state no version, unless the package folder is there to read. It is checked
  against the versions the files do state, and against the package the
  `.ioc` names; nothing else in it can be checked (ST's SBOMs have no file
  hashes).
- Folders out of scope are left out by their compiled files' paths; a file
  compiled from elsewhere into the same object is not noticed.
- An evidence level says where a version came from, not that the files match
  that release.
- MCUboot copied into a project usually carries no version. It is reported as
  unknown; set it in `flashwarden.yaml` or use a git submodule.
- A licence is recorded only when the file or the library's LICENSE says so in a
  form the tool recognises. This is not a licence audit.
- A `.ioc` version says which package the project was generated with. Drivers
  updated by hand afterwards are not noticed.
- **Zephyr scanning has not been run on a real Zephyr build**, only on a
  stand-in with the same layout.
- Vulnerability matching is only as good as the CPEs and versions: a
  component with no CPE is looked up only in OSV, which has few embedded C
  records, and one with neither CPE nor PURL is not looked up. The NVD's
  version ranges are compared with the component's version; a configuration
  that applies only on some platform (an AND node) is treated as matching.
  The online lookups have been tested against stand-ins in the NVD and OSV
  formats, not yet against the live services from here.
- The file hints cover a few FreeRTOS vulnerabilities. For any other
  vulnerability, a version in range is reported as affected unless nothing of
  the component is linked; your `vex` entries are how to record the rest.
- Dependencies come from direct `#include` lines.
- Libraries built from source have no package hash.
- Each image is scanned on its own; there is no combined product SBOM yet.
- C++, IAR, Keil, link-time optimisation and prebuilt library contents are not
  handled. An STM32 project that builds with CMake (from STM32CubeMX, or the
  STM32 VS Code extension) is scanned as a CMake build with `--cmake`.
- Make and CMake support has been tested on the example project and made-up
  builds, not yet on a large real project. A Makefile whose dry run (`make -n`)
  runs commands or misses compiles needs a Bear file (`--compile-commands`).
- Two objects with the same name in two of the project's own static libraries
  cannot be told apart in the linker map: their bytes are not counted, with a
  warning.

## Coming from 0.4 (Python)

0.5.0 is the same tool rewritten in Rust: one static binary, no Python. The
commands, their options and exit codes, the settings files
(`flashwarden.yaml`, `flashwarden-check.yaml`, `~/.config/flashwarden/`), the
GitHub Action's inputs and outputs and the files written (`firmware.spdx.json`,
`evidence.json`, `scan.json`, `summary.md`, `report.json`, `report.md`,
`findings.sarif`) are the same; the tests compare them with 0.4.0's, file by
file. What changed:

- The SPDX check uses the official SPDX 3.0.1 JSON schema, bundled in the
  binary, and checks that every reference in the document points to an
  element. spdx-python-model is no longer needed; where it is installed for
  `python3`, it runs as well. `report.json` names `spdx-json-schema` (and
  `spdx-python-model`, when it ran) under `tools`.
- The Python API (`flashwarden.api`) is gone; programs use the Rust library
  or its JSON functions instead (see [From a program](#from-a-program)).
- New: `flashwarden validate FILE...`.

To move over from pipx:

```fish
pipx uninstall flashwarden
# then install a release file as above, for example on Arch:
sudo pacman -U flashwarden-0.7.2-1-x86_64.pkg.tar.zst
```

## Coming from MCUSBOM

0.3.5 renamed the tool; nothing else changed. The command is `flashwarden`
(`flashwarden scan`, `flashwarden library`, `flashwarden fingerprints`) and
the default output folder is
`flashwarden-out`. The old names are still read for now:

| New | Old, still read | When the old one is used |
| --- | --- | --- |
| `flashwarden.yaml` in the project | `mcusbom.yaml` | Only when there is no `flashwarden.yaml`. With both, `flashwarden.yaml` wins and `summary.md` warns that `mcusbom.yaml` is ignored |
| `~/.config/flashwarden/` (defaults and libraries) | `~/.config/mcusbom/` | Only while `~/.config/flashwarden/` does not exist. `flashwarden library` then writes there too |
| Fingerprint files `flashwarden-fingerprints/1` | `mcusbom-fingerprints/1` | Always |

Each time an old file or folder is used, `summary.md` says so under Warnings.
`evidence.json` and library files have not changed. To move over:

```fish
pipx uninstall mcusbom      # then install Flashwarden as above
mv ~/.config/mcusbom ~/.config/flashwarden    # if you made one
mv mcusbom.yaml flashwarden.yaml               # in each project that has one
```

## Contributing and security

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
Please report security problems in Flashwarden privately, as
[SECURITY.md](SECURITY.md) says.

## Test

```sh
cargo test                  # end-to-end tests need arm-none-eabi-gcc (one also -ar);
                            # check tests also make, cppcheck and clang-tidy;
                            # Make and CMake tests make, cmake and ninja
cargo fmt --all --check && cargo clippy --all-targets -- -D warnings
FLASHWARDEN_REFERENCE=/path/to/flashwarden-0.4.0 cargo test -p flashwarden-cli   # compare with the Python release
cargo build --release --target x86_64-unknown-linux-musl -p flashwarden-cli      # the static binary
packaging/release/make-tarball.sh target/x86_64-unknown-linux-musl/release/flashwarden x86_64 dist/
packaging/deb/build-deb.sh target/x86_64-unknown-linux-musl/release/flashwarden amd64 dist/
packaging/arch/build-arch.sh dist/flashwarden-*-x86_64-linux.tar.gz dist/flashwarden-*-aarch64-linux.tar.gz dist/   # needs docker
flashwarden validate out/firmware.spdx.json         # SPDX 3.0.1 schema and references, offline
flashwarden validate out/firmware.cdx.json          # CycloneDX 1.6 schema and references, offline
spdx3-validate --json out/firmware.spdx.json        # full validation with SHACL, needs spdx.org
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the comparison with 0.4.0.

Licence: Apache-2.0.
