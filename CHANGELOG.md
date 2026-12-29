# Changelog

Versions up to 0.3.4 were released as MCUSBOM.

## 0.7.2 (2026-12-24)

OpenWrt images, read from the SBOM OpenWrt writes itself, and one SBOM for a
product with several parts. Firmware, Yocto and Buildroot scans are unchanged
(their output is the same as 0.7.1's).

- `scan --openwrt BUILD` reads an OpenWrt image (the build tree, a target
  folder `bin/targets/<target>/<subtarget>`, or an image's `.bom.cdx.json` or
  `.manifest`; `--openwrt-profile NAME` picks the image, `--openwrt-sbom FILE`
  gives the SBOM). The source is OpenWrt's own CycloneDX SBOM of the image
  (`<image>.bom.cdx.json`, written with `CONFIG_JSON_CYCLONEDX_SBOM` since
  OpenWrt 24.10): every installed package with its version, licence, CPE and
  type, and the kernel. OpenWrt's CPE 2.2 names become CPE 2.3, licence
  expressions that OpenWrt 24.10 split into names are joined again, and kernel
  modules are left to the kernel's lookup. Without the SBOM the image's
  `.manifest` and `tmp/.packageinfo` give the same facts, as OpenWrt's own
  script reads them. `tmp/.packageinfo` adds the packages' dependencies,
  `profiles.json` the target, version and processor.
- The vulnerability lookups, VEX and `vex:` overrides work as for Yocto and
  Buildroot, and the 0.7.1 kernel rule reads the `.cmd` files of
  OpenWrt's kernel build folder (`build_dir/target-*/linux-*/linux-<version>`),
  or `--kernel-sources`.
- `flashwarden merge PART PART... -o OUT` merges the CycloneDX output of the
  parts' scans (each with `--cyclonedx` or `--cve`) into `product.cdx.json`,
  with each part as a component holding its own components,
  `product.vex.cdx.json` and `product.openvex.json` with every part's
  statements pointing into it, and a `summary.md`. `--product`,
  `--product-version` and `--supplier` name the product. The parts' SPDX
  documents are not merged.

## 0.7.1 (2026-12-23)

Linux images: Yocto 6.0's SPDX 3 and sbom-cve-check output, kernel
vulnerabilities narrowed down by the files the kernel was compiled from, and
Rust crates as components of their own. Firmware scans are unchanged (their
output is the same as 0.7.0's).

- Yocto's SPDX 3 document for the image (`<image>.rootfs.spdx.json`, or the
  `.sbom-cve-check.spdx.json` that sbom-cve-check enriches; `--yocto-spdx
  FILE`, `--no-yocto-spdx` to leave it out) adds to the recipes from
  `license.manifest`: CPEs (where no CVE JSON names them, in place of the
  guess from the recipe name), package URLs, supplier, download location, and
  Yocto's VEX statements, which come before the CVE JSON's statuses. Yocto
  6.0 writes SPDX 3 only; an SPDX 2.2 file found is left out with a warning.
- sbom-cve-check's `<image>.rootfs.sbom-cve-check.yocto.json` is read like
  the cve-check JSON (same layout), before it when both are there.
- Kernel: a kernel CVE matched by version whose files, as the kernel CNA's
  record lists them (`programFiles`), are none of the files the kernel was
  compiled from is `not_affected` (`vulnerable_code_not_present`, by
  flashwarden); one with a compiled file stays affected and names the file.
  The compiled files come from `--kernel-sources FILE`, Yocto's SPDX for the
  kernel recipe (`SPDX_INCLUDE_COMPILED_SOURCES:pn-<kernel recipe> = "1"`),
  or the kbuild `.cmd` files of the kernel build folder (Yocto's, unless
  `rm_work` removed it; Buildroot's `output/build/linux-<version>`). The CNA
  records come from `--kernel-vulns DIR` (a clone of the kernel's vulns
  repository), else CVE.org, one record per CVE, cached for 24 hours. A CVE
  without a file list is left as it was, with a warning. Yocto's own
  `CVE_STATUS` and a `vex:` entry in `flashwarden.yaml` still decide first and
  last, as before.
- Rust crates: each crates.io crate a recipe or package uses becomes a
  component with a `pkg:cargo` package URL and a dependency from it, read from
  Yocto's SPDX (crate:// downloads, pkg:cargo) or the `Cargo.lock` of the
  recipe's work folder (recipes built with cargo) or of Buildroot's
  `output/build/<pkg>-<version>`. Crates are looked up in OSV (crates.io), and
  OSV data files are matched by ecosystem, name and version range.
- `scan.json` `inputs` lists the SPDX documents, Cargo.lock files and the
  kernel's compiled sources read; the vulnerability lookups list the kernel
  CNA or CVE.org.

## 0.7.0 (2026-12-23)

Linux images built with Yocto or Buildroot: the same SBOM, CycloneDX, CVE
and VEX output as for MCU firmware, read from what those build systems
already write.

- `scan --yocto BUILD` reads a Yocto image (the build folder, TMPDIR, its
  deploy folder or a `license.manifest`; `--yocto-image NAME` picks the image).
  `license.manifest` gives every package with its recipe, version and licence;
  packages are grouped by recipe (package groups left out) and
  `image_license.manifest` adds the kernel and boot loader deployed beside the
  root file system. The JSON of the `cve-check` or `vex` class
  (`deploy/images/<machine>/<image>.json`, or `--yocto-cve FILE`) adds each
  recipe's CPE products (`CVE_PRODUCT`, all of them looked up) and its
  patched, ignored (`CVE_STATUS`) and unpatched vulnerabilities. Without it a
  recipe's CPE product is its name with any vendor, as in Yocto.
- `scan --buildroot OUTPUT` reads a Buildroot output folder: `make show-info`'s
  JSON (`show-info.json`, or `--show-info FILE`) for target packages with
  version, licences, `cpe-id`, `IGNORE_CVES`, download location and
  dependencies; `legal-info/manifest.csv` when there is no show-info (no CPEs).
  Host packages are left out.
- VEX: a Yocto patch is `fixed` (naming the patch), `CVE_STATUS` and
  Buildroot's `IGNORE_CVES` are `not_affected`, stated "by Yocto" or "by
  Buildroot"; a vulnerability Yocto reports unpatched is affected, or under
  investigation when the records compared here do not put the version in
  range. OpenVEX statements for a `not_affected` with no VEX justification
  (Yocto's `disputed`, for example) give no justification and say why in the
  impact statement.
- Versions such as Yocto's `6.6.52+git` are compared as `6.6.52`. A CPE
  criterion for another processor does not match: the processor comes from
  Yocto's cross compiler recipe or Buildroot's `BR2_ARCH`. A CPE vendor of `*`
  matches any vendor.
- Licence names (`GPLv2`, `GPL-2.0+`, `GPL-2.0-with-GCC-exception`,
  Buildroot's "GPL-2.0+ (programs), LGPL-2.1+ (libraries)") become SPDX
  expressions, using the SPDX License List IDs now bundled in
  `data/spdx-licenses.txt`; names that are not SPDX IDs become `LicenseRef-`.
- The image is the root element with purpose `operatingSystem` (CycloneDX
  `operating-system`), the kernel is marked as the operating system and boot
  loaders as firmware; a component with several CPEs lists all of them.
  `scan.json` gains `system`, `target_arch` and `inputs`, and its components
  `cpe`, `layer` and `packages`; `evidence.json` lists the packages.
- Firmware scans are unchanged (their output is the same as 0.6.1's).
- Vulnerability lookups now count each statement once per component, so a
  component looked up by two CPEs is not stated twice.

## 0.6.1 (2026-12-23)

Fixes from the first live `--cve` scan of an STM32F3 firmware (FreeRTOS
10.0.1 with the `ARM_CM4F` port): 5 vulnerabilities showed as affected, and
only 2 are.

- FreeRTOS vulnerabilities that only affect ports using the MPU are decided
  from the build: `vex-hints.json` lists them with `mpu` (CVE-2021-43997,
  CVE-2024-28115, CVE-2026-77234, CVE-2026-77237), and a FreeRTOS record it
  does not list counts too when its description says only MPU ports are
  affected. The linker map says which port is in the image. A port without the
  MPU and no MPU wrapper code linked: not affected
  (`vulnerable_code_not_present`), with the port named. An MPU port, linked MPU
  wrappers or `portUSING_MPU_WRAPPERS` 1: affected. An ARMv8-M port goes by
  `configENABLE_MPU` in `FreeRTOSConfig.h` (under investigation when it is not
  set to 0 or 1). A record that also needs a `FreeRTOSConfig.h` setting is not
  affected when it is off or left at FreeRTOS's default (CVE-2026-77237 needs
  `configUSE_QUEUE_SETS` 1). No linker map: under investigation. CVE-2021-43997
  was decided from file names before and now follows the same rule. On the F3
  firmware CVE-2026-77234, CVE-2026-77237 and CVE-2024-28115 are now not
  affected; CVE-2021-31571 and CVE-2021-32020 stay affected.
- GCC and newlib have CPEs, so their known vulnerabilities are looked up:
  `cpe:2.3:a:gnu:gcc` for the compiler and `cpe:2.3:a:newlib_project:newlib`
  for newlib's C and maths libraries (as the NVD names them), when their
  version is known, also when it is set under `overrides`. The CPEs are in the
  SPDX and CycloneDX documents too. libgcc and libstdc++ are not looked up
  again (their records are the compiler's), and libgloss has no CPE. A GCC
  record in range is under investigation: the compiler is not in the image.
- A CPE criterion for another processor (target_hw such as `arm64`) no longer
  matches, and a record whose range is a date (as the NVD gives some GCC
  records) is under investigation instead of compared as a version.
- OSV is asked once per query: components that share a package URL (an
  STM32Cube package's HAL and its CMSIS-RTOS2 wrapper) no longer list the same
  lookup twice.
- Advisory links are listed once in `firmware.vex.cdx.json` (the NVD lists a
  link once for each organisation that added it).

## 0.6.0 (2026-12-22)

CycloneDX export, known vulnerabilities (CVEs) and VEX: Flashwarden is a CVE
checker as well as an SBOM tool.

- CycloneDX: `--cyclonedx` (on `scan` and `check`) also writes the SBOM as
  CycloneDX 1.6 JSON, `firmware.cdx.json`, for Dependency-Track and other
  CycloneDX tools: PURL, CPE, hashes, licences (declared or concluded), supplier,
  dependencies, upstream as pedigree, and Flashwarden's markings as
  `flashwarden:` properties (CVE check `automatic` or `by hand`, binary-only,
  evidence level, bytes linked, origin). Its serial number comes from the build,
  so the same build gives the same document. `flashwarden validate` now checks
  CycloneDX 1.6 files too, against the official schema (bundled) and their
  references.
- Known vulnerabilities: `--cve` (implies `--cyclonedx`) looks them up for
  every third-party and toolchain component: in the NVD by CPE (one query per
  vendor and product, version ranges compared here; `NVD_API_KEY` optional,
  passed to curl on standard input) and in OSV by GitHub repository and release
  tag, or by the upstream commit a copy matched with `--repo`. No database is
  bundled: answers are cached in `$XDG_CACHE_HOME/flashwarden/vulnerabilities`
  for 24 hours and used when a source cannot be reached; `--cve-offline` uses
  only the cache and `--cve-data`; `--cve-data FILE` (repeatable) reads NVD API
  2.0 JSON, NVD 2.0 feeds, OSV records or folders of them; `--cve-source nvd|osv`
  limits the online sources. Online lookups need curl.
- VEX: each match is a statement (affected, not_affected with a
  justification, under_investigation, fixed), written to `summary.md` ("Known
  vulnerabilities"), `scan.json` (`vulnerabilities`), `firmware.vex.cdx.json`
  (CycloneDX 1.6 VEX, with the bom-refs of `firmware.cdx.json`) and
  `firmware.openvex.json` (OpenVEX 0.2.0). The linker map decides what it can:
  `data/vex-hints.json` names the source files of a few known FreeRTOS
  vulnerabilities, so FreeRTOS 10.0.1 with `queue.c` and `heap_4.c` linked
  shows CVE-2021-31571 and CVE-2021-32020 as affected, CVE-2021-31572 as not
  affected when `stream_buffer.c` is not linked, and the 2018 FreeRTOS+TCP
  vulnerabilities as not affected without FreeRTOS+TCP. A component compiled
  but not linked is not affected. Binary-only components and components with
  no version are under investigation, never clean; a component with no version
  gets all known vulnerabilities of its product to check. Otherwise a version
  in range is affected, with the version that fixes it. Components that could
  not be looked up are listed as not looked up.
- `vex` in `flashwarden.yaml`: your verdict on a vulnerability (`id`, optional
  `component`, `status`, `justification` with not_affected, required `reason`)
  overrides Flashwarden's and goes into every VEX file; OpenVEX and CycloneDX
  justifications are both accepted. An entry with a component that no source
  lists is stated anyway.
- `check`: `--cyclonedx`, `--cve`, `--cve-offline`, `--cve-data`,
  `--cve-source`; policy `vulnerabilities: {check, data}` and
  `fail_on: vulnerabilities: none|affected|under_investigation` (default none:
  reported, not failed). A `vulnerabilities` step, a section in `report.md`, and
  findings (error for affected, warning for to check) in `report.json` and
  `findings.sarif`. GitHub Action inputs `cyclonedx`, `cve`, `cve-data` and
  outputs `cyclonedx`, `vex`.
- FreeRTOS's CPE is now `cpe:2.3:a:amazon:freertos:...` (part `a`, as the NVD
  lists it; it was `o`), so that Dependency-Track and other CPE matchers find
  its CVEs. CPEs are compared without the part when Flashwarden matches.
- Without the new options, every output is as in 0.5.2 apart from that CPE.
  CI compares with the v0.5.2 release. The Arch package suggests curl, the
  .deb too.

## 0.5.2 (2026-12-22)

Supplier SBOMs, binary-only components and folders out of scope, and `check`
takes `--repo` like `scan`.

- Supplier SBOMs: Flashwarden reads a supplier's own SBOM in CycloneDX JSON,
  such as the `sbom_cdx.json` ST puts at the root of each STM32Cube firmware
  package (ST publishes no SPDX SBOM). It is found with the new
  `--supplier-sbom FILE` (repeatable, on `scan` and `check`), `supplier_sboms`
  in `flashwarden.yaml`, or on its own in the package folder the `.ioc` names in
  your STM32Cube repository (`$STM32CUBE_REPOSITORY`, else
  `~/STM32Cube/Repository`); `--no-supplier-sboms` turns all of them off. An
  SBOM for another package than the `.ioc` names is not used. The STM32 HAL/LL
  driver and CMSIS Device take its version when their files state none (new
  evidence level `supplier`, `version_from: supplier-sbom`), with the PURL of
  ST's repository for the driver. A version the files state always wins, and an
  SBOM that disagrees with one sets no version at all, with a warning (ST's
  SBOM in STM32CubeF3 1.12.0 lists HAL 1.5.8 and CMSIS Device 2.3.8, while the
  package ships 1.5.9 and 2.3.9). FreeRTOS, FatFs, lwIP, Mbed TLS, ThreadX and
  MCUboot are compared with it and take its PURL and CPE when the versions
  agree and they have none; a component with no licence takes its licence.
- STM32Cube package folder: when it is on your machine, the version macros in
  its own copy of the HAL/LL driver or CMSIS Device are read and used when
  every file of your copy that the package has is identical to the package's
  (`version_from: package-files`, evidence `package`), with or without an SBOM.
- Binary-only components: prebuilt libraries and object files the linker
  used, and `opaque` binaries, are listed in `summary.md` under "Binary-only
  components" (file, SHA-256, version, where declared), marked
  `binary_only` with `sha256` and `declared_by` in `scan.json`, and noted in
  the SBOM: a vulnerability check can match only their declared version and
  identifiers. New `flashwarden library NAME --archive FILE` records a vendor's
  `.a` or object file by name and SHA-256 (library-file key `archives`); scans
  name the linked file with that SHA-256 from your list. An `opaque` entry with
  only `sha256` now describes the linked file with that SHA-256.
- Folders out of scope: `out_of_scope` in `flashwarden.yaml` lists folders
  (tests, tools) whose compiled files not in the image are left out of the
  SBOM, `evidence.json` and (with the default first-party scope) `check`'s
  code checks; files of them in the image
  stay, with a warning. `summary.md` has a "Left out of scope" table,
  `scan.json` an `out_of_scope` list, and the SBOM a note per folder.
- `flashwarden check` takes `--repo NAME=URL|DIR`, `--repo-ref NAME=REF`,
  `--supplier-sbom FILE` and `--no-supplier-sboms` for its SBOM scan, and the
  GitHub Action the inputs `repo`, `repo-ref` and `supplier-sbom`.
- `scan.json`: `supplier_sboms`, `out_of_scope` and the component keys
  `binary_only`, `sha256`, `declared_by` and `supplier_sbom` appear only when
  there is something to say. Scans with none of these features write the same
  files as 0.5.1, except that prebuilt libraries and objects are now marked as
  binary-only.
- API: `ScanOptions` has `supplier_sbom` and `no_supplier_sboms`,
  `CheckOptions` has `repo`, `repo_ref`, `supplier_sbom` and
  `no_supplier_sboms`, `LibraryOptions` has `archive`; new module `supplier`.
- CI compares the output of every test scan and check with the 0.5.1 release.

## 0.5.1 (2026-12-21)

Library handling: copied libraries are compared with what was recorded and,
when you ask, with their upstream repository, and changed copies are marked.

- Modified copies: a library-list copy whose compiled files differ from the
  recorded ones, or a copy whose files differ from the upstream commit it
  matches, is listed in `summary.md` under "Modified copies" with the changed
  files. `scan.json` gives the component a `modified` object, `evidence.json`
  marks the files `"modified": true`, and the SBOM states it in
  `software_sourceInfo` and an annotation. (This replaces the note that only
  counted the differing files.) Compiled files the list does not record get a
  note to record them.
- Changed since recorded: each scan compares a library's whole folder with your
  library list. `flashwarden library --folder` now records a digest of the
  folder (`folder_sha256`), so files changed, added or missing since then are
  warned about by name; `summary.md`'s library table has a "Since recorded"
  column and `scan.json` a `libraries` list with the details.
- New `flashwarden library NAME --folder DIR --repo URL|DIR [--ref REF]`:
  compares the copy with that git repository's history (cloned into
  `~/.cache/flashwarden/repos/`, fetched again each time; no database) and, on a
  confident match, records `commit`, `repo` and, where not set, `version`,
  `source`, `license` (from the repository's licence file at that commit) and,
  for GitHub, `purl`. Files changed from that commit are recorded under
  `modified`.
- New `flashwarden scan --repo NAME=URL|DIR` (repeatable) and `--repo-ref
  NAME=REF`: the same comparison for a component of the scan, used instead of
  the bundled fingerprints for it. A confident match sets the version
  (inferred), the upstream commit (`upstream_commit` in `scan.json`), a download
  address and, when the component states none, the licence.
- Library files take the new keys `repo`, `commit`, `modified` and
  `folder_sha256`. Older library files are read as before; a file with the new
  keys needs 0.5.1 or later.
- An origin in `summary.md` and the SBOM names the upstream commit, when one is
  recorded.
- `scan.json`: `modified`, `upstream_commit` and `libraries` appear only when
  there is something to say, so other scans' files are unchanged.
- API: `commands::ScanOptions` has `repo` and `repo_ref`, `LibraryOptions` has
  `repo` and `repo_ref` (JSON: the same names); new module `upstream`.
- CI compares the output of every test scan and check with the 0.5.0 release
  (built from its tag) instead of the Python 0.4.0, apart from tests whose
  output changed on purpose in this release.

## 0.5.0 (2026-12-20)

Flashwarden is now written in Rust and ships as one static binary. What it
does is unchanged: the commands, options, exit codes, settings files, the
GitHub Action's inputs and every file it writes are those of 0.4.0, and CI
runs each scan and check of the tests with both versions and compares their
output files. The version goes to 0.5.0 because installing and calling it
from Python is gone; the 0.4.x plans (library handling, ST supplier SBOMs)
move to 0.5.x and CycloneDX to 0.6.0.

- Rust workspace: `crates/flashwarden` (the library, with a JSON API for
  programs such as a GUI: `api::scan_json`, `api::check_json`,
  `api::validate`) and `crates/flashwarden-cli` (the `flashwarden` command).
- The SPDX check uses the official SPDX 3.0.1 JSON schema, bundled in the
  binary, and checks that every reference points to an element. It needs
  no network and no Python; spdx-python-model still runs as well where it is
  installed for `python3`. `report.json` lists `spdx-json-schema` under
  `tools`, and the check's detail line names what ran.
- The tests are ported to Rust (`cargo test`); they build the same made-up
  projects as before, and with `FLASHWARDEN_REFERENCE` set they also run
  another flashwarden and compare its files.
- New `flashwarden validate FILE...`: the same SPDX check on any SPDX 3.0.1
  JSON-LD file.
- Releases: static binaries for x86_64 and aarch64 Linux
  (`flashwarden-VERSION-ARCH-linux.tar.gz`), `.deb` packages for amd64 and
  arm64, and the Arch package and PKGBUILD, all made from those binaries.
  No wheel or sdist any more.
- The GitHub Action downloads the release binary for its version and checks
  it against the release's `SHA256SUMS`, or builds it with cargo when there
  is no release for it (new input `install`: `auto`, `release` or `source`).
  `python-version` is accepted but no longer used.
- Removed: the Python package, `pyproject.toml`, the Python tests,
  `tools/check_spdx.py` (use `flashwarden validate`) and
  `tools/simulate_build.py`.

## 0.4.0 (2026-12-20)

Make and CMake projects: the SBOM and the firmware check now work for
firmware built with a Makefile or CMake, not only STM32CubeIDE and Zephyr.

- New `flashwarden scan --make DIR` and `flashwarden scan --cmake BUILD`. They
  read `compile_commands.json` (CMake's `CMAKE_EXPORT_COMPILE_COMMANDS`, or
  Bear for Make), the compiler's `.d` files (or `.ninja_deps` for Ninja) and
  the linker map, so component detection, licences, library lists and
  versions work as for CubeIDE. `--compile-commands`, `--map` and `--elf` name
  the files when they are not found; with several maps, the one that names
  the build's objects is used. Objects in the project's own static libraries
  count as their source files; other archives are libraries.
- STM32CubeMX Makefile and CMake projects: the `.ioc` next to the Makefile or
  `CMakeLists.txt` gives the HAL, CMSIS and CubeMX versions, as for CubeIDE.
- New `flashwarden check --make DIR` (builds with `make -B`, compile commands
  from a dry run, or `--compile-commands` for a Bear file) and
  `flashwarden check --cmake BUILD` (`cmake --build --clean-first`; `--source`
  configures a new build folder with the compile commands on and the policy's
  new `build.cmake_args`). `--target` and the policy's `build.target` name the
  goal. The policy, `flashwarden.yaml` and `.clang-tidy` are read from the
  source folder.
- The GitHub Action has a `build-system` input (`cubeide`, `make`, `cmake`)
  and `source` and `target` inputs; CI runs it on a new example,
  `examples/make-cmake-f3-demo/`, both ways.
- `flashwarden.api.scan()` takes `make=` and `cmake=`; `api.check()` takes
  `kind=`, `source=` and the other new options.
- The SBOM's build element records the build system, the CMake generator and
  the CPU from `-mcpu`; its build type is `.../build/make` or
  `.../build/cmake`.
- The make dry run used for CubeIDE projects now follows recursive makes into
  their folders (`make -w`) and skips compiler launchers such as ccache.
- `report.md` is headed with the product name (from the SBOM) instead of the
  folder name.

## 0.3.8 (2026-12-20)

Fixes the release job that stopped the 0.3.7 release.

- The checksum step downloaded every artifact of the run, including the
  action self-test's report, whose `sbom/` folder made `sha256sum` fail.
  It now downloads only the python, deb and arch artifacts, and stops
  with a clear error if a folder ever turns up in `dist/`.

## 0.3.7 (2026-12-19)

Fixes the Arch Linux package build that stopped the 0.3.6 release.

- The Arch package's `check()` runs the tests, and three fingerprint tests
  need git, which a clean `archlinux:base-devel` container does not have.
  `git` is now in the PKGBUILD's `checkdepends` and in the release job's
  package list.
- Tests that need git now skip when git is not installed, like the tests
  that need the Arm toolchain, so the test suite passes on any machine.

## 0.3.6 (2026-12-18)

Firmware check: build, SBOM and code quality in one command, locally or in
GitHub Actions. Packages for Debian/Ubuntu and Arch Linux.

- New `flashwarden check --cubeide DIR`: builds an STM32CubeIDE project from
  its generated makefiles, writes the SBOM, checks it with the SPDX 3.0.1
  model, checks third-party licences against deny and review lists, and runs
  compiler warnings, cppcheck (MISRA C:2012 addon optional), clang-tidy, a
  cognitive complexity limit and stack frame sizes on the files the build
  compiled (your own code by default). Writes `report.md`, `report.json`,
  `findings.sarif`, `build.log`, `compile_commands.json` and `sbom/`; exit 0
  passed, 4 failed, 1 error. `flashwarden-check.yaml` sets what fails (see
  `flashwarden-check.example.yaml`); `--write-baseline` and `baseline:` make
  only new findings count.
- Absolute paths from the developer's machine in the generated makefiles are
  mapped to the checkout for the run (guessed, or `--path-map`) and put back
  afterwards. ST's `-fcyclomatic-complexity` is dropped for other GCCs.
- The repository is a GitHub Action (`action.yml`): installs the Arm
  toolchain, make, cppcheck and clang-tidy, runs the check, writes the job
  summary and annotations, uploads the reports and SBOM (without
  `evidence.json` unless asked) and can upload SARIF to code scanning. An
  example workflow and `.gitignore` lines for a firmware repository are in
  `examples/firmware-repo/`; `examples/cubeide-f3-demo/` is a small CubeIDE
  project CI checks with the action.
- `flashwarden scan` also writes `scan.json` (`flashwarden-scan/1`), and
  `flashwarden.api` offers `scan()` and `check()` returning dicts, for scripts
  and a later GUI.
- Releases add `flashwarden_<version>_all.deb` (Debian 12+, Ubuntu 22.04+), an
  Arch Linux package and its `PKGBUILD`, built from the sdist; both carry
  spdx-python-model for the SPDX check. New extra `[check]` for pipx installs.
- Tested with SHA-256 git repositories: the SBOM records the 64-character
  commit in full.

## 0.3.5 (2026-12-18)

MCUSBOM is now Flashwarden: firmware SBOM and security tooling. Scans give the
same results; only names change.

- The command, Python package and distribution are `flashwarden`
  (`pipx install .`, `flashwarden scan`, `flashwarden library`,
  `flashwarden fingerprints`). The default output folder is `flashwarden-out`.
- The project settings file is `flashwarden.yaml` (see
  `flashwarden.example.yaml`) and your config folder is
  `~/.config/flashwarden/` (or `$XDG_CONFIG_HOME/flashwarden/`).
- The old names are still read for now: a project's `mcusbom.yaml` when it has
  no `flashwarden.yaml`, and `~/.config/mcusbom/` (defaults.yaml, libraries/)
  while `~/.config/flashwarden/` does not exist; `flashwarden library` writes
  to the old folder in that case too. Each use is a warning in `summary.md`. A
  project with both files uses `flashwarden.yaml` and warns that `mcusbom.yaml`
  is ignored. Fingerprint files made by `mcusbom fingerprints` still load; new
  ones are `flashwarden-fingerprints/1`.
- The SBOM names the tool `flashwarden 0.3.5`, its document namespace starts
  `https://spdx.org/spdxdocs/flashwarden-` and the build type is
  `https://github.com/RajasJoshi/flashwarden/build/<type>`.
- Set up as a GitHub repository: CI runs the tests (with the Arm toolchain and
  the SPDX check, so none is skipped) on Python 3.10 to 3.14 and builds the
  package; a version tag builds the sdist and wheel, signs their build
  provenance and opens a draft GitHub release with them. Dependabot keeps the
  pinned actions current. Issue and pull request templates, `SECURITY.md` and
  `CONTRIBUTING.md` added.
- README rewritten for a public repository, with install steps from GitHub and
  a section on moving from MCUSBOM; package metadata (keywords, classifiers,
  project links) added.

## 0.3.4 (2026-12-17)

Settings that are the same in every project are kept once, so most projects
need no `mcusbom.yaml`.

- Your defaults: `~/.config/mcusbom/defaults.yaml` (or under
  `$XDG_CONFIG_HOME`) holds `supplier`, `contact`, `license` (your code's
  licence) and `copyright_holders` for every scan. A project's `mcusbom.yaml`
  overrides them, and the new `--supplier`, `--contact` and `--license` options
  override both. `--defaults FILE` and `--no-defaults` choose another file or
  none. `summary.md` says where each value came from.
- `license` is now a setting of `mcusbom.yaml` too: the licence of your own
  code, with "Licence from" `mcusbom.yaml` or `defaults.yaml`.
- Your library list: libraries you copy into projects, described once in
  `~/.config/mcusbom/libraries/` (name, folders, version, supplier, licence,
  PURL, CPE, source, copied_on and file hashes). A scan recognises them in any
  project by folder name or by file hashes, with evidence level `declared`. A
  project's own `vendored` entries win. `--libraries PATH`, or `libraries:` in
  `defaults.yaml`, adds lists such as one a team shares. `summary.md` has a
  section "Libraries from your library list".
- New command `mcusbom library NAME --folder DIR` (or `--evidence
  evidence.json`) records a library's file hashes and details; run again on
  another copy, it adds that copy's hashes.
- The CMSIS-RTOS2 (and CMSIS-RTOS) wrapper for FreeRTOS takes the STM32Cube
  firmware package version from the `.ioc` when it sits inside FreeRTOS's
  folder, the way the package ships it. Its PURL is the package's, with
  `descendantOf` CMSIS-FreeRTOS. It leaves the check-by-hand list.
- New evidence level `package`: a version from the package or generator the
  `.ioc` names, not from the component's files. HAL/LL drivers, CMSIS Device and
  "STM32CubeMX generated files" whose version comes from the `.ioc` were
  `observed` before and are `package` now.
- Warnings about a missing supplier, contact or licence point to
  `defaults.yaml` as well as `mcusbom.yaml`.

## 0.3.3 (2026-12-17)

Fixes from the first scan of a real STM32F3 project on 0.3.2, and where copied
libraries came from.

- A library's configuration template in your code (`FreeRTOSConfig.h` with
  Amazon's header, and the same for lwIP, FatFs, TinyUSB, Mbed TLS and LVGL) no
  longer sets your code's licence or triggers the warning about someone else's
  copyright lines. It is classed "configuration template, holds your settings"
  and listed in `summary.md`. When your files then state no licence, a warning
  suggests setting one.
- Fixed: every ST template copyright line in a generated file is now left out
  of the "someone else's copyright" check, not only the first one.
- Copyright lines in ST-style footers are read cleanly: `(C) COPYRIGHT Melecs
  *****END OF FILE****` gives "Melecs", an empty one gives nothing. HTML-wrapped
  ST lines and trailing backslashes are handled too.
- `vendored` entries take `source` and `copied_on` for a library copied in with
  no version. The SBOM records them (download location, source info and an
  `origin` annotation), and `--strict` accepts the component.
- Third-party components with no version are listed in `summary.md` under
  "Check by hand for known vulnerabilities", carry a `CVE check: by hand`
  annotation in the SBOM and `cve_check` in `evidence.json`.
- New evidence level `inferred`: versions of FreeModbus and libopencm3 copies
  worked out by comparing their file hashes with upstream git history. The
  fingerprints are bundled (built from the official repositories), so this
  works offline. `mcusbom fingerprints` builds your own from a clone;
  `--fingerprints FILE` adds them and `--no-fingerprints` turns this off.

## 0.3.2 (2026-12-16)

Every component in the build, including libraries copied into your own folders.

- Libraries are recognised by what their files say, not only by their folder:
  libopencm3, FreeModbus, lwIP, Mbed TLS, TinyUSB, FatFs, SEGGER RTT and
  SystemView, CMSIS-DSP, nanopb, cJSON, littlefs and mpaland printf. A library
  whose files fill a folder takes the folder; one mixed in with other files is
  taken file by file, with a warning.
- ST's generated files with no USER CODE sections (startup, system, syscalls,
  sysmem) are a component of their own, "STM32CubeMX generated files", with the
  CubeMX version from the `.ioc`. `main.c` and other files with USER CODE stay
  yours.
- The CMSIS-RTOS2 (and CMSIS-RTOS) wrapper for FreeRTOS is its own component
  (Arm, Apache-2.0), no longer counted as FreeRTOS.
- FreeModbus is found by its files wherever it sits; its port layer is noted.
- Licence texts recognised without an SPDX line: LGPL and GPL (with version and
  "or later"), BSD 2-, 3- and 4-clause, MIT, Apache-2.0, Zlib.
- Copyright lines are read and go into `software_copyrightText` for third-party
  components and into `evidence.json`.
- Known licences fill a gap when the files state none: CMSIS Device and Core,
  CMSIS-DSP, the CMSIS-RTOS wrapper (Apache-2.0), libopencm3, FreeModbus, GCC,
  libgcc and libstdc++. A new "Licence from" column says whether a licence came
  from mcusbom.yaml, the files, a LICENSE file or the known package licence.
- GCC is modelled as a build tool, not something in the image. libgcc, newlib
  (libc, libm, libnosys, rdimon) and libstdc++ are listed with their licences.
- Every input the linker used is reported: toolchain startup objects (crti.o,
  crtbegin.o, crt0.o) go with libgcc or newlib, and an object file linked with
  no source is its own component, with a warning to declare it under `opaque`.
- `summary.md` has a "Your code by folder" table, and warnings for a folder of
  your code that carries a GPL licence or someone else's copyright lines, or
  that sits under `Drivers/`, `Middlewares/` or `third_party/` without being a
  library MCUSBOM knows.
- A folder named only from its location whose files all sit in one subfolder
  (such as `c_lib/ctr_lib/`) is pointed out.
- New setting `copyright_holders`: names that mark code as yours.

## 0.3.1 (2026-12-16)

Fixes from the first scan of a real STM32CubeIDE project.

- Declared licences count only files that reach the linked image. A header
  counts when linked code includes it. Licences found only in files left out of
  the image are reported as a warning instead.
- STM32 HAL/LL driver and CMSIS Device versions come from the `.ioc` firmware
  package when their files carry no version macro (LL-only projects). Recorded
  as `version from: ioc` in the SBOM and in `evidence.json`.
- A project named "Application" (or ending in "app") no longer gets a component
  called "Application application"; it is "Application code".
- `evidence.json` rows carry `version_from` and `version_detail`.
- Header rows in `evidence.json` now say whether linked code includes them
  (`linked`), instead of always null.

## 0.3.0 (2026-12-14)

Opaque components, evidence levels and `--strict`, build ID and variant,
explicit vendored roots.
