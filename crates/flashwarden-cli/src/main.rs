// SPDX-License-Identifier: Apache-2.0
//! The `flashwarden` command.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{ArgAction, ArgGroup, Args, Parser, Subcommand};
use flashwarden::check::{self, CheckOptions, EXIT_ERROR};
use flashwarden::commands::{self, FingerprintOptions, LibraryOptions, ScanOptions};
use flashwarden::{validate, VERSION};

#[derive(Parser)]
#[command(
    name = "flashwarden",
    subcommand_required = false,
    about = "Firmware SBOM and security tooling: SPDX 3.0.1 SBOMs for MCU firmware (STM32CubeIDE, Zephyr, Make and CMake builds) and Linux images (Yocto, Buildroot, OpenWrt)",
    disable_version_flag = true,
    infer_long_args = true
)]
struct Cli {
    /// Show the version and exit
    #[arg(long, action = ArgAction::SetTrue)]
    version: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

// Parsed once at start-up, so the size of the largest variant does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Command {
    /// Scan a built project or Linux image and write an SBOM
    Scan(ScanArgs),
    /// Make a fingerprint file from local git clones of libraries
    Fingerprints(FingerprintArgs),
    /// Record a library you copy into projects, so any scan recognises it
    Library(LibraryArgs),
    /// Build a CubeIDE, Make or CMake project, write its SBOM and check its code
    #[command(
        long_about = "Build, SBOM, SPDX check, compiler warnings, cppcheck (MISRA optional), clang-tidy, complexity, stack usage and licence policy. Exit codes: 0 passed, 1 could not run, 4 a check failed by the policy."
    )]
    Check(CheckArgs),
    /// Check SPDX 3.0.1 or CycloneDX 1.6 files offline: the official JSON schema and references (and spdx-python-model, if installed)
    Validate(ValidateArgs),
    /// Merge the scans of a product's parts (e.g. an OpenWrt image and an MCU's firmware) into one CycloneDX SBOM and VEX
    Merge(MergeArgs),
}

#[derive(Args)]
#[command(group(ArgGroup::new("source").required(true).args(["cubeide", "zephyr", "make", "cmake", "yocto", "buildroot", "openwrt"])))]
struct ScanArgs {
    /// STM32CubeIDE project folder (build it first)
    #[arg(long, value_name = "DIR")]
    cubeide: Option<PathBuf>,
    /// Zephyr build folder (plain or sysbuild)
    #[arg(long, value_name = "BUILD")]
    zephyr: Option<PathBuf>,
    /// Makefile project folder, built, with compile_commands.json (from bear, or from flashwarden check --make)
    #[arg(long, value_name = "DIR")]
    make: Option<PathBuf>,
    /// CMake build folder, built with CMAKE_EXPORT_COMPILE_COMMANDS=ON
    #[arg(long, value_name = "BUILD")]
    cmake: Option<PathBuf>,
    /// Yocto build folder (where conf/ and tmp/ are), its TMPDIR or deploy folder, or an image's license.manifest; build the image first
    #[arg(long, value_name = "BUILD")]
    yocto: Option<PathBuf>,
    /// With --yocto: the image, e.g. core-image-minimal (default: the only one, else the newest)
    #[arg(long, value_name = "NAME")]
    yocto_image: Option<String>,
    /// With --yocto: the JSON of the cve-check, vex or sbom-cve-check class for the image (default: found in deploy/images)
    #[arg(long, value_name = "FILE")]
    yocto_cve: Option<PathBuf>,
    /// With --yocto: Yocto's SPDX 3 document for the image (default: found in deploy/images)
    #[arg(long, value_name = "FILE")]
    yocto_spdx: Option<PathBuf>,
    /// With --yocto: do not read Yocto's SPDX documents (as 0.7.0)
    #[arg(long)]
    no_yocto_spdx: bool,
    /// With --yocto, --buildroot or --openwrt: the files the kernel was compiled from, one per line (default: from Yocto's SPDX or the kernel build's .cmd files)
    #[arg(long, value_name = "FILE")]
    kernel_sources: Option<PathBuf>,
    /// With --yocto, --buildroot or --openwrt: a clone of the kernel CNA's vulns repository (default: CVE.org, one record per kernel CVE)
    #[arg(long, value_name = "DIR")]
    kernel_vulns: Option<PathBuf>,
    /// Buildroot output folder (O=), or a Buildroot tree built in place; needs show-info.json (make show-info > show-info.json) or legal-info
    #[arg(long, value_name = "OUTPUT")]
    buildroot: Option<PathBuf>,
    /// With --buildroot: the JSON that make show-info writes (default: show-info.json in the output folder)
    #[arg(long, value_name = "FILE")]
    show_info: Option<PathBuf>,
    /// OpenWrt build tree, a target folder (bin/targets/<target>/<subtarget>), or an image's .bom.cdx.json or .manifest; reads OpenWrt's own CycloneDX SBOM (CONFIG_JSON_CYCLONEDX_SBOM), else the image's manifest
    #[arg(long, value_name = "BUILD")]
    openwrt: Option<PathBuf>,
    /// With --openwrt: the image's profile, e.g. bananapi_bpi-r4 (default: the only one, else the newest)
    #[arg(long, value_name = "NAME")]
    openwrt_profile: Option<String>,
    /// With --openwrt: OpenWrt's CycloneDX SBOM of the image, if it is not in the target folder
    #[arg(long, value_name = "FILE")]
    openwrt_sbom: Option<PathBuf>,
    /// CubeIDE build configuration, e.g. Release
    #[arg(long)]
    config: Option<String>,
    /// CubeIDE build folder, if not DIR/<config>; with --make, the folder with the objects, map and ELF, if not DIR
    #[arg(long)]
    build_dir: Option<PathBuf>,
    /// With --make or --cmake: compile_commands.json, if not in the usual place
    #[arg(long, value_name = "FILE")]
    compile_commands: Option<PathBuf>,
    /// With --make or --cmake: the linker map (default: found in the build folder)
    #[arg(long, value_name = "FILE")]
    map: Option<PathBuf>,
    /// With --make or --cmake: the linked ELF image (default: next to the map)
    #[arg(long, value_name = "FILE")]
    elf: Option<PathBuf>,
    /// flashwarden.yaml (default: in the project or application folder)
    #[arg(long)]
    settings: Option<PathBuf>,
    /// Your defaults (default: ~/.config/flashwarden/defaults.yaml, if it exists)
    #[arg(long, value_name = "FILE")]
    defaults: Option<PathBuf>,
    /// Ignore your defaults.yaml and your library folder
    #[arg(long)]
    no_defaults: bool,
    /// A library file or folder of them, e.g. one your team shares, used beside your own (repeatable)
    #[arg(long, value_name = "PATH")]
    libraries: Vec<PathBuf>,
    /// Supplier of the firmware (overrides the yaml files)
    #[arg(long)]
    supplier: Option<String>,
    /// Email or web address for the SBOM (overrides the yaml files)
    #[arg(long)]
    contact: Option<String>,
    /// SPDX licence of your own code, e.g. LicenseRef-Proprietary (overrides the yaml files)
    #[arg(long)]
    license: Option<String>,
    /// Rewrite paths recorded on another machine
    #[arg(long, value_name = "OLD=NEW")]
    path_map: Vec<String>,
    /// Another file you ship, e.g. the signed binary (repeatable)
    #[arg(long)]
    image: Vec<PathBuf>,
    /// Also list every source file in the SBOM (default: packages only)
    #[arg(long)]
    include_files: bool,
    /// Exit 3 if a version is unknown, a file is unclassified or evidence is missing
    #[arg(long)]
    strict: bool,
    /// Product variant name, e.g. eu-868 (overrides flashwarden.yaml)
    #[arg(long)]
    variant: Option<String>,
    /// Your build ID, e.g. the CI run number (default: the ELF's GNU build ID, else its SHA-256)
    #[arg(long)]
    build_id: Option<String>,
    /// Upstream fingerprints made with 'flashwarden fingerprints', used beside the bundled ones to infer versions of copied libraries (repeatable)
    #[arg(long, value_name = "FILE")]
    fingerprints: Vec<PathBuf>,
    /// Do not compare copied libraries with upstream
    #[arg(long)]
    no_fingerprints: bool,
    /// Compare the copied library NAME with this git repository's history (a URL, cloned into your cache, or a local clone); repeatable
    #[arg(long, value_name = "NAME=URL|DIR")]
    repo: Vec<String>,
    /// Branch, tag or commit of NAME's --repo to read (default: HEAD)
    #[arg(long, value_name = "NAME=REF")]
    repo_ref: Vec<String>,
    /// A supplier's SBOM (CycloneDX JSON, such as ST's sbom_cdx.json from an STM32Cube package), used for the versions and identifiers of its components (repeatable)
    #[arg(long, value_name = "FILE")]
    supplier_sbom: Vec<PathBuf>,
    /// Read no supplier SBOM, not even one flashwarden.yaml names or the STM32Cube package folder holds
    #[arg(long)]
    no_supplier_sboms: bool,
    /// Also write the SBOM as CycloneDX 1.6 JSON (firmware.cdx.json), e.g. for Dependency-Track
    #[arg(long)]
    cyclonedx: bool,
    /// Look up known vulnerabilities (NVD by CPE, OSV by repository and tag) and write VEX statements (firmware.vex.cdx.json, firmware.openvex.json); implies --cyclonedx
    #[arg(long)]
    cve: bool,
    /// Look up vulnerabilities from the cache and --cve-data only, with no network; implies --cve
    #[arg(long)]
    cve_offline: bool,
    /// Vulnerability data you downloaded: NVD API 2.0 JSON, OSV JSON, or a folder of OSV files; implies --cve (repeatable)
    #[arg(long, value_name = "FILE")]
    cve_data: Vec<PathBuf>,
    /// Online source for --cve: nvd or osv (repeatable; default both)
    #[arg(long, value_name = "SOURCE", value_parser = ["nvd", "osv"])]
    cve_source: Vec<String>,
    #[arg(short, long, default_value = "flashwarden-out")]
    output: PathBuf,
}

#[derive(Args)]
struct FingerprintArgs {
    /// Library key (as in the SBOM, e.g. freemodbus, libopencm3) and a local clone of its upstream repository (repeatable)
    #[arg(long, required = true, value_name = "KEY=DIR")]
    repo: Vec<String>,
    /// Upstream address to record for a library
    #[arg(long, value_name = "KEY=URL")]
    url: Vec<String>,
    /// Branch or commit to read
    #[arg(long = "ref", default_value = "HEAD")]
    git_ref: String,
    /// File to write (.json.gz)
    #[arg(short, long)]
    output: PathBuf,
}

#[derive(Args)]
#[command(group(ArgGroup::new("where").required(true).multiple(true).args(["folder", "evidence", "archive"])))]
struct LibraryArgs {
    /// The library's name, e.g. c_lib
    name: String,
    /// Its folder in a project: every source and header file is hashed
    #[arg(long, value_name = "DIR")]
    folder: Option<PathBuf>,
    /// evidence.json from a scan: the files of the component of that name (or --component) are recorded
    #[arg(long, value_name = "FILE", conflicts_with = "folder")]
    evidence: Option<PathBuf>,
    /// Component name in evidence.json, if not NAME
    #[arg(long)]
    component: Option<String>,
    /// Folder name that marks the library (repeatable; default: the folder's name, or NAME with --evidence)
    #[arg(long, value_name = "NAME")]
    folder_name: Vec<String>,
    #[arg(long)]
    version: Option<String>,
    #[arg(long)]
    supplier: Option<String>,
    /// SPDX licence, e.g. LicenseRef-Proprietary
    #[arg(long)]
    license: Option<String>,
    /// Where it was copied from: a URL or text
    #[arg(long)]
    source: Option<String>,
    /// When: YYYY, YYYY-MM or YYYY-MM-DD
    #[arg(long)]
    copied_on: Option<String>,
    #[arg(long)]
    purl: Option<String>,
    #[arg(long)]
    cpe: Option<String>,
    /// Forget hashes recorded before (default: add these to them)
    #[arg(long)]
    replace: bool,
    /// Compare the folder with this git repository's history (a URL, cloned into your cache, or a local clone) and record the commit, release, licence and source it matches
    #[arg(long, value_name = "URL|DIR", requires = "folder")]
    repo: Option<String>,
    /// With --repo: the branch, tag or commit to read (default: HEAD)
    #[arg(long = "ref", value_name = "REF", requires = "repo")]
    git_ref: Option<String>,
    /// A prebuilt library or object file of a binary-only library (e.g. libvendor.a): its name and SHA-256 are recorded, so scans recognise it when the linker uses it (repeatable)
    #[arg(long, value_name = "FILE")]
    archive: Vec<PathBuf>,
    /// File to write (default: ~/.config/flashwarden/libraries/NAME.yaml)
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Args)]
#[command(group(ArgGroup::new("project").args(["cubeide", "make", "cmake"])))]
struct CheckArgs {
    /// STM32CubeIDE project folder (the default, with DIR here)
    #[arg(long, value_name = "DIR")]
    cubeide: Option<PathBuf>,
    /// Makefile project: the folder where make builds the firmware
    #[arg(long, value_name = "DIR")]
    make: Option<PathBuf>,
    /// CMake build folder; configured with --source if it is new
    #[arg(long, value_name = "BUILD")]
    cmake: Option<PathBuf>,
    /// CubeIDE build configuration, e.g. Release
    #[arg(long)]
    config: Option<String>,
    /// With --cmake: the folder with CMakeLists.txt, to configure a new build folder (the policy's build.cmake_args are added)
    #[arg(long, value_name = "DIR")]
    source: Option<PathBuf>,
    /// With --make or --cmake: the goal or target to build (default: the default one)
    #[arg(long)]
    target: Option<String>,
    /// With --make: compile_commands.json (e.g. from bear) instead of a dry run of make
    #[arg(long, value_name = "FILE")]
    compile_commands: Option<PathBuf>,
    /// With --make: the folder with the objects, map and ELF, if not DIR
    #[arg(long, value_name = "DIR")]
    build_dir: Option<PathBuf>,
    /// With --make or --cmake: the linker map, if it is not found
    #[arg(long, value_name = "FILE")]
    map: Option<PathBuf>,
    /// With --make or --cmake: the ELF image, if it is not found
    #[arg(long, value_name = "FILE")]
    elf: Option<PathBuf>,
    /// Policy file (default: flashwarden-check.yaml in the project, if there)
    #[arg(long, value_name = "FILE")]
    policy: Option<PathBuf>,
    /// Build with make in this run (default, unless the policy says not)
    #[arg(long, overrides_with = "no_build")]
    build: bool,
    /// Use the build already in the folder (e.g. from CubeIDE)
    #[arg(long, overrides_with = "build")]
    no_build: bool,
    /// CubeIDE: replace absolute paths in the generated makefiles before building (e.g. your workspace path with the CI checkout); Make and CMake: map paths for the scan only; repeatable
    #[arg(long, value_name = "OLD=NEW")]
    path_map: Vec<String>,
    /// Parallel jobs (default: CPUs)
    #[arg(short, long)]
    jobs: Option<usize>,
    /// Findings to ignore: only findings not in it count as new
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
    /// Write this run's findings as a baseline
    #[arg(long, value_name = "FILE")]
    write_baseline: Option<PathBuf>,
    /// Check only your code (default) or vendor code too
    #[arg(long, value_parser = ["first-party", "all"])]
    scope: Option<String>,
    /// Leave out one check (repeatable)
    #[arg(long, value_parser = ["cppcheck", "misra", "clang-tidy", "spdx"])]
    skip: Vec<String>,
    /// Fail when a check's tool is missing instead of skipping it (CI)
    #[arg(long)]
    require_tools: bool,
    /// Build ID for the SBOM, e.g. the commit
    #[arg(long)]
    build_id: Option<String>,
    /// Product variant for the SBOM
    #[arg(long)]
    variant: Option<String>,
    /// Print GitHub annotations (default: when GITHUB_ACTIONS=true)
    #[arg(long)]
    github: bool,
    /// Do not show the build output
    #[arg(short, long)]
    quiet: bool,
    /// For the SBOM: compare the copied library NAME with this git repository's history (as scan --repo); repeatable
    #[arg(long, value_name = "NAME=URL|DIR")]
    repo: Vec<String>,
    /// Branch, tag or commit of NAME's --repo to read (default: HEAD)
    #[arg(long, value_name = "NAME=REF")]
    repo_ref: Vec<String>,
    /// For the SBOM: a supplier's SBOM (CycloneDX JSON, as scan --supplier-sbom); repeatable
    #[arg(long, value_name = "FILE")]
    supplier_sbom: Vec<PathBuf>,
    /// For the SBOM: read no supplier SBOM
    #[arg(long)]
    no_supplier_sboms: bool,
    /// Also write the SBOM as CycloneDX 1.6 JSON (firmware.cdx.json), e.g. for Dependency-Track
    #[arg(long)]
    cyclonedx: bool,
    /// Look up known vulnerabilities of the SBOM's components (NVD by CPE, OSV by repository and tag) and write VEX statements (firmware.vex.cdx.json, firmware.openvex.json); implies --cyclonedx
    #[arg(long)]
    cve: bool,
    /// Look up vulnerabilities from the cache and --cve-data only, with no network; implies --cve
    #[arg(long)]
    cve_offline: bool,
    /// Vulnerability data you downloaded: NVD API 2.0 JSON, OSV JSON, or a folder of OSV files; implies --cve (repeatable)
    #[arg(long, value_name = "FILE")]
    cve_data: Vec<PathBuf>,
    /// Online source for --cve: nvd or osv (repeatable; default both)
    #[arg(long, value_name = "SOURCE", value_parser = ["nvd", "osv"])]
    cve_source: Vec<String>,
    #[arg(short, long, default_value = "flashwarden-check")]
    output: PathBuf,
}

#[derive(Args)]
struct MergeArgs {
    /// Scan output folders (each with firmware.cdx.json: scan with --cyclonedx or --cve), or CycloneDX JSON files
    #[arg(required = true, num_args = 2.., value_name = "PART")]
    parts: Vec<PathBuf>,
    /// The product's name (default: the parts' names joined with " + ")
    #[arg(long)]
    product: Option<String>,
    /// The product's version
    #[arg(long = "product-version", value_name = "VERSION")]
    version: Option<String>,
    /// The product's supplier (default: the parts' supplier, if they all name the same)
    #[arg(long)]
    supplier: Option<String>,
    #[arg(short, long, default_value = "flashwarden-merged")]
    output: PathBuf,
}

#[derive(Args)]
struct ValidateArgs {
    /// SPDX 3.0.1 JSON-LD or CycloneDX 1.6 JSON files
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Do not run spdx-python-model even if it is installed
    #[arg(long)]
    no_python: bool,
}

fn error(text: impl std::fmt::Display) -> ExitCode {
    eprintln!("flashwarden: error: {text}");
    ExitCode::from(EXIT_ERROR as u8)
}

fn scan(a: ScanArgs) -> ExitCode {
    let options = ScanOptions {
        cubeide: a.cubeide,
        zephyr: a.zephyr,
        make: a.make,
        cmake: a.cmake,
        yocto: a.yocto,
        yocto_image: a.yocto_image,
        yocto_cve: a.yocto_cve,
        yocto_spdx: a.yocto_spdx,
        no_yocto_spdx: a.no_yocto_spdx,
        kernel_sources: a.kernel_sources,
        kernel_vulns: a.kernel_vulns,
        buildroot: a.buildroot,
        show_info: a.show_info,
        openwrt: a.openwrt,
        openwrt_profile: a.openwrt_profile,
        openwrt_sbom: a.openwrt_sbom,
        config: a.config,
        build_dir: a.build_dir,
        compile_commands: a.compile_commands,
        map: a.map,
        elf: a.elf,
        settings: a.settings,
        defaults: a.defaults,
        no_defaults: a.no_defaults,
        libraries: a.libraries,
        supplier: a.supplier,
        contact: a.contact,
        license: a.license,
        path_map: a.path_map,
        image: a.image,
        include_files: a.include_files,
        strict: a.strict,
        variant: a.variant,
        build_id: a.build_id,
        fingerprints: a.fingerprints,
        no_fingerprints: a.no_fingerprints,
        repo: a.repo,
        repo_ref: a.repo_ref,
        supplier_sbom: a.supplier_sbom,
        no_supplier_sboms: a.no_supplier_sboms,
        cyclonedx: a.cyclonedx,
        cve: a.cve,
        cve_offline: a.cve_offline,
        cve_data: a.cve_data,
        cve_source: a.cve_source,
        output: Some(a.output),
    };
    match commands::run_scan(&options, false) {
        Ok(records) => ExitCode::from(records.iter().map(|r| r.code).max().unwrap_or(0) as u8),
        Err(e) => error(e),
    }
}

fn library(a: LibraryArgs) -> ExitCode {
    let options = LibraryOptions {
        name: a.name,
        folder: a.folder,
        evidence: a.evidence,
        component: a.component,
        folder_name: a.folder_name,
        version: a.version,
        supplier: a.supplier,
        license: a.license,
        source: a.source,
        copied_on: a.copied_on,
        purl: a.purl,
        cpe: a.cpe,
        replace: a.replace,
        output: a.output,
        repo: a.repo,
        repo_ref: a.git_ref,
        archive: a.archive,
    };
    let mut notes = Vec::new();
    let result = commands::record_library(&options, &mut notes);
    for note in &notes {
        eprintln!("{note}");
    }
    match result {
        Err(e) => error(e),
        Ok(r) => {
            println!("{}: recorded {} file(s), {} new hash(es); folder names: {}", r.entry.name, r.files, r.added, r.entry.folders.join(", "));
            for line in &r.upstream {
                println!("{line}");
            }
            println!("Wrote {}", r.output.display());
            if r.entry.version.is_none() && r.entry.source.is_none() {
                println!("Add 'source' and 'copied_on' (or 'version') to it, so scans can say where the library came from.");
            }
            ExitCode::SUCCESS
        }
    }
}

fn fingerprints(a: FingerprintArgs) -> ExitCode {
    let options = FingerprintOptions { repo: a.repo, url: a.url, git_ref: Some(a.git_ref), output: a.output.clone() };
    match commands::make_fingerprints(&options) {
        Err(e) => error(e),
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            println!("Wrote {}; use it with: flashwarden scan --fingerprints {} ...", a.output.display(), a.output.display());
            ExitCode::SUCCESS
        }
    }
}

fn run_check(a: CheckArgs) -> ExitCode {
    let kind = if a.make.is_some() {
        "make"
    } else if a.cmake.is_some() {
        "cmake"
    } else {
        "cubeide"
    };
    let project = a.make.clone().or(a.cmake.clone()).or(a.cubeide.clone()).unwrap_or_else(|| PathBuf::from("."));
    let given: Vec<&str> = [
        ("--source", a.source.is_some()),
        ("--target", a.target.is_some()),
        ("--compile-commands", a.compile_commands.is_some()),
        ("--build-dir", a.build_dir.is_some()),
        ("--map", a.map.is_some()),
        ("--elf", a.elf.is_some()),
    ]
    .iter()
    .filter(|(_, set)| *set)
    .map(|(n, _)| *n)
    .collect();
    if kind == "cubeide" && !given.is_empty() {
        return error(format!("{}: only with --make or --cmake", given.join(", ")));
    }
    if kind != "cmake" && a.source.is_some() {
        return error("--source: only with --cmake");
    }
    if kind == "cmake" && (a.compile_commands.is_some() || a.build_dir.is_some()) {
        return error("--compile-commands and --build-dir: only with --make");
    }
    let options = CheckOptions {
        kind: kind.into(),
        project,
        output: a.output.clone(),
        config: a.config,
        policy: a.policy,
        build: if a.build {
            Some(true)
        } else if a.no_build {
            Some(false)
        } else {
            None
        },
        path_map: a.path_map,
        jobs: a.jobs,
        baseline: a.baseline,
        write_baseline: a.write_baseline,
        build_id: a.build_id,
        variant: a.variant,
        skip: a.skip,
        require_tools: a.require_tools,
        echo: !a.quiet,
        github: if a.github { Some(true) } else { None },
        scope: a.scope,
        source: a.source,
        compile_commands: a.compile_commands,
        target: a.target,
        build_dir: a.build_dir,
        map: a.map,
        elf: a.elf,
        repo: a.repo,
        repo_ref: a.repo_ref,
        supplier_sbom: a.supplier_sbom,
        no_supplier_sboms: a.no_supplier_sboms,
        cyclonedx: a.cyclonedx,
        cve: a.cve,
        cve_offline: a.cve_offline,
        cve_data: a.cve_data,
        cve_source: a.cve_source,
    };
    match check::check(&options) {
        Err(e) => error(e),
        Ok(result) => {
            let report = std::fs::read_to_string(a.output.join("report.md")).unwrap_or_default();
            println!("{report}");
            println!("Wrote {}, report.json and findings.sarif in {}", a.output.join("report.md").display(), a.output.display());
            ExitCode::from(result.exit_code as u8)
        }
    }
}

fn run_merge(a: MergeArgs) -> ExitCode {
    let options = flashwarden::merge::MergeOptions { parts: a.parts, product: a.product, version: a.version, supplier: a.supplier, output: Some(a.output) };
    match flashwarden::merge::run_merge(&options) {
        Ok(record) => {
            for (name, components, affected, triage) in &record.parts {
                println!("{name}: {components} component(s), {affected} affected, {triage} under investigation");
            }
            for file in &record.wrote {
                println!("Wrote {}", file.display());
            }
            for w in &record.warnings {
                eprintln!("flashwarden: warning: {w}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => error(e),
    }
}

fn run_validate(a: ValidateArgs) -> ExitCode {
    let mut failed = false;
    for file in &a.files {
        let report = validate::check_file(file, !a.no_python);
        let checks = if report.format == "cyclonedx" {
            "CycloneDX 1.6 JSON schema and references".to_string()
        } else {
            format!("SPDX 3.0.1 JSON schema and references{}", if report.python_model.is_some() { ", spdx-python-model" } else { "" })
        };
        if report.problems.is_empty() {
            println!("{}: ok ({checks})", file.display());
        } else {
            failed = true;
            println!("{}: {} problem(s) ({checks})", file.display(), report.problems.len());
            for p in &report.problems {
                println!("  - {p}");
            }
        }
    }
    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.version {
        println!("{VERSION}");
        return ExitCode::SUCCESS;
    }
    let Some(command) = cli.command else {
        eprintln!("flashwarden: error: give a command: scan, check, library, fingerprints, validate or merge (see --help)");
        return ExitCode::from(2);
    };
    match command {
        Command::Scan(a) => scan(a),
        Command::Fingerprints(a) => fingerprints(a),
        Command::Library(a) => library(a),
        Command::Check(a) => run_check(a),
        Command::Validate(a) => run_validate(a),
        Command::Merge(a) => run_merge(a),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_line_is_well_formed() {
        Cli::command().debug_assert();
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
        assert!(Cli::try_parse_from(["flashwarden", "scan", "--cubeide", "a", "--zephyr", "b"]).is_err());
        assert!(Cli::try_parse_from(["flashwarden", "scan", "--cube", "a"]).is_ok());
        assert!(Cli::try_parse_from(["flashwarden", "scan", "--yocto", "a", "--buildroot", "b"]).is_err());
        assert!(Cli::try_parse_from(["flashwarden", "scan", "--buildroot", "b", "--show-info", "s.json"]).is_ok());
    }
}
