// SPDX-License-Identifier: Apache-2.0
//! The `scan`, `library` and `fingerprints` commands, as functions: they
//! write the same files whether the command line or a program calls them.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::build::Build;
use crate::libraries::{self, Defaults, Library};
use crate::scan::{self, Inventory};
use crate::settings::{self, CliValues};
use crate::yaml::Yaml;
use crate::{compiledb, cubeide, cyclonedx, fingerprints, linux, openwrt, spdx3, upstream, util, vulns, zephyr, Error, Result, VERSION};

/// The options of `flashwarden scan`. Exactly one of cubeide, zephyr, make,
/// cmake, yocto, buildroot and openwrt names the build.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanOptions {
    pub cubeide: Option<PathBuf>,
    pub zephyr: Option<PathBuf>,
    pub make: Option<PathBuf>,
    pub cmake: Option<PathBuf>,
    /// A Yocto build folder (TOPDIR), its TMPDIR or deploy folder, or an
    /// image's license.manifest (0.7.0).
    pub yocto: Option<PathBuf>,
    /// With yocto: the image, e.g. core-image-minimal (default: the only or newest one).
    pub yocto_image: Option<String>,
    /// With yocto: the cve-check or vex class's JSON for the image, if not found.
    pub yocto_cve: Option<PathBuf>,
    /// With yocto: the image's SPDX 3 document, if not found (0.7.1).
    pub yocto_spdx: Option<PathBuf>,
    /// With yocto: read no SPDX document (0.7.1).
    pub no_yocto_spdx: bool,
    /// Linux images: the files the kernel was compiled from, one per line (0.7.1).
    pub kernel_sources: Option<PathBuf>,
    /// Linux images: a clone of the kernel CNA's vulns repository (0.7.1).
    pub kernel_vulns: Option<PathBuf>,
    /// A Buildroot output folder (O=), or a Buildroot tree built in place (0.7.0).
    pub buildroot: Option<PathBuf>,
    /// With buildroot: `make show-info`'s JSON, if not show-info.json in the output folder.
    pub show_info: Option<PathBuf>,
    /// An OpenWrt build tree (TOPDIR), a target folder (bin/targets/<target>/<subtarget>),
    /// or an image's .bom.cdx.json or .manifest (0.7.2).
    pub openwrt: Option<PathBuf>,
    /// With openwrt: the image's profile, when the target folder holds several.
    pub openwrt_profile: Option<String>,
    /// With openwrt: OpenWrt's CycloneDX SBOM of the image, if not found.
    pub openwrt_sbom: Option<PathBuf>,
    pub config: Option<String>,
    pub build_dir: Option<PathBuf>,
    pub compile_commands: Option<PathBuf>,
    pub map: Option<PathBuf>,
    pub elf: Option<PathBuf>,
    pub settings: Option<PathBuf>,
    pub defaults: Option<PathBuf>,
    pub no_defaults: bool,
    pub libraries: Vec<PathBuf>,
    pub supplier: Option<String>,
    pub contact: Option<String>,
    pub license: Option<String>,
    pub path_map: Vec<String>,
    pub image: Vec<PathBuf>,
    pub include_files: bool,
    pub strict: bool,
    pub variant: Option<String>,
    pub build_id: Option<String>,
    pub fingerprints: Vec<PathBuf>,
    pub no_fingerprints: bool,
    /// NAME=URL or NAME=DIR: compare the copied library NAME with that git
    /// repository's history (0.5.1).
    pub repo: Vec<String>,
    /// NAME=REF: the branch, tag or commit of NAME's repository to read (default HEAD).
    pub repo_ref: Vec<String>,
    /// Supplier SBOMs (CycloneDX JSON, such as ST's sbom_cdx.json), used beside
    /// any that flashwarden.yaml names or the STM32Cube package folder holds (0.5.2).
    pub supplier_sbom: Vec<PathBuf>,
    /// Read no supplier SBOM at all (0.5.2).
    pub no_supplier_sboms: bool,
    /// Also write the SBOM as CycloneDX 1.6 JSON, firmware.cdx.json (0.6.0).
    pub cyclonedx: bool,
    /// Look up known vulnerabilities and write VEX statements (0.6.0; implies cyclonedx).
    pub cve: bool,
    /// With cve: only the cache and cve_data, no network.
    pub cve_offline: bool,
    /// Vulnerability data files (NVD API 2.0 JSON, OSV JSON, folders of OSV files); implies cve.
    pub cve_data: Vec<PathBuf>,
    /// Online sources to ask: nvd, osv (empty: both).
    pub cve_source: Vec<String>,
    /// Default: flashwarden-out
    pub output: Option<PathBuf>,
}

/// What one scanned image produced.
#[derive(Clone, Debug)]
pub struct ScanRecord {
    pub output: PathBuf,
    /// 0 complete, 2 evidence missing, 3 the strict check failed.
    pub code: i32,
    pub inventory: Inventory,
    pub problems: Vec<String>,
    /// The vulnerability check, when it ran (0.6.0).
    pub vulnerabilities: Option<vulns::Report>,
}

impl ScanOptions {
    /// Whether the vulnerability check runs.
    pub fn cve_wanted(&self) -> bool {
        self.cve || self.cve_offline || !self.cve_data.is_empty()
    }

    fn vuln_options(&self) -> vulns::Options {
        vulns::Options { online: !self.cve_offline, sources: self.cve_source.clone(), data: self.cve_data.clone(), kernel_vulns: self.kernel_vulns.clone() }
    }
}

/// OLD=NEW pairs.
pub fn path_pairs(maps: &[String], message: &str) -> Result<Vec<(String, String)>> {
    maps.iter().map(|m| m.split_once('=').map(|(a, b)| (a.to_string(), b.to_string())).ok_or_else(|| Error::msg(message))).collect()
}

/// Scan as the 'scan' command does and write its files. Returns one record
/// per image.
pub fn run_scan(args: &ScanOptions, quiet: bool) -> Result<Vec<ScanRecord>> {
    let path_map = path_pairs(&args.path_map, "--path-map needs OLD=NEW")?;
    let given: Vec<&str> = [
        ("cubeide", &args.cubeide),
        ("zephyr", &args.zephyr),
        ("make", &args.make),
        ("cmake", &args.cmake),
        ("yocto", &args.yocto),
        ("buildroot", &args.buildroot),
        ("openwrt", &args.openwrt),
    ]
    .iter()
    .filter(|(_, v)| v.is_some())
    .map(|(k, _)| *k)
    .collect();
    if given.len() != 1 {
        return Err(Error::msg("give one of --cubeide, --zephyr, --make, --cmake, --yocto, --buildroot or --openwrt"));
    }
    if let Some(bad) = args.cve_source.iter().find(|s| !vulns::SOURCES.contains(&s.as_str())) {
        return Err(Error::msg(format!("unknown vulnerability source '{bad}' (known: {})", vulns::SOURCES.join(", "))));
    }
    if args.yocto.is_none() && (args.yocto_image.is_some() || args.yocto_cve.is_some() || args.yocto_spdx.is_some() || args.no_yocto_spdx) {
        return Err(Error::msg("--yocto-image, --yocto-cve, --yocto-spdx and --no-yocto-spdx: only with --yocto"));
    }
    if args.yocto.is_none() && args.buildroot.is_none() && args.openwrt.is_none() && (args.kernel_sources.is_some() || args.kernel_vulns.is_some()) {
        return Err(Error::msg("--kernel-sources and --kernel-vulns: only with --yocto, --buildroot or --openwrt"));
    }
    if args.yocto_spdx.is_some() && args.no_yocto_spdx {
        return Err(Error::msg("--yocto-spdx and --no-yocto-spdx: give one or the other"));
    }
    if args.buildroot.is_none() && args.show_info.is_some() {
        return Err(Error::msg("--show-info: only with --buildroot"));
    }
    if args.openwrt.is_none() && (args.openwrt_profile.is_some() || args.openwrt_sbom.is_some()) {
        return Err(Error::msg("--openwrt-profile and --openwrt-sbom: only with --openwrt"));
    }
    if args.yocto.is_some() || args.buildroot.is_some() || args.openwrt.is_some() {
        return Ok(vec![run_linux(args, &path_map, quiet)?]);
    }
    let output = args.output.clone().unwrap_or_else(|| PathBuf::from("flashwarden-out"));
    let kind = if args.make.is_some() {
        Some("make")
    } else if args.cmake.is_some() {
        Some("cmake")
    } else {
        None
    };
    let extra: Vec<&str> = [("--compile-commands", &args.compile_commands), ("--map", &args.map), ("--elf", &args.elf)]
        .iter()
        .filter(|(_, v)| v.is_some())
        .map(|(k, _)| *k)
        .collect();
    if !extra.is_empty() && kind.is_none() {
        return Err(Error::msg(format!("{}: only with --make or --cmake", extra.join(", "))));
    }
    let mut builds: Vec<(Build, PathBuf)> = Vec::new();
    if let Some(kind) = kind {
        let folder = if kind == "make" { args.make.as_ref() } else { args.cmake.as_ref() }.expect("checked above");
        builds.push((
            compiledb::read_build(
                kind,
                folder,
                args.compile_commands.as_deref(),
                args.build_dir.as_deref(),
                args.map.as_deref(),
                args.elf.as_deref(),
                &path_map,
            )?,
            output,
        ));
    } else if let Some(project) = &args.cubeide {
        builds.push((cubeide::read_build(project, args.config.as_deref(), args.build_dir.as_deref(), &path_map)?, output));
    } else if let Some(folder) = &args.zephyr {
        let domains = zephyr::domains(folder)?;
        if domains.len() > 1 && (!args.image.is_empty() || args.build_id.is_some()) {
            return Err(Error::msg("--image and --build-id are ambiguous with sysbuild: scan one image folder"));
        }
        for (name, dir) in domains {
            let out = if name.is_empty() { output.clone() } else { output.join(&name) };
            builds.push((zephyr::read_build(&dir, &path_map)?, out));
        }
    }
    let mut prints = if args.no_fingerprints { IndexMap::new() } else { fingerprints::load(&args.fingerprints, true)? };
    let mut repo_notes = Vec::new();
    for (name, package) in repo_packages(&args.repo, &args.repo_ref, &mut repo_notes)? {
        prints.insert(format!("{}{}", scan::REPO_KEY, name.to_lowercase()), package);
    }
    let (defaults_path, defaults) = read_defaults(args)?;
    let library_paths = library_paths(args, defaults_path.as_deref(), &defaults);
    let library_list = libraries::load(&library_paths)?;
    let mut notes = legacy_folder_notes(args, defaults_path.as_deref(), &library_paths);
    notes.extend(repo_notes);
    let mut records = Vec::new();
    for (build, out) in builds {
        records.push(run_one(args, &build, &out, &prints, defaults_path.as_deref(), &defaults, &library_list, &notes, quiet)?);
    }
    Ok(records)
}

/// Fingerprints made on demand from the repositories named with --repo
/// NAME=URL|DIR, read at --repo-ref NAME=REF (default HEAD).
fn repo_packages(repos: &[String], refs: &[String], notes: &mut Vec<String>) -> Result<Vec<(String, fingerprints::Package)>> {
    let mut wanted: IndexMap<String, String> = IndexMap::new();
    for (name, value) in path_pairs(refs, "--repo-ref needs NAME=REF")? {
        wanted.insert(name.trim().to_lowercase(), value.trim().to_string());
    }
    let mut out: Vec<(String, fingerprints::Package)> = Vec::new();
    for given in repos {
        let (name, place) = given.split_once('=').ok_or_else(|| Error::msg("--repo needs NAME=URL or NAME=DIR"))?;
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::msg("--repo needs NAME=URL or NAME=DIR"));
        }
        if out.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            return Err(Error::msg(format!("--repo {name} is given twice")));
        }
        let repo = upstream::open(place, notes)?;
        let git_ref = wanted.get(&name.to_lowercase()).map(String::as_str).unwrap_or("HEAD");
        out.push((name.to_string(), upstream::package(&repo, name, git_ref)?));
    }
    if let Some(name) = wanted.keys().find(|k| !out.iter().any(|(n, _)| n.to_lowercase() == **k)) {
        return Err(Error::msg(format!("--repo-ref {name}: no --repo {name}=... is given")));
    }
    Ok(out)
}

/// Your defaults.yaml: --defaults, else the one in your config folder.
fn read_defaults(args: &ScanOptions) -> Result<(Option<PathBuf>, Defaults)> {
    if args.no_defaults {
        if args.defaults.is_some() {
            return Err(Error::msg("--defaults and --no-defaults together"));
        }
        return Ok((None, Defaults::default()));
    }
    let path = args.defaults.clone().unwrap_or_else(|| libraries::active_config_dir().0.join("defaults.yaml"));
    if !path.is_file() {
        if args.defaults.is_some() {
            return Err(Error::msg(format!("defaults file not found: {}", path.display())));
        }
        return Ok((None, Defaults::default()));
    }
    let defaults = libraries::load_defaults(&path)?;
    Ok((Some(path), defaults))
}

/// Library lists: those defaults.yaml names (else the libraries folder beside
/// it, or in your config folder, if it exists), then --libraries.
fn library_paths(args: &ScanOptions, defaults_path: Option<&Path>, defaults: &Defaults) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if !args.no_defaults {
        let folder = match defaults_path {
            Some(p) => p.parent().unwrap_or(Path::new(".")).to_path_buf(),
            None => libraries::active_config_dir().0,
        }
        .join("libraries");
        paths = match &defaults.libraries {
            Some(l) => l.clone(),
            None if folder.is_dir() => vec![folder],
            None => Vec::new(),
        };
    }
    paths.extend(args.libraries.iter().cloned());
    paths
}

/// A warning when your defaults or libraries came from the old ~/.config/mcusbom.
fn legacy_folder_notes(args: &ScanOptions, defaults_path: Option<&Path>, library_paths: &[PathBuf]) -> Vec<String> {
    let (folder, old) = libraries::active_config_dir();
    if !old || args.no_defaults || args.defaults.is_some() {
        return Vec::new();
    }
    let top = util::resolve(&folder);
    let used = defaults_path.iter().map(|p| p.to_path_buf()).chain(library_paths.iter().cloned()).any(|p| util::inside(&util::resolve(&p), &top));
    if used {
        vec![libraries::legacy_folder_note(&folder)]
    } else {
        Vec::new()
    }
}

/// The project's settings file: --settings, else flashwarden.yaml, else the
/// old name mcusbom.yaml. Returns it and any warning about the old name.
fn project_settings(given: Option<&Path>, project_dir: &Path) -> (Option<PathBuf>, Vec<String>) {
    if let Some(g) = given {
        return (Some(g.to_path_buf()), Vec::new());
    }
    let new = project_dir.join("flashwarden.yaml");
    let old = project_dir.join(format!("{}.yaml", libraries::OLD_NAME));
    if new.is_file() {
        let notes = if old.is_file() {
            vec![format!(
                "{} is ignored because flashwarden.yaml is there; move anything you still need from it into flashwarden.yaml and delete it",
                util::shown(&old)
            )]
        } else {
            Vec::new()
        };
        return (Some(new), notes);
    }
    if old.is_file() {
        return (Some(old.clone()), vec![format!("settings read from {}, the old name (MCUSBOM); rename it to flashwarden.yaml", util::shown(&old))]);
    }
    (None, Vec::new())
}

/// Scan one image and write its files.
#[allow(clippy::too_many_arguments)]
fn run_one(
    args: &ScanOptions,
    build: &Build,
    output: &Path,
    prints: &IndexMap<String, fingerprints::Package>,
    defaults_path: Option<&Path>,
    defaults: &Defaults,
    library_list: &[Library],
    notes: &[String],
    quiet: bool,
) -> Result<ScanRecord> {
    let (settings_path, settings_notes) = project_settings(args.settings.as_deref(), &build.project_dir);
    let cli = CliValues { supplier: args.supplier.clone(), contact: args.contact.clone(), license: args.license.clone() };
    if let Some(l) = cli.license.as_ref().filter(|l| !l.is_empty()) {
        settings::check_license(l, "--license must be an SPDX licence expression")?;
    }
    let project = settings::load_config(settings_path.as_deref())?;
    let mut config = settings::merge_settings(project, settings_path.as_deref(), defaults, defaults_path, &cli, library_list.to_vec());
    let named: Vec<(PathBuf, String)> = args.supplier_sbom.iter().map(|p| (util::resolve(p), "--supplier-sbom".to_string())).collect();
    config.supplier_sboms = named.into_iter().chain(config.supplier_sboms).collect();
    config.no_supplier_sboms = args.no_supplier_sboms;
    let mut inventory = scan::scan(build, &config, prints)?;
    inventory.warnings.extend(settings_notes);
    inventory.warnings.extend(notes.iter().cloned());
    inventory.images.extend(args.image.iter().map(|p| util::resolve(p)));
    let missing: Vec<String> = inventory.images.iter().filter(|p| !p.is_file()).map(|p| format!("shipped image not found: {}", util::name(p))).collect();
    inventory.incomplete.extend(missing);
    if let Some(v) = args.variant.as_ref().filter(|v| !v.is_empty()) {
        inventory.variant = Some(v.clone());
    }
    scan::identify_build(&mut inventory, build, args.build_id.as_deref());
    let problems = if args.strict { scan::strict_problems(&inventory) } else { Vec::new() };
    let document = spdx3::document(&inventory, build, args.include_files);
    std::fs::create_dir_all(output).map_err(|e| Error::io(output, e))?;
    let target = output.join("firmware.spdx.json");
    write(&target, &spdx3::dumps(&document))?;
    let report = if args.cve_wanted() { Some(vulns::check(&inventory, &config.vex, &args.vuln_options())?) } else { None };
    if args.cyclonedx || report.is_some() {
        write(&output.join("firmware.cdx.json"), &cyclonedx::dumps(&cyclonedx::document(&inventory, build)))?;
    }
    if let Some(r) = &report {
        write(&output.join("firmware.vex.cdx.json"), &cyclonedx::dumps(&vulns::vex_cyclonedx(r, &inventory, build)))?;
        write(&output.join("firmware.openvex.json"), &(util::dumps(&vulns::openvex(r, &inventory, build), 2, false) + "\n"))?;
    } else if !config.vex.is_empty() && !quiet {
        eprintln!("flashwarden: note: flashwarden.yaml has vex entries; they are used with --cve");
    }
    let summary_text = summary_with(&inventory, &problems, report.as_ref());
    write(&output.join("summary.md"), &summary_text)?;
    write(&output.join("evidence.json"), &util::dumps(&evidence(&inventory), 1, true))?;
    let code = if !problems.is_empty() {
        3
    } else if !inventory.incomplete.is_empty() {
        2
    } else {
        0
    };
    let mut record = scan_record(&inventory, &problems, code);
    if let Some(r) = &report {
        record["vulnerabilities"] = vulns::record(r);
    }
    write(&output.join("scan.json"), &util::dumps(&record, 1, true))?;
    if !quiet {
        println!("{summary_text}");
        println!("Wrote {} (share) and {} (keep: lists your files)", target.display(), output.join("evidence.json").display());
        if args.cyclonedx || report.is_some() {
            println!("Wrote {} (CycloneDX 1.6)", output.join("firmware.cdx.json").display());
        }
        if report.is_some() {
            println!("Wrote {} and {} (VEX)", output.join("firmware.vex.cdx.json").display(), output.join("firmware.openvex.json").display());
        }
        for hint in &inventory.hints {
            eprintln!("flashwarden: note: {hint}");
        }
    }
    if !problems.is_empty() {
        eprintln!("flashwarden: strict check failed for {}:", output.display());
        for problem in &problems {
            eprintln!("  - {problem}");
        }
    }
    Ok(ScanRecord { output: output.to_path_buf(), code, inventory, problems, vulnerabilities: report })
}

/// Options that only firmware builds use: given for a Linux image, they are an error.
fn firmware_only(args: &ScanOptions) -> Vec<&'static str> {
    [
        ("--config", args.config.is_some()),
        ("--build-dir", args.build_dir.is_some()),
        ("--compile-commands", args.compile_commands.is_some()),
        ("--map", args.map.is_some()),
        ("--elf", args.elf.is_some()),
        ("--include-files", args.include_files),
        ("--fingerprints", !args.fingerprints.is_empty()),
        ("--repo", !args.repo.is_empty()),
        ("--repo-ref", !args.repo_ref.is_empty()),
        ("--supplier-sbom", !args.supplier_sbom.is_empty()),
        ("--path-map", !args.path_map.is_empty()),
    ]
    .iter()
    .filter(|(_, set)| *set)
    .map(|(n, _)| *n)
    .collect()
}

/// Scan a Linux image built with Yocto, Buildroot (0.7.0) or OpenWrt (0.7.2)
/// and write its files: the same files as for firmware.
fn run_linux(args: &ScanOptions, _path_map: &[(String, String)], quiet: bool) -> Result<ScanRecord> {
    let wrong = firmware_only(args);
    if !wrong.is_empty() {
        return Err(Error::msg(format!("{}: only for firmware builds, not with --yocto, --buildroot or --openwrt", wrong.join(", "))));
    }
    let output = args.output.clone().unwrap_or_else(|| PathBuf::from("flashwarden-out"));
    let image = match (&args.yocto, &args.buildroot) {
        _ if args.openwrt.is_some() => openwrt::read_openwrt(
            args.openwrt.as_deref().unwrap_or(Path::new(".")),
            &openwrt::OpenwrtOptions { profile: args.openwrt_profile.clone(), sbom: args.openwrt_sbom.clone() },
        )?,
        (Some(p), _) => linux::read_yocto_with(
            p,
            &linux::YoctoOptions {
                image: args.yocto_image.clone(),
                cve_json: args.yocto_cve.clone(),
                spdx: args.yocto_spdx.clone(),
                no_spdx: args.no_yocto_spdx,
            },
        )?,
        (_, Some(p)) => linux::read_buildroot(p, args.show_info.as_deref())?,
        _ => return Err(Error::msg("give --yocto, --buildroot or --openwrt")),
    };
    let mut image = image;
    if let Some(list) = &args.kernel_sources {
        let given = crate::kernel::from_list(&util::resolve(list))?;
        image.inputs.retain(|(what, _)| what != "kernel compiled sources");
        image.hints.retain(|h| !h.contains("--kernel-sources"));
        image.inputs.push(("kernel compiled sources".into(), given.path.clone()));
        image.kernel_sources = Some(given);
    }
    let build = image.build.clone();
    let (settings_path, settings_notes) = project_settings(args.settings.as_deref(), &build.project_dir);
    let cli = CliValues { supplier: args.supplier.clone(), contact: args.contact.clone(), license: args.license.clone() };
    if let Some(l) = cli.license.as_ref().filter(|l| !l.is_empty()) {
        settings::check_license(l, "--license must be an SPDX licence expression")?;
    }
    let (defaults_path, defaults) = read_defaults(args)?;
    let project = settings::load_config(settings_path.as_deref())?;
    let config = settings::merge_settings(project, settings_path.as_deref(), &defaults, defaults_path.as_deref(), &cli, Vec::new());
    let mut warnings = image.warnings.clone();
    let supplier = config.supplier.clone().unwrap_or_else(|| "NOASSERTION".into());
    if supplier == "NOASSERTION" {
        warnings
            .push("no supplier set; add 'supplier' to ~/.config/flashwarden/defaults.yaml (every project) or to a flashwarden.yaml in the build folder".into());
    }
    let mut components = image.components.clone();
    for o in &config.overrides {
        let hits: Vec<usize> = (0..components.len())
            .filter(|&i| o.component.as_deref().is_some_and(|c| c.eq_ignore_ascii_case(&components[i].name) || c == components[i].key))
            .collect();
        if hits.is_empty() {
            warnings.push(format!("override for '{}' matched no component", o.component.as_deref().unwrap_or("None")));
        }
        for i in hits {
            let comp = &mut components[i];
            if let Some(v) = &o.version {
                comp.notes.push(format!("version set in flashwarden.yaml (the build says: {})", comp.version.as_deref().unwrap_or("None")));
                comp.version = Some(v.clone());
                comp.cve_version = None;
                comp.version_from = Some("settings".into());
                comp.version_detail = None;
                let with = |c: &str| match vulns::cpe_parts(c) {
                    Some(_) => {
                        let mut fields: Vec<String> = c.split(':').map(String::from).collect();
                        fields[5] = v.replace(':', "\\:");
                        fields.join(":")
                    }
                    None => c.to_string(),
                };
                comp.cpe = comp.cpe.as_deref().map(with);
                comp.more_cpes = comp.more_cpes.iter().map(|c| with(c)).collect();
            }
            if let Some(l) = &o.license {
                comp.concluded_license = Some(l.clone());
                comp.concluded_from = Some("settings".into());
            }
        }
    }
    let mut inventory = Inventory {
        product: config.product.clone().unwrap_or_else(|| image.product.clone()),
        version: config.version.clone(),
        supplier,
        components,
        warnings,
        incomplete: image.incomplete.clone(),
        depends: image.depends.clone(),
        contact: config.contact.clone(),
        variant: config.variant.clone(),
        settings_from: config.from.clone(),
        license: config.license.clone(),
        hints: image.hints.clone(),
        system: Some(image.system.clone()),
        target_arch: Some(image.arch.clone()),
        inputs: image.inputs.clone(),
        kernel_sources: image.kernel_sources.clone(),
        ..Default::default()
    };
    inventory.warnings.extend(settings_notes);
    inventory.images.extend(args.image.iter().map(|p| util::resolve(p)));
    let missing: Vec<String> = inventory.images.iter().filter(|p| !p.is_file()).map(|p| format!("shipped image not found: {}", util::name(p))).collect();
    inventory.incomplete.extend(missing);
    if let Some(v) = args.variant.as_ref().filter(|v| !v.is_empty()) {
        inventory.variant = Some(v.clone());
    }
    identify_image(&mut inventory, &build, args.build_id.as_deref());
    let problems = if args.strict { scan::strict_problems(&inventory) } else { Vec::new() };
    let document = spdx3::document(&inventory, &build, false);
    std::fs::create_dir_all(&output).map_err(|e| Error::io(&output, e))?;
    let target = output.join("firmware.spdx.json");
    write(&target, &spdx3::dumps(&document))?;
    let report = if args.cve_wanted() {
        let lookups = inventory
            .components
            .iter()
            .flat_map(|c| c.cpe.iter().chain(c.more_cpes.iter()))
            .filter_map(|c| vulns::cpe_parts(c))
            .map(|(v, p, _)| (v, p))
            .collect::<BTreeSet<_>>()
            .len();
        if !quiet
            && !args.cve_offline
            && lookups > 20
            && std::env::var("NVD_API_KEY").map_or(true, |k| k.trim().is_empty())
            && !args.cve_source.iter().all(|s| s == "osv")
        {
            eprintln!(
                "flashwarden: note: {lookups} CPE products to look up in the NVD; without NVD_API_KEY the NVD allows one request every 6 seconds, so this can take {} minutes or more (answers are cached for {} hours)",
                lookups / 10 + 1,
                vulns::MAX_AGE_HOURS
            );
        }
        let r = vulns::check(&inventory, &config.vex, &args.vuln_options())?;
        if !quiet {
            for h in &r.hints {
                eprintln!("flashwarden: note: {h}");
            }
        }
        Some(r)
    } else {
        None
    };
    if args.cyclonedx || report.is_some() {
        write(&output.join("firmware.cdx.json"), &cyclonedx::dumps(&cyclonedx::document(&inventory, &build)))?;
    }
    if let Some(r) = &report {
        write(&output.join("firmware.vex.cdx.json"), &cyclonedx::dumps(&vulns::vex_cyclonedx(r, &inventory, &build)))?;
        write(&output.join("firmware.openvex.json"), &(util::dumps(&vulns::openvex(r, &inventory, &build), 2, false) + "\n"))?;
    } else if !config.vex.is_empty() && !quiet {
        eprintln!("flashwarden: note: flashwarden.yaml has vex entries; they are used with --cve");
    }
    let summary_text = summary_with(&inventory, &problems, report.as_ref());
    write(&output.join("summary.md"), &summary_text)?;
    write(&output.join("evidence.json"), &util::dumps(&evidence(&inventory), 1, true))?;
    let code = if !problems.is_empty() {
        3
    } else if !inventory.incomplete.is_empty() {
        2
    } else {
        0
    };
    let mut record = scan_record(&inventory, &problems, code);
    if let Some(r) = &report {
        record["vulnerabilities"] = vulns::record(r);
    }
    write(&output.join("scan.json"), &util::dumps(&record, 1, true))?;
    if !quiet {
        println!("{summary_text}");
        println!("Wrote {} (share) and {} (the packages, by recipe)", target.display(), output.join("evidence.json").display());
        if args.cyclonedx || report.is_some() {
            println!("Wrote {} (CycloneDX 1.6)", output.join("firmware.cdx.json").display());
        }
        if report.is_some() {
            println!("Wrote {} and {} (VEX)", output.join("firmware.vex.cdx.json").display(), output.join("firmware.openvex.json").display());
        }
        for hint in &inventory.hints {
            eprintln!("flashwarden: note: {hint}");
        }
    }
    if !problems.is_empty() {
        eprintln!("flashwarden: strict check failed for {}:", output.display());
        for problem in &problems {
            eprintln!("  - {problem}");
        }
    }
    Ok(ScanRecord { output, code, inventory, problems, vulnerabilities: report })
}

/// A Linux image's build ID: --build-id, else the SHA-256 of the first
/// image file the build wrote (0.7.0).
fn identify_image(inventory: &mut Inventory, build: &Build, given: Option<&str>) {
    if let Some(g) = given.filter(|g| !g.is_empty()) {
        inventory.build_id = Some(g.to_string());
        inventory.build_id_from = Some("--build-id".into());
    } else if let Some(first) = build.outputs.iter().chain(inventory.images.iter()).find(|p| p.is_file()) {
        inventory.build_id = Some(format!("sha256:{}", util::sha256_file(first).unwrap_or_default()));
        inventory.build_id_from = Some(format!("SHA-256 of {}", util::name(first)));
    }
}

fn write(path: &Path, text: &str) -> Result<()> {
    std::fs::write(path, text).map_err(|e| Error::io(path, e))
}

fn or_empty(value: Option<u64>) -> String {
    value.map(|v| v.to_string()).unwrap_or_default()
}

/// summary.md: what a person reads after a scan.
pub fn summary(inventory: &Inventory, strict: &[String]) -> String {
    summary_with(inventory, strict, None)
}

/// summary.md with the vulnerability check's section, when it ran (0.6.0).
pub fn summary_with(inventory: &Inventory, strict: &[String], vulnerabilities: Option<&vulns::Report>) -> String {
    if inventory.system.is_some() {
        return linux_summary(inventory, strict, vulnerabilities);
    }
    let mut rows = vec![
        "| Component | Version | Type | Evidence | Files | Bytes linked | Licence | Licence from |".to_string(),
        "| --- | --- | --- | --- | --- | --- | --- | --- |".to_string(),
    ];
    for c in &inventory.components {
        let version =
            format!("{}{}", c.version.as_deref().unwrap_or("unknown"), if c.version_from.as_deref() == Some("inferred") { " (inferred)" } else { "" });
        rows.push(format!(
            "| {} | {version} | {} | {} | {} | {} | {} | {} |",
            c.name,
            c.category,
            c.evidence_level(),
            c.files.len(),
            or_empty(c.linked_bytes),
            c.shown_license(),
            c.license_from()
        ));
    }
    let mut head = vec![
        format!("- Variant: {}", inventory.variant.as_deref().unwrap_or("not set")),
        format!(
            "- Build ID: {}{}",
            inventory.build_id.as_deref().unwrap_or("none"),
            if inventory.build_id.is_some() { format!(" (from {})", inventory.build_id_from.as_deref().unwrap_or("None")) } else { String::new() }
        ),
        format!("- ELF SHA-256: {}", inventory.firmware_sha256.as_deref().unwrap_or("no ELF found")),
    ];
    for (key, label, value) in [
        ("supplier", "Supplier", Some(inventory.supplier.clone())),
        ("contact", "Contact", inventory.contact.clone()),
        ("license", "Licence of your code", inventory.license.clone()),
    ] {
        match (inventory.settings_from.get(key).filter(|w| !w.is_empty()), value.filter(|v| !v.is_empty())) {
            (Some(place), Some(v)) => head.push(format!("- {label}: {v} (from {place})")),
            _ => head.push(format!("- {label}: not set")),
        }
    }
    for used in &inventory.supplier_sboms {
        let by = used.supplier.as_ref().map(|s| format!(" by {s}")).unwrap_or_default();
        let what = match (&used.problem, used.used_for.is_empty()) {
            (Some(p), _) if p.starts_with("not used") => p.clone(),
            (Some(p), true) => format!("matched no component; {p}"),
            (Some(p), false) => format!("compared with {}; {p}", used.used_for.join(", ")),
            (None, true) => "matched no component".into(),
            (None, false) => format!("used for {}", used.used_for.join(", ")),
        };
        head.push(format!("- Supplier SBOM: {}{by} ({}, from {}): {what}", used.package, used.file, used.from));
    }
    let mut parts = vec![format!("# SBOM summary: {}", inventory.product), String::new()];
    parts.extend(head);
    parts.push(String::new());
    parts.extend(rows);
    let by_hand: Vec<_> = inventory.components.iter().filter(|c| c.cve_check() == Some("by hand")).collect();
    if !by_hand.is_empty() {
        parts.extend([
            String::new(),
            "## Check by hand for known vulnerabilities".into(),
            String::new(),
            "These have no version, so a vulnerability (CVE) database cannot be matched to them. Check each one's security advisories and fixes against your copy:".into(),
            String::new(),
        ]);
        parts.extend(by_hand.iter().map(|c| format!("- {}: {}", c.name, c.cve_hint())));
    }
    if let Some(r) = vulnerabilities {
        parts.extend(vulns::summary_lines(r));
    }
    let modified: Vec<_> = inventory.components.iter().filter_map(|c| c.modified.as_ref().map(|m| (c, m))).collect();
    if !modified.is_empty() {
        parts.extend([
            String::new(),
            "## Modified copies".into(),
            String::new(),
            "These copied libraries have files that differ from the copy they were taken from. A fix list (CVE) for the original may not cover the changed files, and the changes are yours to check:".into(),
            String::new(),
        ]);
        parts.extend(modified.iter().map(|(c, m)| format!("- {}: {}", c.name, m.describe())));
    }
    let binaries: Vec<_> = inventory.components.iter().filter(|c| c.binary_only()).collect();
    if !binaries.is_empty() {
        parts.extend([
            String::new(),
            "## Binary-only components".into(),
            String::new(),
            "Their source is not part of the build, so a vulnerability check can match only the version and identifiers declared for them, not what of them is linked; whether a known vulnerability affects the firmware needs the vendor's advisory. Declare each under 'opaque' in flashwarden.yaml, or record it with 'flashwarden library NAME --archive FILE':".into(),
            String::new(),
            "| Component | File | SHA-256 | Version | Declared in | Bytes linked |".into(),
            "| --- | --- | --- | --- | --- | --- |".into(),
        ]);
        for c in binaries {
            parts.push(format!(
                "| {} | {} | {} | {} | {} | {} |",
                c.name,
                c.archive.as_deref().unwrap_or(if c.shipped.as_deref() == Some("separately") { "shipped separately" } else { "" }),
                c.sha256.as_deref().map(|s| s[..s.len().min(16)].to_string() + "…").unwrap_or_else(|| "unknown".into()),
                c.version.as_deref().unwrap_or("unknown"),
                c.declared_by(),
                or_empty(c.linked_bytes)
            ));
        }
    }
    if !inventory.out_of_scope.is_empty() {
        parts.extend([
            String::new(),
            "## Left out of scope".into(),
            String::new(),
            "flashwarden.yaml marks these folders out of scope. Their compiled files that are not in the image are left out of the SBOM; any that are in the image stay in it:".into(),
            String::new(),
            "| Folder | Reason | Files left out | Files kept (in the image) |".into(),
            "| --- | --- | --- | --- |".into(),
        ]);
        for row in &inventory.out_of_scope {
            parts.push(format!(
                "| {} | {} | {} | {} |",
                row.folder,
                row.reason.as_deref().unwrap_or(""),
                row.left_out,
                if row.unknown { format!("{} (no linker map: not known)", row.kept) } else { row.kept.to_string() }
            ));
        }
    }
    if !inventory.libraries.is_empty() {
        parts.extend([
            String::new(),
            "## Libraries from your library list".into(),
            String::new(),
            "| Library | Folder | Found by | Used | Since recorded |".into(),
            "| --- | --- | --- | --- | --- |".into(),
        ]);
        for lib in &inventory.libraries {
            parts.push(format!(
                "| {} | {} | {} | {} | {} |",
                lib.name,
                lib.folder,
                lib.how,
                if lib.used { "yes" } else { "no: the project's flashwarden.yaml names it" },
                lib.drift.as_ref().map(|d| d.short()).unwrap_or_else(|| "no files recorded".into())
            ));
        }
    }
    if !inventory.folders.is_empty() {
        parts.extend([
            String::new(),
            "## Your code by folder".into(),
            String::new(),
            "Check that each folder is yours. A folder that is someone else's code belongs under 'vendored' in flashwarden.yaml, or in your library list if you copy it into other projects too.".into(),
            String::new(),
            "| Folder | Files | Bytes linked | Licences | Copyright lines |".into(),
            "| --- | --- | --- | --- | --- |".into(),
        ]);
        for row in &inventory.folders {
            let mut holders = row.holders.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
            if row.holders.len() > 4 {
                holders += &format!(" and {} more", row.holders.len() - 4);
            }
            let licenses = row.licenses.iter().cloned().collect::<Vec<_>>().join(", ");
            parts.push(format!(
                "| {} | {} | {} | {} | {} |",
                row.folder,
                row.files,
                or_empty(row.bytes),
                if licenses.is_empty() { "none stated".to_string() } else { licenses },
                if holders.is_empty() { "none".to_string() } else { holders }
            ));
        }
    }
    if !inventory.templates.is_empty() {
        parts.extend([
            String::new(),
            "Library configuration templates in your code. They hold your settings; their licence and copyright header is the library's and is not counted as yours:".into(),
            String::new(),
        ]);
        for t in &inventory.templates {
            let header: Vec<String> = t.license.iter().cloned().chain(t.holders.iter().cloned()).filter(|x| !x.is_empty()).collect();
            let header = if header.is_empty() { "no header".to_string() } else { header.join(", ") };
            parts.push(format!("- {}: {} template ({header})", t.file, t.library));
        }
    }
    for (title, items) in [("Strict check failed", strict), ("Scan incomplete", &inventory.incomplete[..]), ("Warnings", &inventory.warnings[..])] {
        if !items.is_empty() {
            parts.extend([String::new(), format!("## {title}"), String::new()]);
            parts.extend(items.iter().map(|x| format!("- {x}")));
        }
    }
    parts.join("\n") + "\n"
}

/// Up to `n` names, and how many more.
fn some_of(names: &[String], n: usize) -> String {
    let mut text = names.iter().take(n).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > n {
        text += &format!(" and {} more", names.len() - n);
    }
    text
}

/// summary.md for a Linux image (0.7.0).
fn linux_summary(inventory: &Inventory, strict: &[String], vulnerabilities: Option<&vulns::Report>) -> String {
    let system = inventory.system.as_deref().unwrap_or("Linux");
    let mut parts = vec![format!("# SBOM summary: {}", inventory.product), String::new()];
    parts.push(format!("- Linux image built with {system}; target processor: {}", inventory.target_arch.as_deref().unwrap_or("unknown")));
    for (what, file) in &inventory.inputs {
        parts.push(format!("- Read: {what} ({file})"));
    }
    parts.push(format!("- Variant: {}", inventory.variant.as_deref().unwrap_or("not set")));
    parts.push(format!(
        "- Build ID: {}{}",
        inventory.build_id.as_deref().unwrap_or("none"),
        if inventory.build_id.is_some() { format!(" (from {})", inventory.build_id_from.as_deref().unwrap_or("None")) } else { String::new() }
    ));
    for (key, label, value) in [("supplier", "Supplier", Some(inventory.supplier.clone())), ("contact", "Contact", inventory.contact.clone())] {
        match (inventory.settings_from.get(key).filter(|w| !w.is_empty()), value.filter(|v| !v.is_empty() && v != "NOASSERTION")) {
            (Some(place), Some(v)) => parts.push(format!("- {label}: {v} (from {place})")),
            _ => parts.push(format!("- {label}: not set")),
        }
    }
    let with_cpe = inventory.components.iter().filter(|c| c.cpe.is_some()).count();
    // Yocto groups an image's packages by recipe; Buildroot's packages are the components
    let grouped = inventory.components.iter().any(|c| !c.packages.is_empty());
    parts.extend([
        String::new(),
        format!("{} component(s) in the image, {with_cpe} with a CPE to look up known vulnerabilities by.", inventory.components.len()),
        String::new(),
        if grouped { "| Component | Version | Packages in the image | Licence | CPE |" } else { "| Component | Version | Licence | CPE |" }.into(),
        if grouped { "| --- | --- | --- | --- | --- |" } else { "| --- | --- | --- | --- |" }.into(),
    ]);
    for c in &inventory.components {
        let names: Vec<String> = c.packages.iter().map(|p| p.name.clone()).collect();
        let cpes: Vec<String> =
            c.cpe.iter().chain(c.more_cpes.iter()).filter_map(|x| vulns::cpe_parts(x)).map(|(v, p, _)| if v == "*" { p } else { format!("{v}:{p}") }).collect();
        let packages = if grouped { format!(" {} |", some_of(&names, 3)) } else { String::new() };
        parts.push(format!(
            "| {} | {} |{packages} {} | {} |",
            c.name,
            c.version.as_deref().unwrap_or("unknown"),
            c.shown_license().replace('|', "/"),
            if cpes.is_empty() { "none".to_string() } else { cpes.join(", ") }
        ));
    }
    let by_hand: Vec<_> = inventory.components.iter().filter(|c| c.cve_check() == Some("by hand")).collect();
    if !by_hand.is_empty() {
        parts.extend([
            String::new(),
            "## Check by hand for known vulnerabilities".into(),
            String::new(),
            "These have no version, so a vulnerability (CVE) database cannot be matched to them:".into(),
            String::new(),
        ]);
        parts.extend(by_hand.iter().map(|c| format!("- {}: {}", c.name, c.cve_hint())));
    }
    if let Some(r) = vulnerabilities {
        parts.extend(vulns::summary_lines(r));
    }
    for (title, items) in [("Strict check failed", strict), ("Scan incomplete", &inventory.incomplete[..]), ("Warnings", &inventory.warnings[..])] {
        if !items.is_empty() {
            parts.extend([String::new(), format!("## {title}"), String::new()]);
            parts.extend(items.iter().map(|x| format!("- {x}")));
        }
    }
    parts.join("\n") + "\n"
}

/// evidence.json: every file of every component, with its hash and class;
/// for a Linux image, every package in it, by recipe (0.7.0).
pub fn evidence(inventory: &Inventory) -> Value {
    let mut rows = Vec::new();
    if inventory.system.is_some() {
        for c in &inventory.components {
            for p in &c.packages {
                rows.push(json!({
                    "component": c.name, "version": c.version, "package": p.name, "package_version": p.version,
                    "license": p.license, "deployed_files": p.files, "layer": c.layer, "cpe": c.cpe,
                }));
            }
        }
        return Value::Array(rows);
    }
    for c in &inventory.components {
        let mut files: Vec<_> = c.files.values().collect();
        files.sort_by(|a, b| a.name.cmp(&b.name));
        for f in files {
            let mut row = json!({
                "component": c.name, "version": c.version, "evidence": c.evidence_level(),
                "version_from": c.version_from, "version_detail": c.version_detail,
                "file": f.name, "sha256": f.sha256, "kind": f.kind, "class": f.classification,
                "linked": f.linked, "license": f.license, "copyright": f.copyrights,
                "license_from": c.license_from(), "cve_check": c.cve_check(),
                "origin": c.origin(),
            });
            // Only on the changed files of a modified copy (0.5.1).
            if c.modified.as_ref().is_some_and(|m| m.files.contains(&f.name)) {
                row["modified"] = json!(true);
            }
            rows.push(row);
        }
    }
    Value::Array(rows)
}

/// What summary.md says, as data (scan.json): for scripts, CI and a GUI.
pub fn scan_record(inventory: &Inventory, problems: &[String], code: i32) -> Value {
    let components: Vec<Value> = inventory
        .components
        .iter()
        .map(|c| {
            let mut row = json!({
                "name": c.name, "version": c.version, "version_from": c.version_from,
                "category": c.category, "evidence": c.evidence_level(), "files": c.files.len(),
                "linked_bytes": c.linked_bytes, "license": c.shown_license(),
                "license_from": c.license_from(), "cve_check": c.cve_check(), "commit": c.commit,
                "origin": c.origin(),
            });
            // Keys added in 0.5.1, present only when they say something.
            if let Some(commit) = &c.upstream_commit {
                row["upstream_commit"] = json!(commit);
            }
            if let Some(m) = &c.modified {
                row["modified"] = json!({"against": m.against, "files": m.files, "compared": m.compared});
            }
            // Keys added in 0.5.2, present only when they say something.
            if c.binary_only() {
                row["binary_only"] = json!(true);
                row["sha256"] = json!(c.sha256);
                row["declared_by"] = json!(c.declared_by());
            }
            if let Some(m) = &c.supplier_sbom {
                row["supplier_sbom"] = json!({"sbom": m.sbom, "name": m.name, "version": m.version});
            }
            // Linux images (0.7.0)
            if inventory.system.is_some() {
                row["cpe"] = json!(c.cpe.iter().chain(c.more_cpes.iter()).collect::<Vec<_>>());
                row["layer"] = json!(c.layer);
                row["packages"] = json!(c.packages.iter().map(|p| p.name.clone()).collect::<Vec<_>>());
            }
            row
        })
        .collect();
    let libraries: Vec<Value> = inventory
        .libraries
        .iter()
        .map(|l| {
            json!({
                "name": l.name, "folder": l.folder, "found_by": l.how, "used": l.used,
                "since_recorded": l.drift.as_ref().map(|d| json!({
                    "status": d.short(), "changed": d.changed, "added": d.added, "missing": d.missing,
                    "folder_sha256": d.digest, "whole_folder": d.whole_folder,
                })),
            })
        })
        .collect();
    let mut record = json!({
        "format": "flashwarden-scan/1", "flashwarden": VERSION, "exit_code": code,
        "product": inventory.product, "variant": inventory.variant,
        "build_id": inventory.build_id, "build_id_from": inventory.build_id_from,
        "elf_sha256": inventory.firmware_sha256,
        "supplier": inventory.supplier, "contact": inventory.contact,
        "license": inventory.license,
        "components": components,
        "strict_problems": problems, "incomplete": inventory.incomplete,
        "warnings": inventory.warnings,
    });
    if !libraries.is_empty() {
        record["libraries"] = Value::Array(libraries);
    }
    if let Some(system) = &inventory.system {
        record["system"] = json!(system);
        record["target_arch"] = json!(inventory.target_arch);
        record["inputs"] = Value::Array(inventory.inputs.iter().map(|(w, f)| json!({"what": w, "file": f})).collect());
    }
    if !inventory.supplier_sboms.is_empty() {
        record["supplier_sboms"] = Value::Array(
            inventory
                .supplier_sboms
                .iter()
                .map(|u| {
                    json!({"file": u.file, "sha256": u.sha256, "package": u.package, "supplier": u.supplier,
                           "from": u.from, "used_for": u.used_for, "problem": u.problem})
                })
                .collect(),
        );
    }
    if !inventory.out_of_scope.is_empty() {
        record["out_of_scope"] = Value::Array(
            inventory
                .out_of_scope
                .iter()
                .map(|r| json!({"folder": r.folder, "reason": r.reason, "left_out": r.left_out, "kept": r.kept, "linked_known": !r.unknown}))
                .collect(),
        );
    }
    record
}

/// The options of `flashwarden library`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LibraryOptions {
    pub name: String,
    pub folder: Option<PathBuf>,
    pub evidence: Option<PathBuf>,
    pub component: Option<String>,
    pub folder_name: Vec<String>,
    pub version: Option<String>,
    pub supplier: Option<String>,
    pub license: Option<String>,
    pub source: Option<String>,
    pub copied_on: Option<String>,
    pub purl: Option<String>,
    pub cpe: Option<String>,
    pub replace: bool,
    pub output: Option<PathBuf>,
    /// A git URL or local clone to compare the copy with (0.5.1; needs `folder`).
    pub repo: Option<String>,
    /// Branch, tag or commit of `repo` to read (default HEAD).
    pub repo_ref: Option<String>,
    /// Prebuilt library or object files of a binary-only library (0.5.2):
    /// their names and SHA-256s are recorded under 'archives'.
    pub archive: Vec<PathBuf>,
}

/// What `flashwarden library` recorded.
#[derive(Clone, Debug)]
pub struct LibraryResult {
    pub entry: libraries::Entry,
    pub output: PathBuf,
    pub files: usize,
    pub added: usize,
    /// What the comparison with `repo` found, as lines for a person.
    pub upstream: Vec<String>,
    /// Where a confident comparison placed the copy.
    pub origin: Option<upstream::Origin>,
}

fn entry_yaml(entry: &libraries::Entry) -> Yaml {
    let s = |v: &Option<String>| v.clone().map(Yaml::Str).unwrap_or(Yaml::Null);
    let mut items = vec![
        (Yaml::Str("name".into()), Yaml::Str(entry.name.clone())),
        (Yaml::Str("folders".into()), Yaml::List(entry.folders.iter().cloned().map(Yaml::Str).collect())),
    ];
    for (k, v) in [
        ("version", &entry.version),
        ("supplier", &entry.supplier),
        ("license", &entry.license),
        ("source", &entry.source),
        ("copied_on", &entry.copied_on),
        ("purl", &entry.purl),
        ("cpe", &entry.cpe),
        ("repo", &entry.repo),
        ("commit", &entry.commit),
    ] {
        items.push((Yaml::Str(k.into()), s(v)));
    }
    let files = entry.files.iter().map(|(rel, values)| (Yaml::Str(rel.clone()), Yaml::List(values.iter().cloned().map(Yaml::Str).collect()))).collect();
    items.push((Yaml::Str("files".into()), Yaml::Map(files)));
    items.push((Yaml::Str("modified".into()), Yaml::List(entry.modified.iter().cloned().map(Yaml::Str).collect())));
    items.push((Yaml::Str("folder_sha256".into()), Yaml::List(entry.folder_sha256.iter().cloned().map(Yaml::Str).collect())));
    let archives = entry.archives.iter().map(|(f, values)| (Yaml::Str(f.clone()), Yaml::List(values.iter().cloned().map(Yaml::Str).collect()))).collect();
    items.push((Yaml::Str("archives".into()), Yaml::Map(archives)));
    if entry.folders.is_empty() {
        items.retain(|(k, _)| k.key_text() != "folders");
    }
    Yaml::Map(items)
}

/// Record a library you copy into projects, so any scan recognises it.
/// Notes for the person (where it was written from) go to `notes`.
pub fn record_library(args: &LibraryOptions, notes: &mut Vec<String>) -> Result<LibraryResult> {
    if args.name.trim().is_empty() {
        return Err(Error::msg("give the library a name"));
    }
    if args.repo.is_some() && args.folder.is_none() {
        return Err(Error::msg("--repo compares the files themselves: give the library's folder with --folder"));
    }
    if args.repo_ref.is_some() && args.repo.is_none() {
        return Err(Error::msg("--ref: only with --repo"));
    }
    let (files, folders): (IndexMap<String, String>, Vec<String>) = match (&args.folder, &args.evidence) {
        (Some(folder), _) => {
            if !folder.is_dir() {
                return Err(Error::msg(format!("not a folder: {}", folder.display())));
            }
            let folders = if args.folder_name.is_empty() { vec![util::name(&util::resolve(folder))] } else { args.folder_name.clone() };
            (libraries::code_files(folder)?, folders)
        }
        (None, Some(evidence)) => {
            let component = args.component.clone().unwrap_or_else(|| args.name.clone());
            let text = util::read_text(evidence).map_err(|e| Error::io(evidence, e))?;
            let rows: Value = serde_json::from_str(&text).map_err(|e| Error::msg(format!("{e}")))?;
            let Some(rows) = rows.as_array() else {
                return Err(Error::msg(format!("{}: not an evidence.json from flashwarden", evidence.display())));
            };
            let mut files = IndexMap::new();
            for r in rows.iter().filter(|r| r.is_object()) {
                let file = r.get("file").map(compiledb::py_str).unwrap_or_default();
                let sha = r.get("sha256").and_then(Value::as_str).filter(|s| !s.is_empty());
                if r.get("component").and_then(Value::as_str) == Some(component.as_str()) && !file.starts_with("external/") {
                    if let Some(sha) = sha {
                        files.insert(file, sha.to_string());
                    }
                }
            }
            if files.is_empty() {
                let names: std::collections::BTreeSet<String> =
                    rows.iter().filter(|r| r.is_object()).map(|r| r.get("component").map(compiledb::py_str).unwrap_or_else(|| "None".into())).collect();
                return Err(Error::msg(format!(
                    "no component '{component}' in {}; it has: {}",
                    evidence.display(),
                    names.into_iter().collect::<Vec<_>>().join(", ")
                )));
            }
            let folders = if args.folder_name.is_empty() { vec![args.name.clone()] } else { args.folder_name.clone() };
            (files, folders)
        }
        (None, None) if !args.archive.is_empty() => (IndexMap::new(), Vec::new()),
        (None, None) => return Err(Error::msg("give --folder, --evidence or --archive")),
    };
    if files.is_empty() && args.archive.is_empty() {
        return Err(Error::msg("no source or header files found to record"));
    }
    let mut archives: IndexMap<String, String> = IndexMap::new();
    for file in &args.archive {
        if !file.is_file() {
            return Err(Error::msg(format!("not a file: {}", file.display())));
        }
        let name = util::name(file);
        if !matches!(util::suffix(file).to_lowercase().as_str(), ".a" | ".lib" | ".o" | ".obj") {
            notes.push(format!("Note: {name} is not a .a, .lib, .o or .obj file; scans recognise only files the linker map lists"));
        }
        archives.insert(name, util::sha256_file(file).map_err(|e| Error::io(file, e))?);
    }
    let stem = regex::Regex::new(r"[^A-Za-z0-9._-]+").expect("pattern").replace_all(&args.name, "-").trim_matches(['.', '-']).to_string();
    let stem = if stem.is_empty() { "library".to_string() } else { stem };
    let (folder, old_folder) = libraries::active_config_dir();
    let output = args.output.clone().unwrap_or_else(|| folder.join("libraries").join(format!("{stem}.yaml")));
    if old_folder && args.output.is_none() {
        notes.push(format!("Note: {}", libraries::legacy_folder_note(&folder)));
    }
    let mut entry = libraries::Entry { name: args.name.clone(), ..Default::default() };
    let mut old_folders: Vec<String> = Vec::new();
    let mut old_files: IndexMap<String, Vec<String>> = IndexMap::new();
    if output.is_file() {
        let found = libraries::load(std::slice::from_ref(&output))?;
        if found.len() != 1 || found[0].name.to_lowercase() != args.name.to_lowercase() {
            return Err(Error::msg(format!(
                "{} describes {}, not {}; choose another file with -o",
                output.display(),
                found.iter().map(|x| x.name.clone()).collect::<Vec<_>>().join(", "),
                args.name
            )));
        }
        let lib = &found[0];
        entry = libraries::Entry {
            name: lib.name.clone(),
            folders: Vec::new(),
            version: lib.version.clone(),
            supplier: lib.supplier.clone(),
            license: lib.license.clone(),
            source: lib.source.clone(),
            copied_on: lib.copied_on.clone(),
            purl: lib.purl.clone(),
            cpe: lib.cpe.clone(),
            repo: lib.repo.clone(),
            commit: lib.commit.clone(),
            modified: lib.modified.clone(),
            files: IndexMap::new(),
            folder_sha256: if args.replace { Vec::new() } else { lib.folder_sha256.clone() },
            archives: if args.replace { IndexMap::new() } else { lib.archives.clone() },
        };
        old_folders = lib.folders.clone();
        if !args.replace {
            old_files = lib.files.clone();
        }
    }
    for (slot, value) in [
        (&mut entry.version, &args.version),
        (&mut entry.supplier, &args.supplier),
        (&mut entry.license, &args.license),
        (&mut entry.source, &args.source),
        (&mut entry.copied_on, &args.copied_on),
        (&mut entry.purl, &args.purl),
        (&mut entry.cpe, &args.cpe),
    ] {
        if value.is_some() {
            *slot = value.clone();
        }
    }
    let base_folders = if args.replace || !args.folder_name.is_empty() { Vec::new() } else { old_folders };
    for f in base_folders.into_iter().chain(folders) {
        if !entry.folders.contains(&f) {
            entry.folders.push(f);
        }
    }
    let mut merged = old_files;
    let mut added = 0;
    for (rel, value) in &files {
        let list = merged.entry(rel.clone()).or_default();
        if !list.contains(value) {
            list.push(value.clone());
            added += 1;
        }
    }
    for values in merged.values_mut() {
        values.sort();
    }
    entry.files = merged;
    for (name, sha) in &archives {
        let list = entry.archives.entry(name.clone()).or_default();
        if !list.contains(sha) {
            list.push(sha.clone());
            list.sort();
            added += 1;
        }
    }
    if args.folder.is_some() {
        // the whole folder, so that a scan can tell when it changes
        let digest = libraries::folder_digest(&files);
        if !entry.folder_sha256.contains(&digest) {
            entry.folder_sha256.push(digest);
        }
    }
    let (mut lines, mut origin) = (Vec::new(), None);
    if let (Some(given), Some(folder)) = (&args.repo, &args.folder) {
        let repo = upstream::open(given, notes)?;
        let package = upstream::package(&repo, &entry.name, args.repo_ref.as_deref().unwrap_or("HEAD"))?;
        let mut copy = Vec::new();
        for rel in files.keys() {
            let path = folder.join(rel);
            copy.push((rel.clone(), std::fs::read(&path).map_err(|e| Error::io(&path, e))?));
        }
        match fingerprints::match_copy(&package, &entry.name, &copy) {
            None => lines.push("upstream: the folder has no .c or .h file to compare".into()),
            Some(found) => {
                lines.push(format!("upstream: {}", found.describe()));
                match upstream::origin(&package, &found) {
                    None => lines.push("no upstream state matches closely enough to name one; nothing was recorded from the repository".into()),
                    Some(o) => {
                        let mut set = vec![format!("commit {}", o.commit)];
                        entry.commit = Some(o.commit.clone());
                        entry.repo = o.url.clone().or_else(|| entry.repo.clone());
                        for (slot, given, value, what) in [
                            (&mut entry.version, &args.version, &o.version, "version"),
                            (&mut entry.source, &args.source, &o.url, "source"),
                            (&mut entry.license, &args.license, &o.license, "license"),
                            (&mut entry.purl, &args.purl, &o.purl, "purl"),
                        ] {
                            if slot.is_none() && given.is_none() {
                                if let Some(v) = value {
                                    *slot = Some(v.clone());
                                    set.push(format!("{what} {v}"));
                                }
                            }
                        }
                        lines.push(format!("matches {}; recorded {}", o.describe(), set.join(", ")));
                        if o.commit != o.last_commit {
                            lines.push(format!(
                                "its files are the same at every commit up to {}; the earliest is recorded",
                                &o.last_commit[..o.last_commit.len().min(12)]
                            ));
                        }
                        entry.modified = found.changed_files.clone();
                        if !found.changed_files.is_empty() {
                            lines.push(format!(
                                "modified copy: {} file(s) differ from that upstream state, recorded under 'modified': {}",
                                found.changed_files.len(),
                                found.changed_files.join(", ")
                            ));
                        }
                        origin = Some(o);
                    }
                }
            }
        }
    }
    // Check it the way a scan will read it, before writing.
    libraries::check_library(&entry_yaml(&entry), "library", &output)?;
    libraries::write_library(&output, &entry)?;
    Ok(LibraryResult { entry, output, files: files.len() + archives.len(), added, upstream: lines, origin })
}

/// The options of `flashwarden fingerprints`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FingerprintOptions {
    /// KEY=DIR
    pub repo: Vec<String>,
    /// KEY=URL
    pub url: Vec<String>,
    pub git_ref: Option<String>,
    pub output: PathBuf,
}

/// Make a fingerprint file from local git clones. Returns a line per library.
pub fn make_fingerprints(args: &FingerprintOptions) -> Result<Vec<String>> {
    let urls: IndexMap<String, String> = path_pairs(&args.url, "--url needs KEY=URL")?.into_iter().collect();
    let mut packages = IndexMap::new();
    let mut lines = Vec::new();
    for entry in &args.repo {
        let (key, folder) = entry.split_once('=').ok_or_else(|| Error::msg("--repo needs KEY=DIR"))?;
        let package = fingerprints::build_package(Path::new(folder), key, urls.get(key).map(String::as_str), args.git_ref.as_deref().unwrap_or("HEAD"))?;
        let releases: Vec<String> = package["releases"].as_object().map(|r| r.keys().cloned().collect()).unwrap_or_default();
        lines.push(format!(
            "{key}: {} commits, {} file versions, releases: {}",
            package["commits"].as_array().map_or(0, Vec::len),
            package["files"].as_array().map_or(0, Vec::len),
            if releases.is_empty() { "none".to_string() } else { releases.join(", ") }
        ));
        packages.insert(key.to_string(), package);
    }
    fingerprints::write(&args.output, &packages)?;
    Ok(lines)
}
