// SPDX-License-Identifier: Apache-2.0
//! Supplier SBOMs: what a supplier states about the software it ships.
//!
//! ST puts a CycloneDX SBOM, `sbom_cdx.json`, at the root of each STM32Cube
//! firmware package. It names the versions of the drivers in the package
//! (the STM32xx HAL/LL driver, CMSIS Device) that their own files often do not
//! state: an LL-only project compiles no file with the HAL version macro, so a
//! scan knows only the package version the .ioc names.
//!
//! A supplier SBOM is a claim, not evidence of what was compiled. So a version
//! read from a component's own files always wins; an SBOM that disagrees with
//! such a version is not used to set any version in that scan; and when the
//! STM32Cube package itself is on this machine, the version macros in its
//! own copies of the drivers are read and preferred, as long as your copies of
//! the driver files are identical to the package's.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::build::Build;
use crate::scan::Component;
use crate::settings::{is_license, Config};
use crate::{identify, util, Error, Result};

/// The file name ST gives its SBOM in an STM32Cube package.
pub const CUBE_SBOM: &str = "sbom_cdx.json";

static IOC_PACKAGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^STM32Cube FW_(\w+) V(\d+(?:\.\d+)+)$").unwrap());
static CUBE_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^STM32Cube(\w+)$").unwrap());
static ST_LICENSE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\(?\b(SLA\d{4})\)?\s*$").unwrap());
static DOTTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+(?:\.\d+)+").unwrap());
static HAL_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^stm32(\w+)-hal$").unwrap());
static DEVICE_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^cmsis-device-(\w+)$").unwrap());

/// One component a supplier SBOM lists.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Listed {
    pub name: String,
    /// As written, e.g. "v10.0.1_20190329".
    pub version: Option<String>,
    pub purl: Option<String>,
    pub cpe: Option<String>,
    /// An SPDX expression, when the SBOM gives one (or an ST licence agreement
    /// it names, as LicenseRef-ST-SLA00nn).
    pub license: Option<String>,
    /// A licence it names but no SPDX expression covers.
    pub license_name: Option<String>,
    pub supplier: Option<String>,
}

/// A supplier SBOM as read.
#[derive(Clone, Debug, Default)]
pub struct Sbom {
    pub path: PathBuf,
    pub sha256: String,
    /// What it describes (metadata.component), e.g. "STM32CubeF3".
    pub package: Option<String>,
    pub version: Option<String>,
    pub supplier: Option<String>,
    pub components: Vec<Listed>,
    /// Where it was named: --supplier-sbom, flashwarden.yaml or the STM32Cube package folder.
    pub from: String,
}

impl Sbom {
    /// "STM32CubeF3 1.12.0"
    pub fn label(&self) -> String {
        match (&self.package, &self.version) {
            (Some(p), Some(v)) => format!("{p} {v}"),
            (Some(p), None) => p.clone(),
            _ => util::name(&self.path),
        }
    }
}

/// What a scan did with a supplier SBOM: for summary.md, scan.json and the SBOM.
#[derive(Clone, Debug, Default)]
pub struct Used {
    pub file: String,
    /// Its file name only, for the SBOM you share.
    pub file_name: String,
    pub sha256: String,
    pub package: String,
    pub supplier: Option<String>,
    pub from: String,
    /// Components it gave information to.
    pub used_for: Vec<String>,
    /// Why it was not used, or what made it untrustworthy.
    pub problem: Option<String>,
}

/// A component's entry in a supplier SBOM, kept on the component.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Matched {
    /// The SBOM, e.g. "STM32CubeF3 1.12.0".
    pub sbom: String,
    pub name: String,
    pub version: Option<String>,
}

fn text(value: Option<&Value>) -> Option<String> {
    value.and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

fn org(value: Option<&Value>) -> Option<String> {
    text(value.and_then(|v| v.get("name")))
}

/// "v1.7.0" -> "1.7.0"; other versions as written.
pub fn clean_version(version: &str) -> String {
    let v = version.trim();
    match v.strip_prefix(['v', 'V']) {
        Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => rest.to_string(),
        _ => v.to_string(),
    }
}

/// The dotted number in a version ("V10.3.1", "v10.0.1_20190329" -> "10.3.1", "10.0.1").
fn number(version: &str) -> Option<String> {
    DOTTED.find(version).map(|m| m.as_str().to_string())
}

fn licence(entry: &Value) -> (Option<String>, Option<String>) {
    let list = entry.get("licenses").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut ids: Vec<String> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for item in &list {
        if let Some(e) = text(item.get("expression")) {
            if is_license(&e) {
                ids.push(e);
            } else {
                names.push(e);
            }
            continue;
        }
        let l = item.get("license");
        if let Some(id) = text(l.and_then(|l| l.get("id"))) {
            ids.push(id);
        } else if let Some(name) = text(l.and_then(|l| l.get("name"))) {
            match ST_LICENSE.captures(&name) {
                Some(c) => ids.push(format!("LicenseRef-ST-{}", &c[1])),
                None => names.push(name),
            }
        }
    }
    // Several licences in CycloneDX may mean a choice or all of them: no
    // single expression is made up from them.
    match (ids.len(), names.is_empty()) {
        (1, true) => (ids.pop(), None),
        (0, true) => (None, None),
        _ => (None, Some(ids.into_iter().chain(names).collect::<Vec<_>>().join(", "))),
    }
}

fn collect(list: Option<&Value>, out: &mut Vec<Listed>) {
    for entry in list.and_then(Value::as_array).cloned().unwrap_or_default() {
        if let Some(name) = text(entry.get("name")) {
            let (license, license_name) = licence(&entry);
            let found = Listed {
                name,
                version: text(entry.get("version")),
                purl: text(entry.get("purl")),
                cpe: text(entry.get("cpe")),
                license,
                license_name,
                supplier: org(entry.get("supplier")).or_else(|| text(entry.get("author"))).or_else(|| text(entry.get("publisher"))),
            };
            // ST's SBOMs list some components twice, once with a purl or CPE: keep one, with the most.
            match out.iter_mut().find(|o| o.name == found.name && o.version == found.version) {
                Some(o) => {
                    o.purl = o.purl.take().or(found.purl);
                    o.cpe = o.cpe.take().or(found.cpe);
                    o.license = o.license.take().or(found.license);
                    o.license_name = o.license_name.take().or(found.license_name);
                    o.supplier = o.supplier.take().or(found.supplier);
                }
                None => out.push(found),
            }
        }
        collect(entry.get("components"), out);
    }
}

/// Read a CycloneDX JSON SBOM.
pub fn read(path: &Path, from: &str) -> Result<Sbom> {
    let shown = util::shown(path);
    let raw = util::read_text(path).map_err(|e| Error::io(path, e))?;
    let data: Value = serde_json::from_str(&raw).map_err(|e| Error::msg(format!("supplier SBOM {shown}: not JSON: {e}")))?;
    if data.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
        let spdx = data.get("spdxVersion").is_some() || data.get("@context").is_some();
        return Err(Error::msg(format!(
            "supplier SBOM {shown}: {}; Flashwarden reads supplier SBOMs in CycloneDX JSON, the format ST publishes",
            if spdx { "an SPDX document" } else { "not a CycloneDX SBOM" }
        )));
    }
    let metadata = data.get("metadata");
    let top = metadata.and_then(|m| m.get("component"));
    let mut components = Vec::new();
    collect(data.get("components"), &mut components);
    let supplier = org(metadata.and_then(|m| m.get("supplier")))
        .or_else(|| org(metadata.and_then(|m| m.get("manufacturer"))))
        .or_else(|| org(top.and_then(|c| c.get("supplier"))))
        .or_else(|| metadata.and_then(|m| m.get("authors")).and_then(Value::as_array).and_then(|a| a.first()).and_then(|a| org(Some(a))));
    Ok(Sbom {
        path: util::resolve(path),
        sha256: util::sha256_file(path).unwrap_or_default(),
        package: text(top.and_then(|c| c.get("name"))),
        version: text(top.and_then(|c| c.get("version"))).map(|v| clean_version(&v)),
        supplier,
        components,
        from: from.into(),
    })
}

/// The STM32Cube firmware package the .ioc names: ("F3", "1.12.0").
pub fn ioc_package(build: &Build) -> Option<(String, String)> {
    let package = build.ioc.get("ProjectManager.FirmwarePackage")?;
    let c = IOC_PACKAGE.captures(package)?;
    Some((c[1].to_uppercase(), c[2].to_string()))
}

/// Where STM32CubeIDE and STM32CubeMX keep firmware packages:
/// $STM32CUBE_REPOSITORY, else ~/STM32Cube/Repository.
pub fn cube_repository() -> PathBuf {
    match std::env::var("STM32CUBE_REPOSITORY") {
        Ok(p) if !p.trim().is_empty() => PathBuf::from(p.trim()),
        _ => util::home().join("STM32Cube").join("Repository"),
    }
}

/// The package's folder in the STM32Cube repository, if it is there.
pub fn cube_package_dir(family: &str, version: &str) -> Option<PathBuf> {
    let dir = cube_repository().join(format!("STM32Cube_FW_{family}_V{version}"));
    dir.is_dir().then_some(dir)
}

/// How a Flashwarden component and a supplier SBOM entry go together.
struct Rule {
    /// May set the component's version, when its files state none.
    sets_version: bool,
    /// Versions comparable, so a difference counts against the SBOM.
    compare: bool,
}

fn rule(comp: &Component, entry: &Listed) -> Option<Rule> {
    let name = entry.name.to_lowercase();
    let key = comp.key.as_str();
    if let Some(c) = HAL_KEY.captures(key) {
        let fam = c[1].to_lowercase();
        let ok = [format!("stm32{fam}xx_hal_driver"), format!("stm32{fam}xx hal driver")].contains(&name);
        return ok.then_some(Rule { sets_version: true, compare: true });
    }
    if let Some(c) = DEVICE_KEY.captures(key) {
        let fam = c[1].to_lowercase();
        return (name == format!("stm32{fam}xx cmsis")).then_some(Rule { sets_version: true, compare: true });
    }
    let fits = match key {
        // CMSIS_5's pack version is not the CMSIS-Core version its files state.
        "cmsis-core" => return (name == "cmsis_5" || name == "cmsis").then_some(Rule { sets_version: false, compare: false }),
        "cmsis-rtos2-freertos" | "cmsis-rtos-freertos" => {
            return (name == "arm-software/cmsis-freertos").then_some(Rule { sets_version: false, compare: false })
        }
        "freertos-kernel" => name == "freertos real time kernel",
        "fatfs" => name == "fatfs module",
        "lwip" => name == "lwip",
        "mbedtls" => name == "mbed tls",
        "threadx" => name == "eclipse-threadx/threadx" || name == "azure-rtos/threadx",
        "mcuboot" | "mcuboot-st" => name == "mcu-tools/mcuboot",
        _ => false,
    };
    fits.then_some(Rule { sets_version: false, compare: true })
}

/// A version the component's own files (or git) state, as opposed to one
/// declared, inferred or taken from a package.
fn read_from_files(comp: &Component) -> bool {
    comp.version.is_some()
        && comp.identity_from != "location"
        && !matches!(comp.version_from.as_deref(), None | Some("ioc" | "inferred" | "settings" | "library-list" | "supplier-sbom" | "package-files"))
}

fn same_version(a: &str, b: &str) -> bool {
    clean_version(a) == clean_version(b) || matches!((number(a), number(b)), (Some(x), Some(y)) if x == y)
}

/// The driver's folder in the STM32Cube package, for a HAL or CMSIS Device component.
fn package_driver(comp: &Component, package: &Path) -> Option<PathBuf> {
    if let Some(c) = HAL_KEY.captures(&comp.key) {
        return Some(package.join("Drivers").join(format!("STM32{}xx_HAL_Driver", c[1].to_uppercase())));
    }
    DEVICE_KEY.captures(&comp.key).map(|c| package.join("Drivers").join("CMSIS").join("Device").join("ST").join(format!("STM32{}xx", c[1].to_uppercase())))
}

/// The version the package's own copy of the driver states, and how many of
/// your copies of its files are identical to the package's (same, compared).
fn package_version(comp: &Component, package: &Path) -> Option<(String, String, usize, usize)> {
    let dir = package_driver(comp, package)?;
    let found = identify::st_driver(&dir)?;
    let version = found.version?;
    let (mut same, mut compared) = (0, 0);
    for f in comp.files.values() {
        let theirs = dir.join(&f.name);
        if theirs.is_file() {
            compared += 1;
            if util::sha256_file(&theirs).ok().as_deref() == Some(f.sha256.as_str()) {
                same += 1;
            }
        }
    }
    Some((version, found.evidence, same, compared))
}

fn driver_purl(comp: &Component, version: &str) -> Option<String> {
    if let Some(c) = HAL_KEY.captures(&comp.key) {
        return Some(format!("pkg:github/STMicroelectronics/stm32{}xx-hal-driver@v{version}", c[1].to_lowercase()));
    }
    DEVICE_KEY.captures(&comp.key).map(|c| format!("pkg:github/STMicroelectronics/cmsis-device-{}@v{version}", c[1].to_lowercase()))
}

/// Set a HAL or CMSIS Device version from somewhere other than its own files.
fn set_driver_version(comp: &mut Component, version: &str, from: &str, detail: String, note: String) {
    let old = comp.version.clone().unwrap_or_default();
    // the note that the version was only the package's
    comp.notes.retain(|n| !(n.starts_with(&format!("version {old} is the STM32Cube")) && n.contains("firmware package named in the .ioc")));
    comp.version = Some(version.to_string());
    comp.version_from = Some(from.into());
    comp.version_detail = Some(detail);
    comp.purl = driver_purl(comp, version).or(comp.purl.take());
    comp.notes.push(note);
}

/// The supplier SBOMs a scan reads: those named (with --supplier-sbom or in
/// flashwarden.yaml), then the one in the STM32Cube package folder the .ioc
/// names. Returns them and the package folder, if found.
pub fn gather(build: &Build, config: &Config, warnings: &mut Vec<String>, hints: &mut Vec<String>) -> Result<(Vec<Sbom>, Option<PathBuf>)> {
    if config.no_supplier_sboms {
        return Ok((Vec::new(), None));
    }
    let mut out: Vec<Sbom> = Vec::new();
    for (path, from) in &config.supplier_sboms {
        if !path.is_file() {
            return Err(Error::msg(format!("supplier SBOM not found: {} (named in {from})", util::shown(path))));
        }
        let sbom = read(path, from)?;
        if !out.iter().any(|o| o.path == sbom.path) {
            out.push(sbom);
        }
    }
    let mut package = None;
    if let Some((family, version)) = ioc_package(build) {
        package = cube_package_dir(&family, &version);
        let file = package.as_ref().map(|d| d.join(CUBE_SBOM));
        match &file {
            Some(f) if f.is_file() => {
                if !out.iter().any(|o| o.path == util::resolve(f)) {
                    match read(f, "the STM32Cube package folder") {
                        Ok(s) => out.push(s),
                        Err(e) => warnings.push(format!("{e}; not used")),
                    }
                }
            }
            _ if out.is_empty() => hints.push(format!(
                "ST publishes an SBOM ({CUBE_SBOM}) in recent STM32Cube{family} packages; none was found in {}. If STM32Cube{family} {version} has one, give it with --supplier-sbom FILE or 'supplier_sboms' in flashwarden.yaml (it is at the root of github.com/STMicroelectronics/STM32Cube{family} at tag v{version}), or set STM32CUBE_REPOSITORY to your STM32Cube repository folder",
                util::shown(&cube_repository().join(format!("STM32Cube_FW_{family}_V{version}")))
            )),
            _ => {}
        }
    }
    Ok((out, package))
}

/// "ST's SBOM", or "the supplier SBOM".
fn whose(sbom: &Sbom) -> &'static str {
    if sbom.supplier.as_deref().is_some_and(|s| s.contains("STMicroelectronics")) || sbom.package.as_deref().is_some_and(|p| CUBE_NAME.is_match(p)) {
        "ST's SBOM"
    } else {
        "the supplier SBOM"
    }
}

/// Use the supplier SBOMs and the STM32Cube package folder for the components.
pub fn apply(build: &Build, sboms: &[Sbom], package: Option<&Path>, arena: &mut [Component], components: &[usize], warnings: &mut Vec<String>) -> Vec<Used> {
    let ioc = ioc_package(build);
    let mut used_list = Vec::new();
    let mut taken: Vec<usize> = Vec::new(); // components an earlier SBOM matched
    for sbom in sboms {
        let mut used = Used {
            file: util::shown(&sbom.path),
            file_name: util::name(&sbom.path),
            sha256: sbom.sha256.clone(),
            package: sbom.label(),
            supplier: sbom.supplier.clone(),
            from: sbom.from.clone(),
            ..Default::default()
        };
        // The package it describes against the one the .ioc names.
        let cube = sbom.package.as_deref().and_then(|p| CUBE_NAME.captures(p)).map(|c| c[1].to_uppercase());
        if let (Some(family), Some((ioc_family, ioc_version))) = (&cube, &ioc) {
            let wrong = if family != ioc_family {
                Some(format!("it describes STM32Cube{family}, but the .ioc names STM32Cube{ioc_family} {ioc_version}"))
            } else if sbom.version.as_deref().is_some_and(|v| v != ioc_version) {
                Some(format!("it describes {}, but the .ioc names STM32Cube{ioc_family} {ioc_version}", sbom.label()))
            } else {
                None
            };
            if let Some(why) = wrong {
                warnings.push(format!("supplier SBOM {}: {why}; not used", used.file));
                used.problem = Some(format!("not used: {why}"));
                used_list.push(used);
                continue;
            }
        }
        let confirmed = cube.is_some() && ioc.is_some();
        // Pair components with entries.
        let mut pairs: Vec<(usize, Listed, Rule)> = Vec::new();
        for &i in components {
            if taken.contains(&i) || arena[i].category != "third-party" {
                continue;
            }
            if let Some((entry, r)) = sbom.components.iter().find_map(|e| rule(&arena[i], e).map(|r| (e.clone(), r))) {
                pairs.push((i, entry, r));
            }
        }
        // Does it agree with the versions the files state?
        let mut conflicts: Vec<String> = Vec::new();
        for (i, entry, r) in &pairs {
            let comp = &arena[*i];
            if let (true, true, Some(theirs), Some(ours)) = (r.compare, read_from_files(comp), &entry.version, &comp.version) {
                if !same_version(theirs, ours) {
                    conflicts.push(format!("{} {} (the files say {ours})", entry.name, theirs));
                }
            }
        }
        if !conflicts.is_empty() {
            let text = format!(
                "it disagrees with the versions the files state for {}, so it is not used to set any version: it may be out of date",
                conflicts.join(", ")
            );
            warnings.push(format!("supplier SBOM {} ({}): {text}", used.file, sbom.label()));
            used.problem = Some(text);
        }
        let label = sbom.label();
        for (i, entry, r) in pairs {
            let comp = &mut arena[i];
            taken.push(i);
            used.used_for.push(comp.name.clone());
            let theirs = entry.version.clone().unwrap_or_else(|| "with no version".into());
            comp.notes.push(format!("{} for {label} lists {} {theirs}", whose(sbom), entry.name));
            comp.supplier_sbom = Some(Matched { sbom: label.clone(), name: entry.name.clone(), version: entry.version.clone() });
            let agrees = match (&entry.version, &comp.version) {
                (Some(t), Some(o)) => same_version(t, o),
                _ => false,
            };
            if r.compare && read_from_files(comp) {
                if agrees {
                    comp.notes.push(format!("its files state the same version as the supplier SBOM ({})", comp.version.clone().unwrap_or_default()));
                } else if let Some(t) = &entry.version {
                    let ours = comp.version.clone().unwrap_or_default();
                    comp.notes.push(format!("the supplier SBOM says {t}, its files say {ours}; the files' version is kept"));
                }
            }
            if r.sets_version && !read_from_files(comp) {
                let from_package = package.and_then(|p| package_version(comp, p));
                let sbom_version = entry.version.as_deref().map(clean_version);
                match from_package {
                    Some((v, how, same, compared)) if compared > 0 && same == compared => {
                        let dir = package.map(util::shown).unwrap_or_default();
                        if let Some(s) = sbom_version.as_ref().filter(|s| !same_version(s, &v)) {
                            let text = format!("{}: {label}'s SBOM says {s}, but the package's own copy of the driver says {v}; the package's is used, so ST's SBOM looks out of date", comp.name);
                            comp.notes.push(text.clone());
                            warnings.push(text);
                        }
                        set_driver_version(
                            comp,
                            &v,
                            "package-files",
                            format!("{how} in the STM32Cube package at {dir}; {same} of {compared} of your copies of its files are identical to the package's"),
                            format!("version {v} is read from the STM32Cube package's own copy of the driver ({how}); {same} of {compared} of your copies of its files are identical to the package's"),
                        );
                    }
                    Some((v, _, same, compared)) if compared > 0 => {
                        comp.notes.push(format!(
                            "the STM32Cube package's own copy of the driver says {v}, but {} of {compared} of your copies of its files differ from the package's; neither it nor the supplier SBOM sets the version",
                            compared - same
                        ));
                    }
                    _ => {
                        if let Some(s) = sbom_version.as_ref().filter(|_| conflicts.is_empty()) {
                            let why = if confirmed { format!("{label}, the package the .ioc names") } else { label.clone() };
                            set_driver_version(
                                comp,
                                s,
                                "supplier-sbom",
                                format!("{} {s} in the supplier SBOM for {label} ({})", entry.name, used.file_name),
                                format!("version {s} is from the supplier SBOM for {why}; the driver's files state no version"),
                            );
                        }
                    }
                }
            }
            if agrees || (comp.version_from.as_deref() == Some("supplier-sbom")) {
                if comp.purl.is_none() {
                    comp.purl = entry.purl.clone();
                }
                if comp.cpe.is_none() {
                    comp.cpe = entry.cpe.clone();
                }
            }
            if comp.supplier.is_none() {
                comp.supplier = entry.supplier.clone().or_else(|| sbom.supplier.clone());
            }
            if comp.declared_license().is_none() && comp.concluded_license.is_none() {
                if let Some(l) = &entry.license {
                    comp.package_license = Some(l.clone());
                    comp.package_license_from = Some("supplier-sbom".into());
                    comp.license_detail = Some(format!("{} in the supplier SBOM for {label}", entry.name));
                } else if let Some(n) = &entry.license_name {
                    comp.notes.push(format!("the supplier SBOM names its licence as {n}, which no SPDX expression covers"));
                }
            }
        }
        used_list.push(used);
    }
    // The package folder without an SBOM still has the drivers' own versions.
    if let Some(dir) = package {
        for &i in components {
            let comp = &mut arena[i];
            if taken.contains(&i) || comp.category != "third-party" || read_from_files(comp) || package_driver(comp, dir).is_none() {
                continue;
            }
            match package_version(comp, dir) {
                Some((v, how, same, compared)) if compared > 0 && same == compared => {
                    let shown = util::shown(dir);
                    set_driver_version(
                        comp,
                        &v,
                        "package-files",
                        format!("{how} in the STM32Cube package at {shown}; {same} of {compared} of your copies of its files are identical to the package's"),
                        format!("version {v} is read from the STM32Cube package's own copy of the driver ({how}); {same} of {compared} of your copies of its files are identical to the package's"),
                    );
                }
                Some((v, _, same, compared)) if compared > 0 => comp.notes.push(format!(
                    "the STM32Cube package's own copy of the driver says {v}, but {} of your copies of its files differ from the package's; its version is not used",
                    compared - same
                )),
                _ => {}
            }
        }
    }
    used_list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_licences() {
        assert_eq!(clean_version("v1.7.0"), "1.7.0");
        assert_eq!(clean_version("V10.3.1"), "10.3.1");
        assert_eq!(clean_version("r0.11_stm32cube"), "r0.11_stm32cube");
        assert!(same_version("v10.0.1_20190329", "10.0.1"));
        assert!(!same_version("2.3.8", "2.3.9"));
        let entry = serde_json::json!({"licenses": [{"license": {"name": "Ultimate Liberty license (SLA0044)"}}]});
        assert_eq!(licence(&entry), (Some("LicenseRef-ST-SLA0044".into()), None));
        let entry = serde_json::json!({"licenses": [{"license": {"id": "GPL-2.0-only"}}, {"license": {"id": "MIT"}}]});
        assert_eq!(licence(&entry), (None, Some("GPL-2.0-only, MIT".into())));
        let entry = serde_json::json!({"licenses": [{"license": {"name": "MICROSOFT SOFTWARE LICENSE"}}]});
        assert_eq!(licence(&entry), (None, Some("MICROSOFT SOFTWARE LICENSE".into())));
    }
}
