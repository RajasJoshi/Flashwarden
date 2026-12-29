// SPDX-License-Identifier: Apache-2.0
//! Turn build evidence into an inventory: components, files, classes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;
use std::time::Duration;

use indexmap::IndexMap;
use regex::Regex;

use crate::build::Build;
use crate::fingerprints::{self, Package};
use crate::identify::{self, Found};
use crate::libraries::{self, Library};
use crate::settings::Config;
use crate::{gnu, supplier, upstream, util, Result};

#[derive(Clone, Debug)]
pub struct File {
    pub path: PathBuf,
    /// Relative to its component, never an absolute path.
    pub name: String,
    pub sha256: String,
    pub license: Option<String>,
    /// source | header
    pub kind: String,
    pub classification: String,
    /// Source: bytes of it are in the image. Header: included by a source that
    /// is. None: not known (no linker map).
    pub linked: Option<bool>,
    pub copyrights: Vec<String>,
    /// Bytes of a source file in the image, from the map.
    pub bytes: Option<u64>,
    /// "licensed under terms in the LICENSE file"
    pub refers_to_license_file: bool,
    /// In your code: the library whose configuration template this file is
    /// (FreeRTOSConfig.h). Its licence and copyright lines are the template's.
    pub template: Option<String>,
}

/// In the image if any use of it is; unknown if any use is unknown.
pub fn merge_linked(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    if a == Some(true) || b == Some(true) {
        return Some(true);
    }
    if a.is_none() || b.is_none() {
        return None;
    }
    Some(false)
}

pub const EVIDENCE_LEVELS: [&str; 7] = ["observed", "declared", "supplier", "package", "inferred", "partial", "none"];
const DECLARED_FROM: [&str; 2] = ["settings", "library-list"];

#[derive(Clone, Debug, Default)]
pub struct Component {
    pub key: String,
    pub name: String,
    /// first-party | third-party | toolchain | prebuilt | opaque | unknown
    pub category: String,
    pub version: Option<String>,
    pub supplier: Option<String>,
    pub purl: Option<String>,
    pub cpe: Option<String>,
    pub commit: Option<String>,
    pub upstream: Option<String>,
    pub concluded_license: Option<String>,
    pub package_license: Option<String>,
    pub sha256: Option<String>,
    pub sha512: Option<String>,
    pub notes: Vec<String>,
    pub files: IndexMap<PathBuf, File>,
    pub linked_bytes: Option<u64>,
    /// How it was identified: files, metadata, git, binary, path, settings, location.
    pub identity_from: String,
    pub version_from: Option<String>,
    /// Where exactly, e.g. the .ioc firmware package.
    pub version_detail: Option<String>,
    pub download: Option<String>,
    pub source_info: Option<String>,
    /// YYYY-MM-DD
    pub support_end: Option<String>,
    /// in-image | separately
    pub shipped: Option<String>,
    /// File name of a library the linker used.
    pub archive: Option<String>,
    /// settings | license-file | library-list | defaults | cli
    pub package_license_from: Option<String>,
    /// A licence the tool knows for this package, used only when nothing else
    /// states one. Reported as a known-package default, never as read.
    pub default_license: Option<String>,
    pub license_detail: Option<String>,
    /// For packages with no single SPDX expression.
    pub license_note: Option<String>,
    pub concluded_from: Option<String>,
    /// Holders, for libraries.
    pub copyrights: Vec<String>,
    /// When a copied library was taken, from flashwarden.yaml.
    pub copied_on: Option<String>,
    /// Library key, for its upstream fingerprints.
    pub library: Option<String>,
    /// Where its files sit upstream.
    pub upstream_match: Option<fingerprints::Match>,
    /// Upstream commit the copy was taken from: from your library list, or
    /// from a confident match with a repository named with --repo.
    pub upstream_commit: Option<String>,
    /// A copy whose files differ from the copy recorded in your library list,
    /// or from the upstream version it matches.
    pub modified: Option<Modified>,
    /// Its entry in a supplier SBOM (0.5.2).
    pub supplier_sbom: Option<supplier::Matched>,
    /// Linux images (0.7.0): more CPEs it is known by (Yocto's CVE_PRODUCT
    /// can name several, such as curl and libcurl), looked up beside `cpe`.
    pub more_cpes: Vec<String>,
    /// The version to compare with vulnerability records, when it differs
    /// from `version` (Yocto's 6.6.52+git is 6.6.52) (0.7.0).
    pub cve_version: Option<String>,
    /// What it is in a Linux image: operating-system (the kernel), firmware
    /// (a boot loader) or application; None: a library (0.7.0).
    pub purpose: Option<String>,
    /// Linux images: the packages of it installed in the image (0.7.0).
    pub packages: Vec<ImagePackage>,
    /// Yocto: the layer of its recipe (0.7.0).
    pub layer: Option<String>,
    /// What the build system itself says about known vulnerabilities of it:
    /// Yocto's CVE_STATUS and patches, Buildroot's IGNORE_CVES (0.7.0).
    pub build_statuses: Vec<BuildStatus>,
}

/// A binary package installed in a Linux image (0.7.0).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImagePackage {
    pub name: String,
    pub version: Option<String>,
    pub license: Option<String>,
    /// Deployed beside the root file system (a kernel image, a boot loader):
    /// the files deployed.
    pub files: Vec<String>,
}

/// One vulnerability as the build system records it for a component (0.7.0).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BuildStatus {
    pub id: String,
    /// fixed, not_affected or affected.
    pub status: String,
    pub justification: Option<String>,
    /// Why, in words, with where the build system says so.
    pub reason: String,
    /// Yocto or Buildroot.
    pub by: String,
    /// For an unpatched one: the build's own copy of the record.
    pub description: Option<String>,
    pub score: Option<f64>,
    pub vector: Option<String>,
}

/// A copied library changed after it was copied.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Modified {
    /// What it was compared with, e.g. "the copy recorded in your library list".
    pub against: String,
    /// Its files that differ, as named in the component.
    pub files: Vec<String>,
    /// Compiled files compared.
    pub compared: usize,
}

/// Up to five names, and how many more.
fn shorten(names: &[String]) -> String {
    let mut shown = names.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > 5 {
        shown += &format!(" and {} more", names.len() - 5);
    }
    shown
}

impl Modified {
    pub fn describe(&self) -> String {
        format!("{} of {} file(s) differ from {}: {}", self.files.len(), self.compared, self.against, shorten(&self.files))
    }
}

impl Component {
    pub fn new(key: impl Into<String>, name: impl Into<String>, category: &str) -> Component {
        Component { key: key.into(), name: name.into(), category: category.into(), identity_from: "files".into(), ..Default::default() }
    }

    /// observed: read by the tool; declared: taken from flashwarden.yaml or
    /// your library list; supplier: the version is the one the supplier's own
    /// SBOM states (ST's sbom_cdx.json); package: the version is that of the firmware
    /// package or generator the project names (the .ioc), not read from the
    /// component's own files; inferred: version worked out by comparing its
    /// files with upstream; partial: version unknown or named only from its
    /// folder; none: unclassified.
    pub fn evidence_level(&self) -> &'static str {
        if self.category == "unknown" {
            return "none";
        }
        if self.version.is_none() || self.identity_from == "location" {
            return "partial";
        }
        let vf = self.version_from.as_deref().unwrap_or("");
        if vf == "inferred" {
            return "inferred";
        }
        if DECLARED_FROM.contains(&self.identity_from.as_str()) || DECLARED_FROM.contains(&vf) {
            return "declared";
        }
        if vf == "supplier-sbom" {
            return "supplier";
        }
        if vf == "ioc" || vf == "package-files" {
            return "package";
        }
        "observed"
    }

    /// Where a copy came from, as declared in flashwarden.yaml or a library list.
    pub fn origin(&self) -> Option<String> {
        let place = self.download.clone().or_else(|| self.source_info.clone()).filter(|s| !s.is_empty());
        if place.is_none() && self.copied_on.is_none() {
            return None;
        }
        let mut text = match place {
            Some(p) => format!("copied from {p}"),
            None => "copied".into(),
        };
        if let Some(commit) = &self.upstream_commit {
            text += &format!(" at commit {}", &commit[..commit.len().min(12)]);
        }
        if let Some(on) = &self.copied_on {
            text += &format!(" on {on}");
        }
        Some(text)
    }

    /// A library or image with no source in the build: a vendor's prebuilt
    /// library or object the linker used, or a binary declared under 'opaque'.
    /// A vulnerability check can match only its declared version and
    /// identifiers, never what of it is linked (0.5.2).
    pub fn binary_only(&self) -> bool {
        self.category == "prebuilt" || self.category == "opaque"
    }

    /// Where a binary-only component is described.
    pub fn declared_by(&self) -> &'static str {
        match self.identity_from.as_str() {
            "settings" => "flashwarden.yaml",
            "library-list" => "library list",
            _ => "not declared: named from its file name",
        }
    }

    /// automatic: it has a version a vulnerability database can be matched
    /// against. by hand: it has none, so someone has to check it. None: your
    /// own code and unclassified files, which no database lists.
    pub fn cve_check(&self) -> Option<&'static str> {
        if self.category == "first-party" || self.category == "unknown" {
            return None;
        }
        Some(if self.version.is_some() { "automatic" } else { "by hand" })
    }

    /// What a person checking it by hand can go on.
    pub fn cve_hint(&self) -> String {
        let mut parts = Vec::new();
        if let Some(o) = self.origin() {
            parts.push(o);
        }
        match &self.upstream_match {
            Some(m) if m.confident() => {
                let (f, l) = (m.first.clone().unwrap_or_default(), m.last.clone().unwrap_or_default());
                let span = if f == l { format!("{} ({})", f.0, f.1) } else { format!("{} ({}) to {} ({})", f.0, f.1, l.0, l.1) };
                parts.push(format!(
                    "its files match upstream commits {span}{}; check upstream fixes made after that",
                    m.before.as_ref().map(|b| format!(", after release {b}")).unwrap_or_default()
                ));
            }
            Some(_) => parts.push("its files match no upstream version closely enough to name one".into()),
            None => {}
        }
        if parts.is_empty() {
            parts.push(
                match self.category.as_str() {
                    "toolchain" => "check the release notes of your toolchain",
                    "opaque" => "set its version in flashwarden.yaml",
                    "prebuilt" => "declare it under 'opaque' in flashwarden.yaml with its version and source",
                    _ if self.identity_from == "yocto" || self.identity_from == "buildroot" || self.identity_from == "openwrt" => {
                        "the build gives no version for it; set one under 'overrides' in flashwarden.yaml"
                    }
                    _ => "no record of where it came from; set its version in flashwarden.yaml, or declare its folder under 'vendored' with 'source' and 'copied_on'",
                }
                .to_string(),
            );
        }
        parts.join("; ")
    }

    /// Files whose licence and copyright lines speak for this component. In
    /// your code, a library's configuration template does not.
    fn own_files(&self) -> Vec<&File> {
        self.files.values().filter(|f| f.template.is_none()).collect()
    }

    /// Files whose licence counts: those in the image, or not known to be out
    /// of it. If nothing of the component is in the image, all its files.
    fn licensed_files(&self) -> Vec<&File> {
        let files = self.own_files();
        let linked: Vec<&File> = files.iter().copied().filter(|f| f.linked != Some(false)).collect();
        if linked.is_empty() {
            files
        } else {
            linked
        }
    }

    pub fn declared_license(&self) -> Option<String> {
        let mut found: BTreeSet<String> = self.licensed_files().iter().filter_map(|f| f.license.clone()).collect();
        if let Some(p) = &self.package_license {
            found.insert(p.clone());
        }
        match found.len() {
            0 => None,
            1 => found.into_iter().next(),
            _ => Some(found.iter().map(|x| if x.contains(' ') { format!("({x})") } else { x.clone() }).collect::<Vec<_>>().join(" AND ")),
        }
    }

    pub fn file_licenses(&self) -> BTreeSet<String> {
        self.licensed_files().iter().filter_map(|f| f.license.clone()).collect()
    }

    /// Where the licence shown for it comes from.
    pub fn license_from(&self) -> String {
        if self.concluded_license.is_some() {
            return if self.concluded_from.as_deref() == Some("settings") { "flashwarden.yaml" } else { "concluded" }.into();
        }
        let package = match self.package_license_from.as_deref().unwrap_or("") {
            "settings" => "flashwarden.yaml",
            "license-file" => "LICENSE file",
            "library-list" => "library list",
            "upstream" => "upstream LICENSE file",
            "supplier-sbom" => "supplier SBOM",
            "yocto" => "Yocto's license.manifest",
            "buildroot" => "Buildroot's package information",
            "openwrt" => "OpenWrt's package information",
            "defaults" => "defaults.yaml",
            "cli" => "--license",
            _ => "package",
        };
        let files = !self.file_licenses().is_empty();
        if files && self.package_license.is_some() && self.category == "first-party" {
            return format!("files and {package}");
        }
        if files {
            return "files".into();
        }
        if self.package_license.is_some() {
            return package.into();
        }
        if self.default_license.is_some() || self.license_note.is_some() {
            return "known package".into();
        }
        "not stated".into()
    }

    pub fn shown_license(&self) -> String {
        self.concluded_license
            .clone()
            .or_else(|| self.declared_license())
            .or_else(|| self.default_license.clone())
            .or_else(|| self.license_note.clone())
            .unwrap_or_else(|| "not stated".into())
    }

    pub fn holders(&self) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        let mut own = self.own_files();
        own.sort_by(|a, b| a.name.cmp(&b.name));
        let extra = own.iter().filter(|f| f.linked != Some(false)).flat_map(|f| f.copyrights.iter().cloned());
        for h in self.copyrights.iter().cloned().chain(extra) {
            if !found.contains(&h) {
                found.push(h);
            }
        }
        found
    }

    /// Licences found only in files not linked into the image, with those
    /// files' names. They are left out of the declared licence.
    pub fn unlinked_licenses(&self) -> IndexMap<String, Vec<String>> {
        let mut counted: HashSet<Option<String>> = self.licensed_files().iter().map(|f| f.license.clone()).collect();
        counted.insert(self.package_license.clone());
        let mut left: IndexMap<String, Vec<String>> = IndexMap::new();
        let mut own = self.own_files();
        own.sort_by(|a, b| a.name.cmp(&b.name));
        for f in own {
            if let Some(l) = &f.license {
                if !counted.contains(&Some(l.clone())) {
                    left.entry(l.clone()).or_default().push(f.name.clone());
                }
            }
        }
        left
    }
}

/// A row of "your code by folder".
#[derive(Clone, Debug)]
pub struct FolderRow {
    pub folder: String,
    pub files: usize,
    pub bytes: Option<u64>,
    pub licenses: BTreeSet<String>,
    pub holders: Vec<String>,
    pub linked: bool,
    pub foreign: Vec<String>,
    pub component: String,
}

/// A library configuration template in your code.
#[derive(Clone, Debug)]
pub struct Template {
    pub file: String,
    pub library: String,
    pub license: Option<String>,
    pub holders: Vec<String>,
    pub component: String,
}

/// A library of your library list that was found.
#[derive(Clone, Debug)]
pub struct LibraryRow {
    pub name: String,
    pub folder: String,
    pub how: String,
    pub used: bool,
    /// The folder compared with what the library list records; None if it
    /// records no files.
    pub drift: Option<libraries::Drift>,
}

#[derive(Clone, Debug, Default)]
pub struct Inventory {
    pub product: String,
    pub version: Option<String>,
    pub supplier: String,
    pub components: Vec<Component>,
    pub warnings: Vec<String>,
    pub incomplete: Vec<String>,
    /// Component key#index -> keys it depends on.
    pub depends: BTreeMap<String, BTreeSet<String>>,
    pub contact: Option<String>,
    pub images: Vec<PathBuf>,
    pub variant: Option<String>,
    pub build_id: Option<String>,
    pub build_id_from: Option<String>,
    pub gnu_build_id: Option<String>,
    pub firmware_sha256: Option<String>,
    /// Your code by folder.
    pub folders: Vec<FolderRow>,
    /// Library configuration templates in your code.
    pub templates: Vec<Template>,
    /// Setting -> where it came from.
    pub settings_from: IndexMap<String, String>,
    /// Licence of your own code, from settings or defaults.
    pub license: Option<String>,
    /// Library list entries that were found.
    pub libraries: Vec<LibraryRow>,
    /// Supplier SBOMs read, and what they were used for (0.5.2).
    pub supplier_sboms: Vec<supplier::Used>,
    /// Folders left out of scope (0.5.2).
    pub out_of_scope: Vec<OutOfScopeRow>,
    /// Tips for the person running the scan: printed, never written to a file.
    pub hints: Vec<String>,
    /// Linux images (0.7.0): Yocto or Buildroot; None for firmware.
    pub system: Option<String>,
    /// Linux images: the target's processor (aarch64, arm, x86_64 ...), to
    /// match a CPE's target_hw; None for firmware (32-bit Arm), "unknown"
    /// when it could not be told, so that any target_hw matches (0.7.0).
    pub target_arch: Option<String>,
    /// Linux images: what the scan read, as (what, file) (0.7.0).
    pub inputs: Vec<(String, String)>,
    /// Linux images: the files the kernel was compiled from, to narrow its
    /// vulnerabilities down (0.7.1).
    pub kernel_sources: Option<crate::kernel::Sources>,
}

/// A folder flashwarden.yaml leaves out of scope, and what that did.
#[derive(Clone, Debug, Default)]
pub struct OutOfScopeRow {
    pub folder: String,
    pub reason: Option<String>,
    /// Compiled files left out: not in the image.
    pub left_out: usize,
    /// Its files in the image, kept in the SBOM.
    pub kept: usize,
    /// No linker map: whether its files are in the image is not known.
    pub unknown: bool,
}

pub fn sha256(path: &Path) -> String {
    util::sha256_file(path).unwrap_or_default()
}

/// Set the build ID: --build-id, else the ELF's GNU build ID, else its SHA-256.
pub fn identify_build(inventory: &mut Inventory, build: &Build, given: Option<&str>) {
    if let Some(elf) = build.outputs.iter().find(|p| util::suffix(p) == ".elf" && p.is_file()) {
        inventory.firmware_sha256 = Some(sha256(elf));
        inventory.gnu_build_id = gnu::elf_build_id(elf);
    }
    if let Some(g) = given.filter(|g| !g.is_empty()) {
        inventory.build_id = Some(g.to_string());
        inventory.build_id_from = Some("--build-id".into());
    } else if let Some(id) = &inventory.gnu_build_id {
        inventory.build_id = Some(format!("gnu-build-id:{id}"));
        inventory.build_id_from = Some("GNU build ID in the ELF".into());
    } else if let Some(sha) = &inventory.firmware_sha256 {
        inventory.build_id = Some(format!("sha256:{sha}"));
        inventory.build_id_from = Some("SHA-256 of the ELF".into());
    }
}

/// Why a --strict run fails: unknown versions, unidentified files, missing evidence.
pub fn strict_problems(inventory: &Inventory) -> Vec<String> {
    let mut problems: Vec<String> = inventory.incomplete.iter().map(|x| format!("missing evidence: {x}")).collect();
    for comp in &inventory.components {
        if comp.evidence_level() == "none" {
            problems.push(format!("{} unclassified file(s); assign them in flashwarden.yaml", comp.files.len()));
        } else if comp.identity_from == "location" && comp.category == "prebuilt" {
            problems
                .push(format!("{}: prebuilt library named only from its file name; declare it under 'opaque' in flashwarden.yaml with its file", comp.name));
        } else if comp.identity_from == "location" {
            problems.push(format!("{}: named only from its folder; declare it under 'vendored' in flashwarden.yaml", comp.name));
        } else if comp.version.is_none() && comp.origin().is_none() {
            problems.push(format!("{}: version unknown; set it, or record where it came from with 'source' and 'copied_on' under 'vendored'", comp.name));
        }
    }
    problems
}

fn git(directory: &Path, args: &[&str]) -> Option<String> {
    let mut command = Command::new("git");
    command.args(["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "--no-optional-locks", "-C"]).arg(directory).args(args);
    let out = util::run(&mut command, Some(Duration::from_secs(30)))?;
    if out.code == 0 {
        Some(out.stdout.trim().to_string())
    } else {
        None
    }
}

/// (version, commit) of the repository holding a directory.
///
/// "dirty" means one of the files that went into the build is modified or
/// untracked; build output lying around does not count.
pub fn git_state(directory: &Path, files: &[PathBuf]) -> (Option<String>, Option<String>) {
    let Some(commit) = git(directory, &["rev-parse", "HEAD"]).filter(|c| !c.is_empty()) else { return (None, None) };
    let version = git(directory, &["describe", "--tags", "--always"]).filter(|v| !v.is_empty()).unwrap_or_else(|| commit.chars().take(12).collect());
    let top = git(directory, &["rev-parse", "--show-toplevel"]).filter(|t| !t.is_empty());
    let inside: Vec<String> = match &top {
        Some(t) => {
            let top = util::resolve(Path::new(t));
            files.iter().filter(|f| util::inside(f, &top)).map(|f| util::posix(f)).collect()
        }
        None => Vec::new(),
    };
    let mut args = vec!["--literal-pathspecs", "status", "--porcelain", "--"];
    if inside.is_empty() {
        args.push(".");
    } else {
        args.extend(inside.iter().map(String::as_str));
    }
    let changed = git(directory, &args).is_some_and(|c| !c.is_empty());
    (Some(format!("{version}{}", if changed { "-dirty" } else { "" })), Some(commit))
}

fn is_toolchain(path: &Path) -> bool {
    let text = util::posix(path);
    text.contains("/arm-none-eabi/") || text.contains("/gcc/arm-none-eabi/")
}

/// Name of your own code: 'demo' -> 'demo application'. A product name that
/// already ends in app or application gets 'code' instead of a doubled word,
/// so it still differs from the firmware package of the same name.
pub fn application_name(product: &str) -> String {
    let chars: Vec<char> = product.chars().collect();
    let (upper, lower) = (|c: char| c.is_ascii_uppercase(), |c: char| c.is_ascii_lowercase());
    let mut words: Vec<String> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if upper(c) && i + 1 < chars.len() && lower(chars[i + 1]) || lower(c) {
            let start = i;
            i += 1;
            while i < chars.len() && lower(chars[i]) {
                i += 1;
            }
            words.push(chars[start..i].iter().collect());
        } else if upper(c) {
            let start = i;
            let mut end = i;
            while end < chars.len() && upper(chars[end]) {
                end += 1;
            }
            while end > start + 1 && end < chars.len() && lower(chars[end]) {
                end -= 1;
            }
            if end < chars.len() && lower(chars[end]) {
                i += 1; // no match here
                continue;
            }
            words.push(chars[start..end].iter().collect());
            i = end;
        } else if c.is_numeric() {
            let start = i;
            while i < chars.len() && chars[i].is_numeric() {
                i += 1;
            }
            words.push(chars[start..i].iter().collect());
        } else {
            i += 1;
        }
    }
    match words.last().map(|w| w.to_lowercase()) {
        Some(w) if w == "app" || w == "application" => format!("{product} code"),
        _ => format!("{product} application"),
    }
}

static IOC_FAMILY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^STM32Cube FW_(\w+) V(\d+(?:\.\d+)+)$").unwrap());
static HAL_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:stm32(\w+)-hal|cmsis-device-(\w+))$").unwrap());

/// Fill the STM32 HAL/LL and CMSIS Device versions the files do not state
/// from the firmware package the .ioc names. A version read from the files wins.
fn ioc_versions(build: &Build, arena: &mut [Component], components: &[usize]) {
    let package = build.ioc.get("ProjectManager.FirmwarePackage").cloned().unwrap_or_default();
    let Some(m) = IOC_FAMILY.captures(&package) else { return };
    let (family, version) = (m[1].to_uppercase(), m[2].to_string());
    for &i in components {
        let comp = &mut arena[i];
        if comp.key == "cmsis-rtos2-freertos" || comp.key == "cmsis-rtos-freertos" {
            ioc_rtos_wrapper(build, comp, &package, &family, &version);
            continue;
        }
        let Some(found) = HAL_KEY.captures(&comp.key) else { continue };
        if comp.category != "third-party" {
            continue;
        }
        let fam = found.get(1).or_else(|| found.get(2)).map(|x| x.as_str().to_uppercase()).unwrap_or_default();
        if fam != family {
            comp.notes.push(format!(".ioc names {package}, a different family; not used"));
            continue;
        }
        if comp.version.is_some() {
            comp.notes.push(format!(".ioc says the project was generated with {package}"));
            continue;
        }
        comp.version = Some(version.clone());
        comp.version_from = Some("ioc".into());
        comp.version_detail = Some(format!("ProjectManager.FirmwarePackage in the .ioc: {package}"));
        comp.purl = Some(format!("pkg:github/STMicroelectronics/STM32Cube{family}@v{version}"));
        comp.notes.push(format!(
            "version {version} is the STM32Cube{family} firmware package named in the .ioc ({package}); the files have no version macro, so the driver's own version number is not known"
        ));
    }
}

/// The CMSIS-RTOS wrapper ST ships inside FreeRTOS's folder in the STM32Cube
/// firmware package. Its files carry no version, so the package the .ioc
/// names gives one, marked as the package's: the wrapper's own (Arm
/// CMSIS-FreeRTOS) version stays unknown.
fn ioc_rtos_wrapper(build: &Build, comp: &mut Component, package: &str, family: &str, version: &str) {
    if comp.category != "third-party" || comp.version.is_some() {
        return;
    }
    let parents: Vec<PathBuf> = comp.files.values().map(|f| f.path.parent().unwrap_or(Path::new("/")).to_path_buf()).collect();
    let kernel = if parents.is_empty() { None } else { util::commonpath(&parents).parent().map(Path::to_path_buf) };
    let ok = kernel.as_ref().is_some_and(|k| k.join("tasks.c").is_file() || k.join("include").join("task.h").is_file());
    if !ok {
        comp.notes.push(format!(
            ".ioc names {package}, but this wrapper does not sit inside FreeRTOS's folder the way the package ships it, so its version is not taken from the package"
        ));
        return;
    }
    let api = if comp.key.starts_with("cmsis-rtos2") { "CMSIS_V2" } else { "CMSIS_V1" };
    let listed = build.ioc.iter().any(|(k, v)| format!("{k}={v}").to_uppercase().contains("FREERTOS"));
    comp.version = Some(version.to_string());
    comp.version_from = Some("ioc".into());
    comp.version_detail = Some(format!("ProjectManager.FirmwarePackage in the .ioc: {package}; the wrapper's files carry no version"));
    if comp.upstream.is_none() {
        comp.upstream = Some("CMSIS-FreeRTOS".into());
    }
    comp.purl = Some(format!("pkg:github/STMicroelectronics/STM32Cube{family}@v{version}"));
    comp.notes.push(format!(
        "version {version} is the STM32Cube{family} firmware package named in the .ioc ({package}), which ships this wrapper inside FreeRTOS's folder; Arm's own CMSIS-FreeRTOS version of these files is not known"
    ));
    comp.notes.push(format!(
        "the .ioc {}",
        if listed {
            format!("enables FreeRTOS ({api} interface expected)")
        } else {
            "does not mention FreeRTOS; check the wrapper came with the package".into()
        }
    ));
}

pub const NEWLIB_NOTE: &str = "several BSD-style licences (COPYING.NEWLIB)";
pub const NEWLIB_DETAIL: &str = "newlib is a collection of files under many permissive licences, listed in its COPYING.NEWLIB; no single SPDX expression covers it, so none is given. Add an override in flashwarden.yaml if your policy needs one";
static GCC_RUNTIME_OBJECT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^crt(?:i|n|begin|end|fastmath)\w*\.o$").unwrap());
static LIBC_STARTUP_OBJECT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:[\w-]+-)?crt0\w*\.o$").unwrap());
static NEWLIB_VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"_NEWLIB_VERSION\s+"([\d.]+)""#).unwrap());
static GCC_VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"GCC: \(.*\) (\d+\.\d+\.\d+)").unwrap());
static NEWLIB_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(c|g|m|nosys|rdimon)(_nano)?$").unwrap());
static STDCXX_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(stdc\+\+|supc\+\+)(_nano)?$").unwrap());
static DSP_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^arm_cortexM\w*_math$").unwrap());

fn newlib_version(path: Option<&Path>) -> Option<String> {
    let path = path?;
    for parent in path.ancestors().skip(1) {
        let header = parent.join("include").join("_newlib_version.h");
        if header.is_file() {
            return NEWLIB_VERSION.captures(&util::read_text_or_empty(&header)).map(|c| c[1].to_string());
        }
    }
    None
}

fn file_hashes(comp: &mut Component, path: &Path) {
    comp.sha256 = util::sha256_file(path).ok();
    comp.sha512 = util::sha512_file(path).ok();
}

fn toolchain(build: &Build) -> Vec<Component> {
    let mut components = Vec::new();
    let gcc = build.compilers.iter().find_map(|c| GCC_VERSION.captures(c).map(|m| m[1].to_string()));
    let mut compiler = Component::new("gcc", "GNU Arm Embedded GCC", "toolchain");
    compiler.version = gcc.clone();
    compiler.notes = if build.compilers.is_empty() {
        vec!["compiler version not found in the ELF".into()]
    } else {
        vec![format!("compiler strings in the ELF: {}", build.compilers.join("; "))]
    };
    compiler.identity_from = "binary".into();
    compiler.version_from = gcc.as_ref().map(|_| "binary".into());
    compiler.notes.push("build tool: it compiled the firmware and is not part of the image; its runtime libraries are listed on their own".into());
    components.push(compiler);
    let mut libraries: Vec<(&String, &(Option<PathBuf>, u64))> = build.libraries.iter().collect();
    libraries.sort_by(|a, b| a.0.cmp(b.0));
    for (name, (path, size)) in libraries {
        let key = name.strip_prefix("lib").unwrap_or(name);
        let key = key.strip_suffix(".a").unwrap_or(key).to_string();
        let mut comp;
        if key == "gcc" {
            comp = Component::new("libgcc", "libgcc", "toolchain");
            comp.version = gcc.clone();
            comp.identity_from = "binary".into();
            comp.version_from = gcc.as_ref().map(|_| "binary".into());
        } else if NEWLIB_KEY.is_match(&key) {
            let nano = if key.ends_with("_nano") { " (nano)" } else { "" };
            let version = newlib_version(path.as_deref());
            comp = Component::new(format!("newlib-{key}"), format!("newlib lib{key}{nano}"), "toolchain");
            comp.version_from = version.as_ref().map(|_| "files".into());
            comp.version = version;
            comp.identity_from = "binary".into();
            comp.license_note = Some(NEWLIB_NOTE.into());
            comp.license_detail = Some(NEWLIB_DETAIL.into());
            if key.starts_with("nosys") || key.starts_with("rdimon") {
                comp.notes.push("part of libgloss, the board support half of newlib".into());
            }
        } else if STDCXX_KEY.is_match(&key) {
            comp = Component::new("libstdc++", format!("lib{key}"), "toolchain");
            comp.version = gcc.clone();
            comp.identity_from = "binary".into();
            comp.version_from = gcc.as_ref().map(|_| "binary".into());
        } else if DSP_KEY.is_match(&key) {
            comp = Component::new(format!("cmsis-dsp-{key}"), format!("CMSIS-DSP ({name})"), "prebuilt");
            comp.supplier = Some("Arm".into());
            comp.purl = Some("pkg:github/ARM-software/CMSIS-DSP".into());
            comp.notes = vec!["prebuilt CMSIS-DSP library, named from its file name; its version is not in the file name".into()];
            comp.identity_from = "location".into();
            comp.default_license = Some("Apache-2.0".into());
            comp.license_detail = Some("Arm's CMSIS-DSP is Apache-2.0".into());
        } else {
            comp = Component::new(format!("prebuilt-{key}"), name.clone(), "prebuilt");
            comp.notes = vec!["prebuilt library: contents are not analysed; named only from its file name".into()];
            comp.identity_from = "location".into();
        }
        comp.linked_bytes = Some(*size);
        comp.archive = Some(name.clone());
        match path {
            Some(p) => file_hashes(&mut comp, p),
            None => comp.notes.push("library file not available on the scanning machine".into()),
        }
        components.push(comp);
    }
    components
}

/// The NVD's CPE for GCC and newlib's C and maths libraries, when their
/// version is known (0.6.1), so that their known vulnerabilities are looked
/// up. libgcc and libstdc++ come with GCC: its records are listed once, under
/// the compiler. libgloss (nosys, rdimon) has no CPE of its own.
pub fn toolchain_cpe(comp: &mut Component) {
    if comp.category != "toolchain" || comp.cpe.is_some() {
        return;
    }
    let Some(version) = comp.version.clone().filter(|v| !v.is_empty()) else { return };
    let product = if comp.key == "gcc" {
        "gnu:gcc"
    } else if NEWLIB_CPE_KEY.is_match(&comp.key) {
        "newlib_project:newlib"
    } else {
        return;
    };
    comp.cpe = Some(format!("cpe:2.3:a:{product}:{version}:*:*:*:*:*:*:*"));
}

static NEWLIB_CPE_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^newlib-(c|g|m)(_nano)?$").unwrap());

/// Object files the linker used that no compiled source accounts for: the
/// toolchain's startup objects, and objects handed over without source.
fn loose_objects(build: &Build, arena: &mut Vec<Component>, components: &[usize], warnings: &mut Vec<String>) -> Vec<usize> {
    let mut added: Vec<usize> = Vec::new();
    let gcc = components.iter().find(|&&i| arena[i].key == "gcc").copied();
    type Object<'a> = (&'a String, &'a (Option<PathBuf>, Option<u64>));
    let mut objects: Vec<Object> = build.objects.iter().collect();
    objects.sort_by(|a, b| a.0.cmp(b.0));
    for (name, (path, size)) in objects {
        let toolchain = match path {
            None => true,
            Some(p) => is_toolchain(p) || util::posix(p).contains("/lib/gcc/"),
        };
        let find = |arena: &Vec<Component>, added: &Vec<usize>, keys: &[&str]| -> Option<usize> {
            components.iter().chain(added.iter()).find(|&&i| keys.contains(&arena[i].key.as_str())).copied()
        };
        let target = if toolchain && GCC_RUNTIME_OBJECT.is_match(name) {
            match find(arena, &added, &["libgcc"]) {
                Some(t) => t,
                None => {
                    let version = gcc.and_then(|g| arena[g].version.clone());
                    let mut c = Component::new("libgcc", "libgcc", "toolchain");
                    c.version_from = version.as_ref().map(|_| "binary".into());
                    c.version = version;
                    c.identity_from = "binary".into();
                    c.notes.push("named from the GCC runtime startup objects the linker used".into());
                    arena.push(c);
                    added.push(arena.len() - 1);
                    arena.len() - 1
                }
            }
        } else if toolchain && LIBC_STARTUP_OBJECT.is_match(name) {
            match find(arena, &added, &["newlib-c_nano", "newlib-c"]) {
                Some(t) => t,
                None => {
                    let mut c = Component::new("newlib-c", "newlib libc", "toolchain");
                    c.version = newlib_version(path.as_deref());
                    c.identity_from = "binary".into();
                    c.license_note = Some(NEWLIB_NOTE.into());
                    c.license_detail = Some(NEWLIB_DETAIL.into());
                    c.version_from = c.version.as_ref().map(|_| "files".into());
                    arena.push(c);
                    added.push(arena.len() - 1);
                    arena.len() - 1
                }
            }
        } else {
            let mut c = Component::new(format!("prebuilt-object-{}", slug(name)), name.clone(), "prebuilt");
            c.notes = vec!["object file the linker used, with no source or dependency file: contents are not analysed; named only from its file name".into()];
            c.identity_from = "location".into();
            c.archive = Some(name.clone());
            match path {
                Some(p) => file_hashes(&mut c, p),
                None => c.notes.push("object file not available on the scanning machine".into()),
            }
            warnings.push(format!("{name}: object file linked with no source; declare it under 'opaque' in flashwarden.yaml with its file"));
            c.linked_bytes = Some(c.linked_bytes.unwrap_or(0) + size.unwrap_or(0));
            arena.push(c);
            added.push(arena.len() - 1);
            continue;
        };
        let comp = &mut arena[target];
        comp.notes.push(format!(
            "includes the startup object {name}{}",
            match size {
                Some(s) if *s > 0 => format!(" ({s} bytes in the image)"),
                _ => String::new(),
            }
        ));
        if let Some(s) = size.filter(|s| *s > 0) {
            comp.linked_bytes = Some(comp.linked_bytes.unwrap_or(0) + s);
        }
    }
    added
}

pub const MODULE_STOP: [&str; 6] = ["inc", "src", "include", "source", "sources", "startup"];
pub const VENDOR_FOLDERS: [&str; 13] =
    ["drivers", "middlewares", "third_party", "thirdparty", "third-party", "external", "extern", "ext", "vendor", "vendors", "lib", "libs", "libraries"];

/// 'Core/SAC/src/x.c' -> 'Core/SAC'; 'Drivers/API/inc/cm3/a.h' -> 'Drivers/API'.
pub fn module_of(name: &str) -> String {
    let parts: Vec<&str> = name.split('/').collect();
    let mut out: Vec<&str> = Vec::new();
    for (index, part) in parts[..parts.len() - 1].iter().enumerate() {
        if index > 0 && MODULE_STOP.contains(&part.to_lowercase().as_str()) {
            break;
        }
        out.push(part);
        if out.len() == 3 {
            break;
        }
    }
    if out.is_empty() {
        ".".into()
    } else {
        out.join("/")
    }
}

fn own(holder: &str, own: &[String]) -> bool {
    let h = holder.to_lowercase();
    own.iter().any(|o| {
        let o = o.to_lowercase();
        h.contains(&o) || o.contains(&h)
    })
}

/// Your code, folder by folder, with what its files say about authorship.
pub fn first_party_folders(comp: &Component, own_names: &[String]) -> Vec<FolderRow> {
    let mut rows: IndexMap<String, (FolderRow, Vec<String>)> = IndexMap::new();
    for f in comp.files.values() {
        let folder = module_of(&f.name);
        let (row, generated) = rows.entry(folder.clone()).or_insert_with(|| {
            (
                FolderRow {
                    folder,
                    files: 0,
                    bytes: None,
                    licenses: BTreeSet::new(),
                    holders: Vec::new(),
                    linked: false,
                    foreign: Vec::new(),
                    component: String::new(),
                },
                Vec::new(),
            )
        });
        row.files += 1;
        if let Some(b) = f.bytes {
            row.bytes = Some(row.bytes.unwrap_or(0) + b);
        }
        if f.template.is_some() {
            continue; // the template's header is the library's, not yours
        }
        if f.linked != Some(false) {
            row.linked = true;
            if let Some(l) = &f.license {
                row.licenses.insert(l.clone());
            }
            for h in &f.copyrights {
                if !row.holders.contains(h) {
                    row.holders.push(h.clone());
                }
            }
            if f.classification.starts_with("CubeMX generated") {
                generated.extend(f.copyrights.iter().cloned()); // ST's template line above your edits
            }
        }
    }
    let mut out: Vec<FolderRow> = rows
        .into_values()
        .map(|(mut row, generated)| {
            row.foreign = row.holders.iter().filter(|h| !own(h, own_names) && !generated.contains(h)).cloned().collect();
            row
        })
        .collect();
    out.sort_by(|a, b| a.folder.cmp(&b.folder));
    out
}

fn check_first_party(comp: &Component, own_names: &[String], warnings: &mut Vec<String>) -> Vec<FolderRow> {
    let rows = first_party_folders(comp, own_names);
    for row in &rows {
        let folder = &row.folder;
        let top = folder.split('/').next().unwrap_or("").to_lowercase();
        let copyleft: Vec<&String> = row.licenses.iter().filter(|x| x.contains("GPL")).collect();
        if !row.linked {
            continue;
        }
        if !copyleft.is_empty() {
            warnings.push(format!(
                "{}: {folder} carries {} in code that is in the image; if it is someone else's, declare it under 'vendored'",
                comp.name,
                copyleft.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            ));
        }
        if !row.foreign.is_empty() {
            let mut shown = row.foreign.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
            if row.foreign.len() > 3 {
                shown += &format!(" and {} more", row.foreign.len() - 3);
            }
            warnings.push(format!(
                "{}: {folder} has copyright lines naming {shown}; if it is not your code, declare it under 'vendored' in flashwarden.yaml, if it is, add the names to 'copyright_holders'",
                comp.name
            ));
        } else if VENDOR_FOLDERS.contains(&top.as_str()) && folder.contains('/') {
            warnings.push(format!(
                "{}: {folder} is not a library Flashwarden knows, but sits under {}/, where vendor code usually goes; declare it under 'vendored' or under 'components' in flashwarden.yaml",
                comp.name,
                folder.split('/').next().unwrap_or("")
            ));
        }
    }
    rows
}

fn describe_third_party(comp: &mut Component, warnings: &mut Vec<String>) {
    let mut names: Vec<String> = comp.files.values().map(|f| f.name.clone()).collect();
    names.sort();
    if comp.key == "st-cubemx" {
        comp.notes.push(format!("files: {}", names.join(", ")));
        if comp.version_from.as_deref() == Some("ioc") {
            let v = comp.version.clone().unwrap_or_default();
            comp.version_detail = Some(format!("MxCube.Version in the .ioc: STM32CubeMX {v} generated these files"));
            comp.notes.push(format!("version {v} is the STM32CubeMX version named in the .ioc, not a version of the files themselves"));
        }
    }
    if comp.identity_from == "location" {
        let tops: BTreeSet<&str> = names.iter().map(|n| n.split('/').next().unwrap_or("")).collect();
        if tops.len() == 1 && names.iter().all(|n| n.contains('/')) {
            let inner = tops.into_iter().next().unwrap_or("").to_string();
            comp.notes.push(format!("all its files are in {inner}/, so the library may be called {inner}"));
            warnings.push(format!("{}: all its files are in {inner}/; check which name the library goes by when you declare it", comp.name));
        }
    }
    if comp.key.starts_with("freemodbus") {
        let port: Vec<&File> = comp.files.values().filter(|f| !f.name.starts_with("modbus/")).collect();
        if !port.is_empty() {
            let folders: BTreeSet<String> = port.iter().map(|f| module_of(&f.name)).collect();
            let holders: BTreeSet<&String> = port.iter().flat_map(|f| f.copyrights.iter()).collect();
            let note = format!(
                "{} file(s) outside modbus/ ({}): the port layer, often written or adapted for the board{}",
                port.len(),
                folders.into_iter().collect::<Vec<_>>().join(", "),
                if holders.is_empty() {
                    "; they carry no copyright line".to_string()
                } else {
                    format!("; copyright lines name {}", holders.into_iter().cloned().collect::<Vec<_>>().join(", "))
                }
            );
            comp.notes.push(note);
        }
    }
    if comp.file_licenses().is_empty() && comp.package_license.is_none() && comp.files.values().any(|f| f.refers_to_license_file && f.linked != Some(false)) {
        comp.notes.push("its files say the licence is in a LICENSE file at the package root, which is not in your source tree".into());
    }
}

static SLUG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^a-z0-9.]+").unwrap());

pub fn slug(name: &str) -> String {
    let s = SLUG.replace_all(&name.to_lowercase(), "-").trim_matches('-').to_string();
    if s.is_empty() {
        "component".into()
    } else {
        s
    }
}

fn vendored_roots(config: &Config, base: &Path, warnings: &mut Vec<String>) -> Result<IndexMap<PathBuf, Found>> {
    let mut roots: IndexMap<PathBuf, Found> = IndexMap::new();
    for entry in &config.vendored {
        let root = util::resolve(&base.join(&entry.path));
        if !root.is_dir() {
            warnings.push(format!("vendored root for {} not found: {}", entry.name, entry.path));
        }
        if roots.contains_key(&root) {
            return Err(crate::Error::msg(format!("vendored path {} is listed twice", entry.path)));
        }
        let mut found = Found::new(format!("vendored-{}", slug(&entry.name)), entry.name.clone(), &root)
            .version(entry.version.clone())
            .purl(entry.purl.clone())
            .cpe(entry.cpe.clone())
            .evidence("named in flashwarden.yaml")
            .identity("settings");
        found.supplier = entry.supplier.clone();
        found.version_from = entry.version.as_ref().map(|_| "settings".into());
        found.license = entry.license.clone();
        found.explicit = true;
        found.source = entry.source.clone();
        found.copied_on = entry.copied_on.clone();
        roots.insert(root, found.done());
    }
    Ok(roots)
}

fn shown_root(root: &Path, project: &Path) -> String {
    match root.strip_prefix(project) {
        Ok(rel) => util::rel_posix(rel),
        Err(_) => util::posix(root),
    }
}

/// Add the libraries of your library list found among the compiled files to
/// the vendored roots. The project's own 'vendored' entries win: a library of
/// the same name, or a folder at or inside one of them, is left to them.
fn library_roots(
    listed: &[Library],
    paths: &[PathBuf],
    project: &Path,
    vendored: &mut IndexMap<PathBuf, Found>,
    warnings: &mut Vec<String>,
) -> IndexMap<PathBuf, libraries::Match> {
    if listed.is_empty() {
        return IndexMap::new();
    }
    let hashes: IndexMap<PathBuf, String> = paths.iter().filter(|p| p.is_file()).map(|p| (p.clone(), sha256(p))).collect();
    let names: HashSet<String> = vendored.values().map(|f| f.name.to_lowercase()).collect();
    let mut matches = IndexMap::new();
    for m in libraries::find(listed, &hashes, project, warnings) {
        let lib = m.library.clone();
        let root = m.root.clone();
        let how = m.how();
        matches.insert(root.clone(), m);
        if names.contains(&lib.name.to_lowercase()) || vendored.keys().any(|r| util::inside(&root, r)) {
            continue;
        }
        let mut found = Found::new(format!("vendored-{}", slug(&lib.name)), lib.name.clone(), &root)
            .version(lib.version.clone())
            .purl(lib.purl.clone())
            .cpe(lib.cpe.clone())
            .evidence(how)
            .identity("library-list");
        found.supplier = lib.supplier.clone();
        found.version_from = lib.version.as_ref().map(|_| "library-list".into());
        found.license = lib.license.clone();
        found.explicit = true;
        found.source = lib.source.clone().or_else(|| lib.repo.clone());
        found.copied_on = lib.copied_on.clone();
        found.upstream_commit = lib.commit.clone();
        vendored.insert(root, found.done());
    }
    matches
}

/// Compiled files in the folders flashwarden.yaml leaves out of scope that
/// are not in the image, and a row per folder. Files of such a folder that
/// are in the image stay in the SBOM, with a warning.
fn out_of_scope_files(build: &Build, config: &Config, base: &Path, warnings: &mut Vec<String>) -> (HashSet<PathBuf>, Vec<OutOfScopeRow>) {
    if config.out_of_scope.is_empty() {
        return (HashSet::new(), Vec::new());
    }
    let roots: Vec<PathBuf> = config.out_of_scope.iter().map(|o| util::resolve(&base.join(&o.path))).collect();
    let mut seen: Vec<BTreeSet<PathBuf>> = vec![BTreeSet::new(); roots.len()];
    let mut kept: Vec<BTreeSet<PathBuf>> = vec![BTreeSet::new(); roots.len()];
    let mut unknown = vec![false; roots.len()];
    for unit in &build.units {
        let Some(source) = &unit.source else { continue };
        let linked = unit.linked_bytes.map(|b| b > 0);
        for path in std::iter::once(source).chain(unit.headers.iter()) {
            // the deepest folder that holds it
            let Some(r) = roots.iter().enumerate().filter(|(_, r)| util::inside(path, r)).max_by_key(|(_, r)| r.components().count()).map(|(i, _)| i) else {
                continue;
            };
            seen[r].insert(path.clone());
            match linked {
                Some(true) => {
                    kept[r].insert(path.clone());
                }
                None => unknown[r] = true,
                Some(false) => {}
            }
        }
    }
    let mut excluded = HashSet::new();
    let mut rows = Vec::new();
    for (i, entry) in config.out_of_scope.iter().enumerate() {
        let left: Vec<&PathBuf> = seen[i].difference(&kept[i]).collect();
        excluded.extend(left.iter().map(|p| (*p).clone()));
        if seen[i].is_empty() {
            warnings.push(format!("out_of_scope {}: no compiled file is in it", entry.path));
        }
        if !kept[i].is_empty() {
            warnings.push(format!(
                "out_of_scope {}: {} of its compiled file(s) are in the image, so they stay in the SBOM; only what is not in the image is left out",
                entry.path,
                kept[i].len()
            ));
        }
        if unknown[i] {
            warnings.push(format!(
                "out_of_scope {}: there is no linker map, so whether its files are in the image is not known; they are left out as asked",
                entry.path
            ));
        }
        rows.push(OutOfScopeRow { folder: entry.path.clone(), reason: entry.reason.clone(), left_out: left.len(), kept: kept[i].len(), unknown: unknown[i] });
    }
    (excluded, rows)
}

/// Prebuilt libraries the linker used that your library list records by
/// their SHA-256 ('archives', written by 'flashwarden library NAME --archive FILE').
fn binary_libraries(listed: &[Library], arena: &mut [Component], components: &[usize], warnings: &mut Vec<String>) {
    let binaries: Vec<&Library> = listed.iter().filter(|l| !l.archives.is_empty()).collect();
    if binaries.is_empty() {
        return;
    }
    for &i in components {
        let comp = &mut arena[i];
        if comp.category != "prebuilt" || comp.identity_from != "location" {
            continue;
        }
        let Some(file) = comp.archive.clone() else { continue };
        let by_hash = comp.sha256.as_ref().and_then(|sha| binaries.iter().find(|l| l.archives.values().any(|v| v.contains(sha))));
        let Some(lib) = by_hash.copied() else {
            if let Some(lib) = binaries.iter().find(|l| l.archives.contains_key(&file)) {
                let why = if comp.sha256.is_some() {
                    "but a different SHA-256: another build of it"
                } else {
                    "but the file is not on this machine, so its SHA-256 could not be compared"
                };
                warnings.push(format!(
                    "{file}: named like the archive your library list records for {} ({}), {why}; record it with 'flashwarden library {} --archive FILE' if it is the same library",
                    lib.name,
                    util::shown(&lib.declared_in),
                    lib.name
                ));
            }
            continue;
        };
        comp.name = lib.name.clone();
        comp.identity_from = "library-list".into();
        comp.version = lib.version.clone();
        comp.version_from = lib.version.as_ref().map(|_| "library-list".into());
        if lib.supplier.is_some() {
            comp.supplier = lib.supplier.clone();
        }
        if lib.purl.is_some() {
            comp.purl = lib.purl.clone();
        }
        if lib.cpe.is_some() {
            comp.cpe = lib.cpe.clone();
        }
        if let Some(l) = &lib.license {
            comp.package_license = Some(l.clone());
            comp.package_license_from = Some("library-list".into());
            comp.default_license = None;
            comp.license_detail = None;
        }
        match &lib.source {
            Some(s) if s.starts_with("http://") || s.starts_with("https://") => comp.download = Some(s.clone()),
            other => comp.source_info = other.clone(),
        }
        comp.copied_on = lib.copied_on.clone();
        comp.notes.retain(|n| !n.contains("named only") && !n.contains("named from its file name"));
        comp.notes.push(format!("recognised from your library list ({}): {file} has a SHA-256 recorded there", util::shown(&lib.declared_in)));
        if comp.version.is_none() {
            warnings.push(format!("{}: version unknown", comp.name));
        }
    }
}

/// Components declared in flashwarden.yaml that the build cannot show: radio
/// stacks, a bootloader flashed on its own, prebuilt libraries.
fn opaque(
    config: &Config,
    base: &Path,
    arena: &mut Vec<Component>,
    components: &[usize],
    warnings: &mut Vec<String>,
    incomplete: &mut Vec<String>,
) -> Vec<usize> {
    let mut added = Vec::new();
    for entry in &config.opaque {
        let name = &entry.name;
        let path = entry.file.as_ref().map(|f| util::resolve(&base.join(f)));
        let mut actual = None;
        if let Some(p) = &path {
            if p.is_file() {
                actual = Some(sha256(p));
            } else {
                incomplete.push(format!("opaque component {name}: file not found: {}", entry.file.clone().unwrap_or_default()));
            }
        }
        // A prebuilt library the linker used is the same component: describe it.
        // It is found by its file name, or by the SHA-256 given (0.5.2).
        let library = path
            .as_ref()
            .and_then(|p| {
                let file_name = util::name(p);
                components.iter().find(|&&i| arena[i].archive.as_deref() == Some(file_name.as_str())).copied()
            })
            .or_else(|| {
                let wanted = actual.as_ref().or(entry.sha256.as_ref())?;
                components.iter().find(|&&i| arena[i].archive.is_some() && arena[i].sha256.as_ref() == Some(wanted)).copied()
            });
        let index = match library {
            Some(i) => {
                let comp = &mut arena[i];
                comp.name = name.clone();
                comp.notes.retain(|n| !n.contains("named only"));
                comp.notes.push(format!("declared in flashwarden.yaml; the linker used {}", comp.archive.clone().unwrap_or_default()));
                if comp.sha256.is_some() && actual.is_none() {
                    actual = comp.sha256.clone();
                }
                if entry.shipped == "separately" {
                    warnings.push(format!("{name}: flashwarden.yaml says it ships separately, but the linker put it in this image"));
                }
                comp.shipped = Some("in-image".into());
                i
            }
            None => {
                let mut comp = Component::new(format!("opaque-{}", slug(name)), name.clone(), "opaque");
                comp.notes = vec!["declared in flashwarden.yaml; contents are not analysed".into()];
                comp.shipped = Some(entry.shipped.clone());
                arena.push(comp);
                added.push(arena.len() - 1);
                arena.len() - 1
            }
        };
        let comp = &mut arena[index];
        comp.identity_from = "settings".into();
        comp.version = entry.version.clone();
        comp.version_from = entry.version.as_ref().map(|_| "settings".into());
        if entry.supplier.is_some() {
            comp.supplier = entry.supplier.clone();
        }
        comp.purl = entry.purl.clone();
        comp.cpe = entry.cpe.clone();
        comp.package_license = entry.license.clone();
        comp.support_end = entry.support_end.clone();
        match &entry.source {
            Some(s) if s.starts_with("http://") || s.starts_with("https://") => comp.download = Some(s.clone()),
            other => comp.source_info = other.clone(),
        }
        let declared = &entry.sha256;
        match (declared, &actual) {
            (Some(d), Some(a)) if d != a => {
                incomplete.push(format!(
                    "opaque component {name}: {} does not match the SHA-256 in flashwarden.yaml",
                    path.as_deref().map(util::name).unwrap_or_default()
                ));
                comp.notes.push(format!("SHA-256 in flashwarden.yaml: {d}; the file has {a}"));
            }
            (Some(_), Some(_)) => comp.notes.push("SHA-256 in flashwarden.yaml matches the file".into()),
            (Some(_), None) => comp.notes.push("SHA-256 taken from flashwarden.yaml; no file was checked".into()),
            _ => {}
        }
        let wanted = actual.clone().or_else(|| declared.clone());
        if comp.sha256 != wanted {
            comp.sha512 = None;
        }
        comp.sha256 = wanted;
        if comp.version.is_none() {
            warnings.push(format!("{name}: version unknown"));
        }
    }
    added
}

/// Key of the fingerprints prefix for repositories named with --repo.
pub const REPO_KEY: &str = "repo:";

/// The repository named with --repo for this component (by its name, or the
/// key of the library detected in it), if any.
fn asked_repo(comp: &Component, prints: &IndexMap<String, Package>) -> Option<String> {
    [Some(comp.name.to_lowercase()), comp.library.as_ref().map(|l| l.to_lowercase())]
        .into_iter()
        .flatten()
        .map(|n| format!("{REPO_KEY}{n}"))
        .find(|k| prints.contains_key(k))
}

/// The fingerprints that fit a component: by the library detected in it, its
/// name, or the library its files name in their headers.
fn library_of(comp: &Component, prints: &IndexMap<String, Package>) -> Option<String> {
    if let Some(key) = asked_repo(comp, prints) {
        return Some(key);
    }
    if let Some(l) = comp.library.as_ref().filter(|l| prints.contains_key(*l)) {
        return Some(l.clone());
    }
    let name = comp.name.to_lowercase();
    for (key, package) in prints {
        if name == key.to_lowercase() || name == package.name.to_lowercase() {
            return Some(key.clone());
        }
    }
    let signs: Vec<&str> = comp.files.values().filter_map(|f| identify::signature(&f.path).map(|s| s.key)).collect();
    let mut best: Option<(&str, usize)> = None;
    for s in &signs {
        let count = signs.iter().filter(|x| *x == s).count();
        if best.is_none_or(|b| count > b.1) {
            best = Some((s, count));
        }
    }
    best.map(|b| b.0.to_string()).filter(|k| prints.contains_key(k))
}

/// Compare a copied library with its upstream history. A confident match
/// with a release in range sets the version, marked as inferred.
fn infer_version(comp: &mut Component, prints: &IndexMap<String, Package>, warnings: &mut Vec<String>) {
    let Some(library) = library_of(comp, prints) else { return };
    let files: Vec<(String, Vec<u8>)> =
        comp.files.values().filter(|f| f.path.is_file()).filter_map(|f| Some((f.name.clone(), std::fs::read(&f.path).ok()?))).collect();
    let package = &prints[&library];
    let shown_key = library.strip_prefix(REPO_KEY).unwrap_or(&library).to_string();
    let Some(found) = fingerprints::match_copy(package, &shown_key, &files) else { return };
    comp.notes.push(format!("compared with upstream history: {}", found.describe()));
    if let Some(origin) = upstream::origin(package, &found) {
        comp.upstream_commit = Some(origin.commit.clone());
        comp.notes.push(format!("upstream match: {}", origin.describe()));
        if comp.download.is_none() && comp.source_info.is_none() {
            comp.download = origin.download.clone();
        }
        if comp.purl.is_none() && comp.version.is_none() {
            comp.purl = origin.purl.clone();
        }
        if let (Some(licence), None) = (&origin.license, comp.declared_license()) {
            comp.package_license = Some(licence.clone());
            comp.package_license_from = Some("upstream".into());
            comp.license_detail =
                Some(format!("{} at commit {}", origin.license_file.clone().unwrap_or_default(), &origin.commit[..origin.commit.len().min(12)]));
        }
    }
    if comp.version.is_some() {
        // named with --repo but its version is known: keep it, only compare
        if found.confident() && !found.changed_files.is_empty() && comp.modified.is_none() {
            comp.modified = Some(Modified { against: format!("upstream {}", match_place(&found)), files: found.changed_files.clone(), compared: found.files });
        }
        comp.upstream_match = Some(found);
        return;
    }
    if let (true, Some(version)) = (found.confident(), found.version()) {
        comp.version = Some(version.clone());
        comp.version_from = Some("inferred".into());
        comp.version_detail = Some(found.describe());
        let tag = &found.releases[0];
        if let Some(p) = &comp.purl {
            if !p.contains('@') {
                comp.purl = Some(format!("{p}@{tag}"));
            }
        }
        comp.notes.push(format!("version {version} is inferred from file hashes, not written in the files; confirm it, then set it in flashwarden.yaml"));
        if found.releases.len() > 1 {
            comp.notes.push(format!("its files are the same in releases {}; the earliest is given", found.releases.join(", ")));
        }
        warnings.push(format!("{}: version {version} inferred from file hashes; confirm it and set it in flashwarden.yaml", comp.name));
    }
    let differ = found.comparable().saturating_sub(found.best);
    if found.confident() && differ > 0 {
        comp.notes.push(format!("{differ} file(s) differ from that upstream state: local changes, which a CVE fix list for that release may not cover"));
    }
    if found.confident() && !found.changed_files.is_empty() && comp.modified.is_none() {
        comp.modified = Some(Modified { against: format!("upstream {}", match_place(&found)), files: found.changed_files.clone(), compared: found.files });
    }
    comp.upstream_match = Some(found);
}

/// "freemodbus at v1.5", or at its commit when no release is in range.
fn match_place(found: &fingerprints::Match) -> String {
    let repo = found.repo.clone().unwrap_or_else(|| found.library.clone());
    match (found.releases.first(), &found.first) {
        (Some(tag), _) => format!("{repo} at {tag}"),
        (None, Some((sha, _))) => format!("{repo} at commit {sha}"),
        _ => repo,
    }
}

static INCLUDE_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?m)^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]"#).unwrap());

/// What a file of the build belongs to.
struct Placer<'a> {
    project: PathBuf,
    declared: Vec<(usize, Vec<PathBuf>)>,
    default: usize,
    unknown: usize,
    third: IndexMap<(String, PathBuf), usize>,
    known: IndexMap<PathBuf, Found>,
    vendored: IndexMap<PathBuf, Found>,
    per_file: HashMap<PathBuf, Found>,
    arena: &'a mut Vec<Component>,
}

impl Placer<'_> {
    fn third_party(&mut self, found: &Found, use_git: bool) -> usize {
        let key = (found.key.clone(), found.root.clone());
        if let Some(&i) = self.third.get(&key) {
            return i;
        }
        let mut licence = found.license.clone();
        let mut licence_from = licence.as_ref().map(|_| if found.identity_from == "library-list" { "library-list" } else { "settings" }.to_string());
        if licence.is_none() && use_git {
            licence = identify::directory_license(&found.root);
            licence_from = licence.as_ref().map(|_| "license-file".into());
        }
        let mut comp = Component::new(found.key.clone(), found.name.clone(), "third-party");
        comp.version = found.version.clone();
        comp.supplier = found.supplier.clone();
        comp.purl = found.purl.clone();
        comp.cpe = found.cpe.clone();
        comp.upstream = found.upstream.clone();
        comp.package_license = licence;
        comp.package_license_from = licence_from;
        comp.notes = vec![format!("identified by: {}", found.evidence)];
        comp.identity_from = found.identity_from.clone();
        comp.version_from = found.version_from.clone();
        comp.copied_on = found.copied_on.clone();
        comp.upstream_commit = found.upstream_commit.clone();
        comp.library = found.library.clone().or_else(|| if found.key.starts_with("vendored-") { None } else { Some(found.key.clone()) });
        match &found.source {
            Some(s) if s.starts_with("http://") || s.starts_with("https://") => comp.download = Some(s.clone()),
            Some(s) if !s.is_empty() => comp.source_info = Some(s.clone()),
            _ => {}
        }
        if use_git && found.root.join(".git").exists() {
            let (version, commit) = git_state(&found.root, &[]); // whole library
            comp.commit = commit;
            if comp.version.is_none() && version.is_some() {
                comp.version = version;
                comp.version_from = Some("git".into());
            }
        }
        self.arena.push(comp);
        let i = self.arena.len() - 1;
        self.third.insert(key, i);
        i
    }

    fn place(&mut self, path: &Path) -> (usize, PathBuf) {
        if let Some(found) = self.per_file.get(path).cloned() {
            return (self.third_party(&found, false), found.root.clone());
        }
        // An explicit path in flashwarden.yaml beats automatic detection; of
        // two explicit paths, the deeper one wins.
        let mut best: Option<(usize, usize, &PathBuf)> = None;
        for (c, paths) in &self.declared {
            for p in paths {
                if util::inside(path, p) {
                    let depth = p.components().count();
                    if best.is_none_or(|b| depth > b.0) {
                        best = Some((depth, *c, p));
                    }
                }
            }
        }
        let deepest_vendored = self.vendored.keys().filter(|r| util::inside(path, r)).map(|r| r.components().count()).max().unwrap_or(0);
        if let Some((depth, comp, root)) = best {
            if depth >= deepest_vendored {
                let place = if util::inside(path, &self.project) { self.project.clone() } else { root.parent().unwrap_or(Path::new("/")).to_path_buf() };
                return (comp, place);
            }
        }
        let mut found = identify::find_component(path, &self.known, &self.vendored);
        // A tree that holds the whole project does not claim the project's
        // files (a Zephyr application kept inside the Zephyr repository).
        if let Some(f) = &found {
            if !f.explicit && f.root != self.project && util::inside(&self.project, &f.root) && util::inside(path, &self.project) {
                found = None;
            }
        }
        if let Some(f) = found {
            return (self.third_party(&f, true), f.root.clone());
        }
        if util::inside(path, &self.project) {
            return (if self.declared.is_empty() { self.default } else { self.unknown }, self.project.clone());
        }
        (self.unknown, path.parent().and_then(Path::parent).unwrap_or(Path::new("/")).to_path_buf())
    }
}

fn add_file(comp: &mut Component, path: &Path, root: &Path, kind: &str, linked: Option<bool>, size: Option<u64>) {
    if let Some(existing) = comp.files.get_mut(path) {
        existing.linked = merge_linked(existing.linked, linked);
        if let Some(s) = size {
            existing.bytes = Some(existing.bytes.unwrap_or(0) + s);
        }
        return;
    }
    let name = match path.strip_prefix(root) {
        Ok(rel) => util::rel_posix(rel),
        Err(_) => format!("external/{}/{}", path.parent().map(util::name).unwrap_or_default(), util::name(path)),
    };
    let text = util::read_text_or_empty(path);
    let licence = identify::file_license(path);
    let template = if comp.category == "first-party" { identify::config_template(path) } else { None };
    let classification = if let Some(t) = &template {
        format!("{t} configuration template, holds your settings")
    } else if text.contains("USER CODE BEGIN") && comp.category == "first-party" {
        "CubeMX generated, may hold your edits".into()
    } else {
        match comp.category.as_str() {
            "first-party" => "yours",
            "third-party" => "third party",
            _ => "unknown",
        }
        .into()
    };
    let refers = licence.is_none() && identify::refers_to_license_file(path);
    comp.files.insert(
        path.to_path_buf(),
        File {
            path: path.to_path_buf(),
            name,
            sha256: sha256(path),
            license: licence,
            kind: kind.into(),
            classification,
            linked,
            copyrights: identify::copyright_holders(path),
            bytes: size,
            refers_to_license_file: refers,
            template,
        },
    );
}

/// Find libraries by what their files say, not where they sit.
///
/// Only files that would otherwise be counted as your code, left
/// unclassified, or named only from their folder are looked at. A library
/// whose files share one folder takes that whole folder; one mixed in with
/// other files is taken file by file. ST's generated files (startup, system,
/// syscalls, sysmem) are taken file by file.
fn recognise_by_content(placer: &mut Placer, paths: &[PathBuf], build: &Build, warnings: &mut Vec<String>) {
    let project = placer.project.clone();
    let mut initial: IndexMap<PathBuf, usize> = IndexMap::new();
    for path in paths {
        let (c, _) = placer.place(path);
        initial.insert(path.clone(), c);
    }
    let open_paths: Vec<PathBuf> = initial
        .iter()
        .filter(|(_, &c)| c == placer.default || c == placer.unknown || placer.arena[c].identity_from == "location")
        .map(|(p, _)| p.clone())
        .collect();
    let signatures: HashMap<PathBuf, Option<identify::Signature>> = open_paths.iter().map(|p| (p.clone(), identify::signature(p))).collect();
    let where_ = |path: &Path| -> String {
        match path.strip_prefix(&project) {
            Ok(rel) => module_of(&util::rel_posix(rel)).split('/').next().unwrap_or("").to_string(),
            Err(_) => util::posix(path.parent().unwrap_or(Path::new("/"))),
        }
    };
    let mut groups: IndexMap<&str, Vec<&PathBuf>> = IndexMap::new();
    for path in &open_paths {
        if let Some(sig) = &signatures[path] {
            groups.entry(sig.key).or_default().push(path);
        }
    }
    let mut clusters: IndexMap<(&str, String), Vec<&PathBuf>> = IndexMap::new();
    for (key, matched) in &groups {
        for path in matched {
            // one library copied to two places is two copies
            clusters.entry((key, where_(path))).or_default().push(path);
        }
    }
    for ((key, place_of), matched) in &clusters {
        let sig = signatures[matched[0]].clone().expect("grouped by signature");
        let parents: Vec<PathBuf> = matched.iter().map(|p| p.parent().unwrap_or(Path::new("/")).to_path_buf()).collect();
        let root = util::commonpath(&parents);
        // Other files under its folder, and your files beside it in the same top folder.
        let under: Vec<&PathBuf> = open_paths.iter().filter(|p| util::inside(p, &root) || (where_(p) == *place_of && initial[*p] == placer.default)).collect();
        let others = under.iter().filter(|p| signatures[**p].as_ref().is_none_or(|s| s.key != *key)).count();
        let how = format!(
            "{} file header(s) say they are {}{}",
            matched.len(),
            sig.name,
            if sig.note.is_empty() { String::new() } else { format!(" ({})", sig.note) }
        );
        let make = |root: &Path, evidence: String| -> Found {
            let mut f = Found::new(sig.key, sig.name, root).evidence(evidence);
            f.supplier = sig.supplier.map(String::from);
            f.purl = sig.purl.map(String::from);
            f.done()
        };
        let whole = root != project && !util::inside(&project, &root) && matched.len() >= others && !placer.known.contains_key(&root);
        if whole {
            let evidence = if others > 0 { format!("{how}; {others} other file(s) in its folder are counted with it") } else { how };
            placer.known.insert(root.clone(), make(&root, evidence));
        } else {
            for path in matched {
                let at = if util::inside(path, &project) { project.clone() } else { path.parent().unwrap_or(Path::new("/")).to_path_buf() };
                placer
                    .per_file
                    .insert((*path).clone(), make(&at, format!("file headers say {}; they sit among other files, so they are taken one by one", sig.name)));
            }
            let folder = match root.strip_prefix(&project) {
                Ok(rel) => util::rel_posix(rel),
                Err(_) => util::name(&root),
            };
            warnings.push(format!(
                "{}: {} file(s) found among other code in {}; declare its folder under 'vendored' in flashwarden.yaml if it has one",
                sig.name,
                matched.len(),
                if folder.is_empty() { "the project" } else { &folder }
            ));
        }
    }
    let mx = build.ioc.get("MxCube.Version").cloned().filter(|m| !m.is_empty());
    for path in &open_paths {
        if initial[path] == placer.default && signatures[path].is_none() && identify::st_generated(path) {
            let mut f = Found::new("st-cubemx", "STM32CubeMX generated files", &project)
                .version(mx.clone())
                .supplier("STMicroelectronics")
                .evidence("ST copyright or author line and no USER CODE sections: copied in by STM32CubeMX or CubeIDE, not written by you");
            f.version_from = mx.as_ref().map(|_| "ioc".into());
            placer.per_file.insert(path.clone(), f.done());
        }
    }
}

/// Turn a build into an inventory of components.
pub fn scan(build: &Build, config: &Config, prints: &IndexMap<String, Package>) -> Result<Inventory> {
    identify::clear_cache();
    let project = build.project_dir.clone();
    let base = config.base.clone().unwrap_or_else(|| project.clone());
    let mut warnings = build.warnings.clone();
    let mut incomplete = build.incomplete.clone();
    let product = config.product.clone().unwrap_or_else(|| build.name.clone());
    let supplier = config.supplier.clone().unwrap_or_else(|| "NOASSERTION".into());
    if supplier == "NOASSERTION" {
        warnings.push("no supplier set; add 'supplier' to ~/.config/flashwarden/defaults.yaml (every project) or to the project's flashwarden.yaml".into());
    }

    let mut arena: Vec<Component> = Vec::new();
    let mut declared: Vec<(usize, Vec<PathBuf>)> = Vec::new();
    for entry in &config.components {
        let paths = entry.paths.iter().map(|p| util::resolve(&base.join(p))).collect();
        let mut comp = Component::new(format!("own-{}", entry.name), entry.name.clone(), "first-party");
        comp.supplier = match &entry.supplier {
            None => Some(supplier.clone()),
            Some(s) => s.clone(),
        };
        comp.identity_from = "settings".into();
        arena.push(comp);
        declared.push((arena.len() - 1, paths));
    }
    let mut default = Component::new(format!("own-{product}"), application_name(&product), "first-party");
    default.supplier = Some(supplier.clone());
    default.identity_from = "path".into();
    arena.push(default);
    let default = arena.len() - 1;
    let mut unknown = Component::new("unknown", "unclassified files", "unknown");
    unknown.notes = vec!["not a known library and not under your source paths".into()];
    arena.push(unknown);
    let unknown = arena.len() - 1;
    let mut known: IndexMap<PathBuf, Found> = IndexMap::new();
    for found in &build.known {
        known.insert(found.root.clone(), found.clone());
    }
    let mut vendored = vendored_roots(config, &base, &mut warnings)?;

    // The files the build compiled, as the scan sees them.
    let build_dir = build.build_dir.clone();
    let (excluded, out_of_scope) = out_of_scope_files(build, config, &base, &mut warnings);
    let mut compiled: Vec<(usize, PathBuf, &str)> = Vec::new(); // unit, path, kind
    for (u, unit) in build.units.iter().enumerate() {
        let Some(source) = &unit.source else { continue };
        if util::inside(source, &build_dir) && build_dir != project {
            continue; // generated by the build system
        }
        for (path, kind) in std::iter::once((source, "source")).chain(unit.headers.iter().map(|h| (h, "header"))) {
            if !path.is_file() || is_toolchain(path) || excluded.contains(path) {
                continue;
            }
            if util::inside(path, &build_dir) && !util::inside(&project, &build_dir) {
                continue; // generated headers
            }
            compiled.push((u, path.clone(), kind));
        }
    }
    let mut unique_paths: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<&PathBuf> = HashSet::new();
    for (_, p, _) in &compiled {
        if seen.insert(p) {
            unique_paths.push(p.clone());
        }
    }

    let library_matches = library_roots(&config.libraries, &unique_paths, &project, &mut vendored, &mut warnings);

    let mut placer = Placer {
        project: project.clone(),
        declared: declared.clone(),
        default,
        unknown,
        third: IndexMap::new(),
        known,
        vendored,
        per_file: HashMap::new(),
        arena: &mut arena,
    };
    recognise_by_content(&mut placer, &unique_paths, build, &mut warnings);

    let mut uses: HashSet<(usize, usize)> = HashSet::new();
    let mut includes: HashMap<PathBuf, Vec<String>> = HashMap::new();
    let mut roots: HashMap<usize, PathBuf> = HashMap::new();

    for unit in &build.units {
        let Some(source) = &unit.source else { continue };
        if util::inside(source, &build_dir) && build_dir != project {
            continue; // generated by the build system
        }
        let linked = unit.linked_bytes.map(|b| b > 0);
        let mut owner: IndexMap<PathBuf, usize> = IndexMap::new();
        for (path, kind) in std::iter::once((source, "source")).chain(unit.headers.iter().map(|h| (h, "header"))) {
            if !path.is_file() || is_toolchain(path) || excluded.contains(path) {
                continue;
            }
            if util::inside(path, &build_dir) && !util::inside(&project, &build_dir) {
                continue; // generated headers
            }
            let (comp, root) = placer.place(path);
            add_file(&mut placer.arena[comp], path, &root, kind, linked, if kind == "source" { unit.linked_bytes } else { None });
            roots.insert(comp, root);
            owner.insert(path.clone(), comp);
        }
        // Direct dependencies: who writes an #include of whose header.
        for (path, &comp) in &owner {
            let names =
                includes.entry(path.clone()).or_insert_with(|| INCLUDE_LINE.captures_iter(&util::read_text_or_empty(path)).map(|c| c[1].to_string()).collect());
            for name in names.iter() {
                let name = name.strip_prefix("./").unwrap_or(name);
                let tail = format!("/{name}");
                for (other, &target) in &owner {
                    if target != comp && util::posix(other).ends_with(&tail) {
                        uses.insert((comp, target));
                    }
                }
            }
        }
        if let Some(bytes) = unit.linked_bytes.filter(|_| !excluded.contains(source)) {
            let comp = if source.is_file() { placer.place(source).0 } else { placer.unknown };
            let c = &mut placer.arena[comp];
            c.linked_bytes = Some(c.linked_bytes.unwrap_or(0) + bytes);
        }
    }

    let third = placer.third.clone();
    let vendored = placer.vendored.clone();
    drop(placer);

    let mut components: Vec<usize> = declared
        .iter()
        .map(|d| d.0)
        .chain(std::iter::once(default))
        .chain(third.values().copied())
        .chain(std::iter::once(unknown))
        .filter(|&i| !arena[i].files.is_empty())
        .collect();

    if let Some(license) = &config.license {
        for &i in &components {
            if arena[i].category == "first-party" {
                arena[i].package_license = Some(license.clone());
                arena[i].package_license_from = Some(config.license_from.clone().unwrap_or_else(|| "settings".into()));
            }
        }
    }
    for ((_, root), &i) in &third {
        let Some(m) = library_matches.get(root) else { continue };
        if arena[i].files.is_empty() {
            continue;
        }
        let comp = &mut arena[i];
        // Files changed from upstream, as recorded with 'flashwarden library --repo'.
        let from_upstream: Vec<String> = m.library.modified.iter().filter(|rel| comp.files.values().any(|f| &f.name == *rel)).cloned().collect();
        if !m.changed.is_empty() || !from_upstream.is_empty() {
            let mut against = Vec::new();
            if !m.changed.is_empty() {
                against.push("the copy recorded in your library list".to_string());
            }
            if !from_upstream.is_empty() {
                let at = match (&m.library.version, &m.library.commit) {
                    (Some(v), _) => format!(" version {v}"),
                    (None, Some(c)) => format!(" at commit {}", &c[..c.len().min(12)]),
                    _ => String::new(),
                };
                against.push(format!("upstream {}{at} (as your library list records)", m.library.repo.clone().unwrap_or_else(|| m.library.name.clone())));
            }
            let mut files: Vec<String> = m.changed.iter().chain(from_upstream.iter()).cloned().collect();
            files.sort();
            files.dedup();
            let modified = Modified { against: against.join(" and "), files, compared: m.total };
            comp.notes.push(format!("modified copy: {}", modified.describe()));
            warnings.push(format!("{}: modified copy: {}", comp.name, modified.describe()));
            comp.modified = Some(modified);
        }
        if !m.unrecorded.is_empty() {
            comp.notes.push(format!(
                "{} of {} compiled file(s) are not in the library list ({}); run 'flashwarden library {}' again to record them",
                m.unrecorded.len(),
                m.total,
                shorten(&m.unrecorded),
                m.library.name
            ));
        }
    }
    let mut drifts: IndexMap<PathBuf, libraries::Drift> = IndexMap::new();
    for (root, m) in &library_matches {
        if m.library.files.is_empty() || !root.is_dir() {
            continue;
        }
        match libraries::drift(&m.library, root) {
            Ok(d) => {
                if d.changed_since_recorded() {
                    warnings.push(format!(
                        "{}: its folder {} changed since it was recorded in {}: {}; if the change is meant to stay, record it again with 'flashwarden library {} --folder {}'",
                        m.library.name,
                        shown_root(root, &project),
                        util::shown(&m.library.declared_in),
                        d.detail(),
                        m.library.name,
                        shown_root(root, &project)
                    ));
                }
                drifts.insert(root.clone(), d);
            }
            Err(e) => warnings.push(format!("{}: its folder could not be compared with the library list: {e}", m.library.name)),
        }
    }

    ioc_versions(build, &mut arena, &components);
    let mut hints = Vec::new();
    let (sboms, package) = supplier::gather(build, config, &mut warnings, &mut hints)?;
    let supplier_sboms = supplier::apply(build, &sboms, package.as_deref(), &mut arena, &components, &mut warnings);
    let mut repos_used: HashSet<String> = HashSet::new();

    let used_roots: HashSet<&PathBuf> = third.iter().filter(|(_, &i)| !arena[i].files.is_empty()).map(|((_, r), _)| r).collect();
    for (root, entry) in &vendored {
        if !used_roots.contains(root) {
            warnings.push(format!("vendored root for {}: no compiled file was placed in it", entry.name));
        }
    }

    for &i in &components {
        if arena[i].category == "first-party" {
            let files: Vec<PathBuf> = arena[i].files.keys().cloned().collect();
            let root = roots.get(&i).cloned().unwrap_or_else(|| project.clone());
            let (version, commit) = git_state(&root, &files);
            let comp = &mut arena[i];
            comp.commit = commit;
            comp.version_from = version.as_ref().map(|_| "git".into());
            comp.version = version;
            if comp.version.is_none() {
                comp.version = config.version.clone();
                comp.version_from = comp.version.as_ref().map(|_| "settings".into());
                comp.notes.push("not in a git repository: no commit recorded".into());
            } else if comp.version.as_deref().is_some_and(|v| v.ends_with("-dirty")) {
                warnings.push(format!("{}: built from uncommitted changes", comp.name));
            }
            if comp.files.values().any(|f| f.license.as_deref() == Some("GPL-3.0-or-later") && util::read_text_or_empty(&f.path).contains("OpenBLT")) {
                comp.notes.push("contains files with the OpenBLT GPL header (demo code you adapted)".into());
            }
        } else if arena[i].category == "third-party" {
            let comp = &mut arena[i];
            if comp.version.is_none() || asked_repo(comp, prints).is_some() {
                if let Some(key) = asked_repo(comp, prints) {
                    repos_used.insert(key);
                }
                infer_version(comp, prints, &mut warnings);
            }
            if let Some(m) = comp.modified.as_ref().filter(|m| m.against.starts_with("upstream ")) {
                warnings.push(format!("{}: modified copy: {}", comp.name, m.describe()));
            }
            if comp.upstream_match.is_none() {
                comp.notes.push("files are hashed but not compared with upstream: Flashwarden has no fingerprints of this library, or it has a version".into());
            }
            let sources: Vec<&File> = comp.files.values().filter(|f| f.kind == "source").collect();
            if !sources.is_empty() && sources.iter().all(|f| f.linked == Some(false)) {
                comp.notes.push("compiled, but no bytes of it are in the linked image".into());
            }
            if comp.version.is_none() {
                warnings.push(format!("{}: version unknown", comp.name));
            }
            if comp.identity_from == "location" {
                warnings.push(format!("{}: named only from its folder; declare it under 'vendored' in flashwarden.yaml", comp.name));
            }
        }
    }

    for key in prints.keys().filter(|k| k.starts_with(REPO_KEY) && !repos_used.contains(*k)) {
        warnings.push(format!("--repo {}: no copied library of that name in this build", &key[REPO_KEY.len()..]));
    }

    if !arena[unknown].files.is_empty() {
        warnings.push(format!("{} file(s) are unclassified; assign them in flashwarden.yaml", arena[unknown].files.len()));
    }

    let package = build.ioc.get("ProjectManager.FirmwarePackage").cloned().unwrap_or_default();
    if IOC_FAMILY.is_match(&package) {
        for &i in &components {
            let comp = &mut arena[i];
            if comp.supplier.as_deref() == Some("STMicroelectronics") && comp.category == "third-party" && !comp.notes.iter().any(|n| n.contains(".ioc")) {
                comp.notes.push(format!(".ioc says the project was generated with {package}"));
            }
        }
    }

    for &i in &components {
        let comp = &mut arena[i];
        for (licence, names) in comp.unlinked_licenses() {
            let mut shown = names.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
            if names.len() > 3 {
                shown += &format!(" and {} more", names.len() - 3);
            }
            warnings.push(format!("{}: {licence} is only in files not linked into the image ({shown}); left out of its declared licence", comp.name));
            comp.notes.push(format!("{licence} appears only in {} file(s) not linked into the image, so it is not part of the declared licence", names.len()));
        }
    }

    let mut own_holders = config.copyright_holders.clone();
    if supplier != "NOASSERTION" {
        own_holders.push(supplier.clone());
    }
    let mut folders: Vec<FolderRow> = Vec::new();
    let mut templates: Vec<Template> = Vec::new();
    for &i in &components {
        if arena[i].category == "first-party" {
            for mut row in check_first_party(&arena[i], &own_holders, &mut warnings) {
                row.component = arena[i].name.clone();
                folders.push(row);
            }
            let comp = &mut arena[i];
            let mut files: Vec<File> = comp.files.values().cloned().collect();
            files.sort_by(|a, b| a.name.cmp(&b.name));
            for f in files {
                if let Some(t) = &f.template {
                    templates.push(Template {
                        file: f.name.clone(),
                        library: t.clone(),
                        license: f.license.clone(),
                        holders: f.copyrights.clone(),
                        component: comp.name.clone(),
                    });
                    comp.notes.push(format!(
                        "{} is {t}'s configuration template with your settings; its header ({}{}) is the template's, so it does not set this component's licence or copyright",
                        f.name,
                        f.license.as_deref().unwrap_or("no licence"),
                        if f.copyrights.is_empty() { String::new() } else { format!(", {}", f.copyrights.join(", ")) }
                    ));
                }
            }
        } else if arena[i].category == "third-party" {
            describe_third_party(&mut arena[i], &mut warnings);
        }
    }

    for comp in toolchain(build) {
        arena.push(comp);
        components.push(arena.len() - 1);
    }
    let added = loose_objects(build, &mut arena, &components, &mut warnings);
    components.extend(added);
    for &i in &components {
        toolchain_cpe(&mut arena[i]);
    }
    binary_libraries(&config.libraries, &mut arena, &components, &mut warnings);
    let added = opaque(config, &base, &mut arena, &components, &mut warnings, &mut incomplete);
    components.extend(added);

    for o in &config.overrides {
        let hits: Vec<usize> =
            components.iter().copied().filter(|&i| o.component.as_deref().is_some_and(|c| c == arena[i].key || c == arena[i].name)).collect();
        if hits.is_empty() {
            warnings.push(format!("override for '{}' matched no component", o.component.as_deref().unwrap_or("None")));
        }
        for i in hits {
            let comp = &mut arena[i];
            if let Some(v) = &o.version {
                comp.notes.push(format!("version set in flashwarden.yaml (detected: {})", comp.version.as_deref().unwrap_or("None")));
                comp.version = Some(v.clone());
                comp.version_from = Some("settings".into());
                let (purl, cpe) = identify::with_version(comp.purl.as_deref(), comp.cpe.as_deref(), v);
                comp.purl = purl;
                comp.cpe = cpe;
                toolchain_cpe(comp);
                let unknown_note = format!("{}: version unknown", comp.name);
                warnings.retain(|w| *w != unknown_note);
            }
            if let Some(l) = &o.license {
                comp.concluded_license = Some(l.clone());
                comp.concluded_from = Some("settings".into());
                comp.notes.push("licence concluded from flashwarden.yaml".into());
            }
        }
    }

    for &i in &components {
        let comp = &mut arena[i];
        if comp.key == "openblt" && comp.concluded_license.is_none() {
            continue;
        }
        if comp.concluded_license.is_some() || !comp.file_licenses().is_empty() || comp.package_license.is_some() {
            continue;
        }
        let key = comp.key.strip_suffix("-armink").unwrap_or(&comp.key).to_string();
        if let Some((id, detail)) = identify::known_license(&key) {
            comp.notes.push(format!("licence {id} is this package's known licence ({detail}); it was not read from the files"));
            comp.default_license = Some(id);
            comp.license_detail = Some(detail);
        }
    }

    for &i in &components {
        let comp = &arena[i];
        if comp.category == "first-party" && comp.shown_license() == "not stated" {
            warnings.push(format!(
                "{}: your files state no licence; if the firmware has one (LicenseRef-Proprietary for closed code, for example), set 'license' in ~/.config/flashwarden/defaults.yaml or in the project's flashwarden.yaml",
                comp.name
            ));
        }
        if comp.key == "openblt" && comp.concluded_license.is_none() {
            warnings.push("OpenBLT is recorded as GPL-3.0-or-later; if you hold Feaser's commercial licence, add an override in flashwarden.yaml".into());
        }
    }

    let keys: HashMap<usize, String> = components.iter().enumerate().map(|(index, &i)| (i, format!("{}#{index}", arena[i].key))).collect();
    let mut depends: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (source, target) in &uses {
        let (a, b) = (&arena[*source], &arena[*target]);
        // A library including your configuration header does not depend on you.
        if a.category == "third-party" && b.category != "third-party" {
            continue;
        }
        if let (Some(ka), Some(kb)) = (keys.get(source), keys.get(target)) {
            depends.entry(ka.clone()).or_default().insert(kb.clone());
        }
    }

    if config.contact.is_none() {
        warnings.push(
            "no contact set; add 'contact' (email or web address) to ~/.config/flashwarden/defaults.yaml (every project) or to the project's flashwarden.yaml"
                .into(),
        );
    }
    let images = config.images.iter().map(|p| util::resolve(&base.join(p))).collect();
    let version = config.version.clone().or_else(|| components.iter().find(|&&i| arena[i].category == "first-party").and_then(|&i| arena[i].version.clone()));
    let libraries = library_matches
        .values()
        .map(|m| LibraryRow {
            name: m.library.name.clone(),
            folder: shown_root(&m.root, &project),
            how: m.how(),
            used: vendored.get(&m.root).is_some_and(|f| f.identity_from == "library-list"),
            drift: drifts.get(&m.root).cloned(),
        })
        .collect();
    let mut taken: Vec<Option<Component>> = arena.into_iter().map(Some).collect();
    let components: Vec<Component> = components.iter().map(|&i| taken[i].take().expect("each component listed once")).collect();
    Ok(Inventory {
        product,
        version,
        supplier,
        components,
        warnings,
        incomplete,
        depends,
        contact: config.contact.clone(),
        images,
        variant: config.variant.clone(),
        folders,
        templates,
        settings_from: config.from.clone(),
        license: config.license.clone(),
        libraries,
        supplier_sboms,
        out_of_scope,
        hints,
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_name_is_not_doubled() {
        for (product, name) in [
            ("demo", "demo application"),
            ("Application", "Application code"),
            ("sensor_app", "sensor_app code"),
            ("MyApp", "MyApp code"),
            ("APP", "APP code"),
            ("Whatsapp", "Whatsapp application"),
            ("Applications", "Applications application"),
            ("HTTPServerApp", "HTTPServerApp code"),
        ] {
            assert_eq!(application_name(product), name);
        }
    }

    #[test]
    fn module_folders() {
        assert_eq!(module_of("Core/SAC/src/pwm2ph.c"), "Core/SAC");
        assert_eq!(module_of("Drivers/API/inc/cm3/scb.h"), "Drivers/API");
        assert_eq!(module_of("Core/mach/C1-Muster/src/io.c"), "Core/mach/C1-Muster");
        assert_eq!(module_of("Core/Src/main.c"), "Core");
        assert_eq!(module_of("main.c"), ".");
        assert_eq!(module_of("Src/main.c"), "Src");
        assert_eq!(module_of("a/b/c/d/e.c"), "a/b/c");
    }

    #[test]
    fn merge_linked_rules() {
        assert_eq!(merge_linked(Some(true), None), Some(true));
        assert_eq!(merge_linked(Some(false), None), None);
        assert_eq!(merge_linked(Some(false), Some(false)), Some(false));
        assert_eq!(merge_linked(None, Some(true)), Some(true));
    }

    #[test]
    fn evidence_levels() {
        let level = |f: &dyn Fn(&mut Component)| {
            let mut c = Component::new("x", "x", "third-party");
            f(&mut c);
            c.evidence_level()
        };
        assert_eq!(level(&|c| c.category = "unknown".into()), "none");
        assert_eq!(level(&|_| {}), "partial");
        assert_eq!(
            level(&|c| {
                c.version = Some("1".into());
                c.version_from = Some("files".into())
            }),
            "observed"
        );
        assert_eq!(
            level(&|c| {
                c.version = Some("1".into());
                c.version_from = Some("inferred".into())
            }),
            "inferred"
        );
        assert_eq!(
            level(&|c| {
                c.version = Some("1".into());
                c.identity_from = "settings".into()
            }),
            "declared"
        );
        assert_eq!(
            level(&|c| {
                c.version = Some("1".into());
                c.version_from = Some("ioc".into())
            }),
            "package"
        );
        assert_eq!(
            level(&|c| {
                c.version = Some("1".into());
                c.identity_from = "location".into()
            }),
            "partial"
        );
    }

    fn bare_build(dir: &Path, ioc: &[(&str, &str)]) -> Build {
        Build {
            project_dir: dir.to_path_buf(),
            build_dir: dir.to_path_buf(),
            name: "x".into(),
            config: "Release".into(),
            settings: Default::default(),
            units: Vec::new(),
            libraries: IndexMap::new(),
            outputs: Vec::new(),
            compilers: Vec::new(),
            ioc: ioc.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            warnings: Vec::new(),
            incomplete: Vec::new(),
            known: Vec::new(),
            build_type: "cubeide".into(),
            objects: IndexMap::new(),
        }
    }

    fn file(path: &Path, name: &str) -> File {
        File {
            path: path.to_path_buf(),
            name: name.into(),
            sha256: "a".repeat(64),
            license: None,
            kind: "source".into(),
            classification: "third party".into(),
            linked: Some(true),
            copyrights: Vec::new(),
            bytes: None,
            refers_to_license_file: false,
            template: None,
        }
    }

    fn write(path: &Path, text: &str) -> PathBuf {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        path.to_path_buf()
    }

    #[test]
    fn ioc_of_another_family_is_not_used() {
        let dir = tempfile::tempdir().unwrap();
        let mut arena = vec![Component::new("stm32f3-hal", "STM32F3xx HAL/LL Driver", "third-party")];
        ioc_versions(&bare_build(dir.path(), &[("ProjectManager.FirmwarePackage", "STM32Cube FW_F4 V1.28.1")]), &mut arena, &[0]);
        assert!(arena[0].version.is_none() && arena[0].notes[0].contains("different family"));
        ioc_versions(&bare_build(dir.path(), &[("ProjectManager.FirmwarePackage", "STM32Cube FW_F3 V1.11.5")]), &mut arena, &[0]);
        assert_eq!((arena[0].version.as_deref(), arena[0].version_from.as_deref()), (Some("1.11.5"), Some("ioc")));
    }

    #[test]
    fn cmsis_rtos2_wrapper_outside_freertos_keeps_no_version() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path();
        let wrapper = write(&tmp.join("Middlewares/CMSIS_RTOS_V2/cmsis_os2.c"), "/* wrapper */\n");
        let mut comp = Component::new("cmsis-rtos2-freertos", "CMSIS-RTOS2 wrapper for FreeRTOS", "third-party");
        comp.files.insert(wrapper.clone(), file(&wrapper, "cmsis_os2.c"));
        let package = ("ProjectManager.FirmwarePackage", "STM32Cube FW_F3 V1.12.0");
        let mut arena = vec![comp];
        ioc_versions(&bare_build(tmp, &[package]), &mut arena, &[0]);
        assert!(arena[0].version.is_none() && arena[0].notes.last().unwrap().contains("not taken from the package"));
        // Inside FreeRTOS's folder it takes the package version; without an .ioc it does not.
        let inside = write(&tmp.join("FreeRTOS/Source/CMSIS_RTOS_V2/cmsis_os2.c"), "/* wrapper */\n");
        write(&tmp.join("FreeRTOS/Source/tasks.c"), "\n");
        arena[0].files = IndexMap::from([(inside.clone(), file(&inside, "cmsis_os2.c"))]);
        ioc_versions(&bare_build(tmp, &[]), &mut arena, &[0]);
        assert!(arena[0].version.is_none());
        ioc_versions(&bare_build(tmp, &[package, ("Mcu.IP0", "FREERTOS")]), &mut arena, &[0]);
        let c = &arena[0];
        assert_eq!((c.version.as_deref(), c.version_from.as_deref(), c.evidence_level()), (Some("1.12.0"), Some("ioc"), "package"));
        assert!(c.notes.last().unwrap().contains("enables FreeRTOS"));
    }

    #[test]
    fn toolchain_libraries_and_known_licences() {
        let dir = tempfile::tempdir().unwrap();
        let mut build = bare_build(dir.path(), &[]);
        for (name, bytes) in [("libc_nano.a", 100), ("libgcc.a", 20), ("libstdc++_nano.a", 5), ("libarm_cortexM4lf_math.a", 50), ("libvendor.a", 9)] {
            build.libraries.insert(name.into(), (None, bytes));
        }
        build.compilers = vec!["GCC: (Arm GNU Toolchain 14.3.Rel1) 14.3.1 20250623".into()];
        let comps: IndexMap<String, Component> = toolchain(&build).into_iter().map(|c| (c.key.clone(), c)).collect();
        assert!(comps["newlib-c_nano"].shown_license().starts_with("several BSD-style"));
        assert_eq!(comps["libstdc++"].version.as_deref(), Some("14.3.1"));
        assert_eq!(comps["cmsis-dsp-arm_cortexM4lf_math"].shown_license(), "Apache-2.0");
        assert_eq!(comps["prebuilt-vendor"].shown_license(), "not stated");
        assert_eq!(identify::known_license("libgcc").unwrap().0, "GPL-3.0-or-later WITH GCC-exception-3.1");
        assert_eq!(identify::known_license("cmsis-device-f3").unwrap().0, "Apache-2.0");
        assert!(identify::known_license("c_lib").is_none());
    }

    #[test]
    fn every_st_template_line_in_a_generated_file_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(&dir.path().join("Core/Src/main.c"), "int x;\n");
        let mut comp = Component::new("own", "app", "first-party");
        let mut f = file(&path, "Core/Src/main.c");
        f.classification = "CubeMX generated, may hold your edits".into();
        f.copyrights = vec!["STMicroelectronics".into(), "Arm Limited".into()];
        comp.files.insert(path, f);
        assert!(first_party_folders(&comp, &[])[0].foreign.is_empty());
    }

    #[test]
    fn cve_check_needs_a_version() {
        let make = |f: &dyn Fn(&mut Component)| {
            let mut c = Component::new("k", "n", "third-party");
            f(&mut c);
            c
        };
        assert_eq!(make(&|c| c.version = Some("1.0".into())).cve_check(), Some("automatic"));
        assert_eq!(make(&|_| {}).cve_check(), Some("by hand"));
        assert_eq!(make(&|c| c.category = "first-party".into()).cve_check(), None);
        let copied = make(&|c| {
            c.download = Some("https://x.example/lib".into());
            c.copied_on = Some("2021-03".into());
        });
        assert_eq!(copied.origin().as_deref(), Some("copied from https://x.example/lib on 2021-03"));
        assert!(copied.cve_hint().contains("copied from https://x.example/lib on 2021-03"));
        assert!(make(&|_| {}).cve_hint().contains("under 'vendored' with 'source' and 'copied_on'"));
        assert!(make(&|c| c.category = "prebuilt".into()).cve_hint().contains("under 'opaque'"));
        assert_eq!(
            make(&|c| {
                c.version = Some("1.0".into());
                c.version_from = Some("inferred".into())
            })
            .evidence_level(),
            "inferred"
        );
        assert_eq!(
            make(&|c| {
                c.version = Some("2.1".into());
                c.identity_from = "library-list".into()
            })
            .evidence_level(),
            "declared"
        );
        assert_eq!(make(&|c| c.identity_from = "library-list".into()).evidence_level(), "partial");
    }
}
