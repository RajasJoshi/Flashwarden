// SPDX-License-Identifier: Apache-2.0
//! Linux images built with Yocto or Buildroot (0.7.0).
//!
//! A Linux image has no linker map to read: its build system already knows
//! what went into it. Flashwarden reads what the build system writes anyway,
//! with no extra build step, and turns it into the same inventory as for
//! firmware, so the SPDX and CycloneDX documents, the vulnerability lookups
//! and the VEX statements are made the same way.
//!
//! Yocto: the image's `license.manifest` (written for every image) names each
//! installed package with its recipe, version and licence, and
//! `image_license.manifest` the kernel and boot loader deployed beside the
//! root file system. The JSON that the `cve-check` or `vex` class writes for
//! the image adds the CPE products each recipe is known by (CVE_PRODUCT) and
//! what the recipes record about vulnerabilities: patched (with the patch),
//! ignored (CVE_STATUS, with why) or unpatched. Without that JSON a recipe's
//! CPE product is its name, as in Yocto when CVE_PRODUCT is not set.
//!
//! Buildroot: `make show-info` (JSON) names every package with its version,
//! licences, CPE, the vulnerabilities it ignores (IGNORE_CVES), where its
//! source comes from and its dependencies; `make legal-info`'s manifest.csv
//! is read when there is no show-info JSON.
//!
//! Neither is a vulnerability database, and none is bundled: the lookups are
//! Flashwarden's own (NVD by CPE), with the build system's statuses applied.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use serde_json::Value;

use crate::build::{Build, Settings};
use crate::scan::{slug, BuildStatus, Component, ImagePackage};
use crate::{crates, kernel, util, yocto_spdx, Error, Result};

/// What a Yocto or Buildroot build says its image holds.
#[derive(Clone, Debug)]
pub struct Image {
    pub build: Build,
    /// The image's name: Yocto's image recipe and machine, Buildroot's defconfig.
    pub product: String,
    /// Yocto or Buildroot.
    pub system: String,
    pub components: Vec<Component>,
    /// key#index -> key#index of what it depends on.
    pub depends: BTreeMap<String, BTreeSet<String>>,
    /// The target's processor, or "unknown".
    pub arch: String,
    /// What was read: (what, file).
    pub inputs: Vec<(String, String)>,
    pub warnings: Vec<String>,
    pub incomplete: Vec<String>,
    pub hints: Vec<String>,
    /// The kernel's compiled source files, when the build shows them (0.7.1).
    pub kernel_sources: Option<kernel::Sources>,
}

/// How to read a Yocto build (0.7.1).
#[derive(Clone, Debug, Default)]
pub struct YoctoOptions {
    /// The image, e.g. core-image-minimal.
    pub image: Option<String>,
    /// The cve-check, vex or sbom-cve-check JSON, if not found.
    pub cve_json: Option<PathBuf>,
    /// The image's SPDX 3 document, if not found.
    pub spdx: Option<PathBuf>,
    /// Read no SPDX document: as 0.7.0.
    pub no_spdx: bool,
}

// --- licences ---------------------------------------------------------------

static SPDX_IDS: LazyLock<(HashMap<String, String>, HashSet<String>)> = LazyLock::new(|| {
    let mut current: HashMap<String, String> = HashMap::new();
    let mut deprecated: HashSet<String> = HashSet::new();
    for line in include_str!("../data/spdx-licenses.txt").lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line.strip_suffix(" deprecated") {
            Some(id) => {
                deprecated.insert(id.to_string());
            }
            None => {
                current.insert(line.to_lowercase(), line.to_string());
            }
        }
    }
    (current, deprecated)
});

/// Licence names Yocto (SPDXLICENSEMAP) and Buildroot use that are not SPDX IDs.
const ALIASES: [(&str, &str); 34] = [
    ("GPLv1", "GPL-1.0-only"),
    ("GPLv1+", "GPL-1.0-or-later"),
    ("GPLv2", "GPL-2.0-only"),
    ("GPLv2+", "GPL-2.0-or-later"),
    ("GPLv3", "GPL-3.0-only"),
    ("GPLv3+", "GPL-3.0-or-later"),
    ("LGPLv2", "LGPL-2.0-only"),
    ("LGPLv2+", "LGPL-2.0-or-later"),
    ("LGPLv2.1", "LGPL-2.1-only"),
    ("LGPLv2.1+", "LGPL-2.1-or-later"),
    ("LGPLv3", "LGPL-3.0-only"),
    ("LGPLv3+", "LGPL-3.0-or-later"),
    ("AGPLv3", "AGPL-3.0-only"),
    ("AGPLv3+", "AGPL-3.0-or-later"),
    ("GFDLv1.1", "GFDL-1.1-only"),
    ("GFDLv1.2", "GFDL-1.2-only"),
    ("GFDLv1.3", "GFDL-1.3-only"),
    ("Apachev2", "Apache-2.0"),
    ("Apache-2", "Apache-2.0"),
    ("Apachev1.1", "Apache-1.1"),
    ("MPLv1", "MPL-1.0"),
    ("MPLv1.1", "MPL-1.1"),
    ("MPLv2", "MPL-2.0"),
    ("Artisticv1", "Artistic-1.0"),
    ("FreeType", "FTL"),
    ("PSFv2", "PSF-2.0"),
    ("openssl", "OpenSSL"),
    ("GPL-2.0-with-GCC-exception", "GPL-2.0-only WITH GCC-exception-2.0"),
    ("GPL-3.0-with-GCC-exception", "GPL-3.0-only WITH GCC-exception-3.1"),
    ("GPL-2.0-with-autoconf-exception", "GPL-2.0-only WITH Autoconf-exception-2.0"),
    ("GPL-3.0-with-autoconf-exception", "GPL-3.0-only WITH Autoconf-exception-3.0"),
    ("GPL-2.0-with-bison-exception", "GPL-2.0-only WITH Bison-exception-2.2"),
    ("GPL-2.0-with-classpath-exception", "GPL-2.0-only WITH Classpath-exception-2.0"),
    ("GPL-2.0-with-font-exception", "GPL-2.0-only WITH Font-exception-2.0"),
];

/// Names that stand for no one licence: written as a LicenseRef.
const REFS: [(&str, &str); 6] = [
    ("pd", "LicenseRef-Public-Domain"),
    ("public domain", "LicenseRef-Public-Domain"),
    ("public-domain", "LicenseRef-Public-Domain"),
    ("closed", "LicenseRef-CLOSED"),
    ("proprietary", "LicenseRef-Proprietary"),
    ("bsd", "LicenseRef-BSD"),
];

fn license_ref(name: &str) -> String {
    let mut s = String::new();
    for c in name.trim().chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
            s.push(c);
        } else if !s.ends_with('-') {
            s.push('-');
        }
    }
    format!("LicenseRef-{}", s.trim_matches('-'))
}

/// One licence name as an SPDX licence ID (or ID WITH exception, or a
/// LicenseRef); and whether it is an SPDX ID or a known alias of one.
pub(crate) fn license_id(name: &str) -> (String, bool) {
    let name = name.trim();
    let (current, deprecated) = &*SPDX_IDS;
    if let Some(id) = current.get(&name.to_lowercase()) {
        return (id.clone(), true);
    }
    if let Some((_, to)) = ALIASES.iter().find(|(from, _)| from.eq_ignore_ascii_case(name)) {
        return (to.to_string(), true);
    }
    if let Some((_, to)) = REFS.iter().find(|(from, _)| from.eq_ignore_ascii_case(name)) {
        return (to.to_string(), false);
    }
    // GPL-2.0+ and GPL-2.0 (deprecated): -or-later and -only
    let family = |base: &str| ["GPL-", "LGPL-", "AGPL-", "GFDL-"].iter().any(|f| base.starts_with(f));
    if let Some(base) = name.strip_suffix('+') {
        let later = format!("{base}-or-later");
        if let Some(id) = current.get(&later.to_lowercase()) {
            return (id.clone(), true);
        }
        if let Some(id) = current.get(&base.to_lowercase()) {
            return (format!("{id}+"), true);
        }
    } else if deprecated.contains(name) && family(name) {
        let only = format!("{name}-only");
        if let Some(id) = current.get(&only.to_lowercase()) {
            return (id.clone(), true);
        }
    }
    if deprecated.contains(name) {
        return (name.to_string(), true);
    }
    (license_ref(name), false)
}

/// Yocto's LICENSE ("GPL-2.0-only & bzip2-1.0.4", "MIT | Apache-2.0") as an
/// SPDX expression; whether every name in it is an SPDX ID or alias.
pub fn yocto_license(text: &str) -> Option<(String, bool)> {
    let mut out: Vec<String> = Vec::new();
    let mut exact = true;
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut Vec<String>, exact: &mut bool| {
        if word.is_empty() {
            return;
        }
        match word.as_str() {
            "AND" | "OR" | "WITH" => out.push(word.clone()),
            _ => {
                let (id, known) = license_id(word);
                *exact &= known;
                out.push(if id.contains(' ') { format!("({id})") } else { id });
            }
        }
        word.clear();
    };
    for c in text.chars() {
        match c {
            '&' | '|' | '(' | ')' => {
                flush(&mut word, &mut out, &mut exact);
                out.push(match c {
                    '&' => "AND".into(),
                    '|' => "OR".into(),
                    other => other.to_string(),
                });
            }
            c if c.is_whitespace() => flush(&mut word, &mut out, &mut exact),
            c => word.push(c),
        }
    }
    flush(&mut word, &mut out, &mut exact);
    if out.is_empty() {
        return None;
    }
    let joined = out.join(" ").replace("( ", "(").replace(" )", ")");
    Some((joined, exact))
}

static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\([^()]*\)").unwrap());
static WORD_OP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\s+(or|and)\s+").unwrap());

/// Buildroot's licences ("GPL-2.0+ (programs), LGPL-2.1+ (libraries)") as an
/// SPDX expression: a comma joins licences of different parts (AND), a
/// bracket is a comment.
pub fn buildroot_license(text: &str) -> Option<(String, bool)> {
    let mut exact = true;
    let mut parts: Vec<String> = Vec::new();
    for part in COMMENT.replace_all(text, " ").split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let mut items: Vec<String> = Vec::new();
        let mut ops: Vec<String> = Vec::new();
        let mut last = 0;
        for m in WORD_OP.find_iter(part) {
            items.push(part[last..m.start()].to_string());
            ops.push(m.as_str().trim().to_uppercase());
            last = m.end();
        }
        items.push(part[last..].to_string());
        let mut expr = String::new();
        for (n, item) in items.iter().enumerate() {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let (id, known) = license_id(item);
            exact &= known;
            if n > 0 && !expr.is_empty() {
                expr += &format!(" {} ", ops[n - 1]);
            }
            expr += &if id.contains(' ') { format!("({id})") } else { id };
        }
        if !expr.is_empty() {
            parts.push(expr);
        }
    }
    let mut unique: Vec<String> = Vec::new();
    for p in parts {
        if !unique.contains(&p) {
            unique.push(p);
        }
    }
    match unique.len() {
        0 => None,
        1 => Some((unique.remove(0), exact)),
        _ => Some((
            unique.iter().map(|p| if p.contains(' ') && !p.starts_with('(') { format!("({p})") } else { p.clone() }).collect::<Vec<_>>().join(" AND "),
            exact,
        )),
    }
}

/// Several licence expressions of one component's packages, joined.
fn join_licenses(list: &[String]) -> Option<String> {
    let mut unique: Vec<&String> = Vec::new();
    for l in list {
        if !unique.contains(&l) {
            unique.push(l);
        }
    }
    match unique.len() {
        0 => None,
        1 => Some(unique[0].clone()),
        _ => Some(unique.iter().map(|l| if l.contains(' ') { format!("({l})") } else { l.to_string() }).collect::<Vec<_>>().join(" AND ")),
    }
}

// --- versions and CPEs ------------------------------------------------------

static EPOCH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+:").unwrap());
static REVISION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-r\d+(\.\d+)*$").unwrap());

/// The version to compare with vulnerability records: Yocto's 6.6.52+git
/// (or 1.2+gitAUTOINC+abcdef-r0) is 6.6.52 (1.2), as in Yocto's own check.
pub fn cve_version(version: &str) -> String {
    let v = EPOCH.replace(version.trim(), "").to_string();
    let v = REVISION.replace(&v, "").to_string();
    let lower = v.to_lowercase();
    let cut = ["+git", "+svn", "+cvs", "+hg", "+autoinc", "+bzr", "+snapshot"].iter().filter_map(|m| lower.find(m)).min();
    match cut {
        Some(i) => v[..i].to_string(),
        None => v,
    }
}

/// A CPE 2.3 name; `part` a (application) or o (operating system).
pub(crate) fn cpe(part: &str, vendor: &str, product: &str, version: Option<&str>) -> String {
    let quote = |s: &str| {
        s.chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' || c == '*' { c.to_string() } else { format!("\\{c}") })
            .collect::<String>()
    };
    let version = version.filter(|v| !v.is_empty()).map(quote).unwrap_or_else(|| "*".into());
    format!("cpe:2.3:{part}:{}:{}:{version}:*:*:*:*:*:*:*", quote(vendor), quote(product))
}

/// Yocto kernel recipes: linux, linux-yocto, linux-imx ... (not linux-firmware
/// or the kernel headers).
fn is_kernel(recipe: &str, packages: &[ImagePackage]) -> bool {
    if packages.iter().any(|p| p.name.starts_with("kernel-image") || p.name == "kernel" || p.name.starts_with("kernel-module-")) {
        return true;
    }
    let not = ["linux-firmware", "linux-libc-headers", "linux-atm", "linux-dummy"];
    (recipe == "linux" || recipe.starts_with("linux-")) && !not.iter().any(|n| recipe.starts_with(n))
}

fn is_bootloader(name: &str) -> bool {
    let n = name.to_lowercase();
    [
        "u-boot",
        "uboot",
        "barebox",
        "arm-trusted-firmware",
        "trusted-firmware-a",
        "optee-os",
        "imx-boot",
        "imx-atf",
        "imx-mkimage",
        "grub",
        "syslinux",
        "edk2",
        "ti-sci-fw",
    ]
    .iter()
    .any(|b| n == *b || n.starts_with(&format!("{b}-")) || n.starts_with(b))
}

/// Yocto's BPN: the recipe name without a multilib prefix or a native suffix.
fn bpn(recipe: &str) -> String {
    let mut n = recipe.to_string();
    for prefix in ["nativesdk-", "lib32-", "lib64-", "libx32-"] {
        if let Some(rest) = n.strip_prefix(prefix) {
            n = rest.to_string();
        }
    }
    for suffix in ["-native", "-cross", "-crosssdk"] {
        if let Some(rest) = n.strip_suffix(suffix) {
            n = rest.to_string();
        }
    }
    n
}

// --- processors -------------------------------------------------------------

/// One name for a processor family, from Yocto's TARGET_ARCH or Buildroot's BR2_ARCH.
pub fn arch_family(arch: &str) -> String {
    let a = arch.trim().to_lowercase();
    match a.as_str() {
        "aarch64" | "aarch64_be" | "arm64" => "aarch64".into(),
        "arm" | "armeb" | "armv7" | "armv7a" | "armhf" | "armel" => "arm".into(),
        "x86_64" | "amd64" | "x64" => "x86_64".into(),
        "i386" | "i486" | "i586" | "i686" | "x86" => "x86".into(),
        "riscv64" | "riscv32" | "mips" | "mipsel" | "mips64" | "mips64el" | "powerpc" | "powerpc64" | "powerpc64le" => a,
        "" => "unknown".into(),
        other => other.to_string(),
    }
}

// --- small readers ----------------------------------------------------------

pub(crate) fn read(path: &Path) -> Result<String> {
    util::read_text(path).map_err(|e| Error::io(path, e))
}

/// Blocks of "KEY: value" lines separated by empty lines (Yocto's manifests).
fn manifest_blocks(text: &str) -> Vec<IndexMap<String, String>> {
    let mut out = Vec::new();
    let mut block: IndexMap<String, String> = IndexMap::new();
    for line in text.lines().chain(std::iter::once("")) {
        if line.trim().is_empty() {
            if !block.is_empty() {
                out.push(std::mem::take(&mut block));
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            block.insert(k.trim().to_uppercase(), v.trim().to_string());
        }
    }
    out
}

/// The value of an assignment in a Yocto conf file or a Buildroot .config.
pub(crate) fn assignment(text: &str, name: &str) -> Option<String> {
    let re = Regex::new(&format!(r#"(?m)^\s*{}\s*(\?\?=|\?=|:=|=)\s*"([^"]*)""#, regex::escape(name))).ok()?;
    let mut weak = None;
    let mut strong = None;
    for c in re.captures_iter(text) {
        let value = c[2].trim().to_string();
        if value.is_empty() {
            continue;
        }
        match &c[1] {
            "=" | ":=" => strong = Some(value),
            _ => {
                weak.get_or_insert(value);
            }
        }
    }
    strong.or(weak)
}

/// Simple CSV: fields in double quotes (doubled to escape), separated by commas.
fn csv_rows(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => row.push(std::mem::take(&mut field)),
            ('\n', false) => {
                row.push(std::mem::take(&mut field));
                if row.iter().any(|f| !f.trim().is_empty()) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
            }
            ('\r', false) => {}
            (c, _) => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

pub(crate) fn modified(path: &Path) -> std::time::SystemTime {
    std::fs::metadata(path).and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH)
}

pub(crate) fn finish(mut components: Vec<Component>, deps: &BTreeMap<String, Vec<String>>) -> (Vec<Component>, BTreeMap<String, BTreeSet<String>>) {
    components.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.name.cmp(&b.name)));
    let mut keys: HashSet<String> = HashSet::new();
    for c in components.iter_mut() {
        let mut key = format!("linux-{}", slug(&c.name));
        let mut n = 2;
        while keys.contains(&key) {
            key = format!("linux-{}-{n}", slug(&c.name));
            n += 1;
        }
        keys.insert(key.clone());
        c.key = key;
    }
    let index: HashMap<String, String> = components.iter().enumerate().map(|(i, c)| (c.name.clone(), format!("{}#{i}", c.key))).collect();
    let mut depends: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (name, on) in deps {
        let Some(from) = index.get(name) else { continue };
        let targets: BTreeSet<String> = on.iter().filter(|o| *o != name).filter_map(|o| index.get(o).cloned()).collect();
        if !targets.is_empty() {
            depends.insert(from.clone(), targets);
        }
    }
    (components, depends)
}

pub(crate) fn build(
    system: &str,
    project: &Path,
    build_dir: &Path,
    product: &str,
    config: &str,
    outputs: Vec<PathBuf>,
    parameters: IndexMap<String, String>,
) -> Build {
    let mut settings = Settings { artifact: product.to_string(), ..Default::default() };
    settings.set("build_system", Some(system.to_lowercase()));
    Build {
        project_dir: project.to_path_buf(),
        build_dir: build_dir.to_path_buf(),
        name: product.to_string(),
        config: config.to_string(),
        settings,
        units: Vec::new(),
        libraries: IndexMap::new(),
        outputs,
        compilers: Vec::new(),
        ioc: parameters,
        warnings: Vec::new(),
        incomplete: Vec::new(),
        known: Vec::new(),
        build_type: system.to_lowercase(),
        objects: IndexMap::new(),
    }
}

/// Files that are the same file once links are followed: listed once.
pub(crate) fn unique_files(files: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen: HashSet<PathBuf> = HashSet::new();
    files.into_iter().filter(|f| f.is_file() && seen.insert(f.canonicalize().unwrap_or_else(|_| f.clone()))).collect()
}

// --- Yocto ------------------------------------------------------------------

static STAMP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-\d{14}$").unwrap());

/// Root file system and disk image types Yocto deploys.
const IMAGE_TYPES: [&str; 26] = [
    "wic",
    "wic.gz",
    "wic.bz2",
    "wic.xz",
    "wic.zst",
    "wic.bmap",
    "ext2",
    "ext3",
    "ext4",
    "ext4.gz",
    "ext4.zst",
    "squashfs",
    "squashfs-xz",
    "squashfs-lzo",
    "squashfs-zst",
    "tar",
    "tar.gz",
    "tar.bz2",
    "tar.xz",
    "tar.zst",
    "cpio.gz",
    "cpio.zst",
    "ubi",
    "ubifs",
    "jffs2",
    "sdimg",
];

/// TMPDIR and its deploy folder for a Yocto build folder (TOPDIR), a
/// TMPDIR or a deploy folder.
fn yocto_dirs(path: &Path) -> Result<(PathBuf, Option<PathBuf>, PathBuf)> {
    let path = util::resolve(path);
    if path.join("licenses").is_dir() && (path.join("images").is_dir() || util::name(&path) == "deploy") {
        let tmp = path.parent().map(Path::to_path_buf);
        return Ok((tmp.as_ref().and_then(|t| t.parent()).map(Path::to_path_buf).unwrap_or_else(|| path.clone()), tmp, path));
    }
    if path.join("deploy").is_dir() {
        return Ok((path.parent().map(Path::to_path_buf).unwrap_or_else(|| path.clone()), Some(path.clone()), path.join("deploy")));
    }
    let mut tmps: Vec<PathBuf> = util::list_dir(&path)
        .into_iter()
        .filter(|p| {
            let n = util::name(p);
            (n == "tmp" || n.starts_with("tmp-")) && p.join("deploy").is_dir()
        })
        .collect();
    tmps.sort_by_key(|t| std::cmp::Reverse(modified(&t.join("deploy"))));
    match tmps.first() {
        Some(t) => Ok((path.clone(), Some(t.clone()), t.join("deploy"))),
        None => Err(Error::msg(format!(
            "{}: no Yocto build here (no tmp/deploy folder); give the build folder (where conf/ and tmp/ are), TMPDIR or its deploy folder, after building the image with bitbake",
            path.display()
        ))),
    }
}

/// An image's name from its license.manifest's place: the folder name
/// (core-image-minimal-imx93.rootfs-20241001120000) without the time and .rootfs.
fn manifest_image(path: &Path) -> String {
    let n = util::name(path);
    let base = if n == "license.manifest" {
        path.parent().map(util::name).unwrap_or_default()
    } else {
        n.trim_end_matches("license.manifest").trim_end_matches(['.', '_', '-']).to_string()
    };
    let base = STAMP.replace(&base, "").to_string();
    base.trim_end_matches(".rootfs").to_string()
}

fn license_manifests(deploy: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![(deploy.join("licenses"), 0)];
    while let Some((dir, depth)) = stack.pop() {
        for p in util::list_dir(&dir) {
            if p.is_dir() && depth < 3 {
                stack.push((p, depth + 1));
            } else if util::name(&p) == "license.manifest" && p.is_file() {
                found.push(p);
            }
        }
    }
    for machine in util::list_dir(&deploy.join("images")).into_iter().filter(|p| p.is_dir()) {
        for p in util::list_dir(&machine) {
            let n = util::name(&p);
            if n.ends_with("license.manifest") && !n.ends_with("image_license.manifest") && n != "license.manifest" && p.is_file() {
                found.push(p);
            }
        }
    }
    found
}

/// Pick the image's license.manifest: --yocto-image NAME (with or without
/// the machine), else the only image, else the newest.
fn pick_manifest(found: Vec<PathBuf>, wanted: Option<&str>, machine: Option<&str>, warnings: &mut Vec<String>) -> Result<PathBuf> {
    if found.is_empty() {
        return Err(Error::msg("no license.manifest found in the deploy folder: build the image first (bitbake <image>); Yocto writes deploy/licenses/<image>/license.manifest for every image"));
    }
    let names: BTreeSet<String> = found.iter().map(|p| manifest_image(p)).collect();
    let chosen: Vec<PathBuf> = match wanted {
        Some(w) => {
            let w = w.trim().trim_end_matches(".rootfs");
            let mut tries: Vec<String> = Vec::new();
            if let Some(m) = machine {
                tries.push(format!("{w}-{m}"));
            }
            tries.push(w.to_string());
            let mut hit: Vec<PathBuf> = Vec::new();
            for t in &tries {
                hit = found.iter().filter(|p| manifest_image(p).eq_ignore_ascii_case(t)).cloned().collect();
                if !hit.is_empty() {
                    break;
                }
            }
            if hit.is_empty() {
                // core-image-minimal for core-image-minimal-<machine>
                let starts: Vec<PathBuf> =
                    found.iter().filter(|p| manifest_image(p).to_lowercase().starts_with(&format!("{}-", w.to_lowercase()))).cloned().collect();
                let distinct: BTreeSet<String> = starts.iter().map(|p| manifest_image(p)).collect();
                if distinct.len() > 1 {
                    return Err(Error::msg(format!(
                        "--yocto-image {w} fits several images: {}; give the whole name",
                        distinct.into_iter().collect::<Vec<_>>().join(", ")
                    )));
                }
                hit = starts;
            }
            if hit.is_empty() {
                return Err(Error::msg(format!(
                    "--yocto-image {w}: no license.manifest for it; the images built are: {}",
                    names.into_iter().collect::<Vec<_>>().join(", ")
                )));
            }
            hit
        }
        None => found,
    };
    let mut chosen = chosen;
    chosen.sort_by_key(|p| std::cmp::Reverse(modified(p)));
    let first = chosen[0].clone();
    let distinct: BTreeSet<String> = chosen.iter().map(|p| manifest_image(p)).collect();
    if distinct.len() > 1 {
        warnings.push(format!(
            "several images were built ({}); scanned the newest, {}; choose one with --yocto-image",
            distinct.iter().cloned().collect::<Vec<_>>().join(", "),
            manifest_image(&first)
        ));
    }
    Ok(first)
}

/// The target's processor from the cross compiler's recipe (gcc-cross-<TARGET_ARCH>).
fn yocto_arch(tmp: Option<&Path>) -> Option<String> {
    let tmp = tmp?;
    for top in [tmp.join("work"), tmp.join("sysroots-components")] {
        for host in util::list_dir(&top).into_iter().filter(|p| p.is_dir()) {
            for p in util::list_dir(&host) {
                let n = util::name(&p);
                if let Some(arch) = n.strip_prefix("gcc-cross-") {
                    if !arch.contains("canadian") && !arch.contains("initial") && !arch.is_empty() {
                        return Some(arch.to_string());
                    }
                }
            }
        }
    }
    None
}

/// The cve-check or vex class's JSON: {"version": "1", "package": [...]}.
fn is_cve_json(value: &Value) -> bool {
    value.get("package").and_then(Value::as_array).is_some()
}

fn find_cve_json(deploy: &Path, image: &str, manifest: &Path) -> Option<PathBuf> {
    let mut wanted: Vec<String> = vec![format!("{image}.rootfs.json"), format!("{image}.json")];
    let stamped = util::name(manifest.parent().unwrap_or(Path::new("")));
    if stamped.starts_with(image) {
        wanted.insert(0, format!("{stamped}.json"));
    }
    // Yocto 6.0's sbom-cve-check (0.7.1) first: the same JSON layout
    wanted.insert(0, format!("{image}.rootfs.sbom-cve-check.yocto.json"));
    if stamped.starts_with(image) {
        wanted.insert(0, format!("{stamped}.sbom-cve-check.yocto.json"));
    }
    for machine in util::list_dir(&deploy.join("images")).into_iter().filter(|p| p.is_dir()) {
        for w in &wanted {
            let p = machine.join(w);
            if p.is_file() {
                if let Ok(v) = serde_json::from_str::<Value>(&util::read_text_or_empty(&p)) {
                    if is_cve_json(&v) {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}

#[derive(Clone, Debug, Default)]
struct CveEntry {
    version: Option<String>,
    layer: Option<String>,
    /// (vendor, product)
    products: Vec<(String, String)>,
    statuses: Vec<BuildStatus>,
}

pub(crate) fn text(v: Option<&Value>) -> Option<String> {
    v.and_then(|x| match x {
        Value::String(s) => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    })
    .filter(|s| !s.is_empty())
}

/// A Yocto issue as a build status. Yocto's statuses: Patched (the version
/// has the fix, or a patch applies it), Ignored (CVE_STATUS: does not apply,
/// with why) and Unpatched.
fn yocto_status(recipe: &str, issue: &Value, tool: &str) -> Option<BuildStatus> {
    let id = text(issue.get("id"))?;
    let state = text(issue.get("status")).unwrap_or_default();
    let detail = text(issue.get("detail"));
    let description = text(issue.get("description"));
    let patches: Vec<String> = issue
        .get("patch-file")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|p| p.as_str()).map(|p| p.rsplit('/').next().unwrap_or(p).to_string()).collect())
        .unwrap_or_default();
    let why = description.as_ref().map(|d| format!(": {d}")).unwrap_or_default();
    let mut s = BuildStatus { id, by: "Yocto".into(), ..Default::default() };
    match state.to_lowercase().as_str() {
        "patched" => {
            s.status = "fixed".into();
            s.reason = match detail.as_deref() {
                Some("fixed-version") => format!("Yocto: {recipe}'s version has the fix (fixed-version){why}"),
                Some(d) => format!(
                    "Yocto: {recipe} applies a patch that fixes it ({d}){}{why}",
                    if patches.is_empty() { String::new() } else { format!(", {}", patches.join(", ")) }
                ),
                None => format!("Yocto: patched in {recipe}{}{why}", if patches.is_empty() { String::new() } else { format!(" ({})", patches.join(", ")) }),
            };
        }
        "ignored" => {
            s.status = "not_affected".into();
            s.justification = match detail.as_deref() {
                Some("not-applicable-config") | Some("not-applicable-platform") => Some("vulnerable_code_not_present".into()),
                Some("cpe-incorrect") => Some("component_not_present".into()),
                _ => None,
            };
            s.reason = format!("Yocto: {recipe}'s CVE_STATUS says it does not apply ({}){why}", detail.as_deref().unwrap_or("ignored"));
        }
        "unpatched" => {
            s.status = "affected".into();
            s.reason = format!("Yocto's {tool}: unpatched in {recipe}{why}");
            s.description = text(issue.get("summary"));
            for key in ["scorev3", "scorev4", "scorev2"] {
                if let Some(score) = text(issue.get(key)).and_then(|t| t.parse::<f64>().ok()).filter(|s| *s > 0.0) {
                    s.score = Some(score);
                    break;
                }
            }
            s.vector = text(issue.get("vectorString"));
        }
        _ => return None,
    }
    Some(s)
}

/// The tool that wrote a CVE JSON, by its name.
fn cve_tool(path: &Path) -> &'static str {
    if util::name(path).contains(".sbom-cve-check.") {
        "sbom-cve-check"
    } else {
        "cve-check"
    }
}

fn read_cve_json(path: &Path) -> Result<HashMap<String, CveEntry>> {
    let tool = cve_tool(path);
    let value: Value = serde_json::from_str(&read(path)?).map_err(|e| Error::msg(format!("{}: not JSON: {e}", path.display())))?;
    if !is_cve_json(&value) {
        return Err(Error::msg(format!("{}: not the JSON of Yocto's cve-check or vex class (no \"package\" list)", path.display())));
    }
    let mut out: HashMap<String, CveEntry> = HashMap::new();
    for p in value["package"].as_array().into_iter().flatten() {
        let Some(name) = text(p.get("name")) else { continue };
        let mut entry = CveEntry { version: text(p.get("version")), layer: text(p.get("layer")), ..Default::default() };
        for product in p.get("products").and_then(Value::as_array).into_iter().flatten() {
            let Some(raw) = text(product.get("product")) else { continue };
            let (vendor, product_name) = match (text(product.get("vendor")), raw.split_once(':')) {
                (_, Some((v, p))) => (v.to_string(), p.to_string()),
                (Some(v), None) => (v, raw.clone()),
                (None, None) => ("*".to_string(), raw.clone()),
            };
            let mut pair = (if vendor.is_empty() || vendor == "%" { "*".into() } else { vendor.to_lowercase() }, product_name.to_lowercase());
            // the kernel's CVE_PRODUCT is linux_kernel, whose only vendor is linux
            if pair == ("*".to_string(), "linux_kernel".to_string()) {
                pair.0 = "linux".into();
            }
            if !entry.products.contains(&pair) {
                entry.products.push(pair);
            }
        }
        for issue in p.get("issue").and_then(Value::as_array).into_iter().flatten() {
            if let Some(s) = yocto_status(&name, issue, tool) {
                if !entry.statuses.iter().any(|x| x.id == s.id) {
                    entry.statuses.push(s);
                }
            }
        }
        out.insert(name, entry);
    }
    Ok(out)
}

/// Read a Yocto image: `path` is the build folder (TOPDIR), TMPDIR or the
/// deploy folder, or the image's license.manifest itself.
pub fn read_yocto(path: &Path, wanted: Option<&str>, cve_json: Option<&Path>) -> Result<Image> {
    read_yocto_with(path, &YoctoOptions { image: wanted.map(String::from), cve_json: cve_json.map(Path::to_path_buf), ..Default::default() })
}

/// Read a Yocto image, with Yocto's SPDX 3 documents where there are some (0.7.1).
pub fn read_yocto_with(path: &Path, options: &YoctoOptions) -> Result<Image> {
    let wanted = options.image.as_deref();
    let cve_json = options.cve_json.as_deref();
    let mut warnings = Vec::new();
    let mut hints = Vec::new();
    let (topdir, tmp, deploy, manifest) = if path.is_file() {
        let manifest = util::resolve(path);
        let deploy = manifest
            .ancestors()
            .find(|a| util::name(a) == "deploy")
            .map(Path::to_path_buf)
            .unwrap_or_else(|| manifest.parent().unwrap_or(Path::new(".")).to_path_buf());
        let tmp = deploy.parent().map(Path::to_path_buf);
        let top = tmp.as_ref().and_then(|t| t.parent()).map(Path::to_path_buf).unwrap_or_else(|| deploy.clone());
        (top, tmp, deploy, Some(manifest))
    } else if path.is_dir() {
        let (top, tmp, deploy) = yocto_dirs(path)?;
        (top, tmp, deploy, None)
    } else {
        return Err(Error::msg(format!("Yocto build folder not found: {}", path.display())));
    };
    let local = util::read_text_or_empty(&topdir.join("conf/local.conf")) + "\n" + &util::read_text_or_empty(&topdir.join("conf/auto.conf"));
    let machine = assignment(&local, "MACHINE");
    let distro = assignment(&local, "DISTRO");
    let manifest = match manifest {
        Some(m) => m,
        None => pick_manifest(license_manifests(&deploy), wanted, machine.as_deref(), &mut warnings)?,
    };
    let image = manifest_image(&manifest);
    let mut inputs = vec![("license.manifest".to_string(), util::shown(&manifest))];

    // packages, grouped by recipe
    let mut recipes: IndexMap<String, Vec<ImagePackage>> = IndexMap::new();
    for block in manifest_blocks(&read(&manifest)?) {
        let Some(name) = block.get("PACKAGE NAME").cloned() else { continue };
        let recipe = block.get("RECIPE NAME").cloned().unwrap_or_else(|| name.clone());
        recipes.entry(recipe).or_default().push(ImagePackage {
            name,
            version: block.get("PACKAGE VERSION").cloned().filter(|v| !v.is_empty()),
            license: block.get("LICENSE").cloned().filter(|v| !v.is_empty()),
            files: Vec::new(),
        });
    }
    if recipes.is_empty() {
        return Err(Error::msg(format!("{}: no packages in it (PACKAGE NAME lines)", manifest.display())));
    }
    let deployed = manifest.with_file_name("image_license.manifest");
    if deployed.is_file() {
        inputs.push(("image_license.manifest".into(), util::shown(&deployed)));
        for block in manifest_blocks(&read(&deployed)?) {
            let Some(name) = block.get("NAME").cloned() else { continue };
            let files: Vec<String> = block.get("FILES").map(|f| f.split_whitespace().map(String::from).collect()).unwrap_or_default();
            recipes.entry(name.clone()).or_default().push(ImagePackage {
                name: format!("{name} (deployed)"),
                // VERSION is PV-PR here, PV in license.manifest
                version: block.get("VERSION").map(|v| REVISION.replace(v, "").to_string()).filter(|v| !v.is_empty()),
                license: block.get("LICENSE").cloned().filter(|v| !v.is_empty()),
                files,
            });
        }
    }

    let cve_path = match cve_json {
        Some(p) => Some(util::resolve(p)),
        None => find_cve_json(&deploy, &image, &manifest),
    };
    let cve: HashMap<String, CveEntry> = match &cve_path {
        Some(p) => {
            let read = read_cve_json(p)?;
            let what = if cve_tool(p) == "sbom-cve-check" { "sbom-cve-check JSON" } else { "cve-check or vex JSON" };
            inputs.push((what.into(), util::shown(p)));
            read
        }
        None => HashMap::new(),
    };

    // Yocto's own SPDX 3 document for the image (0.7.1)
    let stamped = util::name(manifest.parent().unwrap_or(Path::new("")));
    let spdx_path = match (&options.spdx, options.no_spdx) {
        (_, true) => None,
        (Some(p), _) => Some(util::resolve(p)),
        (None, _) => yocto_spdx::find_image(&deploy, &image, &stamped),
    };
    let spdx = match &spdx_path {
        Some(p) => match yocto_spdx::read(p) {
            Ok(d) => {
                inputs.push(("Yocto SPDX 3".into(), util::shown(p)));
                Some(d)
            }
            Err(e) if options.spdx.is_some() => return Err(e),
            Err(e) => {
                warnings.push(format!("{e}; scanned without it"));
                None
            }
        },
        None => None,
    };
    if cve_path.is_none() {
        hints.push(match &spdx {
            None => "no cve-check or vex JSON for this image, so each recipe's CPE product is guessed from its name (Yocto's default when CVE_PRODUCT is not set) and patched or ignored vulnerabilities are not known; add INHERIT += \"vex\" (or \"cve-check\") to local.conf, build the image again and scan again".into(),
            Some(_) => "no cve-check, vex or sbom-cve-check JSON for this image, so patched or ignored vulnerabilities are known only from the VEX statements in Yocto's SPDX; on Yocto 6.0 run `bitbake-config-build enable-fragment core/yocto/sbom-cve-check`, build the image again and scan again".into(),
        });
    }

    let mut components = Vec::new();
    let mut skipped = 0;
    for (recipe, packages) in &recipes {
        if recipe.starts_with("packagegroup-") {
            skipped += 1;
            continue;
        }
        let mut comp = Component::new(recipe.clone(), recipe.clone(), "third-party");
        comp.identity_from = "yocto".into();
        let own = packages.iter().find(|p| p.name == *recipe).or_else(|| packages.iter().find(|p| p.files.is_empty())).or(packages.first());
        let entry = cve.get(recipe);
        comp.version = own.and_then(|p| p.version.clone()).or_else(|| entry.and_then(|e| e.version.clone()));
        if comp.version.is_some() {
            comp.version_from = Some("yocto".into());
            comp.version_detail = Some("license.manifest".into());
        }
        let raw: Vec<String> = packages.iter().filter_map(|p| p.license.clone()).collect();
        let mut converted = Vec::new();
        let mut exact = true;
        for r in &raw {
            if let Some((e, ok)) = yocto_license(r) {
                exact &= ok;
                converted.push(e);
            }
        }
        if let Some(l) = join_licenses(&converted) {
            comp.package_license = Some(l);
            comp.package_license_from = Some("yocto".into());
            let shown = join_licenses(&raw).unwrap_or_default();
            if !exact {
                comp.license_detail = Some(format!("as Yocto states it: {shown}"));
            }
        }
        comp.layer = entry.and_then(|e| e.layer.clone());
        let kernel = is_kernel(recipe, packages);
        comp.purpose = Some(if kernel {
            "operating-system"
        } else if is_bootloader(recipe) {
            "firmware"
        } else {
            "library"
        })
        .filter(|p| *p != "library")
        .map(String::from);
        let version = entry.and_then(|e| e.version.clone()).or_else(|| comp.version.clone()).map(|v| cve_version(&v));
        let names: Vec<String> = packages.iter().map(|p| p.name.clone()).collect();
        let pkgs: Vec<&yocto_spdx::Package> = spdx.as_ref().map(|d| d.for_recipe(recipe, &names)).unwrap_or_default();
        let mut spdx_products: Vec<(String, String)> = Vec::new();
        for c in pkgs.iter().flat_map(|p| p.cpes.iter()) {
            if let Some((v, p, _)) = crate::vulns::cpe_parts(c) {
                let pair = (if v.is_empty() { "*".to_string() } else { v.to_lowercase() }, p.to_lowercase());
                if !spdx_products.contains(&pair) {
                    spdx_products.push(pair);
                }
            }
        }
        let products: Vec<(String, String)> = match entry {
            Some(e) => e.products.clone(),
            None if !spdx_products.is_empty() => spdx_products.clone(),
            None if kernel => vec![("linux".into(), "linux_kernel".into())],
            None if recipe.starts_with("u-boot") => vec![("denx".into(), "u-boot".into())],
            None => vec![("*".into(), bpn(recipe))],
        };
        let mut cpes: Vec<String> = products.iter().map(|(v, p)| cpe(if p == "linux_kernel" { "o" } else { "a" }, v, p, version.as_deref())).collect();
        if !cpes.is_empty() {
            comp.cpe = Some(cpes.remove(0));
            comp.more_cpes = cpes;
        }
        if entry.is_none() && !spdx_products.is_empty() {
            comp.notes.push(format!(
                "CPE product from Yocto's SPDX ({})",
                products.iter().map(|(v, p)| if v == "*" { p.clone() } else { format!("{v}:{p}") }).collect::<Vec<_>>().join(", ")
            ));
        } else if entry.is_none() {
            comp.notes.push(format!(
                "CPE product guessed from the recipe name ({}), as Yocto does when CVE_PRODUCT is not set; no cve-check or vex JSON was read",
                products.iter().map(|(v, p)| if v == "*" { p.clone() } else { format!("{v}:{p}") }).collect::<Vec<_>>().join(", ")
            ));
        } else if products.is_empty() {
            comp.notes.push("no CPE product: the recipe's CVE_PRODUCT is empty, so it is not looked up".into());
        }
        if version.as_deref() != comp.version.as_deref() {
            comp.cve_version = version;
        }
        // Yocto's SPDX: package URL, supplier, download, VEX (0.7.1)
        comp.purl = pkgs.iter().flat_map(|p| p.purls.iter()).find(|u| !u.starts_with("pkg:cargo/")).cloned();
        comp.supplier = pkgs.iter().find_map(|p| p.supplier.clone());
        comp.download = pkgs.iter().find_map(|p| p.download.clone());
        let mut statuses = spdx.as_ref().map(|d| d.vex_for(&pkgs)).unwrap_or_default();
        for s in entry.map(|e| e.statuses.clone()).unwrap_or_default() {
            if !statuses.iter().any(|x| x.id == s.id) {
                statuses.push(s);
            }
        }
        comp.build_statuses = statuses;
        comp.packages = packages.clone();
        let names: Vec<String> = packages.iter().filter(|p| p.files.is_empty()).map(|p| p.name.clone()).collect();
        if !names.is_empty() {
            comp.notes.push(format!("packages in the image: {}", names.join(", ")));
        }
        let files: Vec<String> = packages.iter().flat_map(|p| p.files.iter().cloned()).collect();
        if !files.is_empty() {
            comp.notes.push(format!("deployed beside the root file system: {}", files.join(", ")));
        }
        if let Some(layer) = &comp.layer {
            comp.notes.push(format!("Yocto layer: {layer}"));
        }
        components.push(comp);
    }
    if skipped > 0 {
        warnings.push(format!("{skipped} package group(s) (packagegroup-*) left out: they hold no code of their own"));
    }

    // Rust crates (0.7.1): from Yocto's SPDX, else the recipes' Cargo.lock
    let mut found: Vec<(crates::Crate, Vec<String>, String)> = Vec::new();
    if let Some(d) = &spdx {
        let from = format!("Yocto's SPDX ({})", util::name(&d.path));
        for c in &d.crates {
            add_crate(&mut found, crates::Crate { name: c.name.clone(), version: c.version.clone() }, &c.owners, &from);
        }
    }
    if let Some(t) = &tmp {
        let covered: HashSet<String> = found.iter().flat_map(|(_, users, _)| users.iter().cloned()).collect();
        for recipe in recipes.keys() {
            if covered.contains(recipe) || !uses_cargo(t, recipe) {
                continue;
            }
            for lock in crates::yocto_locks(t, recipe) {
                let (list, other) = crates::read_lock(&util::read_text_or_empty(&lock));
                let from = format!("Cargo.lock ({})", util::shown(&lock));
                for c in list {
                    add_crate(&mut found, c, std::slice::from_ref(recipe), &from);
                }
                if other > 0 {
                    warnings.push(format!("{recipe}: {other} crate(s) from git or another registry in {} left out", util::shown(&lock)));
                }
                inputs.push((format!("Cargo.lock of {recipe}"), util::shown(&lock)));
            }
        }
    }
    let users = crate_components(&mut components, found);

    // the kernel's compiled sources (0.7.1)
    let mut kernel_sources = None;
    if let Some(krecipe) = recipes.iter().find(|(r, p)| is_kernel(r, p)).map(|(r, _)| r.clone()) {
        if !options.no_spdx {
            if let Some(p) = yocto_spdx::find_recipe(&deploy, &krecipe, machine.as_deref()) {
                match yocto_spdx::read(&p) {
                    Ok(d) if !d.sources.is_empty() => {
                        kernel_sources = Some(kernel::Sources {
                            files: d.sources,
                            from: format!("Yocto's SPDX for {krecipe}, SPDX_INCLUDE_COMPILED_SOURCES"),
                            path: util::shown(&p),
                        })
                    }
                    Ok(_) => {}
                    Err(e) => warnings.push(format!("{e}; the kernel's compiled sources were not read from it")),
                }
            }
        }
        if kernel_sources.is_none() {
            kernel_sources = tmp.as_deref().and_then(|t| kernel::yocto_build(t, &krecipe)).and_then(|b| kernel::from_build(&b));
        }
        match &kernel_sources {
            Some(k) => inputs.push(("kernel compiled sources".into(), k.path.clone())),
            None => hints.push(format!(
                "no list of the files the kernel ({krecipe}) was compiled from, so its vulnerabilities are matched by version only; set SPDX_INCLUDE_COMPILED_SOURCES:pn-{krecipe} = \"1\" (it needs kernel debug information), or keep the kernel build folder (rm_work removes its .cmd files), or give --kernel-sources"
            )),
        }
    }

    let arch = yocto_arch(tmp.as_deref()).map(|a| arch_family(&a)).unwrap_or_else(|| "unknown".into());
    let product = image.clone();
    let base = image.clone();
    let mut outputs = Vec::new();
    for machine_dir in util::list_dir(&deploy.join("images")).into_iter().filter(|p| p.is_dir()) {
        for b in [format!("{base}.rootfs"), base.clone()] {
            for t in IMAGE_TYPES {
                if t == "wic.bmap" {
                    continue;
                }
                let p = machine_dir.join(format!("{b}.{t}"));
                if p.is_file() {
                    outputs.push(p);
                }
            }
        }
    }
    let outputs = unique_files(outputs);
    let mut parameters: IndexMap<String, String> = IndexMap::new();
    parameters.insert("image".into(), image.clone());
    if let Some(m) = &machine {
        parameters.insert("machine".into(), m.clone());
    }
    if let Some(d) = &distro {
        parameters.insert("distro".into(), d.clone());
    }
    parameters.insert("target_arch".into(), arch.clone());
    let (components, mut depends) = finish(components, &BTreeMap::new());
    crate_edges(&components, &users, &mut depends);
    Ok(Image {
        build: build("Yocto", &topdir, &deploy, &product, &image, outputs, parameters),
        product,
        system: "Yocto".into(),
        components,
        depends,
        arch,
        inputs,
        warnings,
        incomplete: Vec::new(),
        hints,
        kernel_sources,
    })
}

/// Whether a recipe is built with cargo: its work folder has cargo_home.
fn uses_cargo(tmp: &Path, recipe: &str) -> bool {
    util::list_dir(&tmp.join("work")).iter().any(|arch| util::list_dir(&arch.join(recipe)).iter().any(|v| v.join("cargo_home").is_dir()))
}

fn add_crate(found: &mut Vec<(crates::Crate, Vec<String>, String)>, c: crates::Crate, users: &[String], from: &str) {
    match found.iter_mut().find(|(x, _, _)| *x == c) {
        Some((_, u, _)) => {
            for user in users {
                if !u.contains(user) {
                    u.push(user.clone());
                }
            }
        }
        None => found.push((c, users.to_vec(), from.to_string())),
    }
}

/// Add the crates as components; returns package URL -> the names of the
/// components that use them.
fn crate_components(components: &mut Vec<Component>, found: Vec<(crates::Crate, Vec<String>, String)>) -> HashMap<String, Vec<String>> {
    let mut users = HashMap::new();
    for (c, mut who, from) in found {
        who.retain(|w| components.iter().any(|x| x.identity_from != "cargo" && x.name == *w));
        who.sort();
        components.push(crates::component(&c, &who, &from));
        users.insert(c.purl(), who);
    }
    users
}

/// Dependencies from the recipes or packages to the crates they use.
fn crate_edges(components: &[Component], users: &HashMap<String, Vec<String>>, depends: &mut BTreeMap<String, BTreeSet<String>>) {
    for (j, c) in components.iter().enumerate().filter(|(_, c)| c.identity_from == "cargo") {
        let Some(who) = c.purl.as_ref().and_then(|p| users.get(p)) else { continue };
        for (i, u) in components.iter().enumerate() {
            if u.identity_from != "cargo" && who.contains(&u.name) {
                depends.entry(format!("{}#{i}", u.key)).or_default().insert(format!("{}#{j}", c.key));
            }
        }
    }
}

// --- Buildroot --------------------------------------------------------------

/// Buildroot's folders: (.config, output folder) for an output folder (O=)
/// or a Buildroot tree built in place.
fn buildroot_dirs(path: &Path) -> Result<(PathBuf, PathBuf)> {
    let path = util::resolve(path);
    if !path.is_dir() {
        return Err(Error::msg(format!("Buildroot output folder not found: {}", path.display())));
    }
    if path.join(".config").is_file() && path.join("output").is_dir() && !path.join("images").is_dir() {
        return Ok((path.join(".config"), path.join("output")));
    }
    if path.join(".config").is_file() {
        return Ok((path.join(".config"), path));
    }
    if let Some(parent) = path.parent().filter(|p| p.join(".config").is_file()) {
        return Ok((parent.join(".config"), path));
    }
    Ok((path.join(".config"), path))
}

/// Where a show-info package's source comes from: Buildroot writes
/// "https+https://site" (method+URL) and the archive name.
fn download(p: &Value) -> Option<String> {
    let first = p.get("downloads").and_then(Value::as_array)?.first()?.clone();
    let source = text(first.get("source"));
    let uris: Vec<String> = first.get("uris").and_then(Value::as_array)?.iter().filter_map(|u| u.as_str().map(String::from)).collect();
    let uri = uris.iter().find(|u| !u.contains("sources.buildroot.net")).or(uris.first())?;
    let (method, url) = match uri.split_once('+') {
        Some((m, u)) if u.contains("://") => (m.to_string(), u.to_string()),
        _ => (String::new(), uri.clone()),
    };
    if ["git", "svn", "hg", "bzr", "cvs"].contains(&method.as_str()) || source.is_none() {
        return Some(url);
    }
    Some(format!("{}/{}", url.trim_end_matches('/'), source.unwrap_or_default()))
}

fn buildroot_component(name: &str, version: Option<String>, license: Option<&str>) -> Component {
    let mut comp = Component::new(name.to_string(), name.to_string(), "third-party");
    comp.identity_from = "buildroot".into();
    comp.version = version.filter(|v| !v.is_empty());
    if comp.version.is_some() {
        comp.version_from = Some("buildroot".into());
    }
    if let Some((l, exact)) = license.and_then(buildroot_license) {
        comp.package_license = Some(l);
        comp.package_license_from = Some("buildroot".into());
        if !exact {
            comp.license_detail = Some(format!("as Buildroot states it: {}", license.unwrap_or_default()));
        }
    }
    comp.purpose = if name == "linux" {
        Some("operating-system".into())
    } else if is_bootloader(name) {
        Some("firmware".into())
    } else {
        None
    };
    comp
}

/// Read a Buildroot image: `path` is the output folder (O=) or a Buildroot
/// tree built in place; `show_info` is `make show-info`'s JSON, if not
/// show-info.json in the output folder.
pub fn read_buildroot(path: &Path, show_info: Option<&Path>) -> Result<Image> {
    let (config_path, output) = buildroot_dirs(path)?;
    let config = util::read_text_or_empty(&config_path);
    let mut warnings = Vec::new();
    let mut hints = Vec::new();
    let mut inputs = Vec::new();
    let info = match show_info {
        Some(p) => Some(util::resolve(p)),
        None => [output.join("show-info.json"), util::resolve(path).join("show-info.json")].into_iter().find(|p| p.is_file()),
    };
    let legal = output.join("legal-info/manifest.csv");
    let mut components = Vec::new();
    let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut found_crates: Vec<(crates::Crate, Vec<String>, String)> = Vec::new();
    if let Some(info) = &info {
        let value: Value =
            serde_json::from_str(&read(info)?).map_err(|e| Error::msg(format!("{}: not JSON (make show-info writes JSON): {e}", info.display())))?;
        let Some(map) = value.as_object() else {
            return Err(Error::msg(format!("{}: not the output of make show-info (a JSON object of packages)", info.display())));
        };
        inputs.push(("make show-info".to_string(), util::shown(info)));
        let mut host = 0;
        let mut no_cpe = 0;
        let mut has_cpe_key = false;
        for (key, p) in map {
            let kind = text(p.get("type")).unwrap_or_default();
            if kind == "host" {
                host += 1;
                continue;
            }
            if kind != "target" || p.get("virtual").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let installs = ["install_target", "install_images", "install_staging"].iter().any(|k| p.get(*k).and_then(Value::as_bool) != Some(false));
            if !installs {
                continue;
            }
            let name = text(p.get("name")).unwrap_or_else(|| key.clone());
            let mut comp = buildroot_component(&name, text(p.get("version")), text(p.get("licenses")).as_deref());
            comp.download = download(p);
            has_cpe_key |= p.get("cpe-id").is_some();
            if let Some(c) = text(p.get("cpe-id")) {
                if let Some((_, _, v)) = crate::vulns::cpe_parts(&c) {
                    if v.as_deref() != comp.version.as_deref() {
                        comp.cve_version = v;
                    }
                }
                comp.cpe = Some(c);
            } else {
                no_cpe += 1;
            }
            let var = name.to_uppercase().replace(['-', '.'], "_");
            for id in p.get("ignore_cves").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
                comp.build_statuses.push(BuildStatus {
                    id: id.to_string(),
                    status: "not_affected".into(),
                    reason: format!("Buildroot: {var}_IGNORE_CVES lists it for {name} (a patch the package applies fixes it, or it does not apply)"),
                    by: "Buildroot".into(),
                    ..Default::default()
                });
            }
            if p.get("install_images").and_then(Value::as_bool) == Some(true) && p.get("install_target").and_then(Value::as_bool) == Some(false) {
                comp.notes.push("installed in images/, not in the root file system".into());
            }
            let on: Vec<String> = p.get("dependencies").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(String::from).collect();
            deps.insert(name.clone(), on);
            if let Some(lock) = crates::buildroot_lock(&output, &name, comp.version.as_deref()) {
                let (list, other) = crates::read_lock(&util::read_text_or_empty(&lock));
                let from = format!("Cargo.lock ({})", util::shown(&lock));
                for c in list {
                    add_crate(&mut found_crates, c, std::slice::from_ref(&name), &from);
                }
                if other > 0 {
                    warnings.push(format!("{name}: {other} crate(s) from git or another registry in {} left out", util::shown(&lock)));
                }
                inputs.push((format!("Cargo.lock of {name}"), util::shown(&lock)));
            }
            components.push(comp);
        }
        if host > 0 {
            warnings.push(format!("{host} host package(s) left out: they run on the build machine and are not in the image"));
        }
        if !has_cpe_key && !components.is_empty() {
            hints.push("show-info names no CPE for any package (Buildroot added cpe-id in 2020.11); without CPEs no vulnerabilities can be looked up".into());
        } else if no_cpe > 0 {
            hints.push(format!("{no_cpe} package(s) have no CPE in show-info, so their vulnerabilities are not looked up; a package's .mk file can set <PKG>_CPE_ID_VENDOR, _PRODUCT and _VALID"));
        }
    } else if legal.is_file() {
        inputs.push(("make legal-info".to_string(), util::shown(&legal)));
        let rows = csv_rows(&read(&legal)?);
        let header: Vec<String> = rows.first().cloned().unwrap_or_default().iter().map(|h| h.trim().to_uppercase()).collect();
        let col = |name: &str| header.iter().position(|h| h == name);
        let (Some(pkg), Some(ver)) = (col("PACKAGE"), col("VERSION")) else {
            return Err(Error::msg(format!("{}: not legal-info's manifest.csv (no PACKAGE and VERSION columns)", legal.display())));
        };
        let (lic, archive, site) = (col("LICENSE"), col("SOURCE ARCHIVE"), col("SOURCE SITE"));
        for row in rows.iter().skip(1) {
            let get = |i: Option<usize>| i.and_then(|i| row.get(i)).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            let Some(name) = get(Some(pkg)) else { continue };
            let mut comp = buildroot_component(&name, get(Some(ver)), get(lic).as_deref());
            if let (Some(s), Some(a)) = (get(site), get(archive)) {
                comp.download = Some(format!("{}/{a}", s.trim_end_matches('/')));
            }
            components.push(comp);
        }
        hints.push(format!(
            "read legal-info's manifest.csv, which names no CPEs, so no vulnerabilities can be looked up; for CPEs and IGNORE_CVES run `make show-info > {}` in the Buildroot tree and scan again",
            util::shown(&output.join("show-info.json"))
        ));
    } else {
        return Err(Error::msg(format!(
            "{}: no show-info.json or legal-info/manifest.csv; run `make show-info > {}` (or `make legal-info`) in the Buildroot tree (with O= for an output folder), or give the JSON with --show-info",
            output.display(),
            util::shown(&output.join("show-info.json"))
        )));
    }
    if components.is_empty() {
        return Err(Error::msg("no target packages found in Buildroot's output"));
    }
    let arch = assignment(&config, "BR2_ARCH").map(|a| arch_family(&a)).unwrap_or_else(|| "unknown".into());
    let defconfig = assignment(&config, "BR2_DEFCONFIG").map(|d| util::name(Path::new(&d)).trim_end_matches("_defconfig").to_string());
    let hostname = assignment(&config, "BR2_TARGET_GENERIC_HOSTNAME");
    let product = defconfig.clone().or(hostname).unwrap_or_else(|| "buildroot".into());
    let mut parameters: IndexMap<String, String> = IndexMap::new();
    if let Some(d) = &defconfig {
        parameters.insert("defconfig".into(), d.clone());
    }
    if let Some(v) = config.lines().find_map(|l| l.strip_prefix("# Buildroot ").and_then(|r| r.strip_suffix(" Configuration"))) {
        parameters.insert("buildroot_version".into(), v.trim().to_string());
    }
    parameters.insert("target_arch".into(), arch.clone());
    if config_path.is_file() {
        inputs.push((".config".into(), util::shown(&config_path)));
    } else {
        warnings.push(format!("no .config at {}, so the target's processor is not known", util::shown(&config_path)));
    }
    let outputs = unique_files(util::list_dir(&output.join("images")).into_iter().filter(|p| p.is_file()).collect());
    // the kernel's compiled sources (0.7.1)
    let mut kernel_sources = None;
    if let Some(linux) = components.iter().find(|c| c.purpose.as_deref() == Some("operating-system")) {
        kernel_sources = kernel::buildroot_build(&output, linux.version.as_deref()).and_then(|b| kernel::from_build(&b));
        match &kernel_sources {
            Some(k) => inputs.push(("kernel compiled sources".into(), k.path.clone())),
            None => hints.push(
                "no kernel build folder with .cmd files in output/build, so the kernel's vulnerabilities are matched by version only; scan before make clean, or give --kernel-sources".into(),
            ),
        }
    }
    let users = crate_components(&mut components, found_crates);
    let (components, mut depends) = finish(components, &deps);
    crate_edges(&components, &users, &mut depends);
    Ok(Image {
        build: build("Buildroot", &output, &output, &product, defconfig.as_deref().unwrap_or(""), outputs, parameters),
        product,
        system: "Buildroot".into(),
        components,
        depends,
        arch,
        inputs,
        warnings,
        incomplete: Vec::new(),
        hints,
        kernel_sources,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yocto_licences_become_spdx() {
        assert_eq!(yocto_license("GPL-2.0-only & bzip2-1.0.4").unwrap().0, "GPL-2.0-only AND LicenseRef-bzip2-1.0.4");
        assert_eq!(yocto_license("MIT | (Apache-2.0 & BSD-3-Clause)").unwrap(), ("MIT OR (Apache-2.0 AND BSD-3-Clause)".into(), true));
        assert_eq!(yocto_license("GPLv2+ & LGPLv2.1").unwrap().0, "GPL-2.0-or-later AND LGPL-2.1-only");
        assert_eq!(yocto_license("GPL-2.0-with-GCC-exception").unwrap().0, "(GPL-2.0-only WITH GCC-exception-2.0)");
        assert_eq!(yocto_license("CLOSED").unwrap(), ("LicenseRef-CLOSED".into(), false));
        assert_eq!(yocto_license("mit").unwrap().0, "MIT");
    }

    #[test]
    fn buildroot_licences_become_spdx() {
        assert_eq!(buildroot_license("GPL-2.0+ (programs), LGPL-2.1+ (libraries)").unwrap(), ("GPL-2.0-or-later AND LGPL-2.1-or-later".into(), true));
        assert_eq!(buildroot_license("GPL-2.0").unwrap().0, "GPL-2.0-only");
        assert_eq!(buildroot_license("GPL-2.0+ or BSD-3-Clause").unwrap().0, "GPL-2.0-or-later OR BSD-3-Clause");
        assert_eq!(buildroot_license("Public Domain").unwrap(), ("LicenseRef-Public-Domain".into(), false));
        assert_eq!(buildroot_license("MIT, BSD-2-Clause or ISC").unwrap().0, "MIT AND (BSD-2-Clause OR ISC)");
        assert_eq!(buildroot_license("Some Odd Licence").unwrap().0, "LicenseRef-Some-Odd-Licence");
    }

    #[test]
    fn versions_for_records() {
        assert_eq!(cve_version("6.6.52+git"), "6.6.52");
        assert_eq!(cve_version("1.2+gitAUTOINC+abcdef-r0"), "1.2");
        assert_eq!(cve_version("1:2.38-r3"), "2.38");
        assert_eq!(cve_version("1.36.1"), "1.36.1");
        assert_eq!(cpe("a", "*", "busybox", Some("1.36.1")), "cpe:2.3:a:*:busybox:1.36.1:*:*:*:*:*:*:*");
        assert_eq!(cpe("a", "gnu", "gcc", Some("1.0+x")), "cpe:2.3:a:gnu:gcc:1.0\\+x:*:*:*:*:*:*:*");
    }

    #[test]
    fn manifest_names_and_assignments() {
        assert_eq!(manifest_image(Path::new("/d/licenses/core-image-minimal-imx93.rootfs-20241001120000/license.manifest")), "core-image-minimal-imx93");
        assert_eq!(manifest_image(Path::new("/d/licenses/core-image-base-qemux86-64/license.manifest")), "core-image-base-qemux86-64");
        assert_eq!(assignment("MACHINE ??= \"qemux86-64\"\nMACHINE = \"imx93\"\n", "MACHINE").as_deref(), Some("imx93"));
        assert_eq!(assignment("BR2_ARCH=\"aarch64\"\n", "BR2_ARCH").as_deref(), Some("aarch64"));
        assert_eq!(arch_family("i686"), "x86");
        assert!(is_kernel("linux-imx", &[]) && !is_kernel("linux-firmware", &[]));
        assert_eq!(bpn("lib32-zlib"), "zlib");
    }

    #[test]
    fn csv_with_quotes() {
        let rows = csv_rows("\"PACKAGE\",\"VERSION\"\n\"a\",\"1,2\"\n\"b \"\"x\"\"\",\"3\"\n");
        assert_eq!(rows, vec![vec!["PACKAGE", "VERSION"], vec!["a", "1,2"], vec!["b \"x\"", "3"]]);
    }
}
