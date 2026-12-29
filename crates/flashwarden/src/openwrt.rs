// SPDX-License-Identifier: Apache-2.0
//! OpenWrt images (0.7.2).
//!
//! OpenWrt writes its own SBOM: with CONFIG_JSON_CYCLONEDX_SBOM (Global build
//! settings; on by default only for OpenWrt's release builders, since 24.10)
//! the image build writes `bin/targets/<target>/<subtarget>/<image>.bom.cdx.json`,
//! a CycloneDX 1.4 document with every package installed in the image, its
//! version, licence (PKG_LICENSE), CPE (PKG_CPE_ID with the version, in the
//! CPE 2.2 form `cpe:/a:vendor:product:version`) and type, and the kernel.
//! Flashwarden reads that document as the source, as it reads a supplier's
//! SBOM, and does not make its own list: what it adds is the same as for
//! Yocto and Buildroot (the vulnerability lookups, VEX, the kernel's
//! compiled sources, SPDX 3 and CycloneDX 1.6 output).
//!
//! Without that document (a build with the option off) the same facts come
//! from what OpenWrt always writes: the image's `.manifest` (each installed
//! package and its version) and `tmp/.packageinfo` (each package's licence,
//! CPE, category and dependencies), which is what OpenWrt's own script reads
//! to write the SBOM. With only the manifest, packages have names and
//! versions but no licences or CPEs.
//!
//! The package feeds' `Packages.bom.cdx.json` list every package built for a
//! feed, not what is in an image, and are not read unless given.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use serde_json::Value;

use crate::linux::{self, Image};
use crate::scan::Component;
use crate::{kernel, util, Error, Result};

/// How to read an OpenWrt build (0.7.2).
#[derive(Clone, Debug, Default)]
pub struct OpenwrtOptions {
    /// The image (profile), e.g. bananapi_bpi-r4, when the target folder holds several.
    pub profile: Option<String>,
    /// OpenWrt's CycloneDX SBOM of the image, if not found.
    pub sbom: Option<PathBuf>,
}

const SBOM_SUFFIX: &str = ".bom.cdx.json";
const MANIFEST_SUFFIX: &str = ".manifest";

/// Where things are: the build tree (TOPDIR) if known, the target folder
/// (bin/targets/<target>/<subtarget>) if known, and a file given directly.
struct Dirs {
    top: Option<PathBuf>,
    target: Option<PathBuf>,
    file: Option<PathBuf>,
}

fn is_top(dir: &Path) -> bool {
    dir.join("bin/targets").is_dir() || (dir.join("include/image.mk").is_file() && dir.join("rules.mk").is_file())
}

/// The build tree above a target folder: bin/targets/<target>/<subtarget>.
fn top_above(dir: &Path) -> Option<PathBuf> {
    dir.ancestors().skip(1).take(5).find(|d| is_top(d) && d.join("bin/targets").is_dir()).map(Path::to_path_buf)
}

fn openwrt_dirs(path: &Path) -> Result<Dirs> {
    let path = util::resolve(path);
    if path.is_file() {
        let parent = path.parent().map(Path::to_path_buf);
        let top = parent.as_deref().and_then(top_above);
        return Ok(Dirs { top, target: parent, file: Some(path) });
    }
    if !path.is_dir() {
        return Err(Error::msg(format!("OpenWrt build folder not found: {}", path.display())));
    }
    if is_top(&path) {
        return Ok(Dirs { top: Some(path), target: None, file: None });
    }
    Ok(Dirs { top: top_above(&path), target: Some(path), file: None })
}

/// The images a target folder holds: name -> (SBOM, manifest).
fn images_in(dir: &Path, found: &mut BTreeMap<String, (Option<PathBuf>, Option<PathBuf>, PathBuf)>) {
    for f in util::list_dir(dir).into_iter().filter(|p| p.is_file()) {
        let n = util::name(&f);
        if n.starts_with("Packages.") {
            continue;
        }
        if let Some(image) = n.strip_suffix(SBOM_SUFFIX) {
            found.entry(image.to_string()).or_insert((None, None, dir.to_path_buf())).0 = Some(f);
        } else if let Some(image) = n.strip_suffix(MANIFEST_SUFFIX) {
            found.entry(image.to_string()).or_insert((None, None, dir.to_path_buf())).1 = Some(f);
        }
    }
}

/// The image to read: its name, SBOM and manifest, and its target folder.
fn pick_image(dirs: &Dirs, wanted: Option<&str>, warnings: &mut Vec<String>) -> Result<(String, Option<PathBuf>, Option<PathBuf>, PathBuf)> {
    let mut found: BTreeMap<String, (Option<PathBuf>, Option<PathBuf>, PathBuf)> = BTreeMap::new();
    match (&dirs.target, &dirs.top) {
        (Some(t), _) => images_in(t, &mut found),
        (None, Some(top)) => {
            for target in util::list_dir(&top.join("bin/targets")).into_iter().filter(|p| p.is_dir()) {
                for sub in util::list_dir(&target).into_iter().filter(|p| p.is_dir()) {
                    images_in(&sub, &mut found);
                }
            }
        }
        (None, None) => {}
    }
    if found.is_empty() {
        return Err(Error::msg(
            "no image found: no <image>.bom.cdx.json or <image>.manifest in bin/targets/<target>/<subtarget>; build the image first (make), or give the SBOM with --openwrt-sbom",
        ));
    }
    let names: Vec<String> = found.keys().cloned().collect();
    let chosen: Vec<String> = match wanted {
        Some(w) => {
            let w = w.trim().trim_end_matches(SBOM_SUFFIX).trim_end_matches(MANIFEST_SUFFIX).to_lowercase();
            let exact: Vec<String> = names.iter().filter(|n| n.to_lowercase() == w).cloned().collect();
            let hit = if exact.is_empty() { names.iter().filter(|n| n.to_lowercase().ends_with(&format!("-{w}"))).cloned().collect() } else { exact };
            if hit.is_empty() {
                return Err(Error::msg(format!("--openwrt-profile {w}: no image of that profile; the images built are: {}", names.join(", "))));
            }
            if hit.len() > 1 {
                return Err(Error::msg(format!("--openwrt-profile {w} fits several images: {}; give the whole name", hit.join(", "))));
            }
            hit
        }
        None => names.clone(),
    };
    let newest = |n: &String| {
        let (s, m, _) = &found[n];
        s.as_deref().or(m.as_deref()).map(linux::modified).unwrap_or(std::time::UNIX_EPOCH)
    };
    let mut chosen = chosen;
    chosen.sort_by_key(|n| std::cmp::Reverse(newest(n)));
    let first = chosen[0].clone();
    if chosen.len() > 1 {
        warnings.push(format!("several images were built ({}); scanned the newest, {first}; choose one with --openwrt-profile", chosen.join(", ")));
    }
    let (s, m, dir) = found.remove(&first).unwrap_or_default();
    Ok((first, s, m, dir))
}

// --- licences and CPEs ------------------------------------------------------

/// OpenWrt's PKG_LICENSE as an SPDX expression. OpenWrt writes licences as
/// names separated by spaces ("GPL-2.0-or-later MIT", each a licence of
/// some part: AND), or as an expression with AND, OR and WITH; 24.10 split an
/// expression on its spaces into names ("GPL-2.0", "OR", "MIT"). Returns the
/// expression and whether every name in it is an SPDX ID or a known alias.
pub fn openwrt_license(text: &str) -> Option<(String, bool)> {
    let spaced = text.replace('(', " ( ").replace(')', " ) ").replace(',', " ");
    let mut out: Vec<String> = Vec::new();
    let mut exact = true;
    for word in spaced.split_whitespace() {
        let upper = word.to_uppercase();
        let last = out.last().map(String::as_str);
        match upper.as_str() {
            "AND" | "OR" | "WITH" | "&" | "|" => {
                let op = match upper.as_str() {
                    "&" => "AND".to_string(),
                    "|" => "OR".to_string(),
                    o => o.to_string(),
                };
                if matches!(last, Some("AND" | "OR" | "WITH" | "(") | None) {
                    continue;
                }
                out.push(op);
            }
            "(" => {
                if matches!(last, Some(l) if !matches!(l, "AND" | "OR" | "WITH" | "(")) {
                    out.push("AND".into());
                }
                out.push("(".into());
            }
            ")" => {
                while matches!(out.last().map(String::as_str), Some("AND" | "OR" | "WITH")) {
                    out.pop();
                }
                if out.last().map(String::as_str) == Some("(") {
                    out.pop();
                } else {
                    out.push(")".into());
                }
            }
            _ => {
                if last == Some("WITH") {
                    out.push(word.to_string());
                    continue;
                }
                if matches!(last, Some(l) if !matches!(l, "AND" | "OR" | "WITH" | "(")) {
                    out.push("AND".into());
                }
                let (id, known) = linux::license_id(word);
                exact &= known;
                out.push(if id.contains(' ') { format!("({id})") } else { id });
            }
        }
    }
    while matches!(out.last().map(String::as_str), Some("AND" | "OR" | "WITH")) {
        out.pop();
    }
    let opens = out.iter().filter(|w| *w == "(").count();
    let closes = out.iter().filter(|w| *w == ")").count();
    if opens != closes {
        out.retain(|w| w != "(" && w != ")");
    }
    if out.is_empty() {
        return None;
    }
    Some((out.join(" ").replace("( ", "(").replace(" )", ")"), exact))
}

/// The licence text of a CycloneDX component: its expression, or its
/// licences' names or IDs joined by spaces (OpenWrt's form).
fn cdx_license_text(licenses: Option<&Value>) -> Option<String> {
    let list = licenses?.as_array()?;
    let mut words: Vec<String> = Vec::new();
    for l in list {
        if let Some(e) = linux::text(l.get("expression")) {
            words.push(if list.len() > 1 { format!("({e})") } else { e });
        } else if let Some(lic) = l.get("license") {
            if let Some(n) = linux::text(lic.get("id")).or_else(|| linux::text(lic.get("name"))) {
                words.push(n);
            }
        }
    }
    (!words.is_empty()).then(|| words.join(" "))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Some(b) = std::str::from_utf8(&bytes[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A CPE as CPE 2.3: OpenWrt's PKG_CPE_ID is a CPE 2.2 URI (cpe:/a:vendor:product),
/// with the version appended in the SBOM. `version` is used when it names none.
pub fn cpe23(text: &str, version: Option<&str>) -> Option<String> {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix("cpe:2.3:") {
        let mut fields: Vec<String> = rest.split(':').map(String::from).collect();
        if fields.len() < 3 || fields[0].is_empty() {
            return None;
        }
        while fields.len() < 11 {
            fields.push("*".into());
        }
        if matches!(fields[3].as_str(), "*" | "") {
            if let Some(v) = version.filter(|v| !v.is_empty()) {
                fields[3] = linux::cpe("a", "x", "x", Some(v)).split(':').nth(5).unwrap_or("*").to_string();
            }
        }
        return Some(format!("cpe:2.3:{}", fields.join(":")));
    }
    let rest = text.strip_prefix("cpe:/")?;
    let fields: Vec<String> = rest.split(':').map(percent_decode).collect();
    let part = fields.first().map(String::as_str).filter(|p| ["a", "o", "h"].contains(p))?;
    let vendor = fields.get(1).filter(|v| !v.is_empty())?;
    let product = fields.get(2).filter(|v| !v.is_empty())?;
    let own = fields.get(3).map(String::as_str).filter(|v| !v.is_empty() && *v != "*" && *v != "-");
    Some(linux::cpe(part, vendor, product, own.or(version)))
}

/// OpenWrt's version, as its SBOM gives it: without the package release
/// (-r1), and the kernel and its modules as the kernel version (6.6.73).
fn sbom_version(name: &str, version: &str) -> String {
    let v = version.trim();
    let kmod_own = name.starts_with("kmod-") && regex::Regex::new(r"^\d+\.\d+(?:\.\d+(?:[-_]rc\d+)?|[-_]rc\d+)[.+]").map(|r| r.is_match(v)).unwrap_or(false);
    if kmod_own {
        return v.to_string();
    }
    let v = regex::Regex::new(r"-r\d+$").map(|r| r.replace(v, "").to_string()).unwrap_or_else(|_| v.to_string());
    if name == "kernel" || name.starts_with("kmod-") {
        if let Some(m) = regex::Regex::new(r"^(\d+\.\d+\.\d+)").ok().and_then(|r| r.captures(&v).map(|c| c[1].to_string())) {
            return m;
        }
    }
    v
}

// --- the package information --------------------------------------------

/// One package as tmp/.packageinfo describes it.
#[derive(Clone, Debug, Default)]
struct PackageInfo {
    version: Option<String>,
    license: Option<String>,
    cpe: Option<String>,
    category: Option<String>,
    abi: Option<String>,
    depends: Vec<String>,
}

/// tmp/.packageinfo (or the image builder's .packageinfo): name -> package.
fn read_packageinfo(text: &str) -> HashMap<String, PackageInfo> {
    let mut out: HashMap<String, PackageInfo> = HashMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.starts_with("Source-Makefile:") {
            current = None;
            continue;
        }
        if let Some(p) = line.strip_prefix("Package:") {
            let name = p.trim().to_string();
            out.insert(name.clone(), PackageInfo::default());
            current = Some(name);
            continue;
        }
        let Some(pkg) = current.as_ref().and_then(|n| out.get_mut(n)) else { continue };
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key {
            "Version" => pkg.version = Some(value.to_string()),
            "License" => pkg.license = Some(value.to_string()),
            "CPE-ID" => pkg.cpe = Some(value.to_string()),
            "Category" => pkg.category = Some(value.to_string()),
            "ABI-Version" => pkg.abi = Some(value.to_string()),
            "Depends" => pkg.depends = value.split_whitespace().map(String::from).collect(),
            _ => {}
        }
    }
    out
}

/// A Depends entry as a package name: +libc, +PACKAGE_x:libfoo, @TARGET_y (none).
fn depend_name(entry: &str) -> Option<String> {
    let e = entry.trim().trim_start_matches('+');
    if e.starts_with('@') || e.is_empty() {
        return None;
    }
    let e = e.rsplit(':').next().unwrap_or(e).trim_start_matches('+');
    let e = e.split(['(', '<', '>', '=']).next().unwrap_or(e).trim();
    (!e.is_empty() && !e.starts_with('@')).then(|| e.to_string())
}

/// An installed package's entry: by name, or by its name with the ABI version
/// (libopenssl3 is libopenssl with ABI-Version 3).
fn info_for<'a>(name: &str, infos: &'a HashMap<String, PackageInfo>, abi: &HashMap<String, String>) -> Option<(String, &'a PackageInfo)> {
    if let Some(i) = infos.get(name) {
        return Some((name.to_string(), i));
    }
    abi.get(name).and_then(|n| infos.get(n).map(|i| (n.clone(), i)))
}

fn abi_names(infos: &HashMap<String, PackageInfo>) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (name, info) in infos {
        let Some(abi) = info.abi.as_ref().filter(|_| !name.starts_with("kmod-")) else { continue };
        let sep = if name.ends_with(|c: char| c.is_ascii_digit()) { "-" } else { "" };
        out.insert(format!("{name}{sep}{abi}"), name.clone());
        out.entry(format!("{name}{abi}")).or_insert_with(|| name.clone());
    }
    out
}

fn kind_from_category(category: Option<&str>) -> Option<&'static str> {
    match category? {
        "operating-system" => Some("operating-system"),
        "Firmware" => Some("firmware"),
        "Libraries" => Some("library"),
        _ => Some("application"),
    }
}

// --- the image ----------------------------------------------------------

/// A package of the image, before it becomes a component.
struct Package {
    name: String,
    version: Option<String>,
    license: Option<String>,
    cpe: Option<String>,
    kind: Option<String>,
    purl: Option<String>,
    supplier: Option<String>,
}

fn component(p: &Package, from: &str, license_label: &str) -> Component {
    let mut comp = Component::new(p.name.clone(), p.name.clone(), "third-party");
    comp.identity_from = "openwrt".into();
    comp.version = p.version.clone().filter(|v| !v.is_empty());
    if comp.version.is_some() {
        comp.version_from = Some("openwrt".into());
        comp.version_detail = Some(from.to_string());
    }
    if let Some((l, exact)) = p.license.as_deref().and_then(openwrt_license) {
        comp.package_license = Some(l);
        comp.package_license_from = Some("openwrt".into());
        if !exact {
            comp.license_detail = Some(format!("as {license_label} states it: {}", p.license.as_deref().unwrap_or_default()));
        }
    }
    comp.purpose = match p.kind.as_deref() {
        Some("operating-system") => Some("operating-system".into()),
        Some("firmware") => Some("firmware".into()),
        Some("application") => Some("application".into()),
        _ => None,
    };
    if p.name == "kernel" {
        comp.purpose = Some("operating-system".into());
    }
    let version = comp.version.as_deref().map(linux::cve_version);
    if let Some(c) = p.cpe.as_deref().and_then(|c| cpe23(c, version.as_deref())) {
        if let Some((_, _, v)) = crate::vulns::cpe_parts(&c) {
            if v.as_deref() != comp.version.as_deref() {
                comp.cve_version = v;
            }
        }
        comp.cpe = Some(c);
    }
    comp.purl = p.purl.clone();
    comp.supplier = p.supplier.clone();
    if p.name.starts_with("kmod-") {
        comp.notes.push("kernel module: built from the kernel's source, so its vulnerabilities are the kernel's".into());
    }
    comp
}

fn read_sbom(path: &Path, warnings: &mut Vec<String>) -> Result<(Vec<Package>, String)> {
    let value: Value =
        serde_json::from_str(&linux::read(path)?).map_err(|e| Error::msg(format!("{}: not JSON (OpenWrt's SBOM is CycloneDX JSON): {e}", path.display())))?;
    if value.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
        return Err(Error::msg(format!("{}: not a CycloneDX document (no bomFormat CycloneDX)", path.display())));
    }
    let spec = linux::text(value.get("specVersion")).unwrap_or_else(|| "unknown".into());
    if util::name(path).starts_with("Packages.") {
        warnings.push(format!(
            "{} is a package feed's SBOM: it lists every package built for the feed, not what is in an image; scan the image's <image>.bom.cdx.json for that",
            util::name(path)
        ));
    }
    let mut out = Vec::new();
    for c in value.get("components").and_then(Value::as_array).into_iter().flatten() {
        let Some(name) = linux::text(c.get("name")) else { continue };
        out.push(Package {
            version: linux::text(c.get("version")),
            license: cdx_license_text(c.get("licenses")),
            cpe: linux::text(c.get("cpe")),
            kind: linux::text(c.get("type")),
            purl: linux::text(c.get("purl")),
            supplier: c.get("supplier").and_then(|s| linux::text(s.get("name"))),
            name,
        });
    }
    if out.is_empty() {
        return Err(Error::msg(format!("{}: no components in it", path.display())));
    }
    Ok((out, spec))
}

/// The image's .manifest: "name - version" lines (opkg list-installed, or apk's manifest).
fn read_manifest(text: &str) -> Vec<(String, String)> {
    text.lines().filter_map(|l| l.split_once(" - ")).map(|(n, v)| (n.trim().to_string(), v.trim().to_string())).filter(|(n, _)| !n.is_empty()).collect()
}

fn packageinfo_path(top: Option<&Path>) -> Option<PathBuf> {
    let top = top?;
    [top.join("tmp/.packageinfo"), top.join(".packageinfo")].into_iter().find(|p| p.is_file())
}

/// profiles.json of the target folder: target, version, architecture.
fn profiles(dir: &Path) -> Option<Value> {
    serde_json::from_str(&util::read_text_or_empty(&dir.join("profiles.json"))).ok()
}

fn arch_of(packages_arch: &str) -> String {
    let a = packages_arch.trim();
    if a.starts_with("x86_64") {
        return "x86_64".into();
    }
    linux::arch_family(a.split('_').next().unwrap_or(a))
}

/// OpenWrt's kernel build folder: build_dir/target-*/linux-<target>_<subtarget>/linux-<version>/.
pub fn kernel_build(top: &Path, version: Option<&str>) -> Option<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    for target in util::list_dir(&top.join("build_dir")).into_iter().filter(|p| p.is_dir() && util::name(p).starts_with("target-")) {
        for board in util::list_dir(&target).into_iter().filter(|p| p.is_dir() && util::name(p).starts_with("linux-")) {
            found.extend(util::list_dir(&board).into_iter().filter(|p| p.is_dir() && util::name(p).starts_with("linux-") && kernel::is_build(p)));
        }
    }
    if let Some(v) = version {
        if let Some(p) = found.iter().find(|p| util::name(p) == format!("linux-{v}")) {
            return Some(p.clone());
        }
    }
    found.sort_by_key(|p| std::cmp::Reverse(linux::modified(&p.join(".config"))));
    found.into_iter().next()
}

/// Read an OpenWrt image: `path` is the build tree (TOPDIR), a target
/// folder (bin/targets/<target>/<subtarget>), or an image's .bom.cdx.json or
/// .manifest.
pub fn read_openwrt(path: &Path, options: &OpenwrtOptions) -> Result<Image> {
    let dirs = openwrt_dirs(path)?;
    let mut warnings = Vec::new();
    let mut hints = Vec::new();
    let mut inputs = Vec::new();
    let given_sbom = options.sbom.as_ref().map(|p| util::resolve(p));
    if let Some(s) = &given_sbom {
        if !s.is_file() {
            return Err(Error::msg(format!("--openwrt-sbom: file not found: {}", s.display())));
        }
    }
    let (image, sbom, manifest, target_dir) = if let Some(f) = &dirs.file {
        let n = util::name(f);
        let image = n.strip_suffix(SBOM_SUFFIX).or_else(|| n.strip_suffix(MANIFEST_SUFFIX)).unwrap_or(&n).to_string();
        let dir = dirs.target.clone().unwrap_or_else(|| PathBuf::from("."));
        if n.ends_with(MANIFEST_SUFFIX) {
            let sbom = given_sbom.clone().or_else(|| Some(dir.join(format!("{image}{SBOM_SUFFIX}"))).filter(|p| p.is_file()));
            (image, sbom, Some(f.clone()), dir)
        } else {
            let manifest = Some(dir.join(format!("{image}{MANIFEST_SUFFIX}"))).filter(|p| p.is_file());
            (image, Some(given_sbom.clone().unwrap_or_else(|| f.clone())), manifest, dir)
        }
    } else if let Some(s) = &given_sbom {
        let n = util::name(s);
        let image = n.strip_suffix(SBOM_SUFFIX).unwrap_or(&n).to_string();
        let dir = dirs.target.clone().unwrap_or_else(|| s.parent().map(Path::to_path_buf).unwrap_or_default());
        let manifest = Some(dir.join(format!("{image}{MANIFEST_SUFFIX}"))).filter(|p| p.is_file());
        (image, Some(s.clone()), manifest, dir)
    } else {
        let (image, sbom, manifest, dir) = pick_image(&dirs, options.profile.as_deref(), &mut warnings)?;
        (image, sbom, manifest, dir)
    };
    let top = dirs.top.clone().or_else(|| top_above(&target_dir));
    let info_path = packageinfo_path(top.as_deref());
    let infos = info_path.as_deref().map(|p| read_packageinfo(&util::read_text_or_empty(p))).unwrap_or_default();
    let abi = abi_names(&infos);

    let mut packages: Vec<Package> = Vec::new();
    match &sbom {
        Some(s) => {
            let (list, spec) = read_sbom(s, &mut warnings)?;
            inputs.push((format!("OpenWrt's CycloneDX SBOM ({spec})"), util::shown(s)));
            packages = list;
        }
        None => {
            let Some(m) = &manifest else {
                return Err(Error::msg(format!("{image}: no SBOM and no .manifest for this image")));
            };
            inputs.push(("the image's package manifest".into(), util::shown(m)));
            for (name, version) in read_manifest(&linux::read(m)?) {
                let found = info_for(&name, &infos, &abi);
                let info = found.as_ref().map(|(_, i)| *i);
                let kernel = name == "kernel";
                packages.push(Package {
                    version: Some(sbom_version(&name, &version)).filter(|v| !v.is_empty()),
                    license: if kernel { Some("GPL-2.0".into()) } else { info.and_then(|i| i.license.clone()) },
                    cpe: if kernel { Some("cpe:/o:linux:linux_kernel".into()) } else { info.and_then(|i| i.cpe.clone()) },
                    kind: if kernel { Some("operating-system".into()) } else { kind_from_category(info.and_then(|i| i.category.as_deref())).map(String::from) },
                    purl: None,
                    supplier: None,
                    name,
                });
            }
            if packages.is_empty() {
                return Err(Error::msg(format!("{}: no packages in it (each line is \"name - version\")", m.display())));
            }
            hints.push(
                "OpenWrt wrote no CycloneDX SBOM for this image, so its manifest was read; turn on \"Create CycloneDX SBOM JSON\" (CONFIG_JSON_CYCLONEDX_SBOM, in Global build settings) to have OpenWrt write <image>.bom.cdx.json".into(),
            );
            if info_path.is_none() {
                hints.push("no tmp/.packageinfo in the build tree, so the packages have no licences or CPEs and only the kernel's vulnerabilities can be looked up; scan the build tree, or build with CONFIG_JSON_CYCLONEDX_SBOM".into());
            }
        }
    }
    if let Some(p) = &info_path {
        inputs.push(("OpenWrt's package information".into(), util::shown(p)));
    }
    let label = if sbom.is_some() { "OpenWrt's SBOM" } else { "OpenWrt's package information" };
    let from = if sbom.is_some() { "OpenWrt's SBOM" } else { "the image's manifest" };
    let mut components: Vec<Component> = Vec::new();
    let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let installed: BTreeSet<String> = packages.iter().map(|p| p.name.clone()).collect();
    for p in &packages {
        let comp = component(p, from, label);
        if let Some((_, info)) = info_for(&p.name, &infos, &abi) {
            let on: Vec<String> = info
                .depends
                .iter()
                .filter_map(|d| depend_name(d))
                .flat_map(|d| {
                    // a dependency can be installed under its ABI name
                    let mut names = vec![d.clone()];
                    names.extend(abi.iter().filter(|(_, base)| **base == d).map(|(n, _)| n.clone()));
                    names
                })
                .filter(|d| installed.contains(d))
                .collect();
            if !on.is_empty() {
                deps.insert(p.name.clone(), on);
            }
        }
        components.push(comp);
    }
    let kmods = components.iter().filter(|c| c.name.starts_with("kmod-")).count();
    let no_cpe = components.iter().filter(|c| c.cpe.is_none() && !c.name.starts_with("kmod-")).count();
    if no_cpe > 0 && (sbom.is_some() || info_path.is_some()) {
        hints.push(format!(
            "{no_cpe} package(s) have no CPE, so their vulnerabilities are not looked up; a package's Makefile can set PKG_CPE_ID, or set a cpe under 'overrides' in flashwarden.yaml"
        ));
    }
    if kmods > 0 {
        hints.push(format!("{kmods} kernel module package(s) (kmod-*) are not looked up on their own: they are built from the kernel's source, so the kernel's lookup covers them"));
    }

    // the target and its processor
    let prof = profiles(&target_dir);
    let config = top.as_deref().map(|t| util::read_text_or_empty(&t.join(".config"))).unwrap_or_default();
    let arch = prof
        .as_ref()
        .and_then(|p| linux::text(p.get("arch_packages")))
        .map(|a| arch_of(&a))
        .or_else(|| linux::assignment(&config, "CONFIG_ARCH").map(|a| linux::arch_family(&a)))
        .unwrap_or_else(|| "unknown".into());
    let mut parameters: IndexMap<String, String> = IndexMap::new();
    let target = prof.as_ref().and_then(|p| linux::text(p.get("target"))).or_else(|| {
        let board = linux::assignment(&config, "CONFIG_TARGET_BOARD")?;
        Some(match linux::assignment(&config, "CONFIG_TARGET_SUBTARGET") {
            Some(s) => format!("{board}/{s}"),
            None => board,
        })
    });
    if let Some(t) = &target {
        parameters.insert("openwrt_target".into(), t.clone());
    }
    if let Some(v) = prof.as_ref().and_then(|p| linux::text(p.get("version_number"))) {
        parameters.insert("openwrt_version".into(), v);
    }
    if let Some(v) = prof.as_ref().and_then(|p| linux::text(p.get("version_code"))) {
        parameters.insert("openwrt_revision".into(), v);
    }
    parameters.insert("image".into(), image.clone());
    parameters.insert("target_arch".into(), arch.clone());
    if prof.is_some() {
        inputs.push(("profiles.json".into(), util::shown(&target_dir.join("profiles.json"))));
    }
    if arch == "unknown" {
        warnings.push("no profiles.json in the target folder and no .config in the build tree, so the target's processor is not known".into());
    }
    let outputs = linux::unique_files(
        util::list_dir(&target_dir)
            .into_iter()
            .filter(|p| p.is_file())
            .filter(|p| {
                let n = util::name(p);
                n.starts_with(&format!("{image}-"))
                    && !n.ends_with(SBOM_SUFFIX)
                    && !n.ends_with(MANIFEST_SUFFIX)
                    && !n.ends_with(".json")
                    && !n.ends_with(".buildinfo")
                    && !n.ends_with(".sha256sums")
            })
            .collect(),
    );

    // the kernel's compiled sources
    let mut kernel_sources = None;
    if let Some(k) = components.iter().find(|c| c.purpose.as_deref() == Some("operating-system")) {
        kernel_sources = top.as_deref().and_then(|t| kernel_build(t, k.version.as_deref())).and_then(|b| kernel::from_build(&b));
        match &kernel_sources {
            Some(s) => inputs.push(("kernel compiled sources".into(), s.path.clone())),
            None => hints.push(
                "no kernel build folder with .cmd files in build_dir/target-*/linux-*/, so the kernel's vulnerabilities are matched by version only; scan the build tree before make clean, or give --kernel-sources".into(),
            ),
        }
    }
    let (components, depends) = linux::finish(components, &deps);
    let project = top.clone().unwrap_or_else(|| target_dir.clone());
    Ok(Image {
        build: linux::build("OpenWrt", &project, &target_dir, &image, target.as_deref().unwrap_or(""), outputs, parameters),
        product: image,
        system: "OpenWrt".into(),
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
    fn openwrt_licences_become_spdx() {
        assert_eq!(openwrt_license("GPL-2.0-or-later").unwrap().0, "GPL-2.0-or-later");
        assert_eq!(openwrt_license("GPL-2.0+ MIT").unwrap().0, "GPL-2.0-or-later AND MIT");
        assert_eq!(openwrt_license("GPL-2.0 OR MIT").unwrap().0, "GPL-2.0-only OR MIT");
        assert_eq!(openwrt_license("LGPL-2.1, BSD-3-Clause").unwrap().0, "LGPL-2.1-only AND BSD-3-Clause");
        assert_eq!(openwrt_license("GPL-2.0-only WITH Linux-syscall-note").unwrap().0, "GPL-2.0-only WITH Linux-syscall-note");
        assert_eq!(openwrt_license("(MIT OR Apache-2.0) ISC").unwrap().0, "(MIT OR Apache-2.0) AND ISC");
        let (l, exact) = openwrt_license("Proprietary-Thing").unwrap();
        assert_eq!(l, "LicenseRef-Proprietary-Thing");
        assert!(!exact);
        assert!(openwrt_license("  ").is_none());
    }

    #[test]
    fn cpes_become_cpe23() {
        assert_eq!(cpe23("cpe:/a:openssl:openssl:3.0.15", None).unwrap(), "cpe:2.3:a:openssl:openssl:3.0.15:*:*:*:*:*:*:*");
        assert_eq!(cpe23("cpe:/a:openssl:openssl", Some("3.0.15")).unwrap(), "cpe:2.3:a:openssl:openssl:3.0.15:*:*:*:*:*:*:*");
        assert_eq!(cpe23("cpe:/o:linux:linux_kernel:6.6.73", None).unwrap(), "cpe:2.3:o:linux:linux_kernel:6.6.73:*:*:*:*:*:*:*");
        assert_eq!(
            cpe23("cpe:/a:dropbear_ssh_project:dropbear_ssh:2024.86", None).unwrap(),
            "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2024.86:*:*:*:*:*:*:*"
        );
        assert_eq!(cpe23("cpe:/a:a%21b:c", Some("1")).unwrap(), "cpe:2.3:a:a\\!b:c:1:*:*:*:*:*:*:*");
        assert_eq!(cpe23("cpe:2.3:a:curl:curl:*:*:*:*:*:*:*:*", Some("8.11.1")).unwrap(), "cpe:2.3:a:curl:curl:8.11.1:*:*:*:*:*:*:*");
        assert!(cpe23("not-a-cpe", None).is_none());
        assert!(cpe23("cpe:/a:onlyvendor", None).is_none());
    }

    #[test]
    fn versions_as_openwrt_writes_them() {
        assert_eq!(sbom_version("libopenssl3", "3.0.15-r1"), "3.0.15");
        assert_eq!(sbom_version("kernel", "6.6.73~4f2d3c1e-r1"), "6.6.73");
        assert_eq!(sbom_version("kmod-nft-core", "6.6.73-r1"), "6.6.73");
        assert_eq!(sbom_version("kmod-mt7915e", "6.6.73.2024.12.10~abc-r1"), "6.6.73.2024.12.10~abc-r1");
        assert_eq!(sbom_version("uhttpd", "2023.06.25~34a8a74d-r4"), "2023.06.25~34a8a74d");
    }

    #[test]
    fn package_information_and_depends() {
        let text = "Source-Makefile: package/libs/openssl/Makefile\nPackage: libopenssl\nVersion: 3.0.15-r1\nDepends: +libc +PACKAGE_x:libatomic @HAS_FOO\nLicense: Apache-2.0\nCPE-ID: cpe:/a:openssl:openssl\nCategory: Libraries\nABI-Version: 3\n\n";
        let infos = read_packageinfo(text);
        let i = &infos["libopenssl"];
        assert_eq!(i.cpe.as_deref(), Some("cpe:/a:openssl:openssl"));
        assert_eq!(i.depends.iter().filter_map(|d| depend_name(d)).collect::<Vec<_>>(), ["libc", "libatomic"]);
        let abi = abi_names(&infos);
        assert_eq!(info_for("libopenssl3", &infos, &abi).unwrap().0, "libopenssl");
        assert_eq!(
            read_manifest("busybox - 1.36.1-r2\nkernel - 6.6.73~x-r1\n"),
            [("busybox".to_string(), "1.36.1-r2".to_string()), ("kernel".to_string(), "6.6.73~x-r1".to_string())]
        );
        assert_eq!(arch_of("aarch64_cortex-a53"), "aarch64");
        assert_eq!(arch_of("mipsel_24kc"), "mipsel");
        assert_eq!(arch_of("x86_64"), "x86_64");
        assert_eq!(arch_of("arm_cortex-a7_neon-vfpv4"), "arm");
    }
}
