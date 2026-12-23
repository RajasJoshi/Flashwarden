// SPDX-License-Identifier: Apache-2.0
//! Known vulnerabilities and VEX (0.6.0).
//!
//! For each component with a version and an identifier, Flashwarden looks up
//! known vulnerabilities: in the NVD by the component's CPE (vendor and
//! product; the version ranges are compared here), and in OSV by its git
//! repository and release tag, or the upstream commit a copy matched. There
//! is no bundled vulnerability database: lookups are cached in
//! $XDG_CACHE_HOME/flashwarden/vulnerabilities, scans can run offline from
//! that cache, and data you downloaded (NVD API 2.0 JSON, OSV JSON) can be
//! given as files.
//!
//! Each match becomes a VEX statement: affected, not_affected,
//! under_investigation or fixed, with a justification. The build evidence
//! decides what it can: for a few known vulnerabilities the bundled hints
//! (data/vex-hints.json) name the source files the vulnerable code is in, and
//! the linker map says whether those are in the image. Binary-only components
//! and components without a version are never called clean: they get
//! under_investigation. flashwarden.yaml's `vex` entries override any of it,
//! with a reason.
//!
//! 0.6.1: vulnerabilities that only affect FreeRTOS ports using the MPU are
//! decided from which port the linker map shows in the image and from
//! FreeRTOSConfig.h (`mpu` hints, and the record's own description as a
//! fallback); a CPE criterion for another processor (target_hw, such as
//! arm64) does not match firmware for 32-bit Arm, and a range given as a date
//! is never compared with a version.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::build::Build;
use crate::scan::{Component, Inventory};
use crate::{cyclonedx, upstream, util, Error, Result, VERSION};

pub const STATUSES: [&str; 4] = ["affected", "not_affected", "under_investigation", "fixed"];
/// OpenVEX's (and CISA's) justifications for not_affected.
pub const JUSTIFICATIONS: [&str; 5] = [
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
];
/// CycloneDX's, accepted too and mapped to the ones above.
pub const CDX_JUSTIFICATIONS: [&str; 9] = [
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
];
pub const SOURCES: [&str; 2] = ["nvd", "osv"];
/// Online lookups older than this are made again.
pub const MAX_AGE_HOURS: i64 = 24;
const NVD_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const OSV_URL: &str = "https://api.osv.dev";
const CVE_ORG_URL: &str = "https://cveawg.mitre.org/api/cve";

/// How to look up vulnerabilities.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Options {
    /// Ask the online sources (else: only the cache and `data`).
    pub online: bool,
    /// nvd, osv; empty: both.
    pub sources: Vec<String>,
    /// Vulnerability data files: NVD API 2.0 JSON, OSV JSON, or folders of OSV files.
    pub data: Vec<PathBuf>,
    /// A clone of the kernel CNA's vulns repository, for the files each
    /// kernel CVE names (0.7.1); else CVE.org's records, one per CVE.
    pub kernel_vulns: Option<PathBuf>,
}

impl Options {
    fn uses(&self, source: &str) -> bool {
        self.sources.is_empty() || self.sources.iter().any(|s| s == source)
    }
}

/// A `vex` entry of flashwarden.yaml: your verdict on one vulnerability.
#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    pub id: String,
    /// A component name; None: every component it matches.
    pub component: Option<String>,
    pub status: String,
    /// One of JUSTIFICATIONS (a CycloneDX one given is mapped).
    pub justification: Option<String>,
    pub reason: String,
}

/// The OpenVEX justification for one given in either vocabulary.
pub fn normalise_justification(text: &str) -> Option<&'static str> {
    if let Some(j) = JUSTIFICATIONS.iter().find(|j| **j == text) {
        return Some(j);
    }
    Some(match text {
        "code_not_present" => "vulnerable_code_not_present",
        "code_not_reachable" => "vulnerable_code_not_in_execute_path",
        "requires_configuration" | "requires_dependency" | "requires_environment" => "vulnerable_code_cannot_be_controlled_by_adversary",
        "protected_by_compiler" | "protected_at_runtime" | "protected_at_perimeter" | "protected_by_mitigating_control" => "inline_mitigations_already_exist",
        _ => return None,
    })
}

/// The CycloneDX justification for an OpenVEX one.
pub fn cdx_justification(openvex: &str) -> &'static str {
    match openvex {
        "component_not_present" | "vulnerable_code_not_present" => "code_not_present",
        "vulnerable_code_not_in_execute_path" => "code_not_reachable",
        "vulnerable_code_cannot_be_controlled_by_adversary" => "requires_environment",
        _ => "protected_by_mitigating_control",
    }
}

fn cdx_state(status: &str) -> &'static str {
    match status {
        "affected" => "exploitable",
        "not_affected" => "not_affected",
        "fixed" => "resolved",
        _ => "in_triage",
    }
}

// --- advisories -------------------------------------------------------------

/// A CVSS score.
#[derive(Clone, Debug, PartialEq)]
pub struct Cvss {
    /// CVSSv2, CVSSv3, CVSSv31 or CVSSv4 (CycloneDX's names).
    pub method: String,
    pub vector: Option<String>,
    pub score: Option<f64>,
    /// critical, high, medium, low or none.
    pub severity: Option<String>,
}

impl Cvss {
    pub fn severity(&self) -> String {
        if let Some(s) = &self.severity {
            return s.to_lowercase();
        }
        match self.score {
            Some(s) if s >= 9.0 => "critical",
            Some(s) if s >= 7.0 => "high",
            Some(s) if s >= 4.0 => "medium",
            Some(s) if s > 0.0 => "low",
            Some(_) => "none",
            None => "unknown",
        }
        .into()
    }
}

/// Versions a CPE match criterion covers.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CpeRange {
    pub vendor: String,
    pub product: String,
    /// One version; None: any (within the bounds below).
    pub version: Option<String>,
    pub start_including: Option<String>,
    pub start_excluding: Option<String>,
    pub end_including: Option<String>,
    pub end_excluding: Option<String>,
    /// The CPE's target_hw, when it names a processor (arm64, x86 ...).
    pub target_hw: Option<String>,
}

/// Versions of a package (crates.io ...) an OSV record lists as affected (0.7.1).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PackageAffected {
    pub ecosystem: String,
    pub name: String,
    pub versions: Vec<String>,
    /// (introduced, fixed, last_affected) of SEMVER and ECOSYSTEM ranges.
    pub ranges: Vec<(Option<String>, Option<String>, Option<String>)>,
}

impl PackageAffected {
    pub fn covers(&self, version: &str) -> Option<String> {
        use std::cmp::Ordering::*;
        if self.versions.iter().any(|v| compare_versions(v, version) == Equal) {
            return Some(format!("version {version}"));
        }
        for (introduced, fixed, last) in &self.ranges {
            let from = introduced.as_ref().is_none_or(|i| matches!(compare_versions(version, i), Greater | Equal));
            let below = match (fixed, last) {
                (Some(f), _) => compare_versions(version, f) == Less,
                (None, Some(l)) => matches!(compare_versions(version, l), Less | Equal),
                (None, None) => true,
            };
            if from && below {
                let range = CpeRange {
                    start_including: introduced.clone(),
                    end_excluding: fixed.clone(),
                    end_including: if fixed.is_none() { last.clone() } else { None },
                    ..Default::default()
                };
                return Some(range.describe());
            }
        }
        None
    }
}

/// Versions (tags) of a git repository an OSV record lists as affected.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GitAffected {
    pub repo: String,
    pub versions: Vec<String>,
}

/// One known vulnerability, from whichever source.
#[derive(Clone, Debug, Default)]
pub struct Advisory {
    /// The CVE ID when it has one.
    pub id: String,
    pub aliases: Vec<String>,
    /// NVD, OSV, or the data file's name.
    pub source: String,
    pub description: Option<String>,
    pub published: Option<String>,
    pub modified: Option<String>,
    pub cvss: Option<Cvss>,
    pub cwes: Vec<u32>,
    pub references: Vec<String>,
    pub cpe: Vec<CpeRange>,
    pub git: Vec<GitAffected>,
    /// Packages it affects, by ecosystem and name (0.7.1).
    pub packages: Vec<PackageAffected>,
    /// The online source matched it to the component itself (OSV).
    pub matched_by_source: bool,
}

/// vendor, product and version of a CPE 2.3 name; the part (a, o, h) is not
/// compared, as databases do not always agree on it.
pub fn cpe_parts(cpe: &str) -> Option<(String, String, Option<String>)> {
    let fields: Vec<&str> = cpe.split(':').collect();
    if fields.len() < 6 || fields[0] != "cpe" || fields[1] != "2.3" {
        return None;
    }
    let version = match fields[5] {
        "*" | "-" | "" => None,
        v => Some(v.replace('\\', "")),
    };
    Some((fields[3].to_lowercase(), fields[4].to_lowercase(), version))
}

/// The target_hw field of a CPE 2.3 name, when it names one.
pub fn cpe_target_hw(cpe: &str) -> Option<String> {
    let fields: Vec<&str> = cpe.split(':').collect();
    fields.get(11).map(|f| f.replace('\\', "").to_lowercase()).filter(|f| !matches!(f.as_str(), "*" | "-" | ""))
}

/// Order-keeping without repeats: NVD lists a link once for each
/// organisation that added it.
fn unique(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

fn text(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

/// One `cve` object of an NVD API 2.0 response (or 2.0 data feed).
pub fn from_nvd(cve: &Value, source: &str) -> Option<Advisory> {
    let id = text(cve.get("id"))?;
    if cve.get("vulnStatus").and_then(Value::as_str) == Some("Rejected") {
        return None;
    }
    let mut adv = Advisory { id, source: source.into(), ..Default::default() };
    adv.description = cve
        .get("descriptions")
        .and_then(Value::as_array)
        .and_then(|d| d.iter().find(|x| x.get("lang").and_then(Value::as_str) == Some("en")).or_else(|| d.first()))
        .and_then(|d| text(d.get("value")));
    adv.published = text(cve.get("published"));
    adv.modified = text(cve.get("lastModified"));
    let metrics = cve.get("metrics").cloned().unwrap_or(Value::Null);
    for (key, method) in [("cvssMetricV31", "CVSSv31"), ("cvssMetricV30", "CVSSv3"), ("cvssMetricV40", "CVSSv4"), ("cvssMetricV2", "CVSSv2")] {
        let Some(list) = metrics.get(key).and_then(Value::as_array).filter(|l| !l.is_empty()) else { continue };
        let metric = list.iter().find(|m| m.get("type").and_then(Value::as_str) == Some("Primary")).unwrap_or(&list[0]);
        let data = metric.get("cvssData").cloned().unwrap_or(Value::Null);
        adv.cvss = Some(Cvss {
            method: method.into(),
            vector: text(data.get("vectorString")),
            score: data.get("baseScore").and_then(Value::as_f64),
            severity: text(data.get("baseSeverity")).or_else(|| text(metric.get("baseSeverity"))),
        });
        break;
    }
    for weakness in cve.get("weaknesses").and_then(Value::as_array).into_iter().flatten() {
        for d in weakness.get("description").and_then(Value::as_array).into_iter().flatten() {
            if let Some(n) = d.get("value").and_then(Value::as_str).and_then(|v| v.strip_prefix("CWE-")).and_then(|n| n.parse::<u32>().ok()) {
                if !adv.cwes.contains(&n) {
                    adv.cwes.push(n);
                }
            }
        }
    }
    adv.references =
        unique(cve.get("references").and_then(Value::as_array).into_iter().flatten().filter_map(|r| text(r.get("url")))).into_iter().take(10).collect();
    fn walk(node: &Value, out: &mut Vec<CpeRange>) {
        for m in node.get("cpeMatch").and_then(Value::as_array).into_iter().flatten() {
            if m.get("vulnerable").and_then(Value::as_bool) != Some(true) {
                continue;
            }
            let criteria = m.get("criteria").and_then(Value::as_str).unwrap_or("");
            let Some((vendor, product, version)) = cpe_parts(criteria) else { continue };
            out.push(CpeRange {
                vendor,
                product,
                version,
                target_hw: cpe_target_hw(criteria),
                start_including: text(m.get("versionStartIncluding")),
                start_excluding: text(m.get("versionStartExcluding")),
                end_including: text(m.get("versionEndIncluding")),
                end_excluding: text(m.get("versionEndExcluding")),
            });
        }
        for child in node.get("children").and_then(Value::as_array).into_iter().flatten() {
            walk(child, out);
        }
    }
    for config in cve.get("configurations").and_then(Value::as_array).into_iter().flatten() {
        for node in config.get("nodes").and_then(Value::as_array).into_iter().flatten() {
            walk(node, &mut adv.cpe);
        }
    }
    Some(adv)
}

/// CPE ranges from OSV events: introduced, fixed, last_affected.
fn ranges_from_events(cpe: &str, events: &[Value], out: &mut Vec<CpeRange>) {
    let Some((vendor, product, version)) = cpe_parts(cpe) else { return };
    let mut range = CpeRange { vendor, product, version, target_hw: cpe_target_hw(cpe), ..Default::default() };
    for e in events {
        if let Some(v) = text(e.get("introduced")).filter(|v| v != "0") {
            range.start_including = Some(v);
        }
        if let Some(v) = text(e.get("fixed")) {
            range.end_excluding = Some(v);
        }
        if let Some(v) = text(e.get("last_affected")) {
            range.end_including = Some(v);
        }
    }
    out.push(range);
}

/// One OSV record.
pub fn from_osv(v: &Value, source: &str) -> Option<Advisory> {
    let osv_id = text(v.get("id"))?;
    if v.get("withdrawn").is_some_and(|w| !w.is_null()) {
        return None;
    }
    let mut aliases: Vec<String> = v.get("aliases").and_then(Value::as_array).into_iter().flatten().filter_map(|a| text(Some(a))).collect();
    let id = if osv_id.starts_with("CVE-") {
        osv_id.clone()
    } else if let Some(cve) = aliases.iter().find(|a| a.starts_with("CVE-")).cloned() {
        aliases.retain(|a| *a != cve);
        aliases.push(osv_id.clone());
        cve
    } else {
        osv_id.clone()
    };
    let mut adv = Advisory { id, aliases, source: source.into(), ..Default::default() };
    adv.description = text(v.get("summary")).or_else(|| text(v.get("details")));
    adv.published = text(v.get("published"));
    adv.modified = text(v.get("modified"));
    for s in v.get("severity").and_then(Value::as_array).into_iter().flatten() {
        let Some(vector) = text(s.get("score")) else { continue };
        let method = match s.get("type").and_then(Value::as_str) {
            Some("CVSS_V3") if vector.starts_with("CVSS:3.1") => "CVSSv31",
            Some("CVSS_V3") => "CVSSv3",
            Some("CVSS_V4") => "CVSSv4",
            Some("CVSS_V2") => "CVSSv2",
            _ => continue,
        };
        let score = if method.starts_with("CVSSv3") { cvss3_score(&vector) } else { None };
        let label = text(v.get("database_specific").and_then(|d| d.get("severity")));
        adv.cvss = Some(Cvss { method: method.into(), vector: Some(vector), score, severity: label });
        if method.starts_with("CVSSv3") {
            break;
        }
    }
    adv.references =
        unique(v.get("references").and_then(Value::as_array).into_iter().flatten().filter_map(|r| text(r.get("url")))).into_iter().take(10).collect();
    for affected in v.get("affected").and_then(Value::as_array).into_iter().flatten() {
        let versions: Vec<String> = affected.get("versions").and_then(Value::as_array).into_iter().flatten().filter_map(|x| text(Some(x))).collect();
        if let (Some(ecosystem), Some(name)) = (text(affected.pointer("/package/ecosystem")), text(affected.pointer("/package/name"))) {
            let mut p = PackageAffected { ecosystem, name, versions: versions.clone(), ranges: Vec::new() };
            for range in affected.get("ranges").and_then(Value::as_array).into_iter().flatten() {
                if !matches!(range.get("type").and_then(Value::as_str), Some("SEMVER") | Some("ECOSYSTEM")) {
                    continue;
                }
                let mut current: (Option<String>, Option<String>, Option<String>) = (None, None, None);
                for e in range.get("events").and_then(Value::as_array).into_iter().flatten() {
                    if let Some(v) = text(e.get("introduced")) {
                        if current.0.is_some() || current.1.is_some() || current.2.is_some() {
                            p.ranges.push(std::mem::take(&mut current));
                        }
                        current.0 = Some(v).filter(|v| v != "0");
                    }
                    if let Some(v) = text(e.get("fixed")) {
                        current.1 = Some(v);
                        p.ranges.push(std::mem::take(&mut current));
                    } else if let Some(v) = text(e.get("last_affected")) {
                        current.2 = Some(v);
                        p.ranges.push(std::mem::take(&mut current));
                    }
                }
                if current.0.is_some() {
                    p.ranges.push(current);
                }
            }
            adv.packages.push(p);
        }
        for range in affected.get("ranges").and_then(Value::as_array).into_iter().flatten() {
            if range.get("type").and_then(Value::as_str) == Some("GIT") {
                if let Some(repo) = text(range.get("repo")) {
                    adv.git.push(GitAffected { repo, versions: versions.clone() });
                }
            }
            for e in range.get("database_specific").and_then(|d| d.get("extracted_events")).and_then(Value::as_array).into_iter().flatten() {
                if let (Some(cpe), Some(events)) = (e.get("cpe").and_then(Value::as_str), e.get("range").and_then(Value::as_array)) {
                    ranges_from_events(cpe, events, &mut adv.cpe);
                }
            }
        }
    }
    for unresolved in v.get("database_specific").and_then(|d| d.get("unresolved_ranges")).and_then(Value::as_array).into_iter().flatten() {
        let events: Vec<Value> = unresolved
            .get("extracted_events")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .flat_map(|e| e.get("range").and_then(Value::as_array).cloned().unwrap_or_default())
            .collect();
        for cpe in unresolved.get("cpes").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
            ranges_from_events(cpe, &events, &mut adv.cpe);
        }
    }
    Some(adv)
}

/// The base score of a CVSS 3.0 or 3.1 vector.
pub fn cvss3_score(vector: &str) -> Option<f64> {
    let mut m: BTreeMap<&str, &str> = BTreeMap::new();
    for part in vector.split('/').skip(1) {
        let (k, v) = part.split_once(':')?;
        m.insert(k, v);
    }
    let changed = *m.get("S")? == "C";
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (*m.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *m.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |k: &str| -> Option<f64> {
        Some(match *m.get(k)? {
            "H" => 0.56,
            "L" => 0.22,
            "N" => 0.0,
            _ => return None,
        })
    };
    let iss = 1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?);
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15) } else { 6.42 * iss };
    let exploitability = 8.22 * av * ac * pr * ui;
    if impact <= 0.0 {
        return Some(0.0);
    }
    let raw = if changed { (1.08 * (impact + exploitability)).min(10.0) } else { (impact + exploitability).min(10.0) };
    let int = (raw * 100_000.0).round() as i64;
    Some(if int % 10_000 == 0 { int as f64 / 100_000.0 } else { ((int / 10_000) + 1) as f64 / 10.0 })
}

// --- versions ---------------------------------------------------------------

/// Compare two versions: numbers as numbers, a leading v ignored, missing
/// numbers as 0, and a pre-release (1.0rc1) before its release.
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn tokens(v: &str) -> Vec<(bool, String)> {
        let v = v.trim().trim_start_matches(['v', 'V']);
        let mut out: Vec<(bool, String)> = Vec::new();
        for c in v.chars() {
            if c.is_ascii_alphanumeric() {
                let digit = c.is_ascii_digit();
                match out.last_mut() {
                    Some((d, s)) if *d == digit && !s.is_empty() => s.push(c.to_ascii_lowercase()),
                    _ => out.push((digit, c.to_ascii_lowercase().to_string())),
                }
            } else {
                out.push((true, String::new()));
            }
        }
        out.retain(|(_, s)| !s.is_empty());
        out
    }
    let (x, y) = (tokens(a), tokens(b));
    for i in 0..x.len().max(y.len()) {
        let ord = match (x.get(i), y.get(i)) {
            (Some((true, p)), Some((true, q))) => p.parse::<u64>().unwrap_or(0).cmp(&q.parse::<u64>().unwrap_or(0)),
            (Some((false, p)), Some((false, q))) => p.cmp(q),
            (Some((true, _)), Some((false, _))) => Ordering::Greater,
            (Some((false, _)), Some((true, _))) => Ordering::Less,
            (Some((true, p)), None) => p.parse::<u64>().unwrap_or(0).cmp(&0),
            (None, Some((true, q))) => 0.cmp(&q.parse::<u64>().unwrap_or(0)),
            (Some((false, _)), None) => Ordering::Less,
            (None, Some((false, _))) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// Processors a CPE's target_hw can name for firmware for 32-bit Arm.
const ARM32: [&str; 8] = ["arm", "arm32", "aarch32", "armv6-m", "armv7", "armv7-m", "armv8-m", "thumb"];

static DATE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^\d{4}-\d{2}-\d{2}$").unwrap());

impl CpeRange {
    /// Whether the criterion can apply to firmware for 32-bit Arm: no
    /// target_hw, or one naming 32-bit Arm (not arm64, x86 ...).
    pub fn fits_target(&self) -> bool {
        self.target_hw.as_deref().is_none_or(|hw| ARM32.contains(&hw) || hw.starts_with("cortex-m") || hw.starts_with("cortex_m"))
    }

    /// Whether the criterion can apply to the target: for firmware (arch
    /// None) as `fits_target`; for a Linux image, a target_hw of the same
    /// processor family, or any when the family is not known (0.7.0).
    pub fn fits(&self, arch: Option<&str>) -> bool {
        let Some(arch) = arch else { return self.fits_target() };
        let Some(hw) = self.target_hw.as_deref() else { return true };
        let family = |name: &str| -> Option<&'static str> {
            Some(match name {
                "arm64" | "aarch64" | "armv8" | "armv8-a" => "aarch64",
                "arm" | "arm32" | "aarch32" | "armv6" | "armv7" | "armv7-a" | "armhf" | "armel" => "arm",
                "x64" | "x86_64" | "x86-64" | "amd64" => "x86_64",
                "x86" | "i386" | "i486" | "i586" | "i686" | "ia32" => "x86",
                "riscv64" => "riscv64",
                "riscv32" => "riscv32",
                "powerpc" | "ppc" => "powerpc",
                "powerpc64" | "ppc64" | "ppc64le" | "powerpc64le" => "powerpc64",
                "mips" | "mipsel" => "mips",
                "mips64" | "mips64el" => "mips64",
                _ => return None,
            })
        };
        match (family(hw), family(arch)) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
    }

    /// A bound given as a date (the NVD does that for some GCC records),
    /// which cannot be compared with a version.
    pub fn dated(&self) -> bool {
        [&self.start_including, &self.start_excluding, &self.end_including, &self.end_excluding].iter().any(|b| b.as_deref().is_some_and(|b| DATE.is_match(b)))
    }

    /// Whether this version is in the range.
    pub fn covers(&self, version: &str) -> bool {
        use std::cmp::Ordering::*;
        if let Some(v) = &self.version {
            return compare_versions(version, v) == Equal;
        }
        let ok = |bound: &Option<String>, good: &[std::cmp::Ordering]| bound.as_ref().is_none_or(|b| good.contains(&compare_versions(version, b)));
        ok(&self.start_including, &[Greater, Equal])
            && ok(&self.start_excluding, &[Greater])
            && ok(&self.end_including, &[Less, Equal])
            && ok(&self.end_excluding, &[Less])
    }

    /// The range in words, e.g. "before 10.4.3".
    pub fn describe(&self) -> String {
        if let Some(v) = &self.version {
            return format!("version {v}");
        }
        let start = self.start_including.as_ref().map(|s| format!("from {s}")).or_else(|| self.start_excluding.as_ref().map(|s| format!("after {s}")));
        let end = self.end_excluding.as_ref().map(|e| format!("before {e}")).or_else(|| self.end_including.as_ref().map(|e| format!("up to {e}")));
        match (start, end) {
            (None, None) => "all versions".into(),
            (Some(s), None) => format!("{s} on"),
            (None, Some(e)) => e,
            (Some(s), Some(e)) => format!("{s} {e}"),
        }
    }
}

fn repo_key(url: &str) -> String {
    url.trim().to_lowercase().replace("http://", "https://").trim_end_matches('/').trim_end_matches(".git").to_string()
}

// --- what is looked up ------------------------------------------------------

#[derive(Clone, Debug)]
struct Target {
    index: usize,
    version: Option<String>,
    cpe: Option<(String, String)>,
    repo: Option<String>,
    tag: Option<String>,
    commit: Option<String>,
    /// OSV ecosystem and package name, from a pkg:cargo package URL (0.7.1).
    package: Option<(String, String)>,
}

/// NVD vendor and product of components the SBOM names no CPE for when
/// their version is unknown, so that their vulnerabilities can still be
/// listed to check by hand.
const KNOWN_PRODUCTS: [(&str, &str, &str); 1] = [("freertos-kernel", "amazon", "freertos")];

fn target(index: usize, comp: &Component) -> Target {
    let cpe = comp
        .cpe
        .as_deref()
        .and_then(cpe_parts)
        .map(|(v, p, _)| (v, p))
        .or_else(|| KNOWN_PRODUCTS.iter().find(|(key, _, _)| *key == comp.key).map(|(_, vendor, product)| (vendor.to_string(), product.to_string())));
    let (mut repo, mut tag) = (None, None);
    if let Some(purl) = &comp.purl {
        if let Some(rest) = purl.strip_prefix("pkg:github/") {
            let (path, version) = match rest.split_once('@') {
                Some((p, v)) => (p, Some(v.to_string())),
                None => (rest, None),
            };
            let path = path.split(['?', '#']).next().unwrap_or("");
            if path.split('/').count() == 2 {
                repo = Some(format!("https://github.com/{path}"));
                tag = version.filter(|v| !v.is_empty());
            }
        }
    }
    let commit = comp.upstream_commit.clone().filter(|c| c.len() >= 40);
    let version = comp.cve_version.clone().or_else(|| comp.version.clone()).filter(|v| !v.is_empty());
    let package = comp.purl.as_deref().and_then(crate::yocto_spdx::crate_of).map(|(name, _)| ("crates.io".to_string(), name));
    Target { index, version, cpe, repo, tag, commit, package }
}

/// The lookups for a component: its CPE (and package URL), then each of its
/// other CPEs (Yocto's CVE_PRODUCT can name several) (0.7.0).
fn targets_of(index: usize, comp: &Component) -> Vec<Target> {
    let first = target(index, comp);
    let mut out = vec![first.clone()];
    for more in &comp.more_cpes {
        if let Some((v, p, _)) = cpe_parts(more) {
            if out.iter().any(|t| t.cpe.as_ref() == Some(&(v.clone(), p.clone()))) {
                continue;
            }
            out.push(Target { cpe: Some((v, p)), repo: None, tag: None, commit: None, package: None, ..first.clone() });
        }
    }
    out
}

/// A CPE vendor of * (Yocto's CVE_PRODUCT without a vendor) matches any vendor.
fn vendor_fits(wanted: &str, record: &str) -> bool {
    wanted == "*" || wanted == record
}

/// How one lookup went, for summary.md and scan.json.
#[derive(Clone, Debug, PartialEq)]
pub struct Lookup {
    /// NVD, OSV or a data file.
    pub source: String,
    /// What was asked: a CPE vendor:product, a repository and tag, a commit.
    pub query: String,
    /// online, cache (fetched ...), file, or what went wrong.
    pub how: String,
    /// Records it returned.
    pub records: usize,
    pub ok: bool,
}

/// One VEX statement: a vulnerability and a component it is matched to.
#[derive(Clone, Debug, Default)]
pub struct Statement {
    pub id: String,
    pub aliases: Vec<String>,
    /// Index of the component in the inventory.
    pub component: usize,
    pub component_name: String,
    pub status: String,
    pub justification: Option<String>,
    pub detail: String,
    /// flashwarden (from the evidence) or flashwarden.yaml (your vex entry).
    pub by: String,
    /// The versions the matched record covers, in words.
    pub range: Option<String>,
    pub fixed_in: Option<String>,
    pub cvss: Option<Cvss>,
    pub description: Option<String>,
    pub references: Vec<String>,
    pub published: Option<String>,
    pub modified: Option<String>,
    pub cwes: Vec<u32>,
    /// Where the record came from.
    pub sources: Vec<String>,
}

impl Statement {
    pub fn severity(&self) -> String {
        self.cvss.as_ref().map(Cvss::severity).unwrap_or_else(|| "unknown".into())
    }

    pub fn score(&self) -> Option<f64> {
        self.cvss.as_ref().and_then(|c| c.score)
    }
}

/// What the vulnerability check found.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub lookups: Vec<Lookup>,
    pub statements: Vec<Statement>,
    /// Components looked up, by name.
    pub checked: Vec<String>,
    /// Components not looked up, with why.
    pub not_checked: Vec<(String, String)>,
    pub warnings: Vec<String>,
    pub online: bool,
    /// Linux images: Yocto or Buildroot, whose records about patches count too (0.7.0).
    pub system: Option<String>,
    /// Tips for the person running the scan: printed, never written (0.7.1).
    pub hints: Vec<String>,
}

impl Report {
    pub fn count(&self, status: &str) -> usize {
        self.statements.iter().filter(|s| s.status == status).count()
    }
}

// --- hints ------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
struct Hint {
    ids: Vec<String>,
    #[serde(default)]
    files: Vec<String>,
    #[serde(default)]
    anywhere: bool,
    /// Only FreeRTOS ports that use the MPU are affected (0.6.1).
    #[serde(default)]
    mpu: bool,
    /// FreeRTOSConfig.h settings it also needs (0.6.1).
    #[serde(default)]
    config: Vec<ConfigNeed>,
    #[serde(rename = "where")]
    place: String,
}

#[derive(Clone, Debug, Deserialize)]
struct ConfigNeed {
    #[serde(rename = "macro")]
    name: String,
    value: String,
    /// FreeRTOS's value when FreeRTOSConfig.h leaves it out.
    default: Option<String>,
}

static HINTS: LazyLock<Vec<Hint>> = LazyLock::new(|| {
    let data: Value = serde_json::from_str(include_str!("../data/vex-hints.json")).expect("bundled hints are JSON");
    serde_json::from_value(data["hints"].clone()).expect("bundled hints are well-formed")
});

fn file_matches(name: &str, patterns: &[String]) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    patterns.iter().any(|p| if p.contains('/') { util::fnmatchcase(name, p) } else { util::fnmatchcase(base, p) })
}

fn listing(names: &[String]) -> String {
    let mut shown = names.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if names.len() > 3 {
        shown += &format!(" and {} more", names.len() - 3);
    }
    shown
}

// --- FreeRTOS ports and the MPU (0.6.1) -------------------------------------

/// The FreeRTOS ports and code that use the MPU: the ARMv7-M MPU ports (and
/// other *_MPU ports) and the MPU wrappers, built only for them.
const MPU_FILES: [&str; 3] = ["*_MPU/*", "*mpu_wrappers*", "*/Common/mpu_*"];
/// ARMv8-M ports: they use the MPU when configENABLE_MPU is 1.
const ARMV8M_PORTS: [&str; 6] = ["*ARM_CM23*/*", "*ARM_CM33*/*", "*ARM_CM35P*/*", "*ARM_CM55*/*", "*ARM_CM85*/*", "*ARMv8M*/*"];

/// A record whose description says only ports with the MPU are affected,
/// for FreeRTOS records the hints do not list.
static MPU_ONLY: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"(?i)\bMPU[- ]enabled ports?\b|\bMPU ports?\b|\bports? with (the )?(memory protect(ed|ion) unit|MPU)\b|configENABLE_MPU").unwrap()
});
static MPU_ANY: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"(?i)\ball ports\b|\bany port\b|\bnon[- ]MPU\b|\bwithout (the |an )?MPU\b|\bwhether or not\b").unwrap());

/// FreeRTOSConfig.h's #defines: name -> value, None when it defines a name
/// with different values (in #if branches), which is then not known.
#[derive(Clone, Debug, Default)]
pub struct RtosConfig {
    pub file: String,
    pub values: BTreeMap<String, Option<String>>,
}

impl RtosConfig {
    pub fn parse(file: &str, text: &str) -> Self {
        static DEFINE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^\s*#\s*define\s+(\w+)\s+(.+?)\s*$").unwrap());
        static BLOCK: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?s)/\*.*?\*/").unwrap());
        let text = BLOCK.replace_all(text, " ");
        let mut values: BTreeMap<String, Option<String>> = BTreeMap::new();
        for line in text.lines() {
            let line = line.split("//").next().unwrap_or("");
            let Some(m) = DEFINE.captures(line) else { continue };
            let mut v = m[2].trim().to_string();
            while v.starts_with('(') && v.ends_with(')') {
                v = v[1..v.len() - 1].trim().to_string();
            }
            if v.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                v = v.trim_end_matches(['u', 'U', 'l', 'L']).to_string();
            }
            match values.get(&m[1]) {
                Some(Some(old)) if *old != v => {
                    values.insert(m[1].to_string(), None);
                }
                Some(_) => {}
                None => {
                    values.insert(m[1].to_string(), Some(v));
                }
            }
        }
        RtosConfig { file: file.into(), values }
    }

    /// Some(value) when set once; Some(None) when set to different values;
    /// None when not set.
    fn get(&self, name: &str) -> Option<Option<&str>> {
        self.values.get(name).map(|v| v.as_deref())
    }
}

/// The build's FreeRTOSConfig.h: one included by linked code if any, else
/// the first found.
fn rtos_config(inventory: &Inventory) -> Option<RtosConfig> {
    let mut found: Vec<&crate::scan::File> =
        inventory.components.iter().flat_map(|c| c.files.values()).filter(|f| f.name.rsplit('/').next() == Some("FreeRTOSConfig.h")).collect();
    found.sort_by_key(|f| f.linked != Some(true));
    let f = found.first()?;
    let text = util::read_text(&f.path).ok()?;
    Some(RtosConfig::parse(&f.name, &text))
}

/// Whether the firmware uses a FreeRTOS port with the MPU, and why.
#[derive(Clone, Debug, PartialEq)]
pub enum Mpu {
    Used(String),
    NotUsed(String),
    Unknown(String),
}

/// From the FreeRTOS component's port files in the linker map, and
/// FreeRTOSConfig.h.
pub fn mpu_state(comp: &Component, config: Option<&RtosConfig>) -> Mpu {
    let set = |name: &str| config.and_then(|c| c.get(name));
    let mpu_files: Vec<&crate::scan::File> = comp.files.values().filter(|f| f.kind == "source" && file_matches(&f.name, &pats(&MPU_FILES))).collect();
    let linked_mpu: Vec<String> = mpu_files.iter().filter(|f| f.linked == Some(true)).map(|f| f.name.clone()).collect();
    if !linked_mpu.is_empty() {
        return Mpu::Used(format!("MPU code is linked into the image: {}", listing(&linked_mpu)));
    }
    let file = config.map(|c| c.file.clone()).unwrap_or_default();
    if set("portUSING_MPU_WRAPPERS") == Some(Some("1")) {
        return Mpu::Used(format!("{file} sets portUSING_MPU_WRAPPERS to 1"));
    }
    let ports: Vec<&crate::scan::File> =
        comp.files.values().filter(|f| f.kind == "source" && f.name.contains("portable/") && !f.name.contains("/MemMang/")).collect();
    if ports.is_empty() {
        return Mpu::Unknown("no FreeRTOS port source is part of this build, so which port the firmware uses is not known".into());
    }
    if ports.iter().any(|f| f.linked.is_none()) {
        return Mpu::Unknown("with no linker map it is not known which FreeRTOS port is in the image".into());
    }
    let linked: Vec<String> = ports.iter().filter(|f| f.linked == Some(true)).map(|f| f.name.clone()).collect();
    if linked.is_empty() {
        return Mpu::Unknown("no FreeRTOS port file is linked into the image, so which port the firmware uses is not known".into());
    }
    let shown = listing(&linked);
    let enable = set("configENABLE_MPU");
    if linked.iter().any(|n| file_matches(n, &pats(&ARMV8M_PORTS))) {
        return match enable {
            Some(Some("1")) => Mpu::Used(format!("the linked port ({shown}) is an ARMv8-M port and {file} sets configENABLE_MPU to 1")),
            Some(Some("0")) => Mpu::NotUsed(format!("the linked port ({shown}) is an ARMv8-M port and {file} sets configENABLE_MPU to 0")),
            _ if config.is_none() => Mpu::Unknown(format!(
                "the linked port ({shown}) is an ARMv8-M port, which uses the MPU when configENABLE_MPU is 1, and no FreeRTOSConfig.h was found"
            )),
            _ => Mpu::Unknown(format!(
                "the linked port ({shown}) is an ARMv8-M port, which uses the MPU when configENABLE_MPU is 1, and {file} does not set it to 0 or 1"
            )),
        };
    }
    if matches!(enable, Some(Some(v)) if v != "0") || enable == Some(None) {
        return Mpu::Unknown(format!(
            "{file} sets configENABLE_MPU, though the linked port ({shown}) has no MPU support; check which port the firmware is meant to use"
        ));
    }
    let wrappers = if mpu_files.is_empty() { "no MPU wrapper code is built" } else { "the MPU wrapper code is not linked" };
    Mpu::NotUsed(format!("the linked port is {shown}, a port without MPU support, and {wrappers} (linker map)"))
}

fn pats(list: &[&str]) -> Vec<String> {
    list.iter().map(|p| p.to_string()).collect()
}

/// What a match is based on.
struct Found<'a> {
    version_known: bool,
    /// The versions the record covers, in words.
    range: Option<&'a str>,
    /// The record gives the range as a date.
    dated: bool,
}

/// Status for a vulnerability that only ports using the MPU have.
/// `place` None: the record's description is what says so.
fn evaluate_mpu(inventory: &Inventory, comp: &Component, place: Option<&str>, needs: &[ConfigNeed]) -> (String, Option<String>, String) {
    let config = rtos_config(inventory);
    let only = match place {
        Some(p) => format!("only FreeRTOS ports that use the MPU are affected (the vulnerable code is in {p})"),
        None => "the record's description says only FreeRTOS ports that use the MPU are affected".to_string(),
    };
    match mpu_state(comp, config.as_ref()) {
        Mpu::NotUsed(why) => ("not_affected".into(), Some("vulnerable_code_not_present".into()), format!("{only}; {why}")),
        Mpu::Unknown(why) => ("under_investigation".into(), None, format!("{only}; {why}")),
        Mpu::Used(why) => {
            for need in needs {
                let Some(cfg) = &config else { continue };
                let (value, how) = match cfg.get(&need.name) {
                    Some(Some(v)) => (Some(v.to_string()), format!("{} sets it to {v}", cfg.file)),
                    Some(None) => (None, String::new()),
                    None => (need.default.clone(), format!("{} leaves it out, so it is {}", cfg.file, need.default.as_deref().unwrap_or("not set"))),
                };
                if value.as_ref().is_some_and(|v| *v != need.value) {
                    return (
                        "not_affected".into(),
                        Some("vulnerable_code_not_present".into()),
                        format!("{only}, and it also needs {} set to {}; {why}, but {how}", need.name, need.value),
                    );
                }
            }
            ("affected".into(), None, format!("{only}; {why}"))
        }
    }
}

/// Status, justification and why, from the build evidence.
fn evaluate(inventory: &Inventory, comp: &Component, adv: &Advisory, found: &Found) -> (String, Option<String>, String) {
    let range = found.range;
    let ua = |d: String| ("under_investigation".to_string(), None, d);
    if comp.binary_only() {
        return ua(format!(
            "{} is binary-only: its source is not part of the build, so the linker map cannot show whether the vulnerable code is in it; the vendor's advisory decides",
            comp.name
        ));
    }
    if !found.version_known {
        return ua(format!(
            "{} has no known version, so whether this copy has the fix cannot be told automatically; check it by hand{}",
            comp.name,
            range.map(|r| format!(" (affected: {r})")).unwrap_or_default()
        ));
    }
    if found.dated {
        return ua(format!(
            "the record gives the affected versions by date ({}), which cannot be compared with {} {}; check the advisory",
            range.unwrap_or("a date"),
            comp.name,
            comp.version.as_deref().unwrap_or("")
        ));
    }
    let hint = HINTS.iter().find(|h| h.ids.iter().any(|i| *i == adv.id || adv.aliases.contains(i)));
    if let Some(hint) = hint.filter(|h| h.mpu) {
        return evaluate_mpu(inventory, comp, Some(&hint.place), &hint.config);
    }
    if hint.is_none() && comp.key == "freertos-kernel" && adv.description.as_deref().is_some_and(|d| MPU_ONLY.is_match(d) && !MPU_ANY.is_match(d)) {
        return evaluate_mpu(inventory, comp, None, &[]);
    }
    if let Some(hint) = hint.filter(|h| !h.files.is_empty()) {
        let pool: Vec<&Component> = if hint.anywhere { inventory.components.iter().collect() } else { vec![comp] };
        let files: Vec<&crate::scan::File> = pool.iter().flat_map(|c| c.files.values()).filter(|f| file_matches(&f.name, &hint.files)).collect();
        if !files.is_empty() {
            let linked: Vec<String> = files.iter().filter(|f| f.linked == Some(true)).map(|f| f.name.clone()).collect();
            if !linked.is_empty() {
                return ("affected".into(), None, format!("the vulnerable code is in {}; {} is in the image", hint.place, listing(&linked)));
            }
            let names: Vec<String> = files.iter().map(|f| f.name.clone()).collect();
            if files.iter().all(|f| f.linked == Some(false)) {
                return (
                    "not_affected".into(),
                    Some("vulnerable_code_not_present".into()),
                    format!("the vulnerable code is in {}; {} is compiled but not linked into the image (linker map)", hint.place, listing(&names)),
                );
            }
            return ua(format!("the vulnerable code is in {}; with no linker map it is not known whether {} is in the image", hint.place, listing(&names)));
        }
        if pool.iter().any(|c| !c.files.is_empty()) {
            return (
                "not_affected".into(),
                Some("vulnerable_code_not_present".into()),
                format!("the vulnerable code is in {}, which is not part of this build", hint.place),
            );
        }
    }
    if comp.version_from.as_deref() == Some("inferred") {
        return ua(format!("{}'s version was inferred by comparing its files with upstream; confirm it first", comp.name));
    }
    if comp.category == "toolchain" && comp.key == "gcc" {
        return ua(format!(
            "{} {} is in the affected range{}; GCC is the compiler, not code in the image, so this matters only if the flaw changes the code it generates for this target and these build options; check the advisory",
            comp.name,
            comp.version.as_deref().unwrap_or(""),
            range.map(|r| format!(" ({r})")).unwrap_or_default()
        ));
    }
    let sources: Vec<&crate::scan::File> = comp.files.values().filter(|f| f.kind == "source").collect();
    if comp.category != "toolchain" && !sources.is_empty() && sources.iter().all(|f| f.linked == Some(false)) && comp.linked_bytes.unwrap_or(0) == 0 {
        return (
            "not_affected".into(),
            Some("vulnerable_code_not_present".into()),
            format!("{} is compiled but none of it is linked into the image (linker map)", comp.name),
        );
    }
    let mut detail = match &inventory.system {
        Some(system) => format!(
            "{} {} is in the affected range{}; {system} records no patch or status for it",
            comp.name,
            comp.cve_version.as_deref().or(comp.version.as_deref()).unwrap_or(""),
            range.map(|r| format!(" ({r})")).unwrap_or_default()
        ),
        None => format!(
            "{} {} is in the affected range{}; no file-level information narrows it down",
            comp.name,
            comp.version.as_deref().unwrap_or(""),
            range.map(|r| format!(" ({r})")).unwrap_or_default()
        ),
    };
    if let Some(m) = &comp.modified {
        detail += &format!("; it is a modified copy ({} file(s) changed), so check whether the changes touch the vulnerable code", m.files.len());
    }
    ("affected".into(), None, detail)
}

// --- fetching and the cache -------------------------------------------------

/// $XDG_CACHE_HOME/flashwarden/vulnerabilities, or ~/.cache/flashwarden/vulnerabilities.
pub fn cache_dir() -> PathBuf {
    upstream::cache_dir().parent().map(Path::to_path_buf).unwrap_or_default().join("vulnerabilities")
}

static LAST_NVD: Mutex<Option<Instant>> = Mutex::new(None);

fn curl(url: &str, body: Option<&str>, header: Option<String>) -> std::result::Result<String, String> {
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "-f", "-L", "--max-time", "60", "--retry", "2", "-A", &format!("flashwarden/{VERSION} (+{})", crate::HOMEPAGE)]);
    if let Some(b) = body {
        cmd.args(["-H", "Content-Type: application/json", "--data-binary", b]);
    }
    // the API key goes in on standard input, not on the command line
    if header.is_some() {
        cmd.args(["-H", "@-"]);
    }
    cmd.arg(url).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("curl could not run ({e}); install curl, or use --cve-offline with --cve-data"))?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        let _ = stdin.write_all(header.unwrap_or_default().as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() { format!("curl exited with {}", out.status.code().unwrap_or(-1)) } else { err });
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[derive(Clone, Debug)]
struct Cached {
    fetched: i64,
    results: Vec<Value>,
}

fn read_cache(path: &Path) -> Option<Cached> {
    let value: Value = serde_json::from_str(&util::read_text(path).ok()?).ok()?;
    Some(Cached { fetched: value.get("fetched")?.as_i64()?, results: value.get("results")?.as_array()?.clone() })
}

fn write_cache(path: &Path, url: &str, request: &Value, results: &[Value]) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let value = json!({"format": "flashwarden-vulnerability-cache/1", "fetched": util::now_seconds(), "url": url, "request": request, "results": results});
    let _ = std::fs::write(path, util::dumps(&value, 1, false));
}

fn when(seconds: i64) -> String {
    let iso = util::utc_iso(seconds);
    format!("{} {} UTC", &iso[..10], &iso[11..16])
}

/// Answer from the cache or the network: (results, how), or why not.
fn lookup(
    path: &Path,
    options: &Options,
    url: &str,
    request: &Value,
    fetch: impl Fn() -> std::result::Result<Vec<Value>, String>,
) -> (Option<Vec<Value>>, String) {
    let cached = read_cache(path);
    let fresh = cached.as_ref().is_some_and(|c| util::now_seconds() - c.fetched < MAX_AGE_HOURS * 3600);
    if let (Some(c), true) = (&cached, fresh || !options.online) {
        return (Some(c.results.clone()), format!("cache, fetched {}", when(c.fetched)));
    }
    if !options.online {
        return (None, "not in the cache (offline)".into());
    }
    match fetch() {
        Ok(results) => {
            write_cache(path, url, request, &results);
            (Some(results), "online".into())
        }
        Err(e) => match cached {
            Some(c) => (Some(c.results), format!("could not be reached ({e}); used the cache fetched {}", when(c.fetched))),
            None => (None, format!("could not be reached: {e}")),
        },
    }
}

/// All CVEs of a vendor and product. The part of the CPE (a, o, h) is left
/// open; should the NVD refuse that, each part is asked for in turn.
fn nvd_fetch(base: &str, vendor: &str, product: &str) -> std::result::Result<Vec<Value>, String> {
    match nvd_fetch_part(base, "*", vendor, product) {
        Ok(found) => Ok(found),
        // only a refused query (HTTP 4xx) is worth asking another way
        Err(first) if !first.contains("returned error: 4") => Err(first),
        Err(first) => {
            let mut found: Vec<Value> = Vec::new();
            let mut any = false;
            for part in ["a", "o", "h"] {
                if let Ok(more) = nvd_fetch_part(base, part, vendor, product) {
                    any = true;
                    for cve in more {
                        if !found.iter().any(|c| c.get("id") == cve.get("id")) {
                            found.push(cve);
                        }
                    }
                }
            }
            if any {
                Ok(found)
            } else {
                Err(first)
            }
        }
    }
}

fn nvd_fetch_part(base: &str, part: &str, vendor: &str, product: &str) -> std::result::Result<Vec<Value>, String> {
    let key = std::env::var("NVD_API_KEY").ok().filter(|k| !k.trim().is_empty());
    let pause = if key.is_some() { Duration::from_millis(700) } else { Duration::from_secs(6) };
    let mut out = Vec::new();
    let mut start = 0usize;
    loop {
        {
            // the NVD allows 5 requests in 30 seconds without a key, 50 with one
            let mut last = LAST_NVD.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(t) = *last {
                let waited = t.elapsed();
                if waited < pause {
                    std::thread::sleep(pause - waited);
                }
            }
            *last = Some(Instant::now());
        }
        let url = format!("{base}?virtualMatchString=cpe:2.3:{part}:{vendor}:{product}:*:*:*:*:*:*:*:*&resultsPerPage=2000&startIndex={start}");
        let text = curl(&url, None, key.as_ref().map(|k| format!("apiKey: {}", k.trim())))?;
        let page: Value = serde_json::from_str(&text).map_err(|e| format!("not NVD API JSON: {e}"))?;
        let items = page.get("vulnerabilities").and_then(Value::as_array).cloned().ok_or("not an NVD API 2.0 answer")?;
        let total = page.get("totalResults").and_then(Value::as_u64).unwrap_or(0) as usize;
        let count = items.len();
        out.extend(items.into_iter().filter_map(|i| i.get("cve").cloned()));
        start += count;
        if count == 0 || start >= total {
            break;
        }
    }
    Ok(out)
}

fn osv_fetch(base: &str, request: &Value) -> std::result::Result<Vec<Value>, String> {
    let mut out = Vec::new();
    let mut body = request.clone();
    for _ in 0..20 {
        let text = curl(&format!("{}/v1/query", base.trim_end_matches('/')), Some(&body.to_string()), None)?;
        let page: Value = serde_json::from_str(&text).map_err(|e| format!("not OSV API JSON: {e}"))?;
        out.extend(page.get("vulns").and_then(Value::as_array).cloned().unwrap_or_default());
        match page.get("next_page_token").and_then(Value::as_str).filter(|t| !t.is_empty()) {
            Some(token) => body["page_token"] = json!(token),
            None => break,
        }
    }
    Ok(out)
}

/// Read vulnerability data files: NVD API 2.0 JSON or data feeds, OSV records
/// (one, a list, or {"vulns": [...]}), or folders of them.
pub fn read_data(paths: &[PathBuf]) -> Result<Vec<Advisory>> {
    let mut files = Vec::new();
    for p in paths {
        if p.is_dir() {
            let mut found: Vec<PathBuf> = util::walk(p).into_iter().filter(|f| util::suffix(f) == ".json").collect();
            found.sort();
            files.extend(found);
        } else if p.is_file() {
            files.push(p.clone());
        } else {
            return Err(Error::msg(format!("vulnerability data not found: {}", p.display())));
        }
    }
    let mut out = Vec::new();
    for file in files {
        let text = util::read_text(&file).map_err(|e| Error::io(&file, e))?;
        let value: Value = serde_json::from_str(&text).map_err(|e| Error::msg(format!("{}: not JSON: {e}", file.display())))?;
        let name = util::name(&file);
        let before = out.len();
        if let Some(items) = value.get("vulnerabilities").and_then(Value::as_array) {
            out.extend(items.iter().filter_map(|i| i.get("cve")).filter_map(|c| from_nvd(c, &name)));
        } else if let Some(items) = value.get("vulns").and_then(Value::as_array) {
            out.extend(items.iter().filter_map(|v| from_osv(v, &name)));
        } else if let Some(items) = value.as_array() {
            out.extend(items.iter().filter_map(|v| from_osv(v, &name)));
        } else if value.get("id").is_some() && (value.get("affected").is_some() || value.get("modified").is_some()) {
            out.extend(from_osv(&value, &name));
        } else if value.get("cve").is_some() {
            out.extend(from_nvd(&value["cve"], &name));
        }
        if out.len() == before && !(value.get("vulnerabilities").is_some() || value.get("vulns").is_some() || value.is_array()) {
            return Err(Error::msg(format!("{}: neither NVD API 2.0 nor OSV JSON", file.display())));
        }
    }
    Ok(out)
}

// --- the check --------------------------------------------------------------

/// Look up and evaluate the known vulnerabilities of an inventory's components.
pub fn check(inventory: &Inventory, rules: &[Rule], options: &Options) -> Result<Report> {
    let mut report = Report { online: options.online, ..Default::default() };
    let mut data = Vec::new();
    for p in &options.data {
        let read = read_data(std::slice::from_ref(p))?;
        report.lookups.push(Lookup { source: "file".into(), query: util::name(p), how: "file".into(), records: read.len(), ok: true });
        data.extend(read);
    }
    report.system = inventory.system.clone();
    let arch = inventory.target_arch.as_deref();
    let targets: Vec<Target> = inventory.components.iter().enumerate().filter(|(_, c)| c.cve_check().is_some()).flat_map(|(i, c)| targets_of(i, c)).collect();
    let nvd_base = std::env::var("FLASHWARDEN_NVD_URL").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| NVD_URL.into());
    let osv_base = std::env::var("FLASHWARDEN_OSV_URL").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| OSV_URL.into());
    let cache = cache_dir();
    let mut by_target: BTreeMap<usize, Vec<Advisory>> = BTreeMap::new();
    let mut failed: BTreeMap<usize, String> = BTreeMap::new();
    // OSV answers by request: components sharing a package URL (an STM32Cube
    // package's HAL and its CMSIS-RTOS2 wrapper) are looked up once (0.6.1).
    let mut osv_asked: BTreeMap<String, Option<Vec<Value>>> = BTreeMap::new();

    // NVD: one lookup per vendor:product, compared with each version here.
    let mut nvd: BTreeMap<(String, String), Option<Vec<Advisory>>> = BTreeMap::new();
    if options.uses("nvd") {
        for t in &targets {
            let Some(vp) = &t.cpe else { continue };
            if nvd.contains_key(vp) {
                continue;
            }
            let (vendor, product) = vp;
            let safe = |s: &str| s.chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect::<String>();
            let path = cache.join("nvd").join(format!("{}_{}.json", safe(vendor), safe(product)));
            let request = json!({"virtualMatchString": format!("cpe:2.3:*:{vendor}:{product}")});
            let (results, how) = lookup(&path, options, &nvd_base, &request, || nvd_fetch(&nvd_base, vendor, product));
            let advisories = results.map(|r| r.iter().filter_map(|c| from_nvd(c, "NVD")).collect::<Vec<_>>());
            report.lookups.push(Lookup {
                source: "NVD".into(),
                query: format!("{vendor}:{product}"),
                ok: advisories.is_some(),
                records: advisories.as_ref().map_or(0, Vec::len),
                how,
            });
            nvd.insert(vp.clone(), advisories);
        }
    }

    // per component, in order: (name, why) when no lookup of it worked
    let mut skipped: BTreeMap<usize, (String, String)> = BTreeMap::new();
    for (ti, t) in targets.iter().enumerate() {
        let comp = &inventory.components[t.index];
        let mut found: Vec<Advisory> = Vec::new();
        let mut looked = false;
        // NVD and data files by CPE
        if let Some(vp) = &t.cpe {
            let pool: Vec<&Advisory> = nvd.get(vp).and_then(|a| a.as_ref()).into_iter().flatten().chain(data.iter()).collect();
            if nvd.get(vp).is_some_and(|a| a.is_some()) || !data.is_empty() {
                looked = true;
            } else if let Some(None) = nvd.get(vp) {
                failed.insert(ti, "the NVD lookup failed".into());
            }
            for adv in pool {
                if adv.cpe.iter().any(|r| vendor_fits(&vp.0, &r.vendor) && r.product == vp.1 && r.fits(arch)) {
                    found.push(adv.clone());
                }
            }
        }
        // data files by git repository and tag
        if let Some(repo) = &t.repo {
            if !data.is_empty() {
                looked = true;
            }
            for adv in &data {
                if adv.git.iter().any(|g| repo_key(&g.repo) == repo_key(repo)) {
                    found.push(adv.clone());
                }
            }
        }
        // OSV online: by commit, else by repository and tag
        if options.uses("osv") {
            if let Some(repo) = &t.repo {
                let request = if let Some(commit) = &t.commit {
                    Some(json!({"commit": commit}))
                } else {
                    t.tag.as_ref().map(|tag| json!({"package": {"name": repo, "ecosystem": "GIT"}, "version": tag}))
                };
                if let Some(request) = request {
                    let asked = request.to_string();
                    let results = match osv_asked.get(&asked) {
                        Some(earlier) => earlier.clone(),
                        None => {
                            let key = &util::sha256_bytes(asked.as_bytes())[..16];
                            let path = cache.join("osv").join(format!("{key}.json"));
                            let (results, how) = lookup(&path, options, &osv_base, &request, || osv_fetch(&osv_base, &request));
                            let query = match (&t.commit, &t.tag) {
                                (Some(c), _) => format!("{} at commit {}", repo.trim_start_matches("https://"), &c[..12]),
                                (None, Some(tag)) => format!("{} {tag}", repo.trim_start_matches("https://")),
                                _ => repo.clone(),
                            };
                            report.lookups.push(Lookup {
                                source: "OSV".into(),
                                query,
                                ok: results.is_some(),
                                records: results.as_ref().map_or(0, Vec::len),
                                how,
                            });
                            osv_asked.insert(asked, results.clone());
                            results
                        }
                    };
                    match results {
                        Some(r) => {
                            looked = true;
                            failed.remove(&ti);
                            found.extend(r.iter().filter_map(|v| from_osv(v, "OSV")).map(|mut a| {
                                a.matched_by_source = true;
                                a
                            }));
                        }
                        None if !looked => {
                            failed.insert(ti, "the OSV lookup failed".into());
                        }
                        None => {}
                    }
                }
            }
        }
        // crates (0.7.1): data files and OSV, by ecosystem and name
        if let Some((ecosystem, name)) = &t.package {
            if !data.is_empty() {
                looked = true;
                for adv in &data {
                    if adv.packages.iter().any(|p| p.ecosystem.eq_ignore_ascii_case(ecosystem) && p.name == *name) {
                        found.push(adv.clone());
                    }
                }
            }
            if let (true, Some(version)) = (options.uses("osv"), &t.version) {
                let request = json!({"package": {"name": name, "ecosystem": ecosystem}, "version": version});
                let asked = request.to_string();
                let results = match osv_asked.get(&asked) {
                    Some(earlier) => earlier.clone(),
                    None => {
                        let key = &util::sha256_bytes(asked.as_bytes())[..16];
                        let path = cache.join("osv").join(format!("{key}.json"));
                        let (results, how) = lookup(&path, options, &osv_base, &request, || osv_fetch(&osv_base, &request));
                        report.lookups.push(Lookup {
                            source: "OSV".into(),
                            query: format!("{ecosystem} {name} {version}"),
                            ok: results.is_some(),
                            records: results.as_ref().map_or(0, Vec::len),
                            how,
                        });
                        osv_asked.insert(asked, results.clone());
                        results
                    }
                };
                match results {
                    Some(r) => {
                        looked = true;
                        failed.remove(&ti);
                        found.extend(r.iter().filter_map(|v| from_osv(v, "OSV")).map(|mut a| {
                            a.matched_by_source = true;
                            a
                        }));
                    }
                    None if !looked => {
                        failed.insert(ti, "the OSV lookup failed".into());
                    }
                    None => {}
                }
            }
        }
        if t.cpe.is_none() && t.repo.is_none() && t.package.is_none() {
            let why = if comp.category == "toolchain" && ["libgcc", "libstdc++"].contains(&comp.key.as_str()) {
                "part of GCC: its known vulnerabilities are looked up for the compiler, GNU Arm Embedded GCC (gnu:gcc)"
            } else {
                "no CPE or package URL to look it up by"
            };
            skipped.entry(t.index).or_insert((comp.name.clone(), why.into()));
            continue;
        }
        if !looked {
            let why = failed.get(&ti).cloned().unwrap_or_else(|| {
                if t.cpe.is_none() && t.version.is_none() {
                    "no version, and no CPE to find all of its known vulnerabilities by; check it by hand".into()
                } else if t.cpe.is_none() && !options.uses("osv") {
                    "no CPE, and OSV is not asked".into()
                } else if t.cpe.is_none() {
                    "no CPE, and no release tag or upstream commit for OSV".into()
                } else {
                    "not looked up".into()
                }
            });
            skipped.entry(t.index).or_insert((comp.name.clone(), why));
            continue;
        }
        if !report.checked.contains(&comp.name) {
            report.checked.push(comp.name.clone());
        }
        by_target.insert(ti, found);
    }
    let looked_up: BTreeSet<usize> = by_target.keys().map(|&ti| targets[ti].index).collect();
    report.not_checked.extend(skipped.into_iter().filter(|(i, _)| !looked_up.contains(i)).map(|(_, v)| v));

    // Match versions and evaluate.
    let mut seen: BTreeMap<(usize, String), usize> = BTreeMap::new();
    for (ti, t) in targets.iter().enumerate() {
        let Some(found) = by_target.get(&ti) else { continue };
        let comp = &inventory.components[t.index];
        for adv in found {
            let mut range_text: Option<String> = None;
            let mut fixed: Option<String> = None;
            let mut dated = false;
            let package_range = |t: &Target| -> Option<String> {
                let ((eco, name), v) = (t.package.as_ref()?, t.version.as_ref()?);
                adv.packages.iter().filter(|p| p.ecosystem.eq_ignore_ascii_case(eco) && p.name == *name).find_map(|p| p.covers(v))
            };
            let matched = if adv.matched_by_source {
                range_text = package_range(t);
                true
            } else {
                let mut hit = false;
                if let Some(vp) = &t.cpe {
                    let ranges: Vec<&CpeRange> = adv.cpe.iter().filter(|r| vendor_fits(&vp.0, &r.vendor) && r.product == vp.1 && r.fits(arch)).collect();
                    // a range that compares wins over one given as a date
                    for r in ranges.iter().filter(|r| !r.dated()) {
                        let covers = match &t.version {
                            Some(v) => r.covers(v),
                            None => true,
                        };
                        if covers {
                            hit = true;
                            range_text = Some(r.describe());
                            fixed = r.end_excluding.clone();
                            break;
                        }
                    }
                    if !hit {
                        if let Some(r) = ranges.iter().find(|r| r.dated()) {
                            hit = true;
                            dated = true;
                            range_text = Some(r.describe());
                        }
                    }
                }
                if !hit {
                    if let Some(r) = package_range(t) {
                        hit = true;
                        range_text = Some(r);
                    }
                }
                if !hit {
                    if let Some(repo) = &t.repo {
                        for g in adv.git.iter().filter(|g| repo_key(&g.repo) == repo_key(repo)) {
                            let covers = match (&t.tag, &t.version) {
                                (Some(tag), _) => g.versions.iter().any(|v| v.eq_ignore_ascii_case(tag)),
                                (None, Some(v)) => g.versions.iter().any(|x| compare_versions(x, v) == std::cmp::Ordering::Equal),
                                (None, None) => true,
                            };
                            if covers {
                                hit = true;
                                break;
                            }
                        }
                    }
                }
                hit
            };
            if !matched {
                continue;
            }
            if let Some(&at) = seen.get(&(t.index, adv.id.clone())) {
                // the same vulnerability from another source: merge
                let s = &mut report.statements[at];
                if !s.sources.contains(&adv.source) {
                    s.sources.push(adv.source.clone());
                }
                for a in &adv.aliases {
                    if !s.aliases.contains(a) && *a != s.id {
                        s.aliases.push(a.clone());
                    }
                }
                if s.cvss.as_ref().and_then(|c| c.score).is_none() && adv.cvss.as_ref().and_then(|c| c.score).is_some() {
                    s.cvss = adv.cvss.clone();
                }
                if s.fixed_in.is_none() {
                    s.fixed_in = fixed;
                }
                if s.range.is_none() {
                    s.range = range_text;
                }
                for r in &adv.references {
                    if !s.references.contains(r) {
                        s.references.push(r.clone());
                    }
                }
                continue;
            }
            let found = Found { version_known: t.version.is_some(), range: range_text.as_deref(), dated };
            let (status, justification, detail) = evaluate(inventory, comp, adv, &found);
            seen.insert((t.index, adv.id.clone()), report.statements.len());
            report.statements.push(Statement {
                id: adv.id.clone(),
                aliases: adv.aliases.clone(),
                component: t.index,
                component_name: comp.name.clone(),
                status,
                justification,
                detail,
                by: "flashwarden".into(),
                range: range_text,
                fixed_in: fixed,
                cvss: adv.cvss.clone(),
                description: adv.description.clone(),
                references: adv.references.clone(),
                published: adv.published.clone(),
                modified: adv.modified.clone(),
                cwes: adv.cwes.clone(),
                sources: vec![adv.source.clone()],
            });
        }
    }

    apply_build_statuses(inventory, &looked_up, &mut report);
    apply_kernel_sources(inventory, options, &cache, &mut report)?;
    apply_rules(inventory, rules, &mut report);
    let order = |s: &str| match s {
        "affected" => 0,
        "under_investigation" => 1,
        "fixed" => 2,
        _ => 3,
    };
    report.statements.sort_by(|a, b| {
        (order(&a.status), -(a.score().unwrap_or(-1.0) * 10.0) as i64, &a.id, a.component).cmp(&(
            order(&b.status),
            -(b.score().unwrap_or(-1.0) * 10.0) as i64,
            &b.id,
            b.component,
        ))
    });
    Ok(report)
}

fn cvss_of(score: Option<f64>, vector: Option<&str>) -> Option<Cvss> {
    if score.is_none() && vector.is_none() {
        return None;
    }
    let method = match vector {
        Some(v) if v.starts_with("CVSS:4") => "CVSSv4",
        Some(v) if v.starts_with("CVSS:3.1") => "CVSSv31",
        Some(v) if v.starts_with("CVSS:3") => "CVSSv3",
        Some(_) => "CVSSv2",
        None => "CVSSv31",
    };
    Some(Cvss { method: method.into(), vector: vector.map(String::from), score, severity: None })
}

/// Apply what the build system records (Yocto's patches and CVE_STATUS,
/// Buildroot's IGNORE_CVES) to the statements of each component (0.7.0).
/// A patched or ignored vulnerability the lookups found takes the build's
/// status; one they did not find is stated too when it is a recipe's own
/// decision (a patch, CVE_STATUS, IGNORE_CVES), not a plain version
/// comparison. One Yocto's cve-check reports unpatched is affected when the
/// component could not be looked up here, and to check when the records
/// compared here do not put its version in range.
fn apply_build_statuses(inventory: &Inventory, looked_up: &BTreeSet<usize>, report: &mut Report) {
    for (index, comp) in inventory.components.iter().enumerate() {
        for b in &comp.build_statuses {
            let hits: Vec<usize> = report
                .statements
                .iter()
                .enumerate()
                .filter(|(_, s)| s.component == index && (s.id.eq_ignore_ascii_case(&b.id) || s.aliases.iter().any(|a| a.eq_ignore_ascii_case(&b.id))))
                .map(|(n, _)| n)
                .collect();
            if !hits.is_empty() {
                for n in hits {
                    let s = &mut report.statements[n];
                    if b.status == "affected" {
                        if !s.sources.contains(&b.by) {
                            s.sources.push(b.by.clone());
                        }
                        continue;
                    }
                    s.status = b.status.clone();
                    s.justification = b.justification.clone();
                    s.detail = b.reason.clone();
                    s.by = b.by.clone();
                }
                continue;
            }
            let version = comp.cve_version.as_deref().or(comp.version.as_deref()).unwrap_or("");
            let (status, detail) = match b.status.as_str() {
                "affected" if looked_up.contains(&index) => (
                    "under_investigation",
                    format!("{}; the records compared here do not put {} {version} in its affected range, so check the advisory", b.reason, comp.name),
                ),
                "affected" => ("affected", format!("{}; {} was not looked up here", b.reason, comp.name)),
                _ if b.reason.contains("(fixed-version)") => continue,
                other => (other, b.reason.clone()),
            };
            report.statements.push(Statement {
                id: b.id.clone(),
                component: index,
                component_name: comp.name.clone(),
                status: status.into(),
                justification: if status == "not_affected" { b.justification.clone() } else { None },
                detail,
                by: b.by.clone(),
                cvss: cvss_of(b.score, b.vector.as_deref()),
                description: b.description.clone(),
                sources: vec![b.by.clone()],
                ..Default::default()
            });
        }
    }
}

/// Whether a component is the Linux kernel.
fn is_kernel(comp: &Component) -> bool {
    comp.cpe.iter().chain(comp.more_cpes.iter()).any(|c| cpe_parts(c).is_some_and(|(_, p, _)| p == "linux_kernel"))
}

/// One kernel CVE record from CVE.org.
fn cve_org_fetch(base: &str, id: &str) -> std::result::Result<Vec<Value>, String> {
    let text = curl(&format!("{}/{id}", base.trim_end_matches('/')), None, None)?;
    let record: Value = serde_json::from_str(&text).map_err(|e| format!("not a CVE record: {e}"))?;
    Ok(vec![record])
}

/// The kernel's compiled sources (0.7.1): a kernel CVE whose files, as the
/// kernel CNA lists them, are none of the files the kernel was compiled from
/// is not_affected; one whose files are compiled says which. Only statements
/// the evidence or the build left affected or to check are changed.
fn apply_kernel_sources(inventory: &Inventory, options: &Options, cache: &Path, report: &mut Report) -> Result<()> {
    let kernels: BTreeSet<usize> = inventory.components.iter().enumerate().filter(|(_, c)| is_kernel(c)).map(|(i, _)| i).collect();
    let open = |s: &Statement| kernels.contains(&s.component) && ["affected", "under_investigation"].contains(&s.status.as_str()) && valid_id(&s.id);
    let wanted: HashSet<String> = report.statements.iter().filter(|s| open(s)).map(|s| s.id.clone()).collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let Some(compiled) = &inventory.kernel_sources else {
        report.hints.push(format!(
            "{} kernel vulnerabilit(ies) are matched by version only: with a list of the files the kernel was compiled from, those in code it does not compile become not_affected",
            wanted.len()
        ));
        return Ok(());
    };
    let files: BTreeMap<String, Vec<String>> = match &options.kernel_vulns {
        Some(dir) => {
            let read = crate::kernel::read_vulns(&util::resolve(dir), &wanted)?;
            report.lookups.push(Lookup {
                source: "kernel CNA".into(),
                query: format!("{} kernel CVE(s)", wanted.len()),
                how: format!("file ({})", util::shown(dir)),
                records: read.len(),
                ok: true,
            });
            read
        }
        None => {
            let base = std::env::var("FLASHWARDEN_CVE_ORG_URL").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| CVE_ORG_URL.into());
            let mut records: HashMap<String, Value> = HashMap::new();
            let (mut online, mut cached, mut missing) = (0, 0, 0);
            let mut sorted: Vec<&String> = wanted.iter().collect();
            sorted.sort();
            for id in sorted {
                let path = cache.join("kernel-cna").join(format!("{id}.json"));
                let request = json!({"cve": id});
                let (results, how) = lookup(&path, options, &base, &request, || cve_org_fetch(&base, id));
                match results.and_then(|r| r.into_iter().next()) {
                    Some(r) => {
                        if how == "online" {
                            online += 1;
                        } else {
                            cached += 1;
                        }
                        records.insert(id.clone(), r);
                    }
                    None => missing += 1,
                }
            }
            let how = match (online, cached, missing) {
                (_, _, 0) if online == 0 => "cache".to_string(),
                (_, _, 0) => format!("online ({online}), cache ({cached})"),
                _ => format!("online ({online}), cache ({cached}), not found or not reachable ({missing})"),
            };
            report.lookups.push(Lookup {
                source: "CVE.org".into(),
                query: format!("{} kernel CVE(s)", wanted.len()),
                how,
                records: records.len(),
                ok: missing == 0,
            });
            if wanted.len() > 50 {
                report.hints.push(format!(
                    "{} kernel CVE records were read one by one from CVE.org; with --kernel-vulns DIR (a clone of https://git.kernel.org/pub/scm/linux/security/vulns.git) they are read from your disk",
                    wanted.len()
                ));
            }
            crate::kernel::from_records(&records)
        }
    };
    let mut no_files = 0;
    for s in report.statements.iter_mut().filter(|s| open(s)) {
        let Some(listed) = files.get(&s.id) else {
            no_files += 1;
            continue;
        };
        match crate::kernel::verdict(listed, compiled) {
            Some((false, why)) => {
                s.status = "not_affected".into();
                s.justification = Some("vulnerable_code_not_present".into());
                s.detail = why;
                s.by = "flashwarden".into();
                if !s.sources.iter().any(|x| x == "kernel CNA") {
                    s.sources.push("kernel CNA".into());
                }
            }
            Some((true, why)) => {
                s.detail = format!("{}; {why}", s.detail);
                if !s.sources.iter().any(|x| x == "kernel CNA") {
                    s.sources.push("kernel CNA".into());
                }
            }
            None => no_files += 1,
        }
    }
    if no_files > 0 {
        report.warnings.push(format!(
            "{no_files} kernel vulnerabilit(ies) have no file list from the kernel CNA, so the kernel's compiled sources ({}) could not narrow them down",
            compiled.from
        ));
    }
    Ok(())
}

/// Apply flashwarden.yaml's vex entries.
fn apply_rules(inventory: &Inventory, rules: &[Rule], report: &mut Report) {
    for rule in rules {
        let wanted = |name: &str| rule.component.as_ref().is_none_or(|c| c.eq_ignore_ascii_case(name));
        let mut used = false;
        for s in report
            .statements
            .iter_mut()
            .filter(|s| (s.id.eq_ignore_ascii_case(&rule.id) || s.aliases.iter().any(|a| a.eq_ignore_ascii_case(&rule.id))) && wanted(&s.component_name))
        {
            s.status = rule.status.clone();
            s.justification = rule.justification.clone();
            s.detail = rule.reason.clone();
            s.by = "flashwarden.yaml".into();
            used = true;
        }
        if used {
            continue;
        }
        let Some(name) = &rule.component else {
            report.warnings.push(format!("vex entry {}: matched no vulnerability found in this scan; give 'component' to state it anyway", rule.id));
            continue;
        };
        match inventory.components.iter().position(|c| c.name.eq_ignore_ascii_case(name)) {
            None => report.warnings.push(format!("vex entry {} names component '{name}', which this scan does not have", rule.id)),
            Some(index) => report.statements.push(Statement {
                id: rule.id.clone(),
                component: index,
                component_name: inventory.components[index].name.clone(),
                status: rule.status.clone(),
                justification: rule.justification.clone(),
                detail: rule.reason.clone(),
                by: "flashwarden.yaml".into(),
                sources: vec!["flashwarden.yaml".into()],
                ..Default::default()
            }),
        }
    }
}

// --- outputs ----------------------------------------------------------------

fn advisory_url(id: &str) -> Option<String> {
    if id.starts_with("CVE-") {
        Some(format!("https://nvd.nist.gov/vuln/detail/{id}"))
    } else if id.starts_with("GHSA-") {
        Some(format!("https://github.com/advisories/{id}"))
    } else if !id.is_empty() && !id.contains(' ') {
        Some(format!("https://osv.dev/vulnerability/{id}"))
    } else {
        None
    }
}

fn source_of(id: &str) -> Value {
    let name = if id.starts_with("CVE-") {
        "NVD"
    } else if id.starts_with("GHSA-") {
        "GitHub"
    } else {
        "OSV"
    };
    let mut v = json!({"name": name});
    if let Some(url) = advisory_url(id) {
        v["url"] = json!(url);
    }
    v
}

fn iso_time(text: &Option<String>) -> Option<String> {
    let t = text.as_ref()?;
    // NVD writes 2021-04-22T21:15:08.597 (no zone): UTC
    let base = t.split('.').next().unwrap_or(t).trim_end_matches('Z');
    (base.len() == 19 && base.as_bytes().get(10) == Some(&b'T')).then(|| format!("{base}Z"))
}

fn recommendation(s: &Statement) -> Option<String> {
    s.fixed_in.as_ref().map(|f| format!("Update {} to {f} or later", s.component_name))
}

/// The VEX statements as a CycloneDX 1.6 document. It lists the components
/// with the bom-refs of firmware.cdx.json, so its affects refs resolve in it
/// and in Dependency-Track's project made from that BOM.
pub fn vex_cyclonedx(report: &Report, inventory: &Inventory, build: &Build) -> Value {
    let refs = cyclonedx::refs(inventory);
    let serial = cyclonedx::serial(inventory, build);
    let vex_serial = format!("urn:uuid:{}", uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, format!("vex|{serial}").as_bytes()));
    let used: BTreeSet<usize> = report.statements.iter().map(|s| s.component).collect();
    let components: Vec<Value> = used
        .iter()
        .map(|&i| {
            let c = &inventory.components[i];
            let mut v = json!({"type": "library", "bom-ref": refs[i], "name": c.name});
            if let Some(ver) = &c.version {
                v["version"] = json!(ver);
            }
            if let Some(cpe) = &c.cpe {
                v["cpe"] = json!(cpe);
            }
            if let Some(purl) = &c.purl {
                v["purl"] = json!(purl);
            }
            v
        })
        .collect();
    let mut vulns = Vec::new();
    for (n, s) in report.statements.iter().enumerate() {
        let mut v = Map::new();
        v.insert("bom-ref".into(), json!(format!("vuln-{}", n + 1)));
        v.insert("id".into(), json!(s.id));
        v.insert("source".into(), source_of(&s.id));
        if !s.aliases.is_empty() {
            v.insert("references".into(), Value::Array(s.aliases.iter().map(|a| json!({"id": a, "source": source_of(a)})).collect()));
        }
        if let Some(c) = &s.cvss {
            let mut r = json!({"source": {"name": s.sources.first().cloned().unwrap_or_default()}, "severity": c.severity(), "method": c.method});
            if let Some(score) = c.score {
                r["score"] = json!(score);
            }
            if let Some(vector) = &c.vector {
                r["vector"] = json!(vector);
            }
            v.insert("ratings".into(), json!([r]));
        }
        if !s.cwes.is_empty() {
            v.insert("cwes".into(), json!(s.cwes));
        }
        if let Some(d) = &s.description {
            v.insert("description".into(), json!(d));
        }
        if let Some(r) = recommendation(s) {
            v.insert("recommendation".into(), json!(r));
        }
        let advisories: Vec<Value> = unique(s.references.iter().filter(|u| u.starts_with("http")).cloned()).into_iter().map(|u| json!({"url": u})).collect();
        if !advisories.is_empty() {
            v.insert("advisories".into(), Value::Array(advisories));
        }
        if let Some(p) = iso_time(&s.published) {
            v.insert("published".into(), json!(p));
        }
        if let Some(m) = iso_time(&s.modified) {
            v.insert("updated".into(), json!(m));
        }
        let mut analysis = json!({"state": cdx_state(&s.status), "detail": format!("{} (by {})", s.detail, s.by)});
        if let Some(j) = &s.justification {
            analysis["justification"] = json!(cdx_justification(j));
        }
        if s.status == "affected" && s.fixed_in.is_some() {
            analysis["response"] = json!(["update"]);
        }
        v.insert("analysis".into(), analysis);
        let mut affect = json!({"ref": refs[s.component]});
        if let Some(ver) = &inventory.components[s.component].version {
            let status = match s.status.as_str() {
                "affected" => "affected",
                "not_affected" | "fixed" => "unaffected",
                _ => "unknown",
            };
            affect["versions"] = json!([{"version": ver, "status": status}]);
        }
        v.insert("affects".into(), json!([affect]));
        vulns.push(Value::Object(v));
    }
    let mut metadata = json!({"timestamp": cyclonedx::created(), "tools": {"components": [cyclonedx::tool()]},
                              "component": cyclonedx::firmware(inventory, build)});
    metadata["properties"] = json!([{"name": "flashwarden:sbom", "value": serial}]);
    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": cyclonedx::SPEC_VERSION,
        "serialNumber": vex_serial,
        "version": 1,
        "metadata": metadata,
        "components": components,
        "vulnerabilities": vulns,
    })
}

/// The VEX statements as an OpenVEX 0.2.0 document.
pub fn openvex(report: &Report, inventory: &Inventory, build: &Build) -> Value {
    let serial = cyclonedx::serial(inventory, build);
    let doc_id = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, format!("openvex|{serial}").as_bytes());
    let author = Some(inventory.supplier.clone()).filter(|s| !s.is_empty() && s != "NOASSERTION").unwrap_or_else(|| "Flashwarden".into());
    let refs = cyclonedx::refs(inventory);
    let mut statements = Vec::new();
    for s in &report.statements {
        let comp = &inventory.components[s.component];
        let mut sub = Map::new();
        let id = comp.purl.clone().unwrap_or_else(|| cyclonedx::bom_link(&serial, &refs[s.component]));
        sub.insert("@id".into(), json!(id));
        let mut identifiers = Map::new();
        if let Some(p) = &comp.purl {
            identifiers.insert("purl".into(), json!(p));
        }
        if let Some(c) = &comp.cpe {
            identifiers.insert("cpe23".into(), json!(c));
        }
        if !identifiers.is_empty() {
            sub.insert("identifiers".into(), Value::Object(identifiers));
        }
        let mut vuln = json!({"name": s.id});
        if let Some(url) = advisory_url(&s.id) {
            vuln["@id"] = json!(url);
        }
        if let Some(d) = &s.description {
            vuln["description"] = json!(d);
        }
        if !s.aliases.is_empty() {
            vuln["aliases"] = json!(s.aliases);
        }
        let mut st = json!({
            "vulnerability": vuln,
            "products": [{"@id": cyclonedx::bom_link(&serial, "firmware"), "subcomponents": [Value::Object(sub)]}],
            "status": s.status,
            "status_notes": format!("{} (by {})", s.detail, s.by),
        });
        match s.status.as_str() {
            "not_affected" => {
                // Yocto and Buildroot can say a vulnerability does not apply
                // without a reason VEX has a justification for (disputed,
                // upstream-wontfix): the impact statement says why (0.7.0).
                match (&s.justification, s.by.as_str()) {
                    (Some(j), _) => st["justification"] = json!(j),
                    (None, "Yocto" | "Buildroot") => {}
                    (None, _) => st["justification"] = json!("vulnerable_code_not_present"),
                }
                st["impact_statement"] = json!(s.detail);
            }
            "affected" => {
                st["action_statement"] = json!(recommendation(s).unwrap_or_else(|| format!("Check the advisory and update or patch {}", s.component_name)));
            }
            _ => {}
        }
        statements.push(st);
    }
    json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": format!("https://openvex.dev/docs/flashwarden/{doc_id}"),
        "author": author,
        "timestamp": cyclonedx::created(),
        "version": 1,
        "tooling": format!("flashwarden {VERSION}"),
        "statements": statements,
    })
}

fn shown_status(s: &str) -> &str {
    match s {
        "not_affected" => "not affected",
        "under_investigation" => "to check",
        other => other,
    }
}

/// The "Known vulnerabilities" section of summary.md.
pub fn summary_lines(report: &Report) -> Vec<String> {
    let mut lines = vec![String::new(), "## Known vulnerabilities".into(), String::new()];
    let counts = format!(
        "{} affected, {} to check, {} not affected, {} fixed",
        report.count("affected"),
        report.count("under_investigation"),
        report.count("not_affected"),
        report.count("fixed")
    );
    let from = match &report.system {
        Some(system) => format!("the records' version ranges, from what {system} records about patches and vulnerabilities that do not apply, or from flashwarden.yaml's vex entries"),
        None => "the build evidence (the linker map) or from flashwarden.yaml's vex entries".into(),
    };
    lines.push(format!(
        "{} component(s) looked up{}: {}. Status comes from {from}; firmware.vex.cdx.json and firmware.openvex.json hold the same statements as VEX.",
        report.checked.len(),
        if report.online { "" } else { " offline" },
        counts
    ));
    if !report.lookups.is_empty() {
        lines.push(String::new());
        for l in &report.lookups {
            lines.push(format!("- {} {}: {}{}", l.source, l.query, l.how, if l.ok { format!(", {} record(s)", l.records) } else { String::new() }));
        }
    }
    if !report.statements.is_empty() {
        lines.extend([
            String::new(),
            "| Vulnerability | Component | Severity | Status | Why | Fixed in |".into(),
            "| --- | --- | --- | --- | --- | --- |".into(),
        ]);
        for s in &report.statements {
            let severity = match s.score() {
                Some(score) => format!("{} {score:.1}", s.severity()),
                None => s.severity(),
            };
            let by = if s.by == "flashwarden" { String::new() } else { format!(" ({})", s.by) };
            lines.push(format!(
                "| {} | {} | {severity} | {}{by} | {} | {} |",
                s.id,
                s.component_name,
                shown_status(&s.status),
                s.detail.replace('|', "/"),
                s.fixed_in.as_deref().unwrap_or("")
            ));
        }
    }
    if !report.not_checked.is_empty() {
        lines.extend([String::new(), "Not looked up, so not known to be free of vulnerabilities:".into(), String::new()]);
        lines.extend(report.not_checked.iter().map(|(n, why)| format!("- {n}: {why}")));
    }
    for w in &report.warnings {
        lines.push(format!("- Warning: {w}"));
    }
    lines
}

/// The vulnerability check as data, for scan.json.
pub fn record(report: &Report) -> Value {
    json!({
        "online": report.online,
        "counts": {"affected": report.count("affected"), "under_investigation": report.count("under_investigation"),
                   "not_affected": report.count("not_affected"), "fixed": report.count("fixed")},
        "lookups": report.lookups.iter().map(|l| json!({"source": l.source, "query": l.query, "how": l.how, "records": l.records, "ok": l.ok})).collect::<Vec<_>>(),
        "statements": report.statements.iter().map(|s| json!({
            "id": s.id, "aliases": s.aliases, "component": s.component_name, "status": s.status,
            "justification": s.justification, "detail": s.detail, "by": s.by, "severity": s.severity(),
            "score": s.score(), "range": s.range, "fixed_in": s.fixed_in, "sources": s.sources,
        })).collect::<Vec<_>>(),
        "checked": report.checked,
        "not_checked": report.not_checked.iter().map(|(n, w)| json!({"component": n, "reason": w})).collect::<Vec<_>>(),
        "warnings": report.warnings,
    })
}

/// Rule IDs that look like vulnerability IDs: CVE-, GHSA-, or another
/// database's ID with no spaces.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && !id.contains(char::is_whitespace) && id.len() <= 80
}

/// Names of components with statements, for tests and the check.
pub fn components_with(report: &Report, status: &str) -> HashSet<String> {
    report.statements.iter().filter(|s| s.status == status).map(|s| s.component_name.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_like_releases() {
        use std::cmp::Ordering::*;
        assert_eq!(compare_versions("10.0.1", "10.4.3"), Less);
        assert_eq!(compare_versions("V10.0.1", "10.0.1"), Equal);
        assert_eq!(compare_versions("10.4", "10.4.0"), Equal);
        assert_eq!(compare_versions("10.4.3rc1", "10.4.3"), Less);
        assert_eq!(compare_versions("2.3.10", "2.3.9"), Greater);
    }

    #[test]
    fn cpe_ranges() {
        let r = CpeRange { vendor: "amazon".into(), product: "freertos".into(), end_excluding: Some("10.4.3".into()), ..Default::default() };
        assert!(r.covers("10.0.1") && !r.covers("10.4.3") && r.describe() == "before 10.4.3");
        let r = CpeRange { start_including: Some("10.2.0".into()), end_including: Some("10.4.5".into()), ..Default::default() };
        assert!(!r.covers("10.0.1") && r.covers("10.4.5") && r.covers("10.2.0"));
        assert_eq!(cpe_parts("cpe:2.3:o:amazon:freertos:10.0.1:*:*:*:*:*:*:*"), Some(("amazon".into(), "freertos".into(), Some("10.0.1".into()))));
    }

    #[test]
    fn cvss3_base_scores() {
        assert_eq!(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(cvss3_score("CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(8.1));
        assert_eq!(cvss3_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), Some(7.8));
        assert_eq!(cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), Some(10.0));
    }

    #[test]
    fn justifications_map_both_ways() {
        assert_eq!(normalise_justification("code_not_present"), Some("vulnerable_code_not_present"));
        assert_eq!(normalise_justification("inline_mitigations_already_exist"), Some("inline_mitigations_already_exist"));
        assert_eq!(normalise_justification("because"), None);
        assert_eq!(cdx_justification("vulnerable_code_not_in_execute_path"), "code_not_reachable");
    }

    #[test]
    fn hints_load() {
        assert!(HINTS.iter().any(|h| h.ids.contains(&"CVE-2021-31572".to_string())));
        assert!(file_matches("portable/GCC/ARM_CM4_MPU/port.c", &["*_MPU/*".to_string()]));
        assert!(file_matches("portable/MemMang/heap_4.c", &["heap_4.c".to_string()]));
        assert!(!file_matches("portable/GCC/ARM_CM4F/port.c", &["*_MPU/*".to_string()]));
        let h = HINTS.iter().find(|h| h.ids.contains(&"CVE-2026-77237".to_string())).unwrap();
        assert!(h.mpu && h.config[0].name == "configUSE_QUEUE_SETS" && h.config[0].default.as_deref() == Some("0"));
        assert!(HINTS.iter().filter(|h| h.mpu).count() >= 4);
    }

    #[test]
    fn target_hw_and_dated_ranges() {
        let cpe = "cpe:2.3:a:gnu:gcc:*:*:*:*:*:*:arm64:*";
        assert_eq!(cpe_target_hw(cpe).as_deref(), Some("arm64"));
        assert_eq!(cpe_target_hw("cpe:2.3:a:gnu:gcc:*:*:*:*:*:*:*:*"), None);
        let r = CpeRange { target_hw: Some("arm64".into()), end_excluding: Some("2023-09-12".into()), ..Default::default() };
        assert!(!r.fits_target() && r.dated());
        assert!(CpeRange { target_hw: Some("arm".into()), ..Default::default() }.fits_target());
        assert!(CpeRange::default().fits_target() && !CpeRange { end_excluding: Some("10.4.3".into()), ..Default::default() }.dated());
    }

    #[test]
    fn references_are_listed_once() {
        let cve = json!({"id": "CVE-2021-31571", "references": [{"url": "https://x.example/a", "source": "cve@mitre.org"}, {"url": "https://x.example/a", "source": "af854a3a"}, {"url": "https://x.example/b"}]});
        assert_eq!(from_nvd(&cve, "NVD").unwrap().references, vec!["https://x.example/a", "https://x.example/b"]);
    }

    #[test]
    fn freertos_config_values() {
        let c = RtosConfig::parse(
            "Core/Inc/FreeRTOSConfig.h",
            "/* #define configENABLE_MPU 1 */\n#define configUSE_QUEUE_SETS ( 1U ) // on\n#define configTOTAL_HEAP_SIZE ((size_t)15360)\n#if A\n#define configTICK 1\n#else\n#define configTICK 2\n#endif\n",
        );
        assert_eq!(c.get("configUSE_QUEUE_SETS"), Some(Some("1")));
        assert_eq!(c.get("configENABLE_MPU"), None);
        assert_eq!(c.get("configTICK"), Some(None));
        assert_eq!(c.get("configTOTAL_HEAP_SIZE"), Some(Some("(size_t)15360")));
    }

    fn rtos(files: &[(&str, Option<bool>)]) -> Component {
        let mut c = Component::new("freertos-kernel", "FreeRTOS-Kernel", "third-party");
        for (name, linked) in files {
            c.files.insert(
                PathBuf::from(name),
                crate::scan::File {
                    path: PathBuf::from(name),
                    name: name.to_string(),
                    sha256: String::new(),
                    license: None,
                    kind: "source".into(),
                    classification: String::new(),
                    linked: *linked,
                    copyrights: vec![],
                    bytes: None,
                    refers_to_license_file: false,
                    template: None,
                },
            );
        }
        c
    }

    #[test]
    fn mpu_from_the_linked_port() {
        let cfg = |text: &str| RtosConfig::parse("FreeRTOSConfig.h", text);
        let cm4f = rtos(&[("tasks.c", Some(true)), ("portable/GCC/ARM_CM4F/port.c", Some(true)), ("portable/Common/mpu_wrappers.c", Some(false))]);
        assert!(matches!(mpu_state(&cm4f, None), Mpu::NotUsed(w) if w.contains("ARM_CM4F/port.c") && w.contains("MPU wrapper code is not linked")));
        assert!(matches!(mpu_state(&cm4f, Some(&cfg("#define configENABLE_MPU 1\n"))), Mpu::Unknown(_)));
        assert!(matches!(mpu_state(&cm4f, Some(&cfg("#define portUSING_MPU_WRAPPERS 1\n"))), Mpu::Used(_)));
        let mpu = rtos(&[("portable/GCC/ARM_CM4_MPU/port.c", Some(true))]);
        assert!(matches!(mpu_state(&mpu, None), Mpu::Used(w) if w.contains("ARM_CM4_MPU")));
        let v8 = rtos(&[("portable/GCC/ARM_CM33_NTZ/non_secure/port.c", Some(true))]);
        assert!(matches!(mpu_state(&v8, Some(&cfg("#define configENABLE_MPU 0\n"))), Mpu::NotUsed(_)));
        assert!(matches!(mpu_state(&v8, Some(&cfg("#define configENABLE_MPU 1\n"))), Mpu::Used(_)));
        assert!(matches!(mpu_state(&v8, None), Mpu::Unknown(_)));
        assert!(matches!(mpu_state(&rtos(&[("portable/GCC/ARM_CM4F/port.c", None)]), None), Mpu::Unknown(w) if w.contains("no linker map")));
        assert!(matches!(mpu_state(&rtos(&[("tasks.c", Some(true))]), None), Mpu::Unknown(_)));
    }

    #[test]
    fn mpu_only_descriptions() {
        let yes = |d: &str| MPU_ONLY.is_match(d) && !MPU_ANY.is_match(d);
        assert!(yes("might allow an unprivileged task on MPU-enabled ports to execute code in privileged kernel context"));
        assert!(yes("These issues affect ARMv7-M MPU ports, and ARMv8-M ports with Memory Protected Unit (MPU) support enabled"));
        assert!(!yes("The kernel in Amazon Web Services FreeRTOS before 10.4.3 has an integer overflow in queue.c"));
        assert!(!yes("affects all ports, MPU ports included"));
    }

    #[test]
    fn known_cpes_for_gcc_and_newlib() {
        let mut gcc = Component::new("gcc", "GNU Arm Embedded GCC", "toolchain");
        gcc.version = Some("14.3.1".into());
        crate::scan::toolchain_cpe(&mut gcc);
        assert_eq!(gcc.cpe.as_deref(), Some("cpe:2.3:a:gnu:gcc:14.3.1:*:*:*:*:*:*:*"));
        let mut libc = Component::new("newlib-c_nano", "newlib libc_nano (nano)", "toolchain");
        libc.version = Some("4.5.0".into());
        crate::scan::toolchain_cpe(&mut libc);
        assert_eq!(libc.cpe.as_deref(), Some("cpe:2.3:a:newlib_project:newlib:4.5.0:*:*:*:*:*:*:*"));
        for key in ["libgcc", "newlib-nosys"] {
            let mut c = Component::new(key, key, "toolchain");
            c.version = Some("1".into());
            crate::scan::toolchain_cpe(&mut c);
            assert_eq!(c.cpe, None, "{key}");
        }
        let mut unversioned = Component::new("gcc", "GNU Arm Embedded GCC", "toolchain");
        crate::scan::toolchain_cpe(&mut unversioned);
        assert_eq!(unversioned.cpe, None);
    }
}
