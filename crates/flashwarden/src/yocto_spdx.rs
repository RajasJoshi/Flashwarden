// SPDX-License-Identifier: Apache-2.0
//! Yocto's own SPDX 3 documents (0.7.1).
//!
//! Yocto's create-spdx class writes an SPDX 3.0.1 JSON-LD document for each
//! image (`<image>-<machine>.rootfs.spdx.json`, or with sbom-cve-check the
//! enriched `<image>-<machine>.rootfs.sbom-cve-check.spdx.json`) and one for
//! each recipe under `tmp/deploy/spdx/<version>/<machine>/recipes/`. Yocto
//! 6.0 writes SPDX 3 only (its release notes: "Support only SPDX 3 and
//! removed SPDX 2.2 support") and puts its VEX statements in these documents.
//!
//! What is read here, for the packages that license.manifest lists:
//! - CPE names (externalIdentifier of type cpe23) and package URLs,
//! - the supplier and the download location,
//! - VEX statements (security_Vex*VulnAssessmentRelationship), as the
//!   build's own statuses, like those of the cve-check JSON,
//! - Rust crates the recipes download (pkg:cargo package URLs, crate://),
//! - and, for the kernel, the source files compiled
//!   (SPDX_INCLUDE_COMPILED_SOURCES: software_File with primary purpose
//!   source), see `kernel`.
//!
//! license.manifest stays the list of what is installed in the image: the
//! SPDX documents add to its components, they add no components of their own
//! (crates aside). The element layout read here follows SPDX 3.0.1; how Yocto
//! fills it was not checked on a real build, so anything not found is simply
//! not used.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::scan::BuildStatus;
use crate::{util, Error, Result};

/// One package of an SPDX document.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub version: Option<String>,
    pub purls: Vec<String>,
    pub cpes: Vec<String>,
    pub supplier: Option<String>,
    pub download: Option<String>,
}

/// A Rust crate a recipe downloads.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Crate {
    pub name: String,
    pub version: String,
    /// Recipe or package names it belongs to, as far as the relationships tell.
    pub owners: Vec<String>,
}

/// What an SPDX document says.
#[derive(Clone, Debug, Default)]
pub struct Document {
    pub path: PathBuf,
    pub packages: Vec<Package>,
    /// Package id -> VEX statements about it.
    pub vex: HashMap<String, Vec<BuildStatus>>,
    pub crates: Vec<Crate>,
    /// Source files compiled (primary purpose source), path without its first folder.
    pub sources: BTreeSet<String>,
}

impl Document {
    /// Packages that stand for a recipe: named as the recipe, recipe-NAME, or
    /// one of its binary packages.
    pub fn for_recipe(&self, recipe: &str, packages: &[String]) -> Vec<&Package> {
        let wanted = |n: &str| n == recipe || n.strip_prefix("recipe-") == Some(recipe) || packages.iter().any(|p| p == n);
        self.packages.iter().filter(|p| wanted(&p.name)).collect()
    }

    /// VEX statements about these packages: one per vulnerability.
    pub fn vex_for(&self, packages: &[&Package]) -> Vec<BuildStatus> {
        let mut out: Vec<BuildStatus> = Vec::new();
        for p in packages {
            for s in self.vex.get(&p.id).into_iter().flatten() {
                if !out.iter().any(|x| x.id == s.id) {
                    out.push(s.clone());
                }
            }
        }
        out
    }
}

fn text(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty() && *s != "NOASSERTION").map(String::from)
}

fn id_of(v: &Value) -> Option<String> {
    text(v.get("spdxId")).or_else(|| text(v.get("@id")))
}

fn ids(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from).or_else(|| id_of(x))).collect(),
        Some(o @ Value::Object(_)) => id_of(o).into_iter().collect(),
        _ => Vec::new(),
    }
}

fn kind(v: &Value) -> String {
    text(v.get("type")).or_else(|| text(v.get("@type"))).unwrap_or_default()
}

/// (name, version) of a pkg:cargo package URL or a crate:// download.
pub fn crate_of(reference: &str) -> Option<(String, String)> {
    if let Some(rest) = reference.strip_prefix("pkg:cargo/") {
        let rest = rest.split(['?', '#']).next()?;
        let (name, version) = rest.split_once('@')?;
        return Some((name.to_string(), version.to_string())).filter(|(n, v)| !n.is_empty() && !v.is_empty());
    }
    if let Some(rest) = reference.strip_prefix("crate://") {
        // crate://crates.io/NAME/VERSION
        let rest = rest.split([';', '?']).next()?;
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() >= 3 {
            return Some((parts[parts.len() - 2].to_string(), parts[parts.len() - 1].to_string())).filter(|(n, v)| !n.is_empty() && !v.is_empty());
        }
    }
    None
}

/// SPDX 3 VEX justification -> OpenVEX's.
fn justification(spdx: &str) -> Option<String> {
    Some(
        match spdx {
            "componentNotPresent" => "component_not_present",
            "vulnerableCodeNotPresent" => "vulnerable_code_not_present",
            "vulnerableCodeNotInExecutePath" => "vulnerable_code_not_in_execute_path",
            "vulnerableCodeCannotBeControlledByAdversary" => "vulnerable_code_cannot_be_controlled_by_adversary",
            "inlineMitigationsAlreadyExist" => "inline_mitigations_already_exist",
            _ => return None,
        }
        .to_string(),
    )
}

fn vex_status(rel: &Value, vulnerability: &str, label: &str) -> Option<BuildStatus> {
    let k = kind(rel);
    let k = k.trim_start_matches("security_");
    let mut s = BuildStatus { id: vulnerability.to_string(), by: "Yocto".into(), ..Default::default() };
    let note = |key: &str| text(rel.get(key)).map(|t| format!(": {t}")).unwrap_or_default();
    match k {
        "VexFixedVulnAssessmentRelationship" => {
            s.status = "fixed".into();
            s.reason = format!("Yocto's SPDX ({label}) states it fixed{}", note("security_statusNotes"));
        }
        "VexNotAffectedVulnAssessmentRelationship" => {
            s.status = "not_affected".into();
            s.justification = text(rel.get("security_justificationType")).and_then(|j| justification(&j));
            let why = text(rel.get("security_impactStatement")).or_else(|| text(rel.get("security_statusNotes")));
            s.reason = format!("Yocto's SPDX ({label}) states it does not apply{}", why.map(|w| format!(": {w}")).unwrap_or_default());
        }
        "VexAffectedVulnAssessmentRelationship" => {
            s.status = "affected".into();
            s.reason = format!("Yocto's SPDX ({label}) states it unpatched{}", note("security_actionStatement"));
        }
        _ => return None,
    }
    Some(s)
}

/// Read an SPDX 3 JSON-LD document Yocto wrote.
pub fn read(path: &Path) -> Result<Document> {
    let raw = util::read_text(path).map_err(|e| Error::io(path, e))?;
    let value: Value = serde_json::from_str(&raw).map_err(|e| Error::msg(format!("{}: not JSON: {e}", path.display())))?;
    let Some(graph) = value.get("@graph").and_then(Value::as_array) else {
        return Err(Error::msg(format!("{}: not an SPDX 3 JSON-LD document (no @graph); Yocto's SPDX 2.2 output is not read", path.display())));
    };
    let label = util::name(path);
    let mut doc = Document { path: path.to_path_buf(), ..Default::default() };
    let by_id: HashMap<String, &Value> = graph.iter().filter_map(|e| id_of(e).map(|i| (i, e))).collect();
    let name_of = |id: &str| by_id.get(id).and_then(|e| text(e.get("name")));

    // who points at what (any relationship), to find a crate's owner
    let mut pointed_by: HashMap<String, Vec<String>> = HashMap::new();
    for e in graph {
        if text(e.get("from")).is_none() || e.get("to").is_none() {
            continue;
        }
        let from = ids(e.get("from")).into_iter().next().unwrap_or_default();
        for to in ids(e.get("to")) {
            pointed_by.entry(to).or_default().push(from.clone());
        }
    }

    let mut crate_elements: Vec<(String, String, String)> = Vec::new();
    for e in graph {
        let k = kind(e);
        let Some(id) = id_of(e) else { continue };
        let mut purls: Vec<String> = text(e.get("software_packageUrl")).into_iter().collect();
        let mut cpes = Vec::new();
        for x in e.get("externalIdentifier").and_then(Value::as_array).into_iter().flatten() {
            let (Some(t), Some(ident)) = (text(x.get("externalIdentifierType")), text(x.get("identifier"))) else { continue };
            match t.as_str() {
                "cpe23" if ident.starts_with("cpe:2.3:") => cpes.push(ident),
                "packageUrl" if ident.starts_with("pkg:") => purls.push(ident),
                _ => {}
            }
        }
        purls.dedup();
        let download = text(e.get("software_downloadLocation"));
        if k == "software_Package" || k == "software_File" {
            let found = purls.iter().find_map(|p| crate_of(p)).or_else(|| download.as_deref().and_then(crate_of));
            if let Some((n, v)) = found {
                crate_elements.push((id.clone(), n, v));
                continue;
            }
        }
        if k == "software_File" && text(e.get("software_primaryPurpose")).as_deref() == Some("source") {
            if let Some(name) = text(e.get("name")) {
                let rel = name.split_once('/').map(|(_, r)| r.to_string()).unwrap_or(name);
                doc.sources.insert(rel);
            }
            continue;
        }
        if k != "software_Package" {
            continue;
        }
        let Some(name) = text(e.get("name")) else { continue };
        let supplier = ids(e.get("suppliedBy")).first().and_then(|s| name_of(s));
        doc.packages.push(Package { id, name, version: text(e.get("software_packageVersion")), purls, cpes, supplier, download });
    }

    // VEX: from a vulnerability, to the packages it is about
    let mut vulns: HashMap<String, String> = HashMap::new();
    for e in graph.iter().filter(|e| kind(e).ends_with("Vulnerability")) {
        let Some(id) = id_of(e) else { continue };
        let named = e
            .get("externalIdentifier")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|x| text(x.get("externalIdentifierType")).as_deref() == Some("cve"))
            .and_then(|x| text(x.get("identifier")))
            .or_else(|| text(e.get("name")));
        if let Some(n) = named {
            vulns.insert(id, n);
        }
    }
    for rel in graph.iter().filter(|e| kind(e).contains("VulnAssessmentRelationship")) {
        let Some(vulnerability) = ids(rel.get("from")).first().and_then(|f| vulns.get(f).cloned()) else { continue };
        let Some(status) = vex_status(rel, &vulnerability, &label) else { continue };
        for to in ids(rel.get("to")) {
            let list = doc.vex.entry(to).or_default();
            if !list.iter().any(|s| s.id == status.id) {
                list.push(status.clone());
            }
        }
    }

    // crates: their owners are the packages or builds that point at them
    let named: HashSet<&str> = doc.packages.iter().map(|p| p.name.as_str()).collect();
    let mut crates: HashMap<(String, String), BTreeSet<String>> = HashMap::new();
    for (id, n, v) in crate_elements {
        let mut owners = BTreeSet::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut front = vec![id.clone()];
        for _ in 0..3 {
            let mut next = Vec::new();
            for f in &front {
                for from in pointed_by.get(f).into_iter().flatten() {
                    if !seen.insert(from.clone()) {
                        continue;
                    }
                    if let Some(name) = name_of(from) {
                        let bare = name.strip_prefix("recipe-").unwrap_or(&name).split(':').next().unwrap_or("").to_string();
                        if named.contains(name.as_str()) || named.contains(bare.as_str()) || name.starts_with("recipe-") {
                            owners.insert(bare);
                            continue;
                        }
                    }
                    next.push(from.clone());
                }
            }
            front = next;
        }
        crates.entry((n, v)).or_default().extend(owners);
    }
    let mut list: Vec<Crate> = crates.into_iter().map(|((name, version), owners)| Crate { name, version, owners: owners.into_iter().collect() }).collect();
    list.sort();
    doc.crates = list;
    Ok(doc)
}

/// The image's SPDX document in deploy/images: the one sbom-cve-check
/// enriched first, else create-spdx's.
pub fn find_image(deploy: &Path, image: &str, stamped: &str) -> Option<PathBuf> {
    let mut names = Vec::new();
    for base in [stamped.to_string(), format!("{image}.rootfs"), image.to_string()] {
        if base.is_empty() {
            continue;
        }
        names.push(format!("{base}.sbom-cve-check.spdx.json"));
    }
    for base in [stamped.to_string(), format!("{image}.rootfs"), image.to_string()] {
        if base.is_empty() {
            continue;
        }
        names.push(format!("{base}.spdx.json"));
    }
    for machine in util::list_dir(&deploy.join("images")).into_iter().filter(|p| p.is_dir()) {
        for n in &names {
            let p = machine.join(n);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// The kernel recipe's own SPDX document:
/// deploy/spdx/<version>/<machine>/recipes/recipe-<recipe>.spdx.json.
pub fn find_recipe(deploy: &Path, recipe: &str, machine: Option<&str>) -> Option<PathBuf> {
    let file = format!("recipe-{recipe}.spdx.json");
    let mut found = Vec::new();
    for version in util::list_dir(&deploy.join("spdx")).into_iter().filter(|p| p.is_dir()) {
        for arch in util::list_dir(&version).into_iter().filter(|p| p.is_dir()) {
            let p = arch.join("recipes").join(&file);
            if p.is_file() {
                found.push(p);
            }
        }
    }
    // the machine's own folder first (machine names use _ for - there)
    let key = machine.map(|m| m.replace('-', "_"));
    found.sort_by_key(|p| {
        let arch = p.parent().and_then(Path::parent).map(util::name).unwrap_or_default();
        (
            key.as_deref() != Some(arch.as_str()),
            std::cmp::Reverse(util::name(p.parent().and_then(Path::parent).and_then(Path::parent).unwrap_or(Path::new("")))),
        )
    });
    found.into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn crate_names() {
        assert_eq!(crate_of("pkg:cargo/serde@1.0.210"), Some(("serde".into(), "1.0.210".into())));
        assert_eq!(crate_of("crate://crates.io/libc/0.2.158"), Some(("libc".into(), "0.2.158".into())));
        assert_eq!(crate_of("crate://crates.io/libc/0.2.158;name=x"), Some(("libc".into(), "0.2.158".into())));
        assert_eq!(crate_of("pkg:cargo/serde"), None);
        assert_eq!(crate_of("https://example.org/x"), None);
    }

    #[test]
    fn reads_a_graph() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("img.spdx.json");
        let doc = json!({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
            {"type": "Organization", "spdxId": "urn:org", "name": "OpenEmbedded"},
            {"type": "software_Package", "spdxId": "urn:busybox", "name": "busybox", "software_packageVersion": "1.36.1",
             "suppliedBy": "urn:org", "software_downloadLocation": "https://busybox.net/busybox-1.36.1.tar.bz2",
             "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "cpe23", "identifier": "cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*"}]},
            {"type": "software_Package", "spdxId": "urn:rg", "name": "ripgrep", "software_packageUrl": "pkg:yocto/meta/ripgrep@14.1.0"},
            {"type": "software_File", "spdxId": "urn:libc", "name": "libc-0.2.158.crate", "software_downloadLocation": "crate://crates.io/libc/0.2.158"},
            {"type": "software_Package", "spdxId": "urn:memchr", "name": "memchr", "software_packageUrl": "pkg:cargo/memchr@2.7.4"},
            {"type": "build_Build", "spdxId": "urn:build", "name": "recipe-ripgrep:do_fetch"},
            {"type": "Relationship", "spdxId": "urn:r1", "from": "urn:build", "relationshipType": "hasInput", "to": ["urn:libc", "urn:memchr"]},
            {"type": "software_File", "spdxId": "urn:src", "name": "linux-6.6/drivers/net/tun.c", "software_primaryPurpose": "source"},
            {"type": "security_Vulnerability", "spdxId": "urn:v1", "name": "CVE-2022-28391",
             "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": "CVE-2022-28391"}]},
            {"type": "security_VexNotAffectedVulnAssessmentRelationship", "spdxId": "urn:x1", "from": "urn:v1", "relationshipType": "doesNotAffect",
             "to": ["urn:busybox"], "security_justificationType": "vulnerableCodeNotPresent", "security_impactStatement": "applet disabled"},
            {"type": "security_Vulnerability", "spdxId": "urn:v2", "name": "CVE-2023-1"},
            {"type": "security_VexFixedVulnAssessmentRelationship", "spdxId": "urn:x2", "from": "urn:v2", "relationshipType": "fixedIn", "to": ["urn:busybox"]}
        ]});
        std::fs::write(&path, doc.to_string()).unwrap();
        let d = read(&path).unwrap();
        let bb = d.for_recipe("busybox", &[]);
        assert_eq!(bb.len(), 1);
        assert_eq!(bb[0].supplier.as_deref(), Some("OpenEmbedded"));
        assert_eq!(bb[0].cpes, ["cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*"]);
        let vex = d.vex_for(&bb);
        assert_eq!(vex.len(), 2);
        assert_eq!(vex[0].status, "not_affected");
        assert_eq!(vex[0].justification.as_deref(), Some("vulnerable_code_not_present"));
        assert!(vex[0].reason.contains("applet disabled"));
        assert_eq!(vex[1].status, "fixed");
        assert_eq!(d.crates.len(), 2);
        assert_eq!(d.crates[0], Crate { name: "libc".into(), version: "0.2.158".into(), owners: vec!["ripgrep".into()] });
        assert!(d.sources.contains("drivers/net/tun.c"));
        assert!(read(&t.path().join("nope.json")).is_err());
        std::fs::write(&path, "{\"spdxVersion\": \"SPDX-2.2\"}").unwrap();
        assert!(read(&path).unwrap_err().to_string().contains("SPDX 2.2"));
    }
}
