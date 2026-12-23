// SPDX-License-Identifier: Apache-2.0
//! Write an inventory as a CycloneDX 1.6 JSON BOM (0.6.0), beside the SPDX
//! document, for tools that read CycloneDX, such as Dependency-Track; and
//! check CycloneDX files against the bundled official 1.6 schema.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use serde_json::{json, Map, Value};

use crate::build::Build;
use crate::scan::{Component, Inventory};
use crate::{spdx3, util, HOMEPAGE, VERSION};

pub const SPEC_VERSION: &str = "1.6";

/// The official CycloneDX 1.6 JSON schema and the two it refers to, as
/// published in https://github.com/CycloneDX/specification (schema/).
pub const SCHEMA: &str = include_str!("../data/cyclonedx/bom-1.6.schema.json");
const SPDX_SCHEMA: &str = include_str!("../data/cyclonedx/spdx.schema.json");
const JSF_SCHEMA: &str = include_str!("../data/cyclonedx/jsf-0.82.schema.json");

/// Hands the schema the two files it refers to, from the bundled copies.
struct Bundled;

impl jsonschema::Retrieve for Bundled {
    fn retrieve(&self, uri: &jsonschema::Uri<String>) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        let text = match uri.as_str().rsplit('/').next().unwrap_or("") {
            "spdx.schema.json" => SPDX_SCHEMA,
            "jsf-0.82.schema.json" => JSF_SCHEMA,
            other => return Err(format!("not bundled: {other}").into()),
        };
        Ok(serde_json::from_str(text)?)
    }
}

static VALIDATOR: LazyLock<jsonschema::Validator> = LazyLock::new(|| {
    let schema: Value = serde_json::from_str(SCHEMA).expect("bundled schema is JSON");
    jsonschema::options().with_draft(jsonschema::Draft::Draft7).with_retriever(Bundled).build(&schema).expect("bundled schema compiles")
});

/// Problems of a CycloneDX 1.6 document: the schema, and references
/// (dependencies, affects) to bom-refs that are not in it. Empty: it passed.
pub fn check_value(document: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    let version = document.get("specVersion").and_then(Value::as_str).unwrap_or("");
    if version != SPEC_VERSION {
        problems.push(format!("specVersion is '{version}'; only CycloneDX {SPEC_VERSION} is checked"));
        return problems;
    }
    problems.extend(VALIDATOR.iter_errors(document).map(|e| format!("{e} at {}", e.instance_path())));
    let mut known: HashSet<String> = HashSet::new();
    collect_refs(document, &mut known);
    let mut missing: BTreeSet<String> = BTreeSet::new();
    for dep in document.get("dependencies").and_then(Value::as_array).into_iter().flatten() {
        let refs = dep.get("ref").into_iter().chain(dep.get("dependsOn").and_then(Value::as_array).into_iter().flatten());
        for r in refs.filter_map(Value::as_str) {
            if !known.contains(r) {
                missing.insert(r.to_string());
            }
        }
    }
    for vuln in document.get("vulnerabilities").and_then(Value::as_array).into_iter().flatten() {
        for affect in vuln.get("affects").and_then(Value::as_array).into_iter().flatten() {
            if let Some(r) = affect.get("ref").and_then(Value::as_str) {
                if !r.starts_with("urn:cdx:") && !known.contains(r) {
                    missing.insert(r.to_string());
                }
            }
        }
    }
    problems.extend(missing.into_iter().map(|r| format!("dangling reference: {r}")));
    problems
}

fn collect_refs(value: &Value, known: &mut HashSet<String>) {
    match value {
        Value::Object(map) => {
            if let Some(r) = map.get("bom-ref").and_then(Value::as_str) {
                known.insert(r.to_string());
            }
            for v in map.values() {
                collect_refs(v, known);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| collect_refs(v, known)),
        _ => {}
    }
}

/// bom-ref of each component, by its place in the inventory: pkg-KEY,
/// made unique. The firmware itself is "firmware".
pub fn refs(inventory: &Inventory) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::from(["firmware".to_string()]);
    let mut out = Vec::new();
    for comp in &inventory.components {
        let base = format!("pkg-{}", crate::scan::slug(&comp.key));
        let mut unique = base.clone();
        let mut n = 1;
        while seen.contains(&unique) {
            n += 1;
            unique = format!("{base}-{n}");
        }
        seen.insert(unique.clone());
        out.push(unique);
    }
    out
}

/// The BOM's serial number, urn:uuid:..., the same for the same build.
pub fn serial(inventory: &Inventory, build: &Build) -> String {
    let outputs = spdx3::outputs(inventory, build);
    let seed = format!("cyclonedx|{}", spdx3::seed(inventory, &outputs, false));
    format!("urn:uuid:{}", uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, seed.as_bytes()))
}

/// A BOM-Link to one element of the BOM with this serial number.
pub fn bom_link(serial: &str, bom_ref: &str) -> String {
    let encoded: String =
        bom_ref.chars().map(|c| if c.is_ascii_alphanumeric() || "-._~".contains(c) { c.to_string() } else { format!("%{:02X}", c as u32) }).collect();
    format!("urn:cdx:{}/1#{encoded}", serial.trim_start_matches("urn:uuid:"))
}

/// When the document was made: SOURCE_DATE_EPOCH if set, else now.
pub fn created() -> String {
    let seconds = std::env::var("SOURCE_DATE_EPOCH").ok().and_then(|e| e.trim().parse::<i64>().ok()).unwrap_or_else(util::now_seconds);
    util::utc_iso(seconds)
}

fn hashes(sha256: Option<&str>, sha512: Option<&str>) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some(s) = sha256.filter(|s| !s.is_empty()) {
        out.push(json!({"alg": "SHA-256", "content": s.to_lowercase()}));
    }
    if let Some(s) = sha512.filter(|s| !s.is_empty()) {
        out.push(json!({"alg": "SHA-512", "content": s.to_lowercase()}));
    }
    out
}

fn known_name(name: Option<&str>) -> Option<&str> {
    name.filter(|n| !n.is_empty() && *n != "NOASSERTION")
}

fn property(name: &str, value: impl Into<String>) -> Value {
    json!({"name": format!("flashwarden:{name}"), "value": value.into()})
}

/// The tool that wrote the document.
pub fn tool() -> Value {
    json!({"type": "application", "name": "flashwarden", "version": VERSION,
           "externalReferences": [{"type": "website", "url": HOMEPAGE}]})
}

/// The firmware itself: metadata.component.
pub fn firmware(inventory: &Inventory, build: &Build) -> Value {
    let outputs = spdx3::outputs(inventory, build);
    let elf = outputs.iter().find(|(p, _, _)| util::suffix(p) == ".elf");
    let mut c = Map::new();
    c.insert("type".into(), json!(if inventory.system.is_some() { "operating-system" } else { "firmware" }));
    c.insert("bom-ref".into(), json!("firmware"));
    if let Some(s) = known_name(Some(&inventory.supplier)) {
        c.insert("supplier".into(), json!({"name": s}));
    }
    c.insert("name".into(), json!(inventory.product));
    if let Some(v) = inventory.version.as_ref().filter(|v| !v.is_empty()) {
        c.insert("version".into(), json!(v));
    }
    if let Some((_, a, b)) = elf {
        c.insert("hashes".into(), Value::Array(hashes(Some(a), Some(b))));
    }
    let mut props = Vec::new();
    if let Some(v) = &inventory.variant {
        props.push(property("variant", v.clone()));
    }
    if let Some(id) = &inventory.build_id {
        props.push(property("build_id", id.clone()));
        props.push(property("build_id_from", inventory.build_id_from.clone().unwrap_or_default()));
    }
    props.push(property("build_type", format!("{HOMEPAGE}/build/{}", build.build_type)));
    if !build.config.is_empty() {
        props.push(property("configuration", build.config.clone()));
    }
    c.insert("properties".into(), Value::Array(props));
    Value::Object(c)
}

/// CycloneDX licence choices of a component: an SPDX expression when there
/// is one, else the free-text note (several licences, no one expression).
fn licenses(comp: &Component) -> Vec<Value> {
    if let Some(l) = comp.concluded_license.as_ref().filter(|l| !l.is_empty() && *l != "NOASSERTION") {
        return vec![json!({"expression": l, "acknowledgement": "concluded"})];
    }
    if let Some(l) = comp.declared_license().filter(|l| l != "NOASSERTION") {
        return vec![json!({"expression": l, "acknowledgement": "declared"})];
    }
    if let Some(l) = comp.default_license.as_ref().filter(|l| !l.is_empty()) {
        return vec![json!({"expression": l, "acknowledgement": "concluded"})];
    }
    if let Some(note) = comp.license_note.as_ref().filter(|n| !n.is_empty()) {
        return vec![json!({"license": {"name": note}})];
    }
    Vec::new()
}

fn kind(comp: &Component) -> &'static str {
    match comp.purpose.as_deref() {
        Some("operating-system") => return "operating-system",
        Some("firmware") => return "firmware",
        Some("application") => return "application",
        _ => {}
    }
    match comp.category.as_str() {
        "first-party" => "application",
        "toolchain" if comp.key == "gcc" => "application",
        "opaque" if comp.shipped.as_deref() == Some("separately") => "firmware",
        _ => "library",
    }
}

/// One component, as `components` lists it.
pub fn component(comp: &Component, bom_ref: &str) -> Value {
    let mut c = Map::new();
    c.insert("type".into(), json!(kind(comp)));
    c.insert("bom-ref".into(), json!(bom_ref));
    if let Some(s) = known_name(comp.supplier.as_deref()) {
        c.insert("supplier".into(), json!({"name": s}));
    }
    c.insert("name".into(), json!(comp.name));
    if let Some(v) = comp.version.as_ref().filter(|v| !v.is_empty()) {
        c.insert("version".into(), json!(v));
    }
    let scope = if comp.category == "toolchain" && comp.key == "gcc" { "excluded" } else { "required" };
    c.insert("scope".into(), json!(scope));
    let h = hashes(comp.sha256.as_deref(), comp.sha512.as_deref());
    if !h.is_empty() {
        c.insert("hashes".into(), Value::Array(h));
    }
    let l = licenses(comp);
    if !l.is_empty() {
        c.insert("licenses".into(), Value::Array(l));
    }
    if comp.category != "first-party" {
        let holders = comp.holders();
        if !holders.is_empty() {
            let mut text = holders.iter().take(12).map(|h| format!("Copyright {h}")).collect::<Vec<_>>().join("; ");
            if holders.len() > 12 {
                text += &format!("; and {} more holders", holders.len() - 12);
            }
            c.insert("copyright".into(), json!(text));
        }
    }
    if let Some(cpe) = comp.cpe.as_ref().filter(|c| !c.is_empty()) {
        c.insert("cpe".into(), json!(cpe));
    }
    if let Some(purl) = comp.purl.as_ref().filter(|p| !p.is_empty()) {
        c.insert("purl".into(), json!(purl));
    }
    let mut pedigree = Map::new();
    if let Some(upstream) = &comp.upstream {
        pedigree.insert("ancestors".into(), json!([{"type": "library", "name": upstream}]));
    }
    if let Some(m) = &comp.modified {
        pedigree.insert("notes".into(), json!(format!("modified copy: {}", m.describe())));
    }
    if !pedigree.is_empty() {
        c.insert("pedigree".into(), Value::Object(pedigree));
    }
    if let Some(d) = comp.download.as_ref().filter(|d| d.starts_with("https://") || d.starts_with("http://")) {
        c.insert("externalReferences".into(), json!([{"type": "distribution", "url": d}]));
    }
    let mut props =
        vec![property("category", comp.category.clone()), property("evidence", comp.evidence_level()), property("identity_from", comp.identity_from.clone())];
    if let Some(vf) = &comp.version_from {
        props.push(property("version_from", format!("{vf}{}", comp.version_detail.as_ref().map(|d| format!(" ({d})")).unwrap_or_default())));
    }
    if comp.version.is_none() {
        props.push(property("version", "unknown"));
    }
    props.push(property("license_from", comp.license_from()));
    if let Some(check) = comp.cve_check() {
        props.push(property("cve_check", check));
        if check == "by hand" {
            props.push(property("cve_hint", comp.cve_hint()));
        }
    }
    if let Some(b) = comp.linked_bytes {
        props.push(property("linked_bytes", b.to_string()));
    }
    if comp.packages.is_empty() {
        props.push(property("files", comp.files.len().to_string()));
    } else {
        // a Linux image's component: its packages in the image (0.7.0)
        let names: Vec<String> = comp.packages.iter().map(|p| p.name.clone()).collect();
        props.push(property("packages", names.join(" ")));
    }
    if let Some(layer) = &comp.layer {
        props.push(property("layer", layer.clone()));
    }
    for more in &comp.more_cpes {
        props.push(property("cpe", more.clone()));
    }
    if comp.binary_only() {
        props.push(property("binary_only", "true"));
        props.push(property("declared_by", comp.declared_by()));
        if let Some(a) = &comp.archive {
            props.push(property("archive", a.clone()));
        }
    }
    if let Some(s) = &comp.shipped {
        props.push(property("shipped", s.clone()));
    }
    if let Some(o) = comp.origin() {
        props.push(property("origin", o));
    }
    if let Some(commit) = comp.commit.as_ref().or(comp.upstream_commit.as_ref()) {
        props.push(property("commit", commit.clone()));
    }
    if let Some(end) = &comp.support_end {
        props.push(property("support_end", end.clone()));
    }
    if let Some(m) = &comp.supplier_sbom {
        props.push(property("supplier_sbom", format!("{} {}", m.name, m.version.clone().unwrap_or_default()).trim().to_string()));
    }
    c.insert("properties".into(), Value::Array(props));
    Value::Object(c)
}

/// The BOM. With the same build it is the same document, apart from its
/// timestamp (SOURCE_DATE_EPOCH fixes that too).
pub fn document(inventory: &Inventory, build: &Build) -> Value {
    let refs = refs(inventory);
    let mut metadata = Map::new();
    metadata.insert("timestamp".into(), json!(created()));
    metadata.insert("lifecycles".into(), json!([{"phase": "build"}]));
    metadata.insert("tools".into(), json!({"components": [tool()]}));
    metadata.insert("component".into(), firmware(inventory, build));
    if let Some(s) = known_name(Some(&inventory.supplier)) {
        let mut supplier = json!({"name": s});
        if let Some(contact) = inventory.contact.as_ref().filter(|c| !c.is_empty()) {
            if contact.contains('@') && !contact.contains("//") {
                supplier["contact"] = json!([{"email": contact}]);
            } else if contact.starts_with("https://") || contact.starts_with("http://") {
                supplier["url"] = json!([contact]);
            }
        }
        metadata.insert("supplier".into(), supplier);
    }
    if let Some(l) = inventory.license.as_ref().filter(|l| !l.is_empty()) {
        metadata.insert("licenses".into(), json!([{"expression": l, "acknowledgement": "declared"}]));
    }
    let mut props = Vec::new();
    if let Some(sha) = &inventory.firmware_sha256 {
        props.push(property("elf_sha256", sha.clone()));
    }
    if !inventory.incomplete.is_empty() {
        props.push(property("scan_incomplete", format!("{} gap(s) in the build evidence", inventory.incomplete.len())));
    }
    for used in &inventory.supplier_sboms {
        props.push(property("supplier_sbom_read", format!("{} ({}, SHA-256 {})", used.package, used.file_name, used.sha256)));
    }
    for row in &inventory.out_of_scope {
        props.push(property("out_of_scope", format!("{}{}", row.folder, row.reason.as_ref().map(|r| format!(" ({r})")).unwrap_or_default())));
    }
    if !props.is_empty() {
        metadata.insert("properties".into(), Value::Array(props));
    }

    let components: Vec<Value> = inventory.components.iter().zip(&refs).map(|(c, r)| component(c, r)).collect();
    let by_key: HashMap<String, &String> = inventory.components.iter().enumerate().map(|(i, c)| (format!("{}#{i}", c.key), &refs[i])).collect();
    let mut top: Vec<String> =
        inventory.components.iter().zip(&refs).filter(|(c, _)| !(c.category == "toolchain" && c.key == "gcc")).map(|(_, r)| r.clone()).collect();
    top.sort();
    let mut dependencies = vec![json!({"ref": "firmware", "dependsOn": top})];
    for (key, targets) in &inventory.depends {
        let Some(from) = by_key.get(key) else { continue };
        let mut to: Vec<String> = targets.iter().filter_map(|t| by_key.get(t).map(|r| (*r).clone())).collect();
        to.sort();
        to.dedup();
        if !to.is_empty() {
            dependencies.push(json!({"ref": from, "dependsOn": to}));
        }
    }

    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial(inventory, build),
        "version": 1,
        "metadata": Value::Object(metadata),
        "components": components,
        "dependencies": dependencies,
    })
}

pub fn dumps(document: &Value) -> String {
    util::dumps(document, 2, false) + "\n"
}
