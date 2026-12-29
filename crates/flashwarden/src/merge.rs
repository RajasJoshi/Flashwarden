// SPDX-License-Identifier: Apache-2.0
//! One SBOM for a product with several parts (0.7.2), such as a router whose
//! OpenWrt image runs beside an MCU's firmware: `flashwarden merge` reads the
//! CycloneDX output of each part's scan and writes one CycloneDX 1.6 BOM for
//! the product, with each part as a component holding its own components,
//! and one VEX document of each kind with every part's statements.
//!
//! The parts' SPDX documents are left as they are: each stays the record of
//! its own build.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::{cyclonedx, scan, util, Error, Result, VERSION};

/// The options of `flashwarden merge`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MergeOptions {
    /// Scan output folders (with firmware.cdx.json), or CycloneDX JSON files.
    pub parts: Vec<PathBuf>,
    /// The product's name (default: the parts' names joined with " + ").
    pub product: Option<String>,
    /// The product's version.
    pub version: Option<String>,
    /// The product's supplier (default: the parts' supplier, if they agree).
    pub supplier: Option<String>,
    /// Default: flashwarden-merged
    pub output: Option<PathBuf>,
}

/// What a merge wrote.
#[derive(Clone, Debug, Default)]
pub struct MergeRecord {
    pub output: PathBuf,
    /// (part name, components, affected, under investigation)
    pub parts: Vec<(String, usize, usize, usize)>,
    pub wrote: Vec<PathBuf>,
    pub warnings: Vec<String>,
}

struct Part {
    name: String,
    prefix: String,
    bom: Value,
    serial: Option<String>,
    vex: Option<Value>,
    openvex: Option<Value>,
    from: String,
}

fn read_json(path: &Path) -> Result<Value> {
    let text = util::read_text(path).map_err(|e| Error::io(path, e))?;
    serde_json::from_str(&text).map_err(|e| Error::msg(format!("{}: not JSON: {e}", path.display())))
}

fn read_part(path: &Path) -> Result<(Value, Option<Value>, Option<Value>, String)> {
    let path = util::resolve(path);
    if path.is_dir() {
        let bom = path.join("firmware.cdx.json");
        if !bom.is_file() {
            return Err(Error::msg(format!("{}: no firmware.cdx.json; scan the part with --cyclonedx or --cve first", path.display())));
        }
        let vex = Some(path.join("firmware.vex.cdx.json")).filter(|p| p.is_file()).map(|p| read_json(&p)).transpose()?;
        let openvex = Some(path.join("firmware.openvex.json")).filter(|p| p.is_file()).map(|p| read_json(&p)).transpose()?;
        return Ok((read_json(&bom)?, vex, openvex, util::shown(&bom)));
    }
    if !path.is_file() {
        return Err(Error::msg(format!("not found: {}", path.display())));
    }
    Ok((read_json(&path)?, None, None, util::shown(&path)))
}

/// A bom-ref of a part, in the merged BOM.
fn prefixed(prefix: &str, r: &str) -> String {
    if r == "firmware" {
        prefix.to_string()
    } else {
        format!("{prefix}/{r}")
    }
}

/// Rewrite the bom-refs of components (and their nested components); give
/// one to each that has none. Returns old -> new.
fn rewrite_components(items: &mut [Value], prefix: &str, n: &mut usize, map: &mut HashMap<String, String>) {
    for c in items.iter_mut() {
        let Some(obj) = c.as_object_mut() else { continue };
        let new = match obj.get("bom-ref").and_then(Value::as_str) {
            Some(old) => {
                let new = prefixed(prefix, old);
                map.insert(old.to_string(), new.clone());
                new
            }
            None => {
                *n += 1;
                format!("{prefix}/component-{n}")
            }
        };
        obj.insert("bom-ref".into(), json!(new));
        if let Some(Value::Array(nested)) = obj.get_mut("components") {
            rewrite_components(nested, prefix, n, map);
        }
    }
}

/// A reference in a part's VEX: its own bom-ref, or a BOM-Link to its SBOM.
fn local_ref(r: &str) -> String {
    match r.strip_prefix("urn:cdx:") {
        Some(rest) => rest.split_once('#').map(|(_, f)| percent_decode(f)).unwrap_or_else(|| r.to_string()),
        None => r.to_string(),
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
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

fn name_of(bom: &Value, fallback: &str) -> String {
    let c = &bom["metadata"]["component"];
    match (c.get("name").and_then(Value::as_str), c.get("version").and_then(Value::as_str)) {
        (Some(n), _) => n.to_string(),
        _ => fallback.to_string(),
    }
}

/// Merge the parts' CycloneDX and VEX output into one product's, as `flashwarden merge` does.
pub fn run_merge(options: &MergeOptions) -> Result<MergeRecord> {
    if options.parts.len() < 2 {
        return Err(Error::msg("give two or more parts: scan output folders (with firmware.cdx.json) or CycloneDX files"));
    }
    let output = options.output.clone().unwrap_or_else(|| PathBuf::from("flashwarden-merged"));
    let mut warnings = Vec::new();
    let mut parts: Vec<Part> = Vec::new();
    let mut used: HashSet<String> = HashSet::from(["product".to_string()]);
    for (i, path) in options.parts.iter().enumerate() {
        let (bom, vex, openvex, from) = read_part(path)?;
        if bom.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
            return Err(Error::msg(format!("{from}: not a CycloneDX document")));
        }
        let name = name_of(&bom, &format!("part {}", i + 1));
        let base = {
            let s = scan::slug(&name);
            if s.is_empty() {
                format!("part-{}", i + 1)
            } else {
                s
            }
        };
        let mut prefix = base.clone();
        let mut n = 2;
        while used.contains(&prefix) {
            prefix = format!("{base}-{n}");
            n += 1;
        }
        used.insert(prefix.clone());
        let serial = bom.get("serialNumber").and_then(Value::as_str).map(String::from);
        if vex.is_none() {
            warnings.push(format!("{name}: no VEX documents beside its SBOM (scan it with --cve for its vulnerabilities)"));
        }
        parts.push(Part { name, prefix, bom, serial, vex, openvex, from });
    }
    let product_name =
        options.product.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| parts.iter().map(|p| p.name.clone()).collect::<Vec<_>>().join(" + "));
    let suppliers: Vec<String> = parts.iter().filter_map(|p| p.bom["metadata"]["supplier"]["name"].as_str().map(String::from)).collect();
    let supplier = options.supplier.clone().filter(|s| !s.is_empty()).or_else(|| {
        let first = suppliers.first()?.clone();
        (suppliers.len() == parts.len() && suppliers.iter().all(|s| *s == first)).then_some(first)
    });
    if supplier.is_none() {
        warnings.push("no supplier for the product: the parts name none or different ones; give --supplier".into());
    }
    let seed = format!(
        "merge|{product_name}|{}|{}",
        options.version.clone().unwrap_or_default(),
        parts.iter().map(|p| p.serial.clone().unwrap_or_else(|| p.name.clone())).collect::<Vec<_>>().join("|")
    );
    let serial = format!("urn:uuid:{}", uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, seed.as_bytes()));
    let created = cyclonedx::created();

    let mut product = Map::new();
    product.insert("type".into(), json!("device"));
    product.insert("bom-ref".into(), json!("product"));
    if let Some(s) = &supplier {
        product.insert("supplier".into(), json!({"name": s}));
    }
    product.insert("name".into(), json!(product_name));
    if let Some(v) = options.version.as_ref().filter(|v| !v.is_empty()) {
        product.insert("version".into(), json!(v));
    }
    let mut metadata = Map::new();
    metadata.insert("timestamp".into(), json!(created));
    metadata.insert("lifecycles".into(), json!([{"phase": "build"}]));
    metadata.insert("tools".into(), json!({"components": [cyclonedx::tool()]}));
    metadata.insert("component".into(), Value::Object(product.clone()));
    if let Some(s) = &supplier {
        metadata.insert("supplier".into(), json!({"name": s}));
    }
    let props: Vec<Value> = parts
        .iter()
        .map(|p| json!({"name": "flashwarden:part", "value": format!("{} ({})", p.name, p.serial.clone().unwrap_or_else(|| p.from.clone()))}))
        .collect();
    metadata.insert("properties".into(), Value::Array(props));

    let mut components = Vec::new();
    let mut dependencies = vec![json!({"ref": "product", "dependsOn": parts.iter().map(|p| p.prefix.clone()).collect::<Vec<_>>()})];
    let mut maps: Vec<HashMap<String, String>> = Vec::new();
    let mut counts: Vec<usize> = Vec::new();
    for part in &parts {
        let mut map: HashMap<String, String> = HashMap::new();
        let mut top = part.bom["metadata"]["component"].clone();
        if !top.is_object() {
            top = json!({"type": "firmware", "name": part.name});
        }
        let old_top = top.get("bom-ref").and_then(Value::as_str).unwrap_or("firmware").to_string();
        map.insert(old_top, part.prefix.clone());
        map.insert("firmware".into(), part.prefix.clone());
        top["bom-ref"] = json!(part.prefix);
        let mut inner: Vec<Value> = part.bom.get("components").and_then(Value::as_array).cloned().unwrap_or_default();
        let mut n = 0;
        rewrite_components(&mut inner, &part.prefix, &mut n, &mut map);
        counts.push(inner.len());
        if !inner.is_empty() {
            top["components"] = Value::Array(inner);
        }
        components.push(top);
        for d in part.bom.get("dependencies").and_then(Value::as_array).into_iter().flatten() {
            let Some(r) = d.get("ref").and_then(Value::as_str).and_then(|r| map.get(r)) else { continue };
            let on: Vec<String> =
                d.get("dependsOn").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).filter_map(|o| map.get(o).cloned()).collect();
            dependencies.push(json!({"ref": r, "dependsOn": on}));
        }
        maps.push(map);
    }
    let bom = json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": cyclonedx::SPEC_VERSION,
        "serialNumber": serial,
        "version": 1,
        "metadata": Value::Object(metadata),
        "components": components,
        "dependencies": dependencies,
    });
    std::fs::create_dir_all(&output).map_err(|e| Error::io(&output, e))?;
    let mut wrote = Vec::new();
    let target = output.join("product.cdx.json");
    write(&target, &cyclonedx::dumps(&bom))?;
    wrote.push(target);

    // VEX: every part's statements, pointing into the product's BOM
    let mut tally: Vec<(usize, usize)> = vec![(0, 0); parts.len()];
    let mut vulnerabilities = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        let Some(vex) = &part.vex else { continue };
        for v in vex.get("vulnerabilities").and_then(Value::as_array).into_iter().flatten() {
            let mut v = v.clone();
            if let Some(r) = v.get("bom-ref").and_then(Value::as_str).map(String::from) {
                v["bom-ref"] = json!(format!("{}/{r}", part.prefix));
            }
            if let Some(Value::Array(affects)) = v.get_mut("affects") {
                for a in affects.iter_mut() {
                    if let Some(r) = a.get("ref").and_then(Value::as_str).map(local_ref) {
                        let new = maps[i].get(&r).cloned().unwrap_or_else(|| prefixed(&part.prefix, &r));
                        a["ref"] = json!(cyclonedx::bom_link(&serial, &new));
                    }
                }
            }
            match v["analysis"]["state"].as_str() {
                Some("exploitable") => tally[i].0 += 1,
                Some("in_triage") => tally[i].1 += 1,
                _ => {}
            }
            vulnerabilities.push(v);
        }
    }
    if parts.iter().any(|p| p.vex.is_some()) {
        let vex_seed = format!("merge-vex|{seed}");
        let doc = json!({
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": cyclonedx::SPEC_VERSION,
            "serialNumber": format!("urn:uuid:{}", uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, vex_seed.as_bytes())),
            "version": 1,
            "metadata": {
                "timestamp": created,
                "tools": {"components": [cyclonedx::tool()]},
                "component": Value::Object(product.clone()),
                "properties": [{"name": "flashwarden:sbom", "value": serial}],
            },
            "vulnerabilities": vulnerabilities,
        });
        let target = output.join("product.vex.cdx.json");
        write(&target, &cyclonedx::dumps(&doc))?;
        wrote.push(target);
    }
    let mut statements = Vec::new();
    for part in &parts {
        let Some(ov) = &part.openvex else { continue };
        let from = part.serial.as_deref().map(|s| cyclonedx::bom_link(s, "firmware"));
        let to = cyclonedx::bom_link(&serial, &part.prefix);
        for st in ov.get("statements").and_then(Value::as_array).into_iter().flatten() {
            let mut st = st.clone();
            if let Some(Value::Array(products)) = st.get_mut("products") {
                for p in products.iter_mut() {
                    if p.get("@id").and_then(Value::as_str).is_some_and(|id| Some(id) == from.as_deref() || id.ends_with("#firmware")) {
                        p["@id"] = json!(to);
                    }
                }
            }
            statements.push(st);
        }
    }
    if parts.iter().any(|p| p.openvex.is_some()) {
        let id = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, format!("merge-openvex|{seed}").as_bytes());
        let doc = json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": format!("https://openvex.dev/docs/flashwarden/{id}"),
            "author": supplier.clone().unwrap_or_else(|| "NOASSERTION".into()),
            "timestamp": created,
            "version": 1,
            "tooling": format!("flashwarden {VERSION}"),
            "statements": statements,
        });
        let target = output.join("product.openvex.json");
        write(&target, &(util::dumps(&doc, 2, false) + "\n"))?;
        wrote.push(target);
    }

    let rows: Vec<(String, usize, usize, usize)> = parts.iter().zip(&counts).zip(&tally).map(|((p, c), (a, t))| (p.name.clone(), *c, *a, *t)).collect();
    let mut md = format!("# Product SBOM: {product_name}\n\n");
    md += &format!("{} parts, merged by flashwarden {VERSION}; each part's own SPDX document stays its record.\n\n", parts.len());
    md += "| Part | Components | Affected | Under investigation | Read from |\n| --- | --- | --- | --- | --- |\n";
    for (p, (name, c, a, t)) in parts.iter().zip(&rows) {
        let vex = if p.vex.is_some() { (a.to_string(), t.to_string()) } else { ("not checked".into(), "not checked".into()) };
        md += &format!("| {name} | {c} | {} | {} | {} |\n", vex.0, vex.1, p.from);
    }
    if !warnings.is_empty() {
        md += "\n## Warnings\n\n";
        for w in &warnings {
            md += &format!("- {w}\n");
        }
    }
    let target = output.join("summary.md");
    write(&target, &md)?;
    wrote.push(target);
    Ok(MergeRecord { output, parts: rows, wrote, warnings })
}

fn write(path: &Path, text: &str) -> Result<()> {
    std::fs::write(path, text).map_err(|e| Error::io(path, e))
}
