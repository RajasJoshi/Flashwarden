// SPDX-License-Identifier: Apache-2.0
//! Write an inventory as SPDX 3.0.1 JSON-LD.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Map, Value};

use crate::build::Build;
use crate::scan::{Component, Inventory};
use crate::{util, HOMEPAGE, VERSION};

pub const CONTEXT: &str = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";

/// When the document was made: SOURCE_DATE_EPOCH if set, else now.
fn created() -> String {
    let seconds = std::env::var("SOURCE_DATE_EPOCH").ok().and_then(|e| e.trim().parse::<i64>().ok()).unwrap_or_else(util::now_seconds);
    util::utc_iso(seconds)
}

fn copyright(comp: &Component) -> Option<String> {
    let holders = comp.holders();
    if holders.is_empty() {
        return None;
    }
    let mut text = holders.iter().take(12).map(|h| format!("Copyright {h}")).collect::<Vec<_>>().join("; ");
    if holders.len() > 12 {
        text += &format!("; and {} more holders", holders.len() - 12);
    }
    Some(text)
}

/// software_sourceInfo: free text about where the package came from.
fn source_info(comp: &Component) -> Option<String> {
    let mut parts: Vec<String> = comp.source_info.iter().filter(|s| !s.is_empty()).cloned().collect();
    if let Some(on) = &comp.copied_on {
        parts.push(format!("copied on {on}"));
    }
    if let Some(commit) = &comp.upstream_commit {
        parts.push(format!("upstream commit {commit}"));
    }
    if comp.origin().is_some() && comp.version.is_none() {
        parts.push("no version was recorded for this copy".into());
    }
    if let Some(m) = &comp.modified {
        parts.push(format!("modified copy: {} of {} file(s) differ from {}", m.files.len(), m.compared, m.against));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

fn hashes(sha256: &str, sha512: Option<&str>) -> Value {
    let mut out = vec![json!({"type": "Hash", "algorithm": "sha256", "hashValue": sha256})];
    if let Some(s) = sha512.filter(|s| !s.is_empty()) {
        out.push(json!({"type": "Hash", "algorithm": "sha512", "hashValue": s}));
    }
    Value::Array(out)
}

static SLUG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^A-Za-z0-9.]+").unwrap());

/// Python's test `value not in (None, [], "")`.
fn kept(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Array(a) => !a.is_empty(),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}

fn opt<T: Into<Value>>(value: Option<T>) -> Value {
    value.map(Into::into).unwrap_or(Value::Null)
}

struct Writer {
    namespace: String,
    elements: Vec<Map<String, Value>>,
    ids: HashSet<String>,
    licenses: HashMap<String, String>,
}

impl Writer {
    fn add(&mut self, kind: &str, slug: &str, fields: Vec<(&str, Value)>) -> String {
        let slug = SLUG.replace_all(slug, "-").trim_matches('-').to_string();
        let slug = if slug.is_empty() { "element".to_string() } else { slug };
        let mut unique = slug.clone();
        let mut n = 1;
        while self.ids.contains(&unique) {
            n += 1;
            unique = format!("{slug}-{n}");
        }
        self.ids.insert(unique.clone());
        let id = format!("{}#{unique}", self.namespace);
        let mut element = Map::new();
        element.insert("type".into(), json!(kind));
        element.insert("spdxId".into(), json!(id));
        element.insert("creationInfo".into(), json!("_:ci"));
        for (key, value) in fields {
            if kept(&value) {
                element.insert(key.into(), value);
            }
        }
        self.elements.push(element);
        id
    }

    fn relate(&mut self, source: &str, kind: &str, targets: &[String], completeness: Option<&str>) {
        if targets.is_empty() {
            return;
        }
        let slug = format!("rel-{}", self.ids.len());
        self.add(
            "Relationship",
            &slug,
            vec![("from", json!(source)), ("relationshipType", json!(kind)), ("to", json!(targets)), ("completeness", opt(completeness))],
        );
    }

    fn license(&mut self, source: &str, kind: &str, expression: Option<&str>) {
        let Some(expression) = expression.filter(|e| !e.is_empty()) else { return };
        if !self.licenses.contains_key(expression) {
            let id =
                self.add("simplelicensing_LicenseExpression", &format!("license-{expression}"), vec![("simplelicensing_licenseExpression", json!(expression))]);
            self.licenses.insert(expression.to_string(), id);
        }
        let target = self.licenses[expression].clone();
        self.relate(source, kind, &[target], None);
    }

    fn note(&mut self, subject: &str, text: &str) {
        let slug = format!("note-{}", self.ids.len());
        self.add("Annotation", &slug, vec![("annotationType", json!("other")), ("subject", json!(subject)), ("statement", json!(text))]);
    }
}

fn organisation(writer: &mut Writer, orgs: &mut HashMap<String, String>, name: Option<&str>) -> Option<String> {
    let name = name.filter(|n| !n.is_empty() && *n != "NOASSERTION")?;
    if let Some(id) = orgs.get(name) {
        return Some(id.clone());
    }
    let id = writer.add("Organization", &format!("org-{name}"), vec![("name", json!(name))]);
    orgs.insert(name.to_string(), id.clone());
    Some(id)
}

fn license_source(from: &str) -> String {
    match from {
        "files" => "the component's own files (observed)",
        "LICENSE file" => "the LICENSE file in its folder (observed)",
        "flashwarden.yaml" => "flashwarden.yaml (declared)",
        "library list" => "your library list (declared)",
        "upstream LICENSE file" => "the licence file of the upstream repository at the commit the copy matches (inferred)",
        "supplier SBOM" => "the supplier's own SBOM (declared by the supplier)",
        "Yocto's license.manifest" => "the recipe's LICENSE, as Yocto's license.manifest lists it for the image's packages (declared by the build)",
        "Buildroot's package information" => "the package's LICENSE as Buildroot gives it (declared by the build)",
        "OpenWrt's package information" => "the package's PKG_LICENSE as OpenWrt gives it, in its SBOM or package information (declared by the build)",
        "defaults.yaml" => "your defaults.yaml, for all your code (declared)",
        "--license" => "the --license option (declared)",
        "known package" => "the known licence of this package, not read from its files",
        "not stated" => "nothing found; no licence is stated",
        other => other,
    }
    .to_string()
}

/// The files the build produced and the images you ship, with their SHA-256
/// and SHA-512: (path, sha256, sha512).
pub fn outputs(inventory: &Inventory, build: &Build) -> Vec<(PathBuf, String, String)> {
    let mut listed: Vec<PathBuf> = Vec::new();
    for p in build.outputs.iter().chain(inventory.images.iter()) {
        if !listed.contains(p) {
            listed.push(p.clone());
        }
    }
    listed
        .into_iter()
        .filter(|p| p.is_file())
        .map(|p| {
            let a = util::sha256_file(&p).unwrap_or_default();
            let b = util::sha512_file(&p).unwrap_or_default();
            (p, a, b)
        })
        .collect()
}

/// What the document's UUID is made from: the same build gives the same UUID.
pub fn seed(inventory: &Inventory, outputs: &[(PathBuf, String, String)], include_files: bool) -> String {
    let mut file_hashes: Vec<&String> = inventory.components.iter().flat_map(|c| c.files.values().map(|f| &f.sha256)).collect();
    file_hashes.sort();
    let py = |v: &Option<String>| v.clone().unwrap_or_else(|| "None".into());
    let mut seed_parts: Vec<String> = vec![
        inventory.product.clone(),
        py(&inventory.version),
        if include_files { "True" } else { "False" }.into(),
        py(&inventory.variant),
        py(&inventory.build_id),
    ];
    seed_parts.extend(outputs.iter().map(|o| o.1.clone()));
    seed_parts.extend(file_hashes.into_iter().cloned());
    seed_parts.join("|")
}

pub fn document(inventory: &Inventory, build: &Build, include_files: bool) -> Value {
    let outputs = outputs(inventory, build);
    let seed = seed(inventory, &outputs, include_files);
    let uuid = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, seed.as_bytes());
    let mut writer =
        Writer { namespace: format!("https://spdx.org/spdxdocs/flashwarden-{uuid}"), elements: Vec::new(), ids: HashSet::new(), licenses: HashMap::new() };
    let mut orgs: HashMap<String, String> = HashMap::new();

    let author = match organisation(&mut writer, &mut orgs, Some(&inventory.supplier)) {
        Some(id) => id,
        None => writer.add("SoftwareAgent", "agent-flashwarden", vec![("name", json!("flashwarden user"))]),
    };
    if let Some(contact) = &inventory.contact {
        let kind = if contact.contains('@') && !contact.contains("//") { "email" } else { "urlScheme" };
        if let Some(element) = writer.elements.iter_mut().find(|e| e["spdxId"] == json!(author)) {
            element.insert("externalIdentifier".into(), json!([{"type": "ExternalIdentifier", "externalIdentifierType": kind, "identifier": contact}]));
        }
    }
    let tool = writer.add("Tool", "tool-flashwarden", vec![("name", json!(format!("flashwarden {VERSION}")))]);

    let elf = outputs.iter().find(|(p, _, _)| util::suffix(p) == ".elf").map(|(_, a, b)| (a.clone(), b.clone()));
    let supplied = organisation(&mut writer, &mut orgs, Some(&inventory.supplier));
    let firmware = writer.add(
        "software_Package",
        "firmware",
        vec![
            ("name", json!(inventory.product)),
            ("software_packageVersion", opt(inventory.version.clone())),
            ("suppliedBy", opt(supplied)),
            ("software_primaryPurpose", json!(if inventory.system.is_some() { "operatingSystem" } else { "firmware" })),
            ("verifiedUsing", elf.as_ref().map(|(a, b)| hashes(a, Some(b))).unwrap_or(Value::Null)),
        ],
    );
    let mut images = Vec::new();
    for (p, a, b) in &outputs {
        let name = util::name(p);
        let purpose = if util::suffix(p) == ".elf" { "executable" } else { "firmware" };
        images.push(writer.add(
            "software_File",
            &format!("image-{name}"),
            vec![("name", json!(name)), ("verifiedUsing", hashes(a, Some(b))), ("software_primaryPurpose", json!(purpose))],
        ));
    }
    writer.relate(&firmware, "contains", &images, None);

    let (mut contained, mut linked_libraries, mut prerequisites, mut sources) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut ids_by_key: HashMap<String, String> = HashMap::new();
    let mut compiler: Option<String> = None;
    let incomplete = if inventory.incomplete.is_empty() { None } else { Some("incomplete") };
    for (index, comp) in inventory.components.iter().enumerate() {
        let purpose = match (comp.purpose.as_deref(), comp.category.as_str()) {
            (Some("operating-system"), _) => "operatingSystem",
            (Some("firmware"), _) => "firmware",
            (Some("application"), _) => "application",
            _ => match comp.category.as_str() {
                "first-party" => "application",
                // the compiler program: a build tool, used via usesTool
                "toolchain" if comp.key == "gcc" => "application",
                "opaque" if comp.shipped.as_deref() == Some("separately") => "firmware",
                _ => "library",
            },
        };
        let supplied = organisation(&mut writer, &mut orgs, comp.supplier.as_deref());
        let package = writer.add(
            "software_Package",
            &format!("pkg-{}", comp.key),
            vec![
                ("name", json!(comp.name)),
                ("software_packageVersion", opt(comp.version.clone())),
                ("suppliedBy", opt(supplied)),
                ("software_packageUrl", opt(comp.purl.clone())),
                ("software_primaryPurpose", json!(purpose)),
                ("software_downloadLocation", opt(comp.download.clone())),
                ("software_sourceInfo", opt(source_info(comp))),
                ("validUntilTime", opt(comp.support_end.as_ref().map(|d| format!("{d}T23:59:59Z")))),
                (
                    "externalIdentifier",
                    if comp.cpe.is_none() {
                        Value::Null
                    } else {
                        Value::Array(
                            comp.cpe
                                .iter()
                                .chain(comp.more_cpes.iter())
                                .map(|c| json!({"type": "ExternalIdentifier", "externalIdentifierType": "cpe23", "identifier": c}))
                                .collect(),
                        )
                    },
                ),
                ("verifiedUsing", comp.sha256.as_ref().filter(|s| !s.is_empty()).map(|s| hashes(s, comp.sha512.as_deref())).unwrap_or(Value::Null)),
                ("software_copyrightText", if comp.category != "first-party" { opt(copyright(comp)) } else { Value::Null }),
            ],
        );
        ids_by_key.insert(format!("{}#{index}", comp.key), package.clone());
        for (missing, value) in [("version", &comp.version), ("supplier", &comp.supplier)] {
            if value.as_deref().is_none_or(|v| v.is_empty() || v == "NOASSERTION") {
                writer.note(&package, &format!("{missing}: unknown"));
            }
        }
        writer.note(&package, &format!("category: {}", comp.category));
        writer.note(
            &package,
            &format!(
                "evidence level: {}; name from: {}; version from: {}{}",
                comp.evidence_level(),
                comp.identity_from,
                comp.version_from.as_deref().unwrap_or("unknown"),
                comp.version_detail.as_ref().map(|d| format!(" ({d})")).unwrap_or_default()
            ),
        );
        if let Some(end) = &comp.support_end {
            writer.note(&package, &format!("end of support: {end} (from flashwarden.yaml; also given as validUntilTime)"));
        }
        if let Some(shipped) = &comp.shipped {
            let text = if shipped == "separately" { "separately, flashed on its own (not in this image)" } else { "in this image" };
            writer.note(&package, &format!("shipped: {text}"));
        }
        for text in &comp.notes {
            writer.note(&package, text);
        }
        if let Some(commit) = &comp.commit {
            writer.note(&package, &format!("git commit: {commit}"));
        }
        if let Some(origin) = comp.origin() {
            let from = if comp.identity_from == "library-list" { "your library list" } else { "flashwarden.yaml" };
            writer.note(&package, &format!("origin: {origin} (from {from})"));
        }
        if comp.cve_check() == Some("by hand") {
            writer.note(
                &package,
                &format!("CVE check: by hand. No version is known, so vulnerability databases cannot be matched to it automatically; {}", comp.cve_hint()),
            );
        } else if comp.version_from.as_deref() == Some("inferred") {
            writer.note(&package, "CVE check: automatic, against an inferred version; confirm the version first");
        }
        if comp.binary_only() {
            writer.note(
                &package,
                &format!(
                    "binary only ({}): its source is not part of the build, so a vulnerability check can match only its declared version and identifiers, not what of it is linked; whether a known vulnerability affects this firmware needs the vendor's advisory",
                    comp.declared_by()
                ),
            );
        }
        if let Some(upstream) = &comp.upstream {
            let up = writer.add(
                "software_Package",
                &format!("upstream-{upstream}"),
                vec![("name", json!(upstream)), ("summary", json!("Upstream project the vendor fork descends from"))],
            );
            writer.relate(&package, "descendantOf", &[up], None);
        }
        let declared = comp.declared_license();
        writer.license(&package, "hasDeclaredLicense", Some(declared.as_deref().unwrap_or("NOASSERTION")));
        let concluded = comp.concluded_license.clone().or_else(|| if declared.is_some() { None } else { comp.default_license.clone() });
        writer.license(&package, "hasConcludedLicense", concluded.as_deref());
        writer.note(
            &package,
            &format!("licence from: {}{}", license_source(&comp.license_from()), comp.license_detail.as_ref().map(|d| format!(" ({d})")).unwrap_or_default()),
        );

        if comp.category == "toolchain" && comp.key == "gcc" {
            compiler = Some(package);
            continue;
        }
        if comp.category == "toolchain" || comp.category == "prebuilt" {
            linked_libraries.push(package.clone());
        } else if comp.category == "opaque" && comp.shipped.as_deref() == Some("separately") {
            prerequisites.push(package.clone());
        } else {
            contained.push(package.clone());
        }

        if include_files {
            let mut ids = Vec::new();
            let mut files: Vec<_> = comp.files.values().collect();
            files.sort_by(|a, b| a.name.cmp(&b.name));
            for item in files {
                let file_id = writer.add(
                    "software_File",
                    &format!("file-{}-{}", comp.key, item.name),
                    vec![("name", json!(item.name)), ("software_primaryPurpose", json!("source")), ("verifiedUsing", hashes(&item.sha256, None))],
                );
                let state = match (item.kind.as_str(), item.linked) {
                    ("source", Some(true)) => "; linked into the image",
                    ("source", Some(false)) => "; compiled but not linked",
                    (_, Some(true)) if item.kind != "source" => "; included by code in the image",
                    (_, Some(false)) if item.kind != "source" => "; included only by code that is not linked",
                    _ => "",
                };
                writer.note(&file_id, &format!("{}; class: {}{state}", item.kind, item.classification));
                writer.license(&file_id, "hasDeclaredLicense", item.license.as_deref());
                if item.kind == "source" {
                    sources.push(file_id.clone());
                }
                ids.push(file_id);
            }
            writer.relate(&package, "contains", &ids, incomplete);
        }
    }

    for (key, targets) in &inventory.depends {
        let mut ids: Vec<String> = targets.iter().map(|t| ids_by_key[t].clone()).collect();
        ids.sort();
        writer.relate(&ids_by_key[key].clone(), "dependsOn", &ids, None);
    }

    writer.relate(&firmware, "contains", &contained, incomplete);
    writer.relate(&firmware, "hasStaticLink", &linked_libraries, None);
    writer.relate(&firmware, "hasPrerequisite", &prerequisites, None);

    let mut parameters: Vec<(String, String)> = vec![("configuration".into(), build.config.clone())];
    if include_files {
        parameters.push(("defines".into(), build.settings.defines.join(" ")));
    }
    for key in ["mcu", "board", "cpu", "optimization", "toolchain_version_setting", "build_system", "generator"] {
        if let Some(v) = build.settings.get(key).filter(|v| !v.is_empty()) {
            parameters.push((key.into(), v.to_string()));
        }
    }
    for (k, v) in &build.ioc {
        match parameters.iter_mut().find(|(pk, _)| pk == k) {
            Some(slot) => slot.1 = v.clone(),
            None => parameters.push((k.clone(), v.clone())),
        }
    }
    if let Some(v) = &inventory.variant {
        parameters.push(("variant".into(), v.clone()));
    }
    if let (Some(g), Some("--build-id")) = (&inventory.gnu_build_id, inventory.build_id_from.as_deref()) {
        parameters.push(("gnu_build_id".into(), g.clone()));
    }
    let entries: Vec<Value> = parameters.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| json!({"type": "DictionaryEntry", "key": k, "value": v})).collect();
    let build_element = writer.add(
        "build_Build",
        "build",
        vec![
            ("build_buildType", json!(format!("{HOMEPAGE}/build/{}", build.build_type))),
            ("build_buildId", opt(inventory.build_id.clone())),
            ("build_parameter", Value::Array(entries)),
        ],
    );
    writer.relate(&build_element, "hasInput", &sources, None);
    writer.relate(&build_element, "hasOutput", &images, None);
    writer.relate(&build_element, "usesTool", &compiler.into_iter().collect::<Vec<_>>(), None);
    if let Some(v) = &inventory.variant {
        writer.note(&firmware, &format!("variant: {v}"));
    }
    if let Some(id) = &inventory.build_id {
        writer.note(
            &firmware,
            &format!(
                "build ID: {id} (from {}); ELF SHA-256: {}",
                inventory.build_id_from.as_deref().unwrap_or("None"),
                inventory.firmware_sha256.as_deref().unwrap_or("no ELF found")
            ),
        );
    }
    for used in &inventory.supplier_sboms {
        let what = match (&used.problem, used.used_for.is_empty()) {
            (Some(p), _) => p.clone(),
            (None, true) => "matched no component".into(),
            (None, false) => format!("used for {}", used.used_for.join(", ")),
        };
        writer.note(
            &firmware,
            &format!(
                "supplier SBOM read: {} ({}{}, SHA-256 {}): {what}",
                used.package,
                used.file_name,
                used.supplier.as_ref().map(|s| format!(", by {s}")).unwrap_or_default(),
                used.sha256
            ),
        );
    }
    for row in &inventory.out_of_scope {
        writer.note(
            &firmware,
            &format!(
                "out of scope (flashwarden.yaml): {}{}: {} compiled file(s) not in the image left out; {} in the image kept",
                row.folder,
                row.reason.as_ref().map(|r| format!(" ({r})")).unwrap_or_default(),
                row.left_out,
                row.kept
            ),
        );
    }
    if include_files {
        for text in &inventory.incomplete {
            writer.note(&firmware, &format!("scan incomplete: {text}"));
        }
    } else if !inventory.incomplete.is_empty() {
        // the details can name your files
        writer.note(&firmware, &format!("scan incomplete: {} gap(s) in the build evidence", inventory.incomplete.len()));
    }

    let content: Vec<String> = writer.elements.iter().map(|e| e["spdxId"].as_str().unwrap_or("").to_string()).collect();
    let sbom =
        writer.add("software_Sbom", "sbom", vec![("rootElement", json!([firmware])), ("element", json!(content)), ("software_sbomType", json!(["build"]))]);
    let title = format!("SBOM for {}{}", inventory.product, inventory.variant.as_ref().map(|v| format!(" ({v})")).unwrap_or_default());
    let mut all = content.clone();
    all.push(sbom.clone());
    writer.add(
        "SpdxDocument",
        "document",
        vec![
            ("name", json!(title)),
            ("rootElement", json!([sbom])),
            ("element", json!(all)),
            ("profileConformance", json!(["core", "software", "simpleLicensing", "build"])),
        ],
    );

    let creation = json!({"type": "CreationInfo", "@id": "_:ci", "specVersion": "3.0.1", "created": created(),
                          "createdBy": [author], "createdUsing": [tool]});
    let mut graph = vec![creation];
    graph.extend(writer.elements.into_iter().map(Value::Object));
    json!({"@context": CONTEXT, "@graph": graph})
}

pub fn dumps(document: &Value) -> String {
    util::dumps(document, 2, false) + "\n"
}
