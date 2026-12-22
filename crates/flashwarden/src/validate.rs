// SPDX-License-Identifier: Apache-2.0
//! Check an SPDX 3.0.1 document (or, since 0.6.0, a CycloneDX 1.6 one, see
//! [`crate::cyclonedx::check_value`]) offline: against the official SPDX 3.0.1 JSON
//! schema (bundled, from the SPDX specification's published files), for
//! references to elements that are not in the document, and, where Python's
//! spdx-python-model is installed, with the official SPDX bindings too.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use crate::util;

/// The SPDX 3.0.1 JSON schema, as published at
/// https://spdx.org/schema/3.0.1/spdx-json-schema.json.
pub const SCHEMA: &str = include_str!("../data/spdx-3.0.1-json-schema.json");

static SCHEMA_VALUE: LazyLock<Value> = LazyLock::new(|| serde_json::from_str(SCHEMA).expect("bundled schema is JSON"));
static WHOLE: LazyLock<jsonschema::Validator> = LazyLock::new(|| jsonschema::draft202012::new(&SCHEMA_VALUE).expect("bundled schema compiles"));
static BY_TYPE: Mutex<Option<HashMap<String, Option<jsonschema::Validator>>>> = Mutex::new(None);

/// What the checks found.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub problems: Vec<String>,
    /// The version of spdx-python-model, when it ran too.
    pub python_model: Option<String>,
    /// spdx or cyclonedx (0.6.0): what the file was checked as.
    pub format: String,
}

/// Problems of one element, checked against its class's definition.
fn element_problems(index: usize, element: &Value) -> Vec<String> {
    let kind = element.get("type").and_then(Value::as_str).unwrap_or("").to_string();
    let id = element.get("spdxId").or_else(|| element.get("@id")).and_then(Value::as_str).unwrap_or("").to_string();
    let label = format!("element {index} ({kind}{})", if id.is_empty() { String::new() } else { format!(" {id}") });
    let mut guard = BY_TYPE.lock().unwrap_or_else(|e| e.into_inner());
    let cache = guard.get_or_insert_with(HashMap::new);
    let validator = cache.entry(kind.clone()).or_insert_with(|| {
        let defs = SCHEMA_VALUE.get("$defs")?;
        defs.get(&kind)?;
        let schema = json!({"$schema": "https://json-schema.org/draft/2020-12/schema", "$defs": defs,
                            "$ref": format!("#/$defs/{kind}"), "unevaluatedProperties": false});
        jsonschema::draft202012::new(&schema).ok()
    });
    match validator {
        None => vec![format!("{label}: '{kind}' is not an SPDX 3.0.1 class")],
        Some(v) => v.iter_errors(element).map(|e| format!("{label}: {e} at {}", e.instance_path())).collect(),
    }
}

/// Element references that point at nothing in the document.
pub fn dangling(document: &Value) -> Vec<String> {
    const REFERENCES: [&str; 12] = [
        "creationInfo",
        "from",
        "to",
        "subject",
        "rootElement",
        "element",
        "createdBy",
        "createdUsing",
        "suppliedBy",
        "originatedBy",
        "distributionArtifact",
        "import",
    ];
    let graph = document.get("@graph").and_then(Value::as_array).cloned().unwrap_or_default();
    let known: HashSet<&str> = graph.iter().filter_map(|e| e.get("spdxId").or_else(|| e.get("@id")).and_then(Value::as_str)).collect();
    let mut missing: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for element in &graph {
        for key in REFERENCES {
            let values: Vec<&str> = match element.get(key) {
                Some(Value::String(s)) => vec![s.as_str()],
                Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
                _ => Vec::new(),
            };
            for v in values {
                if !known.contains(v) && !v.starts_with("https://spdx.org/rdf/3.0.1/terms/") {
                    missing.insert(v.to_string());
                }
            }
        }
    }
    missing.into_iter().map(|r| format!("dangling reference: {r}")).collect()
}

/// Check a parsed document against the schema and its references.
pub fn check_value(document: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    if !WHOLE.is_valid(document) {
        let context = document.get("@context");
        if context != Some(&json!(crate::spdx3::CONTEXT)) {
            problems.push(format!("@context must be {}", crate::spdx3::CONTEXT));
        }
        match document.get("@graph").and_then(Value::as_array) {
            Some(graph) => {
                for (i, element) in graph.iter().enumerate() {
                    problems.extend(element_problems(i, element));
                }
                if let Some(map) = document.as_object() {
                    for key in map.keys().filter(|k| *k != "@context" && *k != "@graph") {
                        problems.push(format!("unexpected top-level property '{key}'"));
                    }
                }
            }
            None => problems.extend(WHOLE.iter_errors(document).map(|e| format!("{e} at {}", e.instance_path()))),
        }
        if problems.is_empty() {
            problems.push("the document does not match the SPDX 3.0.1 JSON schema".into());
        }
    }
    problems.extend(dangling(document));
    problems
}

const PYTHON_CHECK: &str = r#"
import io, json, sys
from spdx_python_model import v3_0_1 as spdx
try:
    from importlib.metadata import version
    print("version:" + version("spdx-python-model"))
except Exception:
    print("version:unknown")
try:
    with open(sys.argv[1], "rb") as handle:
        data = json.load(handle)
    objects = spdx.SHACLObjectSet()
    spdx.JSONLDDeserializer().deserialize_data(data, objects)
    for ref in sorted(objects.link() or []):
        print("problem:dangling reference: " + str(ref))
    spdx.JSONLDSerializer().write(objects, io.BytesIO(), force_at_graph=True)
except Exception as error:
    print("problem:" + str(error).replace("\n", " "))
"#;

/// Run spdx-python-model on a file, if Python and the package are installed.
/// Returns its version and problems, or None.
pub fn python_model(path: &Path) -> Option<(String, Vec<String>)> {
    let python = util::which("python3", None)?;
    let mut probe = Command::new(&python);
    probe.args(["-I", "-c", "import spdx_python_model"]);
    if util::run(&mut probe, Some(Duration::from_secs(60)))?.code != 0 {
        return None;
    }
    let mut command = Command::new(&python);
    command.args(["-I", "-c", PYTHON_CHECK]).arg(path);
    let out = util::run(&mut command, Some(Duration::from_secs(600)))?;
    let mut version = "unknown".to_string();
    let mut problems = Vec::new();
    for line in util::splitlines(&out.stdout) {
        if let Some(v) = line.strip_prefix("version:") {
            version = v.to_string();
        } else if let Some(p) = line.strip_prefix("problem:") {
            problems.push(p.to_string());
        }
    }
    if out.code != 0 && problems.is_empty() {
        problems.push(format!("spdx-python-model could not check the file: {}", out.stderr.trim()));
    }
    Some((version, problems))
}

/// Check a document file. With `python`, spdx-python-model runs too where it is installed.
pub fn check_file(path: &Path, python: bool) -> Report {
    let text = match util::read_text(path) {
        Ok(t) => t,
        Err(e) => return Report { problems: vec![format!("{}: {e}", path.display())], python_model: None, format: "spdx".into() },
    };
    let document: Value = match serde_json::from_str(&text) {
        Ok(d) => d,
        Err(e) => return Report { problems: vec![format!("not JSON: {e}")], python_model: None, format: "spdx".into() },
    };
    if document.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        return Report { problems: crate::cyclonedx::check_value(&document), python_model: None, format: "cyclonedx".into() };
    }
    let mut report = Report { problems: check_value(&document), python_model: None, format: "spdx".into() };
    if python {
        if let Some((version, problems)) = python_model(path) {
            for p in problems {
                if !report.problems.contains(&p) {
                    report.problems.push(p);
                }
            }
            report.python_model = Some(version);
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal() -> Value {
        json!({"@context": crate::spdx3::CONTEXT, "@graph": [
            {"type": "CreationInfo", "@id": "_:ci", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z",
             "createdBy": ["https://x/doc#agent"]},
            {"type": "SoftwareAgent", "spdxId": "https://x/doc#agent", "creationInfo": "_:ci", "name": "me"},
            {"type": "software_Package", "spdxId": "https://x/doc#p", "creationInfo": "_:ci", "name": "p",
             "software_primaryPurpose": "firmware"},
        ]})
    }

    #[test]
    fn a_valid_document_passes() {
        assert_eq!(check_value(&minimal()), Vec::<String>::new());
    }

    #[test]
    fn wrong_values_and_dangling_references_are_found() {
        let mut doc = minimal();
        doc["@graph"][2]["software_primaryPurpose"] = json!("nonsense");
        doc["@graph"][2]["suppliedBy"] = json!("https://x/doc#nobody");
        let problems = check_value(&doc);
        assert!(problems.iter().any(|p| p.starts_with("element 2 (software_Package https://x/doc#p)")), "{problems:?}");
        assert!(problems.contains(&"dangling reference: https://x/doc#nobody".to_string()), "{problems:?}");
        let mut doc = minimal();
        doc["@graph"][1]["type"] = json!("Bogus");
        assert!(check_value(&doc).iter().any(|p| p.contains("'Bogus' is not an SPDX 3.0.1 class")));
    }
}
