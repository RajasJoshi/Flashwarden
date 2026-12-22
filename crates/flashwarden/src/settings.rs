// SPDX-License-Identifier: Apache-2.0
//! The project's flashwarden.yaml, checked as it is read, and merged with your
//! defaults and the command line.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::libraries::{self, Defaults, Library};
use crate::yaml::{self, Yaml};
use crate::{util, vulns, Error, Result};

pub const SETTINGS_KEYS: [&str; 15] = [
    "components",
    "contact",
    "copyright_holders",
    "images",
    "license",
    "opaque",
    "out_of_scope",
    "overrides",
    "product",
    "supplier",
    "supplier_sboms",
    "variant",
    "vendored",
    "version",
    "vex",
];
pub const VEX_KEYS: [&str; 5] = ["component", "id", "justification", "reason", "status"];
pub const OPAQUE_KEYS: [&str; 11] = ["cpe", "file", "license", "name", "purl", "sha256", "shipped", "source", "supplier", "support_end", "version"];
pub const VENDORED_KEYS: [&str; 9] = ["copied_on", "cpe", "license", "name", "path", "purl", "source", "supplier", "version"];

static LICENSE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9.+\-:() ]+$").unwrap());
static SHA256: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{64}$").unwrap());
static APPROXIMATE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\d{4})(?:-(\d{2})(?:-(\d{2}))?)?$").unwrap());

/// An SPDX licence expression, as far as its characters go.
pub fn is_license(text: &str) -> bool {
    LICENSE.is_match(text)
}

pub fn check_license(text: &str, message: &str) -> Result<()> {
    if is_license(text) {
        Ok(())
    } else {
        Err(Error::msg(message))
    }
}

/// One text value of a mapping: None when it is missing or empty.
pub fn text_field(where_: &str, entry: &Yaml, key: &str, required: bool) -> Result<Option<String>> {
    let value = entry.value(key);
    let Some(value) = value else {
        if required {
            return Err(Error::msg(format!("{where_}: '{key}' is required")));
        }
        return Ok(None);
    };
    match value {
        Yaml::Float(_) => return Err(Error::msg(format!("{where_}: put {key} {} in quotes, or YAML reads it as a number", value.py_str()))),
        Yaml::List(_) | Yaml::Map(_) => return Err(Error::msg(format!("{where_}: '{key}' must be a single value"))),
        _ => {}
    }
    let text = value.py_str().trim().to_string();
    if required && text.is_empty() {
        return Err(Error::msg(format!("{where_}: '{key}' is empty")));
    }
    Ok(if text.is_empty() { None } else { Some(text) })
}

/// YYYY, YYYY-MM or YYYY-MM-DD: when a library was copied is often known only roughly.
pub fn approximate_date(where_: &str, value: Option<&Yaml>) -> Result<Option<String>> {
    let Some(value) = value else { return Ok(None) };
    match value {
        Yaml::Date(d) => return Ok(Some(d.clone())),
        Yaml::Timestamp(t) => return Ok(Some(t[..10].to_string())),
        _ => {}
    }
    let text = value.py_str().trim().to_string();
    let bad = || Error::msg(format!("{where_}: copied_on must be a date: YYYY, YYYY-MM or YYYY-MM-DD, in quotes"));
    let c = APPROXIMATE.captures(&text).ok_or_else(bad)?;
    let num = |i: usize, default: u32| c.get(i).map_or(Ok(default), |m| m.as_str().parse::<u32>().map_err(|_| bad()));
    let (y, m, d) = (num(1, 1)? as i64, num(2, 1)?, num(3, 1)?);
    if !util::valid_date(y, m, d) {
        return Err(bad());
    }
    Ok(Some(text))
}

#[derive(Clone, Debug)]
pub struct Opaque {
    pub name: String,
    pub version: Option<String>,
    pub supplier: Option<String>,
    pub sha256: Option<String>,
    pub file: Option<String>,
    pub source: Option<String>,
    pub license: Option<String>,
    pub support_end: Option<String>,
    pub shipped: String,
    pub purl: Option<String>,
    pub cpe: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Vendored {
    pub path: String,
    pub name: String,
    pub version: Option<String>,
    pub supplier: Option<String>,
    pub license: Option<String>,
    pub purl: Option<String>,
    pub cpe: Option<String>,
    pub source: Option<String>,
    pub copied_on: Option<String>,
}

/// A 'components' entry: your own code under these paths.
#[derive(Clone, Debug)]
pub struct OwnComponent {
    pub name: String,
    pub paths: Vec<String>,
    /// None: the firmware's supplier; Some(None): set to null.
    pub supplier: Option<Option<String>>,
}

/// An 'out_of_scope' entry: a folder whose compiled files are not part of
/// the product (tests, tools), left out of the SBOM unless they are in the image.
#[derive(Clone, Debug)]
pub struct OutOfScope {
    /// As written, relative to the settings file.
    pub path: String,
    pub reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Override {
    pub component: Option<String>,
    pub version: Option<String>,
    pub license: Option<String>,
}

/// The settings a scan uses: the project's flashwarden.yaml with your defaults
/// and the command line merged in.
#[derive(Clone, Debug, Default)]
pub struct Config {
    pub supplier: Option<String>,
    pub contact: Option<String>,
    pub license: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub variant: Option<String>,
    pub components: Vec<OwnComponent>,
    pub overrides: Vec<Override>,
    pub images: Vec<String>,
    pub opaque: Vec<Opaque>,
    pub vendored: Vec<Vendored>,
    pub copyright_holders: Vec<String>,
    /// Folder that relative paths in the settings start from.
    pub base: Option<PathBuf>,
    /// Setting -> where it came from, for summary.md.
    pub from: IndexMap<String, String>,
    /// cli, settings or defaults.
    pub license_from: Option<String>,
    pub libraries: Vec<Library>,
    /// Supplier SBOMs to read, with where each was named (0.5.2).
    pub supplier_sboms: Vec<(PathBuf, String)>,
    /// Read none, not even the one in the STM32Cube package folder.
    pub no_supplier_sboms: bool,
    /// Folders left out of the SBOM (0.5.2).
    pub out_of_scope: Vec<OutOfScope>,
    /// Your verdicts on known vulnerabilities, for the VEX statements (0.6.0).
    pub vex: Vec<vulns::Rule>,
}

fn check_vex(entry: &Yaml, index: usize) -> Result<vulns::Rule> {
    let place = format!("vex entry {index}");
    let id = text_field(&place, entry, "id", true)?.unwrap_or_default();
    let place = format!("vex '{id}'");
    if !vulns::valid_id(&id) {
        return Err(Error::msg(format!("{place}: id must be a vulnerability ID such as CVE-2021-31571")));
    }
    let status = text_field(&place, entry, "status", true)?.unwrap_or_default();
    if !vulns::STATUSES.contains(&status.as_str()) {
        return Err(Error::msg(format!("{place}: status must be one of {}", vulns::STATUSES.join(", "))));
    }
    let justification = match text_field(&place, entry, "justification", false)? {
        None => None,
        Some(j) => Some(
            vulns::normalise_justification(&j)
                .ok_or_else(|| Error::msg(format!("{place}: justification must be one of {}", vulns::JUSTIFICATIONS.join(", "))))?
                .to_string(),
        ),
    };
    if status == "not_affected" && justification.is_none() {
        return Err(Error::msg(format!("{place}: not_affected needs a justification: {}", vulns::JUSTIFICATIONS.join(", "))));
    }
    if status != "not_affected" && justification.is_some() {
        return Err(Error::msg(format!("{place}: a justification goes only with status not_affected")));
    }
    let reason = text_field(&place, entry, "reason", true)?.unwrap_or_default();
    Ok(vulns::Rule { id, component: text_field(&place, entry, "component", false)?, status, justification, reason })
}

fn check_out_of_scope(data: &Yaml) -> Result<Vec<OutOfScope>> {
    let list = match data.value("out_of_scope").filter(|v| v.truthy()) {
        None => return Ok(Vec::new()),
        Some(Yaml::List(l)) => l.clone(),
        Some(Yaml::Str(s)) => vec![Yaml::Str(s.clone())],
        Some(_) => return Err(Error::msg("'out_of_scope' must be a list of folders")),
    };
    let mut out: Vec<OutOfScope> = Vec::new();
    for (index, entry) in list.iter().enumerate() {
        let place = format!("out_of_scope entry {}", index + 1);
        let (path, reason) = match entry {
            Yaml::Str(s) => (s.trim().to_string(), None),
            Yaml::Map(_) => {
                let mut unknown: Vec<String> = entry.keys().into_iter().filter(|k| k != "path" && k != "reason").collect();
                if !unknown.is_empty() {
                    unknown.sort();
                    return Err(Error::msg(format!("{place}: unknown keys: {} (allowed: path, reason)", unknown.join(", "))));
                }
                (text_field(&place, entry, "path", true)?.unwrap_or_default(), text_field(&place, entry, "reason", false)?)
            }
            _ => return Err(Error::msg(format!("{place}: give a folder, or a mapping with 'path' and 'reason'"))),
        };
        if path.is_empty() {
            return Err(Error::msg(format!("{place}: the folder is empty")));
        }
        let clean = util::strip_chars(&path.replace('\\', "/"), "/").to_string();
        if clean.is_empty() || clean == "." {
            return Err(Error::msg(format!("{place}: '{path}' would leave out the whole project")));
        }
        if out.iter().any(|o| o.path == path) {
            return Err(Error::msg(format!("{place}: '{path}' is listed twice")));
        }
        out.push(OutOfScope { path, reason });
    }
    Ok(out)
}

fn entries<'a>(data: &'a Yaml, section: &str, allowed: &[&str]) -> Result<Vec<&'a Yaml>> {
    let list = match data.value(section).filter(|v| v.truthy()) {
        None => return Ok(Vec::new()),
        Some(Yaml::List(l)) => l,
        Some(_) => return Err(Error::msg(format!("'{section}' must be a list"))),
    };
    for (index, entry) in list.iter().enumerate() {
        if !entry.is_map() {
            return Err(Error::msg(format!("{section} entry {}: expected a mapping", index + 1)));
        }
        let mut unknown: Vec<String> = entry.keys().into_iter().filter(|k| !allowed.contains(&k.as_str())).collect();
        if !unknown.is_empty() {
            unknown.sort();
            return Err(Error::msg(format!("{section} entry {}: unknown keys: {}", index + 1, unknown.join(", "))));
        }
    }
    Ok(list.iter().collect())
}

fn check_opaque(entry: &Yaml, index: usize) -> Result<Opaque> {
    let place = format!("opaque entry {index}");
    let mut fields = IndexMap::new();
    for key in OPAQUE_KEYS.iter().filter(|k| **k != "support_end") {
        fields.insert(*key, text_field(&place, entry, key, false)?);
    }
    let name = text_field(&place, entry, "name", true)?.unwrap_or_default();
    let place = format!("opaque '{name}'");
    if let Some(v) = entry.value("sha256") {
        if !matches!(v, Yaml::Str(_)) {
            return Err(Error::msg(format!("{place}: put sha256 in quotes, or YAML may read it as a number")));
        }
    }
    let mut sha256 = fields["sha256"].clone();
    if let Some(s) = &sha256 {
        if !SHA256.is_match(s) {
            return Err(Error::msg(format!("{place}: sha256 must be 64 hexadecimal digits")));
        }
        sha256 = Some(s.to_lowercase());
    } else if fields["file"].is_none() {
        return Err(Error::msg(format!("{place}: give its sha256, or the file to hash")));
    }
    let shipped = fields["shipped"].clone().unwrap_or_default();
    if shipped != "in-image" && shipped != "separately" {
        return Err(Error::msg(format!("{place}: 'shipped' must be in-image (linked into this firmware) or separately (flashed on its own)")));
    }
    if let Some(l) = &fields["license"] {
        check_license(l, &format!("{place}: license must be an SPDX licence expression"))?;
    }
    let support_end = match entry.value("support_end") {
        None => None,
        Some(Yaml::Date(d)) => Some(d.clone()),
        Some(Yaml::Timestamp(t)) => Some(t[..10].to_string()),
        Some(other) => {
            let text = other.py_str();
            if !util::iso_date(&text) {
                return Err(Error::msg(format!("{place}: support_end must be a date, YYYY-MM-DD")));
            }
            Some(text)
        }
    };
    Ok(Opaque {
        name,
        version: fields["version"].clone(),
        supplier: fields["supplier"].clone(),
        sha256,
        file: fields["file"].clone(),
        source: fields["source"].clone(),
        license: fields["license"].clone(),
        support_end,
        shipped,
        purl: fields["purl"].clone(),
        cpe: fields["cpe"].clone(),
    })
}

fn check_vendored(entry: &Yaml, index: usize) -> Result<Vendored> {
    let place = format!("vendored entry {index}");
    let mut fields = IndexMap::new();
    for key in VENDORED_KEYS.iter().filter(|k| **k != "copied_on") {
        fields.insert(*key, text_field(&place, entry, key, false)?);
    }
    let path = text_field(&place, entry, "path", true)?.unwrap_or_default();
    let name = text_field(&place, entry, "name", true)?.unwrap_or_default();
    let place = format!("vendored '{name}'");
    if let Some(l) = &fields["license"] {
        check_license(l, &format!("{place}: license must be an SPDX licence expression"))?;
    }
    Ok(Vendored {
        path,
        name,
        version: fields["version"].clone(),
        supplier: fields["supplier"].clone(),
        license: fields["license"].clone(),
        purl: fields["purl"].clone(),
        cpe: fields["cpe"].clone(),
        source: fields["source"].clone(),
        copied_on: approximate_date(&place, entry.value("copied_on"))?,
    })
}

/// The project's settings file, checked. An empty Config for None.
pub fn load_config(path: Option<&Path>) -> Result<Config> {
    let Some(path) = path else { return Ok(Config::default()) };
    let file_name = util::name(path);
    let text = util::read_text(path).map_err(|e| Error::io(path, e))?;
    let data = yaml::load(&text).map_err(Error::Yaml)?;
    let data = if data.truthy() { data } else { Yaml::Map(Vec::new()) };
    if !data.is_map() {
        return Err(Error::msg(format!("{file_name}: expected a mapping at the top level")));
    }
    let mut unknown: Vec<String> = data.keys().into_iter().filter(|k| !SETTINGS_KEYS.contains(&k.as_str())).collect();
    if !unknown.is_empty() {
        unknown.sort();
        return Err(Error::msg(format!("{file_name}: unknown keys: {}", unknown.join(", "))));
    }
    let checked = || -> Result<Config> {
        let mut config = Config::default();
        for (i, e) in entries(&data, "opaque", &OPAQUE_KEYS)?.into_iter().enumerate() {
            config.opaque.push(check_opaque(e, i + 1)?);
        }
        for (i, e) in entries(&data, "vendored", &VENDORED_KEYS)?.into_iter().enumerate() {
            config.vendored.push(check_vendored(e, i + 1)?);
        }
        for (i, e) in entries(&data, "vex", &VEX_KEYS)?.into_iter().enumerate() {
            let rule = check_vex(e, i + 1)?;
            if config.vex.iter().any(|r: &vulns::Rule| r.id.eq_ignore_ascii_case(&rule.id) && r.component == rule.component) {
                return Err(Error::msg(format!("vex '{}': listed twice for the same component", rule.id)));
            }
            config.vex.push(rule);
        }
        config.variant = text_field("settings", &data, "variant", false)?;
        config.version = text_field("settings", &data, "version", false)?;
        config.supplier = text_field("settings", &data, "supplier", false)?;
        config.contact = text_field("settings", &data, "contact", false)?;
        config.license = text_field("settings", &data, "license", false)?;
        if let Some(l) = &config.license {
            check_license(l, "license must be an SPDX licence expression")?;
        }
        if let Some(holders) = data.value("copyright_holders") {
            config.copyright_holders = libraries::names_list(holders, "copyright_holders")?;
        }
        config.out_of_scope = check_out_of_scope(&data)?;
        if let Some(value) = data.value("supplier_sboms").filter(|v| v.truthy()) {
            let files = libraries::names_list(value, "supplier_sboms").map_err(|_| Error::msg("'supplier_sboms' must be a list of SBOM files"))?;
            let folder = util::resolve(path).parent().unwrap_or(Path::new("/")).to_path_buf();
            config.supplier_sboms = files.iter().map(|f| (util::resolve(&folder.join(f)), file_name.clone())).collect();
        }
        Ok(config)
    };
    let mut config = checked().map_err(|e| Error::msg(format!("{file_name}: {e}")))?;
    config.product = data.value("product").filter(|p| p.truthy()).map(Yaml::py_str);
    for entry in data.value("components").and_then(Yaml::as_list).cloned().unwrap_or_default() {
        let name = entry.get("name").ok_or_else(|| Error::Key("name".into()))?.py_str();
        let paths = match entry.get("paths") {
            None => Vec::new(),
            Some(Yaml::List(l)) => l.iter().map(Yaml::py_str).collect(),
            Some(other) => vec![other.py_str()],
        };
        let supplier = entry.get("supplier").map(|s| if matches!(s, Yaml::Null) { None } else { Some(s.py_str()) });
        config.components.push(OwnComponent { name, paths, supplier });
    }
    for entry in data.value("overrides").and_then(Yaml::as_list).cloned().unwrap_or_default() {
        config.overrides.push(Override {
            component: entry.value("component").map(Yaml::py_str),
            version: entry.value("version").filter(|v| v.truthy()).map(Yaml::py_str),
            license: entry.value("license").filter(|v| v.truthy()).map(Yaml::py_str),
        });
    }
    config.images = data.value("images").and_then(Yaml::as_list).map(|l| l.iter().map(Yaml::py_str).collect()).unwrap_or_default();
    config.base = Some(util::resolve(path).parent().unwrap_or(Path::new("/")).to_path_buf());
    Ok(config)
}

/// Values given on the command line.
#[derive(Clone, Debug, Default)]
pub struct CliValues {
    pub supplier: Option<String>,
    pub contact: Option<String>,
    pub license: Option<String>,
}

/// Project settings over your defaults, command-line values over both.
///
/// supplier, contact and license come from the first that sets them:
/// --supplier/--contact/--license, the project's flashwarden.yaml,
/// defaults.yaml. copyright_holders from both files count. The result records
/// where each value came from, for summary.md.
pub fn merge_settings(
    project: Config,
    project_path: Option<&Path>,
    defaults: &Defaults,
    defaults_path: Option<&Path>,
    cli: &CliValues,
    library_list: Vec<Library>,
) -> Config {
    let mut out = project.clone();
    let settings_label = project_path.map(util::shown).unwrap_or_else(|| "flashwarden.yaml".into());
    let defaults_label = defaults_path.map(util::shown).unwrap_or_else(|| "defaults.yaml".into());
    let pick = |c: &Option<String>, p: &Option<String>, d: &Option<String>| -> Option<(String, &'static str)> {
        if let Some(v) = c.as_ref().filter(|v| !v.is_empty()) {
            return Some((v.clone(), "cli"));
        }
        if let Some(v) = p.as_ref().filter(|v| !v.is_empty()) {
            return Some((v.clone(), "settings"));
        }
        d.as_ref().filter(|v| !v.is_empty()).map(|v| (v.clone(), "defaults"))
    };
    let label = |kind: &str, key: &str| match kind {
        "cli" => format!("--{key}"),
        "settings" => settings_label.clone(),
        _ => defaults_label.clone(),
    };
    if let Some((v, kind)) = pick(&cli.supplier, &project.supplier, &defaults.supplier) {
        out.supplier = Some(v);
        out.from.insert("supplier".into(), label(kind, "supplier"));
    }
    if let Some((v, kind)) = pick(&cli.contact, &project.contact, &defaults.contact) {
        out.contact = Some(v);
        out.from.insert("contact".into(), label(kind, "contact"));
    }
    if let Some((v, kind)) = pick(&cli.license, &project.license, &defaults.license) {
        out.license = Some(v);
        out.from.insert("license".into(), label(kind, "license"));
        out.license_from = Some(kind.to_string());
    }
    let mut holders: Vec<String> = Vec::new();
    for h in defaults.copyright_holders.clone().unwrap_or_default().into_iter().chain(project.copyright_holders.clone()) {
        if !holders.contains(&h) {
            holders.push(h);
        }
    }
    if !holders.is_empty() {
        out.copyright_holders = holders;
    }
    out.libraries = library_list;
    if out.base.is_none() {
        out.base = project_path.map(|p| util::resolve(p).parent().unwrap_or(Path::new("/")).to_path_buf());
    }
    out
}
