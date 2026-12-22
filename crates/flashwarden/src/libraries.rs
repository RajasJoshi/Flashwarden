// SPDX-License-Identifier: Apache-2.0
//! Your own settings and libraries, kept once for every project.
//!
//! defaults.yaml holds the supplier, contact and licence of your code. Library
//! files describe libraries you copy into projects (name, where it came from,
//! licence, optional version) with the folder names and file hashes that
//! recognise them, so a project needs no flashwarden.yaml just to name them.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::settings::{approximate_date, check_license, text_field};
use crate::yaml::{self, Out, Yaml};
use crate::{util, Error, Result};

pub const DEFAULT_KEYS: [&str; 5] = ["contact", "copyright_holders", "libraries", "license", "supplier"];
pub const LIBRARY_KEYS: [&str; 15] = [
    "archives",
    "commit",
    "copied_on",
    "cpe",
    "files",
    "folder_sha256",
    "folders",
    "license",
    "modified",
    "name",
    "purl",
    "repo",
    "source",
    "supplier",
    "version",
];
pub const CODE_SUFFIXES: [&str; 11] = [".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".s", ".asm", ".inc"];
static SHA256: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").unwrap());
static COMMIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9A-Fa-f]{7,64}$").unwrap());

/// The tool's name before 0.3.5; its files are still read.
pub const OLD_NAME: &str = "mcusbom";

fn config_base() -> PathBuf {
    let base = std::env::var("XDG_CONFIG_HOME").unwrap_or_default();
    if !base.trim().is_empty() && Path::new(&base).is_absolute() {
        PathBuf::from(base)
    } else {
        util::home().join(".config")
    }
}

/// ~/.config/flashwarden, or $XDG_CONFIG_HOME/flashwarden.
pub fn config_dir() -> PathBuf {
    config_base().join("flashwarden")
}

/// ~/.config/mcusbom: the folder's name before the tool became Flashwarden.
pub fn legacy_config_dir() -> PathBuf {
    config_base().join(OLD_NAME)
}

/// The folder your defaults and libraries are read from and written to, and
/// whether it is the old one. The old folder is used only while the new one
/// does not exist.
pub fn active_config_dir() -> (PathBuf, bool) {
    let (new, old) = (config_dir(), legacy_config_dir());
    if !new.exists() && old.is_dir() {
        (old, true)
    } else {
        (new, false)
    }
}

pub fn legacy_folder_note(folder: &Path) -> String {
    format!(
        "your settings were read from {}, the folder's old name (MCUSBOM); move it to {} to use the new name",
        util::shown(folder),
        util::shown(&config_dir())
    )
}

/// Your defaults.yaml.
#[derive(Clone, Debug, Default)]
pub struct Defaults {
    pub supplier: Option<String>,
    pub contact: Option<String>,
    pub license: Option<String>,
    pub copyright_holders: Option<Vec<String>>,
    pub libraries: Option<Vec<PathBuf>>,
}

/// A list of names: one name, or a list of them.
pub fn names_list(value: &Yaml, what: &str) -> Result<Vec<String>> {
    let items = match value {
        Yaml::Str(s) => vec![Yaml::Str(s.clone())],
        Yaml::List(l) => l.clone(),
        _ => return Err(Error::msg(format!("'{what}' must be a list of names"))),
    };
    items
        .iter()
        .map(|h| match h {
            Yaml::Str(s) if !s.trim().is_empty() => Ok(s.trim().to_string()),
            _ => Err(Error::msg(format!("'{what}' must be a list of names"))),
        })
        .collect()
}

/// Read defaults.yaml. Its library paths are relative to the file.
pub fn load_defaults(path: &Path) -> Result<Defaults> {
    let text = util::read_text(path).map_err(|e| Error::io(path, e))?;
    let data = yaml::load(&text).map_err(Error::Yaml)?;
    let data = if data.truthy() { data } else { Yaml::Map(Vec::new()) };
    let shown = util::shown(path);
    if !data.is_map() {
        return Err(Error::msg(format!("{shown}: expected a mapping at the top level")));
    }
    let mut unknown: Vec<String> = data.keys().into_iter().filter(|k| !DEFAULT_KEYS.contains(&k.as_str())).collect();
    if !unknown.is_empty() {
        unknown.sort();
        return Err(Error::msg(format!("{shown}: unknown keys: {} (allowed: {})", unknown.join(", "), DEFAULT_KEYS.join(", "))));
    }
    let inner = || -> Result<Defaults> {
        let mut out = Defaults {
            supplier: text_field("defaults", &data, "supplier", false)?,
            contact: text_field("defaults", &data, "contact", false)?,
            license: text_field("defaults", &data, "license", false)?,
            ..Default::default()
        };
        if let Some(l) = &out.license {
            check_license(l, "license must be an SPDX licence expression")?;
        }
        if let Some(holders) = data.value("copyright_holders") {
            out.copyright_holders = Some(names_list(holders, "copyright_holders")?);
        }
        if data.has("libraries") {
            let value = data.get("libraries").unwrap();
            let paths = match value {
                v if !v.truthy() => Vec::new(),
                Yaml::Str(s) => vec![s.clone()],
                Yaml::List(l) if l.iter().all(|p| matches!(p, Yaml::Str(_))) => l.iter().map(|p| p.py_str()).collect(),
                _ => return Err(Error::msg("'libraries' must be a list of library files or folders")),
            };
            let parent = path.parent().unwrap_or(Path::new("."));
            out.libraries = Some(paths.iter().map(|p| parent.join(expand_user(p))).collect());
        }
        Ok(out)
    };
    inner().map_err(|e| Error::msg(format!("{shown}: {e}")))
}

/// Python's Path.expanduser for "~" and "~/...".
fn expand_user(text: &str) -> PathBuf {
    if text == "~" {
        util::home()
    } else if let Some(rest) = text.strip_prefix("~/") {
        util::home().join(rest)
    } else {
        PathBuf::from(text)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Library {
    pub name: String,
    pub folders: Vec<String>,
    pub declared_in: PathBuf,
    pub version: Option<String>,
    pub supplier: Option<String>,
    pub license: Option<String>,
    pub purl: Option<String>,
    pub cpe: Option<String>,
    pub source: Option<String>,
    pub copied_on: Option<String>,
    /// Upstream git repository it was copied from (0.5.1).
    pub repo: Option<String>,
    /// Upstream commit the copy matches (0.5.1).
    pub commit: Option<String>,
    /// Files changed from that upstream commit (0.5.1).
    pub modified: Vec<String>,
    /// Path in it -> SHA-256s.
    pub files: IndexMap<String, Vec<String>>,
    /// Digests of whole recorded folders, one per copy (0.5.1): see [`folder_digest`].
    pub folder_sha256: Vec<String>,
    /// Prebuilt library or object file name -> SHA-256s (0.5.2): a vendor's
    /// binary-only library, recognised when the linker uses a file with one of them.
    pub archives: IndexMap<String, Vec<String>>,
}

impl Library {
    pub fn hashes(&self) -> HashSet<String> {
        self.files.values().flatten().cloned().collect()
    }
}

/// A library file's entry, checked as a scan reads it.
pub fn check_library(entry: &Yaml, where_: &str, declared_in: &Path) -> Result<Library> {
    if !entry.is_map() {
        return Err(Error::msg(format!("{where_}: expected a mapping")));
    }
    let mut unknown: Vec<String> = entry.keys().into_iter().filter(|k| !LIBRARY_KEYS.contains(&k.as_str())).collect();
    if !unknown.is_empty() {
        unknown.sort();
        return Err(Error::msg(format!("{where_}: unknown keys: {}", unknown.join(", "))));
    }
    let name = text_field(where_, entry, "name", true)?.unwrap_or_default();
    let place = format!("library '{name}'");
    let field = |k: &str| text_field(&place, entry, k, false);
    let (version, supplier, license, purl, cpe, source) =
        (field("version")?, field("supplier")?, field("license")?, field("purl")?, field("cpe")?, field("source")?);
    let (repo, commit) = (field("repo")?, field("commit")?);
    if let Some(c) = &commit {
        if !COMMIT.is_match(c) {
            return Err(Error::msg(format!("{place}: 'commit' must be a git commit hash (7 to 64 hexadecimal digits)")));
        }
    }
    let modified: Vec<String> = match entry.value("modified").filter(|v| v.truthy()) {
        Some(v) => {
            names_list(v, &format!("{place}: modified")).map_err(|_| Error::msg(format!("{place}: 'modified' must be a list of file paths in the library")))?
        }
        None => Vec::new(),
    };
    let mut folder_sha256: Vec<String> = Vec::new();
    if let Some(value) = entry.value("folder_sha256").filter(|v| v.truthy()) {
        let list = match value {
            Yaml::Str(s) => vec![Yaml::Str(s.clone())],
            Yaml::List(l) => l.clone(),
            _ => vec![Yaml::Null],
        };
        for v in &list {
            match v {
                Yaml::Str(s) if SHA256.is_match(&s.to_lowercase()) => {
                    let s = s.to_lowercase();
                    if !folder_sha256.contains(&s) {
                        folder_sha256.push(s);
                    }
                }
                _ => return Err(Error::msg(format!("{place}: 'folder_sha256' must be SHA-256 hashes (64 hexadecimal digits, in quotes)"))),
            }
        }
    }
    if let Some(l) = &license {
        check_license(l, &format!("{place}: license must be an SPDX licence expression"))?;
    }
    let mut archives: IndexMap<String, Vec<String>> = IndexMap::new();
    if let Some(value) = entry.value("archives").filter(|v| v.truthy()) {
        if !value.is_map() {
            return Err(Error::msg(format!("{place}: 'archives' must map library file names (libvendor.a) to SHA-256 hashes")));
        }
        for (file, values) in value.entries() {
            let list = match values {
                Yaml::Str(s) => vec![Yaml::Str(s.clone())],
                Yaml::List(l) => l.clone(),
                _ => vec![Yaml::Null],
            };
            let ok = matches!(values, Yaml::Str(_) | Yaml::List(_)) && list.iter().all(|v| matches!(v, Yaml::Str(s) if SHA256.is_match(&s.to_lowercase())));
            if !ok {
                return Err(Error::msg(format!("{place}: archives: {file}: give SHA-256 hashes (64 hexadecimal digits, in quotes)")));
            }
            let file = file.trim().to_string();
            if file.is_empty() || file.contains('/') || file.contains('\\') {
                return Err(Error::msg(format!("{place}: archives: '{file}' must be a file name, with no folder")));
            }
            let set: BTreeSet<String> = list.iter().map(|v| v.py_str().to_lowercase()).collect();
            archives.insert(file, set.into_iter().collect());
        }
    }
    // A binary-only library is not found by a folder name unless it names one.
    let default_folders = if archives.is_empty() || entry.value("files").is_some_and(|f| f.truthy()) { vec![Yaml::Str(name.clone())] } else { Vec::new() };
    let folders_value = entry.get("folders").cloned().unwrap_or(Yaml::List(default_folders));
    let folders_list = match &folders_value {
        Yaml::Str(s) => vec![Yaml::Str(s.clone())],
        Yaml::List(l) => l.clone(),
        _ => vec![Yaml::Null],
    };
    let folders_ok = matches!(folders_value, Yaml::Str(_) | Yaml::List(_))
        && folders_list.iter().all(|f| matches!(f, Yaml::Str(s) if !s.trim().is_empty() && !s.trim().contains('/')));
    if !folders_ok {
        return Err(Error::msg(format!("{place}: 'folders' must be a list of folder names (no slashes)")));
    }
    let files_value = entry.value("files").filter(|f| f.truthy());
    let mut hashes: IndexMap<String, Vec<String>> = IndexMap::new();
    if let Some(files) = files_value {
        if !files.is_map() {
            return Err(Error::msg(format!("{place}: 'files' must map file paths to SHA-256 hashes")));
        }
        for (rel, values) in files.entries() {
            let list = match values {
                Yaml::Str(s) => vec![Yaml::Str(s.clone())],
                Yaml::List(l) => l.clone(),
                _ => vec![Yaml::Null],
            };
            let ok = matches!(values, Yaml::Str(_) | Yaml::List(_)) && list.iter().all(|v| matches!(v, Yaml::Str(s) if SHA256.is_match(&s.to_lowercase())));
            if !ok {
                return Err(Error::msg(format!("{place}: {rel}: give SHA-256 hashes (64 hexadecimal digits, in quotes)")));
            }
            let rel = util::strip_chars(&rel.replace('\\', "/"), "/").to_string();
            if rel.is_empty() || rel.split('/').any(|p| p == "..") {
                return Err(Error::msg(format!("{place}: file path '{rel}' must be inside the library")));
            }
            let set: BTreeSet<String> = list.iter().map(|v| v.py_str().to_lowercase()).collect();
            hashes.insert(rel, set.into_iter().collect());
        }
    }
    Ok(Library {
        name,
        folders: folders_list.iter().map(|f| f.py_str().trim().to_string()).collect(),
        declared_in: declared_in.to_path_buf(),
        version,
        supplier,
        license,
        purl,
        cpe,
        source,
        copied_on: approximate_date(&place, entry.value("copied_on"))?,
        repo,
        commit: commit.map(|c| c.to_lowercase()),
        modified,
        files: hashes,
        folder_sha256,
        archives,
    })
}

fn library_files(path: &Path) -> Vec<PathBuf> {
    if path.is_dir() {
        return util::list_dir(path)
            .into_iter()
            .filter(|p| {
                let s = util::suffix(p);
                (s == ".yaml" || s == ".yml") && p.is_file() && !util::name(p).starts_with('.')
            })
            .collect();
    }
    vec![path.to_path_buf()]
}

/// Libraries from files and folders of files. A file holds one library, or a
/// list under 'libraries'. Two libraries of one name are an error.
pub fn load(paths: &[PathBuf]) -> Result<Vec<Library>> {
    let mut found: Vec<Library> = Vec::new();
    for path in paths {
        if !path.exists() {
            return Err(Error::msg(format!("library list not found: {}", util::shown(path))));
        }
        for file in library_files(path) {
            let text = util::read_text(&file).map_err(|e| Error::io(&file, e))?;
            let data = yaml::load(&text).map_err(Error::Yaml)?;
            let data = if data.truthy() { data } else { Yaml::Map(Vec::new()) };
            let entries = if data.is_map() && data.has("libraries") { data.get("libraries").cloned().unwrap() } else { Yaml::List(vec![data]) };
            let Yaml::List(entries) = entries else {
                return Err(Error::msg(format!("{}: 'libraries' must be a list", util::shown(&file))));
            };
            for (i, e) in entries.iter().enumerate() {
                if !e.truthy() {
                    continue;
                }
                let lib = check_library(e, &format!("entry {}", i + 1), &file).map_err(|err| Error::msg(format!("{}: {err}", util::shown(&file))))?;
                found.push(lib);
            }
        }
    }
    let mut names: HashMap<String, usize> = HashMap::new();
    for (i, lib) in found.iter().enumerate() {
        let other = *names.entry(lib.name.to_lowercase()).or_insert(i);
        if other != i {
            return Err(Error::msg(format!(
                "library '{}' is described twice: in {} and {}",
                lib.name,
                util::shown(&found[other].declared_in),
                util::shown(&lib.declared_in)
            )));
        }
    }
    Ok(found)
}

#[derive(Clone, Debug)]
pub struct Match {
    pub library: Library,
    pub root: PathBuf,
    pub by_folder: bool,
    /// Compiled files under it whose hash the library list records.
    pub same: usize,
    /// Compiled files under it.
    pub total: usize,
    /// Compiled files whose path the library list records, with other content:
    /// a modified copy (paths inside the library, sorted).
    pub changed: Vec<String>,
    /// Compiled files the library list does not record at all.
    pub unrecorded: Vec<String>,
}

impl Match {
    pub fn how(&self) -> String {
        let mut ways = Vec::new();
        if self.by_folder {
            ways.push(format!("folder name {}", util::name(&self.root)));
        }
        if !self.library.files.is_empty() {
            ways.push(format!("{} of {} compiled file(s) match recorded hashes", self.same, self.total));
        }
        format!("library list {}: {}", util::shown(&self.library.declared_in), ways.join(" and "))
    }
}

/// Folders a library could be: inside the project, below its top; outside
/// it, the four folders nearest the file.
fn candidate_parents(path: &Path, project: &Path) -> Vec<PathBuf> {
    let parents: Vec<PathBuf> = path.ancestors().skip(1).map(Path::to_path_buf).collect();
    if util::inside(path, project) {
        return parents.into_iter().filter(|d| d != project && util::inside(d, project)).collect();
    }
    parents.into_iter().take(4).collect()
}

/// Library folders among the compiled files, by folder name or file hashes.
///
/// A folder whose name the library lists is it. Without that, the files'
/// hashes decide: at least two files (one, for a one-file library) with
/// recorded hashes, making up at least half the compiled files under the folder.
pub fn find(libraries: &[Library], hashes: &IndexMap<PathBuf, String>, project: &Path, warnings: &mut Vec<String>) -> Vec<Match> {
    let paths: Vec<&PathBuf> = hashes.keys().collect();
    let mut matches: IndexMap<PathBuf, Match> = IndexMap::new();
    for lib in libraries {
        let names: HashSet<String> = lib.folders.iter().map(|n| n.to_lowercase()).collect();
        let mut candidates: BTreeMap<Vec<u8>, (PathBuf, bool)> = BTreeMap::new(); // root -> found by folder name
        for path in &paths {
            for folder in candidate_parents(path, project) {
                if names.contains(&util::name(&folder).to_lowercase()) {
                    candidates.insert(util::path_key(&folder), (folder, true));
                    break;
                }
            }
        }
        let known = lib.hashes();
        if !known.is_empty() {
            let mut by_hash: HashMap<&String, Vec<&String>> = HashMap::new();
            for (rel, values) in &lib.files {
                for value in values {
                    by_hash.entry(value).or_default().push(rel);
                }
            }
            let mut moved: Vec<PathBuf> = Vec::new();
            for path in &paths {
                let rels = by_hash.get(&hashes[*path]).cloned().unwrap_or_default();
                let text = util::posix(path);
                let aligned: Vec<&&String> = rels.iter().filter(|rel| text.ends_with(&format!("/{rel}"))).collect();
                for rel in &aligned {
                    let root = PathBuf::from(&text[..text.len() - rel.len() - 1]);
                    candidates.entry(util::path_key(&root)).or_insert((root, false));
                }
                if !rels.is_empty() && aligned.is_empty() {
                    moved.push(path.to_path_buf());
                }
            }
            if !moved.is_empty() {
                let parents: Vec<PathBuf> = moved.iter().map(|p| p.parent().unwrap_or(Path::new("/")).to_path_buf()).collect();
                let common = util::commonpath(&parents);
                candidates.entry(util::path_key(&common)).or_insert((common, false));
            }
        }
        let least = if lib.files.len() == 1 { 1 } else { 2 };
        for (root, by_folder) in candidates.into_values() {
            if root == project || util::inside(project, &root) {
                continue; // a library never holds the whole project
            }
            let under: Vec<&&PathBuf> = paths.iter().filter(|p| util::inside(p, &root)).collect();
            let same = under.iter().filter(|p| known.contains(&hashes[***p])).count();
            if !by_folder && !(same >= least && 2 * same >= under.len()) {
                continue;
            }
            if matches.values().any(|other| util::inside(&root, &other.root) && other.library.name == lib.name) {
                continue; // a folder inside a copy already found
            }
            if let Some(taken) = matches.get(&root) {
                warnings.push(format!("library list: {} fits both {} and {}; {} is used", util::name(&root), taken.library.name, lib.name, taken.library.name));
                continue;
            }
            if by_folder && !known.is_empty() && same == 0 {
                warnings.push(format!(
                    "{}: found by its folder name, but none of its {} compiled file(s) match the hashes in {}: a different copy, or changed since they were recorded",
                    lib.name,
                    under.len(),
                    util::shown(&lib.declared_in)
                ));
            }
            let (mut changed, mut unrecorded) = (Vec::new(), Vec::new());
            if !lib.files.is_empty() {
                for p in &under {
                    let Ok(rel) = p.strip_prefix(&root) else { continue };
                    let rel = util::posix(rel);
                    let hash = &hashes[**p];
                    match lib.files.get(&rel) {
                        Some(values) if !values.contains(hash) => changed.push(rel),
                        None if !known.contains(hash) => unrecorded.push(rel),
                        _ => {}
                    }
                }
                changed.sort();
                unrecorded.sort();
            }
            matches.insert(root.clone(), Match { library: lib.clone(), root, by_folder, same, total: under.len(), changed, unrecorded });
        }
    }
    let mut out: Vec<Match> = matches.into_values().collect();
    out.sort_by_key(|m| util::path_key(&m.root));
    out
}

/// SHA-256 of every source and header file under a folder, by path in it.
pub fn code_files(folder: &Path) -> Result<IndexMap<String, String>> {
    let mut out = IndexMap::new();
    for path in util::walk(folder) {
        let Ok(rel) = path.strip_prefix(folder) else { continue };
        if rel.components().any(|c| c.as_os_str().to_string_lossy().starts_with('.')) {
            continue;
        }
        if path.is_file() && CODE_SUFFIXES.contains(&util::suffix(&path).to_lowercase().as_str()) {
            out.insert(util::posix(rel), util::sha256_file(&path).map_err(|e| Error::io(&path, e))?);
        }
    }
    Ok(out)
}

/// One digest for a whole folder: SHA-256 over its code files' paths and
/// SHA-256s, sorted by path. Any file changed, added or removed changes it.
pub fn folder_digest(files: &IndexMap<String, String>) -> String {
    let mut lines: Vec<String> = files.iter().map(|(rel, sha)| format!("{rel}\t{sha}\n")).collect();
    lines.sort();
    util::sha256_bytes(lines.concat().as_bytes())
}

/// How a library's folder in a project compares with what the library list
/// records: every source and header file under it, compiled or not.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Drift {
    /// Recorded paths whose content is none of the recorded ones.
    pub changed: Vec<String>,
    /// Files the library list does not record (only told when a folder digest was recorded).
    pub added: Vec<String>,
    /// Recorded files not in the folder (only told when a folder digest was recorded).
    pub missing: Vec<String>,
    /// The folder's digest now.
    pub digest: String,
    /// The library list records folder digests, so a whole-folder check was possible.
    pub whole_folder: bool,
    /// The folder is one of the recorded copies, byte for byte.
    pub same_as_recorded: bool,
}

impl Drift {
    /// The folder differs from what was recorded.
    pub fn changed_since_recorded(&self) -> bool {
        !self.same_as_recorded && (!self.changed.is_empty() || self.whole_folder)
    }

    /// Short text for a table cell.
    pub fn short(&self) -> String {
        if self.same_as_recorded {
            return "unchanged".into();
        }
        if !self.changed_since_recorded() {
            return "no recorded file changed".into();
        }
        let mut parts = vec![format!("{} changed", self.changed.len())];
        if self.whole_folder {
            parts.push(format!("{} added", self.added.len()));
            parts.push(format!("{} missing", self.missing.len()));
        }
        parts.join(", ")
    }

    /// Longer text naming the files (at most five of each kind).
    pub fn detail(&self) -> String {
        let names = |what: &str, list: &[String]| -> Option<String> {
            if list.is_empty() {
                return None;
            }
            let mut shown = list.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
            if list.len() > 5 {
                shown += &format!(" and {} more", list.len() - 5);
            }
            Some(format!("{} {what} ({shown})", list.len()))
        };
        let parts: Vec<String> =
            [names("changed", &self.changed), names("added", &self.added), names("missing", &self.missing)].into_iter().flatten().collect();
        if parts.is_empty() {
            "the same files, but the folder is none of the recorded copies".into()
        } else {
            parts.join(", ")
        }
    }
}

/// Compare a library's folder with the library list. Added and missing files
/// count only for a library recorded with its whole folder (`folder_sha256`),
/// since one recorded from a scan's evidence lists only the compiled files.
pub fn drift(library: &Library, root: &Path) -> Result<Drift> {
    let files = code_files(root)?;
    let digest = folder_digest(&files);
    let whole_folder = !library.folder_sha256.is_empty();
    let mut out = Drift { same_as_recorded: library.folder_sha256.contains(&digest), digest, whole_folder, ..Default::default() };
    if out.same_as_recorded {
        return Ok(out);
    }
    for (rel, sha) in &files {
        match library.files.get(rel) {
            Some(values) if !values.contains(sha) => out.changed.push(rel.clone()),
            None if whole_folder => out.added.push(rel.clone()),
            _ => {}
        }
    }
    if whole_folder {
        out.missing = library.files.keys().filter(|rel| !files.contains_key(*rel)).cloned().collect();
    }
    out.changed.sort();
    out.added.sort();
    out.missing.sort();
    Ok(out)
}

/// A library file's details, in the order they are written.
#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub name: String,
    pub folders: Vec<String>,
    pub version: Option<String>,
    pub supplier: Option<String>,
    pub license: Option<String>,
    pub source: Option<String>,
    pub copied_on: Option<String>,
    pub purl: Option<String>,
    pub cpe: Option<String>,
    pub repo: Option<String>,
    pub commit: Option<String>,
    pub modified: Vec<String>,
    pub files: IndexMap<String, Vec<String>>,
    pub folder_sha256: Vec<String>,
    /// Prebuilt library file name -> SHA-256s (0.5.2).
    pub archives: IndexMap<String, Vec<String>>,
}

/// Write one library file; files map to one hash, or a list when copies differ.
pub fn write_library(path: &Path, entry: &Entry) -> Result<()> {
    let mut items: Vec<(String, Out)> = vec![("name".into(), Out::Str(entry.name.clone()))];
    if !entry.folders.is_empty() {
        items.push(("folders".into(), Out::List(entry.folders.clone())));
    }
    for (key, value) in [
        ("version", &entry.version),
        ("supplier", &entry.supplier),
        ("license", &entry.license),
        ("source", &entry.source),
        ("copied_on", &entry.copied_on),
        ("purl", &entry.purl),
        ("cpe", &entry.cpe),
        ("repo", &entry.repo),
        ("commit", &entry.commit),
    ] {
        if let Some(v) = value {
            items.push((key.into(), Out::Str(v.clone())));
        }
    }
    if !entry.modified.is_empty() {
        items.push(("modified".into(), Out::List(entry.modified.clone())));
    }
    if !entry.folder_sha256.is_empty() {
        items.push(("folder_sha256".into(), Out::List(entry.folder_sha256.clone())));
    }
    let mut files: Vec<(&String, &Vec<String>)> = entry.files.iter().collect();
    files.sort_by(|a, b| a.0.cmp(b.0));
    if !files.is_empty() {
        let map = files
            .into_iter()
            .map(|(rel, values)| (rel.clone(), if values.len() == 1 { Out::Str(values[0].clone()) } else { Out::List(values.clone()) }))
            .collect();
        items.push(("files".into(), Out::Map(map)));
    }
    let mut archives: Vec<(&String, &Vec<String>)> = entry.archives.iter().collect();
    archives.sort_by(|a, b| a.0.cmp(b.0));
    if !archives.is_empty() {
        let map = archives
            .into_iter()
            .map(|(file, values)| (file.clone(), if values.len() == 1 { Out::Str(values[0].clone()) } else { Out::List(values.clone()) }))
            .collect();
        items.push(("archives".into(), Out::Map(map)));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
    }
    let header = "# Flashwarden library: recognised in any project by its folder name or file hashes.\n\
                  # Written by 'flashwarden library'; edit the details freely. Running it again adds\n\
                  # the hashes of another copy (comments in this file are not kept).\n";
    std::fs::write(path, format!("{header}{}", yaml::dump(&items))).map_err(|e| Error::io(path, e))
}
