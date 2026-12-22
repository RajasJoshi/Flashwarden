// SPDX-License-Identifier: Apache-2.0
//! Which upstream version a copied library came from, by comparing file hashes.
//!
//! A fingerprint file holds, for each library, every version of every .c and
//! .h file in its upstream git history (main line only), as two short hashes:
//!
//! - text: the file with line endings and trailing spaces evened out;
//! - code: the file with comments, #include lines and all white space
//!   removed, so a copy whose include paths or comments were edited still
//!   matches.
//!
//! Each file version carries the range of upstream commits in which it was
//! current. A copy is placed where the most of its files were current at once.
//! That gives a range of commits, and the releases (tags) inside it. The
//! result is inferred, never observed: the version is not written in the files.
//!
//! Fingerprint files are built from a local clone with `flashwarden
//! fingerprints`, so a scan never needs the network.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use serde_json::{json, Value};

use crate::{util, Error, Result};

pub const FORMAT: &str = "flashwarden-fingerprints/1";
/// Files made before the rename to Flashwarden.
pub const OLD_FORMATS: [&str; 1] = ["mcusbom-fingerprints/1"];
/// The fingerprints that ship with Flashwarden: FreeModbus and libopencm3.
pub const BUNDLED: &[u8] = include_bytes!("../data/fingerprints.json.gz");
const SUFFIXES: [&str; 2] = [".c", ".h"];
/// A copy is placed with confidence when at least this many of its files, and
/// this share of the files that exist upstream, were current at the same commit.
pub const MIN_FILES: usize = 3;
pub const MIN_SHARE: f64 = 0.8;

static COMMENTS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?s)//[^\n]*|/\*.*?\*/|("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')"#).unwrap());
static INCLUDE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^[ \t]*#[ \t]*include\b[^\n]*").unwrap());
// Python's \s, which also counts the separators \x1c to \x1f.
static SPACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\s\x1c-\x1f]+").unwrap());

fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

fn short(text: &str) -> String {
    util::sha256_bytes(text.as_bytes())[..16].to_string()
}

/// (text hash, code hash) of a file's bytes. The code hash is None for a
/// file with no code left once comments and includes are gone.
pub fn hashes(data: &[u8]) -> (String, Option<String>) {
    let text = String::from_utf8_lossy(data).replace("\r\n", "\n").replace('\r', "\n");
    let mut lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches(py_space)).collect();
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    let plain = lines.join("\n");
    let code = COMMENTS.replace_all(&plain, |c: &regex::Captures| match c.get(1) {
        Some(s) if !s.as_str().is_empty() => s.as_str().to_string(),
        _ => " ".to_string(),
    });
    let code = INCLUDE.replace_all(&code, "");
    let code = SPACE.replace_all(&code, "");
    (short(&plain), if code.is_empty() { None } else { Some(short(&code)) })
}

// --- building a fingerprint file from a local clone

pub(crate) fn git(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = Command::new("git")
        .args(["-c", "core.hooksPath=/dev/null", "--no-optional-locks", "-C"])
        .arg(repo)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Error::msg(format!("git: {e}")))?;
    if !out.status.success() {
        return Err(Error::msg(format!(
            "Command 'git -C {} {}' returned non-zero exit status {}.",
            repo.display(),
            args.join(" "),
            out.status.code().unwrap_or(-1)
        )));
    }
    Ok(out.stdout)
}

/// Fingerprints of one library from a local git clone (bare or not).
pub fn build_package(repo: &Path, name: &str, url: Option<&str>, git_ref: &str) -> Result<Value> {
    let patterns: Vec<String> = SUFFIXES.iter().map(|s| format!("*{s}")).collect();
    let mut args = vec!["log", "--first-parent", "--reverse", "--no-renames", "-m", "--raw", "--no-abbrev", "--format=%x00%H %cs", git_ref, "--"];
    args.extend(patterns.iter().map(String::as_str));
    let log = String::from_utf8_lossy(&git(repo, &args)?).into_owned();
    let mut commits: Vec<(String, String)> = Vec::new();
    let mut current: IndexMap<String, (String, usize)> = IndexMap::new();
    let mut spans: Vec<(String, String, usize, usize)> = Vec::new(); // path, blob, first, last
    for line in log.split('\n') {
        if let Some(rest) = line.strip_prefix('\0') {
            let (sha, date) = rest.split_once(' ').unwrap_or((rest, ""));
            commits.push((sha.to_string(), date.to_string()));
            continue;
        }
        if !line.starts_with(':') {
            continue;
        }
        let Some((meta, path)) = line.split_once('\t') else { continue };
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if !SUFFIXES.iter().any(|s| path.ends_with(s)) || parts.len() < 5 {
            continue;
        }
        let (new, status) = (parts[3], parts[4]);
        let index = commits.len().saturating_sub(1);
        if let Some((blob, first)) = current.shift_remove(path) {
            if index > first {
                spans.push((path.to_string(), blob, first, index - 1));
            }
        }
        if status != "D" && !new.chars().all(|c| c == '0') {
            current.insert(path.to_string(), (new.to_string(), index));
        }
    }
    for (path, (blob, first)) in current {
        spans.push((path, blob, first, commits.len().saturating_sub(1)));
    }

    let blobs: Vec<String> = spans.iter().map(|s| s.1.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let content = cat(repo, &blobs)?;
    let paths: Vec<String> = spans.iter().map(|s| s.0.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let path_index: HashMap<&String, usize> = paths.iter().enumerate().map(|(i, p)| (p, i)).collect();
    spans.sort_by(|a, b| (&a.0, a.2).cmp(&(&b.0, b.2)));
    let entries: Vec<Value> = spans
        .iter()
        .map(|(path, blob, first, last)| {
            let (text, code) = &content[blob];
            json!([path_index[path], text, code, first, last])
        })
        .collect();

    let positions: HashMap<&String, usize> = commits.iter().enumerate().map(|(i, (sha, _))| (sha, i)).collect();
    let mut releases = serde_json::Map::new();
    let refs = String::from_utf8_lossy(&git(repo, &["for-each-ref", "refs/tags", "--format=%(refname:short) %(objectname) %(*objectname)"])?).into_owned();
    for line in util::splitlines(&refs) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some((tag, objects)) = words.split_first() else { continue };
        let Some(target) = objects.last() else { continue };
        // The last commit that changed a .c or .h file, on the tag's main line.
        let mut args = vec!["rev-list", "--first-parent", "-n", "1", target, "--"];
        args.extend(patterns.iter().map(String::as_str));
        let last = String::from_utf8_lossy(&git(repo, &args)?).trim().to_string();
        if let Some(&i) = positions.get(&last) {
            releases.insert(tag.to_string(), json!(i));
        }
    }
    Ok(json!({
        "name": name, "repo": url, "head": commits.last().map(|c| c.0.clone()),
        "commits": commits.iter().map(|(sha, date)| json!([&sha[..sha.len().min(12)], date])).collect::<Vec<_>>(),
        "releases": releases, "paths": paths, "files": entries,
    }))
}

fn cat(repo: &Path, blobs: &[String]) -> Result<HashMap<String, (String, Option<String>)>> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| Error::msg(format!("git: {e}")))?;
    let mut stdin = child.stdin.take().ok_or_else(|| Error::msg("git cat-file: no input"))?;
    let list: Vec<String> = blobs.to_vec();
    let writer = std::thread::spawn(move || {
        for blob in list {
            if stdin.write_all(format!("{blob}\n").as_bytes()).is_err() {
                break;
            }
        }
    });
    let mut stdout = child.stdout.take().ok_or_else(|| Error::msg("git cat-file: no output"))?;
    let mut data = Vec::new();
    stdout.read_to_end(&mut data).map_err(|e| Error::msg(format!("git cat-file: {e}")))?;
    let _ = writer.join();
    let _ = child.wait();
    let mut out = HashMap::new();
    let mut at = 0;
    for blob in blobs {
        let end = data[at..].iter().position(|&b| b == b'\n').map(|p| at + p).ok_or_else(|| Error::msg("git cat-file: short output"))?;
        let header = String::from_utf8_lossy(&data[at..end]).into_owned();
        let size: usize = header.split_whitespace().nth(2).and_then(|s| s.parse().ok()).ok_or_else(|| Error::msg(format!("git cat-file: {header}")))?;
        let body = &data[end + 1..end + 1 + size];
        out.insert(blob.clone(), hashes(body));
        at = end + 1 + size + 1;
    }
    Ok(out)
}

/// JSON with every non-ASCII character escaped, as Python's json.dumps writes it.
fn ascii_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut buf = [0u16; 2];
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

pub fn write(path: &Path, packages: &IndexMap<String, Value>) -> Result<()> {
    let data = ascii_escape(&serde_json::to_string(&json!({"format": FORMAT, "packages": packages})).unwrap_or_default());
    let file = std::fs::File::create(path).map_err(|e| Error::io(path, e))?;
    let mut encoder = flate2::write::GzEncoder::new(file, flate2::Compression::new(9));
    encoder.write_all(data.as_bytes()).map_err(|e| Error::io(path, e))?;
    encoder.finish().map_err(|e| Error::io(path, e))?;
    Ok(())
}

// --- reading and matching

/// A library's fingerprints, read from a fingerprint file.
#[derive(Clone, Debug)]
pub struct Package {
    pub name: String,
    pub repo: Option<String>,
    pub commits: Vec<(String, String)>,
    /// Tag -> commit index, in the file's order.
    pub releases: Vec<(String, usize)>,
    pub paths: Vec<String>,
    /// (path index, text hash, code hash, first commit, last commit)
    pub files: Vec<(usize, String, Option<String>, usize, usize)>,
    pub from: String,
    /// The local git clone it was read from, for fingerprints made on
    /// demand (`--repo`); None for fingerprint files.
    pub clone: Option<PathBuf>,
}

fn package_from(value: &Value, from: &str) -> Option<Package> {
    let commits = value
        .get("commits")?
        .as_array()?
        .iter()
        .map(|c| Some((c.get(0)?.as_str()?.to_string(), c.get(1)?.as_str()?.to_string())))
        .collect::<Option<Vec<_>>>()?;
    let releases = value
        .get("releases")
        .and_then(Value::as_object)
        .map(|r| r.iter().filter_map(|(k, v)| Some((k.clone(), v.as_u64()? as usize))).collect())
        .unwrap_or_default();
    let paths = value.get("paths")?.as_array()?.iter().map(|p| p.as_str().map(String::from)).collect::<Option<Vec<_>>>()?;
    let files = value
        .get("files")?
        .as_array()?
        .iter()
        .map(|e| {
            Some((
                e.get(0)?.as_u64()? as usize,
                e.get(1)?.as_str()?.to_string(),
                e.get(2).and_then(Value::as_str).map(String::from),
                e.get(3)?.as_u64()? as usize,
                e.get(4)?.as_u64()? as usize,
            ))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Package {
        name: value.get("name").map(crate::compiledb::py_str).unwrap_or_default(),
        repo: value.get("repo").and_then(Value::as_str).map(String::from),
        commits,
        releases,
        paths,
        files,
        from: from.to_string(),
        clone: None,
    })
}

/// A package from fingerprints made in memory (as `build_package` returns them).
pub fn package_from_value(value: &Value, from: &str) -> Option<Package> {
    package_from(value, from)
}

fn read_file(data: &[u8], gz: bool, shown: &str) -> Result<Value> {
    let mut text = String::new();
    if gz {
        flate2::read::GzDecoder::new(data).read_to_string(&mut text).map_err(|e| Error::msg(format!("{shown}: {e}")))?;
    } else {
        text = String::from_utf8(data.to_vec()).map_err(|e| Error::msg(format!("{shown}: {e}")))?;
    }
    serde_json::from_str(&text).map_err(|e| Error::msg(format!("{shown}: {e}")))
}

/// Fingerprint packages by library key. Files given later win per library.
pub fn load(extra: &[PathBuf], bundled: bool) -> Result<IndexMap<String, Package>> {
    let mut packages: IndexMap<String, Package> = IndexMap::new();
    let mut sources: Vec<(Vec<u8>, bool, String, String)> = Vec::new(); // data, gz, name, from
    if bundled {
        sources.push((BUNDLED.to_vec(), true, "fingerprints.json.gz".into(), "bundled with Flashwarden".into()));
    }
    for path in extra {
        let data = std::fs::read(path).map_err(|e| Error::io(path, e))?;
        let name = util::name(path);
        sources.push((data, util::suffix(path) == ".gz", name.clone(), name));
    }
    for (data, gz, name, from) in sources {
        let value = read_file(&data, gz, &name)?;
        let format = value.get("format").and_then(Value::as_str).unwrap_or("");
        if format != FORMAT && !OLD_FORMATS.contains(&format) {
            return Err(Error::msg(format!("{name}: not a Flashwarden fingerprint file ({FORMAT})")));
        }
        let listed = value.get("packages").and_then(Value::as_object).ok_or_else(|| Error::Key("packages".into()))?;
        for (key, package) in listed {
            let parsed = package_from(package, &from).ok_or_else(|| Error::msg(format!("{name}: package {key} is not readable")))?;
            packages.insert(key.clone(), parsed);
        }
    }
    Ok(packages)
}

#[derive(Clone, Debug)]
pub struct Match {
    pub library: String,
    /// Files of the copy compared (.c and .h).
    pub files: usize,
    /// Same text as an upstream version.
    pub identical: usize,
    /// Same code; comments, includes or spacing differ.
    pub same_code: usize,
    /// A file of that name exists upstream, but no version matches.
    pub changed: usize,
    /// No upstream file of that name or content.
    pub not_upstream: usize,
    /// Files current at once in the best commit range.
    pub best: usize,
    pub first: Option<(String, String)>,
    pub last: Option<(String, String)>,
    /// Tags inside the range.
    pub releases: Vec<String>,
    /// Newest release before the range.
    pub before: Option<String>,
    pub source: String,
    pub repo: Option<String>,
    /// Newest commit the fingerprints know.
    pub head: Option<(String, String)>,
    /// Files of the copy with a file of the same name upstream but no
    /// matching content: changed locally (sorted).
    pub changed_files: Vec<String>,
}

impl Match {
    pub fn comparable(&self) -> usize {
        self.identical + self.same_code + self.changed
    }

    pub fn confident(&self) -> bool {
        self.best >= MIN_FILES && self.best as f64 >= MIN_SHARE * self.comparable() as f64
    }

    /// The earliest release in the range, when the match is confident.
    pub fn version(&self) -> Option<String> {
        if !(self.confident() && !self.releases.is_empty()) {
            return None;
        }
        let first = &self.releases[0];
        let numbered = first.starts_with('v') && first[1..].chars().next().is_some_and(|c| c.is_ascii_digit());
        Some(if numbered { first[1..].to_string() } else { first.clone() })
    }

    pub fn describe(&self) -> String {
        let mut counts = format!(
            "{} of {} file(s) that exist upstream match one upstream state ({} identical, {} with the same code but other comments, includes or spacing; {} changed)",
            self.best,
            self.comparable(),
            self.identical,
            self.same_code,
            self.changed
        );
        if self.not_upstream > 0 {
            counts += &format!("; {} file(s) are not in upstream", self.not_upstream);
        }
        let repo = self.repo.clone().unwrap_or_else(|| self.library.clone());
        if self.best == 0 {
            return format!(
                "none of the {} file(s) matches any version in the upstream history of {repo} ({} have an upstream file of the same name; {} are not in upstream)",
                self.files, self.changed, self.not_upstream
            );
        }
        let (first, last) = (self.first.clone().unwrap_or_default(), self.last.clone().unwrap_or_default());
        let span =
            if first == last { format!("commit {} ({})", first.0, first.1) } else { format!("commits {} ({}) to {} ({})", first.0, first.1, last.0, last.1) };
        let mut place = format!("{span} of {repo}");
        if !self.releases.is_empty() {
            place += &format!(", which includes release {}", self.releases.join(", "));
        } else if let Some(b) = &self.before {
            place += &format!(", after release {b}");
        }
        if self.head.is_some() && self.last == self.head {
            place += &format!(" (newest commit in the fingerprints, from {})", self.source);
        }
        format!("{counts}; best match: {place}")
    }
}

/// Place a copy, given as (name, bytes) of its .c and .h files, in a
/// library's history. None if no file of it is a .c or .h file.
pub fn match_copy(package: &Package, library: &str, files: &[(String, Vec<u8>)]) -> Option<Match> {
    let files: Vec<&(String, Vec<u8>)> = files.iter().filter(|(n, _)| SUFFIXES.iter().any(|s| n.ends_with(s))).collect();
    if files.is_empty() {
        return None;
    }
    let paths = &package.paths;
    let mut by_text: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_code: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, entry) in package.files.iter().enumerate() {
        by_text.entry(entry.1.as_str()).or_default().push(i);
        if let Some(code) = &entry.2 {
            if !code.is_empty() {
                by_code.entry(code.as_str()).or_default().push(i);
            }
        }
    }
    let base_name = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let names: HashSet<String> = paths.iter().map(|p| base_name(p)).collect();
    let count = package.commits.len();
    let mut cover = vec![0i64; count + 1];
    let (mut identical, mut same_code, mut changed, mut not_upstream) = (0, 0, 0, 0);
    let mut changed_files: Vec<String> = Vec::new();
    for (name, data) in &files {
        let (text, code) = hashes(data);
        let base = base_name(name);
        let hits: &Vec<usize> = if let Some(h) = by_text.get(text.as_str()) {
            identical += 1;
            h
        } else if let Some(h) = code.as_deref().and_then(|c| by_code.get(c)) {
            same_code += 1;
            h
        } else if names.contains(&base) {
            changed += 1;
            changed_files.push(name.clone());
            continue;
        } else {
            not_upstream += 1;
            continue;
        };
        let named: Vec<usize> = hits.iter().copied().filter(|&h| base_name(&paths[package.files[h].0]) == base).collect();
        let chosen: Vec<usize> = if named.is_empty() { hits.clone() } else { named };
        let mut marks = vec![0i64; count + 1];
        for h in chosen {
            let (_, _, _, first, last) = package.files[h];
            if first <= count {
                marks[first] += 1;
            }
            if last < count {
                marks[last + 1] -= 1;
            }
        }
        let mut running = 0;
        for index in 0..count {
            // one count per file, over the union of its ranges
            running += marks[index];
            if running > 0 {
                cover[index] += 1;
                cover[index + 1] -= 1;
            }
        }
    }
    let mut totals = Vec::with_capacity(count);
    let mut running = 0i64;
    for value in cover.iter().take(count) {
        running += value;
        totals.push(running);
    }
    let best = totals.iter().copied().max().unwrap_or(0).max(0) as usize;
    let mut result = Match {
        library: library.to_string(),
        files: files.len(),
        identical,
        same_code,
        changed,
        not_upstream,
        best: 0,
        first: None,
        last: None,
        releases: Vec::new(),
        before: None,
        source: package.from.clone(),
        repo: package.repo.clone(),
        head: package.commits.last().cloned(),
        changed_files: Vec::new(),
    };
    changed_files.sort();
    result.changed_files = changed_files;
    if identical + same_code > 0 && best > 0 {
        let at: Vec<usize> = totals.iter().enumerate().filter(|(_, &v)| v as usize == best).map(|(i, _)| i).collect();
        let (first, last) = (at[0], at[at.len() - 1]);
        let mut releases: Vec<(String, usize)> =
            package.releases.iter().filter(|(_, i)| first <= *i && *i <= last && totals.get(*i).is_some_and(|&t| t as usize == best)).cloned().collect();
        releases.sort_by_key(|(_, i)| *i);
        // max() keeps the first of equal ones, as Python's max does.
        let mut before: Option<(String, usize)> = None;
        for (tag, i) in &package.releases {
            if *i < first && before.as_ref().is_none_or(|b| *i > b.1) {
                before = Some((tag.clone(), *i));
            }
        }
        result.best = best;
        result.first = package.commits.get(first).cloned();
        result.last = package.commits.get(last).cloned();
        result.releases = releases.into_iter().map(|r| r.0).collect();
        result.before = before.map(|b| b.0);
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_fingerprints_cover_freemodbus_and_libopencm3() {
        let prints = load(&[], true).unwrap();
        assert!(prints.contains_key("freemodbus") && prints.contains_key("libopencm3"));
        for package in prints.values() {
            assert!(!package.commits.is_empty() && !package.files.is_empty());
        }
    }

    #[test]
    fn code_hash_ignores_comments_includes_and_spacing() {
        let a = hashes(b"#include \"a.h\"\n/* x */ int f(void) { return 1; } // y\n");
        let b = hashes(b"#include <b.h>\r\nint   f(void)\n{\n  return 1;\n}\n\n\n");
        assert_eq!(a.1, b.1);
        assert_ne!(a.0, b.0);
        assert_eq!(hashes(b"// only a comment\n").1, None);
    }

    #[test]
    fn a_confident_match_names_the_files_changed_from_upstream() {
        let files: Vec<(String, Vec<u8>)> = (1..=5).map(|i| (format!("f{i}.c"), format!("int f{i}(void) {{ return {i}; }}\n").into_bytes())).collect();
        let package = Package {
            name: "lib".into(),
            repo: Some("https://example.org/lib".into()),
            commits: vec![("aaaaaaaaaaaa".into(), "2020-01-01".into())],
            releases: vec![("v1.0".into(), 0)],
            paths: files.iter().map(|f| f.0.clone()).collect(),
            files: files.iter().enumerate().map(|(i, (_, d))| (i, hashes(d).0, hashes(d).1, 0, 0)).collect(),
            from: "test".into(),
            clone: None,
        };
        let mut copy = files.clone();
        copy[3].1 = b"int f4(void) { return 44; }\n".to_vec();
        let found = match_copy(&package, "lib", &copy).unwrap();
        assert!(found.confident());
        assert_eq!(found.changed_files, ["f4.c"]);
        assert_eq!(found.version().as_deref(), Some("1.0"));
    }
}
