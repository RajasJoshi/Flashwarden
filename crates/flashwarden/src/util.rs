// SPDX-License-Identifier: Apache-2.0
//! Small helpers: reading text the way the reports expect it, paths, hashes,
//! glob patterns, running programs and writing JSON.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use regex::Regex;
use sha2::{Digest, Sha256, Sha512};

/// Text of a file: invalid UTF-8 replaced, line ends made `\n`.
pub fn read_text(path: &Path) -> io::Result<String> {
    let data = fs::read(path)?;
    Ok(text_of(&data))
}

/// Text of a file, or "" when it cannot be read.
pub fn read_text_or_empty(path: &Path) -> String {
    read_text(path).unwrap_or_default()
}

/// Bytes as text: invalid UTF-8 replaced, `\r\n` and `\r` made `\n`.
pub fn text_of(data: &[u8]) -> String {
    let text = String::from_utf8_lossy(data);
    if !text.contains('\r') {
        return text.into_owned();
    }
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// The first `n` characters of a text.
pub fn head(text: &str, n: usize) -> &str {
    match text.char_indices().nth(n) {
        Some((at, _)) => &text[..at],
        None => text,
    }
}

/// Byte offset `n` characters after `start` (or the end).
pub fn after_chars(text: &str, start: usize, n: usize) -> usize {
    match text[start..].char_indices().nth(n) {
        Some((at, _)) => start + at,
        None => text.len(),
    }
}

/// Number of characters.
pub fn chars(text: &str) -> usize {
    text.chars().count()
}

/// Lines as Python's str.splitlines() gives them.
pub fn splitlines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut iter = text.char_indices().peekable();
    while let Some((i, c)) = iter.next() {
        let breaks = matches!(c, '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}');
        if breaks {
            out.push(&text[start..i]);
            let mut end = i + c.len_utf8();
            if c == '\r' {
                if let Some(&(_, '\n')) = iter.peek() {
                    iter.next();
                    end += 1;
                }
            }
            start = end;
        }
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// Python's str.strip(chars).
pub fn strip_chars<'a>(text: &'a str, set: &str) -> &'a str {
    text.trim_matches(|c| set.contains(c))
}

// --- paths ------------------------------------------------------------------

/// An absolute path with symbolic links resolved and `.` and `..` removed, as
/// Python's Path.resolve() gives it; the part that does not exist is kept.
pub fn resolve(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() { path.to_path_buf() } else { std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")).join(path) };
    let mut seen = HashMap::new();
    realpath(&absolute, &mut seen, 0)
}

fn realpath(path: &Path, seen: &mut HashMap<PathBuf, Option<PathBuf>>, depth: usize) -> PathBuf {
    let mut out = PathBuf::from("/");
    for part in path.components() {
        match part {
            Component::RootDir | Component::Prefix(_) | Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => {
                let next = out.join(name);
                match fs::symlink_metadata(&next) {
                    Ok(meta) if meta.file_type().is_symlink() && depth < 40 => {
                        if let Some(Some(done)) = seen.get(&next) {
                            out = done.clone();
                            continue;
                        }
                        let target = match fs::read_link(&next) {
                            Ok(t) => t,
                            Err(_) => {
                                out = next;
                                continue;
                            }
                        };
                        let joined = if target.is_absolute() { target } else { out.join(target) };
                        seen.insert(next.clone(), None);
                        let resolved = realpath(&joined, seen, depth + 1);
                        seen.insert(next, Some(resolved.clone()));
                        out = resolved;
                    }
                    _ => out = next,
                }
            }
        }
    }
    out
}

/// A path joined to a base unless it is absolute, then resolved.
pub fn resolve_in(base: &Path, path: &Path) -> PathBuf {
    resolve(&base.join(path))
}

/// path == parent, or parent is one of its folders (compared as written).
pub fn inside(path: &Path, parent: &Path) -> bool {
    path.starts_with(parent)
}

pub fn relative_to(path: &Path, base: &Path) -> Option<PathBuf> {
    path.strip_prefix(base).ok().map(|p| p.to_path_buf())
}

pub fn posix(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// A relative path as Python's as_posix() writes it: "." for an empty one.
pub fn rel_posix(path: &Path) -> String {
    let text = posix(path);
    if text.is_empty() {
        ".".into()
    } else {
        text
    }
}

pub fn name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Python's Path.suffix: ".c" of "x.c", "" of "x", ".bashrc" or "x.".
pub fn suffix(path: &Path) -> String {
    let n = name(path);
    match n.rfind('.') {
        Some(i) if i > 0 && i + 1 < n.len() => n[i..].to_string(),
        _ => String::new(),
    }
}

/// Python's Path.stem.
pub fn stem(path: &Path) -> String {
    let n = name(path);
    let s = suffix(path);
    n[..n.len() - s.len()].to_string()
}

/// Python's Path.with_suffix(): the suffix replaced (or added; "" removes it).
pub fn with_suffix(path: &Path, new: &str) -> PathBuf {
    let n = stem(path);
    path.with_file_name(format!("{n}{new}"))
}

/// Python's os.path.commonpath for absolute paths.
pub fn commonpath(paths: &[PathBuf]) -> PathBuf {
    let mut iter = paths.iter();
    let Some(first) = iter.next() else { return PathBuf::from("/") };
    let mut common: Vec<Component> = first.components().filter(|c| !matches!(c, Component::CurDir)).collect();
    for path in iter {
        let parts: Vec<Component> = path.components().filter(|c| !matches!(c, Component::CurDir)).collect();
        let same = common.iter().zip(parts.iter()).take_while(|(a, b)| a == b).count();
        common.truncate(same);
    }
    let mut out = PathBuf::new();
    for part in common {
        out.push(part.as_os_str());
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Sort key for paths as Python 3.12+ orders them: by their text.
pub fn path_key(path: &Path) -> Vec<u8> {
    path.as_os_str().as_encoded_bytes().to_vec()
}

pub fn sort_paths(paths: &mut [PathBuf]) {
    paths.sort_by(|a, b| a.as_os_str().as_encoded_bytes().cmp(b.as_os_str().as_encoded_bytes()));
}

pub fn is_file(path: &Path) -> bool {
    path.is_file()
}

/// The entries of a folder, sorted by name; empty when it cannot be read.
pub fn list_dir(folder: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = match fs::read_dir(folder) {
        Ok(entries) => entries.filter_map(|e| e.ok()).map(|e| e.path()).collect(),
        Err(_) => Vec::new(),
    };
    sort_paths(&mut out);
    out
}

/// Every file and folder below a folder (not following links to folders),
/// sorted as Python sorts paths.
pub fn walk(folder: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![folder.to_path_buf()];
    while let Some(here) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&here) {
            for entry in entries.flatten() {
                let path = entry.path();
                let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
                if is_dir {
                    stack.push(path.clone());
                }
                out.push(path);
            }
        }
    }
    sort_paths(&mut out);
    out
}

/// Files below a folder whose name matches a glob pattern, sorted.
pub fn rglob(folder: &Path, pattern: &str) -> Vec<PathBuf> {
    walk(folder).into_iter().filter(|p| p.is_file() && fnmatchcase(&name(p), pattern)).collect()
}

/// Files directly in a folder whose name matches a glob pattern, sorted.
pub fn glob(folder: &Path, pattern: &str) -> Vec<PathBuf> {
    list_dir(folder).into_iter().filter(|p| fnmatchcase(&name(p), pattern)).collect()
}

/// Your home folder.
pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

/// A path for people: under your home folder as ~/...
pub fn shown(path: &Path) -> String {
    let full = resolve(path);
    let home = resolve(&home());
    match full.strip_prefix(&home) {
        Ok(rest) => format!("~/{}", rel_posix(rest)),
        Err(_) => posix(path),
    }
}

// --- glob patterns ----------------------------------------------------------

static PATTERNS: Mutex<Option<HashMap<String, Regex>>> = Mutex::new(None);

/// Python's fnmatch.translate.
pub fn translate(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::from("(?s)^(?:");
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        match c {
            '*' => {
                while i < chars.len() && chars[i] == '*' {
                    i += 1;
                }
                out.push_str(".*");
            }
            '?' => out.push('.'),
            '[' => {
                let mut j = i;
                if j < chars.len() && chars[j] == '!' {
                    j += 1;
                }
                if j < chars.len() && chars[j] == ']' {
                    j += 1;
                }
                while j < chars.len() && chars[j] != ']' {
                    j += 1;
                }
                if j >= chars.len() {
                    out.push_str("\\[");
                } else {
                    let mut stuff: String = chars[i..j].iter().collect();
                    i = j + 1;
                    if stuff.is_empty() {
                        out.push_str("(?!)");
                        continue;
                    }
                    stuff = stuff.replace('\\', "\\\\").replace('[', "\\[").replace('&', "\\&").replace('~', "\\~");
                    if let Some(rest) = stuff.strip_prefix('!') {
                        stuff = format!("^{rest}");
                    } else if stuff.starts_with('^') {
                        stuff = format!("\\{stuff}");
                    }
                    if stuff == "!" {
                        out.push('.');
                    } else {
                        out.push('[');
                        out.push_str(&stuff);
                        out.push(']');
                    }
                }
            }
            _ => out.push_str(&regex::escape(&c.to_string())),
        }
    }
    out.push_str(")$");
    out
}

/// Python's fnmatch.fnmatchcase (and fnmatch on POSIX).
pub fn fnmatchcase(name: &str, pattern: &str) -> bool {
    let mut guard = PATTERNS.lock().unwrap_or_else(|e| e.into_inner());
    let cache = guard.get_or_insert_with(HashMap::new);
    if !cache.contains_key(pattern) {
        let re = Regex::new(&translate(pattern)).unwrap_or_else(|_| Regex::new(r"[^\s\S]").unwrap());
        cache.insert(pattern.to_string(), re);
    }
    cache[pattern].is_match(name)
}

// --- hashes -----------------------------------------------------------------

pub fn hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn sha256_bytes(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn digest_file<D: Digest>(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = D::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    digest_file::<Sha256>(path)
}

pub fn sha512_file(path: &Path) -> io::Result<String> {
    digest_file::<Sha512>(path)
}

// --- programs ---------------------------------------------------------------

/// shutil.which: a program on the PATH given (or the environment's).
pub fn which(program: &str, path: Option<&str>) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let executable = |p: &Path| p.is_file() && fs::metadata(p).map(|m| m.permissions().mode() & 0o111 != 0).unwrap_or(false);
    if program.contains('/') {
        let p = PathBuf::from(program);
        return if executable(&p) { Some(p) } else { None };
    }
    let search: OsString = match path {
        Some(p) => p.into(),
        None => std::env::var_os("PATH").unwrap_or_default(),
    };
    for folder in std::env::split_paths(&search) {
        let folder = if folder.as_os_str().is_empty() { PathBuf::from(".") } else { folder };
        let candidate = folder.join(program);
        if executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Run a program and wait for it, at most `timeout`; None when it cannot be
/// started or takes too long (it is then stopped).
pub fn run(command: &mut Command, timeout: Option<Duration>) -> Option<Output> {
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().ok()?;
    let mut out_pipe = child.stdout.take()?;
    let mut err_pipe = child.stderr.take()?;
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.read_to_end(&mut buf);
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.read_to_end(&mut buf);
        buf
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if let Some(limit) = timeout {
                    if start.elapsed() > limit {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = out_thread.join();
                        let _ = err_thread.join();
                        return None;
                    }
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    Some(Output {
        code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

// --- JSON -------------------------------------------------------------------

struct PyFormatter {
    indent: Vec<u8>,
    level: usize,
    has_value: bool,
    ascii: bool,
}

impl PyFormatter {
    fn newline<W: ?Sized + io::Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(b"\n")?;
        for _ in 0..self.level {
            w.write_all(&self.indent)?;
        }
        Ok(())
    }
}

impl serde_json::ser::Formatter for PyFormatter {
    fn begin_array<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.level += 1;
        self.has_value = false;
        w.write_all(b"[")
    }
    fn end_array<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.level -= 1;
        if self.has_value {
            self.newline(w)?;
        }
        w.write_all(b"]")
    }
    fn begin_array_value<W: ?Sized + io::Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        if !first {
            w.write_all(b",")?;
        }
        self.newline(w)
    }
    fn end_array_value<W: ?Sized + io::Write>(&mut self, _w: &mut W) -> io::Result<()> {
        self.has_value = true;
        Ok(())
    }
    fn begin_object<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.level += 1;
        self.has_value = false;
        w.write_all(b"{")
    }
    fn end_object<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        self.level -= 1;
        if self.has_value {
            self.newline(w)?;
        }
        w.write_all(b"}")
    }
    fn begin_object_key<W: ?Sized + io::Write>(&mut self, w: &mut W, first: bool) -> io::Result<()> {
        if !first {
            w.write_all(b",")?;
        }
        self.newline(w)
    }
    fn begin_object_value<W: ?Sized + io::Write>(&mut self, w: &mut W) -> io::Result<()> {
        w.write_all(b": ")
    }
    fn end_object_value<W: ?Sized + io::Write>(&mut self, _w: &mut W) -> io::Result<()> {
        self.has_value = true;
        Ok(())
    }
    fn write_string_fragment<W: ?Sized + io::Write>(&mut self, w: &mut W, fragment: &str) -> io::Result<()> {
        if !self.ascii || fragment.is_ascii() {
            return w.write_all(fragment.as_bytes());
        }
        let mut buf = [0u16; 2];
        for c in fragment.chars() {
            if c.is_ascii() {
                w.write_all(&[c as u8])?;
            } else {
                for unit in c.encode_utf16(&mut buf) {
                    write!(w, "\\u{:04x}", unit)?;
                }
            }
        }
        Ok(())
    }
}

/// JSON as Python's json.dumps(value, indent=N, ensure_ascii=ascii) writes it.
pub fn dumps(value: &serde_json::Value, indent: usize, ascii: bool) -> String {
    use serde::Serialize;
    let mut out = Vec::new();
    let formatter = PyFormatter { indent: vec![b' '; indent], level: 0, has_value: false, ascii };
    let mut ser = serde_json::Serializer::with_formatter(&mut out, formatter);
    value.serialize(&mut ser).expect("JSON values always serialise");
    String::from_utf8(out).expect("JSON output is UTF-8")
}

// --- time -------------------------------------------------------------------

/// Days since 1970-01-01 -> (year, month, day).
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Seconds since the epoch as 2026-12-20T17:02:00Z.
pub fn utc_iso(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60)
}

pub fn now_seconds() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn valid_date(year: i64, month: u32, day: u32) -> bool {
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month as usize - 1];
    day <= days
}

/// A YYYY-MM-DD date that exists.
pub fn iso_date(text: &str) -> bool {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let (Ok(y), Ok(m), Ok(d)) = (text[..4].parse::<i64>(), text[5..7].parse::<u32>(), text[8..].parse::<u32>()) else {
        return false;
    };
    text[..4].bytes().all(|c| c.is_ascii_digit()) && valid_date(y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_style_json() {
        let v = serde_json::json!({"a": [1, {"b": []}], "c": {}, "d": "é"});
        assert_eq!(dumps(&v, 1, true), "{\n \"a\": [\n  1,\n  {\n   \"b\": []\n  }\n ],\n \"c\": {},\n \"d\": \"\\u00e9\"\n}");
        assert_eq!(dumps(&serde_json::json!(["😀"]), 2, true), "[\n  \"\\ud83d\\ude00\"\n]");
        assert_eq!(dumps(&serde_json::json!(["é"]), 2, false), "[\n  \"é\"\n]");
    }

    #[test]
    fn globs_as_python_writes_them() {
        assert!(fnmatchcase("Core/Src/main.c", "Core/*"));
        assert!(fnmatchcase("a.map", "*.map"));
        assert!(!fnmatchcase("a.mapx", "*.map"));
        assert!(fnmatchcase("GPL-2.0-only", "GPL-*"));
        assert!(fnmatchcase("x1", "x[0-9]"));
        assert!(!fnmatchcase("xa", "x[!a-z]"));
        assert!(fnmatchcase("[", "["));
    }

    #[test]
    fn path_parts() {
        assert_eq!(suffix(Path::new("a/b.tar.gz")), ".gz");
        assert_eq!(suffix(Path::new(".bashrc")), "");
        assert_eq!(stem(Path::new("x/main.c")), "main");
        assert_eq!(with_suffix(Path::new("x/main.o"), ".d"), PathBuf::from("x/main.d"));
        assert_eq!(commonpath(&[PathBuf::from("/a/b/c"), PathBuf::from("/a/b/d")]), PathBuf::from("/a/b"));
        assert_eq!(resolve(Path::new("/a/b/../c/./d")), PathBuf::from("/a/c/d"));
    }

    #[test]
    fn lines_and_dates() {
        assert_eq!(splitlines("a\r\nb\rc\n\nd"), vec!["a", "b", "c", "", "d"]);
        assert_eq!(utc_iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_iso(1_798_822_920), "2027-01-01T17:02:00Z");
        assert!(iso_date("2024-02-29") && !iso_date("2023-02-29") && !iso_date("2023-1-01"));
        assert_eq!(head("añb", 2), "añ");
    }
}
