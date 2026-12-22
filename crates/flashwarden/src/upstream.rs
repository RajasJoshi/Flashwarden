// SPDX-License-Identifier: Apache-2.0
//! Matching a copied library against an upstream git repository, on demand.
//!
//! `flashwarden library NAME --repo URL` and `flashwarden scan --repo
//! NAME=URL` compare a copy's files with the whole history of one repository
//! you name, the same way the bundled fingerprints do, and nothing is kept
//! but a bare clone in your cache folder. There is no fingerprint database to
//! build or update.
//!
//! What a confident match gives, all read from the clone (no web API): the
//! upstream commit, the release (tag) if one is in range, the licence of the
//! repository at that commit, and for GitHub repositories a package URL and a
//! download address.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

use regex::Regex;

use crate::fingerprints::{self, Package};
use crate::identify;
use crate::{util, Error, Result};

static GITHUB: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:https?://|ssh://git@|git@|git://)(?:www\.)?github\.com[:/]([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+?)(?:\.git)?/?$").unwrap());
static USERINFO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([a-z][a-z0-9+.-]*://)[^/@]*@").unwrap());

/// A repository to compare with: a local clone, and the address it is known by.
#[derive(Clone, Debug)]
pub struct Repo {
    pub dir: PathBuf,
    /// Address to record: the URL given, or the local clone's origin.
    pub url: Option<String>,
}

/// $XDG_CACHE_HOME/flashwarden/repos, or ~/.cache/flashwarden/repos.
pub fn cache_dir() -> PathBuf {
    let base = std::env::var("XDG_CACHE_HOME").unwrap_or_default();
    let base = if !base.trim().is_empty() && Path::new(&base).is_absolute() { PathBuf::from(base) } else { util::home().join(".cache") };
    base.join("flashwarden").join("repos")
}

/// The address without a user name or password in it.
pub fn clean_url(url: &str) -> String {
    let url = url.trim();
    if url.starts_with("ssh://") {
        return url.to_string(); // ssh://git@host/... names a login, not a secret
    }
    USERINFO.replace(url, "$1").into_owned()
}

/// Looks like a git address rather than a folder.
pub fn is_url(text: &str) -> bool {
    text.contains("://") || Regex::new(r"^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:").unwrap().is_match(text)
}

/// (owner, repository) of a GitHub address.
pub fn github(url: &str) -> Option<(String, String)> {
    GITHUB.captures(url.trim()).map(|c| (c[1].to_string(), c[2].to_string()))
}

fn run_git(args: &[&std::ffi::OsStr]) -> std::result::Result<(), String> {
    let out = Command::new("git")
        .args(["-c", "core.hooksPath=/dev/null"])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().lines().last().unwrap_or("git failed").to_string())
    }
}

/// A local folder as it is, or a URL cloned (bare) into the cache folder and
/// fetched again each time. If the fetch fails, the copy already there is
/// used and a note says so.
pub fn open(given: &str, notes: &mut Vec<String>) -> Result<Repo> {
    let given = given.trim();
    if given.is_empty() || given.starts_with('-') {
        return Err(Error::msg(format!("--repo: '{given}' is not a git address or folder")));
    }
    let folder = Path::new(given);
    if folder.is_dir() {
        let dir = util::resolve(folder);
        fingerprints::git(&dir, &["rev-parse", "--git-dir"]).map_err(|_| Error::msg(format!("--repo: {} is not a git repository", dir.display())))?;
        let url =
            fingerprints::git(&dir, &["remote", "get-url", "origin"]).ok().map(|o| clean_url(String::from_utf8_lossy(&o).trim())).filter(|u| !u.is_empty());
        return Ok(Repo { dir, url });
    }
    if !is_url(given) {
        return Err(Error::msg(format!("--repo: {given} is neither a folder nor a git address")));
    }
    let url = clean_url(given);
    let slug: String =
        Regex::new(r"[^A-Za-z0-9]+").unwrap().replace_all(url.split("://").last().unwrap_or(&url), "-").trim_matches('-').chars().take(60).collect();
    let dir = cache_dir().join(format!("{slug}-{}.git", &util::sha256_bytes(url.as_bytes())[..12]));
    if dir.join("HEAD").is_file() {
        let fetched = run_git(&[
            "-C".as_ref(),
            dir.as_os_str(),
            "fetch".as_ref(),
            "--quiet".as_ref(),
            "--prune".as_ref(),
            "--tags".as_ref(),
            "--".as_ref(),
            given.as_ref(),
            "+refs/heads/*:refs/heads/*".as_ref(),
        ]);
        if let Err(e) = fetched {
            notes.push(format!("could not update the cached clone of {url} ({e}); using the copy in {}", dir.display()));
        }
    } else {
        std::fs::create_dir_all(cache_dir()).map_err(|e| Error::io(&cache_dir(), e))?;
        let partial = dir.with_extension("partial");
        let _ = std::fs::remove_dir_all(&partial);
        run_git(&["clone".as_ref(), "--bare".as_ref(), "--quiet".as_ref(), "--".as_ref(), given.as_ref(), partial.as_os_str()])
            .map_err(|e| Error::msg(format!("--repo: could not clone {url}: {e}")))?;
        std::fs::rename(&partial, &dir).map_err(|e| Error::io(&dir, e))?;
    }
    Ok(Repo { dir, url: Some(url) })
}

/// Fingerprints of a repository's history, made in memory.
pub fn package(repo: &Repo, name: &str, git_ref: &str) -> Result<Package> {
    if git_ref.starts_with('-') {
        return Err(Error::msg(format!("--ref: '{git_ref}' is not a branch, tag or commit")));
    }
    let value = fingerprints::build_package(&repo.dir, name, repo.url.as_deref(), git_ref)?;
    let from = repo.url.clone().unwrap_or_else(|| util::shown(&repo.dir));
    let mut package =
        fingerprints::package_from_value(&value, &from).ok_or_else(|| Error::msg(format!("{from}: no history of .c or .h files at {git_ref}")))?;
    if package.commits.is_empty() {
        return Err(Error::msg(format!("{from}: no commit at {git_ref} changes a .c or .h file")));
    }
    package.clone = Some(repo.dir.clone());
    Ok(package)
}

/// Where a confident match places a copy, with what the clone says about it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Origin {
    pub url: Option<String>,
    /// Full hash of the first commit at which the copy's files were current.
    pub commit: String,
    pub date: String,
    /// Full hash of the last such commit.
    pub last_commit: String,
    pub release: Option<String>,
    /// The release without a leading v, as the version.
    pub version: Option<String>,
    /// Of the repository at that commit, from its LICENSE (or COPYING) file.
    pub license: Option<String>,
    pub license_file: Option<String>,
    /// pkg:github/owner/repo@tag (or @commit), for GitHub repositories.
    pub purl: Option<String>,
    /// A source archive of that release or commit (GitHub), else the repository.
    pub download: Option<String>,
}

fn full_commit(dir: &Path, short: &str) -> String {
    fingerprints::git(dir, &["rev-parse", "--verify", "--quiet", &format!("{short}^{{commit}}")])
        .map(|o| String::from_utf8_lossy(&o).trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| short.to_string())
}

/// The licence of a repository at a commit, from its licence file at the top.
pub fn license_at(dir: &Path, commit: &str) -> Option<(String, String)> {
    let names = String::from_utf8_lossy(&fingerprints::git(dir, &["ls-tree", "--name-only", commit]).ok()?).into_owned();
    let present: Vec<&str> = names.lines().collect();
    for wanted in identify::LICENSE_FILES {
        let Some(name) = present.iter().find(|n| n.eq_ignore_ascii_case(wanted)) else { continue };
        let Ok(body) = fingerprints::git(dir, &["cat-file", "blob", &format!("{commit}:{name}")]) else { continue };
        if let Some(found) = identify::license_from_text(util::head(&String::from_utf8_lossy(&body), 8000)) {
            return Some((found, name.to_string()));
        }
    }
    None
}

/// What a confident match says about where a copy came from; None if the
/// match is not confident or the package was not read from a clone.
pub fn origin(package: &Package, found: &fingerprints::Match) -> Option<Origin> {
    let dir = package.clone.as_ref()?;
    if !found.confident() {
        return None;
    }
    let (first, date) = found.first.clone()?;
    let commit = full_commit(dir, &first);
    let last_commit = found.last.as_ref().map(|l| full_commit(dir, &l.0)).unwrap_or_else(|| commit.clone());
    let release = found.releases.first().cloned();
    let (license, license_file) = match license_at(dir, &commit) {
        Some((l, f)) => (Some(l), Some(f)),
        None => (None, None),
    };
    let url = package.repo.clone();
    let mut out = Origin { url: url.clone(), commit, date, last_commit, version: found.version(), release, license, license_file, ..Default::default() };
    match url.as_deref().and_then(github) {
        Some((owner, name)) => {
            let at = out.release.clone().unwrap_or_else(|| out.commit.clone());
            out.purl = Some(format!("pkg:github/{owner}/{name}@{at}"));
            out.download = Some(match &out.release {
                Some(tag) => format!("https://github.com/{owner}/{name}/archive/refs/tags/{tag}.tar.gz"),
                None => format!("https://github.com/{owner}/{name}/archive/{}.tar.gz", out.commit),
            });
        }
        None => out.download = url.filter(|u| u.starts_with("https://") || u.starts_with("http://")),
    }
    Some(out)
}

impl Origin {
    /// "commit abc123def456 (2021-03-02) of URL, release v1.6"
    pub fn describe(&self) -> String {
        let mut text = format!("commit {} ({})", &self.commit[..self.commit.len().min(12)], self.date);
        if let Some(url) = &self.url {
            text += &format!(" of {url}");
        }
        if let Some(r) = &self.release {
            text += &format!(", release {r}");
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_addresses_and_clean_urls() {
        assert_eq!(github("https://github.com/cwalter-at/freemodbus.git"), Some(("cwalter-at".into(), "freemodbus".into())));
        assert_eq!(github("git@github.com:libopencm3/libopencm3.git"), Some(("libopencm3".into(), "libopencm3".into())));
        assert_eq!(github("https://gitlab.com/a/b"), None);
        assert_eq!(clean_url("https://me:secret@git.example.org/c_lib.git"), "https://git.example.org/c_lib.git");
        assert_eq!(clean_url("ssh://git@git.example.org/c_lib.git"), "ssh://git@git.example.org/c_lib.git");
        assert!(is_url("git@github.com:a/b.git") && is_url("https://x/y") && !is_url("../c_lib"));
    }
}
