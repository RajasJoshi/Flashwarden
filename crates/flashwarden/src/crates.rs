// SPDX-License-Identifier: Apache-2.0
//! Rust crates in Linux images (0.7.1).
//!
//! A Rust program in a Yocto or Buildroot image is built from crates its
//! recipe or package downloads. The build system lists the program, not the
//! crates, so their known vulnerabilities (RustSec, in OSV) are not looked
//! up. Each crate becomes a component with a `pkg:cargo` package URL, looked
//! up in OSV, with a dependency from the recipe or package that uses it.
//!
//! Where the crates come from: Yocto's SPDX documents (crate:// downloads,
//! pkg:cargo package URLs), else the Cargo.lock in the recipe's work folder
//! (gone with rm_work); for Buildroot, the Cargo.lock in output/build/<pkg>.
//! A Cargo.lock lists every crate the build could use, build-only ones too,
//! so the list can be longer than what is in the program.

use std::path::{Path, PathBuf};

use crate::scan::Component;
use crate::util;

/// One crate.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Crate {
    pub name: String,
    pub version: String,
}

impl Crate {
    pub fn purl(&self) -> String {
        format!("pkg:cargo/{}@{}", self.name, self.version)
    }
}

/// The crates.io crates a Cargo.lock names; (crates, others left out: git,
/// other registries, the workspace's own packages).
pub fn read_lock(text: &str) -> (Vec<Crate>, usize) {
    let mut out = Vec::new();
    let mut other = 0;
    let mut block: Option<(Option<String>, Option<String>, Option<String>)> = None;
    let flush = |b: Option<(Option<String>, Option<String>, Option<String>)>, out: &mut Vec<Crate>, other: &mut usize| {
        if let Some((Some(name), Some(version), source)) = b {
            match source.as_deref() {
                Some(s) if s.contains("crates.io-index") || s.contains("index.crates.io") => {
                    let c = Crate { name, version };
                    if !out.contains(&c) {
                        out.push(c);
                    }
                }
                Some(_) => *other += 1,
                // no source: a package of the workspace itself
                None => {}
            }
        }
    };
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            flush(block.take(), &mut out, &mut other);
            if line == "[[package]]" {
                block = Some((None, None, None));
            }
            continue;
        }
        let Some(b) = block.as_mut() else { continue };
        let Some((key, value)) = line.split_once('=') else { continue };
        let value = value.trim();
        let Some(value) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else { continue };
        match key.trim() {
            "name" => b.0 = Some(value.to_string()),
            "version" => b.1 = Some(value.to_string()),
            "source" => b.2 = Some(value.to_string()),
            _ => {}
        }
    }
    flush(block.take(), &mut out, &mut other);
    out.sort();
    (out, other)
}

/// Folders of a recipe's work folder that hold build output, not its source.
const NOT_SOURCE: [&str; 18] = [
    "image",
    "package",
    "packages-split",
    "pkgdata",
    "pkgdata-pdata-input",
    "sysroot-destdir",
    "recipe-sysroot",
    "recipe-sysroot-native",
    "temp",
    "deploy-rpms",
    "deploy-ipks",
    "deploy-debs",
    "target",
    "cargo_home",
    "license-destdir",
    "spdx",
    "debugsources",
    ".git",
];

/// The Cargo.lock files of a Yocto recipe: in tmp/work/<arch>/<recipe>/<version>/,
/// up to three folders down, the shallowest ones.
pub fn yocto_locks(tmp: &Path, recipe: &str) -> Vec<PathBuf> {
    let mut found: Vec<(usize, PathBuf)> = Vec::new();
    for arch in util::list_dir(&tmp.join("work")).into_iter().filter(|p| p.is_dir()) {
        let dir = arch.join(recipe);
        if !dir.is_dir() {
            continue;
        }
        for version in util::list_dir(&dir).into_iter().filter(|p| p.is_dir()) {
            let mut front = vec![version];
            for depth in 0..4 {
                let mut next = Vec::new();
                for f in &front {
                    let lock = f.join("Cargo.lock");
                    if lock.is_file() {
                        found.push((depth, lock));
                        continue;
                    }
                    if depth < 3 {
                        next.extend(util::list_dir(f).into_iter().filter(|p| p.is_dir() && !p.is_symlink() && !NOT_SOURCE.contains(&util::name(p).as_str())));
                    }
                }
                front = next;
            }
        }
    }
    let Some(min) = found.iter().map(|(d, _)| *d).min() else { return Vec::new() };
    found.into_iter().filter(|(d, _)| *d == min).map(|(_, p)| p).collect()
}

/// A Buildroot package's Cargo.lock: output/build/<name>-<version>/Cargo.lock.
pub fn buildroot_lock(output: &Path, name: &str, version: Option<&str>) -> Option<PathBuf> {
    let dir = output.join("build").join(match version {
        Some(v) if !v.is_empty() => format!("{name}-{v}"),
        _ => name.to_string(),
    });
    Some(dir.join("Cargo.lock")).filter(|p| p.is_file())
}

/// The component for a crate.
pub fn component(c: &Crate, users: &[String], from: &str) -> Component {
    let mut comp = Component::new(c.name.clone(), c.name.clone(), "third-party");
    comp.identity_from = "cargo".into();
    comp.version = Some(c.version.clone());
    comp.version_from = Some("cargo".into());
    comp.version_detail = Some(from.to_string());
    comp.purl = Some(c.purl());
    comp.download = Some(format!("https://static.crates.io/crates/{0}/{0}-{1}.crate", c.name, c.version));
    let used = if users.is_empty() { String::new() } else { format!(" used by {}", users.join(", ")) };
    comp.notes.push(format!("Rust crate{used}, from {from}; looked up in OSV (crates.io) by its package URL"));
    comp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_file() {
        let text = r#"# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "aho-corasick"
version = "1.1.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8e60d3430d3a69478ad0993f19238d2df97c507009a52b3c10addcd7f6bcb916"
dependencies = [
 "memchr",
]

[[package]]
name = "memchr"
version = "2.7.4"
source = "sparse+https://index.crates.io/"

[[package]]
name = "mytool"
version = "0.1.0"
dependencies = ["aho-corasick"]

[[package]]
name = "forked"
version = "0.3.0"
source = "git+https://github.com/x/forked?rev=abc#abc"

[metadata]
"checksum x" = "y"
"#;
        let (crates, other) = read_lock(text);
        assert_eq!(crates, vec![Crate { name: "aho-corasick".into(), version: "1.1.3".into() }, Crate { name: "memchr".into(), version: "2.7.4".into() }]);
        assert_eq!(other, 1);
        assert_eq!(crates[1].purl(), "pkg:cargo/memchr@2.7.4");
    }

    #[test]
    fn locks_in_work_folders() {
        let t = tempfile::tempdir().unwrap();
        let tmp = t.path();
        let src = tmp.join("work/cortexa53-poky-linux/ripgrep/14.1.0/git");
        std::fs::create_dir_all(src.join("crates/x")).unwrap();
        std::fs::write(src.join("Cargo.lock"), "").unwrap();
        std::fs::write(src.join("crates/x/Cargo.lock"), "").unwrap();
        std::fs::create_dir_all(tmp.join("work/cortexa53-poky-linux/ripgrep/14.1.0/cargo_home/bitbake/a-1")).unwrap();
        std::fs::write(tmp.join("work/cortexa53-poky-linux/ripgrep/14.1.0/cargo_home/bitbake/a-1/Cargo.lock"), "").unwrap();
        assert_eq!(yocto_locks(tmp, "ripgrep"), vec![src.join("Cargo.lock")]);
        assert!(yocto_locks(tmp, "busybox").is_empty());
    }
}
