// SPDX-License-Identifier: Apache-2.0
//! What a build left behind, read the same way for every build system.

use std::path::{Path, PathBuf};

use indexmap::IndexMap;

use crate::identify::Found;
use crate::util;

pub const SOURCE_SUFFIXES: [&str; 5] = [".c", ".s", ".cpp", ".cc", ".cxx"];

/// One object file and what it was compiled from.
#[derive(Clone, Debug)]
pub struct Unit {
    pub obj: String,
    pub source: Option<PathBuf>,
    pub headers: Vec<PathBuf>,
    /// Bytes of it in the image; None without a linker map.
    pub linked_bytes: Option<u64>,
}

/// Settings of the build that the SBOM records as build parameters.
#[derive(Clone, Debug, Default)]
pub struct Settings {
    pub artifact: String,
    pub defines: Vec<String>,
    pub includes: Vec<String>,
    /// mcu, board, cpu, optimization, toolchain_version_setting, build_system, generator
    pub values: IndexMap<String, String>,
}

impl Settings {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }
    pub fn set(&mut self, key: &str, value: Option<String>) {
        match value {
            Some(v) => {
                self.values.insert(key.to_string(), v);
            }
            None => {
                self.values.shift_remove(key);
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Build {
    pub project_dir: PathBuf,
    pub build_dir: PathBuf,
    pub name: String,
    pub config: String,
    pub settings: Settings,
    pub units: Vec<Unit>,
    /// Archive name -> (path, bytes in the image).
    pub libraries: IndexMap<String, (Option<PathBuf>, u64)>,
    pub outputs: Vec<PathBuf>,
    pub compilers: Vec<String>,
    pub ioc: IndexMap<String, String>,
    pub warnings: Vec<String>,
    pub incomplete: Vec<String>,
    /// Component roots the build names.
    pub known: Vec<Found>,
    pub build_type: String,
    /// Object files the linker used that no compiled source accounts for:
    /// name -> (path if present, bytes in the image or None without a map).
    pub objects: IndexMap<String, (Option<PathBuf>, Option<u64>)>,
}

/// Paths as the build recorded them, mapped (OLD=NEW) and made absolute.
#[derive(Clone)]
pub struct Resolver {
    base: PathBuf,
    path_map: Vec<(String, String)>,
}

impl Resolver {
    pub fn new(base: &Path, path_map: &[(String, String)]) -> Resolver {
        Resolver { base: base.to_path_buf(), path_map: path_map.to_vec() }
    }

    pub fn resolve(&self, raw: &str) -> PathBuf {
        let mut text = raw.replace('\\', "/");
        for (old, new) in &self.path_map {
            let old = old.replace('\\', "/");
            let old = old.trim_end_matches('/');
            if text == old || text.starts_with(&format!("{old}/")) {
                text = format!("{}{}", new.trim_end_matches('/'), &text[old.len()..]);
                break;
            }
        }
        let path = PathBuf::from(&text);
        if path.is_absolute() {
            util::resolve(&path)
        } else {
            util::resolve(&self.base.join(path))
        }
    }
}

/// Items in first-seen order without repeats.
pub fn unique(items: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

/// Sorted without repeats.
pub fn sorted_unique(items: Vec<String>) -> Vec<String> {
    let set: std::collections::BTreeSet<String> = items.into_iter().collect();
    set.into_iter().collect()
}
