// SPDX-License-Identifier: Apache-2.0
//! The Linux kernel's compiled sources (0.7.1).
//!
//! A kernel's known vulnerabilities are matched by version, but a kernel
//! build compiles only what its configuration selects, so most of them are in
//! code the image does not contain. The kernel's CVE Numbering Authority
//! lists, for each CVE it publishes, the source files the fix changes
//! (`containers.cna.affected[].programFiles` in the CVE record). A CVE whose
//! files are none of the files the kernel was compiled from is not_affected
//! (vulnerable_code_not_present), as the linker map does for firmware.
//! Yocto's own scripts/contrib/improve_kernel_cve_report.py applies the same
//! rule.
//!
//! The compiled files, first found:
//! 1. a list given with --kernel-sources (one path per line);
//! 2. Yocto's SPDX for the kernel recipe, built with
//!    SPDX_INCLUDE_COMPILED_SOURCES:pn-<kernel recipe> = "1" (and kernel
//!    debug information, which Yocto reads the list from);
//! 3. the kernel build folder's kbuild .cmd files (`source_` and `deps_`
//!    lines), which every kernel build writes: Buildroot's
//!    output/build/linux-<version>/, Yocto's kernel build folder (B) unless
//!    rm_work removed it.
//!
//! The CVE records: from a clone of the kernel CNA's vulns repository
//! (--kernel-vulns), else one CVE.org record per CVE, cached like the NVD's.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::util;

/// The kernel's compiled source files, relative to the kernel source tree.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sources {
    pub files: BTreeSet<String>,
    /// Where the list came from, in words.
    pub from: String,
    /// The file or folder read.
    pub path: String,
}

/// The kernel's top-level source folders.
const TOP: [&str; 24] = [
    "arch",
    "block",
    "certs",
    "crypto",
    "drivers",
    "fs",
    "include",
    "init",
    "io_uring",
    "ipc",
    "kernel",
    "lib",
    "mm",
    "net",
    "rust",
    "samples",
    "scripts",
    "security",
    "sound",
    "tools",
    "usr",
    "virt",
    "Documentation",
    "LICENSES",
];

/// A path from a .cmd file relative to the source tree.
pub fn relative(path: &str, srctree: Option<&str>, objtree: &str) -> Option<String> {
    let mut p = path.trim().trim_start_matches("./").to_string();
    if p.is_empty() || p.starts_with("$(") || p.ends_with(':') {
        return None;
    }
    if p.starts_with('/') {
        let mut stripped = None;
        for root in [srctree, Some(objtree)].into_iter().flatten() {
            if let Some(rest) = p.strip_prefix(root.trim_end_matches('/')).and_then(|r| r.strip_prefix('/')) {
                stripped = Some(rest.to_string());
                break;
            }
        }
        match stripped {
            Some(s) => p = s,
            None => {
                // a source tree that is not where it was: from its first top-level folder
                let parts: Vec<&str> = p.split('/').collect();
                let at = parts.iter().position(|c| TOP.contains(c))?;
                p = parts[at..].join("/");
            }
        }
    }
    while let Some(rest) = p.strip_prefix("../") {
        p = rest.to_string();
    }
    let first = p.split('/').next().unwrap_or("");
    (TOP.contains(&first) && p.contains('/')).then_some(p)
}

/// Read a kbuild .cmd file: the source compiled and the files it included.
pub fn read_cmd(text: &str, srctree: Option<&str>, objtree: &str, out: &mut BTreeSet<String>) {
    let mut in_deps = false;
    for line in text.lines() {
        let line = line.trim_end();
        if in_deps {
            let item = line.trim().trim_end_matches('\\').trim();
            if !item.starts_with("$(wildcard") {
                if let Some(p) = relative(item, srctree, objtree) {
                    out.insert(p);
                }
            }
            in_deps = line.ends_with('\\');
            continue;
        }
        if let Some(rest) = line.strip_prefix("source_") {
            if let Some((_, path)) = rest.split_once(":=") {
                if let Some(p) = relative(path, srctree, objtree) {
                    out.insert(p);
                }
            }
        } else if line.starts_with("deps_") && line.contains(":=") {
            in_deps = line.ends_with('\\');
        }
    }
}

/// The compiled files of a kernel build folder, from its .cmd files.
pub fn from_build(dir: &Path) -> Option<Sources> {
    let objtree = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf()).display().to_string();
    // an out-of-tree build links `source` to the source tree
    let srctree = std::fs::read_link(dir.join("source"))
        .ok()
        .map(|s| if s.is_absolute() { s } else { dir.join(s) })
        .map(|s| s.canonicalize().unwrap_or(s).display().to_string());
    let mut files = BTreeSet::new();
    let mut cmds = 0;
    for f in util::walk(dir) {
        let n = util::name(&f);
        if n.starts_with('.') && n.ends_with(".o.cmd") && f.is_file() {
            cmds += 1;
            read_cmd(&util::read_text_or_empty(&f), srctree.as_deref(), &objtree, &mut files);
        }
    }
    (cmds > 0 && !files.is_empty()).then(|| Sources { from: format!("the kernel build folder's .cmd files ({cmds} objects)"), path: util::shown(dir), files })
}

/// A kernel build folder: has .config and Module.symvers or vmlinux.
pub fn is_build(dir: &Path) -> bool {
    dir.join(".config").is_file() && (dir.join("Module.symvers").is_file() || dir.join("vmlinux").is_file())
}

/// Yocto's kernel build folder: tmp/work/<arch>/<recipe>/<version>/ or a folder in it.
pub fn yocto_build(tmp: &Path, recipe: &str) -> Option<PathBuf> {
    let mut found = Vec::new();
    for arch in util::list_dir(&tmp.join("work")).into_iter().filter(|p| p.is_dir()) {
        for version in util::list_dir(&arch.join(recipe)).into_iter().filter(|p| p.is_dir()) {
            if is_build(&version) {
                found.push(version.clone());
            }
            found.extend(util::list_dir(&version).into_iter().filter(|p| p.is_dir() && is_build(p)));
        }
    }
    found.sort_by_key(|p| std::cmp::Reverse(std::fs::metadata(p.join(".config")).and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH)));
    found.into_iter().next()
}

/// Buildroot's kernel build folder: output/build/linux-<version>/.
pub fn buildroot_build(output: &Path, version: Option<&str>) -> Option<PathBuf> {
    let build = output.join("build");
    if let Some(v) = version {
        let p = build.join(format!("linux-{v}"));
        if is_build(&p) {
            return Some(p);
        }
    }
    util::list_dir(&build).into_iter().find(|p| util::name(p).starts_with("linux-") && p.is_dir() && is_build(p))
}

/// A list of files, one per line (--kernel-sources).
pub fn from_list(path: &Path) -> crate::Result<Sources> {
    let text = util::read_text(path).map_err(|e| crate::Error::io(path, e))?;
    let files: BTreeSet<String> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| relative(l, None, "").unwrap_or_else(|| l.trim_start_matches("./").to_string()))
        .collect();
    if files.is_empty() {
        return Err(crate::Error::msg(format!("{}: no file paths in it", path.display())));
    }
    Ok(Sources { files, from: "the list given with --kernel-sources".into(), path: util::shown(path) })
}

// --- the kernel CNA's records ----------------------------------------------

/// The files a kernel CVE record names, if it is the kernel CNA's.
pub fn program_files(record: &Value) -> Option<Vec<String>> {
    let affected = record.pointer("/containers/cna/affected")?.as_array()?;
    let linux: Vec<&Value> = affected
        .iter()
        .filter(|a| {
            a.get("vendor").and_then(Value::as_str).is_some_and(|v| v.eq_ignore_ascii_case("linux"))
                && a.get("product").and_then(Value::as_str).is_some_and(|p| p.eq_ignore_ascii_case("linux"))
        })
        .collect();
    if linux.is_empty() {
        return None;
    }
    let mut files: Vec<String> = Vec::new();
    for a in linux {
        for f in a.get("programFiles").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
            if !files.iter().any(|x| x == f) {
                files.push(f.to_string());
            }
        }
    }
    Some(files)
}

/// CVE records in a clone of the kernel CNA's vulns repository (or any
/// folder of CVE JSON 5 records named CVE-*.json), for these CVEs.
pub fn read_vulns(dir: &Path, wanted: &HashSet<String>) -> crate::Result<BTreeMap<String, Vec<String>>> {
    if !dir.is_dir() {
        return Err(crate::Error::msg(format!("--kernel-vulns: not a folder: {}", dir.display())));
    }
    let mut out = BTreeMap::new();
    let mut seen = 0;
    for f in util::walk(dir) {
        let n = util::name(&f);
        let Some(id) = n.strip_suffix(".json").filter(|i| i.starts_with("CVE-")) else { continue };
        seen += 1;
        if !wanted.contains(id) || f.components().any(|c| c.as_os_str() == "rejected") {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(&util::read_text_or_empty(&f)) else { continue };
        if let Some(files) = program_files(&value) {
            out.insert(id.to_string(), files);
        }
    }
    if seen == 0 {
        return Err(crate::Error::msg(format!(
            "--kernel-vulns: no CVE-*.json records in {}; give a clone of https://git.kernel.org/pub/scm/linux/security/vulns.git",
            dir.display()
        )));
    }
    Ok(out)
}

/// The verdict for one kernel CVE: None when the files tell nothing.
pub fn verdict(files: &[String], compiled: &Sources) -> Option<(bool, String)> {
    if files.is_empty() {
        return None;
    }
    let shown = |list: &[&String]| {
        let mut s: Vec<String> = list.iter().take(5).map(|f| f.to_string()).collect();
        if list.len() > 5 {
            s.push(format!("and {} more", list.len() - 5));
        }
        s.join(", ")
    };
    let all: Vec<&String> = files.iter().collect();
    let hit: Vec<&String> = files.iter().filter(|f| compiled.files.contains(f.as_str())).collect();
    if hit.is_empty() {
        Some((false, format!("the kernel CNA's record names {}, and none of it is compiled into this kernel ({})", shown(&all), compiled.from)))
    } else {
        Some((true, format!("{} is compiled into this kernel ({})", shown(&hit), compiled.from)))
    }
}

/// Map of CVE -> files, given records fetched one by one.
pub fn from_records(records: &HashMap<String, Value>) -> BTreeMap<String, Vec<String>> {
    records.iter().filter_map(|(id, r)| program_files(r).map(|f| (id.clone(), f))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cmd_files() {
        let text = "savedcmd_drivers/net/tun.o := gcc -Wp,-MMD,drivers/net/.tun.o.d -nostdinc ...\n\nsource_drivers/net/tun.o := /work/kernel-source/drivers/net/tun.c\n\ndeps_drivers/net/tun.o := \\\n  include/linux/compiler-version.h \\\n    $(wildcard include/config/CC_VERSION_TEXT) \\\n  /work/kernel-source/include/linux/kconfig.h \\\n  /work/build/include/generated/autoconf.h \\\n  /other/place/kernel-source/net/core/sock.c \\\n\ndrivers/net/tun.o: $(deps_drivers/net/tun.o)\n\n$(deps_drivers/net/tun.o):\n";
        let mut out = BTreeSet::new();
        read_cmd(text, Some("/work/kernel-source"), "/work/build", &mut out);
        let got: Vec<&str> = out.iter().map(String::as_str).collect();
        assert_eq!(
            got,
            ["drivers/net/tun.c", "include/generated/autoconf.h", "include/linux/compiler-version.h", "include/linux/kconfig.h", "net/core/sock.c"]
        );
        assert_eq!(relative("../fs/ext4/inode.c", None, "/b").as_deref(), Some("fs/ext4/inode.c"));
        assert_eq!(relative("vmlinux.o", None, "/b"), None);
    }

    #[test]
    fn cna_records() {
        let rec = json!({"containers": {"cna": {"affected": [
            {"vendor": "Linux", "product": "Linux", "programFiles": ["drivers/net/tun.c"], "versions": []},
            {"vendor": "Linux", "product": "Linux", "programFiles": ["drivers/net/tun.c", "include/linux/if_tun.h"]}
        ]}}});
        assert_eq!(program_files(&rec).unwrap(), ["drivers/net/tun.c", "include/linux/if_tun.h"]);
        assert_eq!(program_files(&json!({"containers": {"cna": {"affected": [{"vendor": "acme", "product": "x"}]}}})), None);
        let compiled = Sources { files: ["drivers/net/tun.c".to_string()].into(), from: "list".into(), path: String::new() };
        assert!(verdict(&["drivers/net/tun.c".into()], &compiled).unwrap().0);
        let (hit, why) = verdict(&["net/sctp/socket.c".into()], &compiled).unwrap();
        assert!(!hit && why.contains("none of it is compiled"));
        assert_eq!(verdict(&[], &compiled), None);
    }
}
