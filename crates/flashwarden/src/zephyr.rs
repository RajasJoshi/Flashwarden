// SPDX-License-Identifier: Apache-2.0
//! Evidence from a Zephyr build folder (CMake with Ninja).
//!
//! Reads compile_commands.json, .ninja_deps, the linker map, zephyr_modules.txt
//! and build_info.yml. Nothing from the build or the Zephyr tree is run.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::build::{unique, Build, Resolver, Settings, Unit, SOURCE_SUFFIXES};
use crate::identify::{key_values, Found};
use crate::yaml::{self, Yaml};
use crate::{gnu, util, Error, Result};

static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[\w.-]+$").unwrap());

/// [(name, folder)] for a sysbuild tree, else the folder itself.
pub fn domains(build_dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let listing = build_dir.join("domains.yaml");
    if !listing.is_file() {
        return Ok(vec![(String::new(), build_dir.to_path_buf())]);
    }
    let data = yaml::load(&util::read_text(&listing).map_err(|e| Error::io(&listing, e))?).map_err(Error::Yaml)?;
    let entries = data.get("domains").and_then(|d| d.as_list().cloned()).ok_or_else(|| Error::Key("domains".into()))?;
    let mut found = Vec::new();
    for entry in entries {
        let name = entry.get("name").ok_or_else(|| Error::Key("name".into()))?.py_str();
        if !NAME.is_match(&name) || name.starts_with('.') {
            return Err(Error::msg(format!("domains.yaml: unexpected image name '{name}'")));
        }
        let folder = PathBuf::from(entry.get("build_dir").ok_or_else(|| Error::Key("build_dir".into()))?.py_str());
        found.push((name.clone(), if folder.is_dir() { folder } else { build_dir.join(&name) }));
    }
    Ok(found)
}

static CACHE_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^([A-Za-z0-9_]+):[A-Z]+=(.*?)\r?$").unwrap());
static KCONFIG_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?m)^(CONFIG_\w+)="?([^"\r\n]*)"?"#).unwrap());

fn cache(build_dir: &Path) -> Result<HashMap<String, String>> {
    let path = build_dir.join("CMakeCache.txt");
    let text = util::read_text(&path).map_err(|e| Error::io(&path, e))?;
    Ok(CACHE_LINE.captures_iter(&text).map(|c| (c[1].to_string(), c[2].to_string())).collect())
}

fn kconfig(build_dir: &Path) -> HashMap<String, String> {
    let path = build_dir.join("zephyr").join(".config");
    if !path.is_file() {
        return HashMap::new();
    }
    KCONFIG_LINE.captures_iter(&util::read_text_or_empty(&path)).map(|c| (c[1].to_string(), c[2].to_string())).collect()
}

pub fn zephyr_version(base: &Path) -> Option<String> {
    let text = std::fs::read(base.join("VERSION")).ok()?;
    let text = String::from_utf8(text).ok()?;
    let parts = key_values(&util::text_of(text.as_bytes()));
    let version = ["VERSION_MAJOR", "VERSION_MINOR", "PATCHLEVEL"].iter().map(|k| parts.get(*k).cloned()).collect::<Option<Vec<_>>>()?.join(".");
    Some(match parts.get("EXTRAVERSION").filter(|e| !e.is_empty()) {
        Some(extra) => format!("{version}-{extra}"),
        None => version,
    })
}

/// A module, with the CPE and PURL it declares for vulnerability tracking.
fn module(name: &str, root: &Path) -> Found {
    let mut cpe: Option<String> = None;
    let mut purl: Option<String> = None;
    if let Ok(text) = util::read_text(&root.join("zephyr").join("module.yml")) {
        if let Ok(meta) = yaml::load(&text) {
            let references = meta
                .value("security")
                .filter(|s| s.is_map())
                .and_then(|s| s.value("external-references"))
                .and_then(|r| r.as_list().cloned())
                .unwrap_or_default();
            for reference in references {
                let text = reference.py_str();
                if text.starts_with("cpe:2.3:") {
                    cpe = cpe.or(Some(text));
                } else if text.starts_with("pkg:") {
                    purl = purl.or(Some(text));
                }
            }
        }
    }
    let version = purl.as_ref().filter(|p| p.contains('@')).map(|p| {
        let after = p.split_once('@').map(|x| x.1).unwrap_or("");
        after.split('?').next().unwrap_or("").trim_start_matches(['v', 'V']).to_string()
    });
    let how = format!("Zephyr module{}", if version.is_some() { "; version from its declared PURL" } else { "" });
    Found::new(format!("zephyr-module-{name}"), name, root).version(version).purl(purl).cpe(cpe).evidence(how).identity("metadata").done()
}

static MODULE_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?m)^"([^"]+)":"([^"]+)":"#).unwrap());

fn modules(build_dir: &Path, resolver: &Resolver) -> Vec<Found> {
    let listing = build_dir.join("zephyr_modules.txt");
    if !listing.is_file() {
        return Vec::new();
    }
    MODULE_LINE.captures_iter(&util::read_text_or_empty(&listing)).map(|c| module(&c[1], &resolver.resolve(&c[2]))).collect()
}

static OUTPUT_FLAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s-o\s+(\S+)").unwrap());
static TARGET_DIR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/CMakeFiles/([^/]+)\.dir/").unwrap());

pub fn read_build(build_dir: &Path, path_map: &[(String, String)]) -> Result<Build> {
    let build_dir = util::resolve(build_dir);
    let commands_file = build_dir.join("compile_commands.json");
    if !commands_file.is_file() || !build_dir.join("CMakeCache.txt").is_file() {
        return Err(Error::msg(format!("{} is not a built Zephyr folder", build_dir.display())));
    }
    let resolver = Resolver::new(&build_dir, path_map);
    let cache = cache(&build_dir)?;
    let kconfig = kconfig(&build_dir);
    let mut warnings: Vec<String> = Vec::new();
    let mut incomplete: Vec<String> = Vec::new();

    let mut info = Yaml::Null;
    let info_file = build_dir.join("build_info.yml");
    if info_file.is_file() {
        info = yaml::load(&util::read_text(&info_file).map_err(|e| Error::io(&info_file, e))?).map_err(Error::Yaml)?;
    }
    let from_info = info
        .value("cmake")
        .filter(|c| c.truthy())
        .and_then(|c| c.value("application"))
        .filter(|a| a.truthy())
        .and_then(|a| a.value("source-dir"))
        .filter(|s| s.truthy())
        .map(|s| s.py_str());
    let app = from_info
        .or_else(|| cache.get("APPLICATION_SOURCE_DIR").filter(|s| !s.is_empty()).cloned())
        .or_else(|| cache.get("CMAKE_HOME_DIRECTORY").filter(|s| !s.is_empty()).cloned());
    let zephyr_base = cache.get("ZEPHYR_BASE").filter(|s| !s.is_empty());
    let (Some(app), Some(zephyr_base)) = (app, zephyr_base) else {
        return Err(Error::msg("cannot find the application or ZEPHYR_BASE in the build folder"));
    };
    let app_dir = resolver.resolve(&app);
    let base = resolver.resolve(zephyr_base);
    if !base.is_dir() {
        incomplete.push("the Zephyr tree is not available on this machine (see --path-map)".into());
    }

    let version = zephyr_version(&base);
    let mut zephyr = Found::new("zephyr", "Zephyr", &base)
        .version(version.clone())
        .supplier("Zephyr Project")
        .purl(Some(format!("pkg:github/zephyrproject-rtos/zephyr{}", version.as_ref().map(|v| format!("@v{v}")).unwrap_or_default())))
        .cpe(version.as_ref().filter(|v| !v.contains('-')).map(|v| format!("cpe:2.3:o:zephyrproject:zephyr:{v}:*:*:*:*:*:*:*")))
        .evidence(if version.is_some() { "VERSION file" } else { "ZEPHYR_BASE" })
        .identity("metadata");
    zephyr.version_from = version.as_ref().map(|_| "files".to_string());
    let mut known = vec![zephyr.done()];
    known.extend(modules(&build_dir, &resolver));

    let ninja_log = build_dir.join(".ninja_deps");
    let mut deps: HashMap<PathBuf, Vec<String>> = HashMap::new();
    if ninja_log.is_file() {
        for (k, v) in gnu::read_ninja_deps(&ninja_log).map_err(Error::msg)? {
            deps.insert(resolver.resolve(&k), v);
        }
    } else {
        incomplete.push(".ninja_deps missing: headers are unknown (Ninja builds only)".into());
    }

    let bin_name = kconfig.get("CONFIG_KERNEL_BIN_NAME").cloned().unwrap_or_else(|| "zephyr".into());
    let map_file = build_dir.join("zephyr").join(format!("{bin_name}.map"));
    let mut sizes: IndexMap<(PathBuf, Option<String>), u64> = IndexMap::new();
    if map_file.is_file() {
        for (entry, size) in gnu::parse_map(&util::read_text_or_empty(&map_file)) {
            let (file, member) = gnu::split_member(&entry);
            if util::name(Path::new(&file)).contains("ltrans") {
                incomplete.push("link-time optimisation hides which objects were linked".into());
            }
            sizes.insert((resolver.resolve(&file), member), size);
        }
    } else {
        incomplete.push("linker map not found: cannot tell what is linked".into());
    }

    let in_build = |path: &Path| path != build_dir && path.starts_with(&build_dir);

    // Archive members the build made, found by library name and object name.
    let mut members: HashMap<(String, String), u64> = HashMap::new();
    for ((file, member), size) in &sizes {
        if let Some(m) = member {
            if in_build(file) {
                *members.entry((util::name(file), m.clone())).or_insert(0) += size;
            }
        }
    }

    let text = util::read_text(&commands_file).map_err(|e| Error::io(&commands_file, e))?;
    let entries: serde_json::Value = serde_json::from_str(&text).map_err(|e| Error::msg(format!("{e}")))?;
    let mut units = Vec::new();
    let mut built_archives: HashSet<String> = HashSet::new();
    let mut missing_headers = 0;
    let mut unit_objects: HashSet<PathBuf> = HashSet::new();
    for entry in entries.as_array().cloned().unwrap_or_default() {
        let mut output = entry.get("output").and_then(|o| o.as_str()).filter(|o| !o.is_empty()).map(String::from);
        if output.is_none() {
            let command = entry.get("command").and_then(|c| c.as_str()).unwrap_or("");
            output = OUTPUT_FLAG.captures(command).map(|c| c[1].to_string());
        }
        let Some(output) = output else {
            incomplete.push("compile_commands.json does not name an object file".into());
            continue;
        };
        let directory = entry.get("directory").and_then(|d| d.as_str()).ok_or_else(|| Error::Key("directory".into()))?;
        let file = entry.get("file").and_then(|f| f.as_str()).ok_or_else(|| Error::Key("file".into()))?;
        let folder = resolver.resolve(directory);
        let obj = util::resolve(&if Path::new(&output).is_absolute() { PathBuf::from(&output) } else { folder.join(&output) });
        unit_objects.insert(obj.clone());
        let source = if Path::new(file).is_absolute() { resolver.resolve(file) } else { resolver.resolve(&util::posix(&folder.join(file))) };
        if !SOURCE_SUFFIXES.contains(&util::suffix(&source).to_lowercase().as_str()) {
            continue;
        }
        let mut linked = None;
        if !sizes.is_empty() {
            let mut l = *sizes.get(&(obj.clone(), None)).unwrap_or(&0);
            if let Some(c) = TARGET_DIR.captures(&util::posix(&obj)) {
                let archive = format!("lib{}.a", &c[1]);
                built_archives.insert(archive.clone());
                l += members.get(&(archive, util::name(&obj))).copied().unwrap_or(0);
            }
            linked = Some(l);
        }
        let recorded = deps.get(&obj);
        if recorded.is_none() && !deps.is_empty() {
            missing_headers += 1;
        }
        let headers: Vec<PathBuf> = recorded.map(|r| r.iter().map(|x| resolver.resolve(x)).filter(|p| *p != source).collect()).unwrap_or_default();
        if !source.is_file() {
            incomplete.push(format!("file used by the build is missing: {}", util::name(&source)));
        }
        units.push(Unit { obj: util::name(&obj), source: Some(source), headers, linked_bytes: linked });
    }

    if units.is_empty() {
        return Err(Error::msg("no compiled sources listed in compile_commands.json"));
    }
    if missing_headers > 0 {
        warnings.push(format!("{missing_headers} object(s) have no recorded headers"));
    }
    if !sizes.is_empty() && !units.iter().any(|u| u.linked_bytes.unwrap_or(0) > 0) {
        incomplete.push("the linker map shows no object in the image (see --path-map)".into());
    }

    // Archives the build did not make itself: C library, libgcc, vendor blobs.
    let mut libraries: IndexMap<String, (Option<PathBuf>, u64)> = IndexMap::new();
    for ((file, member), size) in &sizes {
        if member.is_some() && !(in_build(file) && built_archives.contains(&util::name(file))) {
            let key = util::name(file);
            let old = libraries.get(&key).map_or(0, |l| l.1);
            libraries.insert(key, (if file.is_file() { Some(file.clone()) } else { None }, old + size));
        }
    }

    // Objects linked on their own that no compile command made: crt files and the like.
    let mut loose: IndexMap<String, (Option<PathBuf>, Option<u64>)> = IndexMap::new();
    for ((file, member), &size) in &sizes {
        if member.is_none() && size > 0 && !unit_objects.contains(file) {
            let key = util::name(file);
            let old = loose.get(&key).and_then(|l| l.1).unwrap_or(0);
            loose.insert(key, (if file.is_file() { Some(file.clone()) } else { None }, Some(old + size)));
        }
    }

    let stem = util::with_suffix(&map_file, "");
    let outputs: Vec<PathBuf> = ["elf", "bin", "hex"].iter().map(|e| util::with_suffix(&stem, &format!(".{e}"))).filter(|p| p.is_file()).collect();
    let elf = outputs.iter().find(|p| util::suffix(p) == ".elf").cloned();
    if elf.is_none() {
        incomplete.push("ELF image not found".into());
    }

    let mut settings = Settings { artifact: util::name(&stem), ..Default::default() };
    settings.set("board", kconfig.get("CONFIG_BOARD_TARGET").filter(|v| !v.is_empty()).or_else(|| kconfig.get("CONFIG_BOARD")).cloned());
    settings.set("mcu", kconfig.get("CONFIG_SOC").cloned());
    Ok(Build {
        project_dir: app_dir.clone(),
        build_dir,
        name: util::name(&app_dir),
        config: "zephyr".into(),
        settings,
        units,
        libraries,
        outputs,
        compilers: elf.as_deref().map(gnu::elf_compilers).unwrap_or_default(),
        ioc: IndexMap::new(),
        warnings,
        incomplete: unique(incomplete),
        known,
        build_type: "zephyr-cmake".into(),
        objects: loose,
    })
}
