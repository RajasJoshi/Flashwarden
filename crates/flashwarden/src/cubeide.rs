// SPDX-License-Identifier: Apache-2.0
//! Evidence from an STM32CubeIDE managed build.
//!
//! Only reads files the IDE and the build wrote. Nothing from the project is run.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::build::{sorted_unique, unique, Build, Resolver, Settings, Unit, SOURCE_SUFFIXES};
use crate::{gnu, util, Error, Result};

pub fn read_project_name(project_dir: &Path) -> String {
    let name = std::fs::read_to_string(project_dir.join(".project")).ok().and_then(|text| {
        let doc = roxmltree::Document::parse(&text).ok()?;
        let root = doc.root_element();
        let node = root.children().find(|n| n.has_tag_name("name"))?;
        Some(node.text().unwrap_or("").to_string())
    });
    match name {
        Some(n) if !n.is_empty() => n,
        _ => util::name(&util::resolve(project_dir)),
    }
}

/// A configuration in .cproject: its name and its settings.
struct Configuration {
    name: String,
    artifact: String,
    options: Vec<(String, String, Vec<String>)>, // superClass, value, list values
}

fn configurations(project_dir: &Path) -> Result<Vec<Configuration>> {
    let path = project_dir.join(".cproject");
    let text = std::fs::read_to_string(&path).map_err(|e| Error::io(&path, e))?;
    let doc = roxmltree::Document::parse(&text).map_err(|e| Error::msg(format!("{e}")))?;
    let mut found: Vec<Configuration> = Vec::new();
    for node in doc.descendants().filter(|n| n.has_tag_name("configuration")) {
        let (Some(name), Some(artifact)) = (node.attribute("name"), node.attribute("artifactName")) else { continue };
        if name.is_empty() {
            continue;
        }
        let options = node
            .descendants()
            .filter(|n| n.has_tag_name("option"))
            .map(|o| {
                let values = o.children().filter(|v| v.has_tag_name("listOptionValue")).map(|v| v.attribute("value").unwrap_or("").to_string()).collect();
                (o.attribute("superClass").unwrap_or("").to_string(), o.attribute("value").unwrap_or("").to_string(), values)
            })
            .collect();
        let entry = Configuration { name: name.to_string(), artifact: artifact.to_string(), options };
        // A later configuration of the same name replaces the earlier one, as in a dict.
        match found.iter().position(|c| c.name == name) {
            Some(i) => found[i] = entry,
            None => found.push(entry),
        }
    }
    Ok(found)
}

fn read_settings(config: &Configuration, project_name: &str) -> Settings {
    let mut settings = Settings { artifact: config.artifact.replace("${ProjName}", project_name), ..Default::default() };
    for (kind, value, list) in &config.options {
        if kind.ends_with(".option.target_mcu") {
            settings.set("mcu", Some(value.clone()));
        } else if kind.ends_with(".option.target_board") {
            settings.set("board", Some(value.clone()));
        } else if kind.ends_with(".option.internal.toolchain.version") {
            settings.set("toolchain_version_setting", Some(value.clone()));
        } else if kind.ends_with(".c.compiler.option.definedsymbols") {
            settings.defines = list.clone();
        } else if kind.ends_with(".c.compiler.option.includepaths") {
            settings.includes = list.clone();
        } else if kind.ends_with(".c.compiler.option.optimization.level") {
            settings.set("optimization", Some(value.rsplit('.').next().unwrap_or("").to_string()));
        }
    }
    settings
}

pub fn read_ioc(project_dir: &Path) -> IndexMap<String, String> {
    let mut values = IndexMap::new();
    if let Some(ioc) = util::glob(project_dir, "*.ioc").into_iter().next() {
        for line in util::splitlines(&util::read_text_or_empty(&ioc)) {
            if let Some((key, value)) = line.split_once('=') {
                if ["ProjectManager.FirmwarePackage", "MxCube.Version", "Mcu.UserName"].contains(&key) {
                    values.insert(key.to_string(), value.trim().to_string());
                }
            }
        }
    }
    values
}

static OBJS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^OBJS \+= \\\n((?:.*\\\n)*.*)").unwrap());
static OBJ_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(\S+\.o)\b").unwrap());

/// Objects handed to the linker: objects.list, else OBJS from subdir.mk.
fn object_list(build_dir: &Path) -> Vec<String> {
    let listing = build_dir.join("objects.list");
    if listing.is_file() {
        let text = util::read_text_or_empty(&listing);
        return util::splitlines(&text).into_iter().filter(|x| !x.trim().is_empty()).map(|x| x.trim().trim_matches('"').replace("\\ ", " ")).collect();
    }
    let mut objects = Vec::new();
    for fragment in util::rglob(build_dir, "subdir.mk") {
        let text = util::read_text_or_empty(&fragment);
        for block in OBJS.captures_iter(&text) {
            objects.extend(OBJ_WORD.captures_iter(&block[1]).map(|c| c[1].to_string()));
        }
    }
    objects
}

pub fn pick_configuration(project_dir: &Path, wanted: Option<&str>) -> Result<String> {
    let names: Vec<String> = configurations(project_dir)?.into_iter().map(|c| c.name).collect();
    if let Some(w) = wanted {
        if !names.iter().any(|n| n == w) {
            return Err(Error::msg(format!("no configuration '{w}' in .cproject (has: {})", names.join(", "))));
        }
        return Ok(w.to_string());
    }
    let built: Vec<&String> = names.iter().filter(|n| project_dir.join(n).join("makefile").is_file()).collect();
    if built.len() != 1 {
        let list = built.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ");
        return Err(Error::msg(format!("choose a configuration with --config; built: {}", if list.is_empty() { "none" } else { &list })));
    }
    Ok(built[0].clone())
}

pub fn read_build(project_dir: &Path, config: Option<&str>, build_dir: Option<&Path>, path_map: &[(String, String)]) -> Result<Build> {
    let project_dir = util::resolve(project_dir);
    if !project_dir.join(".cproject").is_file() {
        return Err(Error::msg(format!("{} has no .cproject, so it is not a CubeIDE project", project_dir.display())));
    }
    let config = pick_configuration(&project_dir, config)?;
    let build_dir = util::resolve(&build_dir.map(Path::to_path_buf).unwrap_or_else(|| project_dir.join(&config)));
    let name = read_project_name(&project_dir);
    let all = configurations(&project_dir)?;
    let chosen = all.iter().find(|c| c.name == config).expect("picked from the list");
    let settings = read_settings(chosen, &name);
    let mut warnings: Vec<String> = Vec::new();
    let mut incomplete: Vec<String> = Vec::new();
    let resolver = Resolver::new(&build_dir, path_map);

    let objects = object_list(&build_dir);
    if objects.is_empty() {
        return Err(Error::msg(format!("no build found in {}: build the project first", build_dir.display())));
    }
    if !build_dir.join("objects.list").is_file() {
        warnings.push("objects.list missing; object list taken from subdir.mk files".into());
    }

    let mut sizes: IndexMap<PathBuf, u64> = IndexMap::new();
    let mut libraries: IndexMap<String, (Option<PathBuf>, u64)> = IndexMap::new();
    let maps = util::glob(&build_dir, "*.map");
    let preferred = build_dir.join(format!("{}.map", settings.artifact));
    let map_file = if maps.contains(&preferred) {
        Some(preferred)
    } else if maps.len() == 1 {
        Some(maps[0].clone())
    } else {
        None
    };
    if let Some(map) = &map_file {
        for (entry, size) in gnu::parse_map(&util::read_text_or_empty(map)) {
            let (file, member) = gnu::split_member(&entry);
            if member.is_some() {
                let path = resolver.resolve(&file);
                let key = util::name(&path);
                let old = libraries.get(&key).map_or(0, |l| l.1);
                libraries.insert(key, (if path.is_file() { Some(path) } else { None }, old + size));
            } else {
                if util::name(Path::new(&file)).contains("ltrans") {
                    incomplete.push("link-time optimisation hides which objects were linked".into());
                }
                sizes.insert(resolver.resolve(&file), size);
            }
        }
    } else {
        incomplete.push("linker map not found: cannot tell what is linked or which libraries are used".into());
    }

    let mut units = Vec::new();
    let mut loose: IndexMap<String, (Option<PathBuf>, Option<u64>)> = IndexMap::new();
    let listed: HashSet<PathBuf> = objects.iter().map(|o| resolver.resolve(o)).collect();
    for (path, &size) in &sizes {
        if !listed.contains(path) && size > 0 {
            // toolchain startup objects, others the link adds
            let key = util::name(path);
            let old = loose.get(&key).and_then(|l| l.1).unwrap_or(0);
            loose.insert(key, (if path.is_file() { Some(path.clone()) } else { None }, Some(old + size)));
        }
    }
    for obj in &objects {
        let obj_path = resolver.resolve(obj);
        let suffix = util::suffix(&obj_path);
        if suffix != ".o" && suffix != ".obj" {
            continue;
        }
        let dep = util::with_suffix(&obj_path, ".d");
        let linked = if map_file.is_some() { Some(*sizes.get(&obj_path).unwrap_or(&0)) } else { None };
        if !dep.is_file() {
            incomplete.push(format!("no dependency file for {obj}: prebuilt object or partial build"));
            units.push(Unit { obj: obj.clone(), source: None, headers: Vec::new(), linked_bytes: linked });
            if linked.is_none_or(|l| l > 0) {
                let key = util::name(&obj_path);
                let old = loose.get(&key).and_then(|l| l.1);
                let value = linked.map(|l| old.unwrap_or(0) + l);
                loose.insert(key, (if obj_path.is_file() { Some(obj_path.clone()) } else { None }, value));
            }
            continue;
        }
        let paths: Vec<PathBuf> = gnu::parse_depfile(&util::read_text_or_empty(&dep)).iter().map(|p| resolver.resolve(p)).collect();
        let source = paths.iter().find(|p| SOURCE_SUFFIXES.contains(&util::suffix(p).to_lowercase().as_str())).cloned();
        if source.is_none() {
            incomplete.push(format!("{} names no source file", util::name(&dep)));
        }
        let headers: Vec<PathBuf> = paths.iter().filter(|p| Some(*p) != source.as_ref()).cloned().collect();
        for path in &paths {
            if !path.is_file() {
                incomplete.push(format!("file used by the build is missing: {}", util::name(path)));
            }
        }
        if let Some(src) = &source {
            let s = util::suffix(src).to_lowercase();
            if [".cpp", ".cc", ".cxx"].contains(&s.as_str()) {
                warnings.push(format!("{}: C++ is listed but not yet analysed", util::name(src)));
            }
            if changed_after(src, &obj_path) {
                warnings.push(format!("{} changed after it was compiled; rebuild before release", util::name(src)));
            }
        }
        units.push(Unit { obj: obj.clone(), source, headers, linked_bytes: linked });
    }

    if map_file.is_some() && !units.is_empty() && !units.iter().any(|u| u.linked_bytes.unwrap_or(0) > 0) {
        incomplete.push("the linker map shows no object in the image: wrong map file, or the paths do not match (see --path-map)".into());
    }

    let outputs: Vec<PathBuf> =
        ["elf", "bin", "hex", "srec"].iter().map(|e| build_dir.join(format!("{}.{e}", settings.artifact))).filter(|p| p.is_file()).collect();
    let elf = outputs.iter().find(|p| util::suffix(p) == ".elf").cloned();
    if elf.is_none() {
        incomplete.push("ELF image not found".into());
    }
    let compilers = elf.as_deref().map(gnu::elf_compilers).unwrap_or_default();

    Ok(Build {
        ioc: read_ioc(&project_dir),
        project_dir,
        build_dir,
        name,
        config,
        settings,
        units,
        libraries,
        outputs,
        compilers,
        warnings: sorted_unique(warnings),
        incomplete: unique(incomplete),
        known: Vec::new(),
        build_type: "cubeide-managed".into(),
        objects: loose,
    })
}

/// The source is newer than its object by more than a second.
pub fn changed_after(source: &Path, object: &Path) -> bool {
    let time = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    match (source.is_file() && object.is_file(), time(source), time(object)) {
        (true, Some(s), Some(o)) => s > o + std::time::Duration::from_secs(1),
        _ => false,
    }
}
