// SPDX-License-Identifier: Apache-2.0
//! Evidence from a Make or CMake build: compile_commands.json, the compiler's
//! dependency files and the linker map.
//!
//! compile_commands.json lists every compiled file with its object. CMake
//! writes it with CMAKE_EXPORT_COMPILE_COMMANDS=ON; for a Makefile,
//! `bear -- make` or `flashwarden check --make` writes it. Headers come from
//! the .d files the compiler writes (-MMD or -MD), or from .ninja_deps for a
//! Ninja build. The linker map says what reached the image, as for the other
//! build systems.
//!
//! Only reads files the build wrote. Nothing from the project is run.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use serde_json::Value;

use crate::build::{sorted_unique, unique, Build, Resolver, Settings, Unit, SOURCE_SUFFIXES};
use crate::cubeide::{changed_after, read_ioc};
use crate::{gnu, util, Error, Result};

pub const KINDS: [&str; 2] = ["make", "cmake"];
/// Words that run the compiler for another program: ccache gcc ..., distcc gcc ...
pub const LAUNCHERS: [&str; 5] = ["ccache", "sccache", "distcc", "icecc", "buildcache"];
/// Options that take the next word as their value.
const WITH_VALUE: [&str; 25] = [
    "-o",
    "-MF",
    "-MT",
    "-MQ",
    "-I",
    "-include",
    "-imacros",
    "-isystem",
    "-iquote",
    "-idirafter",
    "-D",
    "-U",
    "-x",
    "-T",
    "-L",
    "-l",
    "-Xlinker",
    "-Xassembler",
    "-Xpreprocessor",
    "--sysroot",
    "-specs",
    "--specs",
    "-aux-info",
    "-dumpdir",
    "-dumpbase",
];
const SKIP_FOLDERS: [&str; 4] = ["CMakeFiles", ".git", ".cache", "__pycache__"];

static CACHE_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^([A-Za-z0-9_.-]+):[A-Z]+=(.*?)\r?$").unwrap());

/// CMakeCache.txt as NAME -> value.
pub fn cmake_cache(build_dir: &Path) -> Result<HashMap<String, String>> {
    let path = build_dir.join("CMakeCache.txt");
    let text = util::read_text(&path).map_err(|e| Error::io(&path, e))?;
    Ok(CACHE_LINE.captures_iter(&text).map(|c| (c[1].to_string(), c[2].to_string())).collect())
}

/// The words of a shell command line, as Python's shlex.split splits them;
/// plain white space splitting when it cannot be parsed.
pub fn split_command(command: &str) -> Vec<String> {
    shlex::split(command).unwrap_or_else(|| command.split_whitespace().map(String::from).collect())
}

/// The compiler's words of one compile_commands.json entry.
pub fn arguments(entry: &Value) -> Vec<String> {
    if let Some(list) = entry.get("arguments").and_then(Value::as_array) {
        return list.iter().map(py_str).collect();
    }
    match entry.get("command").and_then(Value::as_str) {
        Some(command) => split_command(command),
        None => Vec::new(),
    }
}

/// Python's str() of a JSON value.
pub fn py_str(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        other => other.to_string(),
    }
}

/// Launcher words (ccache and the like) taken off the front.
pub fn drop_launchers(mut words: Vec<String>) -> Vec<String> {
    while !words.is_empty() && LAUNCHERS.contains(&util::name(Path::new(&words[0])).as_str()) {
        words.remove(0);
    }
    words
}

/// The value of the last `name VALUE` or `nameVALUE` option, e.g. -o or -MF.
pub fn option_value(words: &[String], name: &str) -> Option<String> {
    let mut found = None;
    for (i, word) in words.iter().enumerate() {
        if word == name && i + 1 < words.len() {
            found = Some(words[i + 1].clone());
        } else if word.starts_with(name) && word.len() > name.len() && (name == "-o" || name == "-MF") {
            found = Some(word[name.len()..].to_string());
        }
    }
    found
}

fn source_suffix(path: &str) -> bool {
    let s = util::suffix(Path::new(path)).to_lowercase();
    SOURCE_SUFFIXES.contains(&s.as_str()) || s == ".sx"
}

/// The source file a compile names: the last word that is not an option.
pub fn source_word(words: &[String]) -> Option<String> {
    let mut found = None;
    let mut skip = false;
    for word in words.iter().skip(1) {
        if skip {
            skip = false;
            continue;
        }
        if WITH_VALUE.contains(&word.as_str()) {
            skip = true;
            continue;
        }
        if !word.starts_with('-') && source_suffix(word) {
            found = Some(word.clone());
        }
    }
    found
}

/// True for a command that compiles a file to an object (-c), not one that
/// only preprocesses, writes assembly or lists dependencies.
pub fn compiles(words: &[String]) -> bool {
    words.iter().any(|w| w == "-c") && !words.iter().any(|w| ["-E", "-S", "-M", "-MM"].contains(&w.as_str()))
}

/// -D options every compile has, in the order of the first one.
pub fn common_defines(all_words: &[Vec<String>]) -> Vec<String> {
    let sets: Vec<Vec<String>> = all_words
        .iter()
        .map(|words| {
            let mut defines = Vec::new();
            let mut take = false;
            for word in words {
                if take {
                    defines.push(word.clone());
                    take = false;
                } else if word == "-D" {
                    take = true;
                } else if let Some(d) = word.strip_prefix("-D") {
                    defines.push(d.to_string());
                }
            }
            defines
        })
        .collect();
    let Some(first) = sets.first() else { return Vec::new() };
    let shared: Vec<HashSet<&String>> = sets[1..].iter().map(|s| s.iter().collect()).collect();
    unique(first.clone()).into_iter().filter(|d| shared.iter().all(|s| s.contains(d))).collect()
}

fn cpu(all_words: &[Vec<String>]) -> Option<String> {
    let found: HashSet<String> = all_words.iter().flatten().filter_map(|w| w.strip_prefix("-mcpu=").map(String::from)).collect();
    if found.len() == 1 {
        found.into_iter().next()
    } else {
        None
    }
}

/// Files matching pattern up to depth folders down, without CMake's own
/// folders and hidden ones.
fn search(folder: &Path, pattern: &str, depth: usize) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut level = vec![folder.to_path_buf()];
    for _ in 0..=depth {
        let mut following = Vec::new();
        for here in &level {
            for child in util::list_dir(here) {
                if child.is_dir() {
                    let n = util::name(&child);
                    if !SKIP_FOLDERS.contains(&n.as_str()) && !n.starts_with('.') {
                        following.push(child);
                    }
                } else if util::fnmatchcase(&util::name(&child), pattern) {
                    found.push(child);
                }
            }
        }
        level = following;
    }
    found
}

static PROJECT_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^ProjectManager\.ProjectName=(.+?)\s*$").unwrap());

/// The project name an STM32CubeMX .ioc gives, for a CubeMX Makefile project.
fn ioc_project_name(project_dir: &Path) -> Option<String> {
    let ioc = util::glob(project_dir, "*.ioc").into_iter().next()?;
    PROJECT_NAME.captures(&util::read_text_or_empty(&ioc)).map(|c| c[1].to_string())
}

fn is_elf(path: &Path) -> bool {
    use std::io::Read;
    let mut magic = [0u8; 4];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut magic)).is_ok() && &magic == b"\x7fELF"
}

fn pick_map(
    build_dir: &Path,
    map_file: Option<&Path>,
    elf: Option<&Path>,
    incomplete: &mut Vec<String>,
    objects: &HashSet<PathBuf>,
    resolver: &Resolver,
) -> Result<Option<PathBuf>> {
    if let Some(m) = map_file {
        if !m.is_file() {
            return Err(Error::msg(format!("linker map not found: {}", m.display())));
        }
        return Ok(Some(util::resolve(m)));
    }
    if let Some(e) = elf {
        for candidate in [util::with_suffix(e, ".map"), e.with_file_name(format!("{}.map", util::name(e)))] {
            if candidate.is_file() {
                return Ok(Some(util::resolve(&candidate)));
            }
        }
    }
    let maps = search(build_dir, "*.map", 4);
    if maps.len() == 1 {
        return Ok(Some(util::resolve(&maps[0])));
    }
    if !maps.is_empty() && !objects.is_empty() {
        // The map that names the most of the compiled objects is this build's.
        let names: HashSet<String> = objects.iter().map(|o| util::name(o)).collect();
        let mut scores = Vec::new();
        for candidate in maps.iter().take(20) {
            let entries = gnu::parse_map(&util::read_text_or_empty(candidate));
            let mut hits: HashSet<String> = HashSet::new();
            for entry in entries.keys() {
                let (file, member) = gnu::split_member(entry);
                let resolved = resolver.resolve(&file);
                if member.as_ref().is_some_and(|m| names.contains(m)) || objects.contains(&resolved) {
                    hits.insert(match member {
                        Some(m) => format!("m:{m}"),
                        None => format!("p:{}", resolved.display()),
                    });
                }
            }
            scores.push((hits.len(), candidate.clone()));
        }
        let best = scores.iter().map(|s| s.0).max().unwrap_or(0);
        let top: Vec<&PathBuf> = scores.iter().filter(|s| s.0 == best).map(|s| &s.1).collect();
        if best > 0 && top.len() == 1 {
            return Ok(Some(util::resolve(top[0])));
        }
    }
    if !maps.is_empty() {
        let beside_elf: Vec<&PathBuf> =
            maps.iter().filter(|m| [util::with_suffix(m, ".elf"), util::with_suffix(m, ""), util::with_suffix(m, ".out")].iter().any(|p| is_elf(p))).collect();
        if beside_elf.len() == 1 {
            return Ok(Some(util::resolve(beside_elf[0])));
        }
        incomplete
            .push(format!("several linker maps found ({}): choose one with --map", maps.iter().take(4).map(|m| util::name(m)).collect::<Vec<_>>().join(", ")));
        return Ok(None);
    }
    incomplete.push("linker map not found: link with -Wl,-Map=<file>.map, or give --map".into());
    Ok(None)
}

fn pick_elf(build_dir: &Path, elf: Option<&Path>, map_file: Option<&Path>) -> Result<Option<PathBuf>> {
    if let Some(e) = elf {
        if !e.is_file() {
            return Err(Error::msg(format!("ELF image not found: {}", e.display())));
        }
        return Ok(Some(util::resolve(e)));
    }
    if let Some(m) = map_file {
        let stem = util::with_suffix(m, "");
        for candidate in [util::with_suffix(&stem, ".elf"), stem.clone(), util::with_suffix(&stem, ".out"), util::with_suffix(&stem, ".axf")] {
            if candidate != m && is_elf(&candidate) {
                return Ok(Some(util::resolve(&candidate)));
            }
        }
    }
    let images: Vec<PathBuf> = search(build_dir, "*.elf", 4).into_iter().filter(|p| is_elf(p)).collect();
    Ok(if images.len() == 1 { Some(util::resolve(&images[0])) } else { None })
}

/// The .d file a compile wrote: -MF, else next to the object.
fn depfile(words: &[String], directory: &Path, obj: &Path, resolver: &Resolver) -> Option<PathBuf> {
    if let Some(named) = option_value(words, "-MF") {
        let path = if Path::new(&named).is_absolute() { resolver.resolve(&named) } else { resolver.resolve(&util::posix(&directory.join(&named))) };
        return if path.is_file() { Some(path) } else { None };
    }
    [obj.with_file_name(format!("{}.d", util::name(obj))), util::with_suffix(obj, ".d")].into_iter().find(|c| c.is_file())
}

static TARGET_DIR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/CMakeFiles/([^/]+)\.dir/").unwrap());

/// A Make project (folder: where make ran) or a CMake build folder.
///
/// compile_commands: the file, if not the usual one; build_dir (Make): where
/// the objects, map and ELF are, if not the project folder.
#[allow(clippy::too_many_arguments)]
pub fn read_build(
    kind: &str,
    folder: &Path,
    compile_commands: Option<&Path>,
    build_dir_arg: Option<&Path>,
    map_file: Option<&Path>,
    elf: Option<&Path>,
    path_map: &[(String, String)],
) -> Result<Build> {
    if !KINDS.contains(&kind) {
        return Err(Error::msg(format!("unknown build system '{kind}'")));
    }
    let folder = util::resolve(folder);
    if !folder.is_dir() {
        return Err(Error::msg(format!("not a folder: {}", folder.display())));
    }
    let mut warnings: Vec<String> = Vec::new();
    let mut incomplete: Vec<String> = Vec::new();
    let mut cache = HashMap::new();
    let (project_dir, build_dir, resolver, name, config, default_commands, hint): (PathBuf, PathBuf, Resolver, String, String, PathBuf, &str);
    if kind == "cmake" {
        if build_dir_arg.is_some() {
            return Err(Error::msg("--build-dir is for --make: with --cmake, give the build folder"));
        }
        if !folder.join("CMakeCache.txt").is_file() {
            return Err(Error::msg(format!(
                "{} has no CMakeCache.txt, so it is not a CMake build folder: configure and build the project first",
                folder.display()
            )));
        }
        build_dir = folder.clone();
        resolver = Resolver::new(&build_dir, path_map);
        cache = cmake_cache(&build_dir)?;
        let home = cache.get("CMAKE_HOME_DIRECTORY").filter(|h| !h.is_empty());
        project_dir = match home {
            Some(h) => resolver.resolve(h),
            None => build_dir.clone(),
        };
        if home.is_some() && !project_dir.is_dir() {
            incomplete.push("the project's source folder is not on this machine (see --path-map)".into());
        }
        name = cache.get("CMAKE_PROJECT_NAME").filter(|n| !n.is_empty()).cloned().unwrap_or_else(|| util::name(&project_dir));
        config = cache.get("CMAKE_BUILD_TYPE").filter(|n| !n.is_empty()).cloned().unwrap_or_else(|| "cmake".into());
        default_commands = build_dir.join("compile_commands.json");
        hint = "configure the build with -DCMAKE_EXPORT_COMPILE_COMMANDS=ON (or set it in CMakeLists.txt) and build again";
    } else {
        project_dir = folder.clone();
        build_dir = util::resolve(build_dir_arg.unwrap_or(&folder));
        resolver = Resolver::new(&build_dir, path_map);
        name = ioc_project_name(&project_dir).unwrap_or_else(|| util::name(&project_dir));
        config = "make".to_string();
        default_commands = [&project_dir, &build_dir]
            .iter()
            .map(|p| p.join("compile_commands.json"))
            .find(|p| p.is_file())
            .unwrap_or_else(|| project_dir.join("compile_commands.json"));
        hint = "make one with `bear -- make` (https://github.com/rizsotto/Bear), or run `flashwarden check --make`, which writes it";
    }
    let commands_file = util::resolve(compile_commands.unwrap_or(&default_commands));
    if !commands_file.is_file() {
        return Err(Error::msg(format!("compile_commands.json not found at {}: {hint}", commands_file.display())));
    }
    let file_name = util::name(&commands_file);
    let text = util::read_text(&commands_file).map_err(|e| Error::io(&commands_file, e))?;
    let entries: Value = serde_json::from_str(&text).map_err(|e| Error::msg(format!("{file_name} is not valid JSON: {e}")))?;
    let Some(entries) = entries.as_array() else {
        return Err(Error::msg(format!("{file_name}: expected a list of compile commands")));
    };

    let ninja_log = build_dir.join(".ninja_deps");
    let mut ninja_deps: HashMap<PathBuf, Vec<String>> = HashMap::new();
    if ninja_log.is_file() {
        for (k, v) in gnu::read_ninja_deps(&ninja_log).map_err(Error::msg)? {
            ninja_deps.insert(resolver.resolve(&k), v);
        }
    }

    let mut records: Vec<(Vec<String>, PathBuf, PathBuf, PathBuf)> = Vec::new(); // words, directory, source, object
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut skipped = 0;
    for entry in entries {
        if !entry.is_object() || entry.get("file").is_none() || entry.get("directory").is_none() {
            return Err(Error::msg(format!("{file_name}: each entry needs 'directory' and 'file'")));
        }
        let words = drop_launchers(arguments(entry));
        if words.is_empty() || !compiles(&words) {
            skipped += 1;
            continue;
        }
        let directory = resolver.resolve(&py_str(&entry["directory"]));
        let raw_source = py_str(&entry["file"]);
        let source =
            if Path::new(&raw_source).is_absolute() { resolver.resolve(&raw_source) } else { resolver.resolve(&util::posix(&directory.join(&raw_source))) };
        let output = entry.get("output").filter(|o| !matches!(o, Value::Null) && !(o.as_str() == Some(""))).map(py_str).or_else(|| option_value(&words, "-o"));
        let obj = match output {
            Some(o) if Path::new(&o).is_absolute() => PathBuf::from(o),
            Some(o) => directory.join(o),
            // gcc -c x.c writes x.o in the working folder
            None => directory.join(format!("{}.o", util::stem(Path::new(&raw_source)))),
        };
        let obj = resolver.resolve(&util::posix(&obj));
        if seen.insert(obj.clone()) {
            records.push((words, directory, source, obj));
        }
    }
    let unit_objects: HashSet<PathBuf> = records.iter().map(|r| r.3.clone()).collect();

    let picked_map = pick_map(&build_dir, map_file, elf, &mut incomplete, &unit_objects, &resolver)?;
    let picked_elf = pick_elf(&build_dir, elf, picked_map.as_deref())?;
    let mut sizes: IndexMap<(PathBuf, Option<String>), u64> = IndexMap::new();
    if let Some(map) = &picked_map {
        for (entry, size) in gnu::parse_map(&util::read_text_or_empty(map)) {
            let (file, member) = gnu::split_member(&entry);
            if util::name(Path::new(&file)).contains("ltrans") {
                incomplete.push("link-time optimisation hides which objects were linked".into());
            }
            sizes.insert((resolver.resolve(&file), member), size);
        }
    }

    let in_project = |path: &Path| [&build_dir, &project_dir].iter().any(|p| path.starts_with(p));

    // Members of archives the project's folders hold, by object name.
    let mut members: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for (file, member) in sizes.keys() {
        if let Some(m) = member {
            if in_project(file) {
                members.entry(m.clone()).or_default().push(file.clone());
            }
        }
    }

    let mut units: Vec<Unit> = Vec::new();
    let mut used_words: Vec<Vec<String>> = Vec::new();
    let mut taken: HashSet<(PathBuf, String)> = HashSet::new(); // archive members a compiled object accounts for
    let mut no_deps = 0;
    let mut ambiguous: Vec<String> = Vec::new();
    for (words, directory, source, obj) in &records {
        let suffix = util::suffix(source).to_lowercase();
        if !(SOURCE_SUFFIXES.contains(&suffix.as_str()) || suffix == ".sx") {
            continue;
        }
        used_words.push(words.clone());

        let mut linked = None;
        if !sizes.is_empty() {
            let mut l = *sizes.get(&(obj.clone(), None)).unwrap_or(&0);
            let obj_name = util::name(obj);
            let mut archives: Vec<PathBuf> = members.get(&obj_name).cloned().unwrap_or_default();
            let distinct = |list: &[PathBuf]| list.iter().collect::<HashSet<_>>().len();
            if let Some(target) = TARGET_DIR.captures(&util::posix(obj)) {
                if distinct(&archives) > 1 {
                    let wanted = [format!("lib{}.a", &target[1]), format!("{}.a", &target[1])];
                    let named: Vec<PathBuf> = archives.iter().filter(|a| wanted.contains(&util::name(a))).cloned().collect();
                    if !named.is_empty() {
                        archives = named;
                    }
                }
            }
            if distinct(&archives) == 1 {
                let archive = archives[0].clone();
                l += sizes[&(archive.clone(), Some(obj_name.clone()))];
                taken.insert((archive, obj_name));
            } else if distinct(&archives) > 1 {
                ambiguous.push(obj_name);
            }
            linked = Some(l);
        }

        let paths: Vec<PathBuf> = if let Some(dep) = depfile(words, directory, obj, &resolver) {
            gnu::parse_depfile(&util::read_text_or_empty(&dep))
                .iter()
                .map(|p| if Path::new(p).is_absolute() { resolver.resolve(p) } else { resolver.resolve(&util::posix(&directory.join(p))) })
                .collect()
        } else if let Some(listed) = ninja_deps.get(obj) {
            listed.iter().map(|p| if Path::new(p).is_absolute() { resolver.resolve(p) } else { resolver.resolve(&util::posix(&build_dir.join(p))) }).collect()
        } else {
            if util::suffix(source) != ".s" || words.iter().any(|w| w == "assembler-with-cpp") {
                no_deps += 1; // plain .s is not preprocessed, so it has no headers
            }
            Vec::new()
        };
        let mut headers: Vec<PathBuf> = Vec::new();
        for p in paths {
            if p != *source && !headers.contains(&p) {
                headers.push(p);
            }
        }
        for path in std::iter::once(source).chain(headers.iter()) {
            if !path.is_file() {
                incomplete.push(format!("file used by the build is missing: {}", util::name(path)));
            }
        }
        if [".cpp", ".cc", ".cxx"].contains(&suffix.as_str()) {
            warnings.push(format!("{}: C++ is listed but not yet analysed", util::name(source)));
        }
        if changed_after(source, obj) {
            warnings.push(format!("{} changed after it was compiled; rebuild before release", util::name(source)));
        }
        units.push(Unit { obj: util::name(obj), source: Some(source.clone()), headers, linked_bytes: linked });
    }

    if units.is_empty() {
        return Err(Error::msg(format!("{file_name} lists no compiled C or assembly source")));
    }
    if no_deps > 0 {
        warnings.push(format!("{no_deps} compiled file(s) have no dependency file, so their headers are unknown: compile with -MMD (or -MD)"));
    }
    if !ambiguous.is_empty() {
        let list = sorted_unique(ambiguous);
        warnings.push(format!(
            "object names found in more than one of the project's libraries, so their bytes in the image are not counted: {}",
            list.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if !sizes.is_empty() && !units.iter().any(|u| u.linked_bytes.unwrap_or(0) > 0) {
        incomplete.push("the linker map shows no compiled object in the image: wrong map file, or the paths do not match (see --path-map)".into());
    }
    // Archives: those the project built (a member is a compiled object) count
    // through their objects; any other archive is a library the link used.
    let built: HashSet<PathBuf> = taken.iter().map(|(a, _)| a.clone()).collect();
    let mut libraries: IndexMap<String, (Option<PathBuf>, u64)> = IndexMap::new();
    let mut loose: IndexMap<String, (Option<PathBuf>, Option<u64>)> = IndexMap::new();
    for ((file, member), &size) in &sizes {
        match member {
            Some(_) if !built.contains(file) => {
                let key = util::name(file);
                let old = libraries.get(&key).map_or(0, |l| l.1);
                libraries.insert(key, (if file.is_file() { Some(file.clone()) } else { None }, old + size));
            }
            Some(m) if !taken.contains(&(file.clone(), m.clone())) && size > 0 => {
                let key = format!("{}({m})", util::name(file));
                let old = loose.get(&key).and_then(|l| l.1).unwrap_or(0);
                loose.insert(key, (None, Some(old + size)));
            }
            None if size > 0 && !unit_objects.contains(file) => {
                let key = util::name(file);
                let old = loose.get(&key).and_then(|l| l.1).unwrap_or(0);
                loose.insert(key, (if file.is_file() { Some(file.clone()) } else { None }, Some(old + size)));
            }
            _ => {}
        }
    }

    let mut outputs: Vec<PathBuf> = Vec::new();
    if let Some(e) = &picked_elf {
        let stem = if util::suffix(e).is_empty() { e.clone() } else { util::with_suffix(e, "") };
        outputs.push(e.clone());
        for ext in ["bin", "hex", "srec"] {
            let p = util::with_suffix(&stem, &format!(".{ext}"));
            if p.is_file() && p != *e {
                outputs.push(p);
            }
        }
    } else {
        incomplete.push("ELF image not found: give --elf".into());
    }
    let ioc = if project_dir.is_dir() { read_ioc(&project_dir) } else { IndexMap::new() };
    let mut settings = Settings {
        artifact: picked_elf.as_ref().map(|e| util::name(&util::with_suffix(e, ""))).unwrap_or_else(|| name.clone()),
        defines: common_defines(&used_words),
        ..Default::default()
    };
    settings.set("mcu", ioc.get("Mcu.UserName").cloned());
    settings.set("cpu", cpu(&used_words));
    settings.set("build_system", Some(if kind == "cmake" { "CMake" } else { "Make" }.into()));
    if kind == "cmake" {
        if let Some(g) = cache.get("CMAKE_GENERATOR").filter(|g| !g.is_empty()) {
            settings.set("generator", Some(g.clone()));
        }
    }
    if skipped > 0 {
        warnings.push(format!("{skipped} entr{} in {file_name} compile nothing to an object and were left out", if skipped == 1 { "y" } else { "ies" }));
    }
    Ok(Build {
        compilers: picked_elf.as_deref().map(gnu::elf_compilers).unwrap_or_default(),
        project_dir,
        build_dir,
        name,
        config,
        settings,
        units,
        libraries,
        outputs,
        ioc,
        warnings: sorted_unique(warnings),
        incomplete: unique(incomplete),
        known: Vec::new(),
        build_type: kind.to_string(),
        objects: loose,
    })
}
