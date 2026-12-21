// SPDX-License-Identifier: Apache-2.0
//! Code quality tools for `flashwarden check`: the build's own compile
//! commands, compiler warnings, stack usage, cppcheck and clang-tidy.
//!
//! Each reader turns a tool's output into Finding objects. The runners call
//! the tools with the compile commands of the build, so they see the same
//! files, defines and include paths the compiler did.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::compiledb::{self, drop_launchers};
use crate::{util, Error, Result};

pub const C_SUFFIXES: [&str; 4] = [".c", ".cpp", ".cc", ".cxx"];
pub const SOURCE_SUFFIXES: [&str; 7] = [".c", ".cpp", ".cc", ".cxx", ".s", ".S", ".sx"];
static COMPILER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:.*[-/])?(?:gcc|g\+\+|cc|c\+\+|clang|clang\+\+)(?:-[\d.]+)?(?:\.exe)?$").unwrap());
/// Options only ST's "GNU Tools for STM32" knows; CubeIDE adds them to every compile.
pub const ST_ONLY_OPTIONS: [&str; 1] = ["-fcyclomatic-complexity"];
/// GCC options clang rejects or that would make it write files.
const CLANG_DROP: [&str; 8] =
    ["-fcyclomatic-complexity", "-fstack-usage", "-MMD", "-MD", "-MP", "-fanalyzer", "-fno-tree-loop-distribute-patterns", "-fcallgraph-info"];
const CLANG_DROP_WITH_VALUE: [&str; 4] = ["-MF", "-MT", "-MQ", "-o"];
const CLANG_DROP_PREFIX: [&str; 6] = ["--specs=", "-specs=", "-fcallgraph-info=", "-fanalyzer-", "-fdump-", "-fstack-usage="];

pub fn suffix_in(path: &Path, list: &[&str]) -> bool {
    list.contains(&util::suffix(path).as_str())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    /// gcc | cppcheck | misra | clang-tidy | complexity | stack | licence | sbom | spdx
    pub tool: String,
    /// -Wunused-variable, nullPointer, misra-c2012-15.5, bugprone-..., ...
    pub rule: String,
    /// error | warning | style | performance | portability | information | note
    pub severity: String,
    pub message: String,
    /// Absolute path, or None for project-wide findings.
    pub file: Option<String>,
    pub line: Option<u64>,
    pub column: Option<u64>,
    /// Not in the baseline.
    pub new: bool,
    /// Baseline key, set by the check.
    pub key: String,
}

impl Finding {
    pub fn new(tool: &str, rule: &str, severity: &str, message: impl Into<String>) -> Finding {
        Finding {
            tool: tool.into(),
            rule: rule.into(),
            severity: severity.into(),
            message: message.into(),
            file: None,
            line: None,
            column: None,
            new: true,
            key: String::new(),
        }
    }
    pub fn at(mut self, file: Option<String>, line: Option<u64>, column: Option<u64>) -> Finding {
        self.file = file;
        self.line = line;
        self.column = column;
        self
    }
}

#[derive(Clone, Debug)]
pub struct CompileCommand {
    pub directory: PathBuf,
    pub file: PathBuf,
    pub arguments: Vec<String>,
    pub output: Option<String>,
}

impl CompileCommand {
    pub fn to_json(&self) -> Value {
        let mut v = json!({"directory": util::posix(&self.directory), "file": util::posix(&self.file), "arguments": self.arguments});
        if let Some(o) = self.output.as_ref().filter(|o| !o.is_empty()) {
            v["output"] = json!(o);
        }
        v
    }
}

/// The version line a tool prints, or its first line.
pub fn tool_version(program: &Path, args: &[&str]) -> Option<String> {
    let mut command = Command::new(program);
    command.args(args);
    let out = util::run(&mut command, Some(Duration::from_secs(60)))?;
    let text = if out.stdout.is_empty() { out.stderr } else { out.stdout };
    let lines: Vec<&str> = util::splitlines(text.trim());
    static NUMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+\.\d+").unwrap());
    for line in &lines {
        if line.to_lowercase().contains("version") || NUMBER.is_match(line) {
            return Some(line.trim().to_string());
        }
    }
    lines.first().map(|l| l.trim().to_string())
}

fn shell_quote(text: &str) -> String {
    if !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || "@%+=:,./-_".contains(c)) {
        text.to_string()
    } else {
        format!("'{}'", text.replace('\'', "'\"'\"'"))
    }
}

// --- the build ------------------------------------------------------------

/// Write wrappers for compilers that reject options only ST's GCC knows.
///
/// CubeIDE's generated makefiles pass -fcyclomatic-complexity to every
/// compile. Arm's own toolchain and distribution packages do not have it, so
/// the wrapper drops it and runs the real compiler. Returns notes on what was
/// wrapped.
pub fn compiler_wrapper(folder: &Path, compilers: &[&str], env_path: &str) -> Result<Vec<String>> {
    let mut notes = Vec::new();
    for name in compilers {
        let Some(real) = util::which(name, Some(env_path)) else { continue };
        let mut probe = Command::new(&real);
        probe.args(ST_ONLY_OPTIONS).args(["-E", "-x", "c", "-o", "/dev/null", "/dev/null"]);
        if util::run(&mut probe, None).is_some_and(|o| o.code == 0) {
            continue;
        }
        std::fs::create_dir_all(folder).map_err(|e| Error::io(folder, e))?;
        let wrapper = folder.join(name);
        let drops = ST_ONLY_OPTIONS.join(" | ");
        let text = format!(
            "#!/bin/sh\n# Written by flashwarden check: drops options only ST's GCC knows,\n# then runs the real compiler.\nfor a do shift; case $a in {drops}) ;; *) set -- \"$@\" \"$a\" ;; esac; done\nexec {} \"$@\"\n",
            shell_quote(&util::posix(&real))
        );
        std::fs::write(&wrapper, text).map_err(|e| Error::io(&wrapper, e))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).map_err(|e| Error::io(&wrapper, e))?;
        }
        notes.push(format!(
            "{name} ({}) has no {}, which only ST's GCC has; it was dropped from the build's compile commands",
            real.display(),
            ST_ONLY_OPTIONS.join(", ")
        ));
    }
    Ok(notes)
}

/// Apply OLD=NEW to the generated build files (makefile, *.mk, objects.list).
/// Returns how many files changed; their old contents go into originals so
/// that restore_files() can put them back and the checkout stays clean.
pub fn rewrite_paths(build_dir: &Path, path_map: &[(String, String)], originals: &mut IndexMap<PathBuf, Vec<u8>>) -> Result<usize> {
    let mut changed = 0;
    let mut files = vec![build_dir.join("makefile"), build_dir.join("objects.list")];
    files.extend(util::rglob(build_dir, "*.mk"));
    for path in files {
        if !path.is_file() {
            continue;
        }
        let text = util::read_text_or_empty(&path);
        let mut new = text.clone();
        for (old, replacement) in path_map {
            new = new.replace(old.as_str(), replacement);
        }
        if new != text {
            if !originals.contains_key(&path) {
                originals.insert(path.clone(), std::fs::read(&path).map_err(|e| Error::io(&path, e))?);
            }
            std::fs::write(&path, new).map_err(|e| Error::io(&path, e))?;
            changed += 1;
        }
    }
    Ok(changed)
}

pub fn restore_files(originals: &mut IndexMap<PathBuf, Vec<u8>>) {
    for (path, data) in originals.iter() {
        let _ = std::fs::write(path, data);
    }
    originals.clear();
}

/// OLD=NEW pairs for absolute paths from another machine: the shortest tail
/// of each missing path that exists in the project gives its old root. For
/// example /home/dev/ws/f3-demo/STM32.ld with STM32.ld in the project maps
/// /home/dev/ws/f3-demo to the project folder.
pub fn guess_path_map(missing: &[String], project: &Path) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for name in missing {
        let parts: Vec<String> = Path::new(name).components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
        for k in 1..parts.len().saturating_sub(1) {
            let tail: PathBuf = parts[parts.len() - k..].iter().collect();
            if project.join(&tail).exists() {
                let old: PathBuf = parts[..parts.len() - k].iter().collect();
                let old = util::posix(&old);
                if !pairs.iter().any(|(o, _)| *o == old) {
                    pairs.push((old, util::posix(project)));
                }
                break;
            }
        }
    }
    pairs
}

static LINKER_SCRIPT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"-T"?(/[^"\s]+)"#).unwrap());
static SUBDIR_SOURCE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^(/\S+\.(?:c|s|S|cpp))\s*\\?$").unwrap());

/// Absolute paths the generated makefile names that do not exist here, such
/// as the linker script in the developer's workspace.
pub fn missing_build_inputs(build_dir: &Path) -> Vec<String> {
    let makefile = build_dir.join("makefile");
    if !makefile.is_file() {
        return Vec::new();
    }
    let text = util::read_text_or_empty(&makefile);
    let mut found: HashSet<String> = LINKER_SCRIPT.captures_iter(&text).map(|c| c[1].to_string()).collect();
    let listing = build_dir.join("objects.list");
    if listing.is_file() {
        for x in util::splitlines(&util::read_text_or_empty(&listing)) {
            let x = x.trim().trim_matches('"');
            if x.starts_with('/') {
                found.insert(x.to_string());
            }
        }
    }
    for fragment in util::rglob(build_dir, "subdir.mk") {
        found.extend(SUBDIR_SOURCE.captures_iter(&util::read_text_or_empty(&fragment)).map(|c| c[1].to_string()));
    }
    let mut out: Vec<String> = found.into_iter().filter(|p| !Path::new(p).exists()).collect();
    out.sort();
    out
}

/// Run a command, write its output to a log (and the console).
pub fn run_logged(command: &[String], cwd: &Path, env: &IndexMap<String, String>, log: &Path, echo: bool) -> Result<i32> {
    let mut file = std::fs::File::create(log).map_err(|e| Error::io(log, e))?;
    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .current_dir(cwd)
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::msg(format!("{}: {e}", command[0])))?;
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let mut readers = Vec::new();
    for pipe in
        [child.stdout.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>), child.stderr.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>)]
            .into_iter()
            .flatten()
    {
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || {
            let mut reader = BufReader::new(pipe);
            let mut line = Vec::new();
            while reader.read_until(b'\n', &mut line).unwrap_or(0) > 0 {
                if tx.send(std::mem::take(&mut line)).is_err() {
                    break;
                }
            }
        }));
    }
    drop(tx);
    let stdout = std::io::stdout();
    for line in rx {
        let text = String::from_utf8_lossy(&line);
        let _ = file.write_all(text.as_bytes());
        if echo {
            let mut out = stdout.lock();
            let _ = out.write_all(text.as_bytes());
        }
    }
    for r in readers {
        let _ = r.join();
    }
    let status = child.wait().map_err(|e| Error::msg(format!("{}: {e}", command[0])))?;
    Ok(status.code().unwrap_or(-1))
}

/// The compile commands of the build, from a dry run of its makefile
/// (`make -n -B all`): nothing is compiled, and every file is listed. -w
/// names the folder of each recursive make, so its relative paths resolve.
pub fn compile_commands(build_dir: &Path, env: &IndexMap<String, String>, make: &Path, target: Option<&str>) -> Result<Vec<CompileCommand>> {
    let mut args: Vec<String> = vec!["-n".into(), "-B".into(), "-w".into()];
    if let Some(t) = target.filter(|t| !t.is_empty()) {
        args.push(t.into());
    }
    let mut command = Command::new(make);
    command.args(&args).current_dir(build_dir).env_clear().envs(env);
    let out = util::run(&mut command, None).ok_or_else(|| Error::msg(format!("make could not be run in {}", build_dir.display())))?;
    if out.code != 0 {
        let last = util::splitlines(out.stderr.trim()).last().map(|s| s.to_string()).unwrap_or_else(|| "no output".into());
        let last = if out.stderr.trim().is_empty() { "no output".to_string() } else { last };
        return Err(Error::msg(format!("make {} failed in {}: {last}", args.join(" "), build_dir.display())));
    }
    Ok(parse_dry_run(&out.stdout, build_dir))
}

/// compile_commands.json (from CMake or bear) as CompileCommand objects;
/// entries that compile nothing to an object are left out.
pub fn load_compile_commands(path: &Path) -> Result<Vec<CompileCommand>> {
    let text = util::read_text(path).map_err(|e| Error::io(path, e))?;
    let entries: Value = serde_json::from_str(&text).map_err(|e| Error::msg(format!("{}: {e}", path.display())))?;
    let Some(entries) = entries.as_array() else {
        return Err(Error::msg(format!("{}: expected a list of compile commands", path.display())));
    };
    let mut commands: IndexMap<PathBuf, CompileCommand> = IndexMap::new();
    for entry in entries {
        if !entry.is_object() || entry.get("file").is_none() || entry.get("directory").is_none() {
            continue;
        }
        let words = drop_launchers(compiledb::arguments(entry));
        if words.is_empty() || !compiledb::compiles(&words) {
            continue;
        }
        let directory = PathBuf::from(compiledb::py_str(&entry["directory"]));
        let file = PathBuf::from(compiledb::py_str(&entry["file"]));
        let file = util::resolve(&if file.is_absolute() { file } else { directory.join(file) });
        if !suffix_in(&file, &SOURCE_SUFFIXES) {
            continue;
        }
        let output =
            entry.get("output").filter(|o| !o.is_null() && o.as_str() != Some("")).map(compiledb::py_str).or_else(|| compiledb::option_value(&words, "-o"));
        commands.insert(file.clone(), CompileCommand { directory: util::resolve(&directory), file, arguments: words, output });
    }
    Ok(commands.into_values().collect())
}

static MAKE_DIR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\S*make(?:\[\d+\])?: (Entering|Leaving) directory [`'\x{2018}](.+?)['\x{2019}]$").unwrap());
const DRY_RUN_WITH_VALUE: [&str; 15] =
    ["-o", "-MF", "-MT", "-MQ", "-I", "-include", "-imacros", "-isystem", "-iquote", "-idirafter", "-D", "-U", "-x", "-T", "-L"];

pub fn parse_dry_run(text: &str, build_dir: &Path) -> Vec<CompileCommand> {
    let mut commands: IndexMap<PathBuf, CompileCommand> = IndexMap::new();
    let mut folders = vec![util::resolve(build_dir)];
    for line in util::splitlines(text) {
        let line = line.trim();
        if let Some(m) = MAKE_DIR.captures(line) {
            if &m[1] == "Entering" {
                folders.push(util::resolve(Path::new(&m[2])));
            } else if folders.len() > 1 {
                folders.pop();
            }
            continue;
        }
        if line.is_empty() || !line.contains("-c") {
            continue;
        }
        let Some(words) = shlex::split(line) else { continue };
        let words = drop_launchers(words);
        if words.is_empty() || !COMPILER.is_match(&words[0]) || !words.iter().any(|w| w == "-c") {
            continue;
        }
        let (mut source, mut output, mut skip) = (None, None, false);
        for (i, word) in words.iter().enumerate().skip(1) {
            if skip {
                skip = false;
                continue;
            }
            if DRY_RUN_WITH_VALUE.contains(&word.as_str()) {
                if word == "-o" && i + 1 < words.len() {
                    output = Some(words[i + 1].clone());
                }
                skip = true;
                continue;
            }
            if !word.starts_with('-') && suffix_in(Path::new(word), &SOURCE_SUFFIXES) {
                source = Some(word.clone());
            }
        }
        let Some(source) = source else { continue };
        let here = folders.last().cloned().unwrap_or_else(|| util::resolve(build_dir));
        let file = if Path::new(&source).is_absolute() { util::resolve(Path::new(&source)) } else { util::resolve(&here.join(&source)) };
        commands.insert(file.clone(), CompileCommand { directory: here, file, arguments: words, output });
    }
    commands.into_values().collect()
}

static GCC_DIAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?P<file>[^:\s][^:]*):(?P<line>\d+):(?:(?P<col>\d+):)? (?P<sev>warning|error): (?P<msg>.*?)(?: \[(?P<rule>-W[^\]]+)\])?$").unwrap()
});

fn located(build_dir: &Path, file: &str) -> String {
    let path = Path::new(file);
    util::posix(&util::resolve(&if path.is_absolute() { path.to_path_buf() } else { build_dir.join(path) }))
}

/// Warnings and errors from a build log (GCC's file:line:col: warning: ... [-Wx]).
pub fn compiler_findings(log_text: &str, build_dir: &Path) -> Vec<Finding> {
    let mut found = Vec::new();
    for line in util::splitlines(log_text) {
        let Some(m) = GCC_DIAG.captures(line.trim()) else { continue };
        let sev = &m["sev"];
        let rule = m.name("rule").map(|r| r.as_str().to_string()).unwrap_or_else(|| if sev == "error" { "error" } else { "warning" }.into());
        found.push(Finding::new("gcc", &rule, sev, &m["msg"]).at(
            Some(located(build_dir, &m["file"])),
            m["line"].parse().ok(),
            m.name("col").and_then(|c| c.as_str().parse().ok()),
        ));
    }
    found
}

/// One function's stack frame, from a .su file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct StackRow {
    pub file: String,
    pub line: u64,
    pub column: u64,
    pub function: String,
    pub bytes: u64,
    pub kind: String,
}

static SU: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+):(?P<func>[^\t]+)\t(?P<bytes>\d+)\t(?P<kind>[\w,]+)\s*$").unwrap());

/// Per-function stack frames from GCC's .su files (-fstack-usage).
pub fn stack_usage(build_dir: &Path) -> Vec<StackRow> {
    let mut rows = Vec::new();
    for su in util::rglob(build_dir, "*.su") {
        for line in util::splitlines(&util::read_text_or_empty(&su)) {
            let Some(m) = SU.captures(line) else { continue };
            rows.push(StackRow {
                file: located(build_dir, &m["file"]),
                line: m["line"].parse().unwrap_or(0),
                column: m["col"].parse().unwrap_or(0),
                function: m["func"].to_string(),
                bytes: m["bytes"].parse().unwrap_or(0),
                kind: m["kind"].to_string(),
            });
        }
    }
    rows
}

// --- cppcheck -------------------------------------------------------------

pub const CPPCHECK_ENABLE: &str = "warning,style,performance,portability";
pub const CPPCHECK_QUIET: [&str; 7] =
    ["missingIncludeSystem", "missingInclude", "unmatchedSuppression", "checkersReport", "normalCheckLevelMaxBranches", "toomanyconfigs", "unusedFunction"];

/// Run cppcheck on the given translation units. Returns its XML file and any
/// trouble it reported on stderr.
#[allow(clippy::too_many_arguments)]
pub fn run_cppcheck(
    cppcheck: &Path,
    commands: &[CompileCommand],
    work: &Path,
    jobs: usize,
    misra: bool,
    misra_rules: Option<&Path>,
    suppressions: Option<&Path>,
    extra: &[String],
) -> Result<(PathBuf, Vec<String>)> {
    std::fs::create_dir_all(work).map_err(|e| Error::io(work, e))?;
    let database = work.join("cppcheck-compile_commands.json");
    // The defines GCC sets for an Arm target, so CMSIS headers pick their GCC branch.
    let target = ["-D__GNUC__", "-D__arm__", "-D__thumb__", "-D__ARM_EABI__"];
    let entries: Vec<Value> = commands
        .iter()
        .map(|c| {
            let mut v = c.to_json();
            let mut args: Vec<String> = c.arguments.iter().take(1).cloned().collect();
            args.extend(target.iter().map(|s| s.to_string()));
            args.extend(c.arguments.iter().skip(1).cloned());
            v["arguments"] = json!(args);
            v
        })
        .collect();
    std::fs::write(&database, util::dumps(&Value::Array(entries), 1, true)).map_err(|e| Error::io(&database, e))?;
    let build = work.join("cppcheck-build");
    std::fs::create_dir_all(&build).map_err(|e| Error::io(&build, e))?;
    let output = work.join("cppcheck.xml");
    let mut args: Vec<String> = vec![
        format!("--project={}", database.display()),
        format!("--enable={CPPCHECK_ENABLE}"),
        "--inline-suppr".into(),
        "--xml".into(),
        "--xml-version=2".into(),
        format!("--output-file={}", output.display()),
        format!("--cppcheck-build-dir={}", build.display()),
        format!("-j{}", jobs.max(1)),
        "--quiet".into(),
        "--platform=arm32-wchar_t4".into(),
        "--error-exitcode=0".into(),
    ];
    args.extend(CPPCHECK_QUIET.iter().map(|s| format!("--suppress={s}")));
    if let Some(s) = suppressions {
        args.push(format!("--suppressions-list={}", s.display()));
    }
    if misra {
        match misra_rules {
            Some(rules) => {
                let addon = work.join("misra.json");
                std::fs::write(&addon, json!({"script": "misra.py", "args": [format!("--rule-texts={}", rules.display())]}).to_string())
                    .map_err(|e| Error::io(&addon, e))?;
                args.push(format!("--addon={}", addon.display()));
            }
            None => args.push("--addon=misra".into()),
        }
    }
    args.extend(extra.iter().cloned());
    let mut command = Command::new(cppcheck);
    command.args(&args);
    let out = util::run(&mut command, None).ok_or_else(|| Error::msg("cppcheck could not be run"))?;
    let mut trouble: Vec<String> = util::splitlines(&out.stderr).into_iter().filter(|l| !l.trim().is_empty()).map(String::from).collect();
    if out.code != 0 {
        trouble.push(format!("cppcheck exited with code {}", out.code));
    }
    Ok((output, trouble))
}

pub fn cppcheck_findings(xml_file: &Path) -> Result<Vec<Finding>> {
    let mut found = Vec::new();
    if !xml_file.is_file() {
        return Ok(found);
    }
    let text = std::fs::read_to_string(xml_file).map_err(|e| Error::io(xml_file, e))?;
    let doc = roxmltree::Document::parse(&text).map_err(|e| Error::msg(format!("{}: {e}", xml_file.display())))?;
    for error in doc.descendants().filter(|n| n.has_tag_name("error")) {
        let rule = error.attribute("id").unwrap_or("unknown");
        if CPPCHECK_QUIET.contains(&rule) {
            continue;
        }
        // cppcheck lists the place it reports first, then the steps that lead to it.
        let place = error.children().find(|n| n.has_tag_name("location"));
        let tool = if rule.starts_with("misra-") { "misra" } else { "cppcheck" };
        let mut message = error.attribute("msg").unwrap_or("").to_string();
        if tool == "misra" && message.contains("rule-texts") {
            message = format!("MISRA C:2012 rule {}", rule.rsplit('-').next().unwrap_or(""));
        }
        let file = place.and_then(|w| w.attribute("file")).filter(|f| !f.is_empty()).map(|f| util::posix(&util::resolve(Path::new(f))));
        let number = |name: &str| place.and_then(|w| w.attribute(name)).filter(|v| !v.is_empty()).and_then(|v| v.parse().ok());
        found.push(Finding::new(tool, rule, error.attribute("severity").unwrap_or("warning"), message).at(file, number("line"), number("column")));
    }
    Ok(found)
}

// --- clang-tidy -----------------------------------------------------------

pub const CLANG_TIDY_CHECKS: &str = "-*,bugprone-*,-bugprone-easily-swappable-parameters,-bugprone-reserved-identifier,-bugprone-assignment-in-if-condition,cert-*,-cert-dcl37-c,-cert-dcl51-cpp,clang-analyzer-*,-clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling,misc-*,-misc-unused-parameters,-misc-include-cleaner,performance-*,portability-*,readability-misleading-indentation,readability-function-cognitive-complexity";
pub const COMPLEXITY_CHECK: &str = "readability-function-cognitive-complexity";

/// The system include folders GCC searches for these flags (newlib's among them).
pub fn gcc_include_dirs(gcc: &Path, flags: &[String], env: &IndexMap<String, String>) -> Vec<String> {
    let keep: Vec<&String> =
        flags.iter().filter(|f| ["-mcpu", "-mfpu", "-mfloat-abi", "-mthumb", "-march", "--specs", "-specs"].iter().any(|p| f.starts_with(p))).collect();
    let mut command = Command::new(gcc);
    command.args(keep).args(["-x", "c", "-E", "-v", "-o", "/dev/null", "/dev/null"]).env_clear().envs(env);
    let Some(out) = util::run(&mut command, None) else { return Vec::new() };
    let mut dirs = Vec::new();
    let mut inside = false;
    for line in util::splitlines(&out.stderr) {
        if line.starts_with("#include <...> search starts here:") {
            inside = true;
        } else if line.starts_with("End of search list.") {
            break;
        } else if inside {
            dirs.push(util::posix(&util::resolve(Path::new(line.trim()))));
        }
    }
    dirs
}

pub fn clang_arguments(command: &CompileCommand, include_dirs: &[String]) -> Vec<String> {
    let mut out: Vec<String> = vec!["clang".into(), "--target=arm-none-eabi".into()];
    let mut skip = false;
    for word in command.arguments.iter().skip(1) {
        if skip {
            skip = false;
            continue;
        }
        if CLANG_DROP_WITH_VALUE.contains(&word.as_str()) {
            skip = true;
            continue;
        }
        if CLANG_DROP.contains(&word.as_str())
            || CLANG_DROP_PREFIX.iter().any(|p| word.starts_with(p))
            || ((word.starts_with("-MF") || word.starts_with("-MT")) && word.len() > 3)
        {
            continue;
        }
        out.push(word.clone());
    }
    out.extend(["-Wno-unknown-warning-option", "-Wno-unused-command-line-argument", "-Wno-ignored-optimization-argument"].map(String::from));
    for d in include_dirs {
        out.push("-idirafter".into());
        out.push(d.clone());
    }
    out
}

pub fn find_clang_tidy_config(start: &Path) -> Option<PathBuf> {
    for folder in start.ancestors() {
        for name in [".clang-tidy", "_clang-tidy"] {
            if folder.join(name).is_file() {
                return Some(folder.join(name));
            }
        }
    }
    None
}

static TIDY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?P<file>[^:\s][^:]*):(?P<line>\d+):(?P<col>\d+): (?P<sev>warning|error): (?P<msg>.*) \[(?P<rule>[^\]]+)\]$").unwrap());

/// Findings from clang-tidy's output. Its paths are as the compile commands
/// wrote them, usually relative to the build folder.
pub fn clang_tidy_findings(text: &str, build_dir: &Path) -> Vec<Finding> {
    let mut found = Vec::new();
    for line in util::splitlines(text) {
        let Some(m) = TIDY.captures(line.trim()) else { continue };
        let rule = m["rule"].split(',').next().unwrap_or("").to_string();
        let tool = if rule == COMPLEXITY_CHECK { "complexity" } else { "clang-tidy" };
        found.push(Finding::new(tool, &rule, &m["sev"], &m["msg"]).at(
            Some(util::posix(&util::resolve(&build_dir.join(&m["file"])))),
            m["line"].parse().ok(),
            m["col"].parse().ok(),
        ));
    }
    found
}

/// Run clang-tidy on each translation unit, in parallel. Returns its combined
/// output and any trouble it had.
#[allow(clippy::too_many_arguments)]
pub fn run_clang_tidy(
    clang_tidy: &Path,
    commands: &[CompileCommand],
    include_dirs: &[String],
    work: &Path,
    jobs: usize,
    config: Option<&Path>,
    complexity: i64,
    extra: &[String],
) -> Result<(String, Vec<String>)> {
    let folder = work.join("clang");
    std::fs::create_dir_all(&folder).map_err(|e| Error::io(&folder, e))?;
    let database: Vec<Value> = commands
        .iter()
        .map(|c| {
            let mut v = c.to_json();
            v["arguments"] = json!(clang_arguments(c, include_dirs));
            if let Some(map) = v.as_object_mut() {
                map.shift_remove("output");
            }
            v
        })
        .collect();
    let db_file = folder.join("compile_commands.json");
    std::fs::write(&db_file, util::dumps(&Value::Array(database), 1, true)).map_err(|e| Error::io(&db_file, e))?;
    let settings: Vec<String> = match config {
        None => vec![format!("--config={{Checks: '{CLANG_TIDY_CHECKS}', CheckOptions: {{{COMPLEXITY_CHECK}.Threshold: {complexity}}}}}")],
        // their .clang-tidy decides; complexity is added to its checks
        Some(_) => vec![format!("--checks={COMPLEXITY_CHECK}")],
    };
    let queue = Mutex::new(commands.iter().enumerate().collect::<Vec<_>>().into_iter());
    let results: Mutex<Vec<(usize, String, Option<String>)>> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..jobs.max(1) {
            scope.spawn(|| loop {
                let next = queue.lock().unwrap_or_else(|e| e.into_inner()).next();
                let Some((index, command)) = next else { break };
                let mut run = Command::new(clang_tidy);
                run.arg("-p").arg(&folder).args(["--quiet", "--header-filter=.*"]).args(&settings).args(extra).arg(&command.file);
                let name = util::name(&command.file);
                let result = match util::run(&mut run, Some(Duration::from_secs(900))) {
                    None => (String::new(), Some(format!("{name}: clang-tidy took over 15 minutes and was stopped"))),
                    Some(out) => {
                        let failed = !(out.code == 0 || out.code == 1) || (out.stderr.contains("error:") && out.stderr.contains("Error while processing"));
                        let trouble = failed.then(|| {
                            let last = util::splitlines(out.stderr.trim()).last().map(|s| s.to_string());
                            format!("{name}: {}", last.filter(|l| !l.is_empty()).unwrap_or_else(|| format!("exit code {}", out.code)))
                        });
                        (out.stdout, trouble)
                    }
                };
                results.lock().unwrap_or_else(|e| e.into_inner()).push((index, result.0, result.1));
            });
        }
    });
    let mut results = results.into_inner().unwrap_or_else(|e| e.into_inner());
    results.sort_by_key(|r| r.0);
    let text: String = results.iter().map(|r| r.1.as_str()).collect();
    let log = work.join("clang-tidy.txt");
    std::fs::write(&log, &text).map_err(|e| Error::io(&log, e))?;
    Ok((text, results.into_iter().filter_map(|r| r.2).collect()))
}

static NUMBERS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+").unwrap());

/// What identifies a finding across runs: tool, rule, file and message,
/// without line numbers or other numbers that move with unrelated edits.
pub fn baseline_key(finding: &Finding, root: &Path) -> String {
    let file = match &finding.file {
        None => String::new(),
        Some(f) => {
            let path = Path::new(f);
            match path.strip_prefix(root) {
                Ok(rel) => util::rel_posix(rel),
                Err(_) => util::name(path),
            }
        }
    };
    let message = NUMBERS.replace_all(&finding.message, "#");
    [finding.tool.as_str(), finding.rule.as_str(), file.as_str(), &message].join("|")
}

pub fn fingerprint(key: &str) -> String {
    util::sha256_bytes(key.as_bytes())[..32].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_follows_recursive_make() {
        let text = "make: Entering directory '/w/proj/Release'\narm-none-eabi-gcc \"../Core/Src/main.c\" -mcpu=cortex-m4 -c -I../Core/Inc -o \"Core/Src/main.o\"\nmake[1]: Entering directory '/w/proj/lib'\nccache arm-none-eabi-gcc -c x.c -o x.o\nmake[1]: Leaving directory '/w/proj/lib'\narm-none-eabi-gcc -o fw.elf main.o\n";
        let commands = parse_dry_run(text, Path::new("/w/proj/Release"));
        assert_eq!(commands.len(), 2);
        assert_eq!(commands[0].file, PathBuf::from("/w/proj/Core/Src/main.c"));
        assert_eq!(commands[0].output.as_deref(), Some("Core/Src/main.o"));
        assert_eq!(commands[1].file, PathBuf::from("/w/proj/lib/x.c"));
        assert_eq!(commands[1].arguments[0], "arm-none-eabi-gcc");
    }

    #[test]
    fn compiler_and_tidy_lines() {
        let log = "../Core/Src/main.c:12:5: warning: unused variable 'x' [-Wunused-variable]\nmain.c:3: error: expected ';'\n";
        let found = compiler_findings(log, Path::new("/p/Release"));
        assert_eq!(found[0].rule, "-Wunused-variable");
        assert_eq!(found[0].file.as_deref(), Some("/p/Core/Src/main.c"));
        assert_eq!((found[1].rule.as_str(), found[1].column), ("error", None));
        let tidy = "../a.c:4:6: warning: function 'f' has cognitive complexity of 30 (threshold 25) [readability-function-cognitive-complexity]\n";
        let found = clang_tidy_findings(tidy, Path::new("/p/Release"));
        assert_eq!(found[0].tool, "complexity");
        let key = baseline_key(&found[0], Path::new("/p"));
        assert_eq!(key, "complexity|readability-function-cognitive-complexity|a.c|function 'f' has cognitive complexity of # (threshold #)");
    }

    #[test]
    fn path_map_is_guessed_from_files_in_the_project() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("STM32.ld"), "").unwrap();
        let pairs = guess_path_map(&["/home/dev/ws/f3-demo/STM32.ld".into()], tmp.path());
        assert_eq!(pairs, vec![("/home/dev/ws/f3-demo".to_string(), util::posix(tmp.path()))]);
    }
}
