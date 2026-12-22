// SPDX-License-Identifier: Apache-2.0
//! `flashwarden check`: build a CubeIDE, Make or CMake project, write its SBOM
//! and check its code.
//!
//! The same steps run in CI (the GitHub action calls this command) and on
//! your own machine. The result is a report (report.md, report.json,
//! findings.sarif) and an exit code: 0 passed, 1 could not run, 4 a check
//! failed by the policy.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::commands::{self, ScanOptions};
use crate::quality::{self, CompileCommand, Finding, StackRow};
use crate::yaml::{self, Yaml};
use crate::{compiledb, cubeide, scan, util, validate, Error, Result, VERSION};

pub const POLICY_NAME: &str = "flashwarden-check.yaml";
pub const BUILD_SYSTEMS: [&str; 3] = ["cubeide", "make", "cmake"];
pub const EXIT_PASSED: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_FAILED: i32 = 4;

/// Every key a policy may set, with its default. What fails the check by
/// default: a failed build, an incomplete SBOM, an SBOM that fails the SPDX
/// check, a licence on your deny list and new cppcheck errors. Everything else
/// is reported.
const DEFAULT_POLICY: &str = r#"
config: null
build:
  run: true
  jobs: null
  path_map: []
  target: null
  cmake_args: []
scope: first-party
exclude: []
baseline: null
sbom:
  strict: false
  settings: null
  variant: null
cppcheck:
  enabled: true
  misra: false
  misra_rules: null
  suppressions: null
  args: []
clang_tidy:
  enabled: true
  complexity: 25
  args: []
stack:
  warn_bytes: 512
licences:
  deny: []
  review: []
vulnerabilities:
  check: false
  data: []
fail_on:
  compiler_warnings: null
  cppcheck: error
  misra: false
  clang_tidy: false
  complexity: false
  stack_bytes: null
  unbounded_stack: false
  sbom_incomplete: true
  sbom_strict: false
  spdx_invalid: true
  denied_licence: true
  unknown_licence: false
  vulnerabilities: none
"#;

fn cppcheck_order(severity: &str) -> Option<u8> {
    match severity {
        "error" => Some(0),
        "warning" => Some(1),
        "style" | "performance" | "portability" => Some(2),
        "information" => Some(3),
        _ => None,
    }
}

fn merge(default: &Yaml, given: &Yaml, place: &str) -> Result<Yaml> {
    let Yaml::Map(defaults) = default else { return Ok(given.clone()) };
    let mut out = defaults.clone();
    for (key, value) in given.entries() {
        let Some(slot) = out.iter_mut().find(|(k, _)| k.key_text() == key) else {
            return Err(Error::msg(format!(
                "{place}: unknown setting '{key}' (known: {})",
                defaults.iter().map(|(k, _)| k.key_text()).collect::<Vec<_>>().join(", ")
            )));
        };
        if slot.1.is_map() {
            if !value.is_map() {
                return Err(Error::msg(format!("{place}.{key} must be a mapping")));
            }
            slot.1 = merge(&slot.1.clone(), value, &format!("{place}.{key}"))?;
        } else {
            slot.1 = value.clone();
        }
    }
    Ok(Yaml::Map(out))
}

/// fail_on: what fails the check.
#[derive(Clone, Debug)]
pub struct FailOn {
    pub compiler_warnings: Option<i64>,
    /// error, warning or style; None for none.
    pub cppcheck: Option<String>,
    pub misra: bool,
    pub clang_tidy: bool,
    pub complexity: bool,
    pub stack_bytes: Option<i64>,
    pub unbounded_stack: bool,
    pub sbom_incomplete: bool,
    pub sbom_strict: bool,
    pub spdx_invalid: bool,
    pub denied_licence: bool,
    pub unknown_licence: bool,
    /// affected, or under_investigation (affected or still to check); None: none (0.6.0).
    pub vulnerabilities: Option<String>,
}

/// A policy file merged over the defaults, with its paths made absolute.
#[derive(Clone, Debug)]
pub struct Policy {
    pub config: Option<String>,
    pub run: bool,
    pub jobs: Option<usize>,
    pub path_map: Vec<String>,
    pub target: Option<String>,
    pub cmake_args: Vec<String>,
    pub scope: String,
    pub exclude: Vec<String>,
    pub baseline: Option<PathBuf>,
    pub sbom_strict: bool,
    pub sbom_settings: Option<PathBuf>,
    pub sbom_variant: Option<String>,
    pub cppcheck_enabled: bool,
    pub misra: bool,
    pub misra_rules: Option<PathBuf>,
    pub suppressions: Option<PathBuf>,
    pub cppcheck_args: Vec<String>,
    pub clang_tidy_enabled: bool,
    pub complexity: i64,
    pub clang_tidy_args: Vec<String>,
    pub warn_bytes: i64,
    pub deny: Vec<String>,
    pub review: Vec<String>,
    /// Look up known vulnerabilities in every check, as --cve (0.6.0).
    pub cve_check: bool,
    /// Vulnerability data files, as --cve-data.
    pub cve_data: Vec<PathBuf>,
    pub fail: FailOn,
    pub base: Option<PathBuf>,
}

fn text(value: Option<&Yaml>) -> Option<String> {
    value.filter(|v| v.truthy()).map(Yaml::py_str)
}

fn strings(value: Option<&Yaml>) -> Vec<String> {
    match value {
        Some(Yaml::List(l)) => l.iter().map(Yaml::py_str).collect(),
        Some(v) if v.truthy() => vec![v.py_str()],
        _ => Vec::new(),
    }
}

fn int(value: Option<&Yaml>) -> Option<i64> {
    match value {
        Some(Yaml::Int(i)) => Some(*i as i64),
        Some(Yaml::Bool(b)) => Some(*b as i64),
        Some(Yaml::Float(f)) => Some(*f as i64),
        Some(Yaml::Str(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

/// The policy file merged over the defaults, with its paths made absolute.
pub fn load_policy(path: Option<&Path>) -> Result<Policy> {
    let defaults = yaml::load(DEFAULT_POLICY).map_err(Error::Yaml)?;
    let (merged, base) = match path {
        None => (defaults, None),
        Some(p) => {
            let text = util::read_text(p).map_err(|e| Error::io(p, e))?;
            let data = yaml::load(&text).map_err(Error::Yaml)?;
            let data = if data.truthy() { data } else { Yaml::Map(Vec::new()) };
            if !data.is_map() {
                return Err(Error::msg(format!("{}: expected a mapping of settings", p.display())));
            }
            let name = util::name(p);
            let merged = merge(&defaults, &data, &name)?;
            let fail = merged.get("fail_on").cloned().unwrap_or(Yaml::Null);
            let cpp = fail.get("cppcheck").cloned().unwrap_or(Yaml::Null);
            let cpp_ok = match &cpp {
                Yaml::Null | Yaml::Bool(false) => true,
                Yaml::Str(s) => ["error", "warning", "style", "none"].contains(&s.as_str()),
                _ => false,
            };
            if !cpp_ok {
                return Err(Error::msg(format!("{name}: fail_on.cppcheck must be error, warning, style or none")));
            }
            for key in ["compiler_warnings", "stack_bytes"] {
                match fail.get(key) {
                    Some(Yaml::Null) | None => {}
                    Some(Yaml::Int(i)) if *i >= 0 => {}
                    Some(Yaml::Bool(_)) => {}
                    _ => return Err(Error::msg(format!("{name}: fail_on.{key} must be a number or null"))),
                }
            }
            let scope = merged.get("scope").map(Yaml::py_str).unwrap_or_default();
            if scope != "first-party" && scope != "all" {
                return Err(Error::msg(format!("{name}: scope must be first-party or all")));
            }
            if !matches!(merged.get("build").and_then(|b| b.get("cmake_args")), Some(Yaml::List(_))) {
                return Err(Error::msg(format!("{name}: build.cmake_args must be a list")));
            }
            for key in ["deny", "review"] {
                if !matches!(merged.get("licences").and_then(|l| l.get(key)), Some(Yaml::List(_))) {
                    return Err(Error::msg(format!("{name}: licences.{key} must be a list")));
                }
            }
            if !matches!(merged.get("vulnerabilities").and_then(|l| l.get("data")), Some(Yaml::List(_))) {
                return Err(Error::msg(format!("{name}: vulnerabilities.data must be a list of files")));
            }
            match fail.get("vulnerabilities") {
                Some(Yaml::Null) | Some(Yaml::Bool(false)) | None => {}
                Some(Yaml::Str(s)) if ["none", "affected", "under_investigation"].contains(&s.as_str()) => {}
                _ => return Err(Error::msg(format!("{name}: fail_on.vulnerabilities must be none, affected or under_investigation"))),
            }
            (merged, Some(util::resolve(p).parent().unwrap_or(Path::new("/")).to_path_buf()))
        }
    };
    let section = |name: &str| merged.get(name).cloned().unwrap_or(Yaml::Null);
    let (build, sbom, cpp, tidy, stack, lic, fail) =
        (section("build"), section("sbom"), section("cppcheck"), section("clang_tidy"), section("stack"), section("licences"), section("fail_on"));
    let vulns_section = section("vulnerabilities");
    let place = |value: Option<&Yaml>| -> Option<PathBuf> {
        let t = text(value)?;
        Some(match &base {
            Some(b) => util::resolve(&b.join(t)),
            None => PathBuf::from(t),
        })
    };
    let truthy = |v: &Yaml, key: &str| v.get(key).is_some_and(Yaml::truthy);
    Ok(Policy {
        config: text(merged.get("config")),
        run: truthy(&build, "run"),
        jobs: int(build.get("jobs")).filter(|j| *j > 0).map(|j| j as usize),
        path_map: strings(build.get("path_map")),
        target: text(build.get("target")),
        cmake_args: strings(build.get("cmake_args")),
        scope: merged.get("scope").map(Yaml::py_str).unwrap_or_else(|| "first-party".into()),
        exclude: strings(merged.get("exclude")),
        baseline: place(merged.get("baseline")),
        sbom_strict: truthy(&sbom, "strict"),
        sbom_settings: place(sbom.get("settings")),
        sbom_variant: text(sbom.get("variant")),
        cppcheck_enabled: truthy(&cpp, "enabled"),
        misra: truthy(&cpp, "misra"),
        misra_rules: place(cpp.get("misra_rules")),
        suppressions: place(cpp.get("suppressions")),
        cppcheck_args: strings(cpp.get("args")),
        clang_tidy_enabled: truthy(&tidy, "enabled"),
        complexity: int(tidy.get("complexity")).unwrap_or(25),
        clang_tidy_args: strings(tidy.get("args")),
        warn_bytes: int(stack.get("warn_bytes")).unwrap_or(512),
        deny: strings(lic.get("deny")),
        review: strings(lic.get("review")),
        cve_check: truthy(&vulns_section, "check"),
        cve_data: strings(vulns_section.get("data"))
            .into_iter()
            .map(|t| match &base {
                Some(b) => util::resolve(&b.join(t)),
                None => PathBuf::from(t),
            })
            .collect(),
        fail: FailOn {
            compiler_warnings: int(fail.get("compiler_warnings")).filter(|_| !matches!(fail.get("compiler_warnings"), Some(Yaml::Null) | None)),
            cppcheck: match fail.get("cppcheck") {
                Some(Yaml::Str(s)) if s != "none" => Some(s.clone()),
                _ => None,
            },
            misra: truthy(&fail, "misra"),
            clang_tidy: truthy(&fail, "clang_tidy"),
            complexity: truthy(&fail, "complexity"),
            stack_bytes: int(fail.get("stack_bytes")).filter(|_| !matches!(fail.get("stack_bytes"), Some(Yaml::Null) | None)),
            unbounded_stack: truthy(&fail, "unbounded_stack"),
            sbom_incomplete: truthy(&fail, "sbom_incomplete"),
            sbom_strict: truthy(&fail, "sbom_strict"),
            spdx_invalid: truthy(&fail, "spdx_invalid"),
            denied_licence: truthy(&fail, "denied_licence"),
            unknown_licence: truthy(&fail, "unknown_licence"),
            vulnerabilities: match fail.get("vulnerabilities") {
                Some(Yaml::Str(s)) if s != "none" => Some(s.clone()),
                _ => None,
            },
        },
        base,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Step {
    pub name: String,
    /// passed | failed | skipped | error | done
    pub status: String,
    pub detail: String,
    pub new: usize,
    pub known: usize,
    pub fails: Vec<String>,
}

impl Step {
    fn new(name: &str) -> Step {
        Step { name: name.into(), status: "skipped".into(), detail: String::new(), new: 0, known: 0, fails: Vec::new() }
    }
}

/// What a check found; `to_json()` is what report.json holds.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckResult {
    pub project: String,
    pub config: Option<String>,
    pub passed: bool,
    pub exit_code: i32,
    pub steps: Vec<Step>,
    pub findings: Vec<Finding>,
    pub failures: Vec<String>,
    pub notes: Vec<String>,
    pub tools: IndexMap<String, Option<String>>,
    pub stack: Vec<StackRow>,
    pub sbom: Option<Value>,
    pub outputs: IndexMap<String, String>,
    pub root: String,
}

impl CheckResult {
    fn new(project: String, config: Option<String>) -> CheckResult {
        CheckResult {
            project,
            config,
            passed: false,
            exit_code: EXIT_ERROR,
            steps: Vec::new(),
            findings: Vec::new(),
            failures: Vec::new(),
            notes: Vec::new(),
            tools: IndexMap::new(),
            stack: Vec::new(),
            sbom: None,
            outputs: IndexMap::new(),
            root: String::new(),
        }
    }

    pub fn step(&mut self, name: &str) -> &mut Step {
        if let Some(i) = self.steps.iter().position(|s| s.name == name) {
            return &mut self.steps[i];
        }
        self.steps.push(Step::new(name));
        self.steps.last_mut().expect("just added")
    }

    pub fn to_json(&self) -> Value {
        let mut value = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Some(map) = value.as_object_mut() {
            map.insert("format".into(), json!("flashwarden-check/1"));
            map.insert("flashwarden".into(), json!(VERSION));
        }
        value
    }
}

/// The options of `flashwarden check`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct CheckOptions {
    /// cubeide (project: the folder with .cproject), make (project: the folder
    /// where make runs) or cmake (project: the build folder).
    pub kind: String,
    pub project: PathBuf,
    pub output: PathBuf,
    pub config: Option<String>,
    pub policy: Option<PathBuf>,
    /// None: as the policy says.
    pub build: Option<bool>,
    pub path_map: Vec<String>,
    pub jobs: Option<usize>,
    pub baseline: Option<PathBuf>,
    pub write_baseline: Option<PathBuf>,
    pub build_id: Option<String>,
    pub variant: Option<String>,
    /// cppcheck, misra, clang-tidy, spdx
    pub skip: Vec<String>,
    pub require_tools: bool,
    /// Show the build output.
    pub echo: bool,
    /// Print GitHub annotations; None: when GITHUB_ACTIONS=true.
    pub github: Option<bool>,
    pub scope: Option<String>,
    /// cmake: the folder with CMakeLists.txt, to configure a new build folder.
    pub source: Option<PathBuf>,
    pub compile_commands: Option<PathBuf>,
    pub target: Option<String>,
    pub build_dir: Option<PathBuf>,
    pub map: Option<PathBuf>,
    pub elf: Option<PathBuf>,
    /// NAME=URL or NAME=DIR, for the SBOM scan: compare the copied library
    /// NAME with that git repository's history (0.5.2; as `scan --repo`).
    pub repo: Vec<String>,
    /// NAME=REF: the branch, tag or commit of NAME's repository (default HEAD).
    pub repo_ref: Vec<String>,
    /// Supplier SBOMs (CycloneDX JSON) for the SBOM scan (0.5.2; as `scan --supplier-sbom`).
    pub supplier_sbom: Vec<PathBuf>,
    /// Read no supplier SBOM, not even one flashwarden.yaml names or the
    /// STM32Cube package folder holds.
    pub no_supplier_sboms: bool,
    /// Also write the SBOM as CycloneDX 1.6 (0.6.0; as `scan --cyclonedx`).
    pub cyclonedx: bool,
    /// Look up known vulnerabilities and write VEX (0.6.0; as `scan --cve`).
    pub cve: bool,
    pub cve_offline: bool,
    pub cve_data: Vec<PathBuf>,
    pub cve_source: Vec<String>,
}

impl Default for CheckOptions {
    fn default() -> Self {
        CheckOptions {
            kind: "cubeide".into(),
            project: PathBuf::from("."),
            output: PathBuf::from("flashwarden-check"),
            config: None,
            policy: None,
            build: None,
            path_map: Vec::new(),
            jobs: None,
            baseline: None,
            write_baseline: None,
            build_id: None,
            variant: None,
            skip: Vec::new(),
            require_tools: false,
            echo: false,
            github: Some(false),
            scope: None,
            source: None,
            compile_commands: None,
            target: None,
            build_dir: None,
            map: None,
            elf: None,
            repo: Vec::new(),
            repo_ref: Vec::new(),
            supplier_sbom: Vec::new(),
            no_supplier_sboms: false,
            cyclonedx: false,
            cve: false,
            cve_offline: false,
            cve_data: Vec::new(),
            cve_source: Vec::new(),
        }
    }
}

type Env = IndexMap<String, String>;

/// What the build step hands on: the folder with the objects, the compile
/// commands, the compiler and the scan's options for the project.
struct Prepared {
    build_dir: PathBuf,
    commands: Vec<CompileCommand>,
    gcc: Option<PathBuf>,
    scan: ScanOptions,
}

/// Run the whole check and write its files. For scripts and a GUI: returns
/// the result; result.to_json() is what report.json holds.
pub fn check(options: &CheckOptions) -> Result<CheckResult> {
    let kind = options.kind.as_str();
    if !BUILD_SYSTEMS.contains(&kind) {
        return Err(Error::msg(format!("unknown build system '{kind}' (known: {})", BUILD_SYSTEMS.join(", "))));
    }
    let project = util::resolve(&options.project);
    let output = util::resolve(&options.output);
    let home = source_folder(kind, &project, options.source.as_deref());
    let mut policy_file = options.policy.clone();
    if policy_file.is_none() && home.join(POLICY_NAME).is_file() {
        policy_file = Some(home.join(POLICY_NAME));
    }
    let mut policy = load_policy(policy_file.as_deref())?;
    let config = options.config.clone().filter(|c| !c.is_empty()).or_else(|| policy.config.clone());
    let mut result = CheckResult::new(util::posix(&home), if kind == "cubeide" { config.clone() } else { None });
    match &policy_file {
        Some(p) => result.notes.push(format!("policy: {}", p.display())),
        None => result.notes.push(format!("no {POLICY_NAME}: default policy")),
    }
    if let Some(s) = options.scope.as_ref().filter(|s| !s.is_empty()) {
        policy.scope = s.clone();
    }
    std::fs::create_dir_all(&output).map_err(|e| Error::io(&output, e))?;
    let work = output.join("work");
    std::fs::create_dir_all(&work).map_err(|e| Error::io(&work, e))?;
    let jobs = options.jobs.filter(|j| *j > 0).or(policy.jobs).unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2));
    let maps: Vec<String> = policy.path_map.iter().chain(options.path_map.iter()).cloned().collect();
    let mut pairs = commands::path_pairs(&maps, "path maps need OLD=NEW")?;
    let run_build = options.build.unwrap_or(policy.run);
    let target = options.target.clone().filter(|t| !t.is_empty()).or_else(|| policy.target.clone());
    let baseline = options.baseline.clone().or_else(|| policy.baseline.clone());
    let github = options.github.unwrap_or_else(|| std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true"));
    let root = repo_root(&home);
    result.root = util::posix(&root);
    let mut env: Env = std::env::vars().collect();
    let mut originals: IndexMap<PathBuf, Vec<u8>> = IndexMap::new();

    // 1. Build and 2. compile commands.
    let prepared = if kind == "cubeide" {
        build_cubeide(&mut result, &project, config.as_deref(), &mut pairs, run_build, jobs, &output, &work, &mut env, options.echo, &mut originals)?
    } else {
        if config.is_some() && kind == "make" {
            result.notes.push("--config is for CubeIDE projects; not used for a Make project".into());
        }
        build_gnu(
            &mut result,
            &policy,
            kind,
            &project,
            &home,
            run_build,
            jobs,
            target.as_deref(),
            &output,
            &env,
            options.echo,
            options.compile_commands.as_deref(),
            options.build_dir.as_deref(),
        )?
    };
    let Some(mut prepared) = prepared else {
        quality::restore_files(&mut originals);
        return finish(result, &policy, &output, baseline.as_deref(), options.write_baseline.as_deref(), github, &root);
    };
    if kind != "cubeide" {
        prepared.scan.map = options.map.clone();
        prepared.scan.elf = options.elf.clone();
    }
    let commands = prepared.commands.clone();
    let listing = output.join("compile_commands.json");
    std::fs::write(&listing, util::dumps(&Value::Array(commands.iter().map(CompileCommand::to_json).collect()), 1, true))
        .map_err(|e| Error::io(&listing, e))?;
    result.outputs.insert("compile_commands".into(), util::posix(&listing));
    let mut gcc = prepared.gcc.clone();
    if gcc.is_none() {
        if let Some(first) = commands.first() {
            gcc = util::which(&first.arguments[0], env.get("PATH").map(String::as_str));
        }
    }
    if let Some(g) = &gcc {
        if !result.tools.get("gcc").is_some_and(|v| v.is_some()) {
            result.tools.insert("gcc".into(), quality::tool_version(g, &["--version"]));
        }
    }

    // 3. SBOM.
    let mut scan_options = prepared.scan.clone();
    scan_options.repo = options.repo.clone();
    scan_options.repo_ref = options.repo_ref.clone();
    scan_options.supplier_sbom = options.supplier_sbom.clone();
    scan_options.no_supplier_sboms = options.no_supplier_sboms;
    scan_options.cyclonedx = options.cyclonedx;
    scan_options.cve = options.cve || policy.cve_check;
    scan_options.cve_offline = options.cve_offline;
    scan_options.cve_data = policy.cve_data.iter().chain(options.cve_data.iter()).cloned().collect();
    scan_options.cve_source = options.cve_source.clone();
    let in_scope = sbom(&mut result, &policy, scan_options, &output.join("sbom"), &pairs, options.build_id.as_deref(), options.variant.as_deref());
    quality::restore_files(&mut originals);

    // 4. SPDX check.
    spdx(&mut result, &policy, &output.join("sbom").join("firmware.spdx.json"), options.skip.iter().any(|s| s == "spdx"), options.require_tools);

    // 5. Code checks on the files in scope.
    let scope_files = scope(in_scope, &commands, &policy, &home);
    let units: Vec<CompileCommand> =
        commands.iter().filter(|c| quality::suffix_in(&c.file, &quality::C_SUFFIXES) && scope_files.contains(&util::posix(&c.file))).cloned().collect();
    result.notes.push(format!("code checks: {} of {} compiled file(s) ({})", units.len(), commands.len(), policy.scope));
    run_cppcheck(&mut result, &policy, &units, &work, jobs, &options.skip, options.require_tools)?;
    run_clang_tidy(&mut result, &policy, &units, &work, jobs, &options.skip, options.require_tools, gcc.as_deref(), &env, &home)?;

    // 6. Stack usage.
    let mut rows: Vec<StackRow> = quality::stack_usage(&prepared.build_dir).into_iter().filter(|r| scope_files.contains(&r.file)).collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.bytes));
    result.stack = rows.iter().take(20).cloned().collect();
    for row in &rows {
        let unbounded = row.kind.starts_with("dynamic") && !row.kind.contains("bounded");
        if row.bytes as i64 > policy.warn_bytes || unbounded {
            result.findings.push(
                Finding::new(
                    "stack",
                    if unbounded { "unbounded-frame" } else { "large-frame" },
                    "warning",
                    format!("{} uses {} bytes of stack{}", row.function, row.bytes, if unbounded { " plus a variable amount (VLA or alloca)" } else { "" }),
                )
                .at(Some(row.file.clone()), Some(row.line), Some(row.column)),
            );
        }
    }
    let step = result.step("stack");
    if let Some(first) = rows.first() {
        step.status = "done".into();
        step.detail = format!("{} function(s); largest frame {} bytes ({})", rows.len(), first.bytes, first.function);
    } else {
        step.status = "skipped".into();
        step.detail = "no .su files (needs -fstack-usage)".into();
    }

    // Findings outside the scope (headers of vendor code reached from yours) go.
    let all = policy.scope == "all";
    result.findings.retain(|f| f.file.as_ref().is_none_or(|file| scope_files.contains(file)) || (f.tool == "gcc" && all));
    finish(result, &policy, &output, baseline.as_deref(), options.write_baseline.as_deref(), github, &root)
}

/// The folder with the project's own files: where the policy,
/// flashwarden.yaml and .clang-tidy are, and what exclude patterns are
/// relative to.
fn source_folder(kind: &str, project: &Path, source: Option<&Path>) -> PathBuf {
    if kind != "cmake" {
        return project.to_path_buf();
    }
    if let Some(s) = source {
        return util::resolve(s);
    }
    if project.join("CMakeCache.txt").is_file() {
        if let Ok(cache) = compiledb::cmake_cache(project) {
            if let Some(home) = cache.get("CMAKE_HOME_DIRECTORY").filter(|h| !h.is_empty() && Path::new(h).is_dir()) {
                return util::resolve(Path::new(home));
            }
        }
    }
    project.to_path_buf()
}

#[allow(clippy::too_many_arguments)]
fn build_cubeide(
    result: &mut CheckResult,
    project: &Path,
    config: Option<&str>,
    pairs: &mut Vec<(String, String)>,
    run_build: bool,
    jobs: usize,
    output: &Path,
    work: &Path,
    env: &mut Env,
    echo: bool,
    originals: &mut IndexMap<PathBuf, Vec<u8>>,
) -> Result<Option<Prepared>> {
    if !project.join(".cproject").is_file() {
        return Err(Error::msg(format!("{} has no .cproject, so it is not a CubeIDE project (use --make or --cmake for other projects)", project.display())));
    }
    let config = cubeide::pick_configuration(project, config)?;
    result.config = Some(config.clone());
    let build_dir = project.join(&config);
    if !build_dir.join("makefile").is_file() {
        return Err(Error::msg(format!(
            "no makefile in {}: build the project in CubeIDE once and commit the generated files in {config}/ (see the README)",
            build_dir.display()
        )));
    }
    let make = util::which("make", None).ok_or_else(|| Error::msg("make is not installed"))?;

    let tools_dir = work.join("bin");
    let path = env.get("PATH").cloned().unwrap_or_default();
    result.notes.extend(quality::compiler_wrapper(&tools_dir, &["arm-none-eabi-gcc", "arm-none-eabi-g++"], &path)?);
    if tools_dir.is_dir() {
        env.insert("PATH".into(), format!("{}:{path}", tools_dir.display()));
    }
    let gcc = util::which("arm-none-eabi-gcc", env.get("PATH").map(String::as_str));
    let version = gcc.as_deref().and_then(|g| quality::tool_version(g, &["--version"]));
    result.tools.insert("gcc".into(), version);

    if run_build {
        if !pairs.is_empty() {
            let changed = quality::rewrite_paths(&build_dir, pairs, originals)?;
            result.notes.push(format!("path map applied to {changed} generated build file(s) for this run; they were put back afterwards"));
        }
        let mut missing = quality::missing_build_inputs(&build_dir);
        let guessed = if missing.is_empty() { Vec::new() } else { quality::guess_path_map(&missing, project) };
        if !guessed.is_empty() {
            let changed = quality::rewrite_paths(&build_dir, &guessed, originals)?;
            pairs.extend(guessed.iter().cloned());
            result.notes.push(format!(
                "the makefile named paths from another computer; mapped {} in {changed} file(s) for this run (--path-map sets it)",
                guessed.iter().map(|(o, n)| format!("{o} to {n}")).collect::<Vec<_>>().join(", ")
            ));
            missing = quality::missing_build_inputs(&build_dir);
        }
        if !missing.is_empty() {
            let step = result.step("build");
            step.status = "failed".into();
            step.detail = "the makefile names files that are not here".into();
            step.fails.push(format!(
                "the generated makefile names absolute paths that do not exist here: {}{}; give --path-map OLD=NEW (OLD: your workspace path)",
                missing.iter().take(5).cloned().collect::<Vec<_>>().join(", "),
                if missing.len() <= 5 { String::new() } else { format!(" and {} more", missing.len() - 5) }
            ));
        } else if gcc.is_none() {
            let step = result.step("build");
            step.status = "failed".into();
            step.fails.push("arm-none-eabi-gcc not found".into());
        } else {
            let command = vec![util::posix(&make), "-B".into(), format!("-j{jobs}"), "all".into()];
            run_build_step(result, "build", &command, &build_dir, env, output, echo, &format!("make -B -j{jobs} all in {config}/"), "build.log")?;
        }
    } else {
        result.step("build").detail = "not run: the build already in the folder was used".into();
        result.notes.push("no build in this run, so no compiler warnings were collected".into());
    }
    if result.step("build").status == "failed" {
        return Ok(None);
    }
    let commands = match quality::compile_commands(&build_dir, env, &make, Some("all")) {
        Ok(c) => c,
        Err(e) => {
            result.notes.push(e.to_string());
            Vec::new()
        }
    };
    let scan = ScanOptions { cubeide: Some(project.to_path_buf()), config: Some(config), ..Default::default() };
    Ok(Some(Prepared { build_dir, commands, gcc, scan }))
}

#[allow(clippy::too_many_arguments)]
fn run_build_step(
    result: &mut CheckResult,
    step_name: &str,
    command: &[String],
    cwd: &Path,
    env: &Env,
    output: &Path,
    echo: bool,
    done: &str,
    log_name: &str,
) -> Result<i32> {
    let log = output.join(log_name);
    let code = quality::run_logged(command, cwd, env, &log, echo)?;
    result.outputs.insert(log_name.replace('.', "_"), util::posix(&log));
    result.findings.extend(quality::compiler_findings(&util::read_text_or_empty(&log), cwd));
    let step = result.step(step_name);
    if code != 0 {
        let name = util::name(Path::new(&command[0]));
        step.status = "failed".into();
        step.detail = format!("{name} exited with code {code}");
        step.fails.push(format!("the {step_name} failed ({name} exit code {code}); see {log_name}"));
    } else {
        step.status = "passed".into();
        step.detail = done.into();
    }
    Ok(code)
}

#[allow(clippy::too_many_arguments)]
fn build_gnu(
    result: &mut CheckResult,
    policy: &Policy,
    kind: &str,
    project: &Path,
    home: &Path,
    run_build: bool,
    jobs: usize,
    target: Option<&str>,
    output: &Path,
    env: &Env,
    echo: bool,
    commands_file: Option<&Path>,
    build_dir: Option<&Path>,
) -> Result<Option<Prepared>> {
    if kind == "make" {
        result.step("build");
        if !project.is_dir() {
            return Err(Error::msg(format!("not a folder: {}", project.display())));
        }
        let make = util::which("make", None).ok_or_else(|| Error::msg("make is not installed"))?;
        if !["Makefile", "makefile", "GNUmakefile"].iter().any(|n| project.join(n).is_file()) {
            return Err(Error::msg(format!("{} has no Makefile", project.display())));
        }
        if run_build {
            let mut command = vec![util::posix(&make), "-B".into(), format!("-j{jobs}")];
            command.extend(target.map(String::from));
            let done = format!("make -B -j{jobs}{}", target.map(|t| format!(" {t}")).unwrap_or_default());
            run_build_step(result, "build", &command, project, env, output, echo, &done, "build.log")?;
        } else {
            result.step("build").detail = "not run: the build already in the folder was used".into();
            result.notes.push("no build in this run, so no compiler warnings were collected".into());
        }
        if result.step("build").status == "failed" {
            return Ok(None);
        }
        let (commands, listed) = match commands_file {
            Some(file) => (quality::load_compile_commands(&util::resolve(file))?, util::resolve(file)),
            None => {
                // The dry run lists every compile; it is written for the scan below.
                let commands = quality::compile_commands(project, env, &make, target)?;
                if commands.is_empty() {
                    return Err(Error::msg(
                        "make -n -B lists no compile command: is this the folder where make builds the firmware? (--target names the goal)",
                    ));
                }
                (commands, output.join("compile_commands.json"))
            }
        };
        let objects = util::resolve(build_dir.unwrap_or(project));
        let scan = ScanOptions {
            make: Some(project.to_path_buf()),
            compile_commands: Some(listed),
            build_dir: build_dir.map(|_| objects.clone()),
            ..Default::default()
        };
        return Ok(Some(Prepared { build_dir: objects, commands, gcc: None, scan }));
    }

    // CMake.
    let cmake = util::which("cmake", None).ok_or_else(|| Error::msg("cmake is not installed"))?;
    let cache = project.join("CMakeCache.txt");
    let cmake_text = util::posix(&cmake);
    if !cache.is_file() {
        if !run_build {
            return Err(Error::msg(format!("{} is not a configured CMake build folder", project.display())));
        }
        if !home.join("CMakeLists.txt").is_file() {
            return Err(Error::msg(format!("{} is not configured yet: give --source DIR, the folder with CMakeLists.txt, to configure it", project.display())));
        }
        let mut command =
            vec![cmake_text.clone(), "-S".into(), util::posix(home), "-B".into(), util::posix(project), "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON".into()];
        command.extend(policy.cmake_args.iter().cloned());
        let code = run_build_step(result, "configure", &command, home, env, output, echo, "cmake configured the build folder", "configure.log")?;
        if code != 0 {
            return Ok(None);
        }
    } else if !project.join("compile_commands.json").is_file() {
        if !run_build {
            return Err(Error::msg(format!("no compile_commands.json in {}: configure with -DCMAKE_EXPORT_COMPILE_COMMANDS=ON", project.display())));
        }
        let mut command = vec![cmake_text.clone(), "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON".into()];
        command.extend(policy.cmake_args.iter().cloned());
        command.push(util::posix(project));
        let code = run_build_step(result, "configure", &command, project, env, output, echo, "cmake turned on CMAKE_EXPORT_COMPILE_COMMANDS", "configure.log")?;
        if code != 0 {
            return Ok(None);
        }
    }
    result.step("build");
    if run_build {
        let mut command = vec![cmake_text, "--build".into(), util::posix(project), "--clean-first".into(), "-j".into(), jobs.to_string()];
        if let Some(t) = target {
            command.extend(["--target".to_string(), t.to_string()]);
        }
        let done = format!("cmake --build --clean-first -j {jobs}{}", target.map(|t| format!(" --target {t}")).unwrap_or_default());
        run_build_step(result, "build", &command, project, env, output, echo, &done, "build.log")?;
    } else {
        result.step("build").detail = "not run: the build already in the folder was used".into();
        result.notes.push("no build in this run, so no compiler warnings were collected".into());
    }
    if result.step("build").status == "failed" {
        return Ok(None);
    }
    let listed = util::resolve(commands_file.unwrap_or(&project.join("compile_commands.json")));
    if !listed.is_file() {
        return Err(Error::msg(format!("no compile_commands.json in {}: configure with -DCMAKE_EXPORT_COMPILE_COMMANDS=ON", project.display())));
    }
    let cached = compiledb::cmake_cache(project)?;
    result.config = cached.get("CMAKE_BUILD_TYPE").filter(|c| !c.is_empty()).cloned();
    let gcc = cached.get("CMAKE_C_COMPILER").filter(|c| !c.is_empty()).and_then(|c| util::which(c, env.get("PATH").map(String::as_str)));
    let scan = ScanOptions { cmake: Some(project.to_path_buf()), compile_commands: commands_file.map(|_| listed.clone()), ..Default::default() };
    Ok(Some(Prepared { build_dir: project.to_path_buf(), commands: quality::load_compile_commands(&listed)?, gcc, scan }))
}

fn repo_root(project: &Path) -> PathBuf {
    if let Ok(workspace) = std::env::var("GITHUB_WORKSPACE") {
        if !workspace.is_empty() {
            let w = util::resolve(Path::new(&workspace));
            if util::inside(project, &w) {
                return w;
            }
        }
    }
    for folder in project.ancestors() {
        if folder.join(".git").exists() {
            return folder.to_path_buf();
        }
    }
    project.to_path_buf()
}

/// Run the scan; return the files of the components in scope (None: unknown).
fn sbom(
    result: &mut CheckResult,
    policy: &Policy,
    mut options: ScanOptions,
    out: &Path,
    pairs: &[(String, String)],
    build_id: Option<&str>,
    variant: Option<&str>,
) -> Option<HashSet<String>> {
    options.output = Some(out.to_path_buf());
    options.path_map = pairs.iter().map(|(o, n)| format!("{o}={n}")).collect();
    options.settings = policy.sbom_settings.clone();
    options.strict = policy.sbom_strict;
    options.build_id = build_id.filter(|b| !b.is_empty()).map(String::from);
    options.variant = variant.filter(|v| !v.is_empty()).map(String::from).or_else(|| policy.sbom_variant.clone());
    let records = match commands::run_scan(&options, true) {
        Ok(r) => r,
        Err(error) => {
            // the scan's own errors, reported as a failed step
            let step = result.step("sbom");
            step.status = "error".into();
            step.detail = format!("scan failed: {error}");
            step.fails.push(format!("the SBOM scan failed: {error}"));
            return None;
        }
    };
    let record = &records[0];
    let inventory = &record.inventory;
    result.sbom = util::read_text(&out.join("scan.json")).ok().and_then(|t| serde_json::from_str(&t).ok());
    result.outputs.insert("sbom".into(), util::posix(&out.join("firmware.spdx.json")));
    result.outputs.insert("sbom_summary".into(), util::posix(&out.join("summary.md")));
    let fail = &policy.fail;
    let mut fails = Vec::new();
    for text in &inventory.incomplete {
        result.findings.push(Finding::new("sbom", "incomplete", "error", text.clone()));
        if fail.sbom_incomplete {
            fails.push(format!("SBOM evidence missing: {text}"));
        }
    }
    for text in scan::strict_problems(inventory) {
        if text.starts_with("missing evidence: ") {
            continue;
        }
        result.findings.push(Finding::new("sbom", "strict", "warning", text.clone()));
        if fail.sbom_strict || policy.sbom_strict {
            fails.push(format!("SBOM strict check: {text}"));
        }
    }
    let step = result.step("sbom");
    step.status = "passed".into();
    step.detail = format!("{} components, exit code {}", inventory.components.len(), record.code);
    step.fails.extend(fails);
    // Licences of what is in the image.
    let mut lic_fails = Vec::new();
    let mut checked = 0;
    for comp in &inventory.components {
        let in_image = comp.linked_bytes.unwrap_or(0) > 0 || comp.files.values().any(|f| f.linked == Some(true));
        if !in_image || comp.category == "first-party" {
            continue;
        }
        checked += 1;
        let expression = comp.shown_license();
        if expression == "not stated" || expression == "NOASSERTION" || comp.license_from() == "not stated" {
            result.findings.push(Finding::new("licence", "unknown", "warning", format!("{}: licence not stated", comp.name)));
            if fail.unknown_licence {
                lic_fails.push(format!("{}: no licence stated", comp.name));
            }
            continue;
        }
        for part in licence_parts(&expression) {
            if matches_any(&part, &policy.deny) {
                result.findings.push(Finding::new("licence", "denied", "error", format!("{}: {part} is on the deny list", comp.name)));
                if fail.denied_licence {
                    lic_fails.push(format!("{} is in the image under {part}, which your policy denies", comp.name));
                }
            } else if matches_any(&part, &policy.review) {
                result.findings.push(Finding::new("licence", "review", "warning", format!("{}: {part} needs review", comp.name)));
            }
        }
    }
    let lic = result.step("licences");
    lic.status = if lic_fails.is_empty() { "passed" } else { "failed" }.into();
    lic.detail = format!("{checked} third-party component(s) in the image");
    lic.fails.extend(lic_fails);
    if record.vulnerabilities.is_some() || out.join("firmware.cdx.json").is_file() {
        result.outputs.insert("cyclonedx".into(), util::posix(&out.join("firmware.cdx.json")));
    }
    if let Some(report) = &record.vulnerabilities {
        vulnerability_step(result, policy, report);
        result.outputs.insert("vex".into(), util::posix(&out.join("firmware.vex.cdx.json")));
        result.outputs.insert("openvex".into(), util::posix(&out.join("firmware.openvex.json")));
    }
    let step = result.step("sbom");
    if !step.fails.is_empty() {
        step.status = "failed".into();
    }
    let mut files = HashSet::new();
    for comp in &inventory.components {
        if comp.category == "first-party" || (policy.scope == "all" && comp.category != "toolchain") {
            files.extend(comp.files.keys().map(|p| util::posix(p)));
        }
    }
    Some(files)
}

/// The vulnerability check as a step: each affected vulnerability an error
/// finding, each still to check a warning (0.6.0).
fn vulnerability_step(result: &mut CheckResult, policy: &Policy, report: &crate::vulns::Report) {
    let mut fails = Vec::new();
    for s in &report.statements {
        let severity = match s.status.as_str() {
            "affected" => "error",
            "under_investigation" => "warning",
            _ => continue,
        };
        let shown = if s.status == "affected" { "affected" } else { "to check" };
        result.findings.push(Finding::new(
            "vulnerability",
            &s.id,
            severity,
            format!(
                "{}: {} ({}) {shown}: {}{}",
                s.component_name,
                s.id,
                s.severity(),
                s.detail,
                s.fixed_in.as_ref().map(|f| format!("; fixed in {f}")).unwrap_or_default()
            ),
        ));
        let fail = match policy.fail.vulnerabilities.as_deref() {
            Some("affected") => s.status == "affected",
            Some("under_investigation") => true,
            _ => false,
        };
        if fail {
            fails.push(format!("{} {shown}: {}", s.component_name, s.id));
        }
    }
    let step = result.step("vulnerabilities");
    step.status = if fails.is_empty() { "passed" } else { "failed" }.into();
    step.detail = format!(
        "{} component(s) looked up: {} affected, {} to check, {} not affected, {} fixed",
        report.checked.len(),
        report.count("affected"),
        report.count("under_investigation"),
        report.count("not_affected"),
        report.count("fixed")
    );
    step.fails.extend(fails);
}

/// Licence identifiers of an SPDX expression; 'X WITH Y' stays one part.
pub fn licence_parts(expression: &str) -> Vec<String> {
    static WORD: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"[A-Za-z0-9.+:-]+").unwrap());
    let words: Vec<&str> = WORD.find_iter(expression).map(|m| m.as_str()).collect();
    let mut parts = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let word = words[i];
        if word == "AND" || word == "OR" {
            i += 1;
            continue;
        }
        if i + 2 < words.len() && words[i + 1] == "WITH" {
            parts.push(format!("{word} WITH {}", words[i + 2]));
            i += 3;
            continue;
        }
        parts.push(word.to_string());
        i += 1;
    }
    parts
}

/// A pattern without WITH never matches a part with an exception.
fn matches_any(part: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| p.contains(" WITH ") == part.contains(" WITH ") && util::fnmatchcase(part, p))
}

fn spdx(result: &mut CheckResult, policy: &Policy, sbom: &Path, skipped: bool, require: bool) {
    if skipped {
        result.step("spdx").detail = "skipped (--skip spdx)".into();
        return;
    }
    if !sbom.is_file() {
        result.step("spdx").detail = "no SBOM to check".into();
        return;
    }
    let report = validate::check_file(sbom, true);
    result.tools.insert("spdx-json-schema".into(), Some("3.0.1 (bundled)".into()));
    if let Some(v) = &report.python_model {
        result.tools.insert("spdx-python-model".into(), Some(v.clone()));
    }
    let _ = require; // the schema check is built in, so it always runs
    let step_detail;
    let problems = report.problems;
    if problems.is_empty() {
        step_detail = format!("SPDX 3.0.1 JSON schema and references{}: ok", if report.python_model.is_some() { ", spdx-python-model" } else { "" });
        let step = result.step("spdx");
        step.status = "passed".into();
        step.detail = step_detail;
        return;
    }
    for text in &problems {
        result.findings.push(Finding::new("spdx", "invalid", "error", text.clone()));
    }
    let step = result.step("spdx");
    step.status = "failed".into();
    step.detail = problems.iter().take(3).cloned().collect::<Vec<_>>().join("; ");
    if policy.fail.spdx_invalid {
        step.fails.push(format!("the SBOM fails the SPDX 3.0.1 check: {}", problems[0]));
    }
}

fn scope(in_scope: Option<HashSet<String>>, commands: &[CompileCommand], policy: &Policy, project: &Path) -> HashSet<String> {
    let mut files: HashSet<String> = match in_scope {
        None => commands.iter().map(|c| util::posix(&c.file)).collect(),
        Some(set) => {
            let mut set = set;
            if policy.scope == "all" {
                set.extend(commands.iter().map(|c| util::posix(&c.file)));
            }
            set
        }
    };
    files.retain(|name| {
        let path = Path::new(name);
        let rel = match path.strip_prefix(project) {
            Ok(r) => util::rel_posix(r),
            Err(_) => name.clone(),
        };
        !policy.exclude.iter().any(|p| util::fnmatchcase(&rel, p))
    });
    files
}

fn run_cppcheck(result: &mut CheckResult, policy: &Policy, units: &[CompileCommand], work: &Path, jobs: usize, skip: &[String], require: bool) -> Result<()> {
    let skipped = |name: &str| skip.iter().any(|s| s == name);
    if skipped("cppcheck") || !policy.cppcheck_enabled {
        result.step("cppcheck").detail = "skipped".into();
        return Ok(());
    }
    let Some(tool) = util::which("cppcheck", None) else {
        let step = result.step("cppcheck");
        step.detail = "cppcheck is not installed".into();
        if require {
            step.status = "failed".into();
            step.fails.push("cppcheck is not installed".into());
        }
        return Ok(());
    };
    result.tools.insert("cppcheck".into(), quality::tool_version(&tool, &["--version"]));
    if units.is_empty() {
        let step = result.step("cppcheck");
        step.status = "passed".into();
        step.detail = "no C files in scope".into();
        return Ok(());
    }
    let misra = policy.misra && !skipped("misra");
    let (xml, trouble) =
        quality::run_cppcheck(&tool, units, work, jobs, misra, policy.misra_rules.as_deref(), policy.suppressions.as_deref(), &policy.cppcheck_args)?;
    result.findings.extend(quality::cppcheck_findings(&xml)?);
    result.outputs.insert("cppcheck_xml".into(), util::posix(&xml));
    result.notes.extend(trouble.iter().take(5).map(|t| format!("cppcheck: {t}")));
    let step = result.step("cppcheck");
    step.status = "done".into();
    step.detail = format!("{} file(s){}", units.len(), if misra { ", MISRA C:2012 addon" } else { "" });
    if !misra {
        result.step("misra").detail = if skipped("misra") { "skipped (--skip misra)" } else { "off; set cppcheck: misra: true in the policy" }.into();
    } else {
        let step = result.step("misra");
        step.status = "done".into();
        step.detail = "cppcheck's MISRA C:2012 addon".into();
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_clang_tidy(
    result: &mut CheckResult,
    policy: &Policy,
    units: &[CompileCommand],
    work: &Path,
    jobs: usize,
    skip: &[String],
    require: bool,
    gcc: Option<&Path>,
    env: &Env,
    project: &Path,
) -> Result<()> {
    if skip.iter().any(|s| s == "clang-tidy") || !policy.clang_tidy_enabled {
        result.step("clang-tidy").detail = "skipped".into();
        return Ok(());
    }
    let Some(tool) = util::which("clang-tidy", None) else {
        let step = result.step("clang-tidy");
        step.detail = "clang-tidy is not installed".into();
        if require {
            step.status = "failed".into();
            step.fails.push("clang-tidy is not installed".into());
        }
        return Ok(());
    };
    result.tools.insert("clang-tidy".into(), quality::tool_version(&tool, &["--version"]));
    if units.is_empty() {
        let step = result.step("clang-tidy");
        step.status = "passed".into();
        step.detail = "no C files in scope".into();
        return Ok(());
    }
    let dirs = gcc.map(|g| quality::gcc_include_dirs(g, &units[0].arguments, env)).unwrap_or_default();
    let config = quality::find_clang_tidy_config(project);
    let (text, trouble) = quality::run_clang_tidy(&tool, units, &dirs, work, jobs, config.as_deref(), policy.complexity, &policy.clang_tidy_args)?;
    let found = quality::clang_tidy_findings(&text, &units[0].directory);
    type Key = (String, String, Option<String>, Option<u64>, Option<u64>, String);
    let mut unique: IndexMap<Key, Finding> = IndexMap::new();
    for f in found {
        unique.insert((f.tool.clone(), f.rule.clone(), f.file.clone(), f.line, f.column, f.message.clone()), f);
    }
    result.findings.extend(unique.into_values());
    result.outputs.insert("clang_tidy_log".into(), util::posix(&work.join("clang-tidy.txt")));
    result.notes.extend(trouble.iter().take(5).map(|t| format!("clang-tidy: {t}")));
    let step = result.step("clang-tidy");
    step.status = "done".into();
    step.detail = format!(
        "{} file(s), {}; complexity threshold {}",
        units.len(),
        match &config {
            Some(c) => format!("checks from {}", c.display()),
            None => "Flashwarden's default checks".into(),
        },
        policy.complexity
    );
    let step = result.step("complexity");
    step.status = "done".into();
    step.detail = format!("clang-tidy {}, threshold {}", quality::COMPLEXITY_CHECK, policy.complexity);
    Ok(())
}

// --- the verdict and the files ----------------------------------------------

pub const BASELINED: [&str; 6] = ["gcc", "cppcheck", "misra", "clang-tidy", "complexity", "stack"];

fn load_baseline(path: &Path) -> Result<IndexMap<String, i64>> {
    if !path.is_file() {
        return Ok(IndexMap::new());
    }
    let text = util::read_text(path).map_err(|e| Error::io(path, e))?;
    let data: Value = serde_json::from_str(&text).map_err(|e| Error::msg(format!("{}: {e}", path.display())))?;
    if data.get("format").and_then(Value::as_str) != Some("flashwarden-baseline/1") {
        return Err(Error::msg(format!("{}: not a Flashwarden baseline file", path.display())));
    }
    Ok(data.get("findings").and_then(Value::as_object).map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_i64().unwrap_or(0))).collect()).unwrap_or_default())
}

fn finish(
    mut result: CheckResult,
    policy: &Policy,
    output: &Path,
    baseline: Option<&Path>,
    write_baseline: Option<&Path>,
    github: bool,
    root: &Path,
) -> Result<CheckResult> {
    let known = match baseline {
        Some(b) => load_baseline(b)?,
        None => IndexMap::new(),
    };
    if let Some(b) = baseline {
        if !b.is_file() {
            result.notes.push(format!("baseline {} not found: every finding counts as new", b.display()));
        }
    }
    let mut seen: IndexMap<String, i64> = IndexMap::new();
    for finding in &mut result.findings {
        finding.key = quality::baseline_key(finding, root);
        let count = seen.entry(finding.key.clone()).or_insert(0);
        *count += 1;
        let baselined = BASELINED.contains(&finding.tool.as_str());
        finding.new = !(baselined && *count <= *known.get(&finding.key).unwrap_or(&0));
    }
    if let Some(b) = baseline.filter(|b| b.is_file()) {
        result.notes.push(format!("baseline: {}", b.display()));
    }
    if let Some(w) = write_baseline {
        // findings written to the new baseline are accepted from now on
        let mut counts: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
        for finding in &mut result.findings {
            if BASELINED.contains(&finding.tool.as_str()) {
                *counts.entry(finding.key.clone()).or_insert(0) += 1;
                finding.new = false;
            }
        }
        if let Some(parent) = w.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
        }
        let total: i64 = counts.values().sum();
        let text = util::dumps(&json!({"format": "flashwarden-baseline/1", "findings": counts}), 1, true) + "\n";
        std::fs::write(w, text).map_err(|e| Error::io(w, e))?;
        result.notes.push(format!("baseline written: {} ({total} finding(s))", w.display()));
    }
    verdict(&mut result, policy);
    result.outputs.insert("report".into(), util::posix(&output.join("report.md")));
    result.outputs.insert("json".into(), util::posix(&output.join("report.json")));
    result.outputs.insert("sarif".into(), util::posix(&output.join("findings.sarif")));
    let write = |name: &str, text: String| -> Result<()> {
        let path = output.join(name);
        std::fs::write(&path, text).map_err(|e| Error::io(&path, e))
    };
    write("report.json", util::dumps(&result.to_json(), 1, true))?;
    write("findings.sarif", util::dumps(&sarif(&result, root), 1, true))?;
    write("report.md", report(&result, root, 40))?;
    if github {
        for line in annotations(&result, root, 50) {
            println!("{line}");
        }
    }
    Ok(result)
}

fn verdict(result: &mut CheckResult, policy: &Policy) {
    let fail = &policy.fail;
    let findings = result.findings.clone();
    let new: Vec<&Finding> = findings.iter().filter(|f| f.new).collect();
    let count = |result: &mut CheckResult, name: &str, tools: &[&str]| {
        let n = new.iter().filter(|f| tools.contains(&f.tool.as_str())).count();
        let k = findings.iter().filter(|f| tools.contains(&f.tool.as_str()) && !f.new).count();
        let step = result.step(name);
        step.new = n;
        step.known = k;
    };
    count(result, "build", &["gcc"]);
    let warnings = new.iter().filter(|f| f.tool == "gcc" && f.severity == "warning").count();
    if let Some(allowed) = fail.compiler_warnings {
        if warnings as i64 > allowed {
            result.step("build").fails.push(format!("{warnings} new compiler warning(s); the policy allows {allowed}"));
        }
    }
    count(result, "cppcheck", &["cppcheck"]);
    if let Some(level) = &fail.cppcheck {
        if let Some(limit) = cppcheck_order(level) {
            let bad = new.iter().filter(|f| f.tool == "cppcheck" && cppcheck_order(&f.severity).unwrap_or(3) <= limit).count();
            if bad > 0 {
                result.step("cppcheck").fails.push(format!("{bad} new cppcheck finding(s) of severity {level} or worse"));
            }
        }
    }
    for (name, tool, on) in [("misra", "misra", fail.misra), ("clang-tidy", "clang-tidy", fail.clang_tidy), ("complexity", "complexity", fail.complexity)] {
        count(result, name, &[tool]);
        let step = result.step(name);
        if on && step.new > 0 {
            let n = step.new;
            step.fails.push(format!("{n} new {name} finding(s)"));
        }
    }
    count(result, "stack", &["stack"]);
    if let Some(limit) = fail.stack_bytes {
        if let Some(big) = result.stack.iter().find(|r| r.bytes as i64 > limit).cloned() {
            result.step("stack").fails.push(format!("{} uses {} bytes of stack; the policy allows {limit}", big.function, big.bytes));
        }
    }
    if fail.unbounded_stack && new.iter().any(|f| f.rule == "unbounded-frame" && f.new) {
        result.step("stack").fails.push("a function has a variable-size stack frame".into());
    }
    count(result, "sbom", &["sbom"]);
    count(result, "licences", &["licence"]);
    count(result, "spdx", &["spdx"]);
    if result.steps.iter().any(|s| s.name == "vulnerabilities") {
        count(result, "vulnerabilities", &["vulnerability"]);
    }
    let mut failures = Vec::new();
    for step in &mut result.steps {
        if !step.fails.is_empty() && step.status != "error" {
            step.status = "failed".into();
        } else if step.status == "done" {
            step.status = "passed".into();
        }
        failures.extend(step.fails.iter().map(|t| format!("{}: {t}", step.name)));
    }
    result.failures.extend(failures);
    result.passed = result.failures.is_empty();
    result.exit_code = if result.passed { EXIT_PASSED } else { EXIT_FAILED };
}

fn rel(path: Option<&str>, root: &Path) -> Option<String> {
    let path = path.filter(|p| !p.is_empty())?;
    let p = Path::new(path);
    Some(match p.strip_prefix(root) {
        Ok(r) => util::rel_posix(r),
        Err(_) => path.to_string(),
    })
}

pub fn report(result: &CheckResult, root: &Path, limit: usize) -> String {
    let verdict = if result.passed { "passed" } else { "failed" };
    let name = result
        .sbom
        .as_ref()
        .and_then(|s| s.get("product"))
        .and_then(Value::as_str)
        .filter(|p| !p.is_empty())
        .map(String::from)
        .unwrap_or_else(|| util::name(Path::new(&result.project)));
    let mut lines = vec![format!("# Firmware check {verdict}: {name}{}", result.config.as_ref().map(|c| format!(" ({c})")).unwrap_or_default()), String::new()];
    if !result.failures.is_empty() {
        lines.push("What failed:".into());
        lines.push(String::new());
        lines.extend(result.failures.iter().map(|f| format!("- {f}")));
        lines.push(String::new());
    }
    lines.push("| Step | Result | New findings | In baseline | Detail |".into());
    lines.push("| --- | --- | --- | --- | --- |".into());
    for step in &result.steps {
        lines.push(format!("| {} | {} | {} | {} | {} |", step.name, step.status, step.new, step.known, step.detail.replace('|', "/")));
    }
    let mut new: Vec<&Finding> = result.findings.iter().filter(|f| f.new).collect();
    let order = |s: &str| match s {
        "error" => 0,
        "warning" => 1,
        _ => 2,
    };
    new.sort_by(|a, b| {
        (order(&a.severity), &a.tool, a.file.as_deref().unwrap_or(""), a.line.unwrap_or(0)).cmp(&(
            order(&b.severity),
            &b.tool,
            b.file.as_deref().unwrap_or(""),
            b.line.unwrap_or(0),
        ))
    });
    if !new.is_empty() {
        lines.extend([
            String::new(),
            format!("## New findings ({})", new.len()),
            String::new(),
            "| Tool | Severity | Where | Rule | Message |".into(),
            "| --- | --- | --- | --- | --- |".into(),
        ]);
        for f in new.iter().take(limit) {
            let mut place = rel(f.file.as_deref(), root).unwrap_or_else(|| "-".into());
            if let Some(line) = f.line.filter(|l| *l > 0) {
                place += &format!(":{line}");
            }
            let message: String = f.message.replace('|', "/").chars().take(200).collect();
            lines.push(format!("| {} | {} | {place} | {} | {message} |", f.tool, f.severity, f.rule));
        }
        if new.len() > limit {
            lines.push(format!("\n{} more in report.json and findings.sarif.", new.len() - limit));
        }
    }
    if !result.stack.is_empty() {
        lines.extend([
            String::new(),
            "## Largest stack frames (your code)".into(),
            String::new(),
            "| Function | Bytes | Kind | Where |".into(),
            "| --- | --- | --- | --- |".into(),
        ]);
        for row in result.stack.iter().take(5) {
            lines.push(format!(
                "| {} | {} | {} | {}:{} |",
                row.function,
                row.bytes,
                row.kind,
                rel(Some(&row.file), root).unwrap_or_else(|| "None".into()),
                row.line
            ));
        }
        lines.push("\nFrame size of each function alone, not the depth of calls.".into());
    }
    if let Some(sbom) = &result.sbom {
        let build_id = sbom.get("build_id").and_then(Value::as_str).filter(|b| !b.is_empty()).unwrap_or("none");
        lines.extend([
            String::new(),
            "## SBOM".into(),
            String::new(),
            format!("Build ID: {build_id}"),
            String::new(),
            "| Component | Version | Licence | CVE check |".into(),
            "| --- | --- | --- | --- |".into(),
        ]);
        for c in sbom.get("components").and_then(Value::as_array).cloned().unwrap_or_default() {
            let s = |k: &str| c.get(k).and_then(Value::as_str).filter(|v| !v.is_empty()).map(String::from);
            lines.push(format!(
                "| {} | {} | {} | {} |",
                s("name").unwrap_or_default(),
                s("version").unwrap_or_else(|| "unknown".into()),
                s("license").unwrap_or_default(),
                s("cve_check").unwrap_or_else(|| "automatic".into())
            ));
        }
    }
    if let Some(v) = result.sbom.as_ref().and_then(|s| s.get("vulnerabilities")) {
        let rows: Vec<&Value> = v.get("statements").and_then(Value::as_array).into_iter().flatten().filter(|s| s["status"] != "not_affected").collect();
        let not_affected = v.get("counts").and_then(|c| c.get("not_affected")).and_then(Value::as_u64).unwrap_or(0);
        lines.extend([String::new(), "## Known vulnerabilities".into(), String::new()]);
        if rows.is_empty() {
            lines.push(format!("None affecting the firmware or left to check ({not_affected} not affected). See sbom/summary.md."));
        } else {
            lines.push("| Vulnerability | Component | Severity | Status | Fixed in |".into());
            lines.push("| --- | --- | --- | --- | --- |".into());
            for r in rows.iter().take(limit) {
                let s = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                let status = if s("status") == "under_investigation" { "to check".to_string() } else { s("status") };
                lines.push(format!("| {} | {} | {} | {status} | {} |", s("id"), s("component"), s("severity"), s("fixed_in")));
            }
            lines.push(format!("\n{not_affected} more not affected; the reasons are in sbom/summary.md and the VEX files."));
        }
    }
    let tools: Vec<String> = result.tools.iter().filter_map(|(k, v)| v.as_ref().filter(|v| !v.is_empty()).map(|v| format!("{k} {v}"))).collect();
    lines.extend([
        String::new(),
        "## Notes".into(),
        String::new(),
        format!("- Flashwarden {VERSION}{}", if tools.is_empty() { String::new() } else { format!("; {}", tools.join(", ")) }),
    ]);
    lines.extend(result.notes.iter().map(|n| format!("- {n}")));
    lines.join("\n") + "\n"
}

fn escape(text: &str, prop: bool) -> String {
    let text = text.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
    if prop {
        text.replace(':', "%3A").replace(',', "%2C")
    } else {
        text
    }
}

/// GitHub workflow commands that mark new findings on the changed lines.
pub fn annotations(result: &CheckResult, root: &Path, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    for f in result.findings.iter().filter(|f| f.new && f.file.as_ref().is_some_and(|x| !x.is_empty())).take(limit) {
        let level = if f.severity == "error" { "error" } else { "warning" };
        let mut place = format!("file={}", escape(&rel(f.file.as_deref(), root).unwrap_or_default(), true));
        if let Some(line) = f.line.filter(|l| *l > 0) {
            place += &format!(",line={line}");
        }
        if let Some(col) = f.column.filter(|c| *c > 0) {
            place += &format!(",col={col}");
        }
        out.push(format!("::{level} {place},title={}::{}", escape(&format!("{} {}", f.tool, f.rule), true), escape(&f.message, false)));
    }
    for text in &result.failures {
        out.push(format!("::error title=flashwarden check::{}", escape(text, false)));
    }
    out
}

/// file:// address of a folder, as Python's Path.as_uri() writes it.
fn file_uri(path: &Path) -> String {
    let mut out = String::from("file://");
    for b in util::posix(path).bytes() {
        if b.is_ascii_alphanumeric() || b"/_.-~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// SARIF 2.1.0, one run per tool, for GitHub code scanning or any SARIF viewer.
pub fn sarif(result: &CheckResult, root: &Path) -> Value {
    let mut by_tool: std::collections::BTreeMap<&str, Vec<&Finding>> = std::collections::BTreeMap::new();
    for f in &result.findings {
        by_tool.entry(&f.tool).or_default().push(f);
    }
    let mut runs = Vec::new();
    for (tool, findings) in by_tool {
        let rules: std::collections::BTreeSet<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        let mut results = Vec::new();
        for f in findings {
            let level = match f.severity.as_str() {
                "error" => "error",
                "warning" => "warning",
                _ => "note",
            };
            let mut entry = json!({"ruleId": f.rule, "level": level, "message": {"text": f.message},
                                   "partialFingerprints": {"flashwarden/v1": quality::fingerprint(&f.key)},
                                   "properties": {"new": f.new, "severity": f.severity}});
            if let Some(file) = f.file.as_ref().filter(|x| !x.is_empty()) {
                let mut location = json!({"artifactLocation": {"uri": rel(Some(file), root)}});
                if Path::new(file).starts_with(root) {
                    location["artifactLocation"]["uriBaseId"] = json!("%SRCROOT%");
                }
                if let Some(line) = f.line.filter(|l| *l > 0) {
                    let mut region = json!({"startLine": line});
                    if let Some(col) = f.column.filter(|c| *c > 0) {
                        region["startColumn"] = json!(col);
                    }
                    location["region"] = region;
                }
                entry["locations"] = json!([{"physicalLocation": location}]);
            }
            results.push(entry);
        }
        runs.push(json!({
            "tool": {"driver": {"name": format!("flashwarden-{tool}"),
                                "informationUri": "https://github.com/RajasJoshi/flashwarden",
                                "version": VERSION,
                                "rules": rules.iter().map(|r| json!({"id": r})).collect::<Vec<_>>()}},
            "automationDetails": {"id": format!("flashwarden/{tool}/")},
            "originalUriBaseIds": {"%SRCROOT%": {"uri": format!("{}/", file_uri(root))}},
            "results": results,
        }));
    }
    json!({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": runs})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn licence_expressions_split_into_parts() {
        assert_eq!(licence_parts("(GPL-3.0-or-later WITH GCC-exception-3.1) AND MIT"), vec!["GPL-3.0-or-later WITH GCC-exception-3.1", "MIT"]);
        assert!(matches_any("GPL-2.0-only", &["GPL-*".into()]));
        assert!(!matches_any("GPL-3.0-or-later WITH GCC-exception-3.1", &["GPL-*".into()]));
        assert!(matches_any("GPL-3.0-or-later WITH GCC-exception-3.1", &["GPL-* WITH *".into()]));
    }

    #[test]
    fn policy_is_checked_and_merged() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join(POLICY_NAME);
        std::fs::write(&file, "fail_on:\n  cppcheck: warning\n  compiler_warnings: 3\nbaseline: base.json\n").unwrap();
        let policy = load_policy(Some(&file)).unwrap();
        assert_eq!(policy.fail.cppcheck.as_deref(), Some("warning"));
        assert_eq!(policy.fail.compiler_warnings, Some(3));
        assert_eq!(policy.baseline, Some(util::resolve(tmp.path()).join("base.json")));
        assert!(policy.fail.spdx_invalid && policy.run);
        std::fs::write(&file, "fail_on:\n  nonsense: 1\n").unwrap();
        let error = load_policy(Some(&file)).unwrap_err().to_string();
        assert!(error.contains("unknown setting 'nonsense'"), "{error}");
        std::fs::write(&file, "scope: everything\n").unwrap();
        assert!(load_policy(Some(&file)).unwrap_err().to_string().contains("scope must be"));
    }
}
