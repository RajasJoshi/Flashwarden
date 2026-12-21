# SPDX-License-Identifier: Apache-2.0
"""`flashwarden check`: build a CubeIDE, Make or CMake project, write its SBOM
and check its code.

The same steps run in CI (the GitHub action calls this command) and on your
own machine. The result is a report (report.md, report.json, findings.sarif)
and an exit code: 0 passed, 1 could not run, 4 a check failed by the policy.
"""

import copy
import fnmatch
import json
import os
import re
import shutil
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from . import __version__, compiledb, cubeide, quality
from .quality import Finding

POLICY_NAME = "flashwarden-check.yaml"
BUILD_SYSTEMS = ("cubeide", "make", "cmake")
EXIT_PASSED, EXIT_ERROR, EXIT_FAILED = 0, 1, 4

# Every key a policy may set, with its default. What fails the check by default:
# a failed build, an incomplete SBOM, an SBOM the SPDX model rejects, a licence on
# your deny list and new cppcheck errors. Everything else is reported.
DEFAULT_POLICY = {
    "config": None,             # CubeIDE build configuration, e.g. Release
    "build": {
        "run": True,            # build in this run (false: use the build that is there)
        "jobs": None,           # parallel jobs; default: number of CPUs
        "path_map": [],         # OLD=NEW for absolute paths in the generated makefiles
        "target": None,         # Make goal or CMake target (default: the default one)
        "cmake_args": [],       # options for configuring a new CMake build folder
    },
    "scope": "first-party",     # code checked: first-party (yours) or all (with vendor code)
    "exclude": [],              # glob patterns, relative to the project, never checked
    "baseline": None,           # findings file from --write-baseline: only new ones count
    "sbom": {"strict": False, "settings": None, "variant": None},
    "cppcheck": {"enabled": True, "misra": False, "misra_rules": None, "suppressions": None,
                 "args": []},
    "clang_tidy": {"enabled": True, "complexity": 25, "args": []},
    "stack": {"warn_bytes": 512},
    "licences": {"deny": [], "review": []},
    "fail_on": {
        "compiler_warnings": None,  # most new compiler warnings allowed; null: never fail
        "cppcheck": "error",        # lowest severity that fails: error, warning, style, none
        "misra": False,             # any new MISRA finding fails
        "clang_tidy": False,        # any new clang-tidy finding fails
        "complexity": False,        # any new function over the complexity threshold fails
        "stack_bytes": None,        # a function frame larger than this fails; null: never
        "unbounded_stack": False,   # a function with a variable-size frame fails
        "sbom_incomplete": True,    # missing evidence (no map, no ELF, missing files)
        "sbom_strict": False,       # what `scan --strict` refuses (unknown versions, ...)
        "spdx_invalid": True,       # the SBOM fails the SPDX 3.0.1 model check
        "denied_licence": True,     # a component in the image has a licence on the deny list
        "unknown_licence": False,   # a third-party component in the image states no licence
    },
}
CPPCHECK_ORDER = {"error": 0, "warning": 1, "style": 2, "performance": 2, "portability": 2,
                  "information": 3}


def _merge(default: dict, given: dict, where: str) -> dict:
    out = copy.deepcopy(default)
    for key, value in given.items():
        if key not in default:
            raise ValueError(f"{where}: unknown setting '{key}' (known: "
                             + ", ".join(default) + ")")
        if isinstance(default[key], dict):
            if not isinstance(value, dict):
                raise ValueError(f"{where}.{key} must be a mapping")
            out[key] = _merge(default[key], value, f"{where}.{key}")
        else:
            out[key] = value
    return out


def load_policy(path: Path | None) -> dict:
    """The policy file merged over the defaults, with its paths made absolute."""
    if path is None:
        policy = copy.deepcopy(DEFAULT_POLICY)
        policy["_base"] = None
        return policy
    data = yaml.safe_load(path.read_text("utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a mapping of settings")
    policy = _merge(DEFAULT_POLICY, data, path.name)
    fail = policy["fail_on"]
    if fail["cppcheck"] not in ("error", "warning", "style", "none", None, False):
        raise ValueError(f"{path.name}: fail_on.cppcheck must be error, warning, style or none")
    for key in ("compiler_warnings", "stack_bytes"):
        if fail[key] is not None and (not isinstance(fail[key], int) or fail[key] < 0):
            raise ValueError(f"{path.name}: fail_on.{key} must be a number or null")
    if policy["scope"] not in ("first-party", "all"):
        raise ValueError(f"{path.name}: scope must be first-party or all")
    if not isinstance(policy["build"]["cmake_args"], list):
        raise ValueError(f"{path.name}: build.cmake_args must be a list")
    for key in ("deny", "review"):
        if not isinstance(policy["licences"][key], list):
            raise ValueError(f"{path.name}: licences.{key} must be a list")
    base = path.resolve().parent
    for section, key in (("cppcheck", "misra_rules"), ("cppcheck", "suppressions"),
                         ("sbom", "settings"), (None, "baseline")):
        holder = policy if section is None else policy[section]
        if holder[key]:
            holder[key] = str((base / holder[key]).resolve())
    policy["_base"] = str(base)
    return policy


@dataclass
class Step:
    name: str
    status: str = "skipped"        # passed | failed | skipped | error | done
    detail: str = ""
    new: int = 0
    known: int = 0
    fails: list[str] = field(default_factory=list)


@dataclass
class CheckResult:
    project: str
    config: str | None
    passed: bool = False
    exit_code: int = EXIT_ERROR
    steps: list[Step] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    tools: dict = field(default_factory=dict)
    stack: list[dict] = field(default_factory=list)
    sbom: dict | None = None
    outputs: dict = field(default_factory=dict)
    root: str = ""

    def step(self, name: str) -> Step:
        found = next((s for s in self.steps if s.name == name), None)
        if found is None:
            found = Step(name)
            self.steps.append(found)
        return found

    def to_dict(self) -> dict:
        data = asdict(self)
        data["format"] = "flashwarden-check/1"
        data["flashwarden"] = __version__
        return data


# --- running it -----------------------------------------------------------

def check(project: Path, output: Path, config: str | None = None, policy_file: Path | None = None,
          build: bool | None = None, path_map: list[str] = (), jobs: int | None = None,
          baseline: Path | None = None, write_baseline: Path | None = None,
          build_id: str | None = None, variant: str | None = None, skip: list[str] = (),
          require_tools: bool = False, echo: bool = True, github: bool | None = None,
          scope: str | None = None, kind: str = "cubeide", source: Path | None = None,
          compile_commands: Path | None = None, target: str | None = None,
          build_dir: Path | None = None, map_file: Path | None = None,
          elf: Path | None = None) -> CheckResult:
    """Run the whole check and write its files. For scripts and a GUI: returns
    the result; result.to_dict() is what report.json holds.

    kind: cubeide (project: the folder with .cproject), make (project: the
    folder where make runs) or cmake (project: the build folder; source: the
    folder with CMakeLists.txt, needed only to configure a new build folder)."""
    if kind not in BUILD_SYSTEMS:
        raise ValueError(f"unknown build system {kind!r} (known: {', '.join(BUILD_SYSTEMS)})")
    project = project.resolve()
    output = output.resolve()
    home = _source_folder(kind, project, source)
    if policy_file is None and (home / POLICY_NAME).is_file():
        policy_file = home / POLICY_NAME
    policy = load_policy(policy_file)
    config = config or policy["config"]
    result = CheckResult(str(home), config if kind == "cubeide" else None)
    if policy_file:
        result.notes.append(f"policy: {policy_file}")
    else:
        result.notes.append(f"no {POLICY_NAME}: default policy")
    if scope:
        policy["scope"] = scope
    output.mkdir(parents=True, exist_ok=True)
    work = output / "work"
    work.mkdir(exist_ok=True)
    jobs = jobs or policy["build"]["jobs"] or os.cpu_count() or 2
    maps = [*policy["build"]["path_map"], *path_map]
    if any("=" not in m for m in maps):
        raise ValueError("path maps need OLD=NEW")
    pairs = [tuple(m.split("=", 1)) for m in maps]
    run_build = policy["build"]["run"] if build is None else build
    target = target or policy["build"]["target"]
    baseline = baseline or (Path(policy["baseline"]) if policy["baseline"] else None)
    github = os.environ.get("GITHUB_ACTIONS") == "true" if github is None else github
    root = _repo_root(home)
    result.root = str(root)
    env = dict(os.environ)
    originals: dict[Path, bytes] = {}

    # 1. Build and 2. compile commands.
    if kind == "cubeide":
        prepared = _build_cubeide(result, project, config, pairs, run_build, jobs, output,
                                  work, env, echo, originals)
    else:
        if config and kind == "make":
            result.notes.append("--config is for CubeIDE projects; not used for a Make project")
        prepared = _build_gnu(result, policy, kind, project, home, run_build, jobs, target,
                              output, env, echo, compile_commands, build_dir)
    if prepared is None:
        quality.restore_files(originals)
        return _finish(result, policy, output, baseline, write_baseline, github, root)
    build_dir, commands, gcc, scan_source = prepared
    if kind != "cubeide":
        scan_source += [*(["--map", str(map_file)] if map_file else []),
                        *(["--elf", str(elf)] if elf else [])]
    (output / "compile_commands.json").write_text(
        json.dumps([c.to_dict() for c in commands], indent=1), "utf-8")
    result.outputs["compile_commands"] = str(output / "compile_commands.json")
    if gcc is None and commands:
        gcc = shutil.which(commands[0].arguments[0], path=env.get("PATH"))
    if gcc and not result.tools.get("gcc"):
        result.tools["gcc"] = quality.tool_version([gcc, "--version"])

    # 3. SBOM.
    try:
        in_scope = _sbom(result, policy, scan_source, output / "sbom", pairs, build_id,
                         variant)
    finally:
        quality.restore_files(originals)

    # 4. SPDX model check.
    _spdx(result, policy, output / "sbom" / "firmware.spdx.json", "spdx" in skip, require_tools)

    # 5. Code checks on the files in scope.
    scope_files = _scope(in_scope, commands, policy, home)
    units = [c for c in commands if c.file.suffix in quality.C_SUFFIXES
             and str(c.file) in scope_files]
    result.notes.append(f"code checks: {len(units)} of {len(commands)} compiled file(s) "
                        f"({policy['scope']})")
    _cppcheck(result, policy, units, work, jobs, skip, require_tools)
    _clang_tidy(result, policy, units, work, jobs, skip, require_tools, gcc, env, home)

    # 6. Stack usage.
    rows = [r for r in quality.stack_usage(build_dir) if r["file"] in scope_files]
    rows.sort(key=lambda r: -r["bytes"])
    result.stack = rows[:20]
    for row in rows:
        unbounded = row["kind"].startswith("dynamic") and "bounded" not in row["kind"]
        if row["bytes"] > policy["stack"]["warn_bytes"] or unbounded:
            result.findings.append(Finding(
                "stack", "unbounded-frame" if unbounded else "large-frame", "warning",
                f"{row['function']} uses {row['bytes']} bytes of stack"
                + (" plus a variable amount (VLA or alloca)" if unbounded else ""),
                row["file"], row["line"], row["column"]))
    step = result.step("stack")
    step.status = "done" if rows else "skipped"
    step.detail = (f"{len(rows)} function(s); largest frame {rows[0]['bytes']} bytes "
                   f"({rows[0]['function']})" if rows else "no .su files (needs -fstack-usage)")

    # Findings outside the scope (headers of vendor code reached from yours) go.
    result.findings = [f for f in result.findings
                       if f.file is None or f.file in scope_files or f.tool == "gcc"
                       and policy["scope"] == "all"]
    return _finish(result, policy, output, baseline, write_baseline, github, root)


def _source_folder(kind: str, project: Path, source: Path | None) -> Path:
    """The folder with the project's own files: where the policy, flashwarden.yaml
    and .clang-tidy are, and what exclude patterns are relative to."""
    if kind != "cmake":
        return project
    if source is not None:
        return source.resolve()
    if (project / "CMakeCache.txt").is_file():
        home = compiledb.cmake_cache(project).get("CMAKE_HOME_DIRECTORY")
        if home and Path(home).is_dir():
            return Path(home).resolve()
    return project


def _build_cubeide(result, project, config, pairs, run_build, jobs, output, work, env, echo,
                   originals):
    """Build a CubeIDE project from its generated makefiles. Returns (build folder,
    compile commands, compiler, scan options), or None when the build failed."""
    if not (project / ".cproject").is_file():
        raise ValueError(f"{project} has no .cproject, so it is not a CubeIDE project "
                         "(use --make or --cmake for other projects)")
    config = cubeide.pick_configuration(project, config)
    result.config = config
    build_dir = project / config
    if not (build_dir / "makefile").is_file():
        raise ValueError(f"no makefile in {build_dir}: build the project in CubeIDE once and "
                         f"commit the generated files in {config}/ (see the README)")
    make = shutil.which("make")
    if not make:
        raise ValueError("make is not installed")

    tools_dir = work / "bin"
    result.notes += quality.compiler_wrapper(tools_dir, ["arm-none-eabi-gcc", "arm-none-eabi-g++"],
                                             env.get("PATH", ""))
    if tools_dir.is_dir():
        env["PATH"] = f"{tools_dir}{os.pathsep}{env.get('PATH', '')}"
    gcc = shutil.which("arm-none-eabi-gcc", path=env["PATH"])
    result.tools["gcc"] = quality.tool_version([gcc, "--version"]) if gcc else None

    step = result.step("build")
    if run_build:
        if pairs:
            changed = quality.rewrite_paths(build_dir, pairs, originals)
            result.notes.append(f"path map applied to {changed} generated build file(s) "
                                "for this run; they were put back afterwards")
        missing = quality.missing_build_inputs(build_dir)
        guessed = quality.guess_path_map(missing, project) if missing else []
        if guessed:
            changed = quality.rewrite_paths(build_dir, guessed, originals)
            pairs += guessed
            result.notes.append("the makefile named paths from another computer; mapped "
                                + ", ".join(f"{o} to {n}" for o, n in guessed)
                                + f" in {changed} file(s) for this run (--path-map sets it)")
            missing = quality.missing_build_inputs(build_dir)
        if missing:
            step.status, step.detail = "failed", "the makefile names files that are not here"
            step.fails.append("the generated makefile names absolute paths that do not exist "
                              "here: " + ", ".join(missing[:5])
                              + ("" if len(missing) <= 5 else f" and {len(missing) - 5} more")
                              + "; give --path-map OLD=NEW (OLD: your workspace path)")
        elif not gcc:
            step.status = "failed"
            step.fails.append("arm-none-eabi-gcc not found")
        else:
            _run_build(result, step, [make, "-B", f"-j{jobs}", "all"], build_dir, env, output,
                       echo, f"make -B -j{jobs} all in {config}/")
    else:
        step.detail = "not run: the build already in the folder was used"
        result.notes.append("no build in this run, so no compiler warnings were collected")
    if step.status == "failed":
        return None
    try:
        commands = quality.compile_commands(build_dir, env, make)
    except ValueError as error:
        commands = []
        result.notes.append(str(error))
    return build_dir, commands, gcc, ["--cubeide", str(project), "--config", config]


def _run_build(result, step, command, cwd, env, output, echo, done,
               log_name: str = "build.log") -> int:
    log = output / log_name
    code = quality.run_logged(command, cwd, env, log, echo)
    result.outputs[log_name.replace(".", "_")] = str(log)
    result.findings += quality.compiler_findings(log.read_text("utf-8", "replace"), cwd)
    if code != 0:
        name = Path(command[0]).name
        step.status, step.detail = "failed", f"{name} exited with code {code}"
        step.fails.append(f"the {step.name} failed ({name} exit code {code}); see {log_name}")
    else:
        step.status, step.detail = "passed", done
    return code


def _build_gnu(result, policy, kind, project, home, run_build, jobs, target, output, env, echo,
               commands_file, build_dir):
    """Build a Make project or a CMake build folder. Returns (folder with the
    objects, compile commands, compiler, scan options), or None when it failed."""
    if kind == "make":
        step = result.step("build")
        if not project.is_dir():
            raise ValueError(f"not a folder: {project}")
        make = shutil.which("make")
        if not make:
            raise ValueError("make is not installed")
        if not any((project / n).is_file() for n in ("Makefile", "makefile", "GNUmakefile")):
            raise ValueError(f"{project} has no Makefile")
        goal = [target] if target else []
        if run_build:
            _run_build(result, step, [make, "-B", f"-j{jobs}", *goal], project, env, output,
                       echo, f"make -B -j{jobs}{' ' + target if target else ''}")
        else:
            step.detail = "not run: the build already in the folder was used"
            result.notes.append("no build in this run, so no compiler warnings were collected")
        if step.status == "failed":
            return None
        if commands_file:
            commands = quality.load_compile_commands(commands_file.resolve())
            listed = commands_file.resolve()
        else:
            # The dry run lists every compile; it is written for the scan below.
            commands = quality.compile_commands(project, env, make, target)
            listed = output / "compile_commands.json"
            if not commands:
                raise ValueError("make -n -B lists no compile command: is this the folder "
                                 "where make builds the firmware? (--target names the goal)")
        options = ["--make", str(project), "--compile-commands", str(listed)]
        objects = (build_dir or project).resolve()
        if build_dir:
            options += ["--build-dir", str(objects)]
        return objects, commands, None, options

    # CMake.
    cmake = shutil.which("cmake")
    if not cmake:
        raise ValueError("cmake is not installed")
    cache = project / "CMakeCache.txt"
    configure_args = [str(a) for a in policy["build"]["cmake_args"]]
    if not cache.is_file():
        if not run_build:
            raise ValueError(f"{project} is not a configured CMake build folder")
        if not (home / "CMakeLists.txt").is_file():
            raise ValueError(f"{project} is not configured yet: give --source DIR, the folder "
                             "with CMakeLists.txt, to configure it")
        code = _run_build(result, result.step("configure"),
                          [cmake, "-S", str(home), "-B", str(project),
                           "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON", *configure_args],
                          home, env, output, echo, "cmake configured the build folder",
                          "configure.log")
        if code:
            return None
    elif not (project / "compile_commands.json").is_file():
        if not run_build:
            raise ValueError(f"no compile_commands.json in {project}: configure with "
                             "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON")
        code = _run_build(result, result.step("configure"),
                          [cmake, "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON", *configure_args,
                           str(project)], project, env, output, echo,
                          "cmake turned on CMAKE_EXPORT_COMPILE_COMMANDS", "configure.log")
        if code:
            return None
    step = result.step("build")
    if run_build:
        _run_build(result, step, [cmake, "--build", str(project), "--clean-first",
                                  "-j", str(jobs), *(["--target", target] if target else [])],
                   project, env, output, echo,
                   f"cmake --build --clean-first -j {jobs}" + (f" --target {target}"
                                                               if target else ""))
    else:
        step.detail = "not run: the build already in the folder was used"
        result.notes.append("no build in this run, so no compiler warnings were collected")
    if step.status == "failed":
        return None
    listed = (commands_file or project / "compile_commands.json").resolve()
    if not listed.is_file():
        raise ValueError(f"no compile_commands.json in {project}: configure with "
                         "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON")
    cached = compiledb.cmake_cache(project)
    result.config = cached.get("CMAKE_BUILD_TYPE") or None
    compiler = cached.get("CMAKE_C_COMPILER")
    gcc = shutil.which(compiler, path=env.get("PATH")) if compiler else None
    options = ["--cmake", str(project)]
    if commands_file:
        options += ["--compile-commands", str(listed)]
    return project, quality.load_compile_commands(listed), gcc, options


def _repo_root(project: Path) -> Path:
    workspace = os.environ.get("GITHUB_WORKSPACE")
    if workspace and project.is_relative_to(Path(workspace).resolve()):
        return Path(workspace).resolve()
    for folder in [project, *project.parents]:
        if (folder / ".git").exists():
            return folder
    return project


def _sbom(result: CheckResult, policy: dict, source: list[str], out: Path,
          pairs: list, build_id: str | None, variant: str | None) -> set[str] | None:
    """Run the scan; return the files of the components in scope (None: unknown).
    source: the scan's options that name the project, e.g. --cubeide DIR --config X."""
    from . import cli, scan
    step = result.step("sbom")
    argv = ["scan", *source, "-o", str(out)]
    for old, new in pairs:
        argv += ["--path-map", f"{old}={new}"]
    if policy["sbom"]["settings"]:
        argv += ["--settings", policy["sbom"]["settings"]]
    if policy["sbom"]["strict"]:
        argv.append("--strict")
    if build_id:
        argv += ["--build-id", build_id]
    if variant or policy["sbom"]["variant"]:
        argv += ["--variant", variant or policy["sbom"]["variant"]]
    try:
        records = cli.run_scan(cli.build_parser().parse_args(argv), quiet=True)
    except Exception as error:  # the scan's own errors, reported as a failed step
        step.status, step.detail = "error", f"scan failed: {error}"
        step.fails.append(f"the SBOM scan failed: {error}")
        return None
    record = records[0]
    inventory = record["inventory"]
    result.sbom = json.loads((out / "scan.json").read_text("utf-8"))
    result.outputs["sbom"] = str(out / "firmware.spdx.json")
    result.outputs["sbom_summary"] = str(out / "summary.md")
    fail = policy["fail_on"]
    step.status = "passed"
    step.detail = (f"{len(inventory.components)} components, exit code {record['code']}")
    for text in inventory.incomplete:
        result.findings.append(Finding("sbom", "incomplete", "error", text))
        if fail["sbom_incomplete"]:
            step.fails.append(f"SBOM evidence missing: {text}")
    for text in scan.strict_problems(inventory):
        if text.startswith("missing evidence: "):
            continue
        result.findings.append(Finding("sbom", "strict", "warning", text))
        if fail["sbom_strict"] or policy["sbom"]["strict"]:
            step.fails.append(f"SBOM strict check: {text}")
    # Licences of what is in the image.
    lic = result.step("licences")
    lic.status = "passed"
    checked = 0
    for comp in inventory.components:
        in_image = bool(comp.linked_bytes) or any(f.linked for f in comp.files.values())
        if not in_image or comp.category == "first-party":
            continue
        checked += 1
        expression = comp.shown_license
        if expression in ("not stated", "NOASSERTION") or comp.license_from == "not stated":
            result.findings.append(Finding("licence", "unknown", "warning",
                                           f"{comp.name}: licence not stated"))
            if fail["unknown_licence"]:
                lic.fails.append(f"{comp.name}: no licence stated")
            continue
        for part in licence_parts(expression):
            denied = _matches(part, policy["licences"]["deny"])
            review = _matches(part, policy["licences"]["review"])
            if denied:
                result.findings.append(Finding("licence", "denied", "error",
                                               f"{comp.name}: {part} is on the deny list"))
                if fail["denied_licence"]:
                    lic.fails.append(f"{comp.name} is in the image under {part}, which your "
                                     "policy denies")
            elif review:
                result.findings.append(Finding("licence", "review", "warning",
                                               f"{comp.name}: {part} needs review"))
    lic.detail = f"{checked} third-party component(s) in the image"
    if lic.fails:
        lic.status = "failed"
    if step.fails:
        step.status = "failed"
    files = set()
    for comp in inventory.components:
        if comp.category == "first-party" or (policy["scope"] == "all"
                                              and comp.category != "toolchain"):
            files |= {str(p) for p in comp.files}
    return files


def licence_parts(expression: str) -> list[str]:
    """Licence identifiers of an SPDX expression; 'X WITH Y' stays one part."""
    words = re.findall(r"[A-Za-z0-9.+:-]+", expression)
    parts, i = [], 0
    while i < len(words):
        word = words[i]
        if word in ("AND", "OR"):
            i += 1
            continue
        if i + 2 < len(words) and words[i + 1] == "WITH":
            parts.append(f"{word} WITH {words[i + 2]}")
            i += 3
            continue
        parts.append(word)
        i += 1
    return parts


def _matches(part: str, patterns: list[str]) -> bool:
    """A pattern without WITH never matches a part with an exception."""
    return any(fnmatch.fnmatchcase(part, p) for p in patterns
               if (" WITH " in p) == (" WITH " in part))


def _spdx(result: CheckResult, policy: dict, sbom: Path, skipped: bool, require: bool):
    step = result.step("spdx")
    if skipped:
        step.detail = "skipped (--skip spdx)"
        return
    if not sbom.is_file():
        step.detail = "no SBOM to check"
        return
    spdx = _spdx_model()
    if spdx is None:
        step.detail = ("spdx-python-model is not installed: "
                       "pipx install 'flashwarden[check]' (or pipx inject flashwarden "
                       "spdx-python-model)")
        if require:
            step.status = "failed"
            step.fails.append("SPDX check could not run: spdx-python-model is missing")
        return
    import io
    try:
        objects = spdx.SHACLObjectSet()
        spdx.JSONLDDeserializer().deserialize_data(json.loads(sbom.read_text("utf-8")), objects)
        problems = [f"dangling reference: {r}" for r in sorted(objects.link() or [])]
        spdx.JSONLDSerializer().write(objects, io.BytesIO(), force_at_graph=True)
    except Exception as error:  # the model's own errors name the problem
        problems = [str(error)]
    result.tools["spdx-python-model"] = _dist_version("spdx-python-model")
    if problems:
        step.status, step.detail = "failed", "; ".join(problems[:3])
        for text in problems:
            result.findings.append(Finding("spdx", "invalid", "error", text))
        if policy["fail_on"]["spdx_invalid"]:
            step.fails.append("the SBOM fails the SPDX 3.0.1 model check: " + problems[0])
    else:
        step.status, step.detail = "passed", "SPDX 3.0.1 model (offline bindings): ok"


# The .deb and Arch packages carry spdx-python-model here, outside Python's own
# folders, because the distributions do not package it.
PACKAGED_VENDOR = Path(sys.prefix) / "lib" / "flashwarden" / "vendor"


def _spdx_model():
    try:
        from spdx_python_model import v3_0_1
        return v3_0_1
    except ImportError:
        pass
    if PACKAGED_VENDOR.is_dir() and str(PACKAGED_VENDOR) not in sys.path:
        sys.path.append(str(PACKAGED_VENDOR))
        try:
            from spdx_python_model import v3_0_1
            return v3_0_1
        except ImportError:
            pass
    return None


def _dist_version(name: str) -> str | None:
    try:
        from importlib.metadata import version
        return version(name)
    except Exception:
        return None


def _scope(in_scope: set[str] | None, commands, policy: dict, project: Path) -> set[str]:
    if in_scope is None:
        files = {str(c.file) for c in commands}
    else:
        files = set(in_scope)
        if policy["scope"] == "all":
            files |= {str(c.file) for c in commands}
    kept = set()
    for name in files:
        path = Path(name)
        rel = path.relative_to(project).as_posix() if path.is_relative_to(project) else name
        if not any(fnmatch.fnmatch(rel, p) for p in policy["exclude"]):
            kept.add(name)
    return kept


def _cppcheck(result, policy, units, work, jobs, skip, require):
    step = result.step("cppcheck")
    settings = policy["cppcheck"]
    if "cppcheck" in skip or not settings["enabled"]:
        step.detail = "skipped"
        return
    tool = shutil.which("cppcheck")
    if not tool:
        step.detail = "cppcheck is not installed"
        if require:
            step.status = "failed"
            step.fails.append("cppcheck is not installed")
        return
    result.tools["cppcheck"] = quality.tool_version([tool, "--version"])
    if not units:
        step.status, step.detail = "passed", "no C files in scope"
        return
    misra = settings["misra"] and "misra" not in skip
    xml, trouble = quality.run_cppcheck(
        tool, units, work, jobs, misra,
        Path(settings["misra_rules"]) if settings["misra_rules"] else None,
        Path(settings["suppressions"]) if settings["suppressions"] else None,
        list(settings["args"]))
    result.findings += quality.cppcheck_findings(xml)
    result.outputs["cppcheck_xml"] = str(xml)
    result.notes += [f"cppcheck: {t}" for t in trouble[:5]]
    step.status = "done"
    step.detail = f"{len(units)} file(s)" + (", MISRA C:2012 addon" if misra else "")
    if not misra:
        result.step("misra").detail = ("off; set cppcheck: misra: true in the policy"
                                       if "misra" not in skip else "skipped (--skip misra)")
    if misra:
        result.step("misra").status = "done"
        result.step("misra").detail = "cppcheck's MISRA C:2012 addon"


def _clang_tidy(result, policy, units, work, jobs, skip, require, gcc, env, project):
    step = result.step("clang-tidy")
    settings = policy["clang_tidy"]
    if "clang-tidy" in skip or not settings["enabled"]:
        step.detail = "skipped"
        return
    tool = shutil.which("clang-tidy")
    if not tool:
        step.detail = "clang-tidy is not installed"
        if require:
            step.status = "failed"
            step.fails.append("clang-tidy is not installed")
        return
    result.tools["clang-tidy"] = quality.tool_version([tool, "--version"])
    if not units:
        step.status, step.detail = "passed", "no C files in scope"
        return
    dirs = quality.gcc_include_dirs(gcc, units[0].arguments, env) if gcc else []
    config = quality.find_clang_tidy_config(project)
    text, trouble = quality.run_clang_tidy(tool, units, dirs, work, jobs, config,
                                           int(settings["complexity"]), list(settings["args"]))
    found = quality.clang_tidy_findings(text, units[0].directory if units else project)
    unique = {(f.tool, f.rule, f.file, f.line, f.column, f.message): f for f in found}
    result.findings += list(unique.values())
    result.outputs["clang_tidy_log"] = str(work / "clang-tidy.txt")
    result.notes += [f"clang-tidy: {t}" for t in trouble[:5]]
    step.status = "done"
    step.detail = (f"{len(units)} file(s), "
                   + (f"checks from {config}" if config else "Flashwarden's default checks")
                   + f"; complexity threshold {settings['complexity']}")
    result.step("complexity").status = "done"
    result.step("complexity").detail = (f"clang-tidy {quality.COMPLEXITY_CHECK}, threshold "
                                        f"{settings['complexity']}")


# --- the verdict and the files ----------------------------------------------

def _finish(result: CheckResult, policy: dict, output: Path, baseline: Path | None,
            write_baseline: Path | None, github: bool, root: Path) -> CheckResult:
    known = _load_baseline(baseline) if baseline else {}
    if baseline and not baseline.is_file():
        result.notes.append(f"baseline {baseline} not found: every finding counts as new")
    seen: dict[str, int] = {}
    for finding in result.findings:
        finding.key = quality.baseline_key(finding, root)
        seen[finding.key] = seen.get(finding.key, 0) + 1
        baselined = finding.tool in BASELINED
        finding.new = not (baselined and seen[finding.key] <= known.get(finding.key, 0))
    if baseline and baseline.is_file():
        result.notes.append(f"baseline: {baseline}")
    if write_baseline:
        # findings written to the new baseline are accepted from now on
        counts: dict[str, int] = {}
        for finding in result.findings:
            if finding.tool in BASELINED:
                counts[finding.key] = counts.get(finding.key, 0) + 1
                finding.new = False
        write_baseline.parent.mkdir(parents=True, exist_ok=True)
        write_baseline.write_text(json.dumps({"format": "flashwarden-baseline/1",
                                              "findings": dict(sorted(counts.items()))},
                                             indent=1) + "\n", "utf-8")
        result.notes.append(f"baseline written: {write_baseline} ({sum(counts.values())} "
                            "finding(s))")
    _verdict(result, policy)
    result.outputs.update(report=str(output / "report.md"), json=str(output / "report.json"),
                          sarif=str(output / "findings.sarif"))
    (output / "report.json").write_text(json.dumps(result.to_dict(), indent=1), "utf-8")
    (output / "findings.sarif").write_text(json.dumps(sarif(result, root), indent=1), "utf-8")
    (output / "report.md").write_text(report(result, root), "utf-8")
    if github:
        for line in annotations(result, root):
            print(line)
    return result


BASELINED = ("gcc", "cppcheck", "misra", "clang-tidy", "complexity", "stack")


def _load_baseline(path: Path) -> dict[str, int]:
    if not path.is_file():
        return {}
    data = json.loads(path.read_text("utf-8"))
    if not isinstance(data, dict) or data.get("format") != "flashwarden-baseline/1":
        raise ValueError(f"{path}: not a Flashwarden baseline file")
    return {str(k): int(v) for k, v in data.get("findings", {}).items()}


def _verdict(result: CheckResult, policy: dict):
    fail = policy["fail_on"]
    new = [f for f in result.findings if f.new]

    def count(step_name: str, tools: tuple[str, ...]):
        step = result.step(step_name)
        step.new = sum(1 for f in new if f.tool in tools)
        step.known = sum(1 for f in result.findings if f.tool in tools and not f.new)
        return step

    gcc = count("build", ("gcc",))
    warnings = [f for f in new if f.tool == "gcc" and f.severity == "warning"]
    if fail["compiler_warnings"] is not None and len(warnings) > fail["compiler_warnings"]:
        gcc.fails.append(f"{len(warnings)} new compiler warning(s); the policy allows "
                         f"{fail['compiler_warnings']}")
    step = count("cppcheck", ("cppcheck",))
    level = fail["cppcheck"]
    if level not in (None, False, "none"):
        limit = CPPCHECK_ORDER[level]
        bad = [f for f in new if f.tool == "cppcheck"
               and CPPCHECK_ORDER.get(f.severity, 3) <= limit]
        if bad:
            step.fails.append(f"{len(bad)} new cppcheck finding(s) of severity {level} or "
                              "worse")
    for name, tool, key in (("misra", "misra", "misra"), ("clang-tidy", "clang-tidy", "clang_tidy"),
                            ("complexity", "complexity", "complexity")):
        step = count(name, (tool,))
        if fail[key] and step.new:
            step.fails.append(f"{step.new} new {name} finding(s)")
    step = count("stack", ("stack",))
    if fail["stack_bytes"] is not None:
        big = [r for r in result.stack if r["bytes"] > fail["stack_bytes"]]
        if big:
            step.fails.append(f"{big[0]['function']} uses {big[0]['bytes']} bytes of stack; the "
                              f"policy allows {fail['stack_bytes']}")
    if fail["unbounded_stack"] and any(f.rule == "unbounded-frame" and f.new for f in new):
        step.fails.append("a function has a variable-size stack frame")
    count("sbom", ("sbom",))
    count("licences", ("licence",))
    count("spdx", ("spdx",))
    for step in result.steps:
        if step.fails and step.status not in ("error",):
            step.status = "failed"
        elif step.status == "done":
            step.status = "passed"
        result.failures += [f"{step.name}: {text}" for text in step.fails]
    result.passed = not result.failures
    result.exit_code = EXIT_PASSED if result.passed else EXIT_FAILED


def _rel(path: str | None, root: Path) -> str | None:
    if not path:
        return None
    p = Path(path)
    return p.relative_to(root).as_posix() if p.is_relative_to(root) else p.as_posix()


def report(result: CheckResult, root: Path, limit: int = 40) -> str:
    verdict = "passed" if result.passed else "failed"
    name = (result.sbom or {}).get("product") or Path(result.project).name
    lines = [f"# Firmware check {verdict}: {name}"
             + (f" ({result.config})" if result.config else ""), ""]
    if result.failures:
        lines += ["What failed:", ""] + [f"- {f}" for f in result.failures] + [""]
    lines += ["| Step | Result | New findings | In baseline | Detail |",
              "| --- | --- | --- | --- | --- |"]
    for step in result.steps:
        lines.append(f"| {step.name} | {step.status} | {step.new} | {step.known} | "
                     f"{step.detail.replace('|', '/')} |")
    new = [f for f in result.findings if f.new]
    order = {"error": 0, "warning": 1}
    new.sort(key=lambda f: (order.get(f.severity, 2), f.tool, f.file or "", f.line or 0))
    if new:
        lines += ["", f"## New findings ({len(new)})", "",
                  "| Tool | Severity | Where | Rule | Message |", "| --- | --- | --- | --- | --- |"]
        for f in new[:limit]:
            where = _rel(f.file, root) or "-"
            if f.line:
                where += f":{f.line}"
            lines.append(f"| {f.tool} | {f.severity} | {where} | {f.rule} | "
                         f"{f.message.replace('|', '/')[:200]} |")
        if len(new) > limit:
            lines.append(f"\n{len(new) - limit} more in report.json and findings.sarif.")
    if result.stack:
        lines += ["", "## Largest stack frames (your code)", "",
                  "| Function | Bytes | Kind | Where |", "| --- | --- | --- | --- |"]
        for row in result.stack[:5]:
            lines.append(f"| {row['function']} | {row['bytes']} | {row['kind']} | "
                         f"{_rel(row['file'], root)}:{row['line']} |")
        lines.append("\nFrame size of each function alone, not the depth of calls.")
    if result.sbom:
        lines += ["", "## SBOM", "", f"Build ID: {result.sbom.get('build_id') or 'none'}", "",
                  "| Component | Version | Licence | CVE check |", "| --- | --- | --- | --- |"]
        for c in result.sbom["components"]:
            lines.append(f"| {c['name']} | {c['version'] or 'unknown'} | {c['license']} | "
                         f"{c['cve_check'] or 'automatic'} |")
    tools = ", ".join(f"{k} {v}" for k, v in result.tools.items() if v)
    lines += ["", "## Notes", "", f"- Flashwarden {__version__}" + (f"; {tools}" if tools else "")]
    lines += [f"- {n}" for n in result.notes]
    return "\n".join(lines) + "\n"


def _escape(text: str, prop: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if prop else text


def annotations(result: CheckResult, root: Path, limit: int = 50) -> list[str]:
    """GitHub workflow commands that mark new findings on the changed lines."""
    out = []
    for f in [f for f in result.findings if f.new and f.file][:limit]:
        level = "error" if f.severity == "error" else "warning"
        where = f"file={_escape(_rel(f.file, root), True)}"
        if f.line:
            where += f",line={f.line}"
        if f.column:
            where += f",col={f.column}"
        out.append(f"::{level} {where},title={_escape(f.tool + ' ' + f.rule, True)}::"
                   f"{_escape(f.message)}")
    for text in result.failures:
        out.append(f"::error title=flashwarden check::{_escape(text)}")
    return out


def sarif(result: CheckResult, root: Path) -> dict:
    """SARIF 2.1.0, one run per tool, for GitHub code scanning or any SARIF viewer."""
    runs = []
    by_tool: dict[str, list[Finding]] = {}
    for finding in result.findings:
        by_tool.setdefault(finding.tool, []).append(finding)
    for tool, findings in sorted(by_tool.items()):
        rules = sorted({f.rule for f in findings})
        results = []
        for f in findings:
            entry = {"ruleId": f.rule, "level": {"error": "error", "warning": "warning"}.get(
                f.severity, "note"), "message": {"text": f.message},
                "partialFingerprints": {"flashwarden/v1": quality.fingerprint(f.key)},
                "properties": {"new": f.new, "severity": f.severity}}
            if f.file:
                location = {"artifactLocation": {"uri": _rel(f.file, root)}}
                if Path(f.file).is_relative_to(root):
                    location["artifactLocation"]["uriBaseId"] = "%SRCROOT%"
                if f.line:
                    location["region"] = {"startLine": f.line,
                                          **({"startColumn": f.column} if f.column else {})}
                entry["locations"] = [{"physicalLocation": location}]
            results.append(entry)
        runs.append({"tool": {"driver": {"name": f"flashwarden-{tool}",
                                         "informationUri": "https://github.com/RajasJoshi/flashwarden",
                                         "version": __version__,
                                         "rules": [{"id": r} for r in rules]}},
                     "automationDetails": {"id": f"flashwarden/{tool}/"},
                     "originalUriBaseIds": {"%SRCROOT%": {"uri": root.as_uri() + "/"}},
                     "results": results})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": runs}


# --- command line -----------------------------------------------------------

def add_parser(commands):
    c = commands.add_parser(
        "check", help="build a CubeIDE, Make or CMake project, write its SBOM and check its code",
        description="Build, SBOM, SPDX check, compiler warnings, cppcheck (MISRA optional), "
                    "clang-tidy, complexity, stack usage and licence policy. Exit codes: 0 "
                    "passed, 1 could not run, 4 a check failed by the policy.")
    project = c.add_mutually_exclusive_group()
    project.add_argument("--cubeide", type=Path, metavar="DIR",
                         help="STM32CubeIDE project folder (the default, with DIR here)")
    project.add_argument("--make", type=Path, metavar="DIR",
                         help="Makefile project: the folder where make builds the firmware")
    project.add_argument("--cmake", type=Path, metavar="BUILD",
                         help="CMake build folder; configured with --source if it is new")
    c.add_argument("--config", help="CubeIDE build configuration, e.g. Release")
    c.add_argument("--source", type=Path, metavar="DIR",
                   help="with --cmake: the folder with CMakeLists.txt, to configure a new build "
                        "folder (the policy's build.cmake_args are added)")
    c.add_argument("--target", help="with --make or --cmake: the goal or target to build "
                                    "(default: the default one)")
    c.add_argument("--compile-commands", type=Path, metavar="FILE",
                   help="with --make: compile_commands.json (e.g. from bear) instead of a dry "
                        "run of make")
    c.add_argument("--build-dir", type=Path, metavar="DIR",
                   help="with --make: the folder with the objects, map and ELF, if not DIR")
    c.add_argument("--map", type=Path, metavar="FILE",
                   help="with --make or --cmake: the linker map, if it is not found")
    c.add_argument("--elf", type=Path, metavar="FILE",
                   help="with --make or --cmake: the ELF image, if it is not found")
    c.add_argument("--policy", type=Path, metavar="FILE",
                   help=f"policy file (default: {POLICY_NAME} in the project, if there)")
    build = c.add_mutually_exclusive_group()
    build.add_argument("--build", dest="build", action="store_true", default=None,
                       help="build with make in this run (default, unless the policy says not)")
    build.add_argument("--no-build", dest="build", action="store_false",
                       help="use the build already in the folder (e.g. from CubeIDE)")
    c.add_argument("--path-map", action="append", default=[], metavar="OLD=NEW",
                   help="CubeIDE: replace absolute paths in the generated makefiles before "
                        "building (e.g. your workspace path with the CI checkout); Make and "
                        "CMake: map paths for the scan only; repeatable")
    c.add_argument("-j", "--jobs", type=int, help="parallel jobs (default: CPUs)")
    c.add_argument("--baseline", type=Path, metavar="FILE",
                   help="findings to ignore: only findings not in it count as new")
    c.add_argument("--write-baseline", type=Path, metavar="FILE",
                   help="write this run's findings as a baseline")
    c.add_argument("--scope", choices=("first-party", "all"),
                   help="check only your code (default) or vendor code too")
    c.add_argument("--skip", action="append", default=[],
                   choices=("cppcheck", "misra", "clang-tidy", "spdx"),
                   help="leave out one check (repeatable)")
    c.add_argument("--require-tools", action="store_true",
                   help="fail when a check's tool is missing instead of skipping it (CI)")
    c.add_argument("--build-id", help="build ID for the SBOM, e.g. the commit")
    c.add_argument("--variant", help="product variant for the SBOM")
    c.add_argument("--github", action="store_true", default=None,
                   help="print GitHub annotations (default: when GITHUB_ACTIONS=true)")
    c.add_argument("-q", "--quiet", action="store_true", help="do not show the build output")
    c.add_argument("-o", "--output", type=Path, default=Path("flashwarden-check"))


def main_from_args(args) -> int:
    kind = "make" if args.make else "cmake" if args.cmake else "cubeide"
    project = args.make or args.cmake or args.cubeide or Path(".")
    try:
        given = [f"--{o.replace('_', '-')}" for o in ("source", "target", "compile_commands",
                                                       "build_dir", "map", "elf")
                 if getattr(args, o) is not None]
        if kind == "cubeide" and given:
            raise ValueError(f"{', '.join(given)}: only with --make or --cmake")
        if kind != "cmake" and args.source:
            raise ValueError("--source: only with --cmake")
        if kind == "cmake" and (args.compile_commands or args.build_dir):
            raise ValueError("--compile-commands and --build-dir: only with --make")
        result = check(project, args.output, args.config, args.policy, args.build,
                       args.path_map, args.jobs, args.baseline, args.write_baseline,
                       args.build_id, args.variant, args.skip, args.require_tools,
                       not args.quiet, args.github, args.scope, kind, args.source,
                       args.compile_commands, args.target, args.build_dir, args.map, args.elf)
    except (ValueError, OSError, yaml.YAMLError) as error:
        print(f"flashwarden: error: {error}", file=sys.stderr)
        return EXIT_ERROR
    text = (args.output / "report.md").read_text("utf-8")
    print(text)
    print(f"Wrote {args.output / 'report.md'}, report.json and findings.sarif in {args.output}")
    return result.exit_code
