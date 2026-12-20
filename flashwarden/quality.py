# SPDX-License-Identifier: Apache-2.0
"""Code quality tools for `flashwarden check`: the build's own compile
commands, compiler warnings, stack usage, cppcheck and clang-tidy.

Each reader turns a tool's output into Finding objects. The runners call the
tools with the compile commands of the build, so they see the same files,
defines and include paths the compiler did.
"""

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path

C_SUFFIXES = {".c", ".cpp", ".cc", ".cxx"}
SOURCE_SUFFIXES = C_SUFFIXES | {".s", ".S", ".sx"}
COMPILER = re.compile(r"(?:.*[-/])?(?:gcc|g\+\+|cc|c\+\+|clang|clang\+\+)(?:-[\d.]+)?(?:\.exe)?$")
# Options only ST's "GNU Tools for STM32" knows; CubeIDE adds them to every compile.
ST_ONLY_OPTIONS = ("-fcyclomatic-complexity",)
# GCC options clang rejects or that would make it write files.
_CLANG_DROP = {"-fcyclomatic-complexity", "-fstack-usage", "-MMD", "-MD", "-MP", "-fanalyzer",
               "-fno-tree-loop-distribute-patterns", "-fcallgraph-info"}
_CLANG_DROP_WITH_VALUE = {"-MF", "-MT", "-MQ", "-o"}
_CLANG_DROP_PREFIX = ("--specs=", "-specs=", "-fcallgraph-info=", "-fanalyzer-", "-fdump-",
                      "-fstack-usage=")

SEVERITIES = ("error", "warning", "style", "performance", "portability", "information", "note")


@dataclass
class Finding:
    tool: str       # gcc | cppcheck | misra | clang-tidy | complexity | stack | licence | sbom
    rule: str       # -Wunused-variable, nullPointer, misra-c2012-15.5, bugprone-..., ...
    severity: str   # error | warning | style | performance | portability | information | note
    message: str
    file: str | None = None   # absolute path, or None for project-wide findings
    line: int | None = None
    column: int | None = None
    new: bool = True          # not in the baseline
    key: str = ""             # baseline key, set by the check

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CompileCommand:
    directory: Path
    file: Path
    arguments: list[str]
    output: str | None = None

    def to_dict(self) -> dict:
        return {"directory": str(self.directory), "file": str(self.file),
                "arguments": self.arguments, **({"output": self.output} if self.output else {})}


def tool_version(command: list[str]) -> str | None:
    try:
        out = subprocess.run(command, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (out.stdout or out.stderr).strip().splitlines()
    for line in text:
        if "version" in line.lower() or re.search(r"\d+\.\d+", line):
            return line.strip()
    return text[0].strip() if text else None


# --- the build ------------------------------------------------------------

def compiler_wrapper(folder: Path, compilers: list[str], env_path: str) -> list[str]:
    """Write wrappers for compilers that reject options only ST's GCC knows.

    CubeIDE's generated makefiles pass -fcyclomatic-complexity to every compile.
    Arm's own toolchain and distribution packages do not have it, so the wrapper
    drops it and runs the real compiler. Returns notes on what was wrapped."""
    notes = []
    for name in compilers:
        real = shutil.which(name, path=env_path)
        if not real:
            continue
        probe = subprocess.run([real, *ST_ONLY_OPTIONS, "-E", "-x", "c", "-o", os.devnull,
                                os.devnull], capture_output=True, text=True)
        if probe.returncode == 0:
            continue
        folder.mkdir(parents=True, exist_ok=True)
        wrapper = folder / name
        drops = " | ".join(ST_ONLY_OPTIONS)
        wrapper.write_text(
            "#!/bin/sh\n# Written by flashwarden check: drops options only ST's GCC knows,\n"
            "# then runs the real compiler.\n"
            f"for a do shift; case $a in {drops}) ;; *) set -- \"$@\" \"$a\" ;; esac; done\n"
            f"exec {shlex.quote(real)} \"$@\"\n", "utf-8")
        wrapper.chmod(0o755)
        notes.append(f"{name} ({real}) has no {', '.join(ST_ONLY_OPTIONS)}, which only ST's "
                     "GCC has; it was dropped from the build's compile commands")
    return notes


def rewrite_paths(build_dir: Path, path_map: list[tuple[str, str]],
                  originals: dict[Path, bytes] | None = None) -> int:
    """Apply OLD=NEW to the generated build files (makefile, *.mk, objects.list).
    Returns how many files changed; their old contents go into originals so
    that restore_files() can put them back and the checkout stays clean."""
    changed = 0
    files = [build_dir / "makefile", build_dir / "objects.list", *build_dir.rglob("*.mk")]
    for path in files:
        if not path.is_file():
            continue
        text = path.read_text("utf-8", "replace")
        new = text
        for old, replacement in path_map:
            new = new.replace(old, replacement)
        if new != text:
            if originals is not None:
                originals.setdefault(path, path.read_bytes())
            path.write_text(new, "utf-8")
            changed += 1
    return changed


def restore_files(originals: dict[Path, bytes]):
    for path, data in originals.items():
        path.write_bytes(data)
    originals.clear()


def guess_path_map(missing: list[str], project: Path) -> list[tuple[str, str]]:
    """OLD=NEW pairs for absolute paths from another machine: the shortest
    tail of each missing path that exists in the project gives its old root.
    For example /home/dev/ws/f3-demo/STM32.ld with STM32.ld in the project
    maps /home/dev/ws/f3-demo to the project folder."""
    pairs: list[tuple[str, str]] = []
    for name in missing:
        parts = Path(name).parts
        for k in range(1, len(parts) - 1):
            tail = Path(*parts[-k:])
            if (project / tail).exists():
                old = str(Path(*parts[:-k]))
                if old not in [o for o, _ in pairs]:
                    pairs.append((old, str(project)))
                break
    return pairs


def missing_build_inputs(build_dir: Path) -> list[str]:
    """Absolute paths the generated makefile names that do not exist here,
    such as the linker script in the developer's workspace."""
    makefile = build_dir / "makefile"
    if not makefile.is_file():
        return []
    text = makefile.read_text("utf-8", "replace")
    found = set(re.findall(r'-T"?(/[^"\s]+)', text))
    for files in (build_dir / "objects.list",):
        if files.is_file():
            found |= {x.strip().strip('"') for x in files.read_text("utf-8", "replace").splitlines()
                      if x.strip().strip('"').startswith("/")}
    for fragment in build_dir.rglob("subdir.mk"):
        found |= set(re.findall(r"^(/\S+\.(?:c|s|S|cpp))\s*\\?$",
                                fragment.read_text("utf-8", "replace"), re.M))
    return sorted(p for p in found if not Path(p).exists())


def run_logged(command: list[str], cwd: Path, env: dict, log: Path, echo: bool) -> int:
    """Run a command, write its output to a log (and the console)."""
    with log.open("w", encoding="utf-8") as handle:
        process = subprocess.Popen(command, cwd=cwd, env=env, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, errors="replace")
        for line in process.stdout:
            handle.write(line)
            if echo:
                print(line, end="")
        return process.wait()


def compile_commands(build_dir: Path, env: dict, make: str = "make",
                     target: str | None = "all") -> list[CompileCommand]:
    """The compile commands of the build, from a dry run of its makefile
    (`make -n -B all`): nothing is compiled, and every file is listed.
    -w names the folder of each recursive make, so its relative paths resolve."""
    command = [make, "-n", "-B", "-w", *([target] if target else [])]
    result = subprocess.run(command, cwd=build_dir, env=env,
                            capture_output=True, text=True, errors="replace")
    if result.returncode != 0:
        raise ValueError(f"make {' '.join(command[1:])} failed in "
                         f"{build_dir}: "
                         + (result.stderr.strip().splitlines() or ["no output"])[-1])
    return parse_dry_run(result.stdout, build_dir)


def load_compile_commands(path: Path) -> list[CompileCommand]:
    """compile_commands.json (from CMake or bear) as CompileCommand objects;
    entries that compile nothing to an object are left out."""
    from . import compiledb
    entries = json.loads(path.read_text("utf-8"))
    if not isinstance(entries, list):
        raise ValueError(f"{path}: expected a list of compile commands")
    commands: dict[Path, CompileCommand] = {}
    for entry in entries:
        if not isinstance(entry, dict) or "file" not in entry or "directory" not in entry:
            continue
        words = compiledb.arguments(entry)
        while words and Path(words[0]).name in compiledb._LAUNCHERS:
            words = words[1:]
        if not words or not compiledb.compiles(words):
            continue
        directory = Path(entry["directory"])
        file = Path(entry["file"])
        file = (file if file.is_absolute() else directory / file).resolve()
        if file.suffix not in SOURCE_SUFFIXES:
            continue
        commands[file] = CompileCommand(directory.resolve(), file, words,
                                        entry.get("output") or compiledb.option_value(words,
                                                                                      "-o"))
    return list(commands.values())


_MAKE_DIR = re.compile(r"^\S*make(?:\[\d+\])?: (Entering|Leaving) directory [`'\u2018](.+?)['\u2019]$")


def parse_dry_run(text: str, build_dir: Path) -> list[CompileCommand]:
    commands: dict[Path, CompileCommand] = {}
    folders = [build_dir.resolve()]
    for line in text.splitlines():
        line = line.strip()
        moved = _MAKE_DIR.match(line)
        if moved:
            if moved.group(1) == "Entering":
                folders.append(Path(moved.group(2)).resolve())
            elif len(folders) > 1:
                folders.pop()
            continue
        if not line or "-c" not in line:
            continue
        try:
            words = shlex.split(line)
        except ValueError:
            continue
        from .compiledb import _LAUNCHERS
        while words and Path(words[0]).name in _LAUNCHERS:
            words = words[1:]
        if not words or not COMPILER.match(words[0]) or "-c" not in words:
            continue
        source, output, skip = None, None, False
        for i, word in enumerate(words[1:], 1):
            if skip:
                skip = False
                continue
            if word in ("-o", "-MF", "-MT", "-MQ", "-I", "-include", "-imacros", "-isystem",
                        "-iquote", "-idirafter", "-D", "-U", "-x", "-T", "-L"):
                if word == "-o" and i + 1 < len(words):
                    output = words[i + 1]
                skip = True
                continue
            if not word.startswith("-") and Path(word).suffix in SOURCE_SUFFIXES:
                source = word
        if source is None:
            continue
        here = folders[-1]
        file = (here / source).resolve() if not Path(source).is_absolute() \
            else Path(source).resolve()
        commands[file] = CompileCommand(here, file, words, output)
    return list(commands.values())


_GCC_DIAG = re.compile(r"^(?P<file>[^:\s][^:]*):(?P<line>\d+):(?:(?P<col>\d+):)? "
                       r"(?P<sev>warning|error): (?P<msg>.*?)(?: \[(?P<rule>-W[^\]]+)\])?$")


def compiler_findings(log_text: str, build_dir: Path) -> list[Finding]:
    """Warnings and errors from a build log (GCC's file:line:col: warning: ... [-Wx])."""
    found = []
    for line in log_text.splitlines():
        match = _GCC_DIAG.match(line.strip())
        if not match:
            continue
        path = Path(match["file"])
        path = (build_dir / path).resolve() if not path.is_absolute() else path.resolve()
        found.append(Finding("gcc", match["rule"] or ("error" if match["sev"] == "error"
                                                       else "warning"),
                             match["sev"], match["msg"], str(path), int(match["line"]),
                             int(match["col"]) if match["col"] else None))
    return found


_SU = re.compile(r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+):(?P<func>[^\t]+)\t(?P<bytes>\d+)\t"
                 r"(?P<kind>[\w,]+)\s*$")


def stack_usage(build_dir: Path) -> list[dict]:
    """Per-function stack frames from GCC's .su files (-fstack-usage)."""
    rows = []
    for su in sorted(build_dir.rglob("*.su")):
        for line in su.read_text("utf-8", "replace").splitlines():
            match = _SU.match(line)
            if not match:
                continue
            path = Path(match["file"])
            path = (build_dir / path).resolve() if not path.is_absolute() else path.resolve()
            rows.append({"file": str(path), "line": int(match["line"]),
                         "column": int(match["col"]), "function": match["func"],
                         "bytes": int(match["bytes"]), "kind": match["kind"]})
    return rows


# --- cppcheck -------------------------------------------------------------

CPPCHECK_ENABLE = "warning,style,performance,portability"
CPPCHECK_QUIET = ("missingIncludeSystem", "missingInclude", "unmatchedSuppression",
                  "checkersReport", "normalCheckLevelMaxBranches", "toomanyconfigs",
                  "unusedFunction")


def run_cppcheck(cppcheck: str, commands: list[CompileCommand], work: Path, jobs: int,
                 misra: bool, misra_rules: Path | None, suppressions: Path | None,
                 extra: list[str]) -> tuple[Path, list[str]]:
    """Run cppcheck on the given translation units. Returns its XML file and
    any trouble it reported on stderr."""
    work.mkdir(parents=True, exist_ok=True)
    database = work / "cppcheck-compile_commands.json"
    # The defines GCC sets for an Arm target, so CMSIS headers pick their GCC branch.
    target = ["-D__GNUC__", "-D__arm__", "-D__thumb__", "-D__ARM_EABI__"]
    database.write_text(json.dumps([dict(c.to_dict(), arguments=c.arguments[:1] + target
                                         + c.arguments[1:]) for c in commands], indent=1),
                        "utf-8")
    build = work / "cppcheck-build"
    build.mkdir(exist_ok=True)
    output = work / "cppcheck.xml"
    command = [cppcheck, f"--project={database}", f"--enable={CPPCHECK_ENABLE}",
               "--inline-suppr", "--xml", "--xml-version=2", f"--output-file={output}",
               f"--cppcheck-build-dir={build}", f"-j{max(1, jobs)}", "--quiet",
               "--platform=arm32-wchar_t4", "--error-exitcode=0",
               *(f"--suppress={s}" for s in CPPCHECK_QUIET)]
    if suppressions:
        command.append(f"--suppressions-list={suppressions}")
    if misra:
        if misra_rules:
            addon = work / "misra.json"
            addon.write_text(json.dumps({"script": "misra.py",
                                         "args": [f"--rule-texts={misra_rules}"]}), "utf-8")
            command.append(f"--addon={addon}")
        else:
            command.append("--addon=misra")
    command += extra
    result = subprocess.run(command, capture_output=True, text=True, errors="replace")
    trouble = [line for line in (result.stderr or "").splitlines() if line.strip()]
    if result.returncode != 0:
        trouble.append(f"cppcheck exited with code {result.returncode}")
    return output, trouble


def cppcheck_findings(xml_file: Path) -> list[Finding]:
    found = []
    if not xml_file.is_file():
        return found
    root = ET.parse(xml_file).getroot()
    for error in root.iter("error"):
        rule = error.get("id", "unknown")
        if rule in CPPCHECK_QUIET:
            continue
        locations = error.findall("location")
        # cppcheck lists the place it reports first, then the steps that lead to it.
        where = locations[0] if locations else None
        tool = "misra" if rule.startswith("misra-") else "cppcheck"
        message = error.get("msg", "")
        if tool == "misra" and "rule-texts" in message:
            message = f"MISRA C:2012 rule {rule.split('-')[-1]}"
        found.append(Finding(tool, rule, error.get("severity", "warning"), message,
                             str(Path(where.get("file")).resolve()) if where is not None
                             and where.get("file") else None,
                             int(where.get("line")) if where is not None
                             and where.get("line") else None,
                             int(where.get("column")) if where is not None
                             and where.get("column") else None))
    return found


# --- clang-tidy -----------------------------------------------------------

CLANG_TIDY_CHECKS = ",".join([
    "-*", "bugprone-*", "-bugprone-easily-swappable-parameters", "-bugprone-reserved-identifier",
    "-bugprone-assignment-in-if-condition", "cert-*", "-cert-dcl37-c", "-cert-dcl51-cpp",
    "clang-analyzer-*", "-clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling",
    "misc-*", "-misc-unused-parameters", "-misc-include-cleaner", "performance-*",
    "portability-*", "readability-misleading-indentation",
    "readability-function-cognitive-complexity"])
COMPLEXITY_CHECK = "readability-function-cognitive-complexity"


def gcc_include_dirs(gcc: str, flags: list[str], env: dict) -> list[str]:
    """The system include folders GCC searches for these flags (newlib's among them)."""
    keep = [f for f in flags if f.startswith(("-mcpu", "-mfpu", "-mfloat-abi", "-mthumb",
                                              "-march", "--specs", "-specs"))]
    result = subprocess.run([gcc, *keep, "-x", "c", "-E", "-v", "-o", os.devnull, os.devnull],
                            capture_output=True, text=True, env=env)
    dirs, inside = [], False
    for line in result.stderr.splitlines():
        if line.startswith("#include <...> search starts here:"):
            inside = True
        elif line.startswith("End of search list."):
            break
        elif inside:
            dirs.append(str(Path(line.strip()).resolve()))
    return dirs


def clang_arguments(command: CompileCommand, include_dirs: list[str]) -> list[str]:
    out, skip = ["clang", "--target=arm-none-eabi"], False
    for word in command.arguments[1:]:
        if skip:
            skip = False
            continue
        if word in _CLANG_DROP_WITH_VALUE:
            skip = True
            continue
        if (word in _CLANG_DROP or word.startswith(_CLANG_DROP_PREFIX)
                or word.startswith(("-MF", "-MT")) and len(word) > 3):
            continue
        out.append(word)
    out += ["-Wno-unknown-warning-option", "-Wno-unused-command-line-argument",
            "-Wno-ignored-optimization-argument"]
    out += [x for d in include_dirs for x in ("-idirafter", d)]
    return out


def find_clang_tidy_config(start: Path) -> Path | None:
    for folder in [start, *start.parents]:
        for name in (".clang-tidy", "_clang-tidy"):
            if (folder / name).is_file():
                return folder / name
    return None


_TIDY = re.compile(r"^(?P<file>[^:\s][^:]*):(?P<line>\d+):(?P<col>\d+): "
                   r"(?P<sev>warning|error): (?P<msg>.*) \[(?P<rule>[^\]]+)\]$")


def clang_tidy_findings(text: str, build_dir: Path) -> list[Finding]:
    """Findings from clang-tidy's output. Its paths are as the compile
    commands wrote them, usually relative to the build folder."""
    found = []
    for line in text.splitlines():
        match = _TIDY.match(line.strip())
        if not match:
            continue
        rules = match["rule"].split(",")
        rule = rules[0]
        tool = "complexity" if rule == COMPLEXITY_CHECK else "clang-tidy"
        found.append(Finding(tool, rule, match["sev"], match["msg"],
                             str((build_dir / match["file"]).resolve()), int(match["line"]),
                             int(match["col"])))
    return found


def run_clang_tidy(clang_tidy: str, commands: list[CompileCommand], include_dirs: list[str],
                   work: Path, jobs: int, config: Path | None, complexity: int,
                   extra: list[str]) -> tuple[str, list[str]]:
    """Run clang-tidy on each translation unit, in parallel. Returns its
    combined output and any trouble it had."""
    folder = work / "clang"
    folder.mkdir(parents=True, exist_ok=True)
    database = [dict(c.to_dict(), arguments=clang_arguments(c, include_dirs)) for c in commands]
    for entry in database:
        entry.pop("output", None)
    (folder / "compile_commands.json").write_text(json.dumps(database, indent=1), "utf-8")
    if config is None:
        options = ("{Checks: '" + CLANG_TIDY_CHECKS + "', CheckOptions: {"
                   f"{COMPLEXITY_CHECK}.Threshold: {complexity}" + "}}")
        settings = [f"--config={options}"]
    else:  # their .clang-tidy decides; complexity is added to its checks
        settings = [f"--checks={COMPLEXITY_CHECK}"]

    def one(command: CompileCommand) -> tuple[str, str | None]:
        try:
            result = subprocess.run([clang_tidy, "-p", str(folder), "--quiet",
                                     "--header-filter=.*", *settings, *extra,
                                     str(command.file)],
                                    capture_output=True, text=True, errors="replace",
                                    timeout=900)
        except subprocess.TimeoutExpired:
            return "", f"{command.file.name}: clang-tidy took over 15 minutes and was stopped"
        trouble = None
        if result.returncode not in (0, 1) or "error:" in result.stderr \
                and "Error while processing" in result.stderr:
            trouble = f"{command.file.name}: " + (result.stderr.strip().splitlines()
                                                  or [f"exit code {result.returncode}"])[-1]
        return result.stdout, trouble

    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        results = list(pool.map(one, commands))
    text = "".join(out for out, _ in results)
    (work / "clang-tidy.txt").write_text(text, "utf-8")
    return text, [t for _, t in results if t]


def baseline_key(finding: Finding, root: Path) -> str:
    """What identifies a finding across runs: tool, rule, file and message,
    without line numbers or other numbers that move with unrelated edits."""
    file = ""
    if finding.file:
        path = Path(finding.file)
        file = path.relative_to(root).as_posix() if path.is_relative_to(root) else path.name
    message = re.sub(r"\d+", "#", finding.message)
    return "|".join((finding.tool, finding.rule, file, message))


def fingerprint(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:32]
