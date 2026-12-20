# SPDX-License-Identifier: Apache-2.0
"""Tests for `flashwarden check`, its parsers and the Python API."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from flashwarden import api, check, quality
from flashwarden.cli import main

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "cubeide-f3-demo"
OLD_WORKSPACE = "/home/dev/STM32CubeIDE/workspace_2.0.0/f3-demo"

needs_git = pytest.mark.skipif(not shutil.which("git"), reason="needs git")
needs_build = pytest.mark.skipif(
    not (shutil.which("arm-none-eabi-gcc") and shutil.which("make")),
    reason="needs arm-none-eabi-gcc and make")


@pytest.fixture(autouse=True)
def no_user_config(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path_factory.mktemp("config")))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)


@pytest.fixture
def demo(tmp_path) -> Path:
    project = tmp_path / "f3-demo"
    shutil.copytree(DEMO, project)
    return project


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                           *args], cwd=cwd, check=True, capture_output=True,
                          text=True).stdout.strip()


# --- policy ---------------------------------------------------------------

def test_default_policy_and_example_file_agree():
    example = check.load_policy(ROOT / "flashwarden-check.example.yaml")
    default = check.load_policy(None)
    for policy in (example, default):
        policy["config"] = None
        policy.pop("_base", None)
    assert example == default


def test_policy_rejects_unknown_keys(tmp_path):
    path = tmp_path / "flashwarden-check.yaml"
    path.write_text("fail_on:\n  warnings: 3\n")
    with pytest.raises(ValueError, match="unknown setting 'warnings'"):
        check.load_policy(path)


def test_licence_parts_keep_exceptions_together():
    parts = check.licence_parts("(MIT OR Apache-2.0) AND GPL-3.0-or-later WITH GCC-exception-3.1")
    assert parts == ["MIT", "Apache-2.0", "GPL-3.0-or-later WITH GCC-exception-3.1"]
    assert not check._matches(parts[2], ["GPL-*"])
    assert check._matches(parts[2], ["GPL-* WITH *"])
    assert check._matches("LGPL-3.0-only", ["LGPL-*"])


# --- parsers --------------------------------------------------------------

def test_compiler_findings_resolve_against_the_build_folder(tmp_path):
    build = tmp_path / "Release"
    log = ("../Core/Src/led.c:22:9: warning: unused variable 'x' [-Wunused-variable]\n"
           "../Core/Src/main.c:3:1: error: expected ';' before '}' token\n"
           "make: *** [Core/Src/subdir.mk:19: Core/Src/main.o] Error 1\n")
    found = quality.compiler_findings(log, build)
    assert [(f.rule, f.severity, f.line) for f in found] == [
        ("-Wunused-variable", "warning", 22), ("error", "error", 3)]
    assert found[0].file == str((tmp_path / "Core/Src/led.c").resolve())


def test_clang_tidy_paths_are_relative_to_the_build_folder(tmp_path):
    text = ("../Core/Src/main.c:24:5: warning: function 'busy' has cognitive complexity of 15 "
            "(threshold 5) [readability-function-cognitive-complexity]\n"
            "../Core/Src/main.c:27:5: note: +1, including nesting penalty of 0\n"
            "/abs/x.c:1:2: warning: narrowing [bugprone-narrowing-conversions,"
            "cppcoreguidelines-narrowing-conversions]\n")
    found = quality.clang_tidy_findings(text, tmp_path / "Release")
    assert [(f.tool, f.rule) for f in found] == [
        ("complexity", "readability-function-cognitive-complexity"),
        ("clang-tidy", "bugprone-narrowing-conversions")]
    assert found[0].file == str((tmp_path / "Core/Src/main.c").resolve())
    assert found[1].file == "/abs/x.c"


def test_cppcheck_xml(tmp_path):
    xml = tmp_path / "c.xml"
    xml.write_text("""<?xml version="1.0"?><results version="2"><errors>
<error id="arrayIndexOutOfBounds" severity="error" msg="Array 'a[4]' accessed at index 4.">
  <location file="/p/a.c" line="25" column="8"/><location file="/p/a.c" line="20" column="1"/>
</error>
<error id="misra-c2012-8.4" severity="style"
  msg="misra violation (use --rule-texts=&lt;file&gt; to get proper output)">
  <location file="/p/a.c" line="19" column="5"/></error>
<error id="missingIncludeSystem" severity="information" msg="x"/>
</errors></results>""")
    found = quality.cppcheck_findings(xml)
    assert [(f.tool, f.rule, f.line) for f in found] == [
        ("cppcheck", "arrayIndexOutOfBounds", 25), ("misra", "misra-c2012-8.4", 19)]
    assert found[1].message == "MISRA C:2012 rule 8.4"


def test_stack_usage_files(tmp_path):
    su = tmp_path / "Release" / "Core" / "Src" / "main.su"
    su.parent.mkdir(parents=True)
    su.write_text("../Core/Src/main.c:9:5:main\t24\tstatic\n"
                  "../Core/Src/main.c:30:6:work\t64\tdynamic,bounded\n")
    rows = quality.stack_usage(tmp_path / "Release")
    assert {(r["function"], r["bytes"], r["kind"]) for r in rows} == {
        ("main", 24, "static"), ("work", 64, "dynamic,bounded")}


def test_baseline_key_ignores_numbers_and_lines(tmp_path):
    a = quality.Finding("cppcheck", "arrayIndexOutOfBounds", "error",
                        "Array 'arr[4]' accessed at index 4", str(tmp_path / "src/a.c"), 25)
    b = quality.Finding("cppcheck", "arrayIndexOutOfBounds", "error",
                        "Array 'arr[8]' accessed at index 8", str(tmp_path / "src/a.c"), 90)
    assert quality.baseline_key(a, tmp_path) == quality.baseline_key(b, tmp_path)
    assert "src/a.c" in quality.baseline_key(a, tmp_path)


def test_path_map_is_guessed_applied_and_put_back(demo):
    build = demo / "Release"
    before = (build / "makefile").read_bytes()
    missing = quality.missing_build_inputs(build)
    assert missing == [f"{OLD_WORKSPACE}/STM32F303RETX_FLASH.ld"]
    pairs = quality.guess_path_map(missing, demo)
    assert pairs == [(OLD_WORKSPACE, str(demo))]
    originals = {}
    assert quality.rewrite_paths(build, pairs, originals) == 1
    assert quality.missing_build_inputs(build) == []
    quality.restore_files(originals)
    assert (build / "makefile").read_bytes() == before


def test_dry_run_gives_compile_commands(tmp_path):
    text = ('arm-none-eabi-gcc "../Core/Src/main.c" -mcpu=cortex-m4 -std=gnu11 -c '
            '-I../Core/Inc -Os -MMD -MP -MF"Core/Src/main.d" -MT"Core/Src/main.o" '
            '-o "Core/Src/main.o"\n'
            'arm-none-eabi-gcc -o "f3.elf" @"objects.list" -T"/x.ld"\n')
    commands = quality.parse_dry_run(text, tmp_path / "Release")
    assert len(commands) == 1
    assert commands[0].file == (tmp_path / "Core/Src/main.c").resolve()
    assert "-I../Core/Inc" in commands[0].arguments


# --- end to end -----------------------------------------------------------

@needs_build
def test_demo_passes_and_leaves_the_checkout_clean(demo, tmp_path):
    before = {p: p.read_bytes() for p in (demo / "Release").rglob("*") if p.is_file()}
    result = check.check(demo, tmp_path / "out", echo=False, github=False)
    assert result.exit_code == check.EXIT_PASSED, result.failures
    for path, data in before.items():
        assert path.read_bytes() == data, path
    names = {s.name: s.status for s in result.steps}
    assert names["build"] == names["sbom"] == "passed"
    report = json.loads((tmp_path / "out" / "report.json").read_text())
    assert report["format"] == "flashwarden-check/1" and report["passed"]
    sarif = json.loads((tmp_path / "out" / "findings.sarif").read_text())
    assert sarif["version"] == "2.1.0"
    scan = json.loads((tmp_path / "out" / "sbom" / "scan.json").read_text())
    names = {c["name"] for c in scan["components"]}
    assert "ringbuf" in names
    if shutil.which("cppcheck"):
        assert result.step("cppcheck").status == "passed"
        assert result.step("cppcheck").detail.startswith("2 file(s)")  # ringbuf is not checked


@needs_build
@pytest.mark.skipif(not shutil.which("cppcheck"), reason="needs cppcheck")
def test_new_error_fails_and_a_baseline_accepts_it(demo, tmp_path):
    with (demo / "Core" / "Src" / "led.c").open("a") as handle:
        handle.write("\nint led_bad(int i)\n{\n    int a[4];\n    a[4] = i;\n"
                     "    return a[0];\n}\n")
    first = check.check(demo, tmp_path / "a", echo=False, github=False)
    assert first.exit_code == check.EXIT_FAILED
    assert any(f.startswith("cppcheck:") for f in first.failures)
    baseline = demo / "flashwarden-baseline.json"
    written = check.check(demo, tmp_path / "b", echo=False, github=False,
                          write_baseline=baseline)
    assert written.exit_code == check.EXIT_PASSED
    again = check.check(demo, tmp_path / "c", echo=False, github=False, baseline=baseline)
    assert again.exit_code == check.EXIT_PASSED
    assert again.step("cppcheck").known >= 1


@needs_build
def test_policy_limits_fail_the_check(demo, tmp_path):
    (demo / "flashwarden-check.yaml").write_text(
        "fail_on:\n  stack_bytes: 8\n  denied_licence: true\nlicences:\n  deny: [MIT]\n")
    result = check.check(demo, tmp_path / "out", echo=False, github=False,
                         skip=["cppcheck", "clang-tidy"])
    assert result.exit_code == check.EXIT_FAILED
    text = "\n".join(result.failures)
    assert "stack" in text and "MIT" in text


@needs_build
def test_command_line_exit_codes(demo, tmp_path, capsys):
    assert main(["check", "--cubeide", str(demo), "-o", str(tmp_path / "out"), "-q",
                 "--skip", "cppcheck", "--skip", "clang-tidy"]) == 0
    assert "Firmware check passed" in capsys.readouterr().out
    assert main(["check", "--cubeide", str(tmp_path), "-o", str(tmp_path / "x")]) == 1


@needs_build
@needs_git
def test_sha256_git_commit_goes_into_the_sbom_in_full(demo, tmp_path):
    try:
        git(demo, "init", "-q", "--object-format=sha256")
    except subprocess.CalledProcessError:
        pytest.skip("this git has no SHA-256 repositories")
    git(demo, "add", "-A")
    git(demo, "commit", "-qm", "demo")
    git(demo, "tag", "v1.4.0")
    commit = git(demo, "rev-parse", "HEAD")
    assert len(commit) == 64
    result = api.check(demo, tmp_path / "out", skip=["cppcheck", "clang-tidy"])
    assert result["exit_code"] == 0
    sbom = (tmp_path / "out" / "sbom" / "firmware.spdx.json").read_text()
    assert f"git commit: {commit}" in sbom
    scan = json.loads((tmp_path / "out" / "sbom" / "scan.json").read_text())
    app = next(c for c in scan["components"] if c["category"] == "first-party")
    assert app["version"] == "v1.4.0"
    assert app["commit"] == commit


@needs_build
def test_api_scan_returns_scan_json(demo, tmp_path):
    check.check(demo, tmp_path / "built", echo=False, github=False,
                skip=["cppcheck", "clang-tidy", "spdx"])
    result = api.scan(cubeide=demo, output=tmp_path / "scan", config="Release")
    assert result["code"] in (0, 2)
    assert result["results"][0]["format"] == "flashwarden-scan/1"
    assert any(c["name"] == "ringbuf" and c["version"] == "1.2.0"
               for c in result["results"][0]["components"])
