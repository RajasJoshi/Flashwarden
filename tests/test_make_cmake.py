# SPDX-License-Identifier: Apache-2.0
"""Make and CMake projects (0.4.0): compile_commands.json, dependency files and
the linker map. The first tests use made-up build files and need no compiler;
the end-to-end ones build examples/make-cmake-f3-demo with arm-none-eabi-gcc."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from flashwarden import api, check, compiledb, quality
from flashwarden.cli import main

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "make-cmake-f3-demo"

needs_make = pytest.mark.skipif(
    not (shutil.which("arm-none-eabi-gcc") and shutil.which("make")),
    reason="needs arm-none-eabi-gcc and make")
needs_cmake = pytest.mark.skipif(
    not (shutil.which("arm-none-eabi-gcc") and shutil.which("cmake")),
    reason="needs arm-none-eabi-gcc and cmake")
needs_ninja = pytest.mark.skipif(
    not (shutil.which("arm-none-eabi-gcc") and shutil.which("cmake") and shutil.which("ninja")),
    reason="needs arm-none-eabi-gcc, cmake and ninja")
QUICK = ["--skip", "cppcheck", "--skip", "clang-tidy"]


@pytest.fixture(autouse=True)
def no_user_config(tmp_path_factory, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path_factory.mktemp("config")))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)


@pytest.fixture
def demo(tmp_path) -> Path:
    project = tmp_path / "f3-demo"
    shutil.copytree(DEMO, project, ignore=shutil.ignore_patterns("build", "cmake-build",
                                                                 "compile_commands.json"))
    return project


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def packages(out: Path) -> dict[str, dict]:
    graph = json.loads((out / "firmware.spdx.json").read_text())["@graph"]
    return {e["name"]: e for e in graph if e["type"] == "software_Package"}


def scan_json(out: Path) -> dict:
    return json.loads((out / "scan.json").read_text())


def linked(out: Path) -> dict[str, int | None]:
    return {c["name"]: c["linked_bytes"] for c in scan_json(out)["components"]}


# --- reading compile commands ----------------------------------------------

def test_compile_command_words():
    entry = {"command": 'ccache arm-none-eabi-gcc -c -DA=1 -D B -MF"o/x.d" -o o/x.o src/x.c'}
    words = compiledb.arguments(entry)
    assert compiledb.compiles(words)
    assert compiledb.option_value(words, "-o") == "o/x.o"
    assert compiledb.option_value(words, "-MF") == "o/x.d"
    assert compiledb.source_word(words) == "src/x.c"
    assert compiledb.common_defines([words, ["gcc", "-DA=1", "-c", "y.c"]]) == ["A=1"]
    assert not compiledb.compiles(["gcc", "-E", "-c", "x.c"])
    assert not compiledb.compiles(["gcc", "-MM", "x.c"])
    assert compiledb.arguments({"arguments": ["gcc", "-c", "x.c"]}) == ["gcc", "-c", "x.c"]


def test_dry_run_follows_recursive_make_folders(tmp_path):
    text = (f"make: Entering directory '{tmp_path}'\n"
            "arm-none-eabi-gcc -c -Iinc -o build/main.o src/main.c\n"
            f"make[1]: Entering directory '{tmp_path / 'lib'}'\n"
            "ccache arm-none-eabi-gcc -c -o util.o util.c\n"
            f"make[1]: Leaving directory '{tmp_path / 'lib'}'\n"
            "arm-none-eabi-gcc -c -o build/led.o src/led.c\n"
            f"make: Leaving directory '{tmp_path}'\n")
    commands = {c.file: c for c in quality.parse_dry_run(text, tmp_path)}
    assert set(commands) == {tmp_path / "src/main.c", tmp_path / "lib/util.c",
                             tmp_path / "src/led.c"}
    assert commands[tmp_path / "lib/util.c"].directory == tmp_path / "lib"
    assert commands[tmp_path / "src/led.c"].directory == tmp_path


def test_load_compile_commands_leaves_out_what_compiles_nothing(tmp_path):
    path = write(tmp_path / "compile_commands.json", json.dumps([
        {"directory": str(tmp_path), "file": "a.c", "arguments": ["gcc", "-c", "a.c"]},
        {"directory": str(tmp_path), "file": "b.c", "command": "gcc -E b.c"},
        {"directory": str(tmp_path), "file": "c.c", "command": "ccache gcc -c -o o/c.o c.c"}]))
    commands = quality.load_compile_commands(path)
    assert [c.file.name for c in commands] == ["a.c", "c.c"]
    assert commands[1].arguments[0] == "gcc" and commands[1].output == "o/c.o"


# --- a made-up Make build: no compiler needed -------------------------------

MAP = """Linker script and memory map

.text           0x08000000      0x200
 .text.main     0x08000000       0x40 {build}/main.o
 .text.put      0x08000040       0x30 {build}/libring.a(ring.o)
 .text.memcpy   0x08000070       0x10 /tc/arm-none-eabi/lib/libc_nano.a(memcpy.o)
 .text.blob     0x08000080       0x20 {root}/vendor/libblob.a(blob.o)
"""


def made_up_make_project(root: Path, with_map: bool = True) -> Path:
    build = root / "build"
    write(root / "Makefile", "all:\n")
    write(root / "src/main.c", '#include "ring.h"\nint main(void) { return put(); }\n')
    write(root / "src/unused.c", "int unused(void) { return 0; }\n")
    write(root / "third_party/ring/ring.h", "int put(void);\n")
    write(root / "third_party/ring/ring.c",
          '/* SPDX-License-Identifier: MIT */\n#include "ring.h"\nint put(void) { return 0; }\n')
    write(root / "flashwarden.yaml", "supplier: Acme\nvendored:\n  - path: third_party/ring\n"
                                     "    name: ring\n    version: 2.0.0\n    license: MIT\n")
    for obj, source, headers in (("main", "src/main.c", ["third_party/ring/ring.h"]),
                                 ("unused", "src/unused.c", []),
                                 ("ring", "third_party/ring/ring.c",
                                  ["third_party/ring/ring.h"])):
        write(build / f"{obj}.o", "object")
        write(build / f"{obj}.d", f"build/{obj}.o: {source} " + " ".join(headers) + "\n")
    write(root / "compile_commands.json", json.dumps([
        {"directory": str(root), "file": str(root / s),
         "arguments": ["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-DSTM32F303xE", "-c",
                       "-o", f"build/{o}.o", s]}
        for o, s in (("main", "src/main.c"), ("unused", "src/unused.c"),
                     ("ring", "third_party/ring/ring.c"))]))
    if with_map:
        write(build / "fw.map", MAP.format(build=build, root=root))
    (build / "fw.elf").write_bytes(b"\x7fELF" + b"\0" * 60)
    return root


def test_make_scan_from_made_up_build_files(tmp_path):
    root = made_up_make_project(tmp_path / "fw")
    out = tmp_path / "out"
    assert main(["scan", "--make", str(root), "-o", str(out), "--no-defaults"]) == 0
    found = linked(out)
    assert found["fw application"] == 0x40          # unused.c is not in the image
    assert found["ring"] == 0x30                     # a member of the project's own library
    rows = {r["file"]: r for r in json.loads((out / "evidence.json").read_text())}
    assert rows["src/unused.c"]["linked"] is False
    assert rows["ring.h"]["component"] == "ring"     # headers come from the .d files
    blob = next(c for c in scan_json(out)["components"] if c["name"] == "libblob.a")
    assert blob["category"] == "prebuilt" and blob["linked_bytes"] == 0x20
    assert found["newlib libc_nano (nano)"] == 0x10
    graph = json.loads((out / "firmware.spdx.json").read_text())["@graph"]
    build = next(e for e in graph if e["type"] == "build_Build")
    assert build["build_buildType"].endswith("/build/make")
    params = {p["key"]: p["value"] for p in build["build_parameter"]}
    assert params["cpu"] == "cortex-m4" and params["build_system"] == "Make"


def test_missing_map_is_incomplete_and_named(tmp_path):
    root = made_up_make_project(tmp_path / "fw", with_map=False)
    out = tmp_path / "out"
    assert main(["scan", "--make", str(root), "-o", str(out), "--no-defaults"]) == 2
    assert any("linker map not found" in x for x in scan_json(out)["incomplete"])


def test_the_map_naming_the_build_objects_is_chosen(tmp_path):
    root = made_up_make_project(tmp_path / "fw")
    write(root / "other/old.map", "Linker script and memory map\n\n.text 0x0 0x10\n"
                                  " .text.x 0x0 0x10 /elsewhere/x.o\n")
    out = tmp_path / "out"
    assert main(["scan", "--make", str(root), "-o", str(out), "--no-defaults"]) == 0
    assert linked(out)["fw application"] == 0x40


def test_make_and_cmake_errors(tmp_path, capsys):
    root = made_up_make_project(tmp_path / "fw")
    (root / "compile_commands.json").unlink()
    assert main(["scan", "--make", str(root), "-o", str(tmp_path / "a")]) == 1
    assert "bear" in capsys.readouterr().err
    assert main(["scan", "--cmake", str(root), "-o", str(tmp_path / "b")]) == 1
    assert "CMakeCache.txt" in capsys.readouterr().err
    assert main(["scan", "--zephyr", str(root), "--map", "x.map",
                 "-o", str(tmp_path / "c")]) == 1
    assert "only with --make or --cmake" in capsys.readouterr().err
    assert main(["check", "--cubeide", str(root), "--target", "all",
                 "-o", str(tmp_path / "d")]) == 1
    assert "only with --make or --cmake" in capsys.readouterr().err


def test_compile_commands_from_another_place(tmp_path):
    root = made_up_make_project(tmp_path / "fw")
    moved = tmp_path / "elsewhere" / "cc.json"
    moved.parent.mkdir()
    (root / "compile_commands.json").rename(moved)
    out = tmp_path / "out"
    assert main(["scan", "--make", str(root), "--compile-commands", str(moved),
                 "--map", str(root / "build/fw.map"), "--elf", str(root / "build/fw.elf"),
                 "-o", str(out), "--no-defaults"]) == 0
    result = api.scan(make=root, compile_commands=moved, output=tmp_path / "api",
                      no_defaults=True)
    assert result["code"] == 0


# --- real builds of the demo ------------------------------------------------

@needs_make
def test_check_make_demo_builds_scans_and_checks(demo, tmp_path):
    result = check.check(demo, tmp_path / "out", kind="make", echo=False, github=False,
                         skip=["cppcheck", "clang-tidy"])
    assert result.exit_code == check.EXIT_PASSED, result.failures
    steps = {s.name: s.status for s in result.steps}
    assert steps["build"] == steps["sbom"] == "passed"
    sbom = tmp_path / "out" / "sbom"
    found = linked(sbom)
    assert found["f3-demo application"] and found["ringbuf"]   # ringbuf from libringbuf.a
    assert scan_json(sbom)["incomplete"] == []
    assert any(r["function"] == "main" for r in result.stack)
    commands = json.loads((tmp_path / "out" / "compile_commands.json").read_text())
    assert {Path(c["file"]).name for c in commands} >= {"main.c", "led.c", "ringbuf.c"}
    # The compile commands the check wrote are what `scan --make` takes.
    out = tmp_path / "scan"
    assert main(["scan", "--make", str(demo), "--compile-commands",
                 str(tmp_path / "out" / "compile_commands.json"), "-o", str(out)]) == 0
    assert packages(out)["ringbuf"]["software_packageVersion"] == "1.2.0"


@needs_make
def test_check_make_reports_compiler_warnings_in_your_files(demo, tmp_path):
    with (demo / "Core/Src/led.c").open("a") as handle:
        handle.write("\nint led_unused(void)\n{\n    int x;\n    return 0;\n}\n")
    (demo / "flashwarden-check.yaml").write_text("fail_on:\n  compiler_warnings: 0\n")
    result = check.check(demo, tmp_path / "out", kind="make", echo=False, github=False,
                         skip=["cppcheck", "clang-tidy"])
    assert result.exit_code == check.EXIT_FAILED
    warning = next(f for f in result.findings if f.tool == "gcc")
    assert warning.file == str((demo / "Core/Src/led.c").resolve())


@needs_cmake
def test_check_cmake_configures_builds_and_checks(demo, tmp_path, capsys):
    build = demo / "cmake-build"
    code = main(["check", "--cmake", str(build), "--source", str(demo), "-o",
                 str(tmp_path / "out"), "-q", *QUICK])
    assert code == 0, capsys.readouterr()
    report = json.loads((tmp_path / "out" / "report.json").read_text())
    steps = {s["name"]: s["status"] for s in report["steps"]}
    assert steps["configure"] == steps["build"] == "passed"
    assert report["project"] == str(demo.resolve())  # the source folder, not the build folder
    found = linked(tmp_path / "out" / "sbom")
    assert found["f3-demo application"] and found["ringbuf"]
    # A configured folder needs no --source, and --no-build scans what is there.
    assert main(["check", "--cmake", str(build), "--no-build", "-o", str(tmp_path / "again"),
                 "-q", *QUICK]) == 0


@needs_ninja
def test_scan_cmake_ninja_build_reads_headers_from_ninja_deps(demo, tmp_path):
    build = tmp_path / "ninja-build"
    subprocess.run(["cmake", "-G", "Ninja", "-S", str(demo), "-B", str(build),
                    f"-DCMAKE_TOOLCHAIN_FILE={demo / 'cmake/gcc-arm-none-eabi.cmake'}"],
                   check=True, capture_output=True)
    subprocess.run(["cmake", "--build", str(build)], check=True, capture_output=True)
    out = tmp_path / "out"
    assert main(["scan", "--cmake", str(build), "-o", str(out)]) == 0
    rows = {r["file"]: r for r in json.loads((out / "evidence.json").read_text())}
    assert "Core/Inc/main.h" in rows and "ringbuf.h" in rows
    graph = json.loads((out / "firmware.spdx.json").read_text())["@graph"]
    params = {p["key"]: p["value"] for e in graph if e["type"] == "build_Build"
              for p in e["build_parameter"]}
    assert params["generator"] == "Ninja"
    assert params["ProjectManager.FirmwarePackage"] == "STM32Cube FW_F3 V1.12.0"


@needs_cmake
def test_unconfigured_cmake_folder_without_source_is_an_error(tmp_path, capsys):
    assert main(["check", "--cmake", str(tmp_path / "nothing"), "-o", str(tmp_path / "o")]) == 1
    assert "--source" in capsys.readouterr().err
