# SPDX-License-Identifier: Apache-2.0
"""Tests on a small made-up project. The end-to-end ones need arm-none-eabi-gcc."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from flashwarden import cubeide, gnu, identify
from flashwarden.cli import main

needs_git = pytest.mark.skipif(not shutil.which("git"), reason="needs git")
needs_gcc = pytest.mark.skipif(not shutil.which("arm-none-eabi-gcc"),
                               reason="arm-none-eabi-gcc not installed")


@pytest.fixture(autouse=True)
def no_user_config(tmp_path_factory, monkeypatch):
    """Tests never read the defaults or library list of whoever runs them."""
    home = tmp_path_factory.mktemp("config")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home))
    return home / "flashwarden"


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_depfile_windows_paths_spaces_and_phony_rules():
    text = ("Core/Src/main.o: ../Core/Src/main.c C:/ST/my\\ libs/a.h \\\n"
            " ../Core/Inc/main.h\n\n../Core/Inc/main.h:\n")
    assert gnu.parse_depfile(text) == ["../Core/Src/main.c", "C:/ST/my libs/a.h",
                                       "../Core/Inc/main.h"]


def test_map_counts_only_bytes_that_reach_the_image():
    text = """Discarded input sections
 .text.dead     0x00000000       0x10 ./gone.o

Linker script and memory map

.text           0x08000000      0x100
 .text.main     0x08000000       0x40 ./main.o
 .text.a_very_long_function_name
                0x08000040       0x20 ./main.o
 .text.memcpy   0x08000060       0x10 /tc/libc_nano.a(memcpy.o)
.debug_info     0x00000000      0x500
 .debug_info    0x00000000      0x500 ./debugonly.o
"""
    assert gnu.parse_map(text) == {"./main.o": 0x60, "/tc/libc_nano.a(memcpy.o)": 0x10}


@pytest.mark.parametrize("macro", ["xx", "XX"])
def test_hal_version_both_spellings(tmp_path, macro):
    root = tmp_path / "STM32H5xx_HAL_Driver"
    write(root / "Src" / "stm32h5xx_hal.c", "".join(
        f"#define __STM32H5{macro}_HAL_VERSION_{part} (0x0{n}U)\n"
        for part, n in (("MAIN", 1), ("SUB1", 5), ("SUB2", 0))))
    found = identify.find_component(root / "Src" / "stm32h5xx_hal.c")
    assert (found.key, found.version) == ("stm32h5-hal", "1.5.0")


def test_licence_from_identifier_and_gpl_header(tmp_path):
    assert identify.file_license(write(tmp_path / "a.c", "/* SPDX-License-Identifier: MIT */\n")) == "MIT"
    header = ("/* you can redistribute it under the terms of the GNU General Public\n"
              "* License ... either version 3 of the License, or later */\n")
    assert identify.file_license(write(tmp_path / "b.c", header)) == "GPL-3.0-or-later"
    assert identify.file_license(write(tmp_path / "c.c", "int x;\n")) is None


CPROJECT = """<?xml version="1.0"?><cproject><configuration name="Release" artifactName="${ProjName}">
<option superClass="x.option.target_mcu" value="STM32F303VCTx"/></configuration></cproject>"""


def compile_project(root: Path, sources: list[str], link: list[str] = ()) -> None:
    """Compile and link the way a managed build does: .d files, objects.list, map, ELF."""
    build = root / "Release"
    objects = []
    for source in sources:
        obj = source[:-2] + ".o"
        (build / obj).parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb", "-ffunction-sections",
                        "-I../Middlewares/FreeRTOS/Source/include",
                        "-I../Middlewares/Third_Party/acme", "-MMD", "-MP",
                        f"-MF{obj[:-2]}.d", f"-MT{obj}", "-c", f"../{source}", "-o", obj],
                       cwd=build, check=True)
        objects.append(obj)
    write(build / "objects.list", "".join(f'"./{o}"\n' for o in objects))
    write(build / "makefile", "")
    subprocess.run(["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb", "-nostdlib",
                    "-Wl,--gc-sections", "-Wl,-e,_start", "-Wl,-Map=demo.map",
                    "-o", "demo.elf", *objects, *link], cwd=build, check=True)


def make_project(root: Path, main_c: str = '#include "task.h"\nint helper(void);\n'
                 "int main(void) { return helper(); }\nvoid _start(void) { main(); }\n") -> Path:
    write(root / ".project", "<projectDescription><name>demo</name></projectDescription>")
    write(root / ".cproject", CPROJECT)
    write(root / "Core/Src/main.c", main_c)
    write(root / "Middlewares/FreeRTOS/Source/include/task.h",
          '#define tskKERNEL_VERSION_NUMBER "V10.3.1"\n')
    write(root / "Middlewares/FreeRTOS/Source/tasks.c",
          '#include "task.h"\nint helper(void) { return 0; }\nint unused(void) { return 1; }\n')
    return root


@pytest.fixture
def project(tmp_path):
    """A project laid out and built the way a managed build does it."""
    root = make_project(tmp_path / "demo")
    compile_project(root, ["Core/Src/main.c", "Middlewares/FreeRTOS/Source/tasks.c"])
    return root


def graph(out: Path) -> list[dict]:
    return json.loads((out / "firmware.spdx.json").read_text())["@graph"]


def packages(out: Path) -> dict[str, dict]:
    return {e["name"]: e for e in graph(out) if e["type"] == "software_Package"}


@needs_gcc
def test_scan_end_to_end(project, tmp_path):
    out = tmp_path / "out"
    assert main(["scan", "--cubeide", str(project), "-o", str(out), "--include-files"]) == 0
    found = packages(out)
    assert found["FreeRTOS-Kernel"]["software_packageVersion"] == "10.3.1"
    assert found["FreeRTOS-Kernel"]["externalIdentifier"][0]["identifier"].startswith(
        "cpe:2.3:o:amazon:freertos:10.3.1:")
    files = {e["name"] for e in graph(out) if e["type"] == "software_File"}
    assert {"Core/Src/main.c", "tasks.c", "include/task.h", "demo.elf"} <= files
    assert str(tmp_path) not in (out / "firmware.spdx.json").read_text()  # no local paths


@needs_gcc
def test_output_passes_the_official_bindings(project, tmp_path):
    pytest.importorskip("spdx_python_model")
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(project), "-o", str(out)])
    checker = Path(__file__).parent.parent / "tools" / "check_spdx.py"
    import runpy
    assert runpy.run_path(str(checker))["check"](str(out / "firmware.spdx.json")) == []


@needs_gcc
def test_settings_names_overrides_and_shared_form(project, tmp_path):
    write(project / "flashwarden.yaml", "supplier: Acme\nproduct: sensor-fw\n"
          "components:\n  - name: sensor-app\n    paths: [Core/]\n"
          "overrides:\n  - component: FreeRTOS-Kernel\n    version: 10.4.3\n")
    out = tmp_path / "out"
    assert main(["scan", "--cubeide", str(project), "-o", str(out)]) == 0
    found = packages(out)
    assert {"sensor-fw", "sensor-app", "FreeRTOS-Kernel"} <= set(found)
    assert ":10.4.3:" in found["FreeRTOS-Kernel"]["externalIdentifier"][0]["identifier"]
    assert "main.c" not in (out / "firmware.spdx.json").read_text()


@needs_gcc
def test_missing_evidence_never_looks_complete(project, tmp_path):
    (project / "Release/Core/Src/main.d").unlink()
    (project / "Release/demo.map").unlink()
    assert main(["scan", "--cubeide", str(project), "-o", str(tmp_path / "out")]) == 2


def test_unbuilt_project_is_an_error(tmp_path):
    write(tmp_path / ".cproject", CPROJECT)
    with pytest.raises(ValueError, match="build the project first"):
        cubeide.read_build(tmp_path, "Release")


def test_mcuboot_version_is_not_taken_from_release_notes(tmp_path):
    source = write(tmp_path / "mcuboot/boot/bootutil/src/loader.c", "")
    write(tmp_path / "mcuboot/docs/release-notes.md", "## Version 9.9.9\n")
    found = identify.find_component(source)
    assert found.version is None and "9.9.9" in found.evidence


@needs_gcc
def test_default_is_packages_only_with_the_fields_a_reader_needs(project, tmp_path):
    write(project / "flashwarden.yaml", "supplier: Acme\ncontact: sbom@acme.example\n"
          "images: [signed.bin]\n")
    write(project / "signed.bin", "signed image")
    out = tmp_path / "out"
    assert main(["scan", "--cubeide", str(project), "-o", str(out)]) == 0
    text = (out / "firmware.spdx.json").read_text()
    assert "main.c" not in text and "tasks.c" not in text
    assert "main.c" in (out / "evidence.json").read_text()
    elements = graph(out)
    ids = {e["spdxId"]: e.get("name") for e in elements if "spdxId" in e}
    depends = {(ids[e["from"]], ids[t]) for e in elements
               if e.get("relationshipType") == "dependsOn" for t in e["to"]}
    assert depends == {("demo application", "FreeRTOS-Kernel")}
    signed = next(e for e in elements if e.get("name") == "signed.bin")
    assert [h["algorithm"] for h in signed["verifiedUsing"]] == ["sha256", "sha512"]
    assert any(i.get("identifier") == "sbom@acme.example"
               for e in elements for i in e.get("externalIdentifier", []))


@needs_gcc
def test_missing_shipped_image_is_incomplete(project, tmp_path):
    assert main(["scan", "--cubeide", str(project), "-o", str(tmp_path / "out"),
                 "--image", str(tmp_path / "absent.bin")]) == 2


TOOLCHAIN = """set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_C_COMPILER arm-none-eabi-gcc)
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
"""

STAND_IN = """cmake_minimum_required(VERSION 3.20)
project(app C)
set(CMAKE_C_FLAGS "-mcpu=cortex-m4 -mthumb -ffunction-sections")
include_directories(${ZEPHYR_BASE}/include ${CMAKE_CURRENT_SOURCE_DIR}/../modules/hal/vendor)
add_library(zephyr STATIC ${ZEPHYR_BASE}/lib/printk.c ../modules/hal/vendor/driver.c)
set_target_properties(zephyr PROPERTIES ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/zephyr)
add_executable(zephyr_final src/main.c)
target_link_libraries(zephyr_final zephyr)
set_target_properties(zephyr_final PROPERTIES OUTPUT_NAME zephyr SUFFIX .elf
                      RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/zephyr)
target_link_options(zephyr_final PRIVATE -nostdlib -Wl,-e,main -Wl,--gc-sections
                    -Wl,-Map=${CMAKE_BINARY_DIR}/zephyr/zephyr.map)
"""


@pytest.mark.skipif(not (shutil.which("arm-none-eabi-gcc") and shutil.which("cmake")
                         and shutil.which("ninja")), reason="needs gcc, cmake and ninja")
def test_zephyr_layout_from_a_real_cmake_ninja_build(tmp_path):
    """A stand-in with Zephyr's file layout. It is not Zephyr."""
    top = tmp_path / "ws"
    base = top / "zephyr"
    write(base / "VERSION", "VERSION_MAJOR = 4\nVERSION_MINOR = 5\nPATCHLEVEL = 0\n"
                            "EXTRAVERSION =\n")
    write(base / "include/zephyr/kernel.h", "int printk(void);\n")
    write(base / "lib/printk.c", "#include <zephyr/kernel.h>\nint printk(void) { return 0; }\n")
    vendor = top / "modules/hal/vendor"
    write(vendor / "driver.h", "int drive(void);\n")
    write(vendor / "driver.c", '#include "driver.h"\nint drive(void) { return 0; }\n')
    write(vendor / "zephyr/module.yml",
          "security:\n  external-references:\n    - pkg:github/acme/vendor@v2.1.0\n")
    write(top / "app/src/main.c", '#include <zephyr/kernel.h>\n#include "driver.h"\n'
                                  "int main(void) { return printk() + drive(); }\n")
    write(top / "app/CMakeLists.txt", STAND_IN)
    write(top / "toolchain.cmake", TOOLCHAIN)
    build = top / "build"
    subprocess.run(["cmake", "-G", "Ninja", "-S", str(top / "app"), "-B", str(build),
                    f"-DCMAKE_TOOLCHAIN_FILE={top / 'toolchain.cmake'}", f"-DZEPHYR_BASE:PATH={base}",
                    "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"], check=True, capture_output=True)
    subprocess.run(["cmake", "--build", str(build)], check=True, capture_output=True)
    write(build / "zephyr_modules.txt", f'"vendor":"{vendor}":""\n')

    out = tmp_path / "out"
    assert main(["scan", "--zephyr", str(build), "-o", str(out)]) == 0
    found = packages(out)
    assert found["Zephyr"]["software_packageVersion"] == "4.5.0"
    assert found["vendor"]["software_packageVersion"] == "2.1.0"
    elements = graph(out)
    ids = {e["spdxId"]: e.get("name") for e in elements if "spdxId" in e}
    depends = {(ids[e["from"]], ids[t]) for e in elements
               if e.get("relationshipType") == "dependsOn" for t in e["to"]}
    assert {("app code", "Zephyr"), ("app code", "vendor")} <= depends
    rows = {r["file"]: r for r in json.loads((out / "evidence.json").read_text())}
    assert rows["lib/printk.c"]["linked"] and "include/zephyr/kernel.h" in rows


# --- 0.3.0: opaque components, evidence levels and --strict, build ID and variant,
# explicit vendored roots.

from flashwarden import scan  # noqa: E402


def notes(out: Path, name: str) -> list[str]:
    elements = graph(out)
    target = next(e["spdxId"] for e in elements if e.get("name") == name
                  and e["type"] == "software_Package")
    return [e["statement"] for e in elements
            if e["type"] == "Annotation" and e["subject"] == target]


def relations(out: Path, kind: str) -> set[tuple[str, str]]:
    elements = graph(out)
    ids = {e["spdxId"]: e.get("name") for e in elements if "spdxId" in e}
    return {(ids[e["from"]], ids[t]) for e in elements
            if e.get("relationshipType") == kind for t in e["to"]}


def assert_valid_spdx(out: Path) -> None:
    """The official SPDX 3.0.1 bindings accept the document, where installed."""
    try:
        import spdx_python_model  # noqa: F401
    except ImportError:
        return
    import runpy
    checker = Path(__file__).parent.parent / "tools" / "check_spdx.py"
    assert runpy.run_path(str(checker))["check"](str(out / "firmware.spdx.json")) == []


def licences(out: Path, kind: str) -> set[tuple[str, str]]:
    elements = graph(out)
    names = {e["spdxId"]: e.get("name") or e.get("simplelicensing_licenseExpression")
             for e in elements if "spdxId" in e}
    return {(names[e["from"]], names[t]) for e in elements
            if e.get("relationshipType") == kind for t in e["to"]}


def settings(tmp_path: Path, text: str) -> dict:
    return scan.load_config(write(tmp_path / "flashwarden.yaml", text))


SHA = "ab" * 32


def test_opaque_entries_are_checked_when_loaded(tmp_path):
    good = settings(tmp_path, f"opaque:\n  - name: BLE stack\n    version: '1.17.0'\n"
                              f"    sha256: {SHA.upper()}\n    shipped: separately\n"
                              "    support_end: 2028-12-31\n")
    assert good["opaque"][0]["sha256"] == SHA and good["opaque"][0]["support_end"] == "2028-12-31"
    for body, message in (
            ("    sha256: 'abc'\n    shipped: separately\n", "64 hexadecimal"),
            (f"    sha256: {SHA}\n", "'shipped' must be"),
            ("    shipped: separately\n", "sha256, or the file"),
            (f"    sha256: {SHA}\n    shipped: separately\n    version: 1.10\n", "quotes"),
            (f"    sha256: {SHA}\n    shipped: separately\n    support_end: soon\n", "YYYY-MM-DD"),
            (f"    sha256: {SHA}\n    shipped: separately\n    colour: red\n", "unknown keys"),
            ("    sha256: " + "1" * 64 + "\n    shipped: separately\n", "in quotes")):
        with pytest.raises(ValueError, match=message):
            settings(tmp_path, "opaque:\n  - name: blob\n" + body)


def test_vendored_entries_need_a_path_and_a_name(tmp_path):
    with pytest.raises(ValueError, match="'path' is required"):
        settings(tmp_path, "vendored:\n  - name: acme\n")
    with pytest.raises(ValueError, match="'name' is required"):
        settings(tmp_path, "vendored:\n  - path: lib/acme\n")


def test_evidence_levels():
    def level(**fields):
        return scan.Component("k", "n", fields.pop("category", "third-party"), **fields).evidence_level
    assert level(version="1.0") == "observed"
    assert level(version="1.0", version_from="settings") == "declared"
    assert level(version="1.0", identity_from="settings") == "declared"
    assert level() == "partial"
    assert level(version="1.0", identity_from="location") == "partial"
    assert level(category="unknown", version="1.0") == "none"


def test_explicit_root_names_the_tree_and_keeps_what_its_files_say(tmp_path):
    root = tmp_path / "FreeRTOS"
    write(root / "include/task.h", '#define tskKERNEL_VERSION_NUMBER "V10.3.1"\n')
    source = write(root / "tasks.c", "")
    declared = identify.Found("vendored-rtos", "our-rtos", root, supplier="Us",
                              identity_from="settings", explicit=True)
    found = identify.find_component(source, None, {root: declared})
    assert (found.name, found.version, found.version_from) == ("our-rtos", "10.3.1", "files")
    assert found.cpe.startswith("cpe:2.3:o:amazon:freertos:10.3.1:")
    pinned = identify.find_component(source, None, {root: identify.Found(
        "vendored-rtos", "our-rtos", root, "10.4.0", identity_from="settings", explicit=True)})
    assert pinned.version == "10.4.0" and ":10.4.0:" in pinned.cpe
    assert "10.3.1" in pinned.evidence and "@" not in (pinned.purl or "")


def test_explicit_root_does_not_hide_a_library_bundled_inside_it(tmp_path):
    bundle = tmp_path / "third_party" / "acme"
    write(bundle / "mbedtls/include/mbedtls/build_info.h", '#define MBEDTLS_VERSION_STRING "3.6.2"\n')
    inner = write(bundle / "mbedtls/library/aes.c", "")
    outer = write(bundle / "src/acme.c", "")
    explicit = {bundle: identify.Found("vendored-acme", "acme", bundle, identity_from="settings",
                                       explicit=True)}
    assert identify.find_component(inner, None, explicit).name == "Mbed TLS"
    assert identify.find_component(outer, None, explicit).name == "acme"
    assert identify.find_component(outer).identity_from == "location"  # the 0.2.0 guess


@needs_gcc
def test_gnu_build_id_is_read_from_the_elf(project):
    build = project / "Release"
    objects = [x.strip('"') for x in (build / "objects.list").read_text().split()]
    subprocess.run(["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb", "-nostdlib",
                    "-Wl,-e,_start", "-Wl,--build-id=0xdeadbeef01", "-o", "id.elf", *objects],
                   cwd=build, check=True)
    assert gnu.elf_build_id(build / "id.elf") == "deadbeef01"
    assert gnu.elf_build_id(write(build / "not.elf", "text")) is None




@needs_gcc
def test_strict_fails_on_unknown_versions_and_passes_once_declared(project, tmp_path):
    out = tmp_path / "out"
    assert main(["scan", "--cubeide", str(project), "-o", str(out)]) == 0
    assert main(["scan", "--cubeide", str(project), "-o", str(out), "--strict"]) == 3
    summary = (out / "summary.md").read_text()
    assert "## Strict check failed" in summary and "demo application: version unknown" in summary
    write(project / "flashwarden.yaml", "supplier: Acme\nversion: '1.2.0'\n")
    assert main(["scan", "--cubeide", str(project), "-o", str(out), "--strict"]) == 0
    assert "evidence level: observed; name from: files; version from: files" in notes(
        out, "FreeRTOS-Kernel")
    assert any(n.startswith("evidence level: declared") for n in notes(out, "demo application"))
    rows = json.loads((out / "evidence.json").read_text())
    assert {r["evidence"] for r in rows} == {"observed", "declared"}
    assert_valid_spdx(out)


@needs_gcc
def test_strict_fails_on_missing_evidence(project, tmp_path):
    write(project / "flashwarden.yaml", "version: '1.2.0'\n")
    (project / "Release/demo.map").unlink()
    assert main(["scan", "--cubeide", str(project), "-o", str(tmp_path / "out")]) == 2
    assert main(["scan", "--cubeide", str(project), "-o", str(tmp_path / "out"), "--strict"]) == 3


@needs_gcc
def test_opaque_component_flashed_separately(project, tmp_path):
    blob = write(project / "blobs/ble.bin", "radio stack")
    digest = scan.sha256(blob)
    write(project / "flashwarden.yaml", "supplier: Acme\nversion: '1.2.0'\nopaque:\n"
          "  - name: BLE stack\n    version: '1.17.0'\n    supplier: STMicroelectronics\n"
          f"    sha256: '{digest}'\n    file: blobs/ble.bin\n"
          "    source: https://example.com/stm32cubewb\n    license: LicenseRef-ST-SLA0044\n"
          "    support_end: 2028-12-31\n    shipped: separately\n"
          "  - name: Bootloader\n    version: '2.0.1'\n"
          f"    sha256: {SHA}\n    source: built by the boot team, release 2.0.1\n"
          "    shipped: separately\n")
    out = tmp_path / "out"
    assert main(["scan", "--cubeide", str(project), "-o", str(out), "--strict"]) == 0
    ble = packages(out)["BLE stack"]
    assert ble["software_packageVersion"] == "1.17.0"
    assert ble["verifiedUsing"][0]["hashValue"] == digest
    assert ble["software_downloadLocation"] == "https://example.com/stm32cubewb"
    assert ble["validUntilTime"] == "2028-12-31T23:59:59Z"
    assert ble["software_primaryPurpose"] == "firmware"
    boot = packages(out)["Bootloader"]
    assert boot["software_sourceInfo"] == "built by the boot team, release 2.0.1"
    assert boot["verifiedUsing"][0]["hashValue"] == SHA
    assert relations(out, "hasPrerequisite") == {("demo", "BLE stack"), ("demo", "Bootloader")}
    assert ("demo", "BLE stack") not in relations(out, "contains")
    assert ("BLE stack", "LicenseRef-ST-SLA0044") in licences(out, "hasDeclaredLicense")
    assert "SHA-256 in flashwarden.yaml matches the file" in notes(out, "BLE stack")
    assert any("end of support: 2028-12-31" in n for n in notes(out, "BLE stack"))
    assert str(project) not in (out / "firmware.spdx.json").read_text()
    assert_valid_spdx(out)


@needs_gcc
def test_opaque_hash_mismatch_is_missing_evidence(project, tmp_path):
    write(project / "blobs/ble.bin", "radio stack")
    write(project / "flashwarden.yaml", "version: '1.2.0'\nopaque:\n  - name: BLE stack\n"
          f"    version: '1.17.0'\n    sha256: {SHA}\n    file: blobs/ble.bin\n"
          "    shipped: separately\n")
    out = tmp_path / "out"
    assert main(["scan", "--cubeide", str(project), "-o", str(out)]) == 2
    assert "does not match the SHA-256" in (out / "summary.md").read_text()


@pytest.mark.skipif(not (shutil.which("arm-none-eabi-gcc") and shutil.which("arm-none-eabi-ar")),
                    reason="needs arm-none-eabi-gcc and arm-none-eabi-ar")
def test_opaque_declaration_describes_a_prebuilt_library_the_linker_used(tmp_path):
    root = make_project(tmp_path / "demo", '#include "task.h"\nint helper(void);\nint vend(void);\n'
                        "int main(void) { return helper() + vend(); }\n"
                        "void _start(void) { main(); }\n")
    build = root / "Release"
    write(tmp_path / "vend.c", "int vend(void) { return 3; }\n")
    build.mkdir(parents=True, exist_ok=True)
    subprocess.run(["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb", "-c",
                    str(tmp_path / "vend.c"), "-o", str(tmp_path / "vend.o")], check=True)
    subprocess.run(["arm-none-eabi-ar", "rcs", str(build / "libvendor.a"),
                    str(tmp_path / "vend.o")], check=True)
    compile_project(root, ["Core/Src/main.c", "Middlewares/FreeRTOS/Source/tasks.c"],
                    ["libvendor.a"])
    out = tmp_path / "out"
    write(root / "flashwarden.yaml", "version: '1.2.0'\n")
    assert main(["scan", "--cubeide", str(root), "-o", str(out), "--strict"]) == 3
    assert "libvendor.a" in packages(out)
    write(root / "flashwarden.yaml", "version: '1.2.0'\nopaque:\n  - name: Vendor DSP library\n"
          "    version: '4.1'\n    supplier: Vendor Inc\n    file: Release/libvendor.a\n"
          "    shipped: in-image\n")
    assert main(["scan", "--cubeide", str(root), "-o", str(out), "--strict"]) == 0
    found = packages(out)
    assert "libvendor.a" not in found
    assert found["Vendor DSP library"]["verifiedUsing"][0]["hashValue"] == scan.sha256(
        build / "libvendor.a")
    assert ("demo", "Vendor DSP library") in relations(out, "hasStaticLink")
    assert_valid_spdx(out)


@needs_gcc
def test_build_id_and_variant(project, tmp_path):
    out = tmp_path / "out"
    write(project / "flashwarden.yaml", "variant: eu-868\n")
    assert main(["scan", "--cubeide", str(project), "-o", str(out)]) == 0
    elements = graph(out)
    build = next(e for e in elements if e["type"] == "build_Build")
    elf = project / "Release/demo.elf"
    default = build["build_buildId"]
    assert default in (f"sha256:{scan.sha256(elf)}", f"gnu-build-id:{gnu.elf_build_id(elf)}")
    assert {"key": "variant", "value": "eu-868", "type": "DictionaryEntry"} in build["build_parameter"]
    assert next(e for e in elements if e["type"] == "SpdxDocument")["name"] == "SBOM for demo (eu-868)"
    assert main(["scan", "--cubeide", str(project), "-o", str(out), "--variant", "us-915",
                 "--build-id", "ci-1234"]) == 0
    elements = graph(out)
    build = next(e for e in elements if e["type"] == "build_Build")
    assert build["build_buildId"] == "ci-1234"
    assert {"key": "variant", "value": "us-915", "type": "DictionaryEntry"} in build["build_parameter"]
    # The build ID is tied to the image it made, and the image carries its hash.
    assert (None, "demo.elf") in relations(out, "hasOutput")  # from the build element
    elf_hash = next(e for e in elements if e.get("name") == "demo.elf")["verifiedUsing"][0]
    assert elf_hash["hashValue"] == scan.sha256(elf)
    assert any("build ID: ci-1234" in n and scan.sha256(elf) in n for n in notes(out, "demo"))
    summary = (out / "summary.md").read_text()
    assert "Build ID: ci-1234" in summary and "Variant: us-915" in summary
    assert_valid_spdx(out)


@needs_gcc
def test_vendored_root_in_settings_names_a_third_party_tree(tmp_path):
    root = make_project(tmp_path / "demo", '#include "task.h"\n#include "acme.h"\n'
                        "int helper(void);\nint main(void) { return helper() + acme(); }\n"
                        "void _start(void) { main(); }\n")
    write(root / "Middlewares/Third_Party/acme/acme.h", "int acme(void);\n")
    write(root / "Middlewares/Third_Party/acme/acme.c",
          '#include "acme.h"\nint acme(void) { return 2; }\n')
    compile_project(root, ["Core/Src/main.c", "Middlewares/FreeRTOS/Source/tasks.c",
                           "Middlewares/Third_Party/acme/acme.c"])
    out = tmp_path / "out"
    write(root / "flashwarden.yaml", "version: '1.2.0'\n")
    assert main(["scan", "--cubeide", str(root), "-o", str(out), "--strict"]) == 3
    assert "acme: named only from its folder" in (out / "summary.md").read_text()
    write(root / "flashwarden.yaml", "version: '1.2.0'\ncomponents:\n  - name: app\n"
          "    paths: [Core/, Middlewares/]\nvendored:\n"
          "  - path: Middlewares/Third_Party/acme\n    name: acme-crypto\n    version: '2.3.1'\n"
          "    supplier: Acme Crypto Ltd\n    license: BSD-3-Clause\n"
          "    purl: pkg:github/acme/crypto@v2.3.1\n"
          "  - path: Middlewares/Third_Party/missing\n    name: ghost\n")
    assert main(["scan", "--cubeide", str(root), "-o", str(out), "--strict"]) == 0
    found = packages(out)
    assert "acme" not in found
    assert found["acme-crypto"]["software_packageVersion"] == "2.3.1"
    assert found["acme-crypto"]["software_packageUrl"] == "pkg:github/acme/crypto@v2.3.1"
    assert ("acme-crypto", "BSD-3-Clause") in licences(out, "hasDeclaredLicense")
    # The deeper vendored root wins over the broader first-party path.
    assert ("demo", "acme-crypto") in relations(out, "contains")
    summary = (out / "summary.md").read_text()
    assert "vendored root for ghost not found" in summary
    assert main(["scan", "--cubeide", str(root), "-o", str(out), "--include-files"]) == 0
    assert_valid_spdx(out)


# --- 0.3.1: licences from linked files only, versions from the .ioc, no doubled name


GPL = ("/* This program is free software: you can redistribute it under the terms of the\n"
       " * GNU General Public License ... either version 3 of the License, or later */\n")


def evidence(out: Path) -> dict[str, dict]:
    return {r["file"]: r for r in json.loads((out / "evidence.json").read_text())}


def declared(out: Path, name: str) -> str:
    elements = graph(out)
    ids = {e["spdxId"]: e for e in elements if "spdxId" in e}
    package = next(e["spdxId"] for e in elements
                   if e["type"] == "software_Package" and e["name"] == name)
    rel = next(e for e in elements if e.get("relationshipType") == "hasDeclaredLicense"
               and e["from"] == package)
    return ids[rel["to"][0]]["simplelicensing_licenseExpression"]


def test_merge_linked():
    from flashwarden.scan import merge_linked
    assert merge_linked(False, True) is True and merge_linked(True, None) is True
    assert merge_linked(False, None) is None and merge_linked(None, False) is None
    assert merge_linked(False, False) is False


@needs_gcc
def test_licence_counts_only_files_in_the_image(tmp_path):
    root = make_project(tmp_path / "demo", main_c='#include "task.h"\n#include "../Inc/mit.h"\n'
                        "int helper(void);\nint main(void) { return helper() + MIT; }\n"
                        "void _start(void) { main(); }\n")
    write(root / "Core/Inc/mit.h", "/* SPDX-License-Identifier: MIT */\n#define MIT 1\n")
    write(root / "Core/Inc/pid.h", GPL + "int pid_step(int);\n")
    write(root / "Core/Src/pid.c", GPL + '#include "../Inc/pid.h"\n'
          "int pid_step(int e) { return e * 3; }\n")
    compile_project(root, ["Core/Src/main.c", "Core/Src/pid.c",
                           "Middlewares/FreeRTOS/Source/tasks.c"])
    out = tmp_path / "out"
    assert main(["scan", "--cubeide", str(root), "-o", str(out)]) == 0
    assert declared(out, "demo application") == "MIT"
    rows = evidence(out)
    assert rows["Core/Src/pid.c"]["linked"] is False
    assert rows["Core/Inc/pid.h"]["linked"] is False  # included only by pid.c
    assert rows["Core/Inc/mit.h"]["linked"] is True   # included by main.c, which is linked
    summary = (out / "summary.md").read_text()
    assert "GPL-3.0-or-later is only in files not linked into the image " \
           "(Core/Inc/pid.h, Core/Src/pid.c)" in summary
    assert "pid.c" not in (out / "firmware.spdx.json").read_text()  # names stay local


@needs_gcc
def test_licence_of_a_header_used_by_linked_code_still_counts(tmp_path):
    root = make_project(tmp_path / "demo", main_c='#include "task.h"\n#include "../Inc/pid.h"\n'
                        "int helper(void);\nint main(void) { return helper(); }\n"
                        "void _start(void) { main(); }\n")
    write(root / "Core/Inc/pid.h", GPL + "int pid_step(int);\n")
    write(root / "Core/Src/pid.c", GPL + '#include "../Inc/pid.h"\n'
          "int pid_step(int e) { return e * 3; }\n")
    compile_project(root, ["Core/Src/main.c", "Core/Src/pid.c",
                           "Middlewares/FreeRTOS/Source/tasks.c"])
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out)])
    assert declared(out, "demo application") == "GPL-3.0-or-later"
    assert "not linked into the image" not in (out / "summary.md").read_text()


def ll_project(root: Path, ioc: str | None, cmsis_macros: bool) -> Path:
    """A CubeIDE project with LL drivers only: no HAL version macro anywhere."""
    make_project(root, main_c='#include "task.h"\n'
                 '#include "../../Drivers/STM32F3xx_HAL_Driver/Inc/stm32f3xx_ll_gpio.h"\n'
                 '#include "../../Drivers/CMSIS/Device/ST/STM32F3xx/Include/stm32f3xx.h"\n'
                 "int helper(void);\nint main(void) { return helper() + ll_gpio(); }\n"
                 "void _start(void) { main(); }\n")
    hal = root / "Drivers/STM32F3xx_HAL_Driver"
    write(hal / "Inc/stm32f3xx_ll_gpio.h", "int ll_gpio(void);\n")
    write(hal / "Src/stm32f3xx_ll_gpio.c", '#include "../Inc/stm32f3xx_ll_gpio.h"\n'
          "int ll_gpio(void) { return 2; }\n")
    write(root / "Drivers/CMSIS/Device/ST/STM32F3xx/Include/stm32f3xx.h",
          "".join(f"#define __STM32F3_CMSIS_VERSION_{p} (0x0{n}U)\n"
                  for p, n in (("MAIN", 2), ("SUB1", 3), ("SUB2", 9)))
          if cmsis_macros else "/* no version here */\n")
    if ioc is not None:
        write(root / "demo.ioc", f"MxCube.Version=6.12.0\nProjectManager.FirmwarePackage={ioc}\n")
    compile_project(root, ["Core/Src/main.c", "Middlewares/FreeRTOS/Source/tasks.c",
                           "Drivers/STM32F3xx_HAL_Driver/Src/stm32f3xx_ll_gpio.c"])
    return root


@needs_gcc
def test_ll_only_project_takes_its_versions_from_the_ioc(tmp_path):
    root = ll_project(tmp_path / "demo", "STM32Cube FW_F3 V1.11.5", cmsis_macros=False)
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out)])
    found = packages(out)
    hal, device = found["STM32F3xx HAL/LL Driver"], found["CMSIS Device STM32F3xx"]
    assert hal["software_packageVersion"] == device["software_packageVersion"] == "1.11.5"
    assert hal["software_packageUrl"] == "pkg:github/STMicroelectronics/STM32CubeF3@v1.11.5"
    rows = evidence(out)
    row = rows["Src/stm32f3xx_ll_gpio.c"]
    # 0.3.4: a version from the package the .ioc names is "package", not "observed".
    assert row["version_from"] == "ioc" and row["evidence"] == "package"
    assert "STM32Cube FW_F3 V1.11.5" in row["version_detail"]
    text = (out / "firmware.spdx.json").read_text()
    assert "version from: ioc (ProjectManager.FirmwarePackage in the .ioc" in text
    assert "HAL/LL Driver: version unknown" not in (out / "summary.md").read_text()


@needs_gcc
def test_version_from_the_files_beats_the_ioc(tmp_path):
    root = ll_project(tmp_path / "demo", "STM32Cube FW_F3 V1.11.5", cmsis_macros=True)
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out)])
    device = packages(out)["CMSIS Device STM32F3xx"]
    assert device["software_packageVersion"] == "2.3.9"
    assert evidence(out)["Include/stm32f3xx.h"]["version_from"] == "files"


@needs_gcc
def test_no_ioc_leaves_the_ll_version_unknown(tmp_path):
    root = ll_project(tmp_path / "demo", None, cmsis_macros=False)
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out)])
    assert "software_packageVersion" not in packages(out)["STM32F3xx HAL/LL Driver"]
    assert "STM32F3xx HAL/LL Driver: version unknown" in (out / "summary.md").read_text()


def test_ioc_of_another_family_is_not_used():
    from types import SimpleNamespace
    from flashwarden.scan import Component, _ioc_versions
    hal = Component("stm32f3-hal", "STM32F3xx HAL/LL Driver", "third-party")
    _ioc_versions(SimpleNamespace(ioc={"ProjectManager.FirmwarePackage":
                                       "STM32Cube FW_F4 V1.28.1"}), [hal])
    assert hal.version is None and "different family" in hal.notes[0]
    _ioc_versions(SimpleNamespace(ioc={"ProjectManager.FirmwarePackage":
                                       "STM32Cube FW_F3 V1.11.5"}), [hal])
    assert (hal.version, hal.version_from) == ("1.11.5", "ioc")


@pytest.mark.parametrize("product,name", [
    ("demo", "demo application"), ("Application", "Application code"),
    ("sensor_app", "sensor_app code"), ("MyApp", "MyApp code"), ("APP", "APP code"),
    ("Whatsapp", "Whatsapp application"), ("Applications", "Applications application")])
def test_application_name_is_not_doubled(product, name):
    from flashwarden.scan import application_name
    assert application_name(product) == name


@needs_gcc
def test_project_named_application(tmp_path):
    root = make_project(tmp_path / "Application")
    write(root / ".project", "<projectDescription><name>Application</name></projectDescription>")
    compile_project(root, ["Core/Src/main.c", "Middlewares/FreeRTOS/Source/tasks.c"])
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out)])
    names = set(packages(out))
    assert "Application code" in names and "Application application" not in names
    assert "| Application code |" in (out / "summary.md").read_text()


# --- 0.3.2: every component, wherever it sits; licences from licence texts


LGPL3 = ("/*\n * This file is part of the libopencm3 project.\n *\n"
         " * Copyright (C) 2010 Piotr Esden-Tempski <piotr@esden.net>\n *\n"
         " * This library is free software: you can redistribute it and/or modify\n"
         " * it under the terms of the GNU Lesser General Public License as published by\n"
         " * the Free Software Foundation, either version 3 of the License, or\n"
         " * (at your option) any later version.\n */\n")
BSD3 = ("/*\n * FreeModbus Libary: A portable Modbus implementation for Modbus ASCII/RTU.\n"
        " * Copyright (c) 2006-2018 Christian Walter <cwalter@embedded-solutions.at>\n"
        " * All rights reserved.\n *\n"
        " * Redistribution and use in source and binary forms, with or without\n"
        " * modification, are permitted provided that the following conditions\n * are met:\n"
        " * 3. The name of the author may not be used to endorse or promote products\n"
        " *    derived from this software without specific prior written permission.\n */\n")
ST = ("/**\n  * @file      {name}\n  * @author    Auto-generated by STM32CubeIDE\n"
      "  * Copyright (c) 2023 STMicroelectronics.\n  * All rights reserved.\n"
      "  * This software is licensed under terms that can be found in the LICENSE file\n"
      "  * in the root directory of this software component.\n  */\n")


@pytest.mark.parametrize("text, expected", [
    (LGPL3, "LGPL-3.0-or-later"),
    ("/* under the terms of the GNU Lesser General Public License\n * as published by the "
     "Free Software Foundation; version 2.1 of the License. */", "LGPL-2.1-only"),
    ("/* GNU General Public License as published by the Free Software Foundation; either\n"
     " * version 2 of the License, or (at your option) any later version. */",
     "GPL-2.0-or-later"),
    (BSD3, "BSD-3-Clause"),
    ("/* Redistribution and use in source and binary forms, with or without modification,\n"
     " * are permitted provided that the following conditions are met: 1. 2. */",
     "BSD-2-Clause"),
    ("/* This software is provided 'as-is', without any express or implied\n * warranty. */",
     "Zlib"),
    ("int x;", None),
])
def test_licence_texts_without_an_spdx_identifier(tmp_path, text, expected):
    assert identify.file_license(write(tmp_path / "f.c", text)) == expected


def test_copyright_holders(tmp_path):
    assert identify.copyright_holders(write(tmp_path / "a.c", LGPL3)) == ["Piotr Esden-Tempski"]
    assert identify.copyright_holders(write(tmp_path / "b.c", BSD3)) == ["Christian Walter"]
    doxygen = ("/** @author @htmlonly &copy; @endhtmlonly 2009\nUwe Hermann <uwe@h.de>\n"
               " * Copyright (C) 2021 Amazon.com, Inc. or its affiliates.  All Rights Reserved.\n"
               " * The above copyright notice and this permission notice shall be included */\n")
    assert identify.copyright_holders(write(tmp_path / "c.c", doxygen)) == [
        "Uwe Hermann", "Amazon.com, Inc. or its affiliates"]
    assert identify.copyright_holders(write(tmp_path / "d.c", "int x;\n")) == []


def test_module_folders():
    from flashwarden.scan import module_of
    assert module_of("Core/SAC/src/pwm2ph.c") == "Core/SAC"
    assert module_of("Drivers/API/inc/cm3/scb.h") == "Drivers/API"
    assert module_of("Core/mach/C1-Muster/src/io.c") == "Core/mach/C1-Muster"
    assert module_of("Core/Src/main.c") == "Core"
    assert module_of("main.c") == "."


def f3_project(root: Path, holders: str = "") -> Path:
    """Laid out like the STM32F3 project Flashwarden was first run on: libopencm3 copied
    to Drivers/API, ST's generated files in Core, FreeModbus and a small library
    under third_party, the CMSIS-RTOS2 wrapper inside FreeRTOS, and objects the
    link adds that no source accounts for."""
    write(root / ".project", "<projectDescription><name>Application</name></projectDescription>")
    write(root / ".cproject", CPROJECT)
    write(root / "Application.ioc", "MxCube.Version=6.14.1\n"
          "ProjectManager.FirmwarePackage=STM32Cube FW_F3 V1.12.0\n")
    write(root / "Core/Src/main.c",
          '/* USER CODE BEGIN Header */\n/* Copyright (c) 2025 STMicroelectronics. */\n'
          '/* USER CODE END Header */\n#include "task.h"\n'
          '#include "../../Drivers/API/inc/cm3/scb.h"\n'
          '#include "../../Drivers/CMSIS/Device/ST/STM32F3xx/Include/stm32f3xx.h"\n'
          '#include "../../third_party/freemodbus/modbus/include/mb.h"\n'
          '#include "../../third_party/c_lib/ctr_lib/ramp/ramp.h"\n'
          "int helper(void); int gpio(void); int sac(void); int mach(void); int sys(void);\n"
          "int os(void); int tc_init(void); int blob(void); int port(void);\n"
          "int main(void) { return helper() + gpio() + mb() + ramp() + sac() + mach() + sys()"
          " + os() + tc_init() + blob() + port() + SCB; }\nvoid _start(void) { main(); }\n")
    write(root / "Core/Src/system_stm32f3xx.c", ST.format(name="system_stm32f3xx.c")
          + "int sys(void) { return 4; }\n")
    write(root / "Core/Src/syscalls.c", ST.format(name="syscalls.c") + "int unused_sys;\n")
    write(root / "Core/SAC/src/pwm2ph.c", "int sac(void) { return 5; }\n")
    write(root / "Core/mach/OMM/src/motorctrl.c",
          f"/* Copyright (c) 2021 {holders or 'Example Drives GmbH'} */\n"
          "int mach(void) { return 6; }\n")
    api = root / "Drivers/API"
    write(api / "inc/cm3/scb.h", LGPL3 + "#define SCB 1\n")
    write(api / "inc/dispatch_nvic.h", "/* generated */\n#define NVIC_COUNT 1\n")
    write(api / "src/common/gpio_common_all.c", LGPL3 + '#include "../../inc/dispatch_nvic.h"\n'
          "int gpio(void) { return NVIC_COUNT; }\n")
    write(root / "Drivers/CMSIS/Device/ST/STM32F3xx/Include/stm32f3xx.h",
          ST.format(name="stm32f3xx.h") + "".join(
              f"#define __STM32F3_CMSIS_VERSION_{p} (0x0{n}U)\n"
              for p, n in (("MAIN", 2), ("SUB1", 3), ("SUB2", 9))))
    rtos = root / "Middlewares/FreeRTOS/Source"
    write(rtos / "include/task.h", '#define tskKERNEL_VERSION_NUMBER "V10.0.1"\n')
    write(rtos / "tasks.c", '#include "task.h"\nint helper(void) { return 0; }\n')
    write(rtos / "CMSIS_RTOS_V2/cmsis_os2.c",
          "/* Copyright (c) 2013-2018 Arm Limited. All rights reserved.\n"
          " * SPDX-License-Identifier: Apache-2.0\n * Purpose: CMSIS RTOS2 wrapper for FreeRTOS\n"
          " */\n#include \"task.h\"\nint os(void) { return 7; }\n")
    modbus = root / "third_party/freemodbus"
    write(modbus / "modbus/include/mb.h", BSD3 + "int mb(void);\n")
    write(modbus / "modbus/mb.c", BSD3 + '#include "include/mb.h"\nint mb(void) { return 8; }\n')
    write(modbus / "port_generic/src/portserial.c", "int port(void) { return 9; }\n")
    write(root / "third_party/c_lib/ctr_lib/ramp/ramp.h", "int ramp(void);\n")
    write(root / "third_party/c_lib/ctr_lib/ramp/ramp.c",
          '#include "ramp.h"\nint ramp(void) { return 10; }\n')
    # Objects the link adds: a toolchain startup object and a prebuilt blob.
    toolchain = root.parent / "tc/arm-none-eabi/lib"
    toolchain.mkdir(parents=True)
    for name, code, where in (("crti", "int tc_init(void) { return 11; }", toolchain),
                              ("blob", "int blob(void) { return 12; }", root / "Lib")):
        where.mkdir(parents=True, exist_ok=True)
        write(where / f"{name}.c", code + "\n")
        subprocess.run(["arm-none-eabi-gcc", "-ffunction-sections", "-c", f"{name}.c", "-o",
                        f"{name}.o"], cwd=where, check=True)
    compile_project(root, ["Core/Src/main.c", "Core/Src/system_stm32f3xx.c",
                           "Core/Src/syscalls.c", "Core/SAC/src/pwm2ph.c",
                           "Core/mach/OMM/src/motorctrl.c",
                           "Drivers/API/src/common/gpio_common_all.c",
                           "Middlewares/FreeRTOS/Source/tasks.c",
                           "Middlewares/FreeRTOS/Source/CMSIS_RTOS_V2/cmsis_os2.c",
                           "third_party/freemodbus/modbus/mb.c",
                           "third_party/freemodbus/port_generic/src/portserial.c",
                           "third_party/c_lib/ctr_lib/ramp/ramp.c"],
                    link=[str(toolchain / "crti.o"), str(root / "Lib/blob.o")])
    build = next(root.glob("*/demo.elf")).parent
    for suffix in (".elf", ".map"):  # CubeIDE names them after the project
        (build / f"demo{suffix}").rename(build / f"Application{suffix}")
    return root


@needs_gcc
def test_every_component_of_an_f3_style_project_is_found(tmp_path):
    root = f3_project(tmp_path / "Application")
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out), "--include-files"])
    found = packages(out)
    rows = evidence(out)
    by_file = {name: row["component"] for name, row in rows.items()}
    # libopencm3 copied under your Drivers/ folder is found by its headers, the
    # header without one beside it goes with it, and its licence is read.
    assert by_file["inc/cm3/scb.h"] == "libopencm3" and by_file["inc/dispatch_nvic.h"] == "libopencm3"
    assert declared(out, "libopencm3") == "LGPL-3.0-or-later"
    assert found["libopencm3"]["software_packageUrl"] == "pkg:github/libopencm3/libopencm3"
    assert "Piotr Esden-Tempski" in found["libopencm3"]["software_copyrightText"]
    # ST's generated files are ST's; main.c with USER CODE stays yours.
    assert by_file["Core/Src/system_stm32f3xx.c"] == "STM32CubeMX generated files"
    assert by_file["Core/Src/syscalls.c"] == "STM32CubeMX generated files"
    assert by_file["Core/Src/main.c"] == "Application code"
    assert found["STM32CubeMX generated files"]["software_packageVersion"] == "6.14.1"
    # FreeModbus by its files, with its BSD licence and its port layer noted.
    assert declared(out, "FreeModbus") == "BSD-3-Clause"
    assert "freemodbus" not in found
    notes = " ".join(e["statement"] for e in graph(out) if e["type"] == "Annotation")
    assert "1 file(s) outside modbus/ (port_generic)" in notes
    # The CMSIS-RTOS2 wrapper is not FreeRTOS.
    assert by_file["cmsis_os2.c"] == "CMSIS-RTOS2 wrapper for FreeRTOS"
    assert declared(out, "FreeRTOS-Kernel") == "NOASSERTION"
    # CMSIS Device: the files point to a LICENSE file; the known licence is concluded.
    assert ("CMSIS Device STM32F3xx", "Apache-2.0") in licences(out, "hasConcludedLicense")
    assert "LICENSE file at the package root" in notes
    # Objects the link adds: the toolchain's startup object and a prebuilt blob.
    assert found["blob.o"]
    assert ("Application", "blob.o") in relations(out, "hasStaticLink")
    assert ("libgcc", "GPL-3.0-or-later WITH GCC-exception-3.1") in licences(
        out, "hasConcludedLicense")
    assert "startup object crti.o" in notes
    # The compiler is a tool of the build, not something in the image.
    assert found["GNU Arm Embedded GCC"]["software_primaryPurpose"] == "application"
    assert not any(b == "GNU Arm Embedded GCC" for _, b in relations(out, "contains")
                   | relations(out, "hasStaticLink"))
    summary = (out / "summary.md").read_text()
    assert "## Your code by folder" in summary
    assert "| Core/SAC | 1 |" in summary
    assert "Core/mach/OMM has copyright lines naming Example Drives GmbH" in summary
    assert "c_lib: all its files are in ctr_lib/" in summary
    assert "blob.o: object file linked with no source" in summary
    assert "| libopencm3 | unknown | third-party | partial |" in summary
    assert "| LGPL-3.0-or-later | files |" in summary
    assert_valid_spdx(out)


@needs_gcc
def test_copyright_holders_in_settings_are_yours(tmp_path):
    root = f3_project(tmp_path / "Application", holders="Rajas Motors")
    write(root / "flashwarden.yaml", "supplier: Rajas Motors\ncopyright_holders: [R. Joshi]\n")
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out)])
    assert "Core/mach/OMM has copyright lines" not in (out / "summary.md").read_text()


@needs_gcc
def test_library_files_among_your_own_are_taken_one_by_one(tmp_path):
    root = make_project(tmp_path / "demo", '#include "task.h"\n#include "../Inc/scb.h"\n'
                        "int helper(void); int mine(void);\n"
                        "int main(void) { return helper() + mine() + SCB; }\n"
                        "void _start(void) { main(); }\n")
    write(root / "Core/Inc/scb.h", LGPL3 + "#define SCB 1\n")
    write(root / "Core/Src/mine.c", "int mine(void) { return 3; }\n")
    write(root / "Core/Src/other.c", "int other(void) { return 3; }\n")
    compile_project(root, ["Core/Src/main.c", "Core/Src/mine.c", "Core/Src/other.c",
                           "Middlewares/FreeRTOS/Source/tasks.c"])
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out)])
    rows = evidence(out)
    assert rows["Core/Inc/scb.h"]["component"] == "libopencm3"
    assert rows["Core/Src/mine.c"]["component"] == "demo application"
    assert "libopencm3: 1 file(s) found among other code in Core" in (out / "summary.md").read_text()


@needs_gcc
def test_unrecognised_folder_under_drivers_is_flagged(tmp_path):
    root = make_project(tmp_path / "demo", '#include "task.h"\nint helper(void); int api(void);\n'
                        "int main(void) { return helper() + api(); }\nvoid _start(void) { main(); }\n")
    write(root / "Drivers/Vendor/src/api.c", "int api(void) { return 3; }\n")
    compile_project(root, ["Core/Src/main.c", "Drivers/Vendor/src/api.c",
                           "Middlewares/FreeRTOS/Source/tasks.c"])
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out)])
    assert "Drivers/Vendor is not a library Flashwarden knows, but sits under Drivers/" in \
        (out / "summary.md").read_text()


def test_toolchain_libraries_and_known_licences(tmp_path):
    from flashwarden import scan as scan_module
    build = cubeide.Build(tmp_path, tmp_path, "x", "Release", {}, [], {
        "libc_nano.a": (None, 100), "libgcc.a": (None, 20), "libstdc++_nano.a": (None, 5),
        "libarm_cortexM4lf_math.a": (None, 50), "libvendor.a": (None, 9)},
        [], ["GCC: (Arm GNU Toolchain 14.3.Rel1) 14.3.1 20250623"], {}, [], [])
    comps = {c.key: c for c in scan_module._toolchain(build)}
    assert comps["newlib-c_nano"].shown_license.startswith("several BSD-style")
    assert comps["libstdc++"].version == "14.3.1"
    assert comps["cmsis-dsp-arm_cortexM4lf_math"].shown_license == "Apache-2.0"
    assert comps["prebuilt-vendor"].shown_license == "not stated"
    assert identify.known_license("libgcc")[0] == "GPL-3.0-or-later WITH GCC-exception-3.1"
    assert identify.known_license("cmsis-device-f3")[0] == "Apache-2.0"
    assert identify.known_license("c_lib") is None


def test_copyright_holders_setting_is_checked(tmp_path):
    with pytest.raises(ValueError, match="copyright_holders"):
        settings(tmp_path, "copyright_holders: [1, 2]\n")
    assert settings(tmp_path, "copyright_holders: Acme\n")["copyright_holders"] == ["Acme"]


# --- 0.3.3: configuration templates, ST footers, where a copy came from, versions
# inferred from upstream fingerprints, and what needs a CVE check by hand.

from flashwarden import fingerprints  # noqa: E402

FREERTOS_CONFIG = ("/* USER CODE BEGIN Header */\n/*\n * FreeRTOS Kernel V10.0.1\n"
                   " * Copyright (C) 2017 Amazon.com, Inc. or its affiliates.  All Rights Reserved.\n"
                   " * Permission is hereby granted, free of charge, to any person obtaining a copy\n"
                   " */\n/* USER CODE END Header */\n#define configUSE_PREEMPTION 1\n")


def test_copyright_lines_in_st_footers(tmp_path):
    cases = {
        "/******************* (C) COPYRIGHT Melecs *****END OF FILE****/\n": ["Melecs"],
        "/******************* (C) COPYRIGHT  *****END OF FILE****/\n": [],
        "/****** (C) COPYRIGHT 2011 STMicroelectronics *****END OF FILE****/\n":
            ["STMicroelectronics"],
        "  * COPYRIGHT(c) 2016 STMicroelectronics\n": ["STMicroelectronics"],
        " * <h2><center>&copy; Copyright (c) 2020 STMicroelectronics.\n"
        " * All rights reserved.</center></h2>\n": ["STMicroelectronics"],
        " * Copyright (C) 2010 Federico Ruiz-Ugalde \\\n * <memeruiz at gmail dot com>\n":
            ["Federico Ruiz-Ugalde"],
    }
    for text, expected in cases.items():
        assert identify.copyright_holders(write(tmp_path / "f.h", text)) == expected, text


def test_configuration_templates_are_recognised(tmp_path):
    assert identify.config_template(write(tmp_path / "a/FreeRTOSConfig.h", FREERTOS_CONFIG)) \
        == "FreeRTOS"
    # Written from scratch: no FreeRTOS header, so it is plain code of yours.
    assert identify.config_template(write(tmp_path / "b/FreeRTOSConfig.h",
                                          "#define configUSE_PREEMPTION 1\n")) is None
    assert identify.config_template(write(tmp_path / "c/config.h", FREERTOS_CONFIG)) is None


def test_every_st_template_line_in_a_generated_file_is_left_out(tmp_path):
    comp = scan.Component("own", "app", "first-party")
    path = write(tmp_path / "Core/Src/main.c", "int x;\n")
    comp.files[path] = scan.File(path, "Core/Src/main.c", "0", None, "source",
                                 "CubeMX generated, may hold your edits", True,
                                 ["STMicroelectronics", "Arm Limited"])
    assert scan.first_party_folders(comp, [])[0]["foreign"] == []


def test_origin_of_a_copy_is_checked_when_loaded(tmp_path):
    base = "vendored:\n  - path: lib/c_lib\n    name: c_lib\n    source: https://x.example/c_lib\n"
    for value, expected in (("'2021'", "2021"), ("'2021-03'", "2021-03"),
                            ("2021-03-04", "2021-03-04")):
        loaded = settings(tmp_path, base + f"    copied_on: {value}\n")["vendored"][0]
        assert (loaded["copied_on"], loaded["source"]) == (expected, "https://x.example/c_lib")
    for value in ("March 2021", "'2021-13'", "'21-03'"):
        with pytest.raises(ValueError, match="copied_on must be a date"):
            settings(tmp_path, base + f"    copied_on: {value}\n")


def test_cve_check_needs_a_version():
    def check(**fields):
        return scan.Component("k", "n", fields.pop("category", "third-party"), **fields)
    assert check(version="1.0").cve_check == "automatic"
    assert check().cve_check == "by hand"
    assert check(category="first-party").cve_check is None
    copied = check(download="https://x.example/lib", copied_on="2021-03")
    assert copied.origin == "copied from https://x.example/lib on 2021-03"
    assert "copied from https://x.example/lib on 2021-03" in copied.cve_hint
    assert "under 'vendored' with 'source' and 'copied_on'" in check().cve_hint
    assert "under 'opaque'" in check(category="prebuilt").cve_hint
    assert check(version="1.0", version_from="inferred").evidence_level == "inferred"


def git_repo(root: Path, history: list[tuple[dict[str, str], str | None]]) -> Path:
    """A small upstream repository: each step writes files and may add a tag."""
    root.mkdir(parents=True)
    run = lambda *a: subprocess.run(["git", "-C", str(root), *a], check=True,  # noqa: E731
                                    capture_output=True)
    run("init", "-q")
    run("config", "user.email", "t@example.org")
    run("config", "user.name", "t")
    for step, (files, tag) in enumerate(history):
        for name, text in files.items():
            write(root / name, text)
        run("add", "-A")
        run("commit", "-q", "-m", f"step {step}", "--date", f"2020-01-{step + 1:02d}T00:00:00")
        if tag:
            run("tag", tag)
    return root


MB_C = BSD3 + '#include "include/mb.h"\nint mb(void) { return %d; }\n'
UPSTREAM = [
    ({"modbus/mb.c": MB_C % 1, "modbus/include/mb.h": BSD3 + "int mb(void);\n",
      "modbus/rtu/mbrtu.c": BSD3 + "int rtu(void) { return 1; }\n",
      "modbus/rtu/mbcrc.c": BSD3 + "int crc(void) { return 1; }\n"}, "v1.5"),
    ({"modbus/rtu/mbcrc.c": BSD3 + "int crc(void) { return 2; }\n"}, "v1.6"),
    ({"modbus/mb.c": MB_C % 3}, None),
]


@pytest.fixture
def upstream(tmp_path):
    repo = git_repo(tmp_path / "upstream", UPSTREAM)
    package = fingerprints.build_package(repo, "freemodbus", "FreeModbus",
                                         "https://example.org/freemodbus")
    return repo, package


def copy_of(step: int, edit=lambda text: text) -> list[tuple[str, bytes]]:
    state: dict[str, str] = {}
    for files, _ in UPSTREAM[:step + 1]:
        state.update(files)
    return [(name, edit(text).encode()) for name, text in state.items()]


@needs_git
def test_fingerprints_place_a_copy_in_upstream_history(upstream):
    _, package = upstream
    assert package["releases"] == {"v1.5": 0, "v1.6": 1}
    exact = fingerprints.match(package, "freemodbus", copy_of(0))
    assert exact.confident and exact.version == "1.5" and exact.identical == 4
    # Include paths rewritten, comments dropped, Windows line endings: same code.
    edited = fingerprints.match(package, "freemodbus", copy_of(1, lambda t: t.replace(
        '#include "include/mb.h"', '#include "mb.h"').replace(BSD3, "").replace("\n", "\r\n")))
    assert edited.version == "1.6" and edited.same_code >= 1
    later = fingerprints.match(package, "freemodbus", copy_of(2))
    assert later.confident and later.version is None and later.before == "v1.6"
    assert "after release v1.6" in later.describe()
    # Most files edited: no version is named.
    changed = fingerprints.match(package, "freemodbus", copy_of(0, lambda t: t + "int mine;\n"))
    assert not changed.confident and changed.version is None and changed.changed == 4
    assert "none of the 4 file(s) matches" in changed.describe()


@needs_git
def test_fingerprint_files_round_trip_and_are_checked(upstream, tmp_path):
    _, package = upstream
    target = tmp_path / "prints.json.gz"
    fingerprints.write(target, {"freemodbus": package})
    loaded = fingerprints.load([target], bundled=False)
    assert loaded["freemodbus"]["releases"] == {"v1.5": 0, "v1.6": 1}
    assert loaded["freemodbus"]["_from"] == "prints.json.gz"
    bad = tmp_path / "bad.json"
    bad.write_text('{"format": "other"}')
    with pytest.raises(ValueError, match="not a Flashwarden fingerprint file"):
        fingerprints.load([bad], bundled=False)


def test_bundled_fingerprints_cover_freemodbus_and_libopencm3():
    bundled = fingerprints.load()
    assert bundled["freemodbus"]["releases"] == {"1.6.0": 1}
    assert "v0.8.0" in bundled["libopencm3"]["releases"]
    assert bundled["libopencm3"]["repo"] == "https://github.com/libopencm3/libopencm3"
    assert all(len(e[1]) == 16 for e in bundled["libopencm3"]["files"][:50])


@needs_git
def test_fingerprints_command(upstream, tmp_path):
    repo, _ = upstream
    target = tmp_path / "mine.json.gz"
    assert main(["fingerprints", "--repo", f"freemodbus={repo}", "--url",
                 "freemodbus=https://example.org/freemodbus", "-o", str(target)]) == 0
    assert fingerprints.load([target], bundled=False)["freemodbus"]["repo"] \
        == "https://example.org/freemodbus"
    assert main(["fingerprints", "--repo", str(repo), "-o", str(target)]) == 1


@needs_gcc
@needs_git
def test_f3_project_with_templates_footers_origins_and_inferred_versions(tmp_path, upstream):
    root = f3_project(tmp_path / "Application")
    # FreeRTOS's configuration template with your settings, included by main.c.
    write(root / "Core/Inc/FreeRTOSConfig.h", FREERTOS_CONFIG)
    main_c = root / "Core/Src/main.c"
    main_c.write_text('#include "../Inc/FreeRTOSConfig.h"\n' + main_c.read_text())
    # ST-style footers in the small libraries.
    ramp = root / "third_party/c_lib/ctr_lib/ramp/ramp.h"
    ramp.write_text(ramp.read_text()
                    + "/******************* (C) COPYRIGHT Melecs *****END OF FILE****/\n")
    # FreeModbus as copied from release v1.5 upstream, include paths unchanged.
    modbus = root / "third_party/freemodbus"
    for name, data in copy_of(0):
        (modbus / name).parent.mkdir(parents=True, exist_ok=True)
        (modbus / name).write_bytes(data)
    write(root / "flashwarden.yaml", "supplier: Example Drives\ncontact: fw@example.org\n"
          "vendored:\n  - path: third_party/c_lib\n    name: c_lib\n"
          "    source: https://git.example.org/c_lib\n    copied_on: '2021-03'\n")
    _, package = upstream
    prints = tmp_path / "prints.json.gz"
    fingerprints.write(prints, {"freemodbus": package})
    # Rebuild: main.c and FreeModbus changed.
    for old in root.glob("Release/**/*.o"):
        old.unlink()
    compile_project(root, ["Core/Src/main.c", "Core/Src/system_stm32f3xx.c",
                           "Core/Src/syscalls.c", "Core/SAC/src/pwm2ph.c",
                           "Core/mach/OMM/src/motorctrl.c",
                           "Drivers/API/src/common/gpio_common_all.c",
                           "Middlewares/FreeRTOS/Source/tasks.c",
                           "Middlewares/FreeRTOS/Source/CMSIS_RTOS_V2/cmsis_os2.c",
                           "third_party/freemodbus/modbus/mb.c",
                           "third_party/freemodbus/modbus/rtu/mbrtu.c",
                           "third_party/freemodbus/modbus/rtu/mbcrc.c",
                           "third_party/freemodbus/port_generic/src/portserial.c",
                           "third_party/c_lib/ctr_lib/ramp/ramp.c"],
                    link=[str(tmp_path / "tc/arm-none-eabi/lib/crti.o"), str(root / "Lib/blob.o")])
    build = root / "Release"
    for suffix in (".elf", ".map"):
        (build / f"demo{suffix}").replace(build / f"Application{suffix}")
    out = tmp_path / "out"
    code = main(["scan", "--cubeide", str(root), "-o", str(out), "--fingerprints", str(prints),
                 "--strict"])
    summary = (out / "summary.md").read_text()
    rows = evidence(out)
    found = packages(out)

    # 1. The template's MIT licence and Amazon line are not yours.
    assert rows["Core/Inc/FreeRTOSConfig.h"]["class"] == \
        "FreeRTOS configuration template, holds your settings"
    assert declared(out, "Application code") == "NOASSERTION"
    assert "naming Amazon" not in summary
    assert "- Core/Inc/FreeRTOSConfig.h: FreeRTOS template (MIT, Amazon.com, Inc. or its " \
           "affiliates)" in summary
    assert "Application code: your files state no licence" in summary
    # 2. A clean holder from the ST footer.
    assert found["c_lib"]["software_copyrightText"] == "Copyright Melecs"
    # 3. Where c_lib came from, and that it needs a check by hand.
    assert found["c_lib"]["software_downloadLocation"] == "https://git.example.org/c_lib"
    assert "copied on 2021-03" in found["c_lib"]["software_sourceInfo"]
    assert any(n.startswith("CVE check: by hand") and "2021-03" in n for n in notes(out, "c_lib"))
    assert "## Check by hand for known vulnerabilities" in summary
    assert "- c_lib: copied from https://git.example.org/c_lib on 2021-03" in summary
    # 4. FreeModbus placed at v1.5 by its hashes, marked as inferred.
    assert found["FreeModbus"]["software_packageVersion"] == "1.5"
    assert found["FreeModbus"]["software_packageUrl"] == "pkg:github/cwalter-at/freemodbus@v1.5"
    assert "| FreeModbus | 1.5 (inferred) | third-party | inferred |" in summary
    assert any("version from: inferred" in n for n in notes(out, "FreeModbus"))
    assert "FreeModbus: version 1.5 inferred from file hashes" in summary
    # libopencm3 is not in these fingerprints' history: check it by hand.
    assert "- libopencm3:" in summary
    # --strict: c_lib's declared origin is enough; libopencm3 still fails it.
    assert code == 3
    strict = summary.split("## Strict check failed")[1].split("##")[0]
    assert "c_lib" not in strict and "FreeModbus" not in strict and "libopencm3" in strict
    assert_valid_spdx(out)


# --- 0.3.4: your defaults, your library list, the CMSIS-RTOS2 wrapper from the .ioc

from flashwarden import libraries  # noqa: E402


def summary_of(out: Path) -> str:
    return (out / "summary.md").read_text()


@needs_gcc
def test_defaults_file_sets_supplier_contact_and_licence_for_every_project(tmp_path,
                                                                            no_user_config):
    write(no_user_config / "defaults.yaml",
          "supplier: Example Drives\ncontact: security@example.org\n"
          "license: LicenseRef-Proprietary\ncopyright_holders: [Example Drives GmbH]\n")
    root = f3_project(tmp_path / "Application")
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out)])
    summary = summary_of(out)
    shown = libraries.shown(no_user_config / "defaults.yaml")
    assert f"- Supplier: Example Drives (from {shown})" in summary
    assert f"- Contact: security@example.org (from {shown})" in summary
    assert f"- Licence of your code: LicenseRef-Proprietary (from {shown})" in summary
    assert "no supplier set" not in summary and "no contact set" not in summary
    assert "your files state no licence" not in summary
    # The defaults' copyright holders count as yours.
    assert "Core/mach/OMM has copyright lines" not in summary
    assert declared(out, "Application code") == "LicenseRef-Proprietary"
    assert "| LicenseRef-Proprietary | defaults.yaml |" in summary
    found = packages(out)
    assert found["Application"]["suppliedBy"]
    assert any("your defaults.yaml" in n for n in notes(out, "Application code"))
    assert_valid_spdx(out)


@needs_gcc
def test_project_settings_and_options_beat_the_defaults(tmp_path, no_user_config):
    write(no_user_config / "defaults.yaml",
          "supplier: Example Drives\ncontact: security@example.org\nlicense: MIT\n")
    root = f3_project(tmp_path / "Application")
    write(root / "flashwarden.yaml", "supplier: Other Corp\nlicense: LicenseRef-Proprietary\n")
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out), "--contact", "psirt@other.example"])
    summary = summary_of(out)
    assert f"- Supplier: Other Corp (from {libraries.shown(root / 'flashwarden.yaml')})" in summary
    assert "- Contact: psirt@other.example (from --contact)" in summary
    assert "- Licence of your code: LicenseRef-Proprietary (from" in summary
    assert "| LicenseRef-Proprietary | flashwarden.yaml |" in summary
    # --no-defaults: only the project's own file counts.
    out2 = tmp_path / "out2"
    main(["scan", "--cubeide", str(root), "-o", str(out2), "--no-defaults"])
    assert "- Contact: not set" in summary_of(out2)
    assert "no contact set; add 'contact'" in summary_of(out2)


def test_defaults_file_is_checked(tmp_path):
    with pytest.raises(ValueError, match="unknown keys: suplier"):
        libraries.load_defaults(write(tmp_path / "d.yaml", "suplier: Acme\n"))
    with pytest.raises(ValueError, match="SPDX licence expression"):
        libraries.load_defaults(write(tmp_path / "d.yaml", "license: 'closed, all rights'\n"))
    loaded = libraries.load_defaults(write(tmp_path / "d.yaml",
                                           "supplier: Acme\nlibraries: [team/libs]\n"))
    assert loaded == {"supplier": "Acme", "libraries": [tmp_path / "team/libs"]}


def test_config_folder_follows_xdg_config_home(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert libraries.config_dir() == tmp_path / "flashwarden"
    monkeypatch.delenv("XDG_CONFIG_HOME")
    assert libraries.config_dir() == Path.home() / ".config" / "flashwarden"


def test_missing_defaults_file_given_on_the_command_line_is_an_error(tmp_path, capsys):
    root = tmp_path / "p"
    write(root / ".project", "<projectDescription><name>p</name></projectDescription>")
    assert main(["scan", "--cubeide", str(root), "--defaults", str(tmp_path / "nope.yaml")]) == 1


H = {name: c * 64 for name, c in (("a", "a"), ("b", "b"), ("c", "c"), ("d", "d"), ("e", "e"))}


def lib(tmp_path, files=None, folders=None, name="c_lib"):
    return libraries.Library(name, folders or [name], tmp_path / f"{name}.yaml",
                             files={k: [v] for k, v in (files or {}).items()})


def test_library_found_by_folder_name(tmp_path):
    project = tmp_path / "proj"
    hashes = {project / "third_party/c_lib/ctr_lib/ramp/ramp.c": H["a"],
              project / "Core/Src/main.c": H["b"]}
    warnings = []
    found = libraries.find([lib(tmp_path)], hashes, project, warnings)
    assert [(m.root, m.by_folder) for m in found] == [(project / "third_party/c_lib", True)]
    assert warnings == []


def test_library_found_by_hashes_in_a_renamed_folder(tmp_path):
    project = tmp_path / "proj"
    recorded = lib(tmp_path, {"ctr_lib/ramp/ramp.c": H["a"], "ctr_lib/ramp/ramp.h": H["b"],
                              "ctr_lib/sys.h": H["c"]})
    hashes = {project / "Libs/control/ctr_lib/ramp/ramp.c": H["a"],
              project / "Libs/control/ctr_lib/ramp/ramp.h": H["b"],
              project / "Libs/control/ctr_lib/sys.h": H["d"],  # changed locally
              project / "Core/Src/main.c": H["e"]}
    (match,) = libraries.find([recorded], hashes, project, [])
    assert match.root == project / "Libs/control" and not match.by_folder
    assert (match.same, match.total) == (2, 3)
    assert "2 of 3 compiled file(s) match recorded hashes" in match.how


def test_library_files_moved_around_are_still_found(tmp_path):
    project = tmp_path / "proj"
    recorded = lib(tmp_path, {"ctr_lib/ramp/ramp.c": H["a"], "ctr_lib/ramp/ramp.h": H["b"]})
    hashes = {project / "Middlewares/ctrl/ramp.c": H["a"],
              project / "Middlewares/ctrl/ramp.h": H["b"]}
    (match,) = libraries.find([recorded], hashes, project, [])
    assert match.root == project / "Middlewares/ctrl"


def test_one_matching_file_among_many_is_not_a_library(tmp_path):
    project = tmp_path / "proj"
    recorded = lib(tmp_path, {"ramp.c": H["a"], "ramp.h": H["b"]})
    hashes = {project / "Core/Src/ramp.c": H["a"], project / "Core/Src/main.c": H["c"],
              project / "Core/Src/io.c": H["d"]}
    assert libraries.find([recorded], hashes, project, []) == []
    # A library never takes the whole project, even when every file matches.
    hashes = {project / "ramp.c": H["a"], project / "ramp.h": H["b"]}
    assert libraries.find([recorded], hashes, project, []) == []


def test_library_by_folder_name_whose_files_match_no_recorded_hash_is_flagged(tmp_path):
    project = tmp_path / "proj"
    recorded = lib(tmp_path, {"ctr_lib/ramp/ramp.c": H["a"]})
    warnings = []
    (match,) = libraries.find([recorded], {project / "x/c_lib/ctr_lib/ramp/ramp.c": H["e"]},
                              project, warnings)
    assert match.by_folder and match.same == 0
    assert "c_lib: found by its folder name, but none of its 1 compiled file(s) match" \
        in warnings[0]


def test_library_files_are_checked_when_loaded(tmp_path):
    folder = tmp_path / "libs"
    write(folder / "c_lib.yaml", "name: c_lib\nsource: https://git.example.org/c_lib\n"
          "copied_on: '2021-03'\nlicense: LicenseRef-Proprietary\n"
          f"files:\n  ctr_lib/ramp/ramp.c: '{H['a']}'\n")
    write(folder / "team.yml", "libraries:\n  - name: ntc_lib\n    folders: [ntc_lib, ntc]\n")
    write(folder / "notes.txt", "not a library\n")
    found = {x.name: x for x in libraries.load([folder])}
    assert found["c_lib"].folders == ["c_lib"] and found["c_lib"].copied_on == "2021-03"
    assert found["c_lib"].files == {"ctr_lib/ramp/ramp.c": [H["a"]]}
    assert found["ntc_lib"].folders == ["ntc_lib", "ntc"]
    write(folder / "dup.yaml", "name: C_LIB\n")
    with pytest.raises(ValueError, match="described twice"):
        libraries.load([folder])
    for text, error in (("name: x\nfiles:\n  a.c: '12'\n", "SHA-256"),
                        ("name: x\nfolders: [a/b]\n", "no slashes"),
                        ("name: x\ncopied_on: March\n", "copied_on"),
                        ("name: x\nfiles:\n  ../a.c: '" + H["a"] + "'\n", "inside the library"),
                        ("name: x\nlicence: MIT\n", "unknown keys")):
        with pytest.raises(ValueError, match=error):
            libraries.load([write(tmp_path / "bad.yaml", text)])
    with pytest.raises(ValueError, match="not found"):
        libraries.load([tmp_path / "missing"])


def test_library_command_records_a_folder_and_adds_another_copy(tmp_path, no_user_config, capsys):
    folder = tmp_path / "proj/third_party/c_lib"
    write(folder / "ctr_lib/ramp/ramp.c", "int ramp(void) { return 1; }\n")
    write(folder / "ctr_lib/ramp/ramp.h", "int ramp(void);\n")
    write(folder / "README.md", "not code\n")
    write(folder / ".git/HEAD", "ref\n")
    assert main(["library", "c_lib", "--folder", str(folder), "--source",
                 "https://git.example.org/c_lib", "--copied-on", "2021-03",
                 "--license", "LicenseRef-Proprietary"]) == 0
    target = no_user_config / "libraries/c_lib.yaml"
    (recorded,) = libraries.load([target])
    assert recorded.folders == ["c_lib"] and set(recorded.files) == {"ctr_lib/ramp/ramp.c",
                                                                     "ctr_lib/ramp/ramp.h"}
    assert recorded.source == "https://git.example.org/c_lib"
    # Another project's copy, edited: its hash is added, the details kept.
    write(folder / "ctr_lib/ramp/ramp.c", "int ramp(void) { return 2; }\n")
    assert main(["library", "c_lib", "--folder", str(folder)]) == 0
    (recorded,) = libraries.load([target])
    assert len(recorded.files["ctr_lib/ramp/ramp.c"]) == 2
    assert recorded.license == "LicenseRef-Proprietary" and recorded.copied_on == "2021-03"
    assert main(["library", "c_lib", "--folder", str(folder), "--replace"]) == 0
    (recorded,) = libraries.load([target])
    assert len(recorded.files["ctr_lib/ramp/ramp.c"]) == 1
    assert main(["library", "ntc_lib", "--folder", str(folder), "-o", str(target)]) == 1
    assert "describes c_lib" in capsys.readouterr().err
    assert main(["library", "x", "--folder", str(folder), "--copied-on", "March"]) == 1


def test_library_command_records_from_evidence_json(tmp_path, no_user_config):
    rows = [{"component": "c_lib", "file": "ctr_lib/ramp/ramp.c", "sha256": H["a"]},
            {"component": "c_lib", "file": "external/x/y.h", "sha256": H["b"]},
            {"component": "ntc_lib", "file": "ntc_lib.c", "sha256": H["c"]}]
    write(tmp_path / "evidence.json", json.dumps(rows))
    assert main(["library", "c_lib", "--evidence", str(tmp_path / "evidence.json")]) == 0
    (recorded,) = libraries.load([no_user_config / "libraries/c_lib.yaml"])
    assert recorded.files == {"ctr_lib/ramp/ramp.c": [H["a"]]}
    assert recorded.folders == ["c_lib"]
    assert main(["library", "ctl", "--evidence", str(tmp_path / "evidence.json")]) == 1


@needs_gcc
def test_library_list_names_copied_libraries_in_any_project(tmp_path, no_user_config):
    root = f3_project(tmp_path / "Application")
    write(no_user_config / "libraries/c_lib.yaml",
          "name: c_lib\nsupplier: Example Drives\nsource: https://git.example.org/c_lib\n"
          "copied_on: '2021-03'\nlicense: LicenseRef-Proprietary\n")
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out), "--include-files"])
    summary = summary_of(out)
    found = packages(out)
    assert found["c_lib"]["software_downloadLocation"] == "https://git.example.org/c_lib"
    assert "| c_lib | unknown | third-party | partial |" in summary  # no version
    assert "| LicenseRef-Proprietary | library list |" in summary
    assert "c_lib: named only from its folder" not in summary
    assert "- c_lib: copied from https://git.example.org/c_lib on 2021-03" in summary
    assert "## Libraries from your library list" in summary
    assert "| c_lib | third_party/c_lib | library list" in summary
    assert any("origin: copied from https://git.example.org/c_lib on 2021-03 (from your library "
               "list)" == n for n in notes(out, "c_lib"))
    assert_valid_spdx(out)


@needs_gcc
def test_library_list_recognises_a_recorded_copy_under_another_name(tmp_path, no_user_config):
    root = f3_project(tmp_path / "Application")
    assert main(["library", "control-lib", "--folder", str(root / "third_party/c_lib"),
                 "--folder-name", "control-lib", "--version", "2.1",
                 "--license", "LicenseRef-Proprietary"]) == 0
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out), "--include-files", "--strict"])
    summary = summary_of(out)
    rows = evidence(out)
    assert rows["ctr_lib/ramp/ramp.c"]["component"] == "control-lib"
    assert rows["ctr_lib/ramp/ramp.c"]["evidence"] == "declared"
    assert "| control-lib | 2.1 | third-party | declared |" in summary
    assert "2 of 2 compiled file(s) match recorded hashes" in summary
    assert "control-lib" not in summary.split("## Strict check failed")[1].split("##")[0]


@needs_gcc
def test_the_projects_own_vendored_entry_beats_the_library_list(tmp_path, no_user_config):
    root = f3_project(tmp_path / "Application")
    write(no_user_config / "libraries/c_lib.yaml", "name: c_lib\nversion: '9.9'\n")
    write(root / "flashwarden.yaml", "vendored:\n  - path: third_party/c_lib\n    name: c_lib\n"
          "    version: '1.0'\n")
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out)])
    summary = summary_of(out)
    assert packages(out)["c_lib"]["software_packageVersion"] == "1.0"
    assert "| c_lib | third_party/c_lib | library list" in summary
    assert "no: the project's flashwarden.yaml names it" in summary


@needs_gcc
def test_team_library_list_from_the_command_line_and_defaults(tmp_path, no_user_config):
    team = write(tmp_path / "team/libraries.yaml",
                 "libraries:\n  - name: ctr\n    folders: [ctr_lib]\n    version: '3.0'\n")
    root = f3_project(tmp_path / "Application")
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out), "--libraries", str(team)])
    assert packages(out)["ctr"]["software_packageVersion"] == "3.0"
    # The same list named in defaults.yaml, relative to it.
    write(no_user_config / "defaults.yaml", f"libraries: [{team}]\n")
    out2 = tmp_path / "out2"
    main(["scan", "--cubeide", str(root), "-o", str(out2)])
    assert packages(out2)["ctr"]["software_packageVersion"] == "3.0"


@needs_gcc
def test_cmsis_rtos2_wrapper_takes_the_package_version_from_the_ioc(tmp_path):
    root = f3_project(tmp_path / "Application")
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out), "--include-files"])
    wrapper = packages(out)["CMSIS-RTOS2 wrapper for FreeRTOS"]
    assert wrapper["software_packageVersion"] == "1.12.0"
    assert wrapper["software_packageUrl"] == "pkg:github/STMicroelectronics/STM32CubeF3@v1.12.0"
    row = evidence(out)["cmsis_os2.c"]
    assert (row["version_from"], row["evidence"], row["cve_check"]) == ("ioc", "package",
                                                                        "automatic")
    summary = summary_of(out)
    assert "| CMSIS-RTOS2 wrapper for FreeRTOS | 1.12.0 | third-party | package |" in summary
    assert "- CMSIS-RTOS2 wrapper for FreeRTOS:" not in summary  # off the check-by-hand list
    text = " ".join(notes(out, "CMSIS-RTOS2 wrapper for FreeRTOS"))
    assert "CMSIS-FreeRTOS version of these files is not known" in text
    assert ("CMSIS-RTOS2 wrapper for FreeRTOS", "CMSIS-FreeRTOS") in relations(out, "descendantOf")
    assert_valid_spdx(out)


def test_cmsis_rtos2_wrapper_outside_freertos_keeps_no_version(tmp_path):
    from types import SimpleNamespace
    from flashwarden.scan import Component, File, _ioc_versions
    wrapper = write(tmp_path / "Middlewares/CMSIS_RTOS_V2/cmsis_os2.c", "/* wrapper */\n")
    comp = Component("cmsis-rtos2-freertos", "CMSIS-RTOS2 wrapper for FreeRTOS", "third-party")
    comp.files[wrapper] = File(wrapper, "cmsis_os2.c", H["a"], None, "source", "third party")
    ioc = {"ProjectManager.FirmwarePackage": "STM32Cube FW_F3 V1.12.0"}
    _ioc_versions(SimpleNamespace(ioc=ioc), [comp])
    assert comp.version is None and "not taken from the package" in comp.notes[-1]
    # Inside FreeRTOS's folder it takes the package version; without an .ioc it does not.
    inside = write(tmp_path / "FreeRTOS/Source/CMSIS_RTOS_V2/cmsis_os2.c", "/* wrapper */\n")
    write(tmp_path / "FreeRTOS/Source/tasks.c", "\n")
    comp.files = {inside: File(inside, "cmsis_os2.c", H["a"], None, "source", "third party")}
    _ioc_versions(SimpleNamespace(ioc={}), [comp])
    assert comp.version is None
    _ioc_versions(SimpleNamespace(ioc=dict(ioc, **{"Mcu.IP0": "FREERTOS"})), [comp])
    assert (comp.version, comp.version_from, comp.evidence_level) == ("1.12.0", "ioc", "package")
    assert "enables FreeRTOS" in comp.notes[-1]


def test_evidence_level_for_package_versions_and_library_lists():
    def level(**fields):
        return scan.Component("k", "n", "third-party", **fields).evidence_level
    assert level(version="1.12.0", version_from="ioc") == "package"
    assert level(version="2.1", identity_from="library-list") == "declared"
    assert level(identity_from="library-list") == "partial"


def test_example_files_load():
    here = Path(__file__).parent.parent
    assert libraries.load_defaults(here / "defaults.example.yaml")["license"] == \
        "LicenseRef-Proprietary"
    (example,) = libraries.load([here / "library.example.yaml"])
    assert example.name == "c_lib" and len(example.files["ctr_lib/ramp/ramp.h"]) == 2
    assert scan.load_config(here / "flashwarden.example.yaml")["supplier"] == "Acme"


# --- the old name, MCUSBOM, still read after the rename to Flashwarden


@needs_gcc
def test_old_project_settings_file_is_still_read(tmp_path):
    root = f3_project(tmp_path / "Application")
    old = write(root / "mcusbom.yaml", "supplier: Old Corp\n")
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out)])
    summary = summary_of(out)
    assert f"- Supplier: Old Corp (from {libraries.shown(old)})" in summary
    assert "the old name (MCUSBOM); rename it to flashwarden.yaml" in summary
    # With both files, flashwarden.yaml wins and the old one is named as ignored.
    write(root / "flashwarden.yaml", "supplier: New Corp\n")
    out2 = tmp_path / "out2"
    main(["scan", "--cubeide", str(root), "-o", str(out2)])
    summary = summary_of(out2)
    assert "- Supplier: New Corp (from" in summary
    assert f"{libraries.shown(old)} is ignored because flashwarden.yaml is there" in summary
    # --settings names the file outright: no warning.
    out3 = tmp_path / "out3"
    main(["scan", "--cubeide", str(root), "-o", str(out3), "--settings", str(old)])
    assert "- Supplier: Old Corp (from" in summary_of(out3)
    assert "old name" not in summary_of(out3) and "is ignored" not in summary_of(out3)


@needs_gcc
def test_old_config_folder_is_read_until_the_new_one_exists(tmp_path, no_user_config):
    old = no_user_config.parent / "mcusbom"
    write(old / "defaults.yaml", "supplier: Example Drives\n")
    write(old / "libraries/c_lib.yaml", "name: c_lib\nversion: '9.9'\n")
    root = f3_project(tmp_path / "Application")
    out = tmp_path / "out"
    main(["scan", "--cubeide", str(root), "-o", str(out)])
    summary = summary_of(out)
    assert f"- Supplier: Example Drives (from {libraries.shown(old / 'defaults.yaml')})" in summary
    assert packages(out)["c_lib"]["software_packageVersion"] == "9.9"
    assert (f"your settings were read from {libraries.shown(old)}, the folder's old name "
            f"(MCUSBOM); move it to {libraries.shown(no_user_config)}") in summary
    # --no-defaults: nothing read from it, so no warning.
    out2 = tmp_path / "out2"
    main(["scan", "--cubeide", str(root), "-o", str(out2), "--no-defaults"])
    assert "old name" not in summary_of(out2)
    # Once ~/.config/flashwarden exists, only it is read.
    write(no_user_config / "defaults.yaml", "contact: fw@example.org\n")
    out3 = tmp_path / "out3"
    main(["scan", "--cubeide", str(root), "-o", str(out3)])
    summary = summary_of(out3)
    assert "- Supplier: not set" in summary and "- Contact: fw@example.org (from" in summary
    assert "old name" not in summary
    assert "c_lib" not in packages(out3) or (
        packages(out3)["c_lib"].get("software_packageVersion") != "9.9")


def test_active_config_folder(no_user_config):
    old = no_user_config.parent / "mcusbom"
    assert libraries.active_config_dir() == (no_user_config, False)
    old.mkdir()
    assert libraries.active_config_dir() == (old, True)
    no_user_config.mkdir()
    assert libraries.active_config_dir() == (no_user_config, False)


def test_library_command_writes_where_settings_are_read(tmp_path, no_user_config, capsys):
    folder = write(tmp_path / "proj/c_lib/ramp.c", "int ramp(void) { return 1; }\n").parent
    old = no_user_config.parent / "mcusbom"
    (old / "libraries").mkdir(parents=True)
    assert main(["library", "c_lib", "--folder", str(folder)]) == 0
    assert (old / "libraries/c_lib.yaml").is_file()
    assert "the folder's old name (MCUSBOM)" in capsys.readouterr().err
    assert not no_user_config.exists()
    no_user_config.mkdir()
    assert main(["library", "c_lib", "--folder", str(folder)]) == 0
    assert (no_user_config / "libraries/c_lib.yaml").is_file()
    assert "old name" not in capsys.readouterr().err


def test_old_fingerprint_files_are_still_read(tmp_path):
    import gzip

    target = tmp_path / "old.json.gz"
    with gzip.open(target, "wt", encoding="utf-8") as handle:
        json.dump({"format": "mcusbom-fingerprints/1",
                   "packages": {"freemodbus": {"releases": {"v1.6": 0}}}}, handle)
    assert fingerprints.load([target], bundled=False)["freemodbus"]["releases"] == {"v1.6": 0}
    assert fingerprints.load()["freemodbus"]["_from"] == "bundled with Flashwarden"


def test_project_settings_file_names(tmp_path):
    from flashwarden.cli import _project_settings

    assert _project_settings(None, tmp_path) == (None, [])
    given = tmp_path / "elsewhere.yaml"
    assert _project_settings(given, tmp_path) == (given, [])


@needs_gcc
def test_sbom_names_flashwarden_as_its_tool(project, tmp_path):
    from flashwarden import HOMEPAGE, __version__

    out = tmp_path / "out"
    main(["scan", "--cubeide", str(project), "-o", str(out)])
    text = (out / "firmware.spdx.json").read_text()
    assert "mcusbom" not in text.lower()
    graph = json.loads(text)["@graph"]
    assert any(e.get("type") == "Tool" and e.get("name") == f"flashwarden {__version__}"
               for e in graph)
    assert any(e.get("type") == "build_Build"
               and e["build_buildType"].startswith(f"{HOMEPAGE}/build/") for e in graph)
    assert any(str(e.get("spdxId", "")).startswith("https://spdx.org/spdxdocs/flashwarden-")
               for e in graph)
