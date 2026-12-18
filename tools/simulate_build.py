#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""TEST HELPER: compile a CubeIDE project with plain arm-none-eabi-gcc.

Writes the files a managed build leaves behind (.d, objects.list, .map, .elf)
so the scanner can be tested without the IDE. It is not CubeIDE: it reads the
settings from .cproject and runs the compiler itself, never the project's
makefiles. Paths in its .d files are absolute (the IDE writes relative ones).

usage: simulate_build.py PROJECT_DIR CONFIG SOURCE_ENTRY...
       SOURCE_ENTRY is NAME=PATH (linked folder) or a path inside the project.
       Use --exclude TEXT to skip files whose path contains TEXT.
"""

import argparse
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from flashwarden import cubeide  # noqa: E402

CPU = {"F3": ["-mcpu=cortex-m4", "-mfpu=fpv4-sp-d16", "-mfloat-abi=hard", "-mthumb"],
       "H5": ["-mcpu=cortex-m33", "-mfpu=fpv5-sp-d16", "-mfloat-abi=hard", "-mthumb"]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("project", type=Path)
    parser.add_argument("config")
    parser.add_argument("sources", nargs="+")
    parser.add_argument("--exclude", action="append", default=[])
    args = parser.parse_args()

    project = args.project.resolve()
    build = project / args.config
    config = cubeide._configurations(project)[args.config]
    settings = cubeide.read_settings(config, cubeide.read_project_name(project))
    cpu = CPU[settings["mcu"][5:7]]
    flags = cpu + ["-Os", "-ffunction-sections", "-fdata-sections", "--specs=nano.specs"]
    flags += [f"-D{d}" for d in settings["defines"]]
    flags += [f"-I{(build / i).resolve()}" for i in settings["includes"]]

    objects = []
    for entry in args.sources:
        name, _, folder = entry.partition("=")
        folder = Path(folder).resolve() if folder else project / name
        for source in sorted(folder.rglob("*")):
            if source.suffix not in (".c", ".s") or any(x in source.as_posix() for x in args.exclude):
                continue
            obj = build / name / source.relative_to(folder).with_suffix(".o")
            obj.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["arm-none-eabi-gcc", *flags,
                            *(["-x", "assembler-with-cpp"] if source.suffix == ".s" else []),
                            "-MMD", "-MP", "-MF", str(obj.with_suffix(".d")), "-MT", str(obj),
                            "-c", str(source), "-o", str(obj)],
                           check=True, cwd=tempfile.gettempdir())
            objects.append(obj)

    listing = build / "objects.list"
    listing.write_text("".join(f'"./{o.relative_to(build).as_posix()}"\n' for o in objects))
    artifact = settings["artifact"]
    script = next(project.glob("*FLASH*.ld"))
    subprocess.run(["arm-none-eabi-gcc", *cpu, "--specs=nano.specs", "--specs=nosys.specs",
                    f"-T{script}", "-Wl,--gc-sections", f"-Wl,-Map={build / (artifact + '.map')}",
                    "-o", str(build / (artifact + ".elf")), *map(str, objects)],
                   check=True, cwd=tempfile.gettempdir())
    subprocess.run(["arm-none-eabi-objcopy", "-O", "srec", str(build / (artifact + ".elf")),
                    str(build / (artifact + ".srec"))], check=True, cwd=tempfile.gettempdir())
    (build / "makefile").write_text("# placeholder written by simulate_build.py\n")
    print(f"built {len(objects)} objects -> {build / (artifact + '.elf')}")


if __name__ == "__main__":
    main()
