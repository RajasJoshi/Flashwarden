# SPDX-License-Identifier: Apache-2.0
"""Evidence from an STM32CubeIDE managed build.

Only reads files the IDE and the build wrote. Nothing from the project is run.
"""

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from . import gnu

SOURCE_SUFFIXES = {".c", ".s", ".cpp", ".cc", ".cxx"}


@dataclass
class Unit:
    """One object file and what it was compiled from."""

    obj: str
    source: Path | None
    headers: list[Path] = field(default_factory=list)
    linked_bytes: int | None = None


@dataclass
class Build:
    project_dir: Path
    build_dir: Path
    name: str
    config: str
    settings: dict
    units: list[Unit]
    libraries: dict[str, tuple[Path | None, int]]  # archive name -> (path, bytes)
    outputs: list[Path]
    compilers: list[str]
    ioc: dict[str, str]
    warnings: list[str]
    incomplete: list[str]
    known: list = field(default_factory=list)  # component roots the build names
    build_type: str = "cubeide-managed"
    # Object files the linker used that no compiled source accounts for:
    # name -> (path if present, bytes in the image or None without a map)
    objects: dict[str, tuple[Path | None, int | None]] = field(default_factory=dict)


def _resolver(base: Path, path_map: list[tuple[str, str]]):
    def resolve(raw: str) -> Path:
        text = raw.replace("\\", "/")
        for old, new in path_map:
            old = old.replace("\\", "/").rstrip("/")
            if text == old or text.startswith(old + "/"):
                text = new.rstrip("/") + text[len(old):]
                break
        path = Path(text)
        return (path if path.is_absolute() else base / path).resolve()

    return resolve


def read_project_name(project_dir: Path) -> str:
    try:
        name = ET.parse(project_dir / ".project").getroot().findtext("name")
    except (OSError, ET.ParseError):
        name = None
    return name or project_dir.resolve().name


def _configurations(project_dir: Path) -> dict[str, ET.Element]:
    root = ET.parse(project_dir / ".cproject").getroot()
    return {
        c.get("name"): c
        for c in root.iter("configuration")
        if c.get("name") and c.get("artifactName") is not None
    }


def read_settings(config: ET.Element, project_name: str) -> dict:
    settings = {"artifact": config.get("artifactName", "").replace("${ProjName}", project_name),
                "defines": [], "includes": []}
    for option in config.iter("option"):
        kind = option.get("superClass", "")
        value = option.get("value", "")
        if kind.endswith(".option.target_mcu"):
            settings["mcu"] = value
        elif kind.endswith(".option.target_board"):
            settings["board"] = value
        elif kind.endswith(".option.internal.toolchain.version"):
            settings["toolchain_version_setting"] = value
        elif kind.endswith(".c.compiler.option.definedsymbols"):
            settings["defines"] = [v.get("value") for v in option.findall("listOptionValue")]
        elif kind.endswith(".c.compiler.option.includepaths"):
            settings["includes"] = [v.get("value") for v in option.findall("listOptionValue")]
        elif kind.endswith(".c.compiler.option.optimization.level"):
            settings["optimization"] = value.rsplit(".", 1)[-1]
    return settings


def read_ioc(project_dir: Path) -> dict[str, str]:
    values = {}
    for ioc in sorted(project_dir.glob("*.ioc"))[:1]:
        for line in ioc.read_text("utf-8", "replace").splitlines():
            key, sep, value = line.partition("=")
            if sep and key in ("ProjectManager.FirmwarePackage", "MxCube.Version", "Mcu.UserName"):
                values[key] = value.strip()
    return values


def _object_list(build_dir: Path) -> list[str]:
    """Objects handed to the linker: objects.list, else OBJS from subdir.mk."""
    listing = build_dir / "objects.list"
    if listing.is_file():
        lines = listing.read_text("utf-8", "replace").splitlines()
        return [x.strip().strip('"').replace("\\ ", " ") for x in lines if x.strip()]
    objects = []
    for fragment in sorted(build_dir.rglob("subdir.mk")):
        text = fragment.read_text("utf-8", "replace")
        for block in re.findall(r"^OBJS \+= \\\n((?:.*\\\n)*.*)", text, re.M):
            objects += re.findall(r"(\S+\.o)\b", block)
    return objects


def pick_configuration(project_dir: Path, wanted: str | None) -> str:
    names = list(_configurations(project_dir))
    if wanted:
        if wanted not in names:
            raise ValueError(f"no configuration '{wanted}' in .cproject (has: {', '.join(names)})")
        return wanted
    built = [n for n in names if (project_dir / n / "makefile").is_file()]
    if len(built) != 1:
        raise ValueError("choose a configuration with --config; built: "
                         + (", ".join(built) or "none"))
    return built[0]


def read_build(project_dir: Path, config: str | None = None, build_dir: Path | None = None,
               path_map: list[tuple[str, str]] = ()) -> Build:
    project_dir = project_dir.resolve()
    if not (project_dir / ".cproject").is_file():
        raise ValueError(f"{project_dir} has no .cproject, so it is not a CubeIDE project")
    config = pick_configuration(project_dir, config)
    build_dir = (build_dir or project_dir / config).resolve()
    name = read_project_name(project_dir)
    settings = read_settings(_configurations(project_dir)[config], name)
    warnings: list[str] = []
    incomplete: list[str] = []
    resolve = _resolver(build_dir, list(path_map))

    objects = _object_list(build_dir)
    if not objects:
        raise ValueError(f"no build found in {build_dir}: build the project first")
    if not (build_dir / "objects.list").is_file():
        warnings.append("objects.list missing; object list taken from subdir.mk files")

    sizes: dict[Path, int] = {}
    libraries: dict[str, tuple[Path | None, int]] = {}
    maps = sorted(build_dir.glob("*.map"))
    preferred = build_dir / f"{settings['artifact']}.map"
    map_file = preferred if preferred in maps else (maps[0] if len(maps) == 1 else None)
    if map_file:
        for entry, size in gnu.parse_map(map_file.read_text("utf-8", "replace")).items():
            file, member = gnu.split_member(entry)
            if member:
                path = resolve(file)
                key = path.name
                libraries[key] = (path if path.is_file() else None,
                                  libraries.get(key, (None, 0))[1] + size)
            else:
                if "ltrans" in Path(file).name:
                    incomplete.append("link-time optimisation hides which objects were linked")
                sizes[resolve(file)] = size
    else:
        incomplete.append("linker map not found: cannot tell what is linked or which "
                          "libraries are used")

    units = []
    loose: dict[str, tuple[Path | None, int | None]] = {}
    listed = {resolve(o) for o in objects}
    for path, size in sizes.items():
        if path not in listed and size:  # toolchain startup objects, others the link adds
            old = loose.get(path.name, (None, 0))[1] or 0
            loose[path.name] = (path if path.is_file() else None, old + size)
    for obj in objects:
        obj_path = resolve(obj)
        if obj_path.suffix not in (".o", ".obj"):
            continue
        dep = obj_path.with_suffix(".d")
        linked = sizes.get(obj_path, 0) if map_file else None
        if not dep.is_file():
            incomplete.append(f"no dependency file for {obj}: prebuilt object or partial build")
            units.append(Unit(obj, None, linked_bytes=linked))
            if linked is None or linked:
                old = loose.get(obj_path.name, (None, 0))[1]
                loose[obj_path.name] = (obj_path if obj_path.is_file() else None,
                                        None if linked is None else (old or 0) + linked)
            continue
        paths = [resolve(p) for p in gnu.parse_depfile(dep.read_text("utf-8", "replace"))]
        source = next((p for p in paths if p.suffix.lower() in SOURCE_SUFFIXES), None)
        if source is None:
            incomplete.append(f"{dep.name} names no source file")
        headers = [p for p in paths if p != source]
        for path in paths:
            if not path.is_file():
                incomplete.append(f"file used by the build is missing: {path.name}")
        if source and source.suffix.lower() in (".cpp", ".cc", ".cxx"):
            warnings.append(f"{source.name}: C++ is listed but not yet analysed")
        if source and source.is_file() and obj_path.is_file() \
                and source.stat().st_mtime > obj_path.stat().st_mtime + 1:
            warnings.append(f"{source.name} changed after it was compiled; rebuild before release")
        units.append(Unit(obj, source, headers, linked))

    if map_file and units and not any(u.linked_bytes for u in units):
        incomplete.append("the linker map shows no object in the image: wrong map file, "
                          "or the paths do not match (see --path-map)")

    outputs = [build_dir / f"{settings['artifact']}.{ext}" for ext in ("elf", "bin", "hex", "srec")]
    outputs = [p for p in outputs if p.is_file()]
    elf = next((p for p in outputs if p.suffix == ".elf"), None)
    if elf is None:
        incomplete.append("ELF image not found")
    compilers = gnu.elf_compilers(elf) if elf else []

    return Build(project_dir, build_dir, name, config, settings, units, libraries, outputs,
                 compilers, read_ioc(project_dir), sorted(set(warnings)),
                 list(dict.fromkeys(incomplete)), objects=loose)
