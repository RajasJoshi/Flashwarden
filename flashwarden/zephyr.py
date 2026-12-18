# SPDX-License-Identifier: Apache-2.0
"""Evidence from a Zephyr build folder (CMake with Ninja).

Reads compile_commands.json, .ninja_deps, the linker map, zephyr_modules.txt
and build_info.yml. Nothing from the build or the Zephyr tree is run.
"""

import json
import re
from pathlib import Path

import yaml

from . import gnu, ninja
from .cubeide import SOURCE_SUFFIXES, Build, Unit, _resolver
from .identify import Found


def domains(build_dir: Path) -> list[tuple[str, Path]]:
    """[(name, folder)] for a sysbuild tree, else the folder itself."""
    listing = build_dir / "domains.yaml"
    if not listing.is_file():
        return [("", build_dir)]
    data = yaml.safe_load(listing.read_text("utf-8"))
    found = []
    for entry in data["domains"]:
        name = str(entry["name"])
        if not re.fullmatch(r"[\w.-]+", name) or name.startswith("."):
            raise ValueError(f"domains.yaml: unexpected image name {name!r}")
        folder = Path(entry["build_dir"])
        found.append((name, folder if folder.is_dir() else build_dir / name))
    return found


def _cache(build_dir: Path) -> dict[str, str]:
    text = (build_dir / "CMakeCache.txt").read_text("utf-8", "replace")
    return dict(re.findall(r"(?m)^([A-Za-z0-9_]+):[A-Z]+=(.*?)\r?$", text))


def _kconfig(build_dir: Path) -> dict[str, str]:
    path = build_dir / "zephyr" / ".config"
    if not path.is_file():
        return {}
    return dict(re.findall(r'(?m)^(CONFIG_\w+)="?([^"\r\n]*)"?', path.read_text("utf-8", "replace")))


def zephyr_version(base: Path) -> str | None:
    try:
        text = (base / "VERSION").read_text("utf-8")
    except OSError:
        return None
    parts = dict(re.findall(r"(?m)^(\w+)[ \t]*=[ \t]*(\S*)", text))
    try:
        version = ".".join(parts[k] for k in ("VERSION_MAJOR", "VERSION_MINOR", "PATCHLEVEL"))
    except KeyError:
        return None
    return version + (f"-{parts['EXTRAVERSION']}" if parts.get("EXTRAVERSION") else "")


def _module(name: str, root: Path) -> Found:
    """A module, with the CPE and PURL it declares for vulnerability tracking."""
    cpe = purl = None
    try:
        meta = yaml.safe_load((root / "zephyr" / "module.yml").read_text("utf-8")) or {}
        for reference in (meta.get("security") or {}).get("external-references") or []:
            if str(reference).startswith("cpe:2.3:"):
                cpe = cpe or str(reference)
            elif str(reference).startswith("pkg:"):
                purl = purl or str(reference)
    except (OSError, yaml.YAMLError, AttributeError):
        pass
    version = None
    if purl and "@" in purl:
        version = purl.split("@", 1)[1].split("?")[0].lstrip("vV")
    how = "Zephyr module" + ("; version from its declared PURL" if version else "")
    return Found(f"zephyr-module-{name}", name, root, version, purl=purl, cpe=cpe, evidence=how,
                 identity_from="metadata")


def _modules(build_dir: Path, resolve) -> list[Found]:
    listing = build_dir / "zephyr_modules.txt"
    if not listing.is_file():
        return []
    pairs = re.findall(r'(?m)^"([^"]+)":"([^"]+)":', listing.read_text("utf-8", "replace"))
    return [_module(name, resolve(path)) for name, path in pairs]


def read_build(build_dir: Path, path_map: list[tuple[str, str]] = ()) -> Build:
    build_dir = build_dir.resolve()
    commands_file = build_dir / "compile_commands.json"
    if not commands_file.is_file() or not (build_dir / "CMakeCache.txt").is_file():
        raise ValueError(f"{build_dir} is not a built Zephyr folder")
    resolve = _resolver(build_dir, list(path_map))
    cache, kconfig = _cache(build_dir), _kconfig(build_dir)
    warnings: list[str] = []
    incomplete: list[str] = []

    info = {}
    if (build_dir / "build_info.yml").is_file():
        info = yaml.safe_load((build_dir / "build_info.yml").read_text("utf-8")) or {}
    app = ((info.get("cmake") or {}).get("application") or {}).get("source-dir") \
        or cache.get("APPLICATION_SOURCE_DIR") or cache.get("CMAKE_HOME_DIRECTORY")
    if not app or not cache.get("ZEPHYR_BASE"):
        raise ValueError("cannot find the application or ZEPHYR_BASE in the build folder")
    app_dir, base = resolve(app), resolve(cache["ZEPHYR_BASE"])
    if not base.is_dir():
        incomplete.append("the Zephyr tree is not available on this machine (see --path-map)")

    version = zephyr_version(base)
    zephyr = Found("zephyr", "Zephyr", base, version, "Zephyr Project",
                   "pkg:github/zephyrproject-rtos/zephyr" + (f"@v{version}" if version else ""),
                   f"cpe:2.3:o:zephyrproject:zephyr:{version}:*:*:*:*:*:*:*"
                   if version and "-" not in version else None,
                   "VERSION file" if version else "ZEPHYR_BASE",
                   identity_from="metadata", version_from="files" if version else None)
    known = [zephyr] + _modules(build_dir, resolve)

    ninja_log = build_dir / ".ninja_deps"
    deps: dict[Path, list[str]] = {}
    if ninja_log.is_file():
        deps = {resolve(k): v for k, v in ninja.read_deps(ninja_log).items()}
    else:
        incomplete.append(".ninja_deps missing: headers are unknown (Ninja builds only)")

    map_file = build_dir / "zephyr" / (kconfig.get("CONFIG_KERNEL_BIN_NAME", "zephyr") + ".map")
    sizes: dict[tuple[Path, str | None], int] = {}
    if map_file.is_file():
        for entry, size in gnu.parse_map(map_file.read_text("utf-8", "replace")).items():
            file, member = gnu.split_member(entry)
            if "ltrans" in Path(file).name:
                incomplete.append("link-time optimisation hides which objects were linked")
            sizes[(resolve(file), member)] = size
    else:
        incomplete.append("linker map not found: cannot tell what is linked")

    def in_build(path: Path) -> bool:
        return build_dir in path.parents

    # Archive members the build made, found by library name and object name.
    members: dict[tuple[str, str], int] = {}
    for (file, member), size in sizes.items():
        if member and in_build(file):
            members[(file.name, member)] = members.get((file.name, member), 0) + size

    units, built_archives, missing_headers = [], set(), 0
    unit_objects: set[Path] = set()
    for entry in json.loads(commands_file.read_text("utf-8")):
        output = entry.get("output")
        if not output:
            match = re.search(r"\s-o\s+(\S+)", entry.get("command", ""))
            output = match.group(1) if match else None
        if not output:
            incomplete.append("compile_commands.json does not name an object file")
            continue
        folder = resolve(entry["directory"])
        obj = Path(output) if Path(output).is_absolute() else folder / output
        obj = obj.resolve()
        unit_objects.add(obj)
        source = resolve(str(folder / entry["file"]) if not Path(entry["file"]).is_absolute()
                         else entry["file"])
        if source.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        linked = None
        if sizes:
            linked = sizes.get((obj, None), 0)
            match = re.search(r"/CMakeFiles/([^/]+)\.dir/", obj.as_posix())
            if match:
                archive = f"lib{match.group(1)}.a"
                built_archives.add(archive)
                linked += members.get((archive, obj.name), 0)
        recorded = deps.get(obj)
        if recorded is None and deps:
            missing_headers += 1
        headers = [p for p in (resolve(x) for x in recorded or []) if p != source]
        if not source.is_file():
            incomplete.append(f"file used by the build is missing: {source.name}")
        units.append(Unit(obj.name, source, headers, linked))

    if not units:
        raise ValueError("no compiled sources listed in compile_commands.json")
    if missing_headers:
        warnings.append(f"{missing_headers} object(s) have no recorded headers")
    if sizes and not any(u.linked_bytes for u in units):
        incomplete.append("the linker map shows no object in the image (see --path-map)")

    # Archives the build did not make itself: C library, libgcc, vendor blobs.
    libraries: dict[str, tuple[Path | None, int]] = {}
    for (file, member), size in sizes.items():
        if member and not (in_build(file) and file.name in built_archives):
            known_size = libraries.get(file.name, (None, 0))[1]
            libraries[file.name] = (file if file.is_file() else None, known_size + size)

    # Objects linked on their own that no compile command made: crt files and the like.
    loose: dict[str, tuple[Path | None, int | None]] = {}
    for (file, member), size in sizes.items():
        if member is None and size and file not in unit_objects:
            old = loose.get(file.name, (None, 0))[1] or 0
            loose[file.name] = (file if file.is_file() else None, old + size)

    stem = map_file.with_suffix("")
    outputs = [p for p in (stem.with_suffix(f".{e}") for e in ("elf", "bin", "hex")) if p.is_file()]
    elf = next((p for p in outputs if p.suffix == ".elf"), None)
    if elf is None:
        incomplete.append("ELF image not found")

    settings = {"artifact": stem.name, "defines": [], "includes": [],
                "board": kconfig.get("CONFIG_BOARD_TARGET") or kconfig.get("CONFIG_BOARD"),
                "mcu": kconfig.get("CONFIG_SOC")}
    return Build(app_dir, build_dir, app_dir.name, "zephyr", settings, units, libraries, outputs,
                 gnu.elf_compilers(elf) if elf else [], {}, warnings,
                 list(dict.fromkeys(incomplete)), known, "zephyr-cmake", objects=loose)
