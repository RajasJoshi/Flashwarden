# SPDX-License-Identifier: Apache-2.0
"""Evidence from a Make or CMake build: compile_commands.json, the compiler's
dependency files and the linker map.

compile_commands.json lists every compiled file with its object. CMake writes
it with CMAKE_EXPORT_COMPILE_COMMANDS=ON; for a Makefile, `bear -- make` or
`flashwarden check --make` writes it. Headers come from the .d files the
compiler writes (-MMD or -MD), or from .ninja_deps for a Ninja build. The
linker map says what reached the image, as for the other build systems.

Only reads files the build wrote. Nothing from the project is run.
"""

import json
import re
import shlex
from pathlib import Path

from . import gnu, ninja
from .cubeide import SOURCE_SUFFIXES, Build, Unit, _resolver, read_ioc

KINDS = ("make", "cmake")
# Words that run the compiler for another program: ccache gcc ..., distcc gcc ...
_LAUNCHERS = {"ccache", "sccache", "distcc", "icecc", "buildcache"}
# Options that take the next word as their value.
_WITH_VALUE = {"-o", "-MF", "-MT", "-MQ", "-I", "-include", "-imacros", "-isystem", "-iquote",
               "-idirafter", "-D", "-U", "-x", "-T", "-L", "-l", "-Xlinker", "-Xassembler",
               "-Xpreprocessor", "--sysroot", "-specs", "--specs", "-aux-info", "-dumpdir",
               "-dumpbase"}
_SKIP_FOLDERS = {"CMakeFiles", ".git", ".cache", "__pycache__"}


def cmake_cache(build_dir: Path) -> dict[str, str]:
    """CMakeCache.txt as NAME -> value."""
    text = (build_dir / "CMakeCache.txt").read_text("utf-8", "replace")
    return dict(re.findall(r"(?m)^([A-Za-z0-9_.-]+):[A-Z]+=(.*?)\r?$", text))


def arguments(entry: dict) -> list[str]:
    """The compiler's words of one compile_commands.json entry."""
    if isinstance(entry.get("arguments"), list):
        return [str(a) for a in entry["arguments"]]
    command = entry.get("command")
    if not isinstance(command, str):
        return []
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def option_value(words: list[str], name: str) -> str | None:
    """The value of the last `name VALUE` or `nameVALUE` option, e.g. -o or -MF."""
    found = None
    for i, word in enumerate(words):
        if word == name and i + 1 < len(words):
            found = words[i + 1]
        elif word.startswith(name) and len(word) > len(name) and name in ("-o", "-MF"):
            found = word[len(name):]
    return found


def source_word(words: list[str]) -> str | None:
    """The source file a compile names: the last word that is not an option."""
    found, skip = None, False
    for word in words[1:]:
        if skip:
            skip = False
            continue
        if word in _WITH_VALUE:
            skip = True
            continue
        if not word.startswith("-") and Path(word).suffix.lower() in SOURCE_SUFFIXES | {".sx"}:
            found = word
    return found


def compiles(words: list[str]) -> bool:
    """True for a command that compiles a file to an object (-c), not one that
    only preprocesses, writes assembly or lists dependencies."""
    return "-c" in words and not ({"-E", "-S", "-M", "-MM"} & set(words))


def common_defines(all_words: list[list[str]]) -> list[str]:
    """-D options every compile has, in the order of the first one."""
    sets = []
    for words in all_words:
        defines, take = [], False
        for word in words:
            if take:
                defines.append(word)
                take = False
            elif word == "-D":
                take = True
            elif word.startswith("-D"):
                defines.append(word[2:])
        sets.append(defines)
    if not sets:
        return []
    shared = set(sets[0]).intersection(*map(set, sets[1:]))
    return [d for d in dict.fromkeys(sets[0]) if d in shared]


def _cpu(all_words: list[list[str]]) -> str | None:
    found = {w.split("=", 1)[1] for words in all_words for w in words
             if w.startswith("-mcpu=")}
    return found.pop() if len(found) == 1 else None


def _search(folder: Path, pattern: str, depth: int = 4) -> list[Path]:
    """Files matching pattern up to depth folders down, without CMake's own
    folders and hidden ones."""
    found = []
    level = [folder]
    for _ in range(depth + 1):
        following = []
        for here in level:
            try:
                children = sorted(here.iterdir())
            except OSError:
                continue
            for child in children:
                if child.is_dir():
                    if child.name not in _SKIP_FOLDERS and not child.name.startswith("."):
                        following.append(child)
                elif child.match(pattern):
                    found.append(child)
        level = following
    return found


def _ioc_project_name(project_dir: Path) -> str | None:
    """The project name an STM32CubeMX .ioc gives, for a CubeMX Makefile project."""
    for ioc in sorted(project_dir.glob("*.ioc"))[:1]:
        match = re.search(r"(?m)^ProjectManager\.ProjectName=(.+?)\s*$",
                          ioc.read_text("utf-8", "replace"))
        if match:
            return match.group(1)
    return None


def _is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except OSError:
        return False


def _pick_map(build_dir: Path, map_file: Path | None, elf: Path | None,
              incomplete: list[str], objects: set[Path] = frozenset(),
              resolve=None) -> Path | None:
    if map_file is not None:
        if not map_file.is_file():
            raise ValueError(f"linker map not found: {map_file}")
        return map_file.resolve()
    if elf is not None:
        for candidate in (elf.with_suffix(".map"), elf.parent / (elf.name + ".map")):
            if candidate.is_file():
                return candidate.resolve()
    maps = _search(build_dir, "*.map")
    if len(maps) == 1:
        return maps[0].resolve()
    if maps and objects and resolve:
        # The map that names the most of the compiled objects is this build's.
        names = {o.name for o in objects}
        scores = []
        for candidate in maps[:20]:
            entries = gnu.parse_map(candidate.read_text("utf-8", "replace"))
            hits = set()
            for entry in entries:
                file, member = gnu.split_member(entry)
                if member in names or resolve(file) in objects:
                    hits.add(member or resolve(file))
            scores.append((len(hits), candidate))
        best = max(score for score, _ in scores)
        top = [c for score, c in scores if score == best]
        if best and len(top) == 1:
            return top[0].resolve()
    if maps:
        beside_elf = [m for m in maps if any(_is_elf(p) for p in
                                             (m.with_suffix(".elf"), m.with_suffix(""),
                                              m.with_suffix(".out")))]
        if len(beside_elf) == 1:
            return beside_elf[0].resolve()
        incomplete.append("several linker maps found ("
                          + ", ".join(m.name for m in maps[:4])
                          + "): choose one with --map")
        return None
    incomplete.append("linker map not found: link with -Wl,-Map=<file>.map, or give --map")
    return None


def _pick_elf(build_dir: Path, elf: Path | None, map_file: Path | None) -> Path | None:
    if elf is not None:
        if not elf.is_file():
            raise ValueError(f"ELF image not found: {elf}")
        return elf.resolve()
    if map_file is not None:
        stem = map_file.with_suffix("")
        for candidate in (stem.with_suffix(".elf"), stem, stem.with_suffix(".out"),
                          stem.with_suffix(".axf")):
            if candidate != map_file and _is_elf(candidate):
                return candidate.resolve()
    images = [p for p in _search(build_dir, "*.elf") if _is_elf(p)]
    return images[0].resolve() if len(images) == 1 else None


def _depfile(words: list[str], directory: Path, obj: Path, resolve) -> Path | None:
    """The .d file a compile wrote: -MF, else next to the object."""
    named = option_value(words, "-MF")
    if named:
        path = Path(named)
        path = resolve(str(directory / path)) if not path.is_absolute() else resolve(named)
        return path if path.is_file() else None
    for candidate in (obj.parent / (obj.name + ".d"), obj.with_suffix(".d")):
        if candidate.is_file():
            return candidate
    return None


def read_build(kind: str, folder: Path, compile_commands: Path | None = None,
               build_dir: Path | None = None, map_file: Path | None = None,
               elf: Path | None = None, path_map: list[tuple[str, str]] = ()) -> Build:
    """A Make project (folder: where make ran) or a CMake build folder.

    compile_commands: the file, if not the usual one; build_dir (Make): where
    the objects, map and ELF are, if not the project folder."""
    if kind not in KINDS:
        raise ValueError(f"unknown build system {kind!r}")
    folder = folder.resolve()
    if not folder.is_dir():
        raise ValueError(f"not a folder: {folder}")
    warnings: list[str] = []
    incomplete: list[str] = []
    cache: dict[str, str] = {}
    if kind == "cmake":
        if build_dir is not None:
            raise ValueError("--build-dir is for --make: with --cmake, give the build folder")
        if not (folder / "CMakeCache.txt").is_file():
            raise ValueError(f"{folder} has no CMakeCache.txt, so it is not a CMake build "
                             "folder: configure and build the project first")
        build_dir = folder
        resolve = _resolver(build_dir, list(path_map))
        cache = cmake_cache(build_dir)
        home = cache.get("CMAKE_HOME_DIRECTORY")
        project_dir = resolve(home) if home else build_dir
        if home and not project_dir.is_dir():
            incomplete.append("the project's source folder is not on this machine "
                              "(see --path-map)")
        name = cache.get("CMAKE_PROJECT_NAME") or project_dir.name
        config = cache.get("CMAKE_BUILD_TYPE") or "cmake"
        default_commands = build_dir / "compile_commands.json"
        hint = ("configure the build with -DCMAKE_EXPORT_COMPILE_COMMANDS=ON "
                "(or set it in CMakeLists.txt) and build again")
    else:
        project_dir = folder
        build_dir = (build_dir or folder).resolve()
        resolve = _resolver(build_dir, list(path_map))
        name = _ioc_project_name(project_dir) or project_dir.name
        config = "make"
        default_commands = next((p / "compile_commands.json" for p in (project_dir, build_dir)
                                 if (p / "compile_commands.json").is_file()),
                                project_dir / "compile_commands.json")
        hint = ("make one with `bear -- make` (https://github.com/rizsotto/Bear), or run "
                "`flashwarden check --make`, which writes it")
    commands_file = (compile_commands or default_commands).resolve()
    if not commands_file.is_file():
        raise ValueError(f"compile_commands.json not found at {commands_file}: {hint}")
    try:
        entries = json.loads(commands_file.read_text("utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"{commands_file.name} is not valid JSON: {error}") from None
    if not isinstance(entries, list):
        raise ValueError(f"{commands_file.name}: expected a list of compile commands")

    ninja_log = build_dir / ".ninja_deps"
    ninja_deps: dict[Path, list[str]] = {}
    if ninja_log.is_file():
        ninja_deps = {resolve(k): v for k, v in ninja.read_deps(ninja_log).items()}

    records = []  # (words, directory, raw source, source, object)
    seen: set[Path] = set()
    skipped = 0
    for entry in entries:
        if not isinstance(entry, dict) or "file" not in entry or "directory" not in entry:
            raise ValueError(f"{commands_file.name}: each entry needs 'directory' and 'file'")
        words = arguments(entry)
        while words and Path(words[0]).name in _LAUNCHERS:
            words = words[1:]
        if not words or not compiles(words):
            skipped += 1
            continue
        directory = resolve(str(entry["directory"]))
        raw_source = str(entry["file"])
        source = resolve(raw_source if Path(raw_source).is_absolute()
                         else str(directory / raw_source))
        output = entry.get("output") or option_value(words, "-o")
        if output:
            obj = Path(output) if Path(output).is_absolute() else directory / output
        else:  # gcc -c x.c writes x.o in the working folder
            obj = directory / (Path(raw_source).stem + ".o")
        obj = resolve(str(obj))
        if obj not in seen:
            seen.add(obj)
            records.append((words, directory, source, obj))
    unit_objects = {obj for *_, obj in records}

    picked_map = _pick_map(build_dir, map_file, elf, incomplete, unit_objects, resolve)
    picked_elf = _pick_elf(build_dir, elf, picked_map)
    sizes: dict[tuple[Path, str | None], int] = {}
    if picked_map:
        for entry, size in gnu.parse_map(picked_map.read_text("utf-8", "replace")).items():
            file, member = gnu.split_member(entry)
            if "ltrans" in Path(file).name:
                incomplete.append("link-time optimisation hides which objects were linked")
            sizes[(resolve(file), member)] = size

    def in_project(path: Path) -> bool:
        return any(path == p or p in path.parents for p in (build_dir, project_dir))

    # Members of archives the project's folders hold, by object name.
    members: dict[str, list[Path]] = {}
    for (file, member), size in sizes.items():
        if member and in_project(file):
            members.setdefault(member, []).append(file)

    units: list[Unit] = []
    used_words: list[list[str]] = []
    taken: set[tuple[Path, str]] = set()  # archive members a compiled object accounts for
    no_deps, ambiguous = 0, []
    for words, directory, source, obj in records:
        if source.suffix.lower() not in SOURCE_SUFFIXES | {".sx"}:
            continue
        used_words.append(words)

        linked = None
        if sizes:
            linked = sizes.get((obj, None), 0)
            archives = members.get(obj.name, [])
            target = re.search(r"/CMakeFiles/([^/]+)\.dir/", obj.as_posix())
            if target and len(set(archives)) > 1:
                named = [a for a in archives if a.name in (f"lib{target.group(1)}.a",
                                                           f"{target.group(1)}.a")]
                archives = named or archives
            if len(set(archives)) == 1:
                archive = archives[0]
                linked += sizes[(archive, obj.name)]
                taken.add((archive, obj.name))
            elif len(set(archives)) > 1:
                ambiguous.append(obj.name)

        depfile = _depfile(words, directory, obj, resolve)
        if depfile:
            paths = [resolve(p) if Path(p).is_absolute() else resolve(str(directory / p))
                     for p in gnu.parse_depfile(depfile.read_text("utf-8", "replace"))]
        elif obj in ninja_deps:
            paths = [resolve(p) if Path(p).is_absolute() else resolve(str(build_dir / p))
                     for p in ninja_deps[obj]]
        else:
            paths = []
            if source.suffix != ".s" or "assembler-with-cpp" in words:
                no_deps += 1  # plain .s is not preprocessed, so it has no headers
        headers = list(dict.fromkeys(p for p in paths if p != source))
        for path in [source, *headers]:
            if not path.is_file():
                incomplete.append(f"file used by the build is missing: {path.name}")
        if source.suffix.lower() in (".cpp", ".cc", ".cxx"):
            warnings.append(f"{source.name}: C++ is listed but not yet analysed")
        if source.is_file() and obj.is_file() and source.stat().st_mtime > obj.stat().st_mtime + 1:
            warnings.append(f"{source.name} changed after it was compiled; rebuild before release")
        units.append(Unit(obj.name, source, headers, linked))

    if not units:
        raise ValueError(f"{commands_file.name} lists no compiled C or assembly source")
    if no_deps:
        warnings.append(f"{no_deps} compiled file(s) have no dependency file, so their headers "
                        "are unknown: compile with -MMD (or -MD)")
    if ambiguous:
        warnings.append("object names found in more than one of the project's libraries, so "
                        "their bytes in the image are not counted: "
                        + ", ".join(sorted(set(ambiguous))[:5]))
    if sizes and not any(u.linked_bytes for u in units):
        incomplete.append("the linker map shows no compiled object in the image: wrong map "
                          "file, or the paths do not match (see --path-map)")
    # Archives: those the project built (a member is a compiled object) count
    # through their objects; any other archive is a library the link used.
    built = {archive for archive, _ in taken}
    libraries: dict[str, tuple[Path | None, int]] = {}
    loose: dict[str, tuple[Path | None, int | None]] = {}
    for (file, member), size in sizes.items():
        if member and file not in built:
            known_size = libraries.get(file.name, (None, 0))[1]
            libraries[file.name] = (file if file.is_file() else None, known_size + size)
        elif member and (file, member) not in taken and size:
            key = f"{file.name}({member})"
            loose[key] = (None, (loose.get(key, (None, 0))[1] or 0) + size)
        elif member is None and size and file not in unit_objects:
            old = loose.get(file.name, (None, 0))[1] or 0
            loose[file.name] = (file if file.is_file() else None, old + size)

    outputs: list[Path] = []
    if picked_elf:
        stem = picked_elf.with_suffix("") if picked_elf.suffix else picked_elf
        outputs = [picked_elf] + [p for p in (stem.with_suffix(f".{e}")
                                              for e in ("bin", "hex", "srec"))
                                  if p.is_file() and p != picked_elf]
    else:
        incomplete.append("ELF image not found: give --elf")
    ioc = read_ioc(project_dir) if project_dir.is_dir() else {}
    settings = {"artifact": (picked_elf.with_suffix("").name if picked_elf else name),
                "defines": common_defines(used_words), "includes": [],
                "mcu": ioc.get("Mcu.UserName"), "cpu": _cpu(used_words),
                "build_system": "CMake" if kind == "cmake" else "Make"}
    if kind == "cmake" and cache.get("CMAKE_GENERATOR"):
        settings["generator"] = cache["CMAKE_GENERATOR"]
    if skipped:
        warnings.append(f"{skipped} entr{'y' if skipped == 1 else 'ies'} in "
                        f"{commands_file.name} compile nothing to an object and were left out")
    return Build(project_dir, build_dir, name, config, settings, units, libraries, outputs,
                 gnu.elf_compilers(picked_elf) if picked_elf else [], ioc,
                 sorted(set(warnings)), list(dict.fromkeys(incomplete)), [], kind,
                 objects=loose)
