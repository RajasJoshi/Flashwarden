# SPDX-License-Identifier: Apache-2.0
"""Your own settings and libraries, kept once for every project.

defaults.yaml holds the supplier, contact and licence of your code. Library
files describe libraries you copy into projects (name, where it came from,
licence, optional version) with the folder names and file hashes that
recognise them, so a project needs no flashwarden.yaml just to name them.
"""

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_KEYS = {"supplier", "contact", "license", "copyright_holders", "libraries"}
LIBRARY_KEYS = {"name", "folders", "version", "supplier", "license", "purl", "cpe", "source",
                "copied_on", "files"}
CODE_SUFFIXES = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".s", ".asm", ".inc"}
SHA256 = re.compile(r"[0-9a-f]{64}")


OLD_NAME = "mcusbom"  # the tool's name before 0.3.5; its files are still read


def _config_base() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or ""
    return Path(base) if base.strip() and Path(base).is_absolute() else Path.home() / ".config"


def config_dir() -> Path:
    """~/.config/flashwarden, or $XDG_CONFIG_HOME/flashwarden."""
    return _config_base() / "flashwarden"


def legacy_config_dir() -> Path:
    """~/.config/mcusbom: the folder's name before the tool became Flashwarden."""
    return _config_base() / OLD_NAME


def active_config_dir() -> tuple[Path, bool]:
    """The folder your defaults and libraries are read from and written to, and
    whether it is the old one. The old folder is used only while the new one
    does not exist."""
    new, old = config_dir(), legacy_config_dir()
    if not new.exists() and old.is_dir():
        return old, True
    return new, False


def legacy_folder_note(folder: Path) -> str:
    return (f"your settings were read from {shown(folder)}, the folder's old name (MCUSBOM); "
            f"move it to {shown(config_dir())} to use the new name")


def shown(path: Path) -> str:
    """A path for people: under your home folder as ~/..."""
    try:
        return "~/" + path.resolve().relative_to(Path.home().resolve()).as_posix()
    except ValueError:
        return str(path)


def load_defaults(path: Path) -> dict:
    """Read defaults.yaml. Its library paths are relative to the file."""
    from .scan import _LICENSE, _text_field  # scan imports this module

    data = yaml.safe_load(path.read_text("utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{shown(path)}: expected a mapping at the top level")
    unknown = set(data) - DEFAULT_KEYS
    if unknown:
        raise ValueError(f"{shown(path)}: unknown keys: {', '.join(sorted(unknown))} "
                         f"(allowed: {', '.join(sorted(DEFAULT_KEYS))})")
    try:
        out = {k: _text_field("defaults", data, k) for k in ("supplier", "contact", "license")}
        if out["license"] and not _LICENSE.fullmatch(out["license"]):
            raise ValueError("license must be an SPDX licence expression")
        holders = data.get("copyright_holders")
        if holders is not None:
            if isinstance(holders, str):
                holders = [holders]
            if not isinstance(holders, list) or not all(isinstance(h, str) and h.strip()
                                                        for h in holders):
                raise ValueError("'copyright_holders' must be a list of names")
            out["copyright_holders"] = [h.strip() for h in holders]
        if "libraries" in data:
            paths = data["libraries"] or []
            if isinstance(paths, str):
                paths = [paths]
            if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
                raise ValueError("'libraries' must be a list of library files or folders")
            out["libraries"] = [path.parent / Path(p).expanduser() for p in paths]
    except ValueError as error:
        raise ValueError(f"{shown(path)}: {error}") from None
    return {k: v for k, v in out.items() if v is not None}


@dataclass
class Library:
    name: str
    folders: list[str]
    declared_in: Path
    version: str | None = None
    supplier: str | None = None
    license: str | None = None
    purl: str | None = None
    cpe: str | None = None
    source: str | None = None
    copied_on: str | None = None
    files: dict[str, list[str]] = field(default_factory=dict)  # path in it -> SHA-256s

    @property
    def hashes(self) -> set[str]:
        return {h for values in self.files.values() for h in values}


def _check_library(entry, where: str, declared_in: Path) -> Library:
    from .scan import _LICENSE, _approximate_date, _text_field

    if not isinstance(entry, dict):
        raise ValueError(f"{where}: expected a mapping")
    unknown = set(entry) - LIBRARY_KEYS
    if unknown:
        raise ValueError(f"{where}: unknown keys: {', '.join(sorted(unknown))}")
    name = _text_field(where, entry, "name", required=True)
    where = f"library '{name}'"
    out = {k: _text_field(where, entry, k)
           for k in ("version", "supplier", "license", "purl", "cpe", "source")}
    if out["license"] and not _LICENSE.fullmatch(out["license"]):
        raise ValueError(f"{where}: license must be an SPDX licence expression")
    folders = entry.get("folders", [name])
    if isinstance(folders, str):
        folders = [folders]
    if not isinstance(folders, list) or not all(isinstance(f, str) and f.strip()
                                                and "/" not in f.strip() for f in folders):
        raise ValueError(f"{where}: 'folders' must be a list of folder names (no slashes)")
    files = entry.get("files") or {}
    if not isinstance(files, dict):
        raise ValueError(f"{where}: 'files' must map file paths to SHA-256 hashes")
    hashes: dict[str, list[str]] = {}
    for rel, values in files.items():
        values = [values] if isinstance(values, str) else values
        if not isinstance(values, list) or not all(isinstance(v, str)
                                                   and SHA256.fullmatch(v.lower())
                                                   for v in values):
            raise ValueError(f"{where}: {rel}: give SHA-256 hashes (64 hexadecimal digits, "
                             "in quotes)")
        rel = str(rel).replace("\\", "/").strip("/")
        if not rel or ".." in rel.split("/"):
            raise ValueError(f"{where}: file path '{rel}' must be inside the library")
        hashes[rel] = sorted({v.lower() for v in values})
    return Library(name, [f.strip() for f in folders], declared_in, **out,
                   copied_on=_approximate_date(where, entry.get("copied_on")), files=hashes)


def _library_files(path: Path) -> list[Path]:
    if path.is_dir():
        return sorted(p for p in path.iterdir()
                      if p.suffix in (".yaml", ".yml") and p.is_file()
                      and not p.name.startswith("."))
    return [path]


def load(paths: list[Path]) -> list[Library]:
    """Libraries from files and folders of files. A file holds one library, or a
    list under 'libraries'. Two libraries of one name are an error."""
    found: list[Library] = []
    for path in paths:
        if not path.exists():
            raise ValueError(f"library list not found: {shown(path)}")
        for file in _library_files(path):
            data = yaml.safe_load(file.read_text("utf-8")) or {}
            entries = data.get("libraries") if isinstance(data, dict) and "libraries" in data \
                else [data]
            if not isinstance(entries, list):
                raise ValueError(f"{shown(file)}: 'libraries' must be a list")
            try:
                found += [_check_library(e, f"entry {i}", file) for i, e in enumerate(entries, 1)
                          if e]
            except ValueError as error:
                raise ValueError(f"{shown(file)}: {error}") from None
    names: dict[str, Library] = {}
    for lib in found:
        other = names.setdefault(lib.name.lower(), lib)
        if other is not lib:
            raise ValueError(f"library '{lib.name}' is described twice: in "
                             f"{shown(other.declared_in)} and {shown(lib.declared_in)}")
    return found


@dataclass
class Match:
    library: Library
    root: Path
    by_folder: bool
    same: int  # compiled files under it whose hash the library list records
    total: int  # compiled files under it

    @property
    def how(self) -> str:
        ways = []
        if self.by_folder:
            ways.append(f"folder name {self.root.name}")
        if self.library.files:
            ways.append(f"{self.same} of {self.total} compiled file(s) match recorded hashes")
        return (f"library list {shown(self.library.declared_in)}: " + " and ".join(ways))


def _inside(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


def _candidate_parents(path: Path, project: Path) -> list[Path]:
    """Folders a library could be: inside the project, below its top; outside it,
    the four folders nearest the file."""
    if _inside(path, project):
        return [d for d in path.parents if d != project and _inside(d, project)]
    return list(path.parents)[:4]


def find(libraries: list[Library], hashes: dict[Path, str], project: Path,
         warnings: list[str]) -> list[Match]:
    """Library folders among the compiled files, by folder name or file hashes.

    A folder whose name the library lists is it. Without that, the files' hashes
    decide: at least two files (one, for a one-file library) with recorded
    hashes, making up at least half the compiled files under the folder.
    """
    paths = list(hashes)
    matches: dict[Path, Match] = {}
    for lib in libraries:
        names = {n.lower() for n in lib.folders}
        candidates: dict[Path, bool] = {}  # root -> found by folder name
        for path in paths:
            for folder in _candidate_parents(path, project):
                if folder.name.lower() in names:
                    candidates[folder] = True
                    break
        known = lib.hashes
        if known:
            by_hash = {}
            for rel, values in lib.files.items():
                for value in values:
                    by_hash.setdefault(value, []).append(rel)
            moved: list[Path] = []
            for path in paths:
                rels = by_hash.get(hashes[path], [])
                aligned = [rel for rel in rels if path.as_posix().endswith("/" + rel)]
                for rel in aligned:
                    candidates.setdefault(Path(path.as_posix()[:-len(rel) - 1]), False)
                if rels and not aligned:
                    moved.append(path)
            if moved:
                common = Path(os.path.commonpath([p.parent for p in moved]))
                candidates.setdefault(common, False)
        least = 1 if len(lib.files) == 1 else 2
        for root, by_folder in sorted(candidates.items()):
            if root == project or _inside(project, root):
                continue  # a library never holds the whole project
            under = [p for p in paths if _inside(p, root)]
            same = sum(1 for p in under if hashes[p] in known)
            if not by_folder and not (same >= least and 2 * same >= len(under)):
                continue
            if any(_inside(root, other.root) and other.library is lib
                   for other in matches.values()):
                continue  # a folder inside a copy already found
            taken = matches.get(root)
            if taken is not None:
                warnings.append(f"library list: {root.name} fits both {taken.library.name} and "
                                f"{lib.name}; {taken.library.name} is used")
                continue
            matches[root] = Match(lib, root, by_folder, same, len(under))
            if by_folder and known and same == 0:
                warnings.append(f"{lib.name}: found by its folder name, but none of its "
                                f"{len(under)} compiled file(s) match the hashes in "
                                f"{shown(lib.declared_in)}: a different copy, or changed since "
                                "they were recorded")
    return sorted(matches.values(), key=lambda m: m.root)


def code_files(folder: Path) -> dict[str, str]:
    """SHA-256 of every source and header file under a folder, by path in it."""
    from .scan import sha256

    out = {}
    for path in sorted(folder.rglob("*")):
        rel = path.relative_to(folder)
        if any(part.startswith(".") for part in rel.parts):
            continue
        if path.is_file() and path.suffix.lower() in CODE_SUFFIXES:
            out[rel.as_posix()] = sha256(path)
    return out


def write_library(path: Path, entry: dict):
    """Write one library file; files map to one hash, or a list when copies differ."""
    data = dict(entry)
    data["files"] = {rel: values[0] if len(values) == 1 else values
                     for rel, values in sorted(data.get("files", {}).items())}
    data = {k: v for k, v in data.items() if v not in (None, [], {})}
    path.parent.mkdir(parents=True, exist_ok=True)
    header = ("# Flashwarden library: recognised in any project by its folder name or file hashes.\n"
              "# Written by 'flashwarden library'; edit the details freely. Running it again adds\n"
              "# the hashes of another copy (comments in this file are not kept).\n")
    path.write_text(header + yaml.safe_dump(data, sort_keys=False, allow_unicode=True), "utf-8")
