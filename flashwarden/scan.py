# SPDX-License-Identifier: Apache-2.0
"""Turn build evidence into an inventory: components, files, classes."""

import datetime
import hashlib
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import fingerprints, gnu, identify, libraries
from .cubeide import Build


def digest(path: Path, algorithm: str = "sha256") -> str:
    result = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            result.update(chunk)
    return result.hexdigest()


def sha256(path: Path) -> str:
    return digest(path)


@dataclass
class File:
    path: Path
    name: str  # relative to its component, never an absolute path
    sha256: str
    license: str | None
    kind: str  # source | header
    classification: str
    # Source: bytes of it are in the image. Header: included by a source that is.
    # None: not known (no linker map).
    linked: bool | None = None
    copyrights: list[str] = field(default_factory=list)
    bytes: int | None = None  # bytes of a source file in the image, from the map
    refers_to_license_file: bool = False  # "licensed under terms in the LICENSE file"
    # In your code: the library whose configuration template this file is
    # (FreeRTOSConfig.h). Its licence and copyright lines are the template's.
    template: str | None = None


def merge_linked(a: bool | None, b: bool | None) -> bool | None:
    """In the image if any use of it is; unknown if any use is unknown."""
    if a is True or b is True:
        return True
    if a is None or b is None:
        return None
    return False


EVIDENCE_LEVELS = ("observed", "declared", "package", "inferred", "partial", "none")
DECLARED_FROM = ("settings", "library-list")


@dataclass
class Component:
    key: str
    name: str
    category: str  # first-party | third-party | toolchain | prebuilt | opaque | unknown
    version: str | None = None
    supplier: str | None = None
    purl: str | None = None
    cpe: str | None = None
    commit: str | None = None
    upstream: str | None = None
    concluded_license: str | None = None
    package_license: str | None = None
    sha256: str | None = None
    sha512: str | None = None
    notes: list[str] = field(default_factory=list)
    files: dict[Path, File] = field(default_factory=dict)
    linked_bytes: int | None = None
    # How it was identified: files, metadata, git, binary, path, settings, location.
    identity_from: str = "files"
    version_from: str | None = None
    version_detail: str | None = None  # where exactly, e.g. the .ioc firmware package
    # Declared in flashwarden.yaml for opaque components.
    download: str | None = None
    source_info: str | None = None
    support_end: str | None = None  # YYYY-MM-DD
    shipped: str | None = None  # in-image | separately
    archive: str | None = None  # file name of a library the linker used
    package_license_from: str | None = None  # settings | license-file
    # A licence the tool knows for this package, used only when nothing else
    # states one. Reported as a known-package default, never as read.
    default_license: str | None = None
    license_detail: str | None = None
    license_note: str | None = None  # for packages with no single SPDX expression
    concluded_from: str | None = None  # settings
    copyrights: list[str] = field(default_factory=list)  # holders, for libraries
    copied_on: str | None = None  # when a copied library was taken, from flashwarden.yaml
    library: str | None = None  # library key, for its upstream fingerprints
    upstream_match: "fingerprints.Match | None" = None  # where its files sit upstream

    @property
    def evidence_level(self) -> str:
        """observed: read by the tool; declared: taken from flashwarden.yaml or your
        library list; package: the version is that of the firmware package or
        generator the project names (the .ioc), not read from the component's
        own files; inferred: version worked out by comparing its files with
        upstream; partial: version unknown or named only from its folder;
        none: unclassified."""
        if self.category == "unknown":
            return "none"
        if not self.version or self.identity_from == "location":
            return "partial"
        if self.version_from == "inferred":
            return "inferred"
        if self.identity_from in DECLARED_FROM or self.version_from in DECLARED_FROM:
            return "declared"
        if self.version_from == "ioc":
            return "package"
        return "observed"

    @property
    def origin(self) -> str | None:
        """Where a copy came from, as declared in flashwarden.yaml or a library list."""
        where = self.download or self.source_info
        if not (where or self.copied_on):
            return None
        return ("copied from " + where if where else "copied") + (
            f" on {self.copied_on}" if self.copied_on else "")

    @property
    def cve_check(self) -> str | None:
        """automatic: it has a version a vulnerability database can be matched
        against. by hand: it has none, so someone has to check it. None: your own
        code and unclassified files, which no database lists."""
        if self.category in ("first-party", "unknown"):
            return None
        return "automatic" if self.version else "by hand"

    @property
    def cve_hint(self) -> str:
        """What a person checking it by hand can go on."""
        parts = []
        if self.origin:
            parts.append(self.origin)
        if self.upstream_match and self.upstream_match.confident:
            m = self.upstream_match
            span = (f"{m.first[0]} ({m.first[1]})" if m.first == m.last
                    else f"{m.first[0]} ({m.first[1]}) to {m.last[0]} ({m.last[1]})")
            parts.append(f"its files match upstream commits {span}"
                         + (f", after release {m.before}" if m.before else "")
                         + "; check upstream fixes made after that")
        elif self.upstream_match:
            parts.append("its files match no upstream version closely enough to name one")
        if not parts:
            parts.append({"toolchain": "check the release notes of your toolchain",
                          "opaque": "set its version in flashwarden.yaml",
                          "prebuilt": "declare it under 'opaque' in flashwarden.yaml with its "
                                      "version and source"}.get(
                self.category, "no record of where it came from; set its version in "
                               "flashwarden.yaml, or declare its folder under 'vendored' with "
                               "'source' and 'copied_on'"))
        return "; ".join(parts)

    def _own_files(self) -> list[File]:
        """Files whose licence and copyright lines speak for this component. In
        your code, a library's configuration template does not."""
        return [f for f in self.files.values() if not f.template]

    def _licensed_files(self) -> list[File]:
        """Files whose licence counts: those in the image, or not known to be
        out of it. If nothing of the component is in the image, all its files."""
        files = self._own_files()
        return [f for f in files if f.linked is not False] or files

    @property
    def declared_license(self) -> str | None:
        found = sorted({f.license for f in self._licensed_files() if f.license}
                       | ({self.package_license} if self.package_license else set()))
        if len(found) < 2:
            return found[0] if found else None
        return " AND ".join(f"({x})" if " " in x else x for x in found)

    @property
    def file_licenses(self) -> set[str]:
        return {f.license for f in self._licensed_files() if f.license}

    @property
    def license_from(self) -> str:
        """Where the licence shown for it comes from."""
        if self.concluded_license:
            return "flashwarden.yaml" if self.concluded_from == "settings" else "concluded"
        package = {"settings": "flashwarden.yaml", "license-file": "LICENSE file",
                   "library-list": "library list", "defaults": "defaults.yaml",
                   "cli": "--license"}.get(self.package_license_from or "", "package")
        if self.file_licenses and self.package_license and self.category == "first-party":
            return f"files and {package}"
        if self.file_licenses:
            return "files"
        if self.package_license:
            return package
        if self.default_license:
            return "known package"
        if self.license_note:
            return "known package"
        return "not stated"

    @property
    def shown_license(self) -> str:
        return (self.concluded_license or self.declared_license or self.default_license
                or self.license_note or "not stated")

    @property
    def holders(self) -> list[str]:
        found = list(self.copyrights)
        for f in sorted(self._own_files(), key=lambda x: x.name):
            if f.linked is not False:
                found += f.copyrights
        return list(dict.fromkeys(found))

    @property
    def unlinked_licenses(self) -> dict[str, list[str]]:
        """Licences found only in files not linked into the image, with those
        files' names. They are left out of the declared licence."""
        counted = {f.license for f in self._licensed_files()} | {self.package_license}
        left: dict[str, list[str]] = {}
        for f in sorted(self._own_files(), key=lambda x: x.name):
            if f.license and f.license not in counted:
                left.setdefault(f.license, []).append(f.name)
        return left


@dataclass
class Inventory:
    product: str
    version: str | None
    supplier: str
    components: list[Component]
    warnings: list[str]
    incomplete: list[str]
    depends: dict[str, set[str]] = field(default_factory=dict)  # component key -> keys
    contact: str | None = None
    images: list[Path] = field(default_factory=list)
    variant: str | None = None
    build_id: str | None = None
    build_id_from: str | None = None
    gnu_build_id: str | None = None
    firmware_sha256: str | None = None
    folders: list[dict] = field(default_factory=list)  # your code by folder
    templates: list[dict] = field(default_factory=list)  # library config templates in your code
    settings_from: dict[str, str] = field(default_factory=dict)  # setting -> where it came from
    license: str | None = None  # licence of your own code, from settings or defaults
    libraries: list[dict] = field(default_factory=list)  # library list entries that were found


def identify_build(inventory: Inventory, build: Build, given: str | None = None):
    """Set the build ID: --build-id, else the ELF's GNU build ID, else its SHA-256."""
    elf = next((p for p in build.outputs if p.suffix == ".elf" and p.is_file()), None)
    if elf is not None:
        inventory.firmware_sha256 = sha256(elf)
        inventory.gnu_build_id = gnu.elf_build_id(elf)
    if given:
        inventory.build_id, inventory.build_id_from = given, "--build-id"
    elif inventory.gnu_build_id:
        inventory.build_id = f"gnu-build-id:{inventory.gnu_build_id}"
        inventory.build_id_from = "GNU build ID in the ELF"
    elif inventory.firmware_sha256:
        inventory.build_id = f"sha256:{inventory.firmware_sha256}"
        inventory.build_id_from = "SHA-256 of the ELF"


def strict_problems(inventory: Inventory) -> list[str]:
    """Why a --strict run fails: unknown versions, unidentified files, missing evidence."""
    problems = [f"missing evidence: {x}" for x in inventory.incomplete]
    for comp in inventory.components:
        if comp.evidence_level == "none":
            problems.append(f"{len(comp.files)} unclassified file(s); assign them in flashwarden.yaml")
        elif comp.identity_from == "location" and comp.category == "prebuilt":
            problems.append(f"{comp.name}: prebuilt library named only from its file name; "
                            "declare it under 'opaque' in flashwarden.yaml with its file")
        elif comp.identity_from == "location":
            problems.append(f"{comp.name}: named only from its folder; declare it under "
                            "'vendored' in flashwarden.yaml")
        elif not comp.version and not comp.origin:
            problems.append(f"{comp.name}: version unknown; set it, or record where it came "
                            "from with 'source' and 'copied_on' under 'vendored'")
    return problems


SETTINGS_KEYS = {"supplier", "contact", "product", "version", "variant", "components",
                 "overrides", "images", "opaque", "vendored", "copyright_holders", "license"}
OPAQUE_KEYS = {"name", "version", "supplier", "sha256", "file", "source", "license",
               "support_end", "shipped", "purl", "cpe"}
VENDORED_KEYS = {"path", "name", "version", "supplier", "license", "purl", "cpe", "source",
                 "copied_on"}
_LICENSE = re.compile(r"[A-Za-z0-9.+\-:() ]+")


def _text_field(where: str, entry: dict, key: str, required: bool = False) -> str | None:
    value = entry.get(key)
    if value is None:
        if required:
            raise ValueError(f"{where}: '{key}' is required")
        return None
    if isinstance(value, float):
        raise ValueError(f"{where}: put {key} {value} in quotes, or YAML reads it as a number")
    if isinstance(value, (dict, list)):
        raise ValueError(f"{where}: '{key}' must be a single value")
    text = str(value).strip()
    if required and not text:
        raise ValueError(f"{where}: '{key}' is empty")
    return text or None


def _entries(data: dict, section: str, allowed: set[str]) -> list[dict]:
    entries = data.get(section) or []
    if not isinstance(entries, list):
        raise ValueError(f"'{section}' must be a list")
    for index, entry in enumerate(entries, 1):
        if not isinstance(entry, dict):
            raise ValueError(f"{section} entry {index}: expected a mapping")
        unknown = set(entry) - allowed
        if unknown:
            raise ValueError(f"{section} entry {index}: unknown keys: {', '.join(sorted(unknown))}")
    return entries


def _check_opaque(entry: dict, index: int) -> dict:
    where = f"opaque entry {index}"
    out = {k: _text_field(where, entry, k) for k in OPAQUE_KEYS - {"support_end"}}
    out["name"] = _text_field(where, entry, "name", required=True)
    where = f"opaque '{out['name']}'"
    if entry.get("sha256") is not None and not isinstance(entry["sha256"], str):
        raise ValueError(f"{where}: put sha256 in quotes, or YAML may read it as a number")
    if out["sha256"]:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", out["sha256"]):
            raise ValueError(f"{where}: sha256 must be 64 hexadecimal digits")
        out["sha256"] = out["sha256"].lower()
    elif not out["file"]:
        raise ValueError(f"{where}: give its sha256, or the file to hash")
    if out["shipped"] not in ("in-image", "separately"):
        raise ValueError(f"{where}: 'shipped' must be in-image (linked into this firmware) "
                         "or separately (flashed on its own)")
    if out["license"] and not _LICENSE.fullmatch(out["license"]):
        raise ValueError(f"{where}: license must be an SPDX licence expression")
    end = entry.get("support_end")
    if end is not None:
        if isinstance(end, datetime.datetime):
            end = end.date()
        if isinstance(end, datetime.date):
            end = end.isoformat()
        try:
            datetime.date.fromisoformat(str(end))
        except ValueError:
            raise ValueError(f"{where}: support_end must be a date, YYYY-MM-DD") from None
    out["support_end"] = str(end) if end is not None else None
    return out


def _approximate_date(where: str, value) -> str | None:
    """YYYY, YYYY-MM or YYYY-MM-DD: when a library was copied is often known
    only roughly."""
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        value = value.date()
    if isinstance(value, datetime.date):
        return value.isoformat()
    text = str(value).strip()
    match = re.fullmatch(r"(\d{4})(?:-(\d{2})(?:-(\d{2}))?)?", text)
    try:
        if not match:
            raise ValueError
        datetime.date(int(match.group(1)), int(match.group(2) or 1), int(match.group(3) or 1))
    except ValueError:
        raise ValueError(f"{where}: copied_on must be a date: YYYY, YYYY-MM or YYYY-MM-DD, "
                         "in quotes") from None
    return text


def _check_vendored(entry: dict, index: int) -> dict:
    where = f"vendored entry {index}"
    out = {k: _text_field(where, entry, k) for k in VENDORED_KEYS - {"copied_on"}}
    out["path"] = _text_field(where, entry, "path", required=True)
    out["name"] = _text_field(where, entry, "name", required=True)
    where = f"vendored '{out['name']}'"
    if out["license"] and not _LICENSE.fullmatch(out["license"]):
        raise ValueError(f"{where}: license must be an SPDX licence expression")
    out["copied_on"] = _approximate_date(where, entry.get("copied_on"))
    return out


def load_config(path: Path | None) -> dict:
    if path is None:
        return {}
    data = yaml.safe_load(path.read_text("utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: expected a mapping at the top level")
    unknown = set(data) - SETTINGS_KEYS
    if unknown:
        raise ValueError(f"{path.name}: unknown keys: {', '.join(sorted(unknown))}")
    try:
        data["opaque"] = [_check_opaque(e, i)
                          for i, e in enumerate(_entries(data, "opaque", OPAQUE_KEYS), 1)]
        data["vendored"] = [_check_vendored(e, i)
                            for i, e in enumerate(_entries(data, "vendored", VENDORED_KEYS), 1)]
        if data.get("variant") is not None:
            data["variant"] = _text_field("settings", data, "variant")
        if data.get("version") is not None:
            data["version"] = _text_field("settings", data, "version")
        for key in ("supplier", "contact", "license"):
            if data.get(key) is not None:
                data[key] = _text_field("settings", data, key)
        if data.get("license") and not _LICENSE.fullmatch(data["license"]):
            raise ValueError("license must be an SPDX licence expression")
        holders = data.get("copyright_holders")
        if holders is not None:
            if isinstance(holders, str):
                holders = [holders]
            if not isinstance(holders, list) or not all(isinstance(h, str) and h.strip()
                                                        for h in holders):
                raise ValueError("'copyright_holders' must be a list of names")
            data["copyright_holders"] = [h.strip() for h in holders]
    except ValueError as error:
        raise ValueError(f"{path.name}: {error}") from None
    data["_base"] = path.resolve().parent
    return data


def merge_settings(project: dict, project_path: Path | None, defaults: dict,
                   defaults_path: Path | None, cli: dict | None = None,
                   library_list: list | None = None) -> dict:
    """Project settings over your defaults, command-line values over both.

    supplier, contact and license come from the first that sets them:
    --supplier/--contact/--license, the project's flashwarden.yaml, defaults.yaml.
    copyright_holders from both files count. The result records where each
    value came from, for summary.md.
    """
    cli = cli or {}
    out = dict(project)
    where: dict[str, str] = {}
    sources = (("cli", cli), ("settings", project), ("defaults", defaults))
    labels = {"cli": None,
              "settings": libraries.shown(project_path) if project_path else "flashwarden.yaml",
              "defaults": libraries.shown(defaults_path) if defaults_path else "defaults.yaml"}
    for key in ("supplier", "contact", "license"):
        for kind, values in sources:
            if values.get(key):
                out[key] = values[key]
                where[key] = labels[kind] or f"--{key}"
                if key == "license":
                    out["_license_from"] = kind
                break
    holders = list(dict.fromkeys(list(defaults.get("copyright_holders") or [])
                                 + list(project.get("copyright_holders") or [])))
    if holders:
        out["copyright_holders"] = holders
    out["_from"] = where
    out["_libraries"] = list(library_list or [])
    out.setdefault("_base", project_path.resolve().parent if project_path else None)
    if out["_base"] is None:
        del out["_base"]
    return out


def _git(directory: Path, *args: str) -> str | None:
    command = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
               "--no-optional-locks", "-C", str(directory), *args]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def git_state(directory: Path, files: list[Path] = ()) -> tuple[str | None, str | None]:
    """(version, commit) of the repository holding a directory.

    "dirty" means one of the files that went into the build is modified or
    untracked; build output lying around does not count.
    """
    commit = _git(directory, "rev-parse", "HEAD")
    if not commit:
        return None, None
    version = _git(directory, "describe", "--tags", "--always") or commit[:12]
    top = _git(directory, "rev-parse", "--show-toplevel")
    inside = [str(f) for f in files if top and _inside(f, Path(top).resolve())]
    changed = _git(directory, "--literal-pathspecs", "status", "--porcelain", "--",
                   *(inside or ["."]))
    return version + ("-dirty" if changed else ""), commit


def _is_toolchain(path: Path) -> bool:
    text = path.as_posix()
    return "/arm-none-eabi/" in text or "/gcc/arm-none-eabi/" in text


def _inside(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


def _add_file(component: Component, path: Path, root: Path, kind: str, linked: bool | None,
              size: int | None = None):
    existing = component.files.get(path)
    if existing:
        existing.linked = merge_linked(existing.linked, linked)
        if size is not None:
            existing.bytes = (existing.bytes or 0) + size
        return
    try:
        name = path.relative_to(root).as_posix()
    except ValueError:
        name = f"external/{path.parent.name}/{path.name}"
    text = path.read_text("utf-8", "replace")
    licence = identify.file_license(path)
    template = identify.config_template(path) if component.category == "first-party" else None
    if template:
        classification = f"{template} configuration template, holds your settings"
    elif "USER CODE BEGIN" in text and component.category == "first-party":
        classification = "CubeMX generated, may hold your edits"
    else:
        classification = {"first-party": "yours", "third-party": "third party",
                          "unknown": "unknown"}[component.category]
    component.files[path] = File(path, name, sha256(path), licence, kind, classification, linked,
                                 identify.copyright_holders(path), size,
                                 licence is None and identify.refers_to_license_file(path),
                                 template)


def application_name(product: str) -> str:
    """Name of your own code: 'demo' -> 'demo application'. A product name that
    already ends in app or application gets 'code' instead of a doubled word, so
    it still differs from the firmware package of the same name."""
    words = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", product)
    if words and words[-1].lower() in ("app", "application"):
        return f"{product} code"
    return f"{product} application"


IOC_FAMILY = re.compile(r"STM32Cube FW_(\w+) V(\d+(?:\.\d+)+)")


def _ioc_versions(build: Build, components: list[Component]):
    """Fill the STM32 HAL/LL and CMSIS Device versions the files do not state from
    the firmware package the .ioc names. A version read from the files wins."""
    package = build.ioc.get("ProjectManager.FirmwarePackage", "")
    match = IOC_FAMILY.fullmatch(package)
    if not match:
        return
    family, version = match.group(1).upper(), match.group(2)
    for comp in components:
        if comp.key in ("cmsis-rtos2-freertos", "cmsis-rtos-freertos"):
            _ioc_rtos_wrapper(build, comp, package, family, version)
            continue
        found = re.fullmatch(r"(?:stm32(\w+)-hal|cmsis-device-(\w+))", comp.key)
        if not found or comp.category != "third-party":
            continue
        if (found.group(1) or found.group(2)).upper() != family:
            comp.notes.append(f".ioc names {package}, a different family; not used")
            continue
        if comp.version:
            comp.notes.append(f".ioc says the project was generated with {package}")
            continue
        comp.version, comp.version_from = version, "ioc"
        comp.version_detail = f"ProjectManager.FirmwarePackage in the .ioc: {package}"
        comp.purl = f"pkg:github/STMicroelectronics/STM32Cube{family}@v{version}"
        comp.notes.append(f"version {version} is the STM32Cube{family} firmware package named "
                          f"in the .ioc ({package}); the files have no version macro, so the "
                          "driver's own version number is not known")


def _ioc_rtos_wrapper(build: Build, comp: Component, package: str, family: str, version: str):
    """The CMSIS-RTOS wrapper ST ships inside FreeRTOS's folder in the STM32Cube
    firmware package. Its files carry no version, so the package the .ioc names
    gives one, marked as the package's: the wrapper's own (Arm CMSIS-FreeRTOS)
    version stays unknown."""
    if comp.category != "third-party" or comp.version:
        return
    files = [f.path for f in comp.files.values()]
    root = Path(os.path.commonpath([p.parent for p in files])) if files else None
    kernel = root.parent if root else None
    if kernel is None or not ((kernel / "tasks.c").is_file()
                              or (kernel / "include" / "task.h").is_file()):
        comp.notes.append(f".ioc names {package}, but this wrapper does not sit inside "
                          "FreeRTOS's folder the way the package ships it, so its version is "
                          "not taken from the package")
        return
    api = "CMSIS_V2" if comp.key.startswith("cmsis-rtos2") else "CMSIS_V1"
    listed = any("FREERTOS" in (k + "=" + v).upper() for k, v in build.ioc.items())
    comp.version, comp.version_from = version, "ioc"
    comp.version_detail = (f"ProjectManager.FirmwarePackage in the .ioc: {package}; the "
                           "wrapper's files carry no version")
    comp.upstream = comp.upstream or "CMSIS-FreeRTOS"
    comp.purl = f"pkg:github/STMicroelectronics/STM32Cube{family}@v{version}"
    comp.notes.append(f"version {version} is the STM32Cube{family} firmware package named in the "
                      f".ioc ({package}), which ships this wrapper inside FreeRTOS's folder; "
                      "Arm's own CMSIS-FreeRTOS version of these files is not known")
    comp.notes.append("the .ioc " + (f"enables FreeRTOS ({api} interface expected)" if listed
                                     else "does not mention FreeRTOS; check the wrapper came "
                                          "with the package"))


NEWLIB_NOTE = "several BSD-style licences (COPYING.NEWLIB)"
NEWLIB_DETAIL = ("newlib is a collection of files under many permissive licences, listed in "
                 "its COPYING.NEWLIB; no single SPDX expression covers it, so none is given. "
                 "Add an override in flashwarden.yaml if your policy needs one")
GCC_RUNTIME_OBJECT = re.compile(r"crt(?:i|n|begin|end|fastmath)\w*\.o")
LIBC_STARTUP_OBJECT = re.compile(r"(?:[\w-]+-)?crt0\w*\.o")


def _newlib_version(path: Path | None) -> str | None:
    for parent in (path.parents if path else ()):
        header = parent / "include" / "_newlib_version.h"
        if header.is_file():
            match = re.search(r'_NEWLIB_VERSION\s+"([\d.]+)"', header.read_text())
            return match.group(1) if match else None
    return None


def _toolchain(build: Build) -> list[Component]:
    components = []
    gcc = next((m.group(1) for c in build.compilers
                if (m := re.search(r"GCC: \(.*\) (\d+\.\d+\.\d+)", c))), None)
    compiler = Component("gcc", "GNU Arm Embedded GCC", "toolchain", gcc,
                         notes=["compiler strings in the ELF: " + "; ".join(build.compilers)]
                         if build.compilers else ["compiler version not found in the ELF"],
                         identity_from="binary", version_from="binary" if gcc else None)
    compiler.notes.append("build tool: it compiled the firmware and is not part of the image; "
                          "its runtime libraries are listed on their own")
    components.append(compiler)
    for name, (path, size) in sorted(build.libraries.items()):
        key = name.removeprefix("lib").removesuffix(".a")
        if key == "gcc":
            comp = Component("libgcc", "libgcc", "toolchain", gcc, identity_from="binary",
                             version_from="binary" if gcc else None)
        elif re.fullmatch(r"(c|g|m|nosys|rdimon)(_nano)?", key):
            nano = " (nano)" if key.endswith("_nano") else ""
            version = _newlib_version(path)
            comp = Component(f"newlib-{key}", f"newlib lib{key}{nano}", "toolchain", version,
                             purl=None, identity_from="binary",
                             version_from="files" if version else None,
                             license_note=NEWLIB_NOTE, license_detail=NEWLIB_DETAIL)
            if key.startswith(("nosys", "rdimon")):
                comp.notes.append("part of libgloss, the board support half of newlib")
        elif re.fullmatch(r"(stdc\+\+|supc\+\+)(_nano)?", key):
            comp = Component(f"lib{key}", f"lib{key}", "toolchain", gcc, identity_from="binary",
                             version_from="binary" if gcc else None)
            comp.key = "libstdc++" if key.startswith("stdc") else "libstdc++"
            comp.name = f"lib{key}"
        elif re.fullmatch(r"arm_cortexM\w*_math", key):
            comp = Component(f"cmsis-dsp-{key}", f"CMSIS-DSP ({name})", "prebuilt",
                             supplier="Arm", purl="pkg:github/ARM-software/CMSIS-DSP",
                             notes=["prebuilt CMSIS-DSP library, named from its file name; its "
                                    "version is not in the file name"],
                             identity_from="location",
                             default_license="Apache-2.0",
                             license_detail="Arm's CMSIS-DSP is Apache-2.0")
        else:
            comp = Component(f"prebuilt-{key}", name, "prebuilt",
                             notes=["prebuilt library: contents are not analysed; "
                                    "named only from its file name"],
                             identity_from="location")
        comp.linked_bytes = size
        comp.archive = name
        if path:
            comp.sha256, comp.sha512 = sha256(path), digest(path, "sha512")
        else:
            comp.notes.append("library file not available on the scanning machine")
        components.append(comp)
    return components


def _loose_objects(build: Build, components: list[Component],
                   warnings: list[str]) -> list[Component]:
    """Object files the linker used that no compiled source accounts for: the
    toolchain's startup objects, and objects handed over without source."""
    added = []
    gcc = next((c for c in components if c.key == "gcc"), None)
    for name, (path, size) in sorted(build.objects.items()):
        toolchain = path is None or _is_toolchain(path) or "/lib/gcc/" in path.as_posix()
        if toolchain and GCC_RUNTIME_OBJECT.fullmatch(name):
            target = next((c for c in components + added if c.key == "libgcc"), None)
            if target is None:
                target = Component("libgcc", "libgcc", "toolchain", gcc.version if gcc else None,
                                   identity_from="binary",
                                   version_from="binary" if gcc and gcc.version else None)
                target.notes.append("named from the GCC runtime startup objects the linker used")
                added.append(target)
        elif toolchain and LIBC_STARTUP_OBJECT.fullmatch(name):
            target = next((c for c in components + added
                           if c.key in ("newlib-c_nano", "newlib-c")), None)
            if target is None:
                target = Component("newlib-c", "newlib libc", "toolchain", _newlib_version(path),
                                   identity_from="binary", license_note=NEWLIB_NOTE,
                                   license_detail=NEWLIB_DETAIL)
                target.version_from = "files" if target.version else None
                added.append(target)
        else:
            target = Component(f"prebuilt-object-{_slug(name)}", name, "prebuilt",
                               notes=["object file the linker used, with no source or "
                                      "dependency file: contents are not analysed; named only "
                                      "from its file name"],
                               identity_from="location", archive=name)
            if path:
                target.sha256, target.sha512 = sha256(path), digest(path, "sha512")
            else:
                target.notes.append("object file not available on the scanning machine")
            warnings.append(f"{name}: object file linked with no source; declare it under "
                            "'opaque' in flashwarden.yaml with its file")
            added.append(target)
            target.linked_bytes = (target.linked_bytes or 0) + (size or 0)
            continue
        target.notes.append(f"includes the startup object {name}" + (
            f" ({size} bytes in the image)" if size else ""))
        if size:
            target.linked_bytes = (target.linked_bytes or 0) + size
    return added


def _recognise_by_content(paths: list[Path], place, default: Component, unknown: Component,
                          project: Path, known: dict, per_file: dict, build: Build,
                          warnings: list[str]):
    """Find libraries by what their files say, not where they sit.

    Only files that would otherwise be counted as your code, left unclassified,
    or named only from their folder are looked at. A library whose files share
    one folder takes that whole folder; one mixed in with other files is taken
    file by file. ST's generated files (startup, system, syscalls, sysmem) are
    taken file by file.
    """
    initial = {path: place(path)[0] for path in paths}
    open_paths = [p for p, c in initial.items()
                  if c is default or c is unknown or c.identity_from == "location"]
    signatures = {p: identify.signature(p) for p in open_paths}
    groups: dict[str, list[Path]] = {}
    for path, sig in signatures.items():
        if sig:
            groups.setdefault(sig.key, []).append(path)
    clusters: dict[tuple[str, str], list[Path]] = {}
    def where(path: Path) -> str:
        return (module_of(path.relative_to(project).as_posix()).split("/")[0]
                if _inside(path, project) else path.parent.as_posix())

    for key, matched in groups.items():
        for path in matched:  # one library copied to two places is two copies
            clusters.setdefault((key, where(path)), []).append(path)
    for (key, place_of), matched in clusters.items():
        sig = signatures[matched[0]]
        root = Path(os.path.commonpath([p.parent for p in matched]))
        # Other files under its folder, and your files beside it in the same top folder.
        under = [p for p in open_paths if _inside(p, root)
                 or (where(p) == place_of and initial[p] is default)]
        others = [p for p in under if not signatures[p] or signatures[p].key != key]
        how = (f"{len(matched)} file header(s) say they are {sig.name}"
               + (f" ({sig.note})" if sig.note else ""))
        found = identify.Found(key, sig.name, root, None, sig.supplier, sig.purl, evidence=how)
        whole = (root != project and not _inside(project, root) and len(matched) >= len(others)
                 and root not in known)
        if whole:
            if others:
                found = identify.Found(key, sig.name, root, None, sig.supplier, sig.purl,
                                       evidence=how + f"; {len(others)} other file(s) in its "
                                       "folder are counted with it")
            known[root] = found
        else:
            for path in matched:
                per_file[path] = identify.Found(
                    key, sig.name, project if _inside(path, project) else path.parent, None,
                    sig.supplier, sig.purl,
                    evidence=f"file headers say {sig.name}; they sit among other files, so "
                             "they are taken one by one")
            folder = root.relative_to(project).as_posix() if _inside(root, project) else root.name
            warnings.append(f"{sig.name}: {len(matched)} file(s) found among other code in "
                            f"{folder or 'the project'}; declare its folder under 'vendored' in "
                            "flashwarden.yaml if it has one")
    mx = build.ioc.get("MxCube.Version")
    for path in open_paths:
        if initial[path] is default and not signatures[path] and identify.st_generated(path):
            per_file[path] = identify.Found(
                "st-cubemx", "STM32CubeMX generated files", project, mx, "STMicroelectronics",
                evidence="ST copyright or author line and no USER CODE sections: copied in by "
                         "STM32CubeMX or CubeIDE, not written by you",
                version_from="ioc" if mx else None)


MODULE_STOP = {"inc", "src", "include", "source", "sources", "startup"}
VENDOR_FOLDERS = {"drivers", "middlewares", "third_party", "thirdparty", "third-party",
                  "external", "extern", "ext", "vendor", "vendors", "lib", "libs", "libraries"}


def module_of(name: str) -> str:
    """'Core/SAC/src/x.c' -> 'Core/SAC'; 'Drivers/API/inc/cm3/a.h' -> 'Drivers/API'."""
    parts = name.split("/")[:-1]
    out = []
    for index, part in enumerate(parts):
        if index and part.lower() in MODULE_STOP:
            break
        out.append(part)
        if len(out) == 3:
            break
    return "/".join(out) or "."


def _own(holder: str, own: list[str]) -> bool:
    return any(o.lower() in holder.lower() or holder.lower() in o.lower() for o in own)


def first_party_folders(comp: Component, own: list[str]) -> list[dict]:
    """Your code, folder by folder, with what its files say about authorship."""
    rows: dict[str, dict] = {}
    for f in comp.files.values():
        row = rows.setdefault(module_of(f.name), {"folder": module_of(f.name), "files": 0,
                                                  "bytes": None, "licenses": set(),
                                                  "holders": [], "linked": False})
        row["files"] += 1
        if f.bytes is not None:
            row["bytes"] = (row["bytes"] or 0) + f.bytes
        row.setdefault("generated", [])
        if f.template:
            continue  # the template's header is the library's, not yours
        if f.linked is not False:
            row["linked"] = True
            if f.license:
                row["licenses"].add(f.license)
            row["holders"] += [h for h in f.copyrights if h not in row["holders"]]
            if f.classification.startswith("CubeMX generated"):
                row["generated"] += f.copyrights  # ST's template line above your edits
    for row in rows.values():
        generated = row.pop("generated", [])  # once: not inside the loop below
        row["foreign"] = [h for h in row["holders"] if not _own(h, own) and h not in generated]
    return sorted(rows.values(), key=lambda r: r["folder"])


def _check_first_party(comp: Component, own: list[str], warnings: list[str]) -> list[dict]:
    rows = first_party_folders(comp, own)
    for row in rows:
        folder, top = row["folder"], row["folder"].split("/")[0].lower()
        copyleft = sorted(x for x in row["licenses"] if "GPL" in x)
        if not row["linked"]:
            continue
        if copyleft:
            warnings.append(f"{comp.name}: {folder} carries {', '.join(copyleft)} in code that is "
                            "in the image; if it is someone else's, declare it under 'vendored'")
        if row["foreign"]:
            shown = ", ".join(row["foreign"][:3]) + (
                f" and {len(row['foreign']) - 3} more" if len(row["foreign"]) > 3 else "")
            warnings.append(f"{comp.name}: {folder} has copyright lines naming {shown}; if it is "
                            "not your code, declare it under 'vendored' in flashwarden.yaml, if it is, "
                            "add the names to 'copyright_holders'")
        elif top in VENDOR_FOLDERS and folder.count("/") >= 1:
            warnings.append(f"{comp.name}: {folder} is not a library Flashwarden knows, but sits under "
                            f"{folder.split('/')[0]}/, where vendor code usually goes; declare it "
                            "under 'vendored' or under 'components' in flashwarden.yaml")
    return rows


def _describe_third_party(comp: Component, build: Build, warnings: list[str]):
    names = sorted(f.name for f in comp.files.values())
    if comp.key == "st-cubemx":
        comp.notes.append("files: " + ", ".join(names))
        if comp.version_from == "ioc":
            comp.version_detail = (f"MxCube.Version in the .ioc: STM32CubeMX {comp.version} "
                                   "generated these files")
            comp.notes.append(f"version {comp.version} is the STM32CubeMX version named in the "
                              ".ioc, not a version of the files themselves")
    if comp.identity_from == "location":
        tops = {n.split("/")[0] for n in names}
        if len(tops) == 1 and all("/" in n for n in names):
            inner = tops.pop()
            comp.notes.append(f"all its files are in {inner}/, so the library may be called {inner}")
            warnings.append(f"{comp.name}: all its files are in {inner}/; check which name the "
                            "library goes by when you declare it")
    if comp.key.startswith("freemodbus"):
        port = [f for f in comp.files.values() if not f.name.startswith("modbus/")]
        if port:
            folders = sorted({module_of(f.name) for f in port})
            holders = sorted({h for f in port for h in f.copyrights})
            comp.notes.append(f"{len(port)} file(s) outside modbus/ ({', '.join(folders)}): the "
                              "port layer, often written or adapted for the board"
                              + (f"; copyright lines name {', '.join(holders)}" if holders
                                 else "; they carry no copyright line"))
    if not (comp.file_licenses or comp.package_license) and any(
            f.refers_to_license_file and f.linked is not False for f in comp.files.values()):
        comp.notes.append("its files say the licence is in a LICENSE file at the package root, "
                          "which is not in your source tree")


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9.]+", "-", name.lower()).strip("-") or "component"


def _vendored_roots(config: dict, base: Path, warnings: list[str]) -> dict[Path, identify.Found]:
    roots: dict[Path, identify.Found] = {}
    for entry in config.get("vendored") or []:
        root = (base / entry["path"]).resolve()
        if not root.is_dir():
            warnings.append(f"vendored root for {entry['name']} not found: {entry['path']}")
        if root in roots:
            raise ValueError(f"vendored path {entry['path']} is listed twice")
        roots[root] = identify.Found(
            f"vendored-{_slug(entry['name'])}", entry["name"], root, entry["version"],
            entry["supplier"], entry["purl"], entry["cpe"], evidence="named in flashwarden.yaml",
            identity_from="settings", version_from="settings" if entry["version"] else None,
            license=entry["license"], explicit=True, source=entry["source"],
            copied_on=entry["copied_on"])
    return roots


def _shown_root(root: Path, project: Path) -> str:
    return root.relative_to(project).as_posix() if _inside(root, project) else str(root)


def _library_roots(config: dict, paths: list[Path], project: Path,
                   vendored: dict[Path, identify.Found],
                   warnings: list[str]) -> dict[Path, "libraries.Match"]:
    """Add the libraries of your library list found among the compiled files to
    the vendored roots. The project's own 'vendored' entries win: a library of
    the same name, or a folder at or inside one of them, is left to them."""
    listed = config.get("_libraries") or []
    if not listed:
        return {}
    hashes = {p: sha256(p) for p in paths if p.is_file()}
    names = {found.name.lower() for found in vendored.values()}
    matches = {}
    for match in libraries.find(listed, hashes, project, warnings):
        lib = match.library
        matches[match.root] = match
        if lib.name.lower() in names or any(_inside(match.root, r) for r in vendored):
            continue
        vendored[match.root] = identify.Found(
            f"vendored-{_slug(lib.name)}", lib.name, match.root, lib.version, lib.supplier,
            lib.purl, lib.cpe, evidence=match.how, identity_from="library-list",
            version_from="library-list" if lib.version else None, license=lib.license,
            explicit=True, source=lib.source, copied_on=lib.copied_on)
    return matches


def _opaque(config: dict, base: Path, components: list[Component], warnings: list[str],
            incomplete: list[str]) -> list[Component]:
    """Components declared in flashwarden.yaml that the build cannot show: radio
    stacks, a bootloader flashed on its own, prebuilt libraries."""
    added = []
    for entry in config.get("opaque") or []:
        name = entry["name"]
        path = (base / entry["file"]).resolve() if entry["file"] else None
        actual = None
        if path is not None:
            if path.is_file():
                actual = sha256(path)
            else:
                incomplete.append(f"opaque component {name}: file not found: {entry['file']}")
        # A prebuilt library the linker used is the same component: describe it.
        library = next((c for c in components if c.archive and path is not None
                        and c.archive == path.name), None)
        if library is not None:
            comp = library
            comp.name, comp.notes = name, [n for n in comp.notes if "named only" not in n]
            comp.notes.append(f"declared in flashwarden.yaml; the linker used {comp.archive}")
            if comp.sha256 and actual is None:
                actual = comp.sha256
            if entry["shipped"] == "separately":
                warnings.append(f"{name}: flashwarden.yaml says it ships separately, but the "
                                "linker put it in this image")
            comp.shipped = "in-image"
        else:
            comp = Component(f"opaque-{_slug(name)}", name, "opaque",
                             notes=["declared in flashwarden.yaml; contents are not analysed"],
                             shipped=entry["shipped"])
            added.append(comp)
        comp.identity_from = "settings"
        comp.version, comp.version_from = entry["version"], "settings" if entry["version"] else None
        comp.supplier = entry["supplier"] or comp.supplier
        comp.purl, comp.cpe = entry["purl"], entry["cpe"]
        comp.package_license = entry["license"]
        comp.support_end = entry["support_end"]
        source = entry["source"]
        if source and re.match(r"https?://", source):
            comp.download = source
        else:
            comp.source_info = source
        declared = entry["sha256"]
        if declared and actual and declared != actual:
            incomplete.append(f"opaque component {name}: {path.name} does not match the "
                              "SHA-256 in flashwarden.yaml")
            comp.notes.append(f"SHA-256 in flashwarden.yaml: {declared}; the file has {actual}")
        elif declared and actual:
            comp.notes.append("SHA-256 in flashwarden.yaml matches the file")
        elif declared:
            comp.notes.append("SHA-256 taken from flashwarden.yaml; no file was checked")
        if comp.sha256 != (actual or declared):
            comp.sha512 = None
        comp.sha256 = actual or declared
        if not comp.version:
            warnings.append(f"{name}: version unknown")
    return added


def _library_of(comp: Component, prints: dict[str, dict]) -> str | None:
    """The fingerprints that fit a component: by the library detected in it, its
    name, or the library its files name in their headers."""
    if comp.library in prints:
        return comp.library
    for key, package in prints.items():
        if comp.name.lower() in (key.lower(), str(package.get("name", "")).lower()):
            return key
    signs = [sig.key for f in comp.files.values() if (sig := identify.signature(f.path))]
    common = max(set(signs), key=signs.count, default=None)
    return common if common in prints else None


def _infer_version(comp: Component, prints: dict[str, dict], warnings: list[str]):
    """Compare a copied library with its upstream history. A confident match
    with a release in range sets the version, marked as inferred."""
    library = _library_of(comp, prints)
    if library is None:
        return
    files = [(f.name, f.path.read_bytes()) for f in comp.files.values() if f.path.is_file()]
    found = fingerprints.match(prints[library], library, files)
    if found is None:
        return
    comp.upstream_match = found
    comp.notes.append("compared with upstream history: " + found.describe())
    if found.confident and found.version:
        comp.version, comp.version_from = found.version, "inferred"
        comp.version_detail = found.describe()
        tag = found.releases[0]
        if comp.purl and "@" not in comp.purl:
            comp.purl = f"{comp.purl}@{tag}"
        comp.notes.append(f"version {found.version} is inferred from file hashes, not written in "
                          "the files; confirm it, then set it in flashwarden.yaml")
        if len(found.releases) > 1:
            comp.notes.append(f"its files are the same in releases {', '.join(found.releases)}; "
                              "the earliest is given")
        warnings.append(f"{comp.name}: version {found.version} inferred from file hashes; confirm "
                        "it and set it in flashwarden.yaml")
    differ = found.comparable - found.best
    if found.confident and differ:
        comp.notes.append(f"{differ} file(s) differ from that upstream state: local changes, "
                          "which a CVE fix list for that release may not cover")


def scan(build: Build, config: dict, prints: dict[str, dict] | None = None) -> Inventory:
    project = build.project_dir
    base = config.get("_base", project)
    warnings, incomplete = list(build.warnings), list(build.incomplete)
    product = config.get("product") or build.name
    supplier = config.get("supplier") or "NOASSERTION"
    if supplier == "NOASSERTION":
        warnings.append("no supplier set; add 'supplier' to ~/.config/flashwarden/defaults.yaml "
                        "(every project) or to the project's flashwarden.yaml")

    declared = []  # (component, [paths])
    for entry in config.get("components") or []:
        paths = [(base / p).resolve() for p in entry.get("paths", [])]
        comp = Component(f"own-{entry['name']}", entry["name"], "first-party",
                         supplier=entry.get("supplier", supplier), identity_from="settings")
        declared.append((comp, paths))
    default = Component(f"own-{product}", application_name(product), "first-party",
                        supplier=supplier, identity_from="path")
    unknown = Component("unknown", "unclassified files", "unknown",
                        notes=["not a known library and not under your source paths"])
    third: dict[tuple[str, Path], Component] = {}
    known = {found.root: found for found in build.known}
    vendored = _vendored_roots(config, base, warnings)
    roots: dict[int, Path] = {}

    per_file: dict[Path, identify.Found] = {}  # files recognised one by one

    def third_party(found: identify.Found, use_git: bool = True) -> Component:
        comp = third.get((found.key, found.root))
        if comp is None:
            licence = found.license
            licence_from = (("library-list" if found.identity_from == "library-list"
                             else "settings") if licence else None)
            if licence is None and use_git:
                licence = identify.directory_license(found.root)
                licence_from = "license-file" if licence else None
            comp = Component(found.key, found.name, "third-party", found.version,
                             found.supplier, found.purl, found.cpe, upstream=found.upstream,
                             package_license=licence, package_license_from=licence_from,
                             notes=[f"identified by: {found.evidence}"],
                             identity_from=found.identity_from,
                             version_from=found.version_from, copied_on=found.copied_on,
                             library=found.library or (None if found.key.startswith("vendored-")
                                                       else found.key))
            if found.source and re.match(r"https?://", found.source):
                comp.download = found.source
            elif found.source:
                comp.source_info = found.source
            if use_git and (found.root / ".git").exists():
                version, comp.commit = git_state(found.root)  # whole library
                if comp.version is None and version:
                    comp.version, comp.version_from = version, "git"
            third[(found.key, found.root)] = comp
        return comp

    def place(path: Path) -> tuple[Component, Path]:
        if path in per_file:
            found = per_file[path]
            return third_party(found, use_git=False), found.root
        # An explicit path in flashwarden.yaml beats automatic detection; of two
        # explicit paths, the deeper one wins.
        matches = [(len(p.parts), c, p) for c, paths in declared for p in paths if _inside(path, p)]
        deepest_vendored = max((len(r.parts) for r in vendored if _inside(path, r)), default=0)
        if matches and max(matches, key=lambda m: m[0])[0] >= deepest_vendored:
            _, comp, root = max(matches, key=lambda m: m[0])
            return comp, project if _inside(path, project) else root.parent
        found = identify.find_component(path, known, vendored)
        # A tree that holds the whole project does not claim the project's files
        # (a Zephyr application kept inside the Zephyr repository, for example).
        if found and not found.explicit and found.root != project \
                and _inside(project, found.root) and _inside(path, project):
            found = None
        if found:
            return third_party(found), found.root
        if _inside(path, project):
            return (unknown if declared else default), project
        return unknown, path.parent.parent

    def compiled_paths():
        for unit in build.units:
            if unit.source is None:
                continue
            if _inside(unit.source, build.build_dir) and build.build_dir != project:
                continue  # generated by the build system
            for path, kind in [(unit.source, "source")] + [(h, "header") for h in unit.headers]:
                if not path.is_file() or _is_toolchain(path):
                    continue
                if _inside(path, build.build_dir) and not _inside(project, build.build_dir):
                    continue  # generated headers
                yield unit, path, kind

    library_matches = _library_roots(config, list(dict.fromkeys(
        p for _, p, _ in compiled_paths())), project, vendored, warnings)

    _recognise_by_content(list(dict.fromkeys(p for _, p, _ in compiled_paths())), place,
                          default, unknown, project, known, per_file, build, warnings)

    uses: set[tuple[int, int]] = set()
    by_id: dict[int, Component] = {}
    includes: dict[Path, list[str]] = {}

    for unit in build.units:
        if unit.source is None:
            continue
        if _inside(unit.source, build.build_dir) and build.build_dir != project:
            continue  # generated by the build system
        linked = None if unit.linked_bytes is None else unit.linked_bytes > 0
        owner: dict[Path, Component] = {}
        for path, kind in [(unit.source, "source")] + [(h, "header") for h in unit.headers]:
            if not path.is_file() or _is_toolchain(path):
                continue
            if _inside(path, build.build_dir) and not _inside(project, build.build_dir):
                continue  # generated headers
            comp, root = place(path)
            _add_file(comp, path, root, kind, linked,
                      unit.linked_bytes if kind == "source" else None)
            roots[id(comp)] = root
            owner[path] = comp
            by_id[id(comp)] = comp
        # Direct dependencies: who writes an #include of whose header.
        for path, comp in owner.items():
            if path not in includes:
                includes[path] = re.findall(r'(?m)^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]',
                                            path.read_text("utf-8", "replace"))
            for name in includes[path]:
                name = name.removeprefix("./")
                for other, target in owner.items():
                    if target is not comp and (other.as_posix().endswith("/" + name)):
                        uses.add((id(comp), id(target)))
        if unit.linked_bytes is not None:
            comp, _ = place(unit.source) if unit.source.is_file() else (unknown, project)
            comp.linked_bytes = (comp.linked_bytes or 0) + unit.linked_bytes

    own = [c for c, _ in declared] + [default]
    components = [c for c in own + list(third.values()) + [unknown] if c.files]

    if config.get("license"):  # your code's licence, from settings or defaults
        for comp in components:
            if comp.category == "first-party":
                comp.package_license = config["license"]
                comp.package_license_from = config.get("_license_from", "settings")
    for (_, root), comp in third.items():
        match = library_matches.get(root)
        if match is None or not comp.files:
            continue
        differ = match.total - match.same
        if match.library.files and differ:
            comp.notes.append(f"{differ} of {match.total} compiled file(s) differ from the copies "
                              "recorded in the library list: local changes, or another version "
                              "of the library")

    _ioc_versions(build, components)

    used_roots = {root for (_, root), comp in third.items() if comp.files}
    for root, entry in vendored.items():
        if root not in used_roots:
            warnings.append(f"vendored root for {entry.name}: no compiled file was placed in it")

    for comp in components:
        if comp.category == "first-party":
            comp.version, comp.commit = git_state(roots[id(comp)], list(comp.files))
            comp.version_from = "git" if comp.version else None
            if comp.version is None:
                comp.version = config.get("version")
                comp.version_from = "settings" if comp.version else None
                comp.notes.append("not in a git repository: no commit recorded")
            elif comp.version.endswith("-dirty"):
                warnings.append(f"{comp.name}: built from uncommitted changes")
            if any(f.license == "GPL-3.0-or-later" and "OpenBLT" in f.path.read_text("utf-8", "replace")
                   for f in comp.files.values()):
                comp.notes.append("contains files with the OpenBLT GPL header (demo code you adapted)")
        elif comp.category == "third-party":
            if comp.version is None:
                _infer_version(comp, prints or {}, warnings)
            if comp.upstream_match is None:
                comp.notes.append("files are hashed but not compared with upstream: Flashwarden "
                                  "has no fingerprints of this library, or it has a version")
            sources = [f for f in comp.files.values() if f.kind == "source"]
            if sources and all(f.linked is False for f in sources):
                comp.notes.append("compiled, but no bytes of it are in the linked image")
            if comp.version is None:
                warnings.append(f"{comp.name}: version unknown")
            if comp.identity_from == "location":
                warnings.append(f"{comp.name}: named only from its folder; declare it under "
                                "'vendored' in flashwarden.yaml")

    if unknown.files:
        warnings.append(f"{len(unknown.files)} file(s) are unclassified; assign them in flashwarden.yaml")

    package = build.ioc.get("ProjectManager.FirmwarePackage", "")
    if IOC_FAMILY.fullmatch(package):
        for comp in components:
            if comp.supplier == "STMicroelectronics" and comp.category == "third-party" \
                    and not any(".ioc" in n for n in comp.notes):
                comp.notes.append(f".ioc says the project was generated with {package}")

    for comp in components:
        for licence, names in comp.unlinked_licenses.items():
            shown = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
            warnings.append(f"{comp.name}: {licence} is only in files not linked into the image "
                            f"({shown}); left out of its declared licence")
            comp.notes.append(f"{licence} appears only in {len(names)} file(s) not linked into "
                              "the image, so it is not part of the declared licence")

    own_holders = list(config.get("copyright_holders") or []) \
        + ([supplier] if supplier != "NOASSERTION" else [])
    folders: list[dict] = []
    templates: list[dict] = []
    for comp in components:
        if comp.category == "first-party":
            folders += [dict(row, component=comp.name)
                        for row in _check_first_party(comp, own_holders, warnings)]
            for f in sorted(comp.files.values(), key=lambda x: x.name):
                if f.template:
                    templates.append({"file": f.name, "library": f.template,
                                      "license": f.license, "holders": f.copyrights,
                                      "component": comp.name})
                    comp.notes.append(
                        f"{f.name} is {f.template}'s configuration template with your "
                        f"settings; its header ({f.license or 'no licence'}"
                        + (f", {', '.join(f.copyrights)}" if f.copyrights else "")
                        + ") is the template's, so it does not set this component's licence "
                        "or copyright")
        elif comp.category == "third-party":
            _describe_third_party(comp, build, warnings)

    components += _toolchain(build)
    components += _loose_objects(build, components, warnings)
    components += _opaque(config, base, components, warnings, incomplete)

    for override in config.get("overrides") or []:
        hits = [c for c in components if override.get("component") in (c.key, c.name)]
        if not hits:
            warnings.append(f"override for '{override.get('component')}' matched no component")
        for comp in hits:
            if override.get("version"):
                comp.notes.append(f"version set in flashwarden.yaml (detected: {comp.version})")
                comp.version = str(override["version"])
                comp.version_from = "settings"
                comp.purl, comp.cpe = identify.with_version(comp.purl, comp.cpe, comp.version)
                warnings[:] = [w for w in warnings if w != f"{comp.name}: version unknown"]
            if override.get("license"):
                comp.concluded_license = override["license"]
                comp.concluded_from = "settings"
                comp.notes.append("licence concluded from flashwarden.yaml")

    for comp in components:
        if comp.key == "openblt" and not comp.concluded_license:
            continue
        if comp.concluded_license or comp.file_licenses or comp.package_license:
            continue
        default = identify.known_license(re.sub(r"-armink$", "", comp.key))
        if default:
            comp.default_license, comp.license_detail = default
            comp.notes.append(f"licence {default[0]} is this package's known licence "
                              f"({default[1]}); it was not read from the files")

    for comp in components:
        if comp.category == "first-party" and comp.shown_license == "not stated":
            warnings.append(f"{comp.name}: your files state no licence; if the firmware has one "
                            "(LicenseRef-Proprietary for closed code, for example), set 'license' "
                            "in ~/.config/flashwarden/defaults.yaml or in the project's flashwarden.yaml")
        if comp.key == "openblt" and not comp.concluded_license:
            warnings.append("OpenBLT is recorded as GPL-3.0-or-later; if you hold Feaser's "
                            "commercial licence, add an override in flashwarden.yaml")

    depends: dict[str, set[str]] = {}
    keys: dict[int, str] = {}
    for index, comp in enumerate(components):
        keys[id(comp)] = f"{comp.key}#{index}"
    for source, target in uses:
        a, b = by_id[source], by_id[target]
        # A library including your configuration header does not depend on you.
        if a.category == "third-party" and b.category != "third-party":
            continue
        if id(a) in keys and id(b) in keys:
            depends.setdefault(keys[id(a)], set()).add(keys[id(b)])

    contact = config.get("contact")
    if not contact:
        warnings.append("no contact set; add 'contact' (email or web address) to "
                        "~/.config/flashwarden/defaults.yaml (every project) or to the project's "
                        "flashwarden.yaml")
    images = [(base / p).resolve() for p in config.get("images") or []]
    return Inventory(product, config.get("version") or next(
        (c.version for c in components if c.category == "first-party"), None),
        supplier, components, warnings, incomplete, depends, contact, images,
        config.get("variant"), folders=folders, templates=templates,
        settings_from=dict(config.get("_from") or {}),
        license=config.get("license"),
        libraries=[{"name": m.library.name, "folder": _shown_root(m.root, project),
                    "how": m.how, "used": m.root in vendored
                    and vendored[m.root].identity_from == "library-list"}
                   for m in library_matches.values()])
