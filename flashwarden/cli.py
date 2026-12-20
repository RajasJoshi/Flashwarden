# SPDX-License-Identifier: Apache-2.0
import argparse
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

from . import __version__, compiledb, cubeide, fingerprints, libraries, scan, spdx3, zephyr


def _summary(inventory: scan.Inventory, strict: list[str] | None = None) -> str:
    rows = ["| Component | Version | Type | Evidence | Files | Bytes linked | Licence | "
            "Licence from |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for c in inventory.components:
        version = (c.version or "unknown") + (" (inferred)" if c.version_from == "inferred" else "")
        rows.append(f"| {c.name} | {version} | {c.category} | {c.evidence_level} | "
                    f"{len(c.files)} | {'' if c.linked_bytes is None else c.linked_bytes} | "
                    f"{c.shown_license} | {c.license_from} |")
    head = [f"- Variant: {inventory.variant or 'not set'}",
            f"- Build ID: {inventory.build_id or 'none'}"
            + (f" (from {inventory.build_id_from})" if inventory.build_id else ""),
            f"- ELF SHA-256: {inventory.firmware_sha256 or 'no ELF found'}"]
    for key, label, value in (("supplier", "Supplier", inventory.supplier),
                              ("contact", "Contact", inventory.contact),
                              ("license", "Licence of your code", inventory.license)):
        where = inventory.settings_from.get(key)
        head.append(f"- {label}: {value} (from {where})" if where and value
                    else f"- {label}: not set")
    parts = [f"# SBOM summary: {inventory.product}", "", *head, "", *rows]
    by_hand = [c for c in inventory.components if c.cve_check == "by hand"]
    if by_hand:
        parts += ["", "## Check by hand for known vulnerabilities", "",
                  "These have no version, so a vulnerability (CVE) database cannot be matched "
                  "to them. Check each one's security advisories and fixes against your copy:", ""]
        parts += [f"- {c.name}: {c.cve_hint}" for c in by_hand]
    if inventory.libraries:
        parts += ["", "## Libraries from your library list", "",
                  "| Library | Folder | Found by | Used |", "| --- | --- | --- | --- |"]
        for lib in inventory.libraries:
            parts.append(f"| {lib['name']} | {lib['folder']} | {lib['how']} | "
                         + ("yes" if lib["used"] else "no: the project's flashwarden.yaml names it")
                         + " |")
    if inventory.folders:
        parts += ["", "## Your code by folder", "",
                  "Check that each folder is yours. A folder that is someone else's code "
                  "belongs under 'vendored' in flashwarden.yaml, or in your library list if you "
                  "copy it into other projects too.", "",
                  "| Folder | Files | Bytes linked | Licences | Copyright lines |",
                  "| --- | --- | --- | --- | --- |"]
        for row in inventory.folders:
            holders = ", ".join(row["holders"][:4]) + (
                f" and {len(row['holders']) - 4} more" if len(row["holders"]) > 4 else "")
            parts.append(f"| {row['folder']} | {row['files']} | "
                         f"{'' if row['bytes'] is None else row['bytes']} | "
                         f"{', '.join(sorted(row['licenses'])) or 'none stated'} | "
                         f"{holders or 'none'} |")
    if inventory.templates:
        parts += ["", "Library configuration templates in your code. They hold your settings; "
                  "their licence and copyright header is the library's and is not counted as "
                  "yours:", ""]
        for t in inventory.templates:
            header = ", ".join(filter(None, [t["license"], *t["holders"]])) or "no header"
            parts.append(f"- {t['file']}: {t['library']} template ({header})")
    for title, items in (("Strict check failed", strict or []),
                         ("Scan incomplete", inventory.incomplete), ("Warnings", inventory.warnings)):
        if items:
            parts += ["", f"## {title}", "", *(f"- {x}" for x in items)]
    return "\n".join(parts) + "\n"


def build_parser() -> argparse.ArgumentParser:
    """The command line, for main() and for running a scan from Python (api.py)."""
    parser = argparse.ArgumentParser(
        prog="flashwarden",
        description="Firmware SBOM and security tooling: SPDX 3.0.1 SBOMs for MCU firmware "
                    "(STM32CubeIDE, Zephyr, Make and CMake builds)")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    s = commands.add_parser("scan", help="scan a built project and write an SBOM")
    source = s.add_mutually_exclusive_group(required=True)
    source.add_argument("--cubeide", type=Path, metavar="DIR",
                        help="STM32CubeIDE project folder (build it first)")
    source.add_argument("--zephyr", type=Path, metavar="BUILD",
                        help="Zephyr build folder (plain or sysbuild)")
    source.add_argument("--make", type=Path, metavar="DIR",
                        help="Makefile project folder, built, with compile_commands.json "
                             "(from bear, or from flashwarden check --make)")
    source.add_argument("--cmake", type=Path, metavar="BUILD",
                        help="CMake build folder, built with CMAKE_EXPORT_COMPILE_COMMANDS=ON")
    s.add_argument("--config", help="CubeIDE build configuration, e.g. Release")
    s.add_argument("--build-dir", type=Path,
                   help="CubeIDE build folder, if not DIR/<config>; with --make, the folder "
                        "with the objects, map and ELF, if not DIR")
    s.add_argument("--compile-commands", type=Path, metavar="FILE",
                   help="with --make or --cmake: compile_commands.json, if not in the "
                        "usual place")
    s.add_argument("--map", type=Path, metavar="FILE",
                   help="with --make or --cmake: the linker map (default: found in the "
                        "build folder)")
    s.add_argument("--elf", type=Path, metavar="FILE",
                   help="with --make or --cmake: the linked ELF image (default: next to the map)")
    s.add_argument("--settings", type=Path,
                   help="flashwarden.yaml (default: in the project or application folder)")
    s.add_argument("--defaults", type=Path, metavar="FILE",
                   help="your defaults (default: ~/.config/flashwarden/defaults.yaml, if it exists)")
    s.add_argument("--no-defaults", action="store_true",
                   help="ignore your defaults.yaml and your library folder")
    s.add_argument("--libraries", action="append", default=[], type=Path, metavar="PATH",
                   help="a library file or folder of them, e.g. one your team shares, used "
                        "beside your own (repeatable)")
    s.add_argument("--supplier", help="supplier of the firmware (overrides the yaml files)")
    s.add_argument("--contact", help="email or web address for the SBOM (overrides the yaml files)")
    s.add_argument("--license", help="SPDX licence of your own code, e.g. LicenseRef-Proprietary "
                                     "(overrides the yaml files)")
    s.add_argument("--path-map", action="append", default=[], metavar="OLD=NEW",
                   help="rewrite paths recorded on another machine")
    s.add_argument("--image", action="append", default=[], type=Path,
                   help="another file you ship, e.g. the signed binary (repeatable)")
    s.add_argument("--include-files", action="store_true",
                   help="also list every source file in the SBOM (default: packages only)")
    s.add_argument("--strict", action="store_true",
                   help="exit 3 if a version is unknown, a file is unclassified or evidence "
                        "is missing")
    s.add_argument("--variant", help="product variant name, e.g. eu-868 (overrides flashwarden.yaml)")
    s.add_argument("--build-id", help="your build ID, e.g. the CI run number (default: the ELF's "
                                      "GNU build ID, else its SHA-256)")
    s.add_argument("--fingerprints", action="append", default=[], type=Path, metavar="FILE",
                   help="upstream fingerprints made with 'flashwarden fingerprints', used beside the "
                        "bundled ones to infer versions of copied libraries (repeatable)")
    s.add_argument("--no-fingerprints", action="store_true",
                   help="do not compare copied libraries with upstream")
    s.add_argument("-o", "--output", type=Path, default=Path("flashwarden-out"))
    f = commands.add_parser("fingerprints",
                            help="make a fingerprint file from local git clones of libraries")
    f.add_argument("--repo", action="append", required=True, metavar="KEY=DIR",
                   help="library key (as in the SBOM, e.g. freemodbus, libopencm3) and a local "
                        "clone of its upstream repository (repeatable)")
    f.add_argument("--url", action="append", default=[], metavar="KEY=URL",
                   help="upstream address to record for a library")
    f.add_argument("--ref", default="HEAD", help="branch or commit to read (default HEAD)")
    f.add_argument("-o", "--output", type=Path, required=True, help="file to write (.json.gz)")
    lib = commands.add_parser(
        "library", help="record a library you copy into projects, so any scan recognises it")
    lib.add_argument("name", help="the library's name, e.g. c_lib")
    where = lib.add_mutually_exclusive_group(required=True)
    where.add_argument("--folder", type=Path, metavar="DIR",
                       help="its folder in a project: every source and header file is hashed")
    where.add_argument("--evidence", type=Path, metavar="FILE",
                       help="evidence.json from a scan: the files of the component of that name "
                            "(or --component) are recorded")
    lib.add_argument("--component", help="component name in evidence.json, if not NAME")
    lib.add_argument("--folder-name", action="append", default=[], metavar="NAME",
                     help="folder name that marks the library (repeatable; default: the "
                          "folder's name, or NAME with --evidence)")
    lib.add_argument("--version")
    lib.add_argument("--supplier")
    lib.add_argument("--license", help="SPDX licence, e.g. LicenseRef-Proprietary")
    lib.add_argument("--source", help="where it was copied from: a URL or text")
    lib.add_argument("--copied-on", help="when: YYYY, YYYY-MM or YYYY-MM-DD")
    lib.add_argument("--purl")
    lib.add_argument("--cpe")
    lib.add_argument("--replace", action="store_true",
                     help="forget hashes recorded before (default: add these to them)")
    lib.add_argument("-o", "--output", type=Path,
                     help="file to write (default: ~/.config/flashwarden/libraries/NAME.yaml)")
    from . import check
    check.add_parser(commands)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "fingerprints":
        return _fingerprints(args)
    if args.command == "library":
        return _library(args)

    if args.command == "check":
        from . import check
        return check.main_from_args(args)
    try:
        return max(r["code"] for r in run_scan(args))
    except (ValueError, OSError, ET.ParseError, yaml.YAMLError, KeyError) as error:
        print(f"flashwarden: error: {error}", file=sys.stderr)
        return 1


def run_scan(args, quiet: bool = False) -> list[dict]:
    """Scan as the 'scan' command does and write its files. Returns one record
    per image: output folder, exit code, inventory and strict-check problems.
    Raises ValueError (and OSError and the like) where the command prints an error."""
    if any("=" not in m for m in args.path_map):
        raise ValueError("--path-map needs OLD=NEW")
    path_map = [tuple(m.split("=", 1)) for m in args.path_map]
    kind = next((k for k in compiledb.KINDS if getattr(args, k, None)), None)
    extra = [f"--{o.replace('_', '-')}" for o in ("compile_commands", "map", "elf")
             if getattr(args, o, None)]
    if extra and not kind:
        raise ValueError(f"{', '.join(extra)}: only with --make or --cmake")
    if kind:
        builds = [(compiledb.read_build(kind, getattr(args, kind), args.compile_commands,
                                        args.build_dir, args.map, args.elf, path_map),
                   args.output)]
    elif args.cubeide:
        builds = [(cubeide.read_build(args.cubeide, args.config, args.build_dir, path_map),
                   args.output)]
    else:
        domains = zephyr.domains(args.zephyr)
        if len(domains) > 1 and (args.image or args.build_id):
            raise ValueError("--image and --build-id are ambiguous with sysbuild: "
                             "scan one image folder")
        builds = [(zephyr.read_build(folder, path_map),
                   args.output / name if name else args.output) for name, folder in domains]
    prints = {} if args.no_fingerprints else fingerprints.load(args.fingerprints)
    defaults_path, defaults = _defaults(args)
    library_paths = _library_paths(args, defaults_path, defaults)
    library_list = libraries.load(library_paths)
    notes = _legacy_folder_notes(args, defaults_path, library_paths)
    return [_run(args, build, output, prints, defaults_path, defaults, library_list,
                 notes, quiet)
            for build, output in builds]


def _defaults(args) -> tuple[Path | None, dict]:
    """Your defaults.yaml: --defaults, else the one in your config folder."""
    if args.no_defaults:
        if args.defaults:
            raise ValueError("--defaults and --no-defaults together")
        return None, {}
    path = args.defaults or libraries.active_config_dir()[0] / "defaults.yaml"
    if not path.is_file():
        if args.defaults:
            raise ValueError(f"defaults file not found: {path}")
        return None, {}
    return path, libraries.load_defaults(path)


def _library_paths(args, defaults_path: Path | None, defaults: dict) -> list[Path]:
    """Library lists: those defaults.yaml names (else the libraries folder beside
    it, or in your config folder, if it exists), then --libraries."""
    paths = []
    if not args.no_defaults:
        folder = (defaults_path.parent if defaults_path
                  else libraries.active_config_dir()[0]) / "libraries"
        paths = defaults.get("libraries", [folder] if folder.is_dir() else [])
    return paths + list(args.libraries)


def _legacy_folder_notes(args, defaults_path: Path | None,
                         library_paths: list[Path]) -> list[str]:
    """A warning when your defaults or libraries came from the old ~/.config/mcusbom."""
    folder, old = libraries.active_config_dir()
    if not old or args.no_defaults or args.defaults:
        return []
    used = [p for p in ([defaults_path] if defaults_path else []) + library_paths
            if p.resolve().is_relative_to(folder.resolve())]
    return [libraries.legacy_folder_note(folder)] if used else []


def _library(args) -> int:
    try:
        entry = {"name": args.name.strip()}
        if not entry["name"]:
            raise ValueError("give the library a name")
        if args.folder:
            if not args.folder.is_dir():
                raise ValueError(f"not a folder: {args.folder}")
            files = libraries.code_files(args.folder)
            folders = args.folder_name or [args.folder.resolve().name]
        else:
            component = args.component or args.name
            rows = json.loads(args.evidence.read_text("utf-8"))
            if not isinstance(rows, list):
                raise ValueError(f"{args.evidence}: not an evidence.json from flashwarden")
            files = {r["file"]: r["sha256"] for r in rows
                     if isinstance(r, dict) and r.get("component") == component
                     and r.get("sha256") and not str(r.get("file", "")).startswith("external/")}
            if not files:
                names = sorted({r.get("component") for r in rows if isinstance(r, dict)})
                raise ValueError(f"no component '{component}' in {args.evidence}; it has: "
                                 + ", ".join(str(n) for n in names))
            folders = args.folder_name or [args.name]
        if not files:
            raise ValueError("no source or header files found to record")
        stem = re.sub(r"[^A-Za-z0-9._-]+", "-", args.name).strip(".-") or "library"
        folder, old = libraries.active_config_dir()
        output = args.output or folder / "libraries" / f"{stem}.yaml"
        if old and not args.output:
            print(f"Note: {libraries.legacy_folder_note(folder)}", file=sys.stderr)
        old = {}
        if output.is_file():
            found = libraries.load([output])
            if len(found) != 1 or found[0].name.lower() != args.name.lower():
                raise ValueError(f"{output} describes {', '.join(x.name for x in found)}, not "
                                 f"{args.name}; choose another file with -o")
            lib = found[0]
            old = {"name": lib.name, "folders": lib.folders, "version": lib.version,
                   "supplier": lib.supplier, "license": lib.license, "purl": lib.purl,
                   "cpe": lib.cpe, "source": lib.source, "copied_on": lib.copied_on,
                   "files": {} if args.replace else lib.files}
        entry = {**{k: None for k in ("version", "supplier", "license", "source", "copied_on",
                                      "purl", "cpe")}, **old, "name": old.get("name", args.name)}
        for key in ("version", "supplier", "license", "source", "copied_on", "purl", "cpe"):
            value = getattr(args, key)
            if value is not None:
                entry[key] = value
        entry["folders"] = list(dict.fromkeys(
            ([] if args.replace or args.folder_name else old.get("folders", [])) + folders))
        merged = {rel: list(v) for rel, v in (old.get("files") or {}).items()}
        added = 0
        for rel, value in files.items():
            if value not in merged.setdefault(rel, []):
                merged[rel].append(value)
                added += 1
        entry["files"] = {rel: sorted(v) for rel, v in merged.items()}
        ordered = {k: entry.get(k) for k in ("name", "folders", "version", "supplier", "license",
                                             "source", "copied_on", "purl", "cpe", "files")}
        # Check it the way a scan will read it, before writing.
        libraries._check_library(dict(ordered, files={k: v for k, v in ordered["files"].items()}),
                                 "library", output)
        libraries.write_library(output, ordered)
    except (ValueError, OSError, KeyError, json.JSONDecodeError, yaml.YAMLError) as error:
        print(f"flashwarden: error: {error}", file=sys.stderr)
        return 1
    print(f"{entry['name']}: recorded {len(files)} file(s), {added} new hash(es); folder names: "
          f"{', '.join(entry['folders'])}")
    print(f"Wrote {output}")
    if not (entry.get("version") or entry.get("source")):
        print("Add 'source' and 'copied_on' (or 'version') to it, so scans can say where the "
              "library came from.")
    return 0


def _fingerprints(args) -> int:
    try:
        urls = dict(u.split("=", 1) for u in args.url)
        packages = {}
        for entry in args.repo:
            if "=" not in entry:
                raise ValueError("--repo needs KEY=DIR")
            key, folder = entry.split("=", 1)
            package = fingerprints.build_package(Path(folder), key, key, urls.get(key), args.ref)
            packages[key] = package
            print(f"{key}: {len(package['commits'])} commits, {len(package['files'])} file "
                  f"versions, releases: {', '.join(package['releases']) or 'none'}")
        fingerprints.write(args.output, packages)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"flashwarden: error: {error}", file=sys.stderr)
        return 1
    print(f"Wrote {args.output}; use it with: flashwarden scan --fingerprints {args.output} ...")
    return 0


def _run(args, build, output: Path, prints: dict | None = None,
         defaults_path: Path | None = None, defaults: dict | None = None,
         library_list: list | None = None, notes: list[str] | None = None,
         quiet: bool = False) -> dict:
    """Scan one image and write its files. Returns its record (see run_scan)."""
    settings, settings_notes = _project_settings(args.settings, build.project_dir)
    cli = {"supplier": getattr(args, "supplier", None), "contact": getattr(args, "contact", None),
           "license": getattr(args, "license", None)}
    if cli["license"] and not scan._LICENSE.fullmatch(cli["license"]):
        raise ValueError("--license must be an SPDX licence expression")
    config = scan.merge_settings(scan.load_config(settings), settings, defaults or {},
                                 defaults_path, cli, library_list)
    inventory = scan.scan(build, config, prints)
    inventory.warnings += [*settings_notes, *(notes or [])]
    inventory.images += [p.resolve() for p in args.image]
    inventory.incomplete += [f"shipped image not found: {p.name}"
                             for p in inventory.images if not p.is_file()]
    if args.variant:
        inventory.variant = args.variant
    scan.identify_build(inventory, build, args.build_id)
    problems = scan.strict_problems(inventory) if args.strict else []
    document = spdx3.document(inventory, build, include_files=args.include_files)
    output.mkdir(parents=True, exist_ok=True)
    target = output / "firmware.spdx.json"
    target.write_text(spdx3.dumps(document), "utf-8")
    summary = _summary(inventory, problems)
    (output / "summary.md").write_text(summary, "utf-8")
    (output / "evidence.json").write_text(json.dumps(_evidence(inventory), indent=1), "utf-8")
    code = 3 if problems else 2 if inventory.incomplete else 0
    (output / "scan.json").write_text(
        json.dumps(scan_record(inventory, problems, code), indent=1), "utf-8")
    if not quiet:
        print(summary)
        print(f"Wrote {target} (share) and {output / 'evidence.json'} (keep: lists your files)")
    if problems:
        print(f"flashwarden: strict check failed for {output}:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
    return {"output": output, "code": code, "inventory": inventory, "problems": problems}


def scan_record(inventory: scan.Inventory, problems: list[str], code: int) -> dict:
    """What summary.md says, as data (scan.json): for scripts, CI and a GUI."""
    return {
        "format": "flashwarden-scan/1", "flashwarden": __version__, "exit_code": code,
        "product": inventory.product, "variant": inventory.variant,
        "build_id": inventory.build_id, "build_id_from": inventory.build_id_from,
        "elf_sha256": inventory.firmware_sha256,
        "supplier": inventory.supplier, "contact": inventory.contact,
        "license": inventory.license,
        "components": [{
            "name": c.name, "version": c.version, "version_from": c.version_from,
            "category": c.category, "evidence": c.evidence_level, "files": len(c.files),
            "linked_bytes": c.linked_bytes, "license": c.shown_license,
            "license_from": c.license_from, "cve_check": c.cve_check, "commit": c.commit,
            "origin": c.origin} for c in inventory.components],
        "strict_problems": problems, "incomplete": inventory.incomplete,
        "warnings": inventory.warnings}


def _project_settings(given: Path | None, project_dir: Path) -> tuple[Path | None, list[str]]:
    """The project's settings file: --settings, else flashwarden.yaml, else the
    old name mcusbom.yaml. Returns it and any warning about the old name."""
    if given is not None:
        return given, []
    new = project_dir / "flashwarden.yaml"
    old = project_dir / f"{libraries.OLD_NAME}.yaml"
    if new.is_file():
        return new, ([f"{libraries.shown(old)} is ignored because flashwarden.yaml is there; "
                      "move anything you still need from it into flashwarden.yaml and delete it"]
                     if old.is_file() else [])
    if old.is_file():
        return old, [f"settings read from {libraries.shown(old)}, the old name (MCUSBOM); "
                     "rename it to flashwarden.yaml"]
    return None, []


def _evidence(inventory: scan.Inventory) -> list[dict]:
    return [{"component": c.name, "version": c.version, "evidence": c.evidence_level,
             "version_from": c.version_from, "version_detail": c.version_detail,
             "file": f.name, "sha256": f.sha256, "kind": f.kind, "class": f.classification,
             "linked": f.linked, "license": f.license, "copyright": f.copyrights,
             "license_from": c.license_from, "cve_check": c.cve_check,
             "origin": c.origin}
            for c in inventory.components
            for f in sorted(c.files.values(), key=lambda x: x.name)]
