# SPDX-License-Identifier: Apache-2.0
"""Calling Flashwarden from Python, for scripts and a future GUI.

Both functions run what the command line runs, write the same files and
return plain dicts (JSON-ready) instead of printing:

    from flashwarden import api
    sbom = api.scan(cubeide="path/to/project", output="out")   # or make=, cmake=, zephyr=
    report = api.check("path/to/project", output="check-out", path_map=[...])

scan() returns {"code": 0|2|3, "results": [scan.json content, ...]}.
check() returns the content of report.json (format "flashwarden-check/1").
"""
from __future__ import annotations

import json
from pathlib import Path

from . import check as _check
from . import cli


def _scan_args(**options) -> list[str]:
    argv = ["scan"]
    for key, value in options.items():
        if value is None or value is False:
            continue
        flag = "--" + key.replace("_", "-")
        if key == "output":
            flag = "-o"
        if value is True:
            argv.append(flag)
        elif isinstance(value, (list, tuple)):
            for item in value:
                argv += [flag, str(item)]
        else:
            argv += [flag, str(value)]
    return argv


def scan(**options) -> dict:
    """Write an SBOM. Takes the `flashwarden scan` options as keywords, e.g.
    cubeide="proj", config="Release", output="out", strict=True,
    path_map=["OLD=NEW"]. Raises ValueError on bad input."""
    if not any(options.get(k) for k in ("cubeide", "zephyr", "make", "cmake")):
        raise ValueError("give cubeide=, zephyr=, make= or cmake=")
    args = cli.build_parser().parse_args(_scan_args(**options))
    records = cli.run_scan(args, quiet=True)
    results = []
    for record in records:
        path = Path(record["output"]) / "scan.json"
        results.append(json.loads(path.read_text("utf-8")) if path.is_file() else
                       {"output": str(record["output"]), "problems": record["problems"]})
    return {"code": max(r["code"] for r in records), "results": results}


def check(project, output="flashwarden-check", **options) -> dict:
    """Build, scan and check a CubeIDE, Make or CMake project. Keywords are those
    of flashwarden.check.check(): kind ("cubeide", "make" or "cmake"; for cmake,
    project is the build folder), source, target, compile_commands, build_dir,
    map_file, elf, config, policy_file, build, path_map, jobs, baseline,
    write_baseline, build_id, variant, skip, require_tools, scope.
    The result's "exit_code" is what the command would exit with."""
    options.setdefault("echo", False)
    options.setdefault("github", False)
    result = _check.check(Path(project), Path(output), **options)
    return result.to_dict()
