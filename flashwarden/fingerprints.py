# SPDX-License-Identifier: Apache-2.0
"""Which upstream version a copied library came from, by comparing file hashes.

A fingerprint file holds, for each library, every version of every .c and .h
file in its upstream git history (main line only), as two short hashes:

- text: the file with line endings and trailing spaces evened out;
- code: the file with comments, #include lines and all white space removed, so
  a copy whose include paths or comments were edited still matches.

Each file version carries the range of upstream commits in which it was current.
A copy is placed where the most of its files were current at once. That gives a
range of commits, and the releases (tags) inside it. The result is inferred,
never observed: the version is not written in the files.

Fingerprint files are built from a local clone with `flashwarden fingerprints`,
so a scan never needs the network.
"""

import gzip
import hashlib
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

FORMAT = "flashwarden-fingerprints/1"
OLD_FORMATS = {"mcusbom-fingerprints/1"}  # files made before the rename to Flashwarden
BUNDLED = Path(__file__).parent / "data" / "fingerprints.json.gz"
SUFFIXES = (".c", ".h")
# A copy is placed with confidence when at least this many of its files, and
# this share of the files that exist upstream, were current at the same commit.
MIN_FILES = 3
MIN_SHARE = 0.8

_COMMENTS = re.compile(r'//[^\n]*|/\*.*?\*/|("(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\')', re.S)


def _short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def hashes(data: bytes) -> tuple[str, str | None]:
    """(text hash, code hash) of a file's bytes. The code hash is None for a
    file with no code left once comments and includes are gone."""
    text = data.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in text.split("\n")]
    while lines and not lines[-1]:
        lines.pop()
    plain = "\n".join(lines)
    code = _COMMENTS.sub(lambda m: m.group(1) or " ", plain)
    code = re.sub(r"(?m)^[ \t]*#[ \t]*include\b[^\n]*", "", code)
    code = re.sub(r"\s+", "", code)
    return _short(plain), (_short(code) if code else None)


# --- building a fingerprint file from a local clone


def _git(repo: Path, *args: str, binary: bool = False):
    result = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "--no-optional-locks",
                             "-C", str(repo), *args], capture_output=True, check=True)
    return result.stdout if binary else result.stdout.decode("utf-8", "replace")


def build_package(repo: Path, key: str, name: str, url: str | None = None,
                  ref: str = "HEAD") -> dict:
    """Fingerprints of one library from a local git clone (bare or not)."""
    log = _git(repo, "log", "--first-parent", "--reverse", "--no-renames", "-m", "--raw",
               "--no-abbrev", "--format=%x00%H %cs", ref, "--", *(f"*{s}" for s in SUFFIXES))
    commits: list[list[str]] = []
    current: dict[str, tuple[str, int]] = {}
    spans: list[tuple[str, str, int, int]] = []  # path, blob, first, last
    for line in log.split("\n"):
        if line.startswith("\x00"):
            sha, date = line[1:].split(" ", 1)
            commits.append([sha, date])
            continue
        if not line.startswith(":"):
            continue
        meta, path = line.split("\t", 1)
        parts = meta.split()
        if not path.endswith(SUFFIXES):
            continue
        new, status = parts[3], parts[4]
        index = len(commits) - 1
        if path in current:
            blob, first = current.pop(path)
            if index > first:
                spans.append((path, blob, first, index - 1))
        if status != "D" and set(new) != {"0"}:
            current[path] = (new, index)
    for path, (blob, first) in current.items():
        spans.append((path, blob, first, len(commits) - 1))

    blobs = sorted({blob for _, blob, _, _ in spans})
    content = _cat(repo, blobs)
    paths = sorted({p for p, _, _, _ in spans})
    path_index = {p: i for i, p in enumerate(paths)}
    entries = []
    for path, blob, first, last in sorted(spans, key=lambda s: (s[0], s[2])):
        text, code = content[blob]
        entries.append([path_index[path], text, code, first, last])

    positions = {sha: i for i, (sha, _) in enumerate(commits)}
    releases = {}
    for line in _git(repo, "for-each-ref", "refs/tags",
                     "--format=%(refname:short) %(objectname) %(*objectname)").splitlines():
        tag, *objects = line.split()
        target = objects[-1]
        # The last commit that changed a .c or .h file, on the tag's main line.
        last = _git(repo, "rev-list", "--first-parent", "-n", "1", target, "--",
                    *(f"*{s}" for s in SUFFIXES)).strip()
        if last in positions:
            releases[tag] = positions[last]
    return {"name": name, "repo": url, "head": commits[-1][0] if commits else None,
            "commits": [[sha[:12], date] for sha, date in commits], "releases": releases,
            "paths": paths, "files": entries}


def _cat(repo: Path, blobs: list[str]) -> dict[str, tuple[str, str | None]]:
    process = subprocess.Popen(["git", "-C", str(repo), "cat-file", "--batch"],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    out = {}
    try:
        for blob in blobs:
            process.stdin.write(blob.encode() + b"\n")
            process.stdin.flush()
            header = process.stdout.readline().split()
            size = int(header[2])
            data = process.stdout.read(size)
            process.stdout.read(1)
            out[blob] = hashes(data)
    finally:
        process.stdin.close()
        process.wait()
    return out


def write(path: Path, packages: dict[str, dict]):
    data = json.dumps({"format": FORMAT, "packages": packages}, separators=(",", ":"))
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write(data)


# --- reading and matching


def load(extra: list[Path] = (), bundled: bool = True) -> dict[str, dict]:
    """Fingerprint packages by library key. Files given later win per library."""
    packages: dict[str, dict] = {}
    for path in ([BUNDLED] if bundled and BUNDLED.is_file() else []) + list(extra):
        opener = gzip.open if path.suffix == ".gz" else open
        with opener(path, "rt", encoding="utf-8") as handle:
            data = json.load(handle)
        if data.get("format") != FORMAT and data.get("format") not in OLD_FORMATS:
            raise ValueError(f"{path.name}: not a Flashwarden fingerprint file ({FORMAT})")
        for key, package in data["packages"].items():
            package["_from"] = "bundled with Flashwarden" if path == BUNDLED else path.name
            packages[key] = package
    return packages


@dataclass
class Match:
    library: str
    files: int  # files of the copy compared (.c and .h)
    identical: int  # same text as an upstream version
    same_code: int  # same code, comments, includes or spacing differ
    changed: int  # a file of that name exists upstream, but no version matches
    not_upstream: int  # no upstream file of that name or content
    best: int  # files current at once in the best commit range
    first: list[str]  # commit, date: start of the best range
    last: list[str]  # commit, date: end of the best range
    releases: list[str] = field(default_factory=list)  # tags inside the range
    before: str | None = None  # newest release before the range
    source: str = ""  # where the fingerprints came from
    repo: str | None = None
    head: list[str] | None = None  # newest commit the fingerprints know

    @property
    def comparable(self) -> int:
        return self.identical + self.same_code + self.changed

    @property
    def confident(self) -> bool:
        return self.best >= MIN_FILES and self.best >= MIN_SHARE * self.comparable

    @property
    def version(self) -> str | None:
        """The earliest release in the range, when the match is confident."""
        if not (self.confident and self.releases):
            return None
        return self.releases[0].removeprefix("v") if re.match(r"v\d", self.releases[0]) \
            else self.releases[0]

    def describe(self) -> str:
        counts = (f"{self.best} of {self.comparable} file(s) that exist upstream match one "
                  f"upstream state ({self.identical} identical, {self.same_code} with the same "
                  f"code but other comments, includes or spacing; {self.changed} changed)")
        if self.not_upstream:
            counts += f"; {self.not_upstream} file(s) are not in upstream"
        if not self.best:
            return (f"none of the {self.files} file(s) matches any version in the upstream "
                    f"history of {self.repo or self.library} ({self.changed} have an upstream "
                    f"file of the same name; {self.not_upstream} are not in upstream)")
        span = (f"commit {self.first[0]} ({self.first[1]})" if self.first == self.last else
                f"commits {self.first[0]} ({self.first[1]}) to {self.last[0]} ({self.last[1]})")
        where = f"{span} of {self.repo or self.library}"
        if self.releases:
            where += f", which includes release {', '.join(self.releases)}"
        elif self.before:
            where += f", after release {self.before}"
        if self.head and self.last == self.head:
            where += f" (newest commit in the fingerprints, from {self.source})"
        return f"{counts}; best match: {where}"


def match(package: dict, library: str, files: list[tuple[str, bytes]]) -> Match | None:
    """Place a copy, given as (name, bytes) of its .c and .h files, in a
    library's history. None if no file of it is in the fingerprints."""
    files = [(n, d) for n, d in files if n.endswith(SUFFIXES)]
    if not files:
        return None
    paths = package["paths"]
    by_text: dict[str, list[list]] = {}
    by_code: dict[str, list[list]] = {}
    for entry in package["files"]:
        by_text.setdefault(entry[1], []).append(entry)
        if entry[2]:
            by_code.setdefault(entry[2], []).append(entry)
    names = {p.rsplit("/", 1)[-1] for p in paths}
    count = len(package["commits"])
    cover = [0] * (count + 1)
    identical = same_code = changed = not_upstream = 0
    for name, data in files:
        text, code = hashes(data)
        base = name.rsplit("/", 1)[-1]
        hits = by_text.get(text)
        if hits:
            identical += 1
        elif code and by_code.get(code):
            hits = by_code[code]
            same_code += 1
        elif base in names:
            changed += 1
            continue
        else:
            not_upstream += 1
            continue
        named = [h for h in hits if paths[h[0]].rsplit("/", 1)[-1] == base]
        marks = [0] * (count + 1)
        for _, _, _, first, last in named or hits:
            marks[first] += 1
            marks[last + 1] -= 1
        running = 0
        for index in range(count):  # one count per file, over the union of its ranges
            running += marks[index]
            if running > 0:
                cover[index] += 1
                cover[index + 1] -= 1
    totals, running = [], 0
    for index in range(count):
        running += cover[index]
        totals.append(running)
    best = max(totals, default=0)
    if identical + same_code == 0 or best == 0:
        result = Match(library, len(files), identical, same_code, changed, not_upstream, 0,
                       [], [])
    else:
        at = [i for i, v in enumerate(totals) if v == best]
        first, last = at[0], at[-1]
        releases = sorted((tag for tag, i in package["releases"].items()
                           if first <= i <= last and totals[i] == best),
                          key=lambda t: package["releases"][t])
        before = max((t for t, i in package["releases"].items() if i < first),
                     key=lambda t: package["releases"][t], default=None)
        result = Match(library, len(files), identical, same_code, changed, not_upstream, best,
                       package["commits"][first], package["commits"][last], releases, before)
    result.source, result.repo = package.get("_from", ""), package.get("repo")
    result.head = package["commits"][-1] if package["commits"] else None
    return result
