# SPDX-License-Identifier: Apache-2.0
"""Readers for GNU toolchain outputs: dependency files, linker maps, ELF."""

import re
import struct
from collections import defaultdict
from pathlib import Path

_TOKEN = re.compile(r"(?:\\ |\\#|\S)+")
_RULE = re.compile(r":(?=\s|$)")  # a drive-letter colon is followed by a slash


def parse_depfile(text: str) -> list[str]:
    """Prerequisites of the first rule in a .d file (source first)."""
    logical = text.replace("\\\r\n", " ").replace("\\\n", " ")
    for line in logical.splitlines():
        match = _RULE.search(line)
        if match:
            return [
                t.replace("\\ ", " ").replace("\\#", "#").replace("$$", "$")
                for t in _TOKEN.findall(line[match.end():])
            ]
    return []


_CONTRIB = re.compile(
    r"^\s+(?:\S+\s+)?0x[0-9a-fA-F]+\s+0x([0-9a-fA-F]+)\s+(\S.*?\.(?:o|obj)\)?|\S.*?\.a\(.+\))\s*$"
)
_NOT_IN_IMAGE = (".debug", ".comment", ".ARM.attributes", ".stab", "/DISCARD/")


def parse_map(text: str) -> dict[str, int]:
    """Bytes each object or archive member contributes to the linked image."""
    sizes: dict[str, int] = defaultdict(int)
    in_map = False
    section = ""
    for line in text.splitlines():
        if line.startswith("Linker script and memory map"):
            in_map = True
            continue
        if not in_map or not line:
            continue
        if line.startswith("Cross Reference Table"):
            break
        if not line[0].isspace():
            section = line.split()[0]
            continue
        if section.startswith(_NOT_IN_IMAGE):
            continue
        match = _CONTRIB.match(line)
        if match and int(match.group(1), 16):
            sizes[match.group(2)] += int(match.group(1), 16)
    return dict(sizes)


def split_member(name: str) -> tuple[str, str | None]:
    """'dir/libc_nano.a(memcpy.o)' -> ('dir/libc_nano.a', 'memcpy.o')."""
    match = re.match(r"^(.*\.a)\((.+)\)$", name)
    return (match.group(1), match.group(2)) if match else (name, None)


def _sections(data: bytes) -> list[tuple[bytes, int, int, int]]:
    """(name, type, offset, size) of each section of an ELF file, or []."""
    if data[:4] != b"\x7fELF":
        return []
    try:
        end = "<" if data[5] == 1 else ">"
        if data[4] == 1:  # 32-bit
            shoff = struct.unpack_from(end + "I", data, 32)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(end + "HHH", data, 46)
            fmt = end + "IIIIII"
        else:
            shoff = struct.unpack_from(end + "Q", data, 40)[0]
            shentsize, shnum, shstrndx = struct.unpack_from(end + "HHH", data, 58)
            fmt = end + "IIQQQQ"
        headers = [struct.unpack_from(fmt, data, shoff + i * shentsize) for i in range(shnum)]
        names = headers[shstrndx][4]
        found = []
        for name, kind, _flags, _addr, offset, size in headers:
            start = names + name
            found.append((data[start:data.index(b"\0", start)], kind, offset, size))
        return found
    except (struct.error, IndexError, ValueError):
        return []


def elf_compilers(path: Path) -> list[str]:
    """Compiler identification strings from an ELF .comment section."""
    data = path.read_bytes()
    for name, _kind, offset, size in _sections(data):
        if name == b".comment":
            parts = data[offset:offset + size].split(b"\0")
            return sorted({p.decode("utf-8", "replace") for p in parts if p})
    return []


def elf_build_id(path: Path) -> str | None:
    """The GNU build ID the linker wrote (-Wl,--build-id), as hex, if any."""
    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        return None
    end = "<" if data[5] == 1 else ">"
    for name, kind, offset, size in _sections(data):
        if kind != 7:  # SHT_NOTE
            continue
        position = offset
        while position + 12 <= offset + size:
            try:
                namesz, descsz, note = struct.unpack_from(end + "III", data, position)
            except struct.error:
                break
            owner = position + 12
            desc = owner + ((namesz + 3) & ~3)
            if note == 3 and data[owner:owner + namesz].rstrip(b"\0") == b"GNU" and descsz:
                return data[desc:desc + descsz].hex()
            position = desc + ((descsz + 3) & ~3)
    return None
