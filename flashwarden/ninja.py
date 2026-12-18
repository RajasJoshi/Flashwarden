# SPDX-License-Identifier: Apache-2.0
"""Read Ninja's dependency log (.ninja_deps) without running anything.

Ninja deletes the compiler's .d files and keeps their content here. Layout:
a signature, a version, then records. A path record is the path padded to four
bytes plus a checksum; a dependency record (high bit of the size set) is the
output's path number, a timestamp, then the numbers of the files it depends on.
"""

import struct
from pathlib import Path

SIGNATURE = b"# ninjadeps\n"


def read_deps(path: Path) -> dict[str, list[str]]:
    data = path.read_bytes()
    if not data.startswith(SIGNATURE):
        raise ValueError(".ninja_deps has an unknown signature")
    version = struct.unpack_from("<i", data, len(SIGNATURE))[0]
    if version not in (3, 4):
        raise ValueError(f".ninja_deps version {version} is not supported")
    skip = 3 if version == 4 else 2  # output number + 64-bit or 32-bit time
    offset = len(SIGNATURE) + 4
    paths: list[str] = []
    deps: dict[str, list[str]] = {}
    while offset + 4 <= len(data):
        size = struct.unpack_from("<I", data, offset)[0]
        is_deps, size = bool(size >> 31), size & 0x7FFFFFFF
        offset += 4
        if offset + size > len(data) or size % 4:
            break  # a truncated last record, as after an interrupted build
        if is_deps:
            numbers = struct.unpack_from(f"<{size // 4}I", data, offset)
            if numbers[0] < len(paths):
                deps[paths[numbers[0]]] = [paths[n] for n in numbers[skip:] if n < len(paths)]
        else:
            paths.append(data[offset:offset + size - 4].rstrip(b"\0").decode("utf-8", "replace"))
        offset += size
    return deps
