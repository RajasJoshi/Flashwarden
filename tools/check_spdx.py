#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check a document with the official SPDX 3.0.1 Python bindings (offline).

Checks classes, property names, value types, vocabularies, required properties
and dangling references. It is not the full JSON Schema plus SHACL validation:
run `spdx3-validate --json FILE` for that where spdx.org is reachable.
"""

import io
import json
import sys

from spdx_python_model import v3_0_1 as spdx


def check(path: str) -> list[str]:
    with open(path, "rb") as handle:
        data = json.load(handle)
    objects = spdx.SHACLObjectSet()
    spdx.JSONLDDeserializer().deserialize_data(data, objects)
    dangling = objects.link()
    problems = [f"dangling reference: {ref}" for ref in sorted(dangling or [])]
    # Serialising enforces required properties and cardinalities.
    spdx.JSONLDSerializer().write(objects, io.BytesIO(), force_at_graph=True)
    return problems


if __name__ == "__main__":
    found = check(sys.argv[1])
    print("\n".join(found) or "ok")
    raise SystemExit(1 if found else 0)
