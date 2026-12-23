# Data built into Flashwarden

- `fingerprints.json.gz`: upstream fingerprints of FreeModbus and libopencm3
  (`flashwarden fingerprints` writes this format).
- `spdx-3.0.1-json-schema.json`: the official SPDX 3.0.1 JSON schema, unchanged,
  from https://github.com/spdx/spdx-spec (branch `gh-pages`, file
  `v3.0.1/rdf/schema.json`, published at https://spdx.org/schema/3.0.1/spdx-json-schema.json),
  SHA-256 `19d65705ee474fb99467b5e006e05cab61b561974da34ff0e4a188bcf039387c`.
  The SPDX specification is under the Community Specification License 1.0.
- `cyclonedx/bom-1.6.schema.json`, `cyclonedx/spdx.schema.json`,
  `cyclonedx/jsf-0.82.schema.json`: the official CycloneDX 1.6 JSON schema and
  the two schemas it refers to, unchanged, from
  https://github.com/CycloneDX/specification (branch `master`, folder
  `schema/`, taken on 2026-12-22), SHA-256 `18f57f74…` (bom-1.6), `4b345e23…`
  (spdx), `8bae002c…` (jsf). The CycloneDX specification is under the Apache
  License 2.0.
- `vex-hints.json`: Flashwarden's own list of the source files a few known
  vulnerabilities are in, so that the linker map can show whether that code is
  in the image, and (0.6.1) which only affect FreeRTOS ports that use the
  MPU. It is not a vulnerability database.
- `spdx-licenses.txt` (0.7.0): the licence IDs of the SPDX License List, taken
  from https://github.com/spdx/license-list-data (`json/licenses.json`,
  release date 2026-11-25, commit `8ef412df51e7`), one per line, deprecated IDs
  marked. Used to turn the licence names Yocto and Buildroot use into SPDX
  expressions. Only the IDs are kept; for the licensing of the SPDX License List
  see https://github.com/spdx/license-list-XML.
