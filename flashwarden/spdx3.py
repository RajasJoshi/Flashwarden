# SPDX-License-Identifier: Apache-2.0
"""Write an inventory as SPDX 3.0.1 JSON-LD."""

import datetime
import json
import os
import re
import uuid

from . import HOMEPAGE, __version__
from .cubeide import Build
from .scan import Inventory, digest

CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"


def _created() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    when = (datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc) if epoch
            else datetime.datetime.now(datetime.timezone.utc))
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _copyright(comp) -> str | None:
    holders = comp.holders
    if not holders:
        return None
    shown = holders[:12]
    return "; ".join(f"Copyright {h}" for h in shown) + (
        f"; and {len(holders) - 12} more holders" if len(holders) > 12 else "")


def _source_info(comp) -> str | None:
    """software_sourceInfo: free text about where the package came from."""
    parts = [comp.source_info] if comp.source_info else []
    if comp.copied_on:
        parts.append(f"copied on {comp.copied_on}")
    if comp.origin and not comp.version:
        parts.append("no version was recorded for this copy")
    return "; ".join(parts) or None


def _hash(sha256: str, sha512: str | None = None) -> list[dict]:
    return [{"type": "Hash", "algorithm": name, "hashValue": value}
            for name, value in (("sha256", sha256), ("sha512", sha512)) if value]


class Writer:
    def __init__(self, namespace: str):
        self.namespace = namespace
        self.elements: list[dict] = []
        self._ids: set[str] = set()
        self._licenses: dict[str, str] = {}

    def add(self, kind: str, slug: str, **fields) -> str:
        slug = re.sub(r"[^A-Za-z0-9.]+", "-", slug).strip("-") or "element"
        unique, n = slug, 1
        while unique in self._ids:
            n += 1
            unique = f"{slug}-{n}"
        self._ids.add(unique)
        element = {"type": kind, "spdxId": f"{self.namespace}#{unique}", "creationInfo": "_:ci"}
        element.update({k: v for k, v in fields.items() if v not in (None, [], "")})
        self.elements.append(element)
        return element["spdxId"]

    def relate(self, source: str, kind: str, targets: list[str], **fields):
        if targets:
            self.add("Relationship", f"rel-{len(self._ids)}", **{"from": source},
                     relationshipType=kind, to=targets, **fields)

    def license(self, source: str, kind: str, expression: str | None):
        if not expression:
            return
        if expression not in self._licenses:
            self._licenses[expression] = self.add(
                "simplelicensing_LicenseExpression", f"license-{expression}",
                simplelicensing_licenseExpression=expression)
        self.relate(source, kind, [self._licenses[expression]])

    def note(self, subject: str, text: str):
        self.add("Annotation", f"note-{len(self._ids)}", annotationType="other",
                 subject=subject, statement=text)


def document(inventory: Inventory, build: Build, include_files: bool = False) -> dict:
    outputs = [(p, digest(p), digest(p, "sha512"))
               for p in dict.fromkeys(build.outputs + inventory.images) if p.is_file()]
    seed = "|".join([inventory.product, str(inventory.version), str(include_files),
                     str(inventory.variant), str(inventory.build_id)]
                    + [h for _, h, _ in outputs]
                    + sorted(f.sha256 for c in inventory.components for f in c.files.values()))
    writer = Writer(f"https://spdx.org/spdxdocs/flashwarden-{uuid.uuid5(uuid.NAMESPACE_URL, seed)}")

    organisations: dict[str, str] = {}

    def organisation(name: str | None) -> str | None:
        if not name or name == "NOASSERTION":
            return None
        if name not in organisations:
            organisations[name] = writer.add("Organization", f"org-{name}", name=name)
        return organisations[name]

    author = organisation(inventory.supplier) or writer.add(
        "SoftwareAgent", "agent-flashwarden", name="flashwarden user")
    if inventory.contact:
        kind = "email" if "@" in inventory.contact and "//" not in inventory.contact else "urlScheme"
        next(e for e in writer.elements if e["spdxId"] == author)["externalIdentifier"] = [
            {"type": "ExternalIdentifier", "externalIdentifierType": kind,
             "identifier": inventory.contact}]
    tool = writer.add("Tool", "tool-flashwarden", name=f"flashwarden {__version__}")

    elf = next(((a, b) for p, a, b in outputs if p.suffix == ".elf"), None)
    firmware = writer.add(
        "software_Package", "firmware", name=inventory.product,
        software_packageVersion=inventory.version, suppliedBy=organisation(inventory.supplier),
        software_primaryPurpose="firmware", verifiedUsing=_hash(*elf) if elf else None)
    images = [writer.add("software_File", f"image-{p.name}", name=p.name,
                         verifiedUsing=_hash(a, b),
                         software_primaryPurpose="executable" if p.suffix == ".elf" else "firmware")
              for p, a, b in outputs]
    writer.relate(firmware, "contains", images)

    contained, linked_libraries, prerequisites, sources = [], [], [], []
    ids_by_key: dict[str, str] = {}
    compiler = None
    for index, comp in enumerate(inventory.components):
        purpose = "library"
        if comp.category == "first-party":
            purpose = "application"
        elif comp.category == "toolchain" and comp.key == "gcc":
            purpose = "application"  # the compiler program: a build tool, used via usesTool
        elif comp.category == "opaque" and comp.shipped == "separately":
            purpose = "firmware"
        package = writer.add(
            "software_Package", f"pkg-{comp.key}", name=comp.name,
            software_packageVersion=comp.version, suppliedBy=organisation(comp.supplier),
            software_packageUrl=comp.purl, software_primaryPurpose=purpose,
            software_downloadLocation=comp.download,
            software_sourceInfo=_source_info(comp),
            validUntilTime=f"{comp.support_end}T23:59:59Z" if comp.support_end else None,
            externalIdentifier=[{"type": "ExternalIdentifier", "externalIdentifierType": "cpe23",
                                 "identifier": comp.cpe}] if comp.cpe else None,
            verifiedUsing=_hash(comp.sha256, comp.sha512) if comp.sha256 else None,
            software_copyrightText=_copyright(comp) if comp.category != "first-party" else None)
        ids_by_key[f"{comp.key}#{index}"] = package
        for missing, value in (("version", comp.version), ("supplier", comp.supplier)):
            if not value or value == "NOASSERTION":
                writer.note(package, f"{missing}: unknown")
        writer.note(package, f"category: {comp.category}")
        writer.note(package, f"evidence level: {comp.evidence_level}; name from: "
                             f"{comp.identity_from}; version from: {comp.version_from or 'unknown'}"
                             + (f" ({comp.version_detail})" if comp.version_detail else ""))
        if comp.support_end:
            writer.note(package, f"end of support: {comp.support_end} (from flashwarden.yaml; "
                                 "also given as validUntilTime)")
        if comp.shipped:
            writer.note(package, "shipped: " + {
                "separately": "separately, flashed on its own (not in this image)",
                "in-image": "in this image"}[comp.shipped])
        for text in comp.notes:
            writer.note(package, text)
        if comp.commit:
            writer.note(package, f"git commit: {comp.commit}")
        if comp.origin:
            writer.note(package, f"origin: {comp.origin} (from "
                                 + ("your library list" if comp.identity_from == "library-list"
                                    else "flashwarden.yaml") + ")")
        if comp.cve_check == "by hand":
            writer.note(package, "CVE check: by hand. No version is known, so vulnerability "
                                 "databases cannot be matched to it automatically; "
                                 + comp.cve_hint)
        elif comp.version_from == "inferred":
            writer.note(package, "CVE check: automatic, against an inferred version; confirm the "
                                 "version first")
        if comp.upstream:
            upstream = writer.add("software_Package", f"upstream-{comp.upstream}",
                                  name=comp.upstream,
                                  summary="Upstream project the vendor fork descends from")
            writer.relate(package, "descendantOf", [upstream])
        writer.license(package, "hasDeclaredLicense", comp.declared_license or "NOASSERTION")
        concluded = comp.concluded_license or (None if comp.declared_license
                                               else comp.default_license)
        writer.license(package, "hasConcludedLicense", concluded)
        writer.note(package, "licence from: " + {
            "files": "the component's own files (observed)",
            "LICENSE file": "the LICENSE file in its folder (observed)",
            "flashwarden.yaml": "flashwarden.yaml (declared)",
            "library list": "your library list (declared)",
            "defaults.yaml": "your defaults.yaml, for all your code (declared)",
            "--license": "the --license option (declared)",
            "known package": "the known licence of this package, not read from its files",
            "not stated": "nothing found; no licence is stated",
        }.get(comp.license_from, comp.license_from)
            + (f" ({comp.license_detail})" if comp.license_detail else ""))

        if comp.category == "toolchain" and comp.key == "gcc":
            compiler = package
            continue
        if comp.category in ("toolchain", "prebuilt"):
            linked_libraries.append(package)
        elif comp.category == "opaque" and comp.shipped == "separately":
            prerequisites.append(package)
        else:
            contained.append(package)

        if include_files:
            ids = []
            for item in sorted(comp.files.values(), key=lambda f: f.name):
                file_id = writer.add(
                    "software_File", f"file-{comp.key}-{item.name}", name=item.name,
                    software_primaryPurpose="source", verifiedUsing=_hash(item.sha256))
                state = ({True: "; linked into the image", False: "; compiled but not linked"}
                         if item.kind == "source" else
                         {True: "; included by code in the image",
                          False: "; included only by code that is not linked"})
                writer.note(file_id, f"{item.kind}; class: {item.classification}"
                                     + state.get(item.linked, ""))
                writer.license(file_id, "hasDeclaredLicense", item.license)
                ids.append(file_id)
                if item.kind == "source":
                    sources.append(file_id)
            writer.relate(package, "contains", ids,
                          completeness="incomplete" if inventory.incomplete else None)

    for key, targets in sorted(inventory.depends.items()):
        writer.relate(ids_by_key[key], "dependsOn", sorted(ids_by_key[t] for t in targets))

    writer.relate(firmware, "contains", contained,
                  completeness="incomplete" if inventory.incomplete else None)
    writer.relate(firmware, "hasStaticLink", linked_libraries)
    writer.relate(firmware, "hasPrerequisite", prerequisites)

    parameters = {"configuration": build.config}
    if include_files:
        parameters["defines"] = " ".join(build.settings["defines"])
    parameters.update({k: build.settings[k] for k in
                       ("mcu", "board", "cpu", "optimization", "toolchain_version_setting",
                        "build_system", "generator")
                       if build.settings.get(k)})
    parameters.update(build.ioc)
    if inventory.variant:
        parameters["variant"] = inventory.variant
    if inventory.gnu_build_id and inventory.build_id_from == "--build-id":
        parameters["gnu_build_id"] = inventory.gnu_build_id
    build_element = writer.add(
        "build_Build", "build", build_buildType=f"{HOMEPAGE}/build/{build.build_type}",
        build_buildId=inventory.build_id,
        build_parameter=[{"type": "DictionaryEntry", "key": k, "value": v}
                         for k, v in parameters.items() if v])
    writer.relate(build_element, "hasInput", sources)
    writer.relate(build_element, "hasOutput", images)
    writer.relate(build_element, "usesTool", [compiler] if compiler else [])
    if inventory.variant:
        writer.note(firmware, f"variant: {inventory.variant}")
    if inventory.build_id:
        writer.note(firmware, f"build ID: {inventory.build_id} (from {inventory.build_id_from}); "
                              f"ELF SHA-256: {inventory.firmware_sha256 or 'no ELF found'}")
    if include_files:
        for text in inventory.incomplete:
            writer.note(firmware, f"scan incomplete: {text}")
    elif inventory.incomplete:  # the details can name your files
        writer.note(firmware, f"scan incomplete: {len(inventory.incomplete)} gap(s) in the "
                              "build evidence")

    content = [e["spdxId"] for e in writer.elements]
    sbom = writer.add("software_Sbom", "sbom", rootElement=[firmware], element=content,
                      software_sbomType=["build"])
    title = f"SBOM for {inventory.product}" + (f" ({inventory.variant})" if inventory.variant
                                                 else "")
    writer.add("SpdxDocument", "document", name=title,
               rootElement=[sbom], element=content + [sbom],
               profileConformance=["core", "software", "simpleLicensing", "build"])

    creation = {"type": "CreationInfo", "@id": "_:ci", "specVersion": "3.0.1",
                "created": _created(), "createdBy": [author], "createdUsing": [tool]}
    return {"@context": CONTEXT, "@graph": [creation] + writer.elements}


def dumps(doc: dict) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
