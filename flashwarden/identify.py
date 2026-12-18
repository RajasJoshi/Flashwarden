# SPDX-License-Identifier: Apache-2.0
"""Which component does a file belong to, in what version, under what licence.

A directory is a component root when it holds the marker files of a known
library. Versions are read from the library's own files; if they cannot be read
the version stays unknown. Nothing is guessed.
"""

import re
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path


@dataclass
class Found:
    key: str
    name: str
    root: Path
    version: str | None = None
    supplier: str | None = None
    purl: str | None = None
    cpe: str | None = None
    evidence: str = "directory name only"
    upstream: str | None = None  # name of the project a vendor fork descends from
    # Where the name and the version came from, for the evidence level:
    # files (the component's own files), metadata (the build system), settings
    # (flashwarden.yaml), location (only the folder it sits in), git.
    identity_from: str = "files"
    version_from: str | None = None
    license: str | None = None  # declared in flashwarden.yaml
    explicit: bool = field(default=False, compare=False)
    # Where a copy came from, declared in flashwarden.yaml for a library with no version.
    source: str | None = None
    copied_on: str | None = None
    library: str | None = None  # key of the library detected inside a vendored root

    def __post_init__(self):
        if self.version and self.version_from is None:
            self.version_from = self.identity_from if self.identity_from != "location" else "files"


def _text(path: Path) -> str:
    try:
        return path.read_text("utf-8", "replace")
    except OSError:
        return ""


def _macros(path: Path, *names: str) -> list[int] | None:
    text, values = _text(path), []
    for name in names:
        match = re.search(rf"^[ \t]*#[ \t]*define[ \t]+{name}\b[ \t]*\(?[ \t]*(0x[0-9A-Fa-f]+|\d+)",
                          text, re.M)
        if not match:
            return None
        values.append(int(match.group(1), 0))
    return values


def _dotted(path: Path, *names: str) -> tuple[str | None, str]:
    values = _macros(path, *names)
    if values is None:
        return None, "marker files; version macro not found"
    return ".".join(map(str, values)), f"version macro in {path.name}"


def _search(path: Path, pattern: str) -> tuple[str | None, str]:
    match = re.search(pattern, _text(path))
    if match:
        return match.group(1), f"version text in {path.name}"
    return None, "marker files; version text not found"


def _github(repo: str, version: str | None, prefix: str = "") -> str:
    return f"pkg:github/{repo}" + (f"@{prefix}{version}" if version else "")


def _hal(d: Path) -> Found | None:
    match = re.fullmatch(r"STM32(\w+?)xx_HAL_Driver", d.name)
    if not match:
        return None
    fam = match.group(1)
    version, how = _dotted(d / "Src" / f"stm32{fam.lower()}xx_hal.c",
                           *(f"__STM32{fam}(?:xx|XX)_HAL_VERSION_{p}" for p in ("MAIN", "SUB1", "SUB2")))
    return Found(f"stm32{fam.lower()}-hal", f"STM32{fam}xx HAL/LL Driver", d, version,
                 "STMicroelectronics",
                 _github(f"STMicroelectronics/stm32{fam.lower()}xx-hal-driver", version, "v"),
                 evidence=how)


def _cmsis_device(d: Path) -> Found | None:
    match = re.fullmatch(r"STM32(\w+?)xx", d.name)
    if not match or d.parent.name != "ST" or d.parent.parent.name != "Device":
        return None
    fam = match.group(1)
    version, how = _dotted(d / "Include" / f"stm32{fam.lower()}xx.h",
                           *(f"__STM32{fam}_CMSIS_VERSION_{p}" for p in ("MAIN", "SUB1", "SUB2")))
    return Found(f"cmsis-device-{fam.lower()}", f"CMSIS Device STM32{fam}xx", d, version,
                 "STMicroelectronics",
                 _github(f"STMicroelectronics/cmsis-device-{fam.lower()}", version, "v"),
                 evidence=how)


def _cmsis_core(d: Path) -> Found | None:
    for header in (d / "Include" / "cmsis_version.h", d / "Core" / "Include" / "cmsis_version.h"):
        if d.name == "CMSIS" and header.is_file():
            version, how = _dotted(header, "__CM_CMSIS_VERSION_MAIN", "__CM_CMSIS_VERSION_SUB")
            return Found("cmsis-core", "CMSIS-Core (Cortex-M)", d, version, "Arm", evidence=how)
    return None


def _openblt(d: Path) -> Found | None:
    header = d / "boot.h"
    if not (header.is_file() and (d / "xcp.c").is_file() and "BOOT_VERSION_CORE_MAIN" in _text(header)):
        return None
    version, how = _dotted(header, "BOOT_VERSION_CORE_MAIN", "BOOT_VERSION_CORE_MINOR",
                           "BOOT_VERSION_CORE_PATCH")
    return Found("openblt", "OpenBLT", d, version, "Feaser", _github("feaser/openblt", None),
                 evidence=how)


def _mcuboot(d: Path) -> Found | None:
    if not (d / "boot" / "bootutil").is_dir():
        return None
    # No version macro exists. The release notes can run ahead of the code that
    # was released, so they are only mentioned, never used as the version.
    notes = d / "docs" / "release-notes.md"
    listed = _search(notes, r"(?m)^## Version (\d+\.\d+\.\d+)")[0] if notes.is_file() else None
    version, how = None, "marker files; MCUboot has no version macro"
    stated = _text(d / "boot" / "zephyr" / "VERSION")
    parts = dict(re.findall(r"(?m)^(\w+)[ \t]*=[ \t]*(\S*)", stated))
    if all(k in parts for k in ("VERSION_MAJOR", "VERSION_MINOR", "PATCHLEVEL")) \
            and not parts.get("EXTRAVERSION"):
        version = ".".join(parts[k] for k in ("VERSION_MAJOR", "VERSION_MINOR", "PATCHLEVEL"))
        how = "boot/zephyr/VERSION"
    elif listed:
        how += f"; release notes list up to {listed}"
    if (d / "st_readme.txt").is_file():
        # The fork's notes name the upstream base, not ST's own release number.
        base = f"; release notes name upstream base {listed}" if listed else ""
        return Found("mcuboot-st", "MCUboot (ST fork)", d, None, "STMicroelectronics",
                     "pkg:github/STMicroelectronics/stm32-mw-mcuboot",
                     evidence="st_readme.txt marks ST's fork" + base, upstream="MCUboot")
    return Found("mcuboot", "MCUboot", d, version, "MCUboot project",
                 _github("mcu-tools/mcuboot", version, "v"), evidence=how)


def _freertos(d: Path) -> Found | None:
    header = d / "include" / "task.h"
    if not ((d / "tasks.c").is_file() and header.is_file()):
        return None
    version, how = _search(header, r'tskKERNEL_VERSION_NUMBER\s+"V([^"]+)"')
    return Found("freertos-kernel", "FreeRTOS-Kernel", d, version, "Amazon Web Services",
                 # "+" marks a development version, which has no release tag.
                 _github("FreeRTOS/FreeRTOS-Kernel",
                         None if version and version.endswith("+") else version, "V"),
                 f"cpe:2.3:o:amazon:freertos:{version.rstrip('+')}:*:*:*:*:*:*:*" if version else None,
                 how)


def _threadx(d: Path) -> Found | None:
    header = d / "common" / "inc" / "tx_api.h"
    if not header.is_file():
        return None
    version, how = _dotted(header, "THREADX_MAJOR_VERSION", "THREADX_MINOR_VERSION",
                           "THREADX_PATCH_VERSION")
    return Found("threadx", "Eclipse ThreadX", d, version, "Eclipse Foundation",
                 _github("eclipse-threadx/threadx", None), evidence=how)


def _tinyusb(d: Path) -> Found | None:
    header = d / "src" / "tusb_option.h"
    if not header.is_file():
        return None
    version, how = _dotted(header, "TUSB_VERSION_MAJOR", "TUSB_VERSION_MINOR",
                           "TUSB_VERSION_REVISION")
    return Found("tinyusb", "TinyUSB", d, version, "tinyusb.org",
                 _github("hathach/tinyusb", version), evidence=how)


def _fatfs(d: Path) -> Found | None:
    header = d / "ff.h"
    if not (header.is_file() and "FatFs" in _text(header)[:2000]):
        return None
    version, how = _search(header, r"FatFs - Generic FAT [Ff]ile ?[Ss]ystem [Mm]odule\s+(R[\w.]+)")
    return Found("fatfs", "FatFs", d, version, "ChaN", evidence=how)


def _uip(d: Path) -> Found | None:
    if not (d / "uip" / "uip.c").is_file():
        return None
    logs = [re.match(r"uip-([\d.]+)-changelog", p.name) for p in d.glob("uip-*-changelog.txt")]
    version = logs[0].group(1) if logs and logs[0] else None
    return Found("uip", "uIP", d, version, evidence="changelog file name" if version
                 else "marker files")


def _lwip(d: Path) -> Found | None:
    header = d / "src" / "include" / "lwip" / "init.h"
    if not header.is_file():
        return None
    version, how = _dotted(header, "LWIP_VERSION_MAJOR", "LWIP_VERSION_MINOR",
                           "LWIP_VERSION_REVISION")
    return Found("lwip", "lwIP", d, version, evidence=how)


def _mbedtls(d: Path) -> Found | None:
    for name in ("build_info.h", "version.h"):
        header = d / "include" / "mbedtls" / name
        if header.is_file() and "MBEDTLS_VERSION_STRING" in _text(header):
            version, how = _search(header, r'MBEDTLS_VERSION_STRING\s+"([\d.]+)"')
            return Found("mbedtls", "Mbed TLS", d, version, "TrustedFirmware",
                         _github("Mbed-TLS/mbedtls", None), evidence=how)
    return None


def _cmsis_rtos(d: Path) -> Found | None:
    """Arm's CMSIS-RTOS wrapper for FreeRTOS, which ST ships inside FreeRTOS's folder."""
    for name, source, api in (("CMSIS_RTOS_V2", "cmsis_os2.c", "CMSIS-RTOS2"),
                              ("CMSIS_RTOS", "cmsis_os.c", "CMSIS-RTOS")):
        if d.name == name and (d / source).is_file():
            text = _text(d / source)[:12000]
            if "FreeRTOS" not in text:
                return None
            return Found(f"cmsis-rtos{'2' if api.endswith('2') else ''}-freertos",
                         f"{api} wrapper for FreeRTOS", d, None, "Arm",
                         "pkg:github/ARM-software/CMSIS-FreeRTOS",
                         evidence=f"{source} is the {api} wrapper for FreeRTOS; it has no "
                                  "version of its own")
    return None


def _freemodbus(d: Path) -> Found | None:
    core = d / "modbus"
    if not ((core / "mb.c").is_file() and (core / "include" / "mb.h").is_file()):
        return None
    text = _text(core / "mb.c")[:12000] + _text(core / "include" / "mb.h")[:12000]
    if not re.search(r"FreeModbus", text):
        return None
    version, how = None, "marker files and FreeModbus header; FreeModbus has no version macro"
    values = _macros(core / "include" / "mb.h", "MB_VERSION_MAJOR", "MB_VERSION_MINOR") \
        or _macros(core / "include" / "mbconfig.h", "MB_VERSION_MAJOR", "MB_VERSION_MINOR")
    if values:
        version, how = ".".join(map(str, values)), "version macro in mb.h or mbconfig.h"
    if "Armink" in text or (core / "mb_m.c").is_file():
        return Found("freemodbus-armink", "FreeModbus (Armink master/slave fork)", d, version,
                     "Armink", "pkg:github/armink/FreeModbus_Slave-Master-RTT-STM32",
                     evidence=how + "; Armink's master functions present", upstream="FreeModbus")
    return Found("freemodbus", "FreeModbus", d, version, "Christian Walter",
                 "pkg:github/cwalter-at/freemodbus", evidence=how)


def _libopencm3(d: Path) -> Found | None:
    if not ((d / "include" / "libopencm3").is_dir() and (d / "lib").is_dir()):
        return None
    return Found("libopencm3", "libopencm3", d, None, "libopencm3 project",
                 "pkg:github/libopencm3/libopencm3",
                 evidence="include/libopencm3 folder; libopencm3 has no release versions")


def _st_usb(d: Path) -> Found | None:
    if re.fullmatch(r"STM32(\w+_)?USB(X)?_(Device|Host)_Library", d.name):
        key = d.name.lower().replace("_", "-")
        return Found(key, d.name, d, supplier="STMicroelectronics")
    return None


DETECTORS = (_hal, _cmsis_device, _cmsis_core, _openblt, _mcuboot, _cmsis_rtos, _freertos,
             _threadx, _tinyusb, _fatfs, _uip, _lwip, _mbedtls, _freemodbus, _libopencm3,
             _st_usb)
VENDOR_DIRS = {"third_party", "thirdparty", "third-party"}


@lru_cache(maxsize=None)
def _at(directory: Path) -> Found | None:
    for detector in DETECTORS:
        found = detector(directory)
        if found:
            return found
    if directory.parent.name.lower() in VENDOR_DIRS:
        return Found(f"vendored-{directory.name.lower()}", directory.name, directory,
                     evidence="folder under a third-party directory; not recognised",
                     identity_from="location")
    return None


def with_version(purl: str | None, cpe: str | None, version: str) -> tuple[str | None, str | None]:
    """A PURL without its version (it may not be a tag) and a CPE with the new one."""
    if cpe:
        parts = cpe.split(":")
        if len(parts) > 5:
            parts[5] = version
            cpe = ":".join(parts)
    return (purl.split("@")[0] if purl else None), cpe


def find_component(path: Path, known: dict[Path, Found] | None = None,
                   explicit: dict[Path, Found] | None = None) -> Found | None:
    """The nearest enclosing component, so a library bundled in another wins.

    `known` holds roots the build system names (Zephyr and its modules). Where a
    detector matches the same directory, the two descriptions are combined.
    `explicit` holds the vendored roots named in flashwarden.yaml: at the same
    directory they win, and only fill their gaps from what was detected.
    """
    for directory in path.parents:
        found = _at(directory)
        named = (known or {}).get(directory)
        if found and named and found.identity_from == "location":
            found = named  # recognised from its files, not only its folder
        elif found and named:
            found = replace(found, version=found.version or named.version,
                            version_from=found.version_from if found.version
                            else named.version_from,
                            purl=named.purl or found.purl, cpe=named.cpe or found.cpe)
        else:
            found = found or named
        declared = (explicit or {}).get(directory)
        if declared:
            if found is None or found.identity_from == "location":
                return declared
            how = f"named in flashwarden.yaml; detected as {found.name}: {found.evidence}"
            purl, cpe = found.purl, found.cpe
            if declared.version and declared.version != found.version:
                if found.version:
                    how += f"; its files say version {found.version}"
                purl, cpe = with_version(purl, cpe, declared.version)
            return replace(declared,
                           version=declared.version or found.version,
                           version_from=declared.version_from if declared.version
                           else found.version_from,
                           supplier=declared.supplier or found.supplier,
                           purl=declared.purl or purl, cpe=declared.cpe or cpe,
                           upstream=declared.upstream or found.upstream, evidence=how,
                           library=found.library or found.key)
        if found:
            return found
    return None


LICENSE_TEXTS = (
    ("Apache-2.0", r"Apache License\W+Version 2\.0"),
    ("BSD-3-Clause", r"BSD[- ]3[- ]Clause"),
    ("BSD-2-Clause", r"BSD[- ]2[- ]Clause"),
    ("MIT", r"Permission is hereby granted, free of charge|The MIT License"),
    ("Zlib", r"This software is provided 'as.is', without any express or implied\s+warranty"),
)
HEAD = 12000  # characters of a file searched for its licence and copyright


def license_from_text(text: str) -> str | None:
    """Licence named or quoted in a block of text, or None. The GNU licences and
    BSD texts are recognised by their wording, so a header without an SPDX
    identifier is still read."""
    flat = re.sub(r"[\s*/#;!-]+", " ", text)
    for family, name in ((r"GNU (?:Lesser|Library) General Public License", "LGPL"),
                         (r"GNU General Public License", "GPL")):
        match = re.search(family + r"(?:.{0,400}?)\bversion (2\.1|2|3)\b", flat, re.S)
        if match:
            number = {"2": "2.0", "2.1": "2.1", "3": "3.0"}[match.group(1)]
            later = re.search(r"\(at your option\) any later version|or any later version|"
                              r"either version", flat[match.start():match.start() + 1500])
            return f"{name}-{number}-{'or-later' if later else 'only'}"
    if "Redistribution and use in source and binary forms" in flat:
        if re.search(r"advertising materials", flat):
            return "BSD-4-Clause"
        if re.search(r"endorse or promote", flat):
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    for identifier, pattern in LICENSE_TEXTS:
        if re.search(pattern, flat):
            return identifier
    return None


def file_license(path: Path) -> str | None:
    """Licence stated in the file itself."""
    head = _text(path)[:HEAD]
    match = re.search(r"SPDX-License-Identifier:[ \t]*([^\r\n]*)", head)
    if match:
        expression = re.sub(r"\s*(\*/|-->).*$", "", match.group(1)).strip()
        if re.fullmatch(r"[A-Za-z0-9.+\-() ]+", expression):
            return expression
    return license_from_text(head)


def refers_to_license_file(path: Path) -> bool:
    """ST's newer headers name no licence; they point at a LICENSE file instead."""
    flat = re.sub(r"[\s*]+", " ", _text(path)[:HEAD])
    return bool(re.search(r"licensed under terms that can be found in the LICENSE file", flat))


_COPYRIGHT = re.compile(
    # "Copyright (c)", and ST's "(C) COPYRIGHT" footer: any run of these words.
    r"(?im)^[\s*/#;!-]*(?:<[^>\n]+>[ \t]*)*(?:@author\s+)?(?:(?:Copyright|\(c\)|©|&copy;)[ \t]*)+"
    r"\s*:?\s*((?:\d{4}(?:\s*[-,–]\s*\d{2,4})*\s*,?\s*)*)([^\r\n]*)")
# What ends a holder's name on a banner line: a run of stars ("***** END OF FILE")
# or the words END OF FILE.
_BANNER_END = re.compile(r"\s*(?:\*{2,}|\bEND OF FILE\b).*$", re.I)


def copyright_holders(path: Path) -> list[str]:
    """Names in the file's copyright lines, without years and e-mail addresses."""
    head = _text(path)[:HEAD]
    # Doxygen form: "@author @htmlonly &copy; @endhtmlonly 2009" and the name on the next line
    head = re.sub(r"@htmlonly\s*&copy;\s*@endhtmlonly\s*(\d{4})\s*\n\s*", r"Copyright \1 ", head)
    holders = []
    for _years, rest in _COPYRIGHT.findall(head):
        rest = re.sub(r"\*/.*$|-->.*$", "", rest)
        rest = _BANNER_END.sub("", rest)
        name = re.sub(r"<[^>]*>|\(?\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\)?", "", rest)
        name = re.split(r"\b(?:All rights reserved|and/or its affiliates|and contributors)\b",
                        name, flags=re.I)[0]
        name = re.sub(r"\b(?:by|is|notice|holder|holders|owner)\b.*$", "", name, flags=re.I) \
            if re.match(r"(?i)\s*(?:by|is|notice|holder|holders|owner)\b", name) else name
        name = name.strip(" .,;:*-\t\"'\\")
        if name and re.search(r"[A-Za-z]", name) and len(name) <= 80 \
                and not re.fullmatch(r"(?i)(?:the |this )?(?:copyright|software|notice|above|"
                                     r"holders?|owners?|year|name of.*|\[.*\]|<.*>)", name):
            holders.append(name)
    return list(dict.fromkeys(holders))


@dataclass(frozen=True)
class Signature:
    """Text that marks a file as part of a known library wherever it is copied."""
    key: str
    name: str
    supplier: str | None
    purl: str | None
    pattern: str
    note: str = ""


SIGNATURES = (
    Signature("libopencm3", "libopencm3", "libopencm3 project", "pkg:github/libopencm3/libopencm3",
              r"This file is part of the libopencm3 project|#\s*(?:ifndef|define)\s+LIBOPENCM3_\w+_H",
              "libopencm3 has no release versions; record the commit you copied"),
    Signature("freemodbus", "FreeModbus", "Christian Walter", "pkg:github/cwalter-at/freemodbus",
              r"FreeModbus Libary|FreeModbus Library", "FreeModbus has no version macro"),
    Signature("lwip", "lwIP", None, None, r"This file is part of the lwIP TCP/IP stack"),
    Signature("mbedtls", "Mbed TLS", "TrustedFirmware", "pkg:github/Mbed-TLS/mbedtls",
              r"This file is part of mbed TLS|Copyright The Mbed TLS Contributors"),
    Signature("tinyusb", "TinyUSB", "tinyusb.org", "pkg:github/hathach/tinyusb",
              r"This file is part of the TinyUSB stack"),
    Signature("fatfs", "FatFs", "ChaN", None, r"FatFs - Generic FAT [Ff]ile ?[Ss]ystem"),
    Signature("segger-rtt", "SEGGER RTT", "SEGGER Microcontroller GmbH", None,
              r"SEGGER Real Time Transfer|\bSEGGER_RTT\b.*\(c\)|Purpose\s*:\s*Implementation of "
              r"SEGGER real-time transfer"),
    Signature("segger-sysview", "SEGGER SystemView", "SEGGER Microcontroller GmbH", None,
              r"SEGGER SystemView"),
    Signature("cmsis-dsp", "CMSIS-DSP", "Arm", "pkg:github/ARM-software/CMSIS-DSP",
              r"Project:\s+CMSIS DSP Library"),
    Signature("nanopb", "nanopb", "Petteri Aimonen", "pkg:github/nanopb/nanopb",
              r"nanopb|Petteri Aimonen"),
    Signature("cjson", "cJSON", "Dave Gamble and cJSON contributors", "pkg:github/DaveGamble/cJSON",
              r"Dave Gamble and cJSON contributors"),
    Signature("littlefs", "littlefs", "The littlefs authors", "pkg:github/littlefs-project/littlefs",
              r"The littlefs authors"),
    Signature("mpaland-printf", "printf (Marco Paland)", "Marco Paland", "pkg:github/mpaland/printf",
              r"Marco Paland"),
)


def signature(path: Path) -> Signature | None:
    head = _text(path)[:HEAD]
    for sig in SIGNATURES:
        if re.search(sig.pattern, head):
            return sig
    return None


def st_generated(path: Path) -> bool:
    """A file ST wrote that CubeMX or CubeIDE copied into the project, with no
    USER CODE sections for your own edits (startup, system, syscalls, sysmem)."""
    text = _text(path)
    if "USER CODE BEGIN" in text:
        return False
    head = text[:HEAD]
    return bool(re.search(r"Auto-generated by STM32CubeIDE|@author\s+MCD Application Team", head)
                or any("STMicroelectronics" in h for h in copyright_holders(path)))


# Configuration headers that a library ships as a template for you to copy and
# edit. They keep the library's licence and copyright header, but in your tree
# they hold your settings: that header says nothing about who wrote your code.
CONFIG_TEMPLATES = {
    "freertosconfig.h": ("FreeRTOS", r"Amazon\.com|Real Time Engineers|FreeRTOS Kernel"),
    "lwipopts.h": ("lwIP", r"Swedish Institute of Computer Science|lwIP"),
    "ffconf.h": ("FatFs", r"FatFs|ChaN"),
    "tusb_config.h": ("TinyUSB", r"Ha Thach|TinyUSB"),
    "mbedtls_config.h": ("Mbed TLS", r"Mbed TLS|ARM Limited"),
    "lv_conf.h": ("LVGL", r"LVGL"),
}


def config_template(path: Path) -> str | None:
    """The library whose configuration template this file is, or None. The name
    alone is not enough: its header must still name that library or its authors,
    so a configuration file you wrote yourself stays yours."""
    known = CONFIG_TEMPLATES.get(path.name.lower())
    if not known:
        return None
    library, marks = known
    head = _text(path)[:HEAD]
    if re.search(marks, head) or any(re.search(marks, h) for h in copyright_holders(path)):
        return library
    return None


LICENSE_FILES = ("LICENSE", "LICENSE.txt", "LICENSE.md", "License.md", "License.txt",
                 "LICENCE", "LICENCE.txt", "COPYING", "COPYING.LESSER", "COPYING.LIB")


def directory_license(root: Path) -> str | None:
    for name in LICENSE_FILES:
        if (root / name).is_file():
            found = license_from_text(_text(root / name)[:8000])
            if found:
                return found
    return None


# Licences of well-known packages, used only when the files state none. Each is
# reported as a known-package default, never as read from the files.
KNOWN_LICENSES = {
    "libopencm3": ("LGPL-3.0-or-later", "libopencm3's README and file headers: LGPL-3.0-or-later"),
    "freemodbus": ("BSD-3-Clause", "FreeModbus's own files (modbus/) carry the BSD 3-clause text"),
    "cmsis-rtos2-freertos": ("Apache-2.0", "Arm's CMSIS-FreeRTOS is Apache-2.0"),
    "cmsis-rtos-freertos": ("Apache-2.0", "Arm's CMSIS-FreeRTOS is Apache-2.0"),
    "cmsis-core": ("Apache-2.0", "Arm's CMSIS 5 is Apache-2.0"),
    "cmsis-dsp": ("Apache-2.0", "Arm's CMSIS-DSP is Apache-2.0"),
    "gcc": ("GPL-3.0-or-later", "the GNU compiler; a build tool, not part of the image"),
    "libgcc": ("GPL-3.0-or-later WITH GCC-exception-3.1",
               "GCC runtime library: GPL-3.0-or-later with the GCC Runtime Library Exception 3.1, "
               "which allows linking it into firmware under any licence"),
    "libstdc++": ("GPL-3.0-or-later WITH GCC-exception-3.1",
                  "GCC runtime library: GPL-3.0-or-later with the GCC Runtime Library Exception 3.1"),
}


def known_license(key: str) -> tuple[str, str] | None:
    if key in KNOWN_LICENSES:
        return KNOWN_LICENSES[key]
    if key.startswith("cmsis-device-"):
        return ("Apache-2.0", f"ST publishes {key} under Apache-2.0 (LICENSE.md in its releases); "
                "STM32Cube packages before about 2019 shipped it under BSD-3-Clause, so check the "
                "LICENSE.txt of the package you used")
    return None
