// SPDX-License-Identifier: Apache-2.0
//! Which component does a file belong to, in what version, under what licence.
//!
//! A directory is a component root when it holds the marker files of a known
//! library. Versions are read from the library's own files; if they cannot be
//! read the version stays unknown. Nothing is guessed.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::{Regex, RegexBuilder};

use crate::util::{self, read_text_or_empty as text};

#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub key: String,
    pub name: String,
    pub root: PathBuf,
    pub version: Option<String>,
    pub supplier: Option<String>,
    pub purl: Option<String>,
    pub cpe: Option<String>,
    pub evidence: String,
    /// Name of the project a vendor fork descends from.
    pub upstream: Option<String>,
    /// Where the name and the version came from, for the evidence level:
    /// files, metadata (the build system), settings (flashwarden.yaml),
    /// library-list, location (only the folder it sits in), git.
    pub identity_from: String,
    pub version_from: Option<String>,
    /// Declared in flashwarden.yaml or a library list.
    pub license: Option<String>,
    pub explicit: bool,
    /// Where a copy came from, declared for a library with no version.
    pub source: Option<String>,
    pub copied_on: Option<String>,
    /// Key of the library detected inside a vendored root.
    pub library: Option<String>,
    /// Upstream commit a copy was taken from, from your library list.
    pub upstream_commit: Option<String>,
}

impl Found {
    pub fn new(key: impl Into<String>, name: impl Into<String>, root: &Path) -> Found {
        Found {
            key: key.into(),
            name: name.into(),
            root: root.to_path_buf(),
            version: None,
            supplier: None,
            purl: None,
            cpe: None,
            evidence: "directory name only".into(),
            upstream: None,
            identity_from: "files".into(),
            version_from: None,
            license: None,
            explicit: false,
            source: None,
            copied_on: None,
            library: None,
            upstream_commit: None,
        }
    }
    pub fn version(mut self, v: Option<String>) -> Self {
        self.version = v;
        self
    }
    pub fn supplier(mut self, v: impl Into<String>) -> Self {
        self.supplier = Some(v.into());
        self
    }
    pub fn purl(mut self, v: Option<String>) -> Self {
        self.purl = v;
        self
    }
    pub fn cpe(mut self, v: Option<String>) -> Self {
        self.cpe = v;
        self
    }
    pub fn evidence(mut self, v: impl Into<String>) -> Self {
        self.evidence = v.into();
        self
    }
    pub fn upstream(mut self, v: impl Into<String>) -> Self {
        self.upstream = Some(v.into());
        self
    }
    pub fn identity(mut self, v: &str) -> Self {
        self.identity_from = v.into();
        self
    }
    /// What Python's __post_init__ does: a version names where it came from.
    pub fn done(mut self) -> Self {
        if self.version.is_some() && self.version_from.is_none() {
            self.version_from = Some(if self.identity_from != "location" { self.identity_from.clone() } else { "files".into() });
        }
        self
    }
}

fn macros(path: &Path, names: &[String]) -> Option<Vec<u64>> {
    let body = text(path);
    let mut values = Vec::new();
    for name in names {
        let re = Regex::new(&format!(r"(?m)^[ \t]*#[ \t]*define[ \t]+{name}\b[ \t]*\(?[ \t]*(0x[0-9A-Fa-f]+|\d+)")).ok()?;
        let m = re.captures(&body)?;
        let raw = &m[1];
        let value = match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            Some(h) => u64::from_str_radix(h, 16).ok()?,
            None => raw.parse().ok()?,
        };
        values.push(value);
    }
    Some(values)
}

fn dotted(path: &Path, names: &[String]) -> (Option<String>, String) {
    match macros(path, names) {
        None => (None, "marker files; version macro not found".into()),
        Some(values) => (Some(values.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(".")), format!("version macro in {}", util::name(path))),
    }
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn search(path: &Path, pattern: &str) -> (Option<String>, String) {
    let re = Regex::new(pattern).expect("built-in pattern");
    match re.captures(&text(path)) {
        Some(c) => (Some(c[1].to_string()), format!("version text in {}", util::name(path))),
        None => (None, "marker files; version text not found".into()),
    }
}

fn github(repo: &str, version: Option<&str>, prefix: &str) -> String {
    match version {
        Some(v) => format!("pkg:github/{repo}@{prefix}{v}"),
        None => format!("pkg:github/{repo}"),
    }
}

fn fullmatch(pattern: &str, text: &str) -> Option<Vec<String>> {
    let re = Regex::new(&format!("^(?:{pattern})$")).ok()?;
    let c = re.captures(text)?;
    Some((1..c.len()).map(|i| c.get(i).map(|m| m.as_str().to_string()).unwrap_or_default()).collect())
}

fn hal(d: &Path) -> Option<Found> {
    let fam = fullmatch(r"STM32(\w+?)xx_HAL_Driver", &util::name(d))?.remove(0);
    let low = fam.to_lowercase();
    let (version, how) = dotted(
        &d.join("Src").join(format!("stm32{low}xx_hal.c")),
        &["MAIN", "SUB1", "SUB2"].iter().map(|p| format!("__STM32{fam}(?:xx|XX)_HAL_VERSION_{p}")).collect::<Vec<_>>(),
    );
    let purl = github(&format!("STMicroelectronics/stm32{low}xx-hal-driver"), version.as_deref(), "v");
    Some(
        Found::new(format!("stm32{low}-hal"), format!("STM32{fam}xx HAL/LL Driver"), d)
            .version(version)
            .supplier("STMicroelectronics")
            .purl(Some(purl))
            .evidence(how)
            .done(),
    )
}

/// An STM32 HAL/LL driver or CMSIS Device folder, with the version its files
/// state: for reading the drivers of an STM32Cube package (0.5.2).
pub fn st_driver(d: &Path) -> Option<Found> {
    if !d.is_dir() {
        return None;
    }
    hal(d).or_else(|| cmsis_device(d))
}

fn cmsis_device(d: &Path) -> Option<Found> {
    let fam = fullmatch(r"STM32(\w+?)xx", &util::name(d))?.remove(0);
    let parent = d.parent()?;
    if util::name(parent) != "ST" || util::name(parent.parent()?) != "Device" {
        return None;
    }
    let low = fam.to_lowercase();
    let (version, how) = dotted(
        &d.join("Include").join(format!("stm32{low}xx.h")),
        &["MAIN", "SUB1", "SUB2"].iter().map(|p| format!("__STM32{fam}_CMSIS_VERSION_{p}")).collect::<Vec<_>>(),
    );
    let purl = github(&format!("STMicroelectronics/cmsis-device-{low}"), version.as_deref(), "v");
    Some(
        Found::new(format!("cmsis-device-{low}"), format!("CMSIS Device STM32{fam}xx"), d)
            .version(version)
            .supplier("STMicroelectronics")
            .purl(Some(purl))
            .evidence(how)
            .done(),
    )
}

fn cmsis_core(d: &Path) -> Option<Found> {
    for header in [d.join("Include").join("cmsis_version.h"), d.join("Core").join("Include").join("cmsis_version.h")] {
        if util::name(d) == "CMSIS" && header.is_file() {
            let (version, how) = dotted(&header, &names(&["__CM_CMSIS_VERSION_MAIN", "__CM_CMSIS_VERSION_SUB"]));
            return Some(Found::new("cmsis-core", "CMSIS-Core (Cortex-M)", d).version(version).supplier("Arm").evidence(how).done());
        }
    }
    None
}

fn openblt(d: &Path) -> Option<Found> {
    let header = d.join("boot.h");
    if !(header.is_file() && d.join("xcp.c").is_file() && text(&header).contains("BOOT_VERSION_CORE_MAIN")) {
        return None;
    }
    let (version, how) = dotted(&header, &names(&["BOOT_VERSION_CORE_MAIN", "BOOT_VERSION_CORE_MINOR", "BOOT_VERSION_CORE_PATCH"]));
    Some(Found::new("openblt", "OpenBLT", d).version(version).supplier("Feaser").purl(Some(github("feaser/openblt", None, ""))).evidence(how).done())
}

static KEY_VALUE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^(\w+)[ \t]*=[ \t]*(\S*)").unwrap());

/// KEY = value lines (Zephyr's and MCUboot's VERSION files), last one wins.
pub fn key_values(body: &str) -> HashMap<String, String> {
    KEY_VALUE.captures_iter(body).map(|c| (c[1].to_string(), c[2].to_string())).collect()
}

fn mcuboot(d: &Path) -> Option<Found> {
    if !d.join("boot").join("bootutil").is_dir() {
        return None;
    }
    // No version macro exists. The release notes can run ahead of the code
    // that was released, so they are only mentioned, never used as the version.
    let notes = d.join("docs").join("release-notes.md");
    let listed = if notes.is_file() { search(&notes, r"(?m)^## Version (\d+\.\d+\.\d+)").0 } else { None };
    let mut version = None;
    let mut how = "marker files; MCUboot has no version macro".to_string();
    let parts = key_values(&text(&d.join("boot").join("zephyr").join("VERSION")));
    let keys = ["VERSION_MAJOR", "VERSION_MINOR", "PATCHLEVEL"];
    if keys.iter().all(|k| parts.contains_key(*k)) && parts.get("EXTRAVERSION").is_none_or(|v| v.is_empty()) {
        version = Some(keys.iter().map(|k| parts[*k].clone()).collect::<Vec<_>>().join("."));
        how = "boot/zephyr/VERSION".into();
    } else if let Some(l) = &listed {
        how += &format!("; release notes list up to {l}");
    }
    if d.join("st_readme.txt").is_file() {
        // The fork's notes name the upstream base, not ST's own release number.
        let base = listed.map(|l| format!("; release notes name upstream base {l}")).unwrap_or_default();
        return Some(
            Found::new("mcuboot-st", "MCUboot (ST fork)", d)
                .supplier("STMicroelectronics")
                .purl(Some("pkg:github/STMicroelectronics/stm32-mw-mcuboot".into()))
                .evidence(format!("st_readme.txt marks ST's fork{base}"))
                .upstream("MCUboot")
                .done(),
        );
    }
    let purl = github("mcu-tools/mcuboot", version.as_deref(), "v");
    Some(Found::new("mcuboot", "MCUboot", d).version(version).supplier("MCUboot project").purl(Some(purl)).evidence(how).done())
}

fn freertos(d: &Path) -> Option<Found> {
    let header = d.join("include").join("task.h");
    if !(d.join("tasks.c").is_file() && header.is_file()) {
        return None;
    }
    let (version, how) = search(&header, r#"tskKERNEL_VERSION_NUMBER\s+"V([^"]+)""#);
    // "+" marks a development version, which has no release tag.
    let tag = version.as_deref().filter(|v| !v.ends_with('+'));
    let purl = github("FreeRTOS/FreeRTOS-Kernel", tag, "V");
    // The NVD lists FreeRTOS as an application ("a"); before 0.6.0 this was "o".
    let cpe = version.as_ref().map(|v| format!("cpe:2.3:a:amazon:freertos:{}:*:*:*:*:*:*:*", v.trim_end_matches('+')));
    Some(Found::new("freertos-kernel", "FreeRTOS-Kernel", d).version(version).supplier("Amazon Web Services").purl(Some(purl)).cpe(cpe).evidence(how).done())
}

fn threadx(d: &Path) -> Option<Found> {
    let header = d.join("common").join("inc").join("tx_api.h");
    if !header.is_file() {
        return None;
    }
    let (version, how) = dotted(&header, &names(&["THREADX_MAJOR_VERSION", "THREADX_MINOR_VERSION", "THREADX_PATCH_VERSION"]));
    Some(
        Found::new("threadx", "Eclipse ThreadX", d)
            .version(version)
            .supplier("Eclipse Foundation")
            .purl(Some(github("eclipse-threadx/threadx", None, "")))
            .evidence(how)
            .done(),
    )
}

fn tinyusb(d: &Path) -> Option<Found> {
    let header = d.join("src").join("tusb_option.h");
    if !header.is_file() {
        return None;
    }
    let (version, how) = dotted(&header, &names(&["TUSB_VERSION_MAJOR", "TUSB_VERSION_MINOR", "TUSB_VERSION_REVISION"]));
    let purl = github("hathach/tinyusb", version.as_deref(), "");
    Some(Found::new("tinyusb", "TinyUSB", d).version(version).supplier("tinyusb.org").purl(Some(purl)).evidence(how).done())
}

fn fatfs(d: &Path) -> Option<Found> {
    let header = d.join("ff.h");
    if !(header.is_file() && util::head(&text(&header), 2000).contains("FatFs")) {
        return None;
    }
    let (version, how) = search(&header, r"FatFs - Generic FAT [Ff]ile ?[Ss]ystem [Mm]odule\s+(R[\w.]+)");
    Some(Found::new("fatfs", "FatFs", d).version(version).supplier("ChaN").evidence(how).done())
}

static UIP_LOG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^uip-([\d.]+)-changelog").unwrap());

fn uip(d: &Path) -> Option<Found> {
    if !d.join("uip").join("uip.c").is_file() {
        return None;
    }
    // Python's glob gives the folder's own order; take the sorted first.
    let logs = util::glob(d, "uip-*-changelog.txt");
    let version = logs.first().and_then(|p| UIP_LOG.captures(&util::name(p)).map(|c| c[1].to_string()));
    let how = if version.is_some() { "changelog file name" } else { "marker files" };
    Some(Found::new("uip", "uIP", d).version(version).evidence(how).done())
}

fn lwip(d: &Path) -> Option<Found> {
    let header = d.join("src").join("include").join("lwip").join("init.h");
    if !header.is_file() {
        return None;
    }
    let (version, how) = dotted(&header, &names(&["LWIP_VERSION_MAJOR", "LWIP_VERSION_MINOR", "LWIP_VERSION_REVISION"]));
    Some(Found::new("lwip", "lwIP", d).version(version).evidence(how).done())
}

fn mbedtls(d: &Path) -> Option<Found> {
    for name in ["build_info.h", "version.h"] {
        let header = d.join("include").join("mbedtls").join(name);
        if header.is_file() && text(&header).contains("MBEDTLS_VERSION_STRING") {
            let (version, how) = search(&header, r#"MBEDTLS_VERSION_STRING\s+"([\d.]+)""#);
            return Some(
                Found::new("mbedtls", "Mbed TLS", d)
                    .version(version)
                    .supplier("TrustedFirmware")
                    .purl(Some(github("Mbed-TLS/mbedtls", None, "")))
                    .evidence(how)
                    .done(),
            );
        }
    }
    None
}

/// Arm's CMSIS-RTOS wrapper for FreeRTOS, which ST ships inside FreeRTOS's folder.
fn cmsis_rtos(d: &Path) -> Option<Found> {
    for (name, source, api) in [("CMSIS_RTOS_V2", "cmsis_os2.c", "CMSIS-RTOS2"), ("CMSIS_RTOS", "cmsis_os.c", "CMSIS-RTOS")] {
        if util::name(d) == name && d.join(source).is_file() {
            let body = text(&d.join(source));
            if !util::head(&body, 12000).contains("FreeRTOS") {
                return None;
            }
            let two = if api.ends_with('2') { "2" } else { "" };
            return Some(
                Found::new(format!("cmsis-rtos{two}-freertos"), format!("{api} wrapper for FreeRTOS"), d)
                    .supplier("Arm")
                    .purl(Some("pkg:github/ARM-software/CMSIS-FreeRTOS".into()))
                    .evidence(format!("{source} is the {api} wrapper for FreeRTOS; it has no version of its own"))
                    .done(),
            );
        }
    }
    None
}

fn freemodbus(d: &Path) -> Option<Found> {
    let core = d.join("modbus");
    if !(core.join("mb.c").is_file() && core.join("include").join("mb.h").is_file()) {
        return None;
    }
    let body = format!("{}{}", util::head(&text(&core.join("mb.c")), 12000), util::head(&text(&core.join("include").join("mb.h")), 12000));
    if !body.contains("FreeModbus") {
        return None;
    }
    let mut version = None;
    let mut how = "marker files and FreeModbus header; FreeModbus has no version macro".to_string();
    let keys = names(&["MB_VERSION_MAJOR", "MB_VERSION_MINOR"]);
    let values =
        macros(&core.join("include").join("mb.h"), &keys).filter(|v| !v.is_empty()).or_else(|| macros(&core.join("include").join("mbconfig.h"), &keys));
    if let Some(values) = values.filter(|v| !v.is_empty()) {
        version = Some(values.iter().map(|v| v.to_string()).collect::<Vec<_>>().join("."));
        how = "version macro in mb.h or mbconfig.h".into();
    }
    if body.contains("Armink") || core.join("mb_m.c").is_file() {
        return Some(
            Found::new("freemodbus-armink", "FreeModbus (Armink master/slave fork)", d)
                .version(version)
                .supplier("Armink")
                .purl(Some("pkg:github/armink/FreeModbus_Slave-Master-RTT-STM32".into()))
                .evidence(how + "; Armink's master functions present")
                .upstream("FreeModbus")
                .done(),
        );
    }
    Some(
        Found::new("freemodbus", "FreeModbus", d)
            .version(version)
            .supplier("Christian Walter")
            .purl(Some("pkg:github/cwalter-at/freemodbus".into()))
            .evidence(how)
            .done(),
    )
}

fn libopencm3(d: &Path) -> Option<Found> {
    if !(d.join("include").join("libopencm3").is_dir() && d.join("lib").is_dir()) {
        return None;
    }
    Some(
        Found::new("libopencm3", "libopencm3", d)
            .supplier("libopencm3 project")
            .purl(Some("pkg:github/libopencm3/libopencm3".into()))
            .evidence("include/libopencm3 folder; libopencm3 has no release versions")
            .done(),
    )
}

fn st_usb(d: &Path) -> Option<Found> {
    let n = util::name(d);
    fullmatch(r"STM32(\w+_)?USB(X)?_(Device|Host)_Library", &n)?;
    Some(Found::new(n.to_lowercase().replace('_', "-"), n.clone(), d).supplier("STMicroelectronics").done())
}

type Detector = fn(&Path) -> Option<Found>;
const DETECTORS: [Detector; 16] =
    [hal, cmsis_device, cmsis_core, openblt, mcuboot, cmsis_rtos, freertos, threadx, tinyusb, fatfs, uip, lwip, mbedtls, freemodbus, libopencm3, st_usb];
const VENDOR_DIRS: [&str; 3] = ["third_party", "thirdparty", "third-party"];

thread_local! {
    static AT: RefCell<HashMap<PathBuf, Option<Found>>> = RefCell::new(HashMap::new());
}

/// Forget what was found in folders, before a new scan.
pub fn clear_cache() {
    AT.with(|c| c.borrow_mut().clear());
}

fn at(directory: &Path) -> Option<Found> {
    if let Some(hit) = AT.with(|c| c.borrow().get(directory).cloned()) {
        return hit;
    }
    let mut found = DETECTORS.iter().find_map(|d| d(directory));
    if found.is_none() {
        if let Some(parent) = directory.parent() {
            if VENDOR_DIRS.contains(&util::name(parent).to_lowercase().as_str()) && directory != parent {
                let n = util::name(directory);
                found = Some(
                    Found::new(format!("vendored-{}", n.to_lowercase()), n, directory)
                        .evidence("folder under a third-party directory; not recognised")
                        .identity("location")
                        .done(),
                );
            }
        }
    }
    AT.with(|c| c.borrow_mut().insert(directory.to_path_buf(), found.clone()));
    found
}

/// A PURL without its version (it may not be a tag) and a CPE with the new one.
pub fn with_version(purl: Option<&str>, cpe: Option<&str>, version: &str) -> (Option<String>, Option<String>) {
    let cpe = cpe.map(|c| {
        let mut parts: Vec<String> = c.split(':').map(String::from).collect();
        if parts.len() > 5 {
            parts[5] = version.to_string();
        }
        parts.join(":")
    });
    (purl.map(|p| p.split('@').next().unwrap_or("").to_string()), cpe)
}

/// The nearest enclosing component, so a library bundled in another wins.
///
/// `known` holds roots the build system names (Zephyr and its modules). Where
/// a detector matches the same directory, the two descriptions are combined.
/// `explicit` holds the vendored roots named in flashwarden.yaml: at the same
/// directory they win, and only fill their gaps from what was detected.
pub fn find_component(path: &Path, known: &IndexMap<PathBuf, Found>, explicit: &IndexMap<PathBuf, Found>) -> Option<Found> {
    let mut directory = path.parent();
    while let Some(dir) = directory {
        let mut found = at(dir);
        let named = known.get(dir);
        match (&found, named) {
            (Some(f), Some(n)) if f.identity_from == "location" => found = Some(n.clone()),
            (Some(f), Some(n)) => {
                let mut combined = f.clone();
                combined.version = f.version.clone().or_else(|| n.version.clone());
                combined.version_from = if f.version.is_some() { f.version_from.clone() } else { n.version_from.clone() };
                combined.purl = n.purl.clone().or_else(|| f.purl.clone());
                combined.cpe = n.cpe.clone().or_else(|| f.cpe.clone());
                found = Some(combined);
            }
            (None, Some(n)) => found = Some(n.clone()),
            _ => {}
        }
        if let Some(declared) = explicit.get(dir) {
            let detected = match &found {
                None => return Some(declared.clone()),
                Some(f) if f.identity_from == "location" => return Some(declared.clone()),
                Some(f) => f,
            };
            let mut how = format!("named in flashwarden.yaml; detected as {}: {}", detected.name, detected.evidence);
            let (mut purl, mut cpe) = (detected.purl.clone(), detected.cpe.clone());
            if let Some(dv) = &declared.version {
                if Some(dv) != detected.version.as_ref() {
                    if let Some(fv) = &detected.version {
                        how += &format!("; its files say version {fv}");
                    }
                    (purl, cpe) = with_version(purl.as_deref(), cpe.as_deref(), dv);
                }
            }
            let mut out = declared.clone();
            out.version = declared.version.clone().or_else(|| detected.version.clone());
            out.version_from = if declared.version.is_some() { declared.version_from.clone() } else { detected.version_from.clone() };
            out.supplier = declared.supplier.clone().or_else(|| detected.supplier.clone());
            out.purl = declared.purl.clone().or(purl);
            out.cpe = declared.cpe.clone().or(cpe);
            out.upstream = declared.upstream.clone().or_else(|| detected.upstream.clone());
            out.evidence = how;
            out.library = Some(detected.library.clone().unwrap_or_else(|| detected.key.clone()));
            return Some(out);
        }
        if found.is_some() {
            return found;
        }
        directory = dir.parent();
    }
    None
}

const LICENSE_TEXTS: [(&str, &str); 5] = [
    ("Apache-2.0", r"Apache License\W+Version 2\.0"),
    ("BSD-3-Clause", r"BSD[- ]3[- ]Clause"),
    ("BSD-2-Clause", r"BSD[- ]2[- ]Clause"),
    ("MIT", r"Permission is hereby granted, free of charge|The MIT License"),
    ("Zlib", r"This software is provided 'as.is', without any express or implied\s+warranty"),
];
/// Characters of a file searched for its licence and copyright.
pub const HEAD: usize = 12000;

static FLATTEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\s*/#;!-]+").unwrap());
static LGPL: LazyLock<Regex> = LazyLock::new(|| {
    RegexBuilder::new(r"(?s)GNU (?:Lesser|Library) General Public License(?:.{0,400}?)\bversion (2\.1|2|3)\b").size_limit(1 << 27).build().unwrap()
});
static GPL: LazyLock<Regex> =
    LazyLock::new(|| RegexBuilder::new(r"(?s)GNU General Public License(?:.{0,400}?)\bversion (2\.1|2|3)\b").size_limit(1 << 27).build().unwrap());
static LATER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\(at your option\) any later version|or any later version|either version").unwrap());
static LICENSE_RES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| LICENSE_TEXTS.iter().map(|(id, p)| (*id, Regex::new(p).unwrap())).collect());

/// Licence named or quoted in a block of text, or None. The GNU licences and
/// BSD texts are recognised by their wording, so a header without an SPDX
/// identifier is still read.
pub fn license_from_text(body: &str) -> Option<String> {
    let flat = FLATTEN.replace_all(body, " ");
    for (re, name) in [(&*LGPL, "LGPL"), (&*GPL, "GPL")] {
        if let Some(c) = re.captures(&flat) {
            let number = match &c[1] {
                "2" => "2.0",
                "2.1" => "2.1",
                _ => "3.0",
            };
            let start = c.get(0).unwrap().start();
            let window = &flat[start..util::after_chars(&flat, start, 1500)];
            let later = LATER.is_match(window);
            return Some(format!("{name}-{number}-{}", if later { "or-later" } else { "only" }));
        }
    }
    if flat.contains("Redistribution and use in source and binary forms") {
        if flat.contains("advertising materials") {
            return Some("BSD-4-Clause".into());
        }
        if flat.contains("endorse or promote") {
            return Some("BSD-3-Clause".into());
        }
        return Some("BSD-2-Clause".into());
    }
    LICENSE_RES.iter().find(|(_, re)| re.is_match(&flat)).map(|(id, _)| id.to_string())
}

static SPDX_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"SPDX-License-Identifier:[ \t]*([^\r\n]*)").unwrap());
static COMMENT_END: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s*(\*/|-->).*$").unwrap());
static EXPRESSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9.+\-() ]+$").unwrap());

/// Licence stated in the file itself.
pub fn file_license(path: &Path) -> Option<String> {
    let body = text(path);
    let head = util::head(&body, HEAD);
    if let Some(c) = SPDX_ID.captures(head) {
        let expression = COMMENT_END.replace(&c[1], "").trim().to_string();
        if EXPRESSION.is_match(&expression) {
            return Some(expression);
        }
    }
    license_from_text(head)
}

static STARS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\s*]+").unwrap());

/// ST's newer headers name no licence; they point at a LICENSE file instead.
pub fn refers_to_license_file(path: &Path) -> bool {
    let body = text(path);
    STARS.replace_all(util::head(&body, HEAD), " ").contains("licensed under terms that can be found in the LICENSE file")
}

static COPYRIGHT: LazyLock<Regex> = LazyLock::new(|| {
    // "Copyright (c)", and ST's "(C) COPYRIGHT" footer: any run of these words.
    Regex::new(concat!(
        r"(?im)^[\s*/#;!-]*(?:<[^>\n]+>[ \t]*)*(?:@author\s+)?(?:(?:Copyright|\(c\)|©|&copy;)[ \t]*)+",
        r"\s*:?\s*((?:\d{4}(?:\s*[-,–]\s*\d{2,4})*\s*,?\s*)*)([^\r\n]*)"
    ))
    .unwrap()
});
/// What ends a holder's name on a banner line: a run of stars or END OF FILE.
static BANNER_END: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\s*(?:\*{2,}|\bEND OF FILE\b).*$").unwrap());
static HTMLONLY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"@htmlonly\s*&copy;\s*@endhtmlonly\s*(\d{4})\s*\n\s*").unwrap());
static CLOSE_COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\*/.*$|-->.*$").unwrap());
static ADDRESS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>]*>|\(?\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\)?").unwrap());
static RESERVED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?:All rights reserved|and/or its affiliates|and contributors)\b").unwrap());
static BY_START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^\s*(?:by|is|notice|holder|holders|owner)\b").unwrap());
static BY_REST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?:by|is|notice|holder|holders|owner)\b.*$").unwrap());
static LETTER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z]").unwrap());
static NOT_A_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:(?:the |this )?(?:copyright|software|notice|above|holders?|owners?|year|name of.*|\[.*\]|<.*>))$").unwrap());

/// Names in a text's copyright lines, without years and e-mail addresses.
pub fn copyright_holders_in(body: &str) -> Vec<String> {
    let head = util::head(body, HEAD);
    // Doxygen form: "@author @htmlonly &copy; @endhtmlonly 2009" and the name on the next line
    let head = HTMLONLY.replace_all(head, "Copyright $1 ");
    let mut holders: Vec<String> = Vec::new();
    for c in COPYRIGHT.captures_iter(&head) {
        let rest = c.get(2).map(|m| m.as_str()).unwrap_or("");
        let rest = CLOSE_COMMENT.replace_all(rest, "");
        let rest = BANNER_END.replace_all(&rest, "");
        let name = ADDRESS.replace_all(&rest, "").into_owned();
        let mut name = match RESERVED.find(&name) {
            Some(m) => name[..m.start()].to_string(),
            None => name,
        };
        if BY_START.is_match(&name) {
            name = BY_REST.replace_all(&name, "").into_owned();
        }
        let name = util::strip_chars(&name, " .,;:*-\t\"'\\").to_string();
        if !name.is_empty() && LETTER.is_match(&name) && util::chars(&name) <= 80 && !NOT_A_NAME.is_match(&name) && !holders.contains(&name) {
            holders.push(name);
        }
    }
    holders
}

pub fn copyright_holders(path: &Path) -> Vec<String> {
    copyright_holders_in(&text(path))
}

/// Text that marks a file as part of a known library wherever it is copied.
#[derive(Clone, Debug)]
pub struct Signature {
    pub key: &'static str,
    pub name: &'static str,
    pub supplier: Option<&'static str>,
    pub purl: Option<&'static str>,
    pattern: &'static str,
    pub note: &'static str,
}

const SIGNATURES: [Signature; 13] = [
    Signature {
        key: "libopencm3",
        name: "libopencm3",
        supplier: Some("libopencm3 project"),
        purl: Some("pkg:github/libopencm3/libopencm3"),
        pattern: r"This file is part of the libopencm3 project|#\s*(?:ifndef|define)\s+LIBOPENCM3_\w+_H",
        note: "libopencm3 has no release versions; record the commit you copied",
    },
    Signature {
        key: "freemodbus",
        name: "FreeModbus",
        supplier: Some("Christian Walter"),
        purl: Some("pkg:github/cwalter-at/freemodbus"),
        pattern: r"FreeModbus Libary|FreeModbus Library",
        note: "FreeModbus has no version macro",
    },
    Signature { key: "lwip", name: "lwIP", supplier: None, purl: None, pattern: r"This file is part of the lwIP TCP/IP stack", note: "" },
    Signature {
        key: "mbedtls",
        name: "Mbed TLS",
        supplier: Some("TrustedFirmware"),
        purl: Some("pkg:github/Mbed-TLS/mbedtls"),
        pattern: r"This file is part of mbed TLS|Copyright The Mbed TLS Contributors",
        note: "",
    },
    Signature {
        key: "tinyusb",
        name: "TinyUSB",
        supplier: Some("tinyusb.org"),
        purl: Some("pkg:github/hathach/tinyusb"),
        pattern: r"This file is part of the TinyUSB stack",
        note: "",
    },
    Signature { key: "fatfs", name: "FatFs", supplier: Some("ChaN"), purl: None, pattern: r"FatFs - Generic FAT [Ff]ile ?[Ss]ystem", note: "" },
    Signature {
        key: "segger-rtt",
        name: "SEGGER RTT",
        supplier: Some("SEGGER Microcontroller GmbH"),
        purl: None,
        pattern: r"SEGGER Real Time Transfer|\bSEGGER_RTT\b.*\(c\)|Purpose\s*:\s*Implementation of SEGGER real-time transfer",
        note: "",
    },
    Signature {
        key: "segger-sysview",
        name: "SEGGER SystemView",
        supplier: Some("SEGGER Microcontroller GmbH"),
        purl: None,
        pattern: r"SEGGER SystemView",
        note: "",
    },
    Signature {
        key: "cmsis-dsp",
        name: "CMSIS-DSP",
        supplier: Some("Arm"),
        purl: Some("pkg:github/ARM-software/CMSIS-DSP"),
        pattern: r"Project:\s+CMSIS DSP Library",
        note: "",
    },
    Signature {
        key: "nanopb",
        name: "nanopb",
        supplier: Some("Petteri Aimonen"),
        purl: Some("pkg:github/nanopb/nanopb"),
        pattern: r"nanopb|Petteri Aimonen",
        note: "",
    },
    Signature {
        key: "cjson",
        name: "cJSON",
        supplier: Some("Dave Gamble and cJSON contributors"),
        purl: Some("pkg:github/DaveGamble/cJSON"),
        pattern: r"Dave Gamble and cJSON contributors",
        note: "",
    },
    Signature {
        key: "littlefs",
        name: "littlefs",
        supplier: Some("The littlefs authors"),
        purl: Some("pkg:github/littlefs-project/littlefs"),
        pattern: r"The littlefs authors",
        note: "",
    },
    Signature {
        key: "mpaland-printf",
        name: "printf (Marco Paland)",
        supplier: Some("Marco Paland"),
        purl: Some("pkg:github/mpaland/printf"),
        pattern: r"Marco Paland",
        note: "",
    },
];

static SIGNATURE_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| SIGNATURES.iter().map(|s| Regex::new(s.pattern).unwrap()).collect());

pub fn signature(path: &Path) -> Option<Signature> {
    let body = text(path);
    let head = util::head(&body, HEAD);
    SIGNATURES.iter().zip(SIGNATURE_RES.iter()).find(|(_, re)| re.is_match(head)).map(|(s, _)| s.clone())
}

static ST_HEAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"Auto-generated by STM32CubeIDE|@author\s+MCD Application Team").unwrap());

/// A file ST wrote that CubeMX or CubeIDE copied into the project, with no
/// USER CODE sections for your own edits (startup, system, syscalls, sysmem).
pub fn st_generated(path: &Path) -> bool {
    let body = text(path);
    if body.contains("USER CODE BEGIN") {
        return false;
    }
    ST_HEAD.is_match(util::head(&body, HEAD)) || copyright_holders_in(&body).iter().any(|h| h.contains("STMicroelectronics"))
}

/// Configuration headers that a library ships as a template for you to copy
/// and edit. They keep the library's licence and copyright header, but in
/// your tree they hold your settings: that header says nothing about who
/// wrote your code.
const CONFIG_TEMPLATES: [(&str, &str, &str); 6] = [
    ("freertosconfig.h", "FreeRTOS", r"Amazon\.com|Real Time Engineers|FreeRTOS Kernel"),
    ("lwipopts.h", "lwIP", r"Swedish Institute of Computer Science|lwIP"),
    ("ffconf.h", "FatFs", r"FatFs|ChaN"),
    ("tusb_config.h", "TinyUSB", r"Ha Thach|TinyUSB"),
    ("mbedtls_config.h", "Mbed TLS", r"Mbed TLS|ARM Limited"),
    ("lv_conf.h", "LVGL", r"LVGL"),
];

/// The library whose configuration template this file is, or None. The name
/// alone is not enough: its header must still name that library or its
/// authors, so a configuration file you wrote yourself stays yours.
pub fn config_template(path: &Path) -> Option<String> {
    let lower = util::name(path).to_lowercase();
    let (_, library, marks) = CONFIG_TEMPLATES.iter().find(|(n, _, _)| *n == lower)?;
    let re = Regex::new(marks).ok()?;
    let body = text(path);
    if re.is_match(util::head(&body, HEAD)) || copyright_holders_in(&body).iter().any(|h| re.is_match(h)) {
        return Some(library.to_string());
    }
    None
}

pub const LICENSE_FILES: [&str; 10] =
    ["LICENSE", "LICENSE.txt", "LICENSE.md", "License.md", "License.txt", "LICENCE", "LICENCE.txt", "COPYING", "COPYING.LESSER", "COPYING.LIB"];

pub fn directory_license(root: &Path) -> Option<String> {
    for name in LICENSE_FILES {
        let file = root.join(name);
        if file.is_file() {
            if let Some(found) = license_from_text(util::head(&text(&file), 8000)) {
                return Some(found);
            }
        }
    }
    None
}

/// Licences of well-known packages, used only when the files state none. Each
/// is reported as a known-package default, never as read from the files.
pub fn known_license(key: &str) -> Option<(String, String)> {
    let found = match key {
        "libopencm3" => ("LGPL-3.0-or-later", "libopencm3's README and file headers: LGPL-3.0-or-later"),
        "freemodbus" => ("BSD-3-Clause", "FreeModbus's own files (modbus/) carry the BSD 3-clause text"),
        "cmsis-rtos2-freertos" | "cmsis-rtos-freertos" => ("Apache-2.0", "Arm's CMSIS-FreeRTOS is Apache-2.0"),
        "cmsis-core" => ("Apache-2.0", "Arm's CMSIS 5 is Apache-2.0"),
        "cmsis-dsp" => ("Apache-2.0", "Arm's CMSIS-DSP is Apache-2.0"),
        "gcc" => ("GPL-3.0-or-later", "the GNU compiler; a build tool, not part of the image"),
        "libgcc" => (
            "GPL-3.0-or-later WITH GCC-exception-3.1",
            "GCC runtime library: GPL-3.0-or-later with the GCC Runtime Library Exception 3.1, which allows linking it into firmware under any licence",
        ),
        "libstdc++" => (
            "GPL-3.0-or-later WITH GCC-exception-3.1",
            "GCC runtime library: GPL-3.0-or-later with the GCC Runtime Library Exception 3.1",
        ),
        _ if key.starts_with("cmsis-device-") => {
            return Some((
                "Apache-2.0".into(),
                format!(
                    "ST publishes {key} under Apache-2.0 (LICENSE.md in its releases); STM32Cube packages before about 2019 shipped it under BSD-3-Clause, so check the LICENSE.txt of the package you used"
                ),
            ))
        }
        _ => return None,
    };
    Some((found.0.to_string(), found.1.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &Path, body: &str) -> PathBuf {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
        path.to_path_buf()
    }

    #[test]
    fn hal_version_both_spellings() {
        for macro_ in ["xx", "XX"] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("STM32H5xx_HAL_Driver");
            let body: String =
                [("MAIN", 1), ("SUB1", 5), ("SUB2", 0)].iter().map(|(p, n)| format!("#define __STM32H5{macro_}_HAL_VERSION_{p} (0x0{n}U)\n")).collect();
            let file = write(&root.join("Src").join("stm32h5xx_hal.c"), &body);
            let found = find_component(&file, &IndexMap::new(), &IndexMap::new()).unwrap();
            assert_eq!((found.key.as_str(), found.version.as_deref()), ("stm32h5-hal", Some("1.5.0")));
        }
    }

    #[test]
    fn licence_from_identifier_and_gpl_header() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(file_license(&write(&tmp.path().join("a.c"), "/* SPDX-License-Identifier: MIT */\n")).as_deref(), Some("MIT"));
        let header = "/* you can redistribute it under the terms of the GNU General Public\n* License ... either version 3 of the License, or later */\n";
        assert_eq!(file_license(&write(&tmp.path().join("b.c"), header)).as_deref(), Some("GPL-3.0-or-later"));
        assert_eq!(file_license(&write(&tmp.path().join("c.c"), "int x;\n")), None);
    }

    const LGPL3: &str = "/*\n * This file is part of the libopencm3 project.\n *\n * Copyright (C) 2010 Piotr Esden-Tempski <piotr@esden.net>\n *\n * This library is free software: you can redistribute it and/or modify\n * it under the terms of the GNU Lesser General Public License as published by\n * the Free Software Foundation, either version 3 of the License, or\n * (at your option) any later version.\n */\n";
    const BSD3: &str = "/*\n * FreeModbus Libary: A portable Modbus implementation for Modbus ASCII/RTU.\n * Copyright (c) 2006-2018 Christian Walter <cwalter@embedded-solutions.at>\n * All rights reserved.\n *\n * Redistribution and use in source and binary forms, with or without\n * modification, are permitted provided that the following conditions\n * are met:\n * 3. The name of the author may not be used to endorse or promote products\n *    derived from this software without specific prior written permission.\n */\n";

    #[test]
    fn licence_texts_without_an_spdx_identifier() {
        let cases = [
            (LGPL3, Some("LGPL-3.0-or-later")),
            ("/* under the terms of the GNU Lesser General Public License\n * as published by the Free Software Foundation; version 2.1 of the License. */", Some("LGPL-2.1-only")),
            ("/* GNU General Public License as published by the Free Software Foundation; either\n * version 2 of the License, or (at your option) any later version. */", Some("GPL-2.0-or-later")),
            (BSD3, Some("BSD-3-Clause")),
            ("/* Redistribution and use in source and binary forms, with or without modification,\n * are permitted provided that the following conditions are met: 1. 2. */", Some("BSD-2-Clause")),
            ("/* This software is provided 'as-is', without any express or implied\n * warranty. */", Some("Zlib")),
            ("int x;", None),
        ];
        let tmp = tempfile::tempdir().unwrap();
        for (body, expected) in cases {
            assert_eq!(file_license(&write(&tmp.path().join("f.c"), body)).as_deref(), expected, "{body}");
        }
    }

    #[test]
    fn copyright_holders_of_files() {
        assert_eq!(copyright_holders_in(LGPL3), vec!["Piotr Esden-Tempski"]);
        assert_eq!(copyright_holders_in(BSD3), vec!["Christian Walter"]);
        let doxygen = "/** @author @htmlonly &copy; @endhtmlonly 2009\nUwe Hermann <uwe@h.de>\n * Copyright (C) 2021 Amazon.com, Inc. or its affiliates.  All Rights Reserved.\n * The above copyright notice and this permission notice shall be included */\n";
        assert_eq!(copyright_holders_in(doxygen), vec!["Uwe Hermann", "Amazon.com, Inc. or its affiliates"]);
        assert!(copyright_holders_in("int x;\n").is_empty());
    }

    #[test]
    fn copyright_lines_in_st_footers() {
        let cases: [(&str, &[&str]); 6] = [
            ("/******************* (C) COPYRIGHT Melecs *****END OF FILE****/\n", &["Melecs"]),
            ("/******************* (C) COPYRIGHT  *****END OF FILE****/\n", &[]),
            ("/****** (C) COPYRIGHT 2011 STMicroelectronics *****END OF FILE****/\n", &["STMicroelectronics"]),
            ("  * COPYRIGHT(c) 2016 STMicroelectronics\n", &["STMicroelectronics"]),
            (" * <h2><center>&copy; Copyright (c) 2020 STMicroelectronics.\n * All rights reserved.</center></h2>\n", &["STMicroelectronics"]),
            (" * Copyright (C) 2010 Federico Ruiz-Ugalde \\\n * <memeruiz at gmail dot com>\n", &["Federico Ruiz-Ugalde"]),
        ];
        for (body, expected) in cases {
            assert_eq!(copyright_holders_in(body), expected, "{body}");
        }
    }
}
