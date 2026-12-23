// SPDX-License-Identifier: Apache-2.0
//! Helpers for the end-to-end tests: made-up projects built with
//! arm-none-eabi-gcc, the flashwarden binary, and readers for its output.
//!
//! With FLASHWARDEN_REFERENCE set to another flashwarden program (such as the
//! last release), every `scan` and `check` these tests run is run with it
//! too, and their exit codes and output files must agree. A test whose output
//! changed on purpose since that release says so with `T::changed_since_reference`.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

pub const BIN: &str = env!("CARGO_BIN_EXE_flashwarden");
pub const SHA: &str = "abababababababababababababababababababababababababababababababab";
/// Any fixed time, so that the reference and this program agree.
const EPOCH: &str = "1798822920";

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

pub fn have(program: &str) -> bool {
    std::env::var_os("PATH").map(|p| std::env::split_paths(&p).any(|d| d.join(program).is_file())).unwrap_or(false)
}

/// Skip the test (with a note) unless these programs are on PATH.
#[macro_export]
macro_rules! needs {
    ($($p:expr),+) => {
        for program in [$($p),+] {
            if !common::have(program) {
                eprintln!("skipped: needs {program}");
                return;
            }
        }
    };
}

/// A test's own folders: `tmp` for the project and output, and a config
/// folder so that no test reads the defaults of whoever runs it.
pub struct T {
    _dir: tempfile::TempDir,
    pub tmp: PathBuf,
    pub xdg: PathBuf,
    /// Cache folder (XDG_CACHE_HOME): clones made for --repo go there.
    pub cache: PathBuf,
    compare: std::cell::Cell<bool>,
    /// STM32CUBE_REPOSITORY: an empty place unless a test makes one, so that
    /// no test reads the STM32Cube packages of whoever runs it.
    cube: std::cell::RefCell<PathBuf>,
}

impl T {
    pub fn new() -> T {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let tmp = base.join("t");
        std::fs::create_dir_all(&tmp).unwrap();
        let xdg = base.join("config");
        std::fs::create_dir_all(&xdg).unwrap();
        let cache = base.join("cache");
        let cube = std::cell::RefCell::new(base.join("no-stm32cube"));
        T { _dir: dir, tmp, xdg, cache, compare: std::cell::Cell::new(true), cube }
    }

    /// This test's output differs from the reference release's on purpose
    /// (named in the CHANGELOG): do not compare with it.
    pub fn changed_since_reference(&self) {
        self.compare.set(false);
    }

    /// The STM32Cube repository folder (STM32CUBE_REPOSITORY) for later runs.
    pub fn use_cube_repository(&self, dir: &Path) {
        *self.cube.borrow_mut() = dir.to_path_buf();
    }

    /// ~/.config/flashwarden for this test (not made).
    pub fn config(&self) -> PathBuf {
        self.xdg.join("flashwarden")
    }

    pub fn p(&self, rel: &str) -> PathBuf {
        self.tmp.join(rel)
    }

    fn command(&self, program: &str, args: &[String]) -> Command {
        let mut c = Command::new(program);
        c.args(args)
            .env("XDG_CONFIG_HOME", &self.xdg)
            .env("XDG_CACHE_HOME", &self.cache)
            .env("STM32CUBE_REPOSITORY", &*self.cube.borrow())
            .env("SOURCE_DATE_EPOCH", EPOCH)
            .env_remove("GITHUB_ACTIONS");
        c
    }

    /// Run flashwarden; returns (exit code, stdout, stderr).
    pub fn run<S: AsRef<std::ffi::OsStr>>(&self, args: &[S]) -> (i32, String, String) {
        let args: Vec<String> = args.iter().map(|a| a.as_ref().to_string_lossy().into_owned()).collect();
        let out = self.command(BIN, &args).output().unwrap();
        let code = out.status.code().unwrap_or(-1);
        let result = (code, String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned());
        if let Ok(reference) = std::env::var("FLASHWARDEN_REFERENCE") {
            if !reference.is_empty() && self.compare.get() {
                self.compare(&reference, &args, code);
            }
        }
        result
    }

    /// Exit code only.
    pub fn code<S: AsRef<std::ffi::OsStr>>(&self, args: &[S]) -> i32 {
        self.run(args).0
    }

    fn compare(&self, reference: &str, args: &[String], code: i32) {
        let command = args.first().map(String::as_str).unwrap_or("");
        // check --cmake configures the build folder, so a second run is not the same run.
        if !matches!(command, "scan" | "check") || (command == "check" && args.iter().any(|a| a == "--cmake")) {
            return;
        }
        let Some(at) = args.iter().position(|a| a == "-o" || a == "--output") else { return };
        let out = PathBuf::from(&args[at + 1]);
        let theirs = PathBuf::from(format!("{}-reference", out.display()));
        let _ = std::fs::remove_dir_all(&theirs);
        let mut ref_args = args.to_vec();
        ref_args[at + 1] = theirs.display().to_string();
        let ran = self.command(reference, &ref_args).output().unwrap();
        let ref_code = ran.status.code().unwrap_or(-1);
        assert_eq!(code, ref_code, "exit codes differ for {args:?}: {}", String::from_utf8_lossy(&ran.stderr));
        if !out.is_dir() {
            return;
        }
        let version = reference_version(reference);
        let mine = outputs(&out);
        let other = outputs(&theirs);
        assert_eq!(mine.keys().collect::<Vec<_>>(), other.keys().collect::<Vec<_>>(), "output files differ for {args:?}");
        for (name, text) in &mine {
            let other = other[name]
                .replace(&theirs.display().to_string(), &out.display().to_string())
                .replace(&format!("flashwarden {version}"), &format!("flashwarden {}", env!("CARGO_PKG_VERSION")))
                .replace(&format!("Flashwarden {version}"), &format!("Flashwarden {}", env!("CARGO_PKG_VERSION")))
                .replace(&format!("\"flashwarden\": \"{version}\""), &format!("\"flashwarden\": \"{}\"", env!("CARGO_PKG_VERSION")));
            // 0.6.0 writes FreeRTOS's CPE with part "a", as the NVD lists it (was "o").
            let other = other.replace("cpe:2.3:o:amazon:freertos:", "cpe:2.3:a:amazon:freertos:");
            // SARIF names the tool's version in its driver.
            let other = if name.ends_with(".sarif") {
                other.replace(&format!("\"version\": \"{version}\""), &format!("\"version\": \"{}\"", env!("CARGO_PKG_VERSION")))
            } else {
                other
            };
            let (a, b) = (normalise(name, text), normalise(name, &other));
            if a != b {
                let line = a.lines().zip(b.lines()).position(|(x, y)| x != y).unwrap_or_else(|| a.lines().count().min(b.lines().count()));
                panic!(
                    "{name} differs from the reference for {args:?} at line {}:\n  this: {}\n  reference: {}",
                    line + 1,
                    a.lines().nth(line).unwrap_or(""),
                    b.lines().nth(line).unwrap_or("")
                );
            }
        }
    }
}

fn reference_version(program: &str) -> String {
    let out = Command::new(program).arg("--version").output().unwrap();
    String::from_utf8_lossy(&out.stdout).split_whitespace().last().unwrap_or("").to_string()
}

/// The text outputs of a run, by path inside the output folder.
fn outputs(dir: &Path) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap().flatten() {
            let path = entry.path();
            let name = path.strip_prefix(dir).unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                if name != "work" {
                    stack.push(path);
                }
            } else if [".json", ".md", ".sarif"].iter().any(|s| name.ends_with(s)) {
                found.insert(name, std::fs::read_to_string(&path).unwrap());
            }
        }
    }
    found
}

/// The SPDX check differs on purpose: the reference used spdx-python-model,
/// this program the official JSON schema.
fn normalise(name: &str, text: &str) -> String {
    // 0.6.1 names GCC's and newlib's CPEs (gnu:gcc, newlib_project:newlib).
    if name.ends_with(".spdx.json") || name.ends_with(".cdx.json") {
        let mut value: Value = serde_json::from_str(text).unwrap();
        strip_toolchain_cpes(&mut value);
        return serde_json::to_string_pretty(&value).unwrap();
    }
    if name.ends_with("report.json") {
        let mut value: Value = serde_json::from_str(text).unwrap();
        if let Some(tools) = value.get_mut("tools").and_then(Value::as_object_mut) {
            tools.shift_remove("spdx-python-model");
            tools.shift_remove("spdx-json-schema");
        }
        if let Some(steps) = value.get_mut("steps").and_then(Value::as_array_mut) {
            for step in steps {
                if step["name"] == "spdx" {
                    step["detail"] = Value::Null;
                }
            }
        }
        return serde_json::to_string_pretty(&value).unwrap();
    }
    if name.ends_with("report.md") {
        return text.lines().filter(|l| !l.starts_with("| spdx |") && !l.starts_with("- Flashwarden ")).collect::<Vec<_>>().join("\n");
    }
    text.to_string()
}

fn strip_toolchain_cpes(value: &mut Value) {
    let toolchain = |v: &Value| v.as_str().is_some_and(|c| c.starts_with("cpe:2.3:a:gnu:gcc:") || c.starts_with("cpe:2.3:a:newlib_project:newlib:"));
    match value {
        Value::Object(map) => {
            if map.get("cpe").is_some_and(toolchain) {
                map.shift_remove("cpe");
            }
            if let Some(Value::Array(ids)) = map.get_mut("externalIdentifier") {
                ids.retain(|i| !toolchain(&i["identifier"]));
                if ids.is_empty() {
                    map.shift_remove("externalIdentifier");
                }
            }
            for v in map.values_mut() {
                strip_toolchain_cpes(v);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(strip_toolchain_cpes),
        _ => {}
    }
}

// --- files and builds

pub fn write(path: impl AsRef<Path>, text: &str) -> PathBuf {
    let path = path.as_ref();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
    path.to_path_buf()
}

pub fn read(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(path.as_ref()).unwrap_or_else(|e| panic!("{}: {e}", path.as_ref().display()))
}

pub fn sh(cwd: &Path, program: &str, args: &[&str]) {
    let out = Command::new(program).args(args).current_dir(cwd).output().unwrap();
    assert!(out.status.success(), "{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

pub fn sha256(path: &Path) -> String {
    flashwarden::scan::sha256(path)
}

pub const CPROJECT: &str = r#"<?xml version="1.0"?><cproject><configuration name="Release" artifactName="${ProjName}">
<option superClass="x.option.target_mcu" value="STM32F303VCTx"/></configuration></cproject>"#;

/// Compile and link the way a managed build does: .d files, objects.list, map, ELF.
pub fn compile_project(root: &Path, sources: &[&str], link: &[&str]) {
    let build = root.join("Release");
    let mut objects = Vec::new();
    for source in sources {
        let obj = format!("{}.o", &source[..source.len() - 2]);
        std::fs::create_dir_all(build.join(&obj).parent().unwrap()).unwrap();
        let mf = format!("-MF{}.d", &obj[..obj.len() - 2]);
        let mt = format!("-MT{obj}");
        let src = format!("../{source}");
        sh(
            &build,
            "arm-none-eabi-gcc",
            &[
                "-mcpu=cortex-m4",
                "-mthumb",
                "-ffunction-sections",
                "-I../Middlewares/FreeRTOS/Source/include",
                "-I../Middlewares/Third_Party/acme",
                "-MMD",
                "-MP",
                &mf,
                &mt,
                "-c",
                &src,
                "-o",
                &obj,
            ],
        );
        objects.push(obj);
    }
    write(build.join("objects.list"), &objects.iter().map(|o| format!("\"./{o}\"\n")).collect::<String>());
    write(build.join("makefile"), "");
    let mut args = vec!["-mcpu=cortex-m4", "-mthumb", "-nostdlib", "-Wl,--gc-sections", "-Wl,-e,_start", "-Wl,-Map=demo.map", "-o", "demo.elf"];
    args.extend(objects.iter().map(String::as_str));
    args.extend(link.iter().copied());
    sh(&build, "arm-none-eabi-gcc", &args);
}

pub const MAIN_C: &str = "#include \"task.h\"\nint helper(void);\nint main(void) { return helper(); }\nvoid _start(void) { main(); }\n";

pub fn make_project(root: &Path, main_c: &str) -> PathBuf {
    write(root.join(".project"), "<projectDescription><name>demo</name></projectDescription>");
    write(root.join(".cproject"), CPROJECT);
    write(root.join("Core/Src/main.c"), main_c);
    write(root.join("Middlewares/FreeRTOS/Source/include/task.h"), "#define tskKERNEL_VERSION_NUMBER \"V10.3.1\"\n");
    write(root.join("Middlewares/FreeRTOS/Source/tasks.c"), "#include \"task.h\"\nint helper(void) { return 0; }\nint unused(void) { return 1; }\n");
    root.to_path_buf()
}

/// A project laid out and built the way a managed build does it.
pub fn project(t: &T) -> PathBuf {
    let root = make_project(&t.p("demo"), MAIN_C);
    compile_project(&root, &["Core/Src/main.c", "Middlewares/FreeRTOS/Source/tasks.c"], &[]);
    root
}

pub const GPL: &str = "/* This program is free software: you can redistribute it under the terms of the\n * GNU General Public License ... either version 3 of the License, or later */\n";

pub const LGPL3: &str = "/*\n * This file is part of the libopencm3 project.\n *\n * Copyright (C) 2010 Piotr Esden-Tempski <piotr@esden.net>\n *\n * This library is free software: you can redistribute it and/or modify\n * it under the terms of the GNU Lesser General Public License as published by\n * the Free Software Foundation, either version 3 of the License, or\n * (at your option) any later version.\n */\n";

pub const BSD3: &str = "/*\n * FreeModbus Libary: A portable Modbus implementation for Modbus ASCII/RTU.\n * Copyright (c) 2006-2018 Christian Walter <cwalter@embedded-solutions.at>\n * All rights reserved.\n *\n * Redistribution and use in source and binary forms, with or without\n * modification, are permitted provided that the following conditions\n * are met:\n * 3. The name of the author may not be used to endorse or promote products\n *    derived from this software without specific prior written permission.\n */\n";

pub fn st(name: &str) -> String {
    format!(
        "/**\n  * @file      {name}\n  * @author    Auto-generated by STM32CubeIDE\n  * Copyright (c) 2023 STMicroelectronics.\n  * All rights reserved.\n  * This software is licensed under terms that can be found in the LICENSE file\n  * in the root directory of this software component.\n  */\n"
    )
}

fn cmsis_macros() -> String {
    [("MAIN", 2), ("SUB1", 3), ("SUB2", 9)].iter().map(|(p, n)| format!("#define __STM32F3_CMSIS_VERSION_{p} (0x0{n}U)\n")).collect()
}

/// A CubeIDE project with LL drivers only: no HAL version macro anywhere.
pub fn ll_project(root: &Path, ioc: Option<&str>, with_cmsis_macros: bool) -> PathBuf {
    make_project(
        root,
        "#include \"task.h\"\n#include \"../../Drivers/STM32F3xx_HAL_Driver/Inc/stm32f3xx_ll_gpio.h\"\n#include \"../../Drivers/CMSIS/Device/ST/STM32F3xx/Include/stm32f3xx.h\"\nint helper(void);\nint main(void) { return helper() + ll_gpio(); }\nvoid _start(void) { main(); }\n",
    );
    let hal = root.join("Drivers/STM32F3xx_HAL_Driver");
    write(hal.join("Inc/stm32f3xx_ll_gpio.h"), "int ll_gpio(void);\n");
    write(hal.join("Src/stm32f3xx_ll_gpio.c"), "#include \"../Inc/stm32f3xx_ll_gpio.h\"\nint ll_gpio(void) { return 2; }\n");
    write(
        root.join("Drivers/CMSIS/Device/ST/STM32F3xx/Include/stm32f3xx.h"),
        &if with_cmsis_macros { cmsis_macros() } else { "/* no version here */\n".to_string() },
    );
    if let Some(ioc) = ioc {
        write(root.join("demo.ioc"), &format!("MxCube.Version=6.12.0\nProjectManager.FirmwarePackage={ioc}\n"));
    }
    compile_project(root, &["Core/Src/main.c", "Middlewares/FreeRTOS/Source/tasks.c", "Drivers/STM32F3xx_HAL_Driver/Src/stm32f3xx_ll_gpio.c"], &[]);
    root.to_path_buf()
}

pub const F3_SOURCES: &[&str] = &[
    "Core/Src/main.c",
    "Core/Src/system_stm32f3xx.c",
    "Core/Src/syscalls.c",
    "Core/SAC/src/pwm2ph.c",
    "Core/mach/OMM/src/motorctrl.c",
    "Drivers/API/src/common/gpio_common_all.c",
    "Middlewares/FreeRTOS/Source/tasks.c",
    "Middlewares/FreeRTOS/Source/CMSIS_RTOS_V2/cmsis_os2.c",
    "third_party/freemodbus/modbus/mb.c",
    "third_party/freemodbus/port_generic/src/portserial.c",
    "third_party/c_lib/ctr_lib/ramp/ramp.c",
];

/// Laid out like the STM32F3 project Flashwarden was first run on: libopencm3
/// copied to Drivers/API, ST's generated files in Core, FreeModbus and a
/// small library under third_party, the CMSIS-RTOS2 wrapper inside FreeRTOS,
/// and objects the link adds that no source accounts for.
pub fn f3_project(root: &Path, holders: &str) -> PathBuf {
    write(root.join(".project"), "<projectDescription><name>Application</name></projectDescription>");
    write(root.join(".cproject"), CPROJECT);
    write(root.join("Application.ioc"), "MxCube.Version=6.14.1\nProjectManager.FirmwarePackage=STM32Cube FW_F3 V1.12.0\n");
    write(
        root.join("Core/Src/main.c"),
        "/* USER CODE BEGIN Header */\n/* Copyright (c) 2025 STMicroelectronics. */\n/* USER CODE END Header */\n#include \"task.h\"\n#include \"../../Drivers/API/inc/cm3/scb.h\"\n#include \"../../Drivers/CMSIS/Device/ST/STM32F3xx/Include/stm32f3xx.h\"\n#include \"../../third_party/freemodbus/modbus/include/mb.h\"\n#include \"../../third_party/c_lib/ctr_lib/ramp/ramp.h\"\nint helper(void); int gpio(void); int sac(void); int mach(void); int sys(void);\nint os(void); int tc_init(void); int blob(void); int port(void);\nint main(void) { return helper() + gpio() + mb() + ramp() + sac() + mach() + sys() + os() + tc_init() + blob() + port() + SCB; }\nvoid _start(void) { main(); }\n",
    );
    write(root.join("Core/Src/system_stm32f3xx.c"), &(st("system_stm32f3xx.c") + "int sys(void) { return 4; }\n"));
    write(root.join("Core/Src/syscalls.c"), &(st("syscalls.c") + "int unused_sys;\n"));
    write(root.join("Core/SAC/src/pwm2ph.c"), "int sac(void) { return 5; }\n");
    let holder = if holders.is_empty() { "Example Drives GmbH" } else { holders };
    write(root.join("Core/mach/OMM/src/motorctrl.c"), &format!("/* Copyright (c) 2021 {holder} */\nint mach(void) {{ return 6; }}\n"));
    let api = root.join("Drivers/API");
    write(api.join("inc/cm3/scb.h"), &(LGPL3.to_string() + "#define SCB 1\n"));
    write(api.join("inc/dispatch_nvic.h"), "/* generated */\n#define NVIC_COUNT 1\n");
    write(api.join("src/common/gpio_common_all.c"), &(LGPL3.to_string() + "#include \"../../inc/dispatch_nvic.h\"\nint gpio(void) { return NVIC_COUNT; }\n"));
    write(root.join("Drivers/CMSIS/Device/ST/STM32F3xx/Include/stm32f3xx.h"), &(st("stm32f3xx.h") + &cmsis_macros()));
    let rtos = root.join("Middlewares/FreeRTOS/Source");
    write(rtos.join("include/task.h"), "#define tskKERNEL_VERSION_NUMBER \"V10.0.1\"\n");
    write(rtos.join("tasks.c"), "#include \"task.h\"\nint helper(void) { return 0; }\n");
    write(
        rtos.join("CMSIS_RTOS_V2/cmsis_os2.c"),
        "/* Copyright (c) 2013-2018 Arm Limited. All rights reserved.\n * SPDX-License-Identifier: Apache-2.0\n * Purpose: CMSIS RTOS2 wrapper for FreeRTOS\n */\n#include \"task.h\"\nint os(void) { return 7; }\n",
    );
    let modbus = root.join("third_party/freemodbus");
    write(modbus.join("modbus/include/mb.h"), &(BSD3.to_string() + "int mb(void);\n"));
    write(modbus.join("modbus/mb.c"), &(BSD3.to_string() + "#include \"include/mb.h\"\nint mb(void) { return 8; }\n"));
    write(modbus.join("port_generic/src/portserial.c"), "int port(void) { return 9; }\n");
    write(root.join("third_party/c_lib/ctr_lib/ramp/ramp.h"), "int ramp(void);\n");
    write(root.join("third_party/c_lib/ctr_lib/ramp/ramp.c"), "#include \"ramp.h\"\nint ramp(void) { return 10; }\n");
    // Objects the link adds: a toolchain startup object and a prebuilt blob.
    let toolchain = root.parent().unwrap().join("tc/arm-none-eabi/lib");
    for (name, code, place) in [("crti", "int tc_init(void) { return 11; }", toolchain.clone()), ("blob", "int blob(void) { return 12; }", root.join("Lib"))] {
        write(place.join(format!("{name}.c")), &format!("{code}\n"));
        sh(&place, "arm-none-eabi-gcc", &["-ffunction-sections", "-c", &format!("{name}.c"), "-o", &format!("{name}.o")]);
    }
    let crti = toolchain.join("crti.o").display().to_string();
    let blob = root.join("Lib/blob.o").display().to_string();
    compile_project(root, F3_SOURCES, &[&crti, &blob]);
    let build = root.join("Release");
    for suffix in [".elf", ".map"] {
        // CubeIDE names them after the project
        std::fs::rename(build.join(format!("demo{suffix}")), build.join(format!("Application{suffix}"))).unwrap();
    }
    root.to_path_buf()
}

// --- reading the output

pub fn json(path: impl AsRef<Path>) -> Value {
    serde_json::from_str(&read(path)).unwrap()
}

pub fn graph(out: &Path) -> Vec<Value> {
    json(out.join("firmware.spdx.json"))["@graph"].as_array().unwrap().clone()
}

pub fn packages(out: &Path) -> BTreeMap<String, Value> {
    graph(out).into_iter().filter(|e| e["type"] == "software_Package").map(|e| (e["name"].as_str().unwrap().to_string(), e)).collect()
}

pub fn s(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}

fn names(elements: &[Value], licence_too: bool) -> BTreeMap<String, Option<String>> {
    elements
        .iter()
        .filter_map(|e| {
            let id = e.get("spdxId")?.as_str()?.to_string();
            let mut name = e.get("name").and_then(Value::as_str).map(String::from);
            if licence_too && name.is_none() {
                name = e.get("simplelicensing_licenseExpression").and_then(Value::as_str).map(String::from);
            }
            Some((id, name))
        })
        .collect()
}

fn pairs(out: &Path, kind: &str, licence_too: bool) -> BTreeSet<(Option<String>, Option<String>)> {
    let elements = graph(out);
    let ids = names(&elements, licence_too);
    let mut found = BTreeSet::new();
    for e in &elements {
        if e.get("relationshipType").and_then(Value::as_str) == Some(kind) {
            for t in e["to"].as_array().unwrap() {
                found.insert((ids[s(&e["from"])].clone(), ids[s(t)].clone()));
            }
        }
    }
    found
}

pub fn relations(out: &Path, kind: &str) -> BTreeSet<(Option<String>, Option<String>)> {
    pairs(out, kind, false)
}

pub fn licences(out: &Path, kind: &str) -> BTreeSet<(Option<String>, Option<String>)> {
    pairs(out, kind, true)
}

pub fn has(set: &BTreeSet<(Option<String>, Option<String>)>, a: &str, b: &str) -> bool {
    set.contains(&(Some(a.to_string()), Some(b.to_string())))
}

pub fn notes(out: &Path, name: &str) -> Vec<String> {
    let elements = graph(out);
    let target = elements.iter().find(|e| e["name"] == name && e["type"] == "software_Package").unwrap()["spdxId"].clone();
    elements.iter().filter(|e| e["type"] == "Annotation" && e["subject"] == target).map(|e| s(&e["statement"]).to_string()).collect()
}

pub fn evidence(out: &Path) -> BTreeMap<String, Value> {
    json(out.join("evidence.json")).as_array().unwrap().iter().map(|r| (s(&r["file"]).to_string(), r.clone())).collect()
}

pub fn declared(out: &Path, name: &str) -> String {
    let elements = graph(out);
    let package = elements.iter().find(|e| e["type"] == "software_Package" && e["name"] == name).unwrap()["spdxId"].clone();
    let rel = elements.iter().find(|e| e["relationshipType"] == "hasDeclaredLicense" && e["from"] == package).unwrap();
    let target = rel["to"][0].clone();
    s(&elements.iter().find(|e| e["spdxId"] == target).unwrap()["simplelicensing_licenseExpression"]).to_string()
}

pub fn summary(out: &Path) -> String {
    read(out.join("summary.md"))
}

pub fn scan_json(out: &Path) -> Value {
    json(out.join("scan.json"))
}

pub fn linked(out: &Path) -> BTreeMap<String, Value> {
    scan_json(out)["components"].as_array().unwrap().iter().map(|c| (s(&c["name"]).to_string(), c["linked_bytes"].clone())).collect()
}

/// The text of `summary` between "## Strict check failed" and the next heading.
pub fn strict_section(summary: &str) -> String {
    summary.split("## Strict check failed").nth(1).unwrap_or("").split("##").next().unwrap_or("").to_string()
}

/// The official SPDX 3.0.1 schema (and spdx-python-model, where installed)
/// accepts the document.
pub fn assert_valid_spdx(out: &Path) {
    let problems = flashwarden::api::validate(&out.join("firmware.spdx.json"));
    assert!(problems.is_empty(), "{problems:?}");
}

/// How a path is named in messages: ~ for the home folder.
pub fn shown(path: &Path) -> String {
    flashwarden::util::shown(path)
}
