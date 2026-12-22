// SPDX-License-Identifier: Apache-2.0
//! `flashwarden check` and `scan --make/--cmake` on the demo projects in
//! examples/. Ported from the Python release's tests.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use serde_json::Value;

const QUICK: [&str; 4] = ["--skip", "cppcheck", "--skip", "clang-tidy"];

fn copy_tree(from: &Path, to: &Path, leave_out: &[&str]) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if leave_out.contains(&name.as_str()) {
            continue;
        }
        let target = to.join(&name);
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target, leave_out);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// A copy of examples/cubeide-f3-demo.
fn cubeide_demo(t: &T) -> PathBuf {
    let project = t.p("f3-demo");
    copy_tree(&repo_root().join("examples/cubeide-f3-demo"), &project, &[]);
    project
}

/// A copy of examples/make-cmake-f3-demo, without build output.
fn make_demo(t: &T) -> PathBuf {
    let project = t.p("f3-demo");
    copy_tree(&repo_root().join("examples/make-cmake-f3-demo"), &project, &["build", "cmake-build", "compile_commands.json"]);
    project
}

/// Run `check` and return (exit code, report.json).
fn check(t: &T, kind: &str, project: &Path, out: &Path, extra: &[&str]) -> (i32, Value) {
    let mut args = vec!["check".to_string(), format!("--{kind}"), project.display().to_string(), "-o".into(), out.display().to_string(), "-q".into()];
    args.extend(extra.iter().map(|a| a.to_string()));
    let (code, _, err) = t.run(&args);
    let report = json(out.join("report.json"));
    assert_eq!(report["exit_code"], code, "{err}");
    (code, report)
}

fn step<'a>(report: &'a Value, name: &str) -> &'a Value {
    report["steps"].as_array().unwrap().iter().find(|s| s["name"] == name).unwrap()
}

fn git(cwd: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git").args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"]).args(args).current_dir(cwd).output().unwrap();
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

// --- CubeIDE

#[test]
fn demo_passes_and_leaves_the_checkout_clean() {
    needs!("arm-none-eabi-gcc", "make");
    let t = T::new();
    let demo = cubeide_demo(&t);
    let mut before = Vec::new();
    let mut stack = vec![demo.join("Release")];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            if e.path().is_dir() {
                stack.push(e.path());
            } else {
                before.push((e.path(), std::fs::read(e.path()).unwrap()));
            }
        }
    }
    let out = t.p("out");
    let (code, report) = check(&t, "cubeide", &demo, &out, &[]);
    assert_eq!(code, 0, "{}", report["failures"]);
    for (path, data) in before {
        assert_eq!(std::fs::read(&path).unwrap(), data, "{}", path.display());
    }
    assert_eq!(step(&report, "build")["status"], "passed");
    assert_eq!(step(&report, "sbom")["status"], "passed");
    assert_eq!(report["format"], "flashwarden-check/1");
    assert_eq!(report["passed"], true);
    assert_eq!(json(out.join("findings.sarif"))["version"], "2.1.0");
    let scan = json(out.join("sbom/scan.json"));
    assert!(scan["components"].as_array().unwrap().iter().any(|c| c["name"] == "ringbuf"));
    if have("cppcheck") {
        let cppcheck = step(&report, "cppcheck");
        assert_eq!(cppcheck["status"], "passed");
        assert!(s(&cppcheck["detail"]).starts_with("2 file(s)")); // ringbuf is not checked
    }
}

#[test]
fn new_error_fails_and_a_baseline_accepts_it() {
    needs!("arm-none-eabi-gcc", "make", "cppcheck");
    let t = T::new();
    let demo = cubeide_demo(&t);
    let led = demo.join("Core/Src/led.c");
    let text = read(&led);
    write(&led, &format!("{text}\nint led_bad(int i)\n{{\n    int a[4];\n    a[4] = i;\n    return a[0];\n}}\n"));
    let (code, first) = check(&t, "cubeide", &demo, &t.p("a"), &[]);
    assert_eq!(code, 4);
    assert!(first["failures"].as_array().unwrap().iter().any(|f| s(f).starts_with("cppcheck:")));
    let baseline = demo.join("flashwarden-baseline.json").display().to_string();
    assert_eq!(check(&t, "cubeide", &demo, &t.p("b"), &["--write-baseline", &baseline]).0, 0);
    let (code, again) = check(&t, "cubeide", &demo, &t.p("c"), &["--baseline", &baseline]);
    assert_eq!(code, 0);
    assert!(step(&again, "cppcheck")["known"].as_u64().unwrap() >= 1);
}

#[test]
fn policy_limits_fail_the_check() {
    needs!("arm-none-eabi-gcc", "make");
    let t = T::new();
    let demo = cubeide_demo(&t);
    write(demo.join("flashwarden-check.yaml"), "fail_on:\n  stack_bytes: 8\n  denied_licence: true\nlicences:\n  deny: [MIT]\n");
    let (code, report) = check(&t, "cubeide", &demo, &t.p("out"), &QUICK);
    assert_eq!(code, 4);
    let text = report["failures"].as_array().unwrap().iter().map(|f| s(f).to_string()).collect::<Vec<_>>().join("\n");
    assert!(text.contains("stack") && text.contains("MIT"), "{text}");
}

#[test]
fn command_line_exit_codes() {
    needs!("arm-none-eabi-gcc", "make");
    let t = T::new();
    let demo = cubeide_demo(&t);
    let mut args = vec!["check".to_string(), "--cubeide".into(), demo.display().to_string(), "-o".into(), t.p("out").display().to_string(), "-q".into()];
    args.extend(QUICK.iter().map(|a| a.to_string()));
    let (code, out, _) = t.run(&args);
    assert_eq!(code, 0);
    assert!(out.contains("Firmware check passed"));
    assert_eq!(t.code(&["check", "--cubeide", &t.tmp.display().to_string(), "-o", &t.p("x").display().to_string()]), 1);
}

#[test]
fn sha256_git_commit_goes_into_the_sbom_in_full() {
    needs!("arm-none-eabi-gcc", "make", "git");
    let t = T::new();
    let demo = cubeide_demo(&t);
    let made = std::process::Command::new("git").args(["init", "-q", "--object-format=sha256"]).current_dir(&demo).output().unwrap();
    if !made.status.success() {
        eprintln!("skipped: this git has no SHA-256 repositories");
        return;
    }
    git(&demo, &["add", "-A"]);
    git(&demo, &["commit", "-qm", "demo"]);
    git(&demo, &["tag", "v1.4.0"]);
    let commit = git(&demo, &["rev-parse", "HEAD"]);
    assert_eq!(commit.len(), 64);
    let options = flashwarden::check::CheckOptions {
        project: demo.clone(),
        output: t.p("out"),
        skip: vec!["cppcheck".into(), "clang-tidy".into()],
        ..Default::default()
    };
    std::env::set_var("XDG_CONFIG_HOME", &t.xdg);
    std::env::set_var("STM32CUBE_REPOSITORY", t.p("no-stm32cube"));
    let result = flashwarden::api::check(&options).unwrap();
    assert_eq!(result["exit_code"], 0);
    let sbom = read(t.p("out/sbom/firmware.spdx.json"));
    assert!(sbom.contains(&format!("git commit: {commit}")));
    let scan = json(t.p("out/sbom/scan.json"));
    let app = scan["components"].as_array().unwrap().iter().find(|c| c["category"] == "first-party").unwrap();
    assert_eq!(app["version"], "v1.4.0");
    assert_eq!(app["commit"], commit.as_str());
}

#[test]
fn api_scan_returns_scan_json() {
    needs!("arm-none-eabi-gcc", "make");
    let t = T::new();
    let demo = cubeide_demo(&t);
    let mut args = vec!["--skip", "spdx"];
    args.extend(QUICK);
    check(&t, "cubeide", &demo, &t.p("built"), &args);
    std::env::set_var("XDG_CONFIG_HOME", &t.xdg);
    std::env::set_var("STM32CUBE_REPOSITORY", t.p("no-stm32cube"));
    let request = serde_json::json!({"cubeide": demo, "output": t.p("scan"), "config": "Release"}).to_string();
    let result: Value = serde_json::from_str(&flashwarden::api::scan_json(&request)).unwrap();
    assert!(result["code"] == 0 || result["code"] == 2, "{result}");
    assert_eq!(result["results"][0]["format"], "flashwarden-scan/1");
    assert!(result["results"][0]["components"].as_array().unwrap().iter().any(|c| c["name"] == "ringbuf" && c["version"] == "1.2.0"));
}

// --- a made-up Make build: no compiler needed

const MAP: &str = "Linker script and memory map\n\n.text           0x08000000      0x200\n .text.main     0x08000000       0x40 {build}/main.o\n .text.put      0x08000040       0x30 {build}/libring.a(ring.o)\n .text.memcpy   0x08000070       0x10 /tc/arm-none-eabi/lib/libc_nano.a(memcpy.o)\n .text.blob     0x08000080       0x20 {root}/vendor/libblob.a(blob.o)\n";

fn made_up_make_project(root: &Path, with_map: bool) -> PathBuf {
    let build = root.join("build");
    write(root.join("Makefile"), "all:\n");
    write(root.join("src/main.c"), "#include \"ring.h\"\nint main(void) { return put(); }\n");
    write(root.join("src/unused.c"), "int unused(void) { return 0; }\n");
    write(root.join("third_party/ring/ring.h"), "int put(void);\n");
    write(root.join("third_party/ring/ring.c"), "/* SPDX-License-Identifier: MIT */\n#include \"ring.h\"\nint put(void) { return 0; }\n");
    write(root.join("flashwarden.yaml"), "supplier: Acme\nvendored:\n  - path: third_party/ring\n    name: ring\n    version: 2.0.0\n    license: MIT\n");
    let units = [
        ("main", "src/main.c", vec!["third_party/ring/ring.h"]),
        ("unused", "src/unused.c", vec![]),
        ("ring", "third_party/ring/ring.c", vec!["third_party/ring/ring.h"]),
    ];
    let mut commands = Vec::new();
    for (obj, source, headers) in &units {
        write(build.join(format!("{obj}.o")), "object");
        write(build.join(format!("{obj}.d")), &format!("build/{obj}.o: {source} {}\n", headers.join(" ")));
        commands.push(serde_json::json!({
            "directory": root, "file": root.join(source),
            "arguments": ["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-DSTM32F303xE", "-c", "-o", format!("build/{obj}.o"), source]
        }));
    }
    write(root.join("compile_commands.json"), &serde_json::to_string(&commands).unwrap());
    if with_map {
        write(build.join("fw.map"), &MAP.replace("{build}", &build.display().to_string()).replace("{root}", &root.display().to_string()));
    }
    let mut elf = b"\x7fELF".to_vec();
    elf.extend([0u8; 60]);
    std::fs::write(build.join("fw.elf"), elf).unwrap();
    root.to_path_buf()
}

fn scan_make(t: &T, root: &Path, out: &Path, extra: &[&str]) -> (i32, String) {
    let mut args = vec!["scan".to_string(), "--make".into(), root.display().to_string(), "-o".into(), out.display().to_string()];
    args.extend(extra.iter().map(|a| a.to_string()));
    let (code, _, err) = t.run(&args);
    (code, err)
}

#[test]
fn make_scan_from_made_up_build_files() {
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = made_up_make_project(&t.p("fw"), true);
    let out = t.p("out");
    assert_eq!(scan_make(&t, &root, &out, &["--no-defaults"]).0, 0);
    let found = linked(&out);
    assert_eq!(found["fw application"], 0x40); // unused.c is not in the image
    assert_eq!(found["ring"], 0x30); // a member of the project's own library
    let rows = evidence(&out);
    assert_eq!(rows["src/unused.c"]["linked"], false);
    assert_eq!(rows["ring.h"]["component"], "ring"); // headers come from the .d files
    let scan = scan_json(&out);
    let blob = scan["components"].as_array().unwrap().iter().find(|c| c["name"] == "libblob.a").unwrap();
    assert_eq!(blob["category"], "prebuilt");
    assert_eq!(blob["linked_bytes"], 0x20);
    assert_eq!(found["newlib libc_nano (nano)"], 0x10);
    let elements = graph(&out);
    let build = elements.iter().find(|e| e["type"] == "build_Build").unwrap();
    assert!(s(&build["build_buildType"]).ends_with("/build/make"));
    let params: std::collections::BTreeMap<&str, &str> = build["build_parameter"].as_array().unwrap().iter().map(|p| (s(&p["key"]), s(&p["value"]))).collect();
    assert_eq!(params["cpu"], "cortex-m4");
    assert_eq!(params["build_system"], "Make");
}

#[test]
fn missing_map_is_incomplete_and_named() {
    let t = T::new();
    let root = made_up_make_project(&t.p("fw"), false);
    let out = t.p("out");
    assert_eq!(scan_make(&t, &root, &out, &["--no-defaults"]).0, 2);
    assert!(scan_json(&out)["incomplete"].as_array().unwrap().iter().any(|x| s(x).contains("linker map not found")));
}

#[test]
fn the_map_naming_the_build_objects_is_chosen() {
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = made_up_make_project(&t.p("fw"), true);
    write(root.join("other/old.map"), "Linker script and memory map\n\n.text 0x0 0x10\n .text.x 0x0 0x10 /elsewhere/x.o\n");
    let out = t.p("out");
    assert_eq!(scan_make(&t, &root, &out, &["--no-defaults"]).0, 0);
    assert_eq!(linked(&out)["fw application"], 0x40);
}

#[test]
fn make_and_cmake_errors() {
    let t = T::new();
    let root = made_up_make_project(&t.p("fw"), true);
    std::fs::remove_file(root.join("compile_commands.json")).unwrap();
    let r = root.display().to_string();
    let (code, err) = scan_make(&t, &root, &t.p("a"), &[]);
    assert_eq!(code, 1);
    assert!(err.contains("bear"), "{err}");
    let (code, _, err) = t.run(&["scan", "--cmake", &r, "-o", &t.p("b").display().to_string()]);
    assert_eq!(code, 1);
    assert!(err.contains("CMakeCache.txt"), "{err}");
    let (code, _, err) = t.run(&["scan", "--zephyr", &r, "--map", "x.map", "-o", &t.p("c").display().to_string()]);
    assert_eq!(code, 1);
    assert!(err.contains("only with --make or --cmake"), "{err}");
    let (code, _, err) = t.run(&["check", "--cubeide", &r, "--target", "all", "-o", &t.p("d").display().to_string()]);
    assert_eq!(code, 1);
    assert!(err.contains("only with --make or --cmake"), "{err}");
}

#[test]
fn compile_commands_from_another_place() {
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = made_up_make_project(&t.p("fw"), true);
    let moved = t.p("elsewhere/cc.json");
    std::fs::create_dir_all(moved.parent().unwrap()).unwrap();
    std::fs::rename(root.join("compile_commands.json"), &moved).unwrap();
    let (m, map, elf) = (moved.display().to_string(), root.join("build/fw.map").display().to_string(), root.join("build/fw.elf").display().to_string());
    assert_eq!(scan_make(&t, &root, &t.p("out"), &["--compile-commands", &m, "--map", &map, "--elf", &elf, "--no-defaults"]).0, 0);
    let options = flashwarden::commands::ScanOptions {
        make: Some(root.clone()),
        compile_commands: Some(moved.clone()),
        output: Some(t.p("api")),
        no_defaults: true,
        ..Default::default()
    };
    assert_eq!(flashwarden::api::scan(&options).unwrap()["code"], 0);
}

// --- real builds of the Make and CMake demo

#[test]
fn check_make_demo_builds_scans_and_checks() {
    needs!("arm-none-eabi-gcc", "make");
    let t = T::new();
    let demo = make_demo(&t);
    let out = t.p("out");
    let (code, report) = check(&t, "make", &demo, &out, &QUICK);
    assert_eq!(code, 0, "{}", report["failures"]);
    assert_eq!(step(&report, "build")["status"], "passed");
    assert_eq!(step(&report, "sbom")["status"], "passed");
    let sbom = out.join("sbom");
    let found = linked(&sbom);
    assert!(found["f3-demo application"].as_u64().unwrap() > 0 && found["ringbuf"].as_u64().unwrap() > 0); // ringbuf from libringbuf.a
    assert_eq!(scan_json(&sbom)["incomplete"], serde_json::json!([]));
    assert!(report["stack"].as_array().unwrap().iter().any(|r| r["function"] == "main"));
    let commands = json(out.join("compile_commands.json"));
    let names: Vec<String> =
        commands.as_array().unwrap().iter().map(|c| Path::new(s(&c["file"])).file_name().unwrap().to_string_lossy().into_owned()).collect();
    for name in ["main.c", "led.c", "ringbuf.c"] {
        assert!(names.contains(&name.to_string()), "{name}");
    }
    // The compile commands the check wrote are what `scan --make` takes.
    let scanned = t.p("scan");
    let cc = out.join("compile_commands.json").display().to_string();
    assert_eq!(scan_make(&t, &demo, &scanned, &["--compile-commands", &cc]).0, 0);
    assert_eq!(packages(&scanned)["ringbuf"]["software_packageVersion"], "1.2.0");
}

#[test]
fn check_make_reports_compiler_warnings_in_your_files() {
    needs!("arm-none-eabi-gcc", "make");
    let t = T::new();
    let demo = make_demo(&t);
    let led = demo.join("Core/Src/led.c");
    let text = read(&led);
    write(&led, &format!("{text}\nint led_unused(void)\n{{\n    int x;\n    return 0;\n}}\n"));
    write(demo.join("flashwarden-check.yaml"), "fail_on:\n  compiler_warnings: 0\n");
    let (code, report) = check(&t, "make", &demo, &t.p("out"), &QUICK);
    assert_eq!(code, 4);
    let warning = report["findings"].as_array().unwrap().iter().find(|f| f["tool"] == "gcc").unwrap();
    assert_eq!(warning["file"], led.canonicalize().unwrap().display().to_string());
}

#[test]
fn check_cmake_configures_builds_and_checks() {
    needs!("arm-none-eabi-gcc", "cmake");
    let t = T::new();
    let demo = make_demo(&t);
    let build = demo.join("cmake-build");
    let out = t.p("out");
    let (code, report) = check(&t, "cmake", &build, &out, &["--source", &demo.display().to_string(), QUICK[0], QUICK[1], QUICK[2], QUICK[3]]);
    assert_eq!(code, 0, "{}", report["failures"]);
    assert_eq!(step(&report, "configure")["status"], "passed");
    assert_eq!(step(&report, "build")["status"], "passed");
    assert_eq!(report["project"], demo.canonicalize().unwrap().display().to_string()); // the source folder
    let found = linked(&out.join("sbom"));
    assert!(found["f3-demo application"].as_u64().unwrap() > 0 && found["ringbuf"].as_u64().unwrap() > 0);
    // A configured folder needs no --source, and --no-build scans what is there.
    assert_eq!(check(&t, "cmake", &build, &t.p("again"), &["--no-build", QUICK[0], QUICK[1], QUICK[2], QUICK[3]]).0, 0);
}

#[test]
fn scan_cmake_ninja_build_reads_headers_from_ninja_deps() {
    needs!("arm-none-eabi-gcc", "cmake", "ninja");
    let t = T::new();
    let demo = make_demo(&t);
    let build = t.p("ninja-build");
    sh(
        &demo,
        "cmake",
        &[
            "-G",
            "Ninja",
            "-S",
            &demo.display().to_string(),
            "-B",
            &build.display().to_string(),
            &format!("-DCMAKE_TOOLCHAIN_FILE={}", demo.join("cmake/gcc-arm-none-eabi.cmake").display()),
        ],
    );
    sh(&demo, "cmake", &["--build", &build.display().to_string()]);
    let out = t.p("out");
    assert_eq!(t.code(&["scan", "--cmake", &build.display().to_string(), "-o", &out.display().to_string()]), 0);
    let rows = evidence(&out);
    assert!(rows.contains_key("Core/Inc/main.h") && rows.contains_key("ringbuf.h"));
    let elements = graph(&out);
    let params: std::collections::BTreeMap<String, String> = elements
        .iter()
        .filter(|e| e["type"] == "build_Build")
        .flat_map(|e| e["build_parameter"].as_array().unwrap().iter().map(|p| (s(&p["key"]).to_string(), s(&p["value"]).to_string())))
        .collect();
    assert_eq!(params["generator"], "Ninja");
    assert_eq!(params["ProjectManager.FirmwarePackage"], "STM32Cube FW_F3 V1.12.0");
}

#[test]
fn unconfigured_cmake_folder_without_source_is_an_error() {
    let t = T::new();
    let (code, _, err) = t.run(&["check", "--cmake", &t.p("nothing").display().to_string(), "-o", &t.p("o").display().to_string()]);
    assert_eq!(code, 1);
    assert!(err.contains("--source"), "{err}");
}

// --- the library and fingerprints commands

#[test]
fn library_command_records_a_folder_and_adds_another_copy() {
    let t = T::new();
    let folder = t.p("proj/third_party/c_lib");
    write(folder.join("ctr_lib/ramp/ramp.c"), "int ramp(void) { return 1; }\n");
    write(folder.join("ctr_lib/ramp/ramp.h"), "int ramp(void);\n");
    write(folder.join("README.md"), "not code\n");
    write(folder.join(".git/HEAD"), "ref\n");
    let f = folder.display().to_string();
    assert_eq!(
        t.code(&[
            "library",
            "c_lib",
            "--folder",
            &f,
            "--source",
            "https://git.example.org/c_lib",
            "--copied-on",
            "2021-03",
            "--license",
            "LicenseRef-Proprietary"
        ]),
        0
    );
    let target = t.config().join("libraries/c_lib.yaml");
    let load = || flashwarden::libraries::load(std::slice::from_ref(&target)).unwrap().remove(0);
    let recorded = load();
    assert_eq!(recorded.folders, ["c_lib"]);
    let mut files: Vec<&String> = recorded.files.keys().collect();
    files.sort();
    assert_eq!(files, ["ctr_lib/ramp/ramp.c", "ctr_lib/ramp/ramp.h"]);
    assert_eq!(recorded.source.as_deref(), Some("https://git.example.org/c_lib"));
    // Another project's copy, edited: its hash is added, the details kept.
    write(folder.join("ctr_lib/ramp/ramp.c"), "int ramp(void) { return 2; }\n");
    assert_eq!(t.code(&["library", "c_lib", "--folder", &f]), 0);
    let recorded = load();
    assert_eq!(recorded.files["ctr_lib/ramp/ramp.c"].len(), 2);
    assert_eq!(recorded.license.as_deref(), Some("LicenseRef-Proprietary"));
    assert_eq!(recorded.copied_on.as_deref(), Some("2021-03"));
    assert_eq!(t.code(&["library", "c_lib", "--folder", &f, "--replace"]), 0);
    assert_eq!(load().files["ctr_lib/ramp/ramp.c"].len(), 1);
    let (code, _, err) = t.run(&["library", "ntc_lib", "--folder", &f, "-o", &target.display().to_string()]);
    assert_eq!(code, 1);
    assert!(err.contains("describes c_lib"), "{err}");
    assert_eq!(t.code(&["library", "x", "--folder", &f, "--copied-on", "March"]), 1);
}

#[test]
fn library_command_records_from_evidence_json() {
    let t = T::new();
    let h = |c: char| c.to_string().repeat(64);
    let rows = serde_json::json!([
        {"component": "c_lib", "file": "ctr_lib/ramp/ramp.c", "sha256": h('a')},
        {"component": "c_lib", "file": "external/x/y.h", "sha256": h('b')},
        {"component": "ntc_lib", "file": "ntc_lib.c", "sha256": h('c')}]);
    let evidence = write(t.p("evidence.json"), &rows.to_string()).display().to_string();
    assert_eq!(t.code(&["library", "c_lib", "--evidence", &evidence]), 0);
    let recorded = flashwarden::libraries::load(&[t.config().join("libraries/c_lib.yaml")]).unwrap().remove(0);
    assert_eq!(recorded.files.len(), 1);
    assert_eq!(recorded.files["ctr_lib/ramp/ramp.c"], [h('a')]);
    assert_eq!(recorded.folders, ["c_lib"]);
    assert_eq!(t.code(&["library", "ctl", "--evidence", &evidence]), 1);
}

#[test]
fn library_command_writes_where_settings_are_read() {
    let t = T::new();
    let folder = write(t.p("proj/c_lib/ramp.c"), "int ramp(void) { return 1; }\n").parent().unwrap().display().to_string();
    let old = t.xdg.join("mcusbom");
    std::fs::create_dir_all(old.join("libraries")).unwrap();
    let (code, _, err) = t.run(&["library", "c_lib", "--folder", &folder]);
    assert_eq!(code, 0);
    assert!(old.join("libraries/c_lib.yaml").is_file());
    assert!(err.contains("the folder's old name (MCUSBOM)"), "{err}");
    assert!(!t.config().exists());
    std::fs::create_dir_all(t.config()).unwrap();
    let (code, _, err) = t.run(&["library", "c_lib", "--folder", &folder]);
    assert_eq!(code, 0);
    assert!(t.config().join("libraries/c_lib.yaml").is_file());
    assert!(!err.contains("old name"), "{err}");
}

#[test]
fn validate_command() {
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = made_up_make_project(&t.p("fw"), true);
    let out = t.p("out");
    assert_eq!(scan_make(&t, &root, &out, &["--no-defaults"]).0, 0);
    let good = out.join("firmware.spdx.json").display().to_string();
    let (code, text, _) = t.run(&["validate", &good]);
    assert_eq!(code, 0, "{text}");
    let bad = write(t.p("bad.json"), "{\"@context\": \"https://spdx.org/rdf/3.0.1/spdx-context.jsonld\", \"@graph\": [{\"type\": \"Nonsense\"}]}")
        .display()
        .to_string();
    assert_eq!(t.code(&["validate", &bad]), 1);
}

#[test]
fn version_and_usage() {
    let t = T::new();
    let (code, out, _) = t.run(&["--version"]);
    assert_eq!(code, 0);
    assert_eq!(out.trim(), flashwarden::VERSION);
    let none: [&str; 0] = [];
    assert_eq!(t.code(&none), 2);
}

// --- 0.5.2: check passes --repo and --supplier-sbom on to its SBOM scan

#[test]
fn check_takes_repo_and_supplier_sbom_for_its_sbom() {
    needs!("arm-none-eabi-gcc", "make", "git");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: --repo and --supplier-sbom for check
    let demo = cubeide_demo(&t);
    // ringbuf's upstream: a repository holding the same two files
    let upstream = t.p("ringbuf-upstream");
    for name in ["ringbuf.c", "ringbuf.h"] {
        write(upstream.join(name), &read(demo.join("third_party/ringbuf").join(name)));
    }
    git(&upstream, &["init", "-q"]);
    git(&upstream, &["add", "."]);
    git(&upstream, &["commit", "-q", "-m", "ringbuf"]);
    git(&upstream, &["tag", "v1.2.0"]);
    let sbom = write(
        t.p("st.json"),
        &serde_json::json!({"bomFormat": "CycloneDX", "specVersion": "1.5",
            "metadata": {"component": {"name": "STM32CubeF3", "version": "1.12.0"}, "supplier": {"name": "STMicroelectronics NV"}},
            "components": [{"name": "STM32F3xx_HAL_Driver", "version": "1.5.9"}]})
        .to_string(),
    );
    let mut args = vec!["--repo".to_string(), format!("ringbuf={}", upstream.display()), "--supplier-sbom".into(), sbom.display().to_string()];
    args.extend(QUICK.iter().map(|a| a.to_string()));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (code, report) = check(&t, "cubeide", &demo, &t.p("out"), &args);
    assert_eq!(code, 0, "{report}");
    let scan = json(t.p("out/sbom/scan.json"));
    // two files are too few for a confident match, but they were compared
    let sbom_text = read(t.p("out/sbom/firmware.spdx.json"));
    assert!(sbom_text.contains("compared with upstream history: 2 of 2"), "{sbom_text}");
    assert!(!scan["warnings"].as_array().unwrap().iter().any(|w| s(w).starts_with("--repo ringbuf")));
    assert_eq!(scan["supplier_sboms"][0]["package"], "STM32CubeF3 1.12.0");
    assert_eq!(scan["supplier_sboms"][0]["from"], "--supplier-sbom");
}
