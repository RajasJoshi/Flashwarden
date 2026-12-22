// SPDX-License-Identifier: Apache-2.0
//! `flashwarden scan` on small made-up CubeIDE and Zephyr projects, built with
//! arm-none-eabi-gcc. Ported from the Python release's tests.

mod common;

use common::*;
use serde_json::{json, Value};

fn scan(t: &T, root: &std::path::Path, out: &std::path::Path, extra: &[&str]) -> i32 {
    let mut args = vec!["scan".to_string(), "--cubeide".into(), root.display().to_string(), "-o".into(), out.display().to_string()];
    args.extend(extra.iter().map(|a| a.to_string()));
    t.code(&args)
}

#[test]
fn scan_end_to_end() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let project = project(&t);
    let out = t.p("out");
    assert_eq!(scan(&t, &project, &out, &["--include-files"]), 0);
    let found = packages(&out);
    assert_eq!(found["FreeRTOS-Kernel"]["software_packageVersion"], "10.3.1");
    assert!(s(&found["FreeRTOS-Kernel"]["externalIdentifier"][0]["identifier"]).starts_with("cpe:2.3:a:amazon:freertos:10.3.1:"));
    let files: Vec<String> = graph(&out).iter().filter(|e| e["type"] == "software_File").map(|e| s(&e["name"]).to_string()).collect();
    for name in ["Core/Src/main.c", "tasks.c", "include/task.h", "demo.elf"] {
        assert!(files.contains(&name.to_string()), "{name}");
    }
    assert!(!read(out.join("firmware.spdx.json")).contains(&t.tmp.display().to_string())); // no local paths
    assert_valid_spdx(&out);
}

#[test]
fn settings_names_overrides_and_shared_form() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let project = project(&t);
    write(
        project.join("flashwarden.yaml"),
        "supplier: Acme\nproduct: sensor-fw\ncomponents:\n  - name: sensor-app\n    paths: [Core/]\noverrides:\n  - component: FreeRTOS-Kernel\n    version: 10.4.3\n",
    );
    let out = t.p("out");
    assert_eq!(scan(&t, &project, &out, &[]), 0);
    let found = packages(&out);
    for name in ["sensor-fw", "sensor-app", "FreeRTOS-Kernel"] {
        assert!(found.contains_key(name), "{name}");
    }
    assert!(s(&found["FreeRTOS-Kernel"]["externalIdentifier"][0]["identifier"]).contains(":10.4.3:"));
    assert!(!read(out.join("firmware.spdx.json")).contains("main.c"));
}

#[test]
fn missing_evidence_never_looks_complete() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let project = project(&t);
    std::fs::remove_file(project.join("Release/Core/Src/main.d")).unwrap();
    std::fs::remove_file(project.join("Release/demo.map")).unwrap();
    assert_eq!(scan(&t, &project, &t.p("out"), &[]), 2);
}

#[test]
fn unbuilt_project_is_an_error() {
    let t = T::new();
    write(t.p(".cproject"), CPROJECT);
    let error = flashwarden::cubeide::read_build(&t.tmp, Some("Release"), None, &[]).unwrap_err();
    assert!(error.to_string().contains("build the project first"), "{error}");
}

#[test]
fn default_is_packages_only_with_the_fields_a_reader_needs() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let project = project(&t);
    write(project.join("flashwarden.yaml"), "supplier: Acme\ncontact: sbom@acme.example\nimages: [signed.bin]\n");
    write(project.join("signed.bin"), "signed image");
    let out = t.p("out");
    assert_eq!(scan(&t, &project, &out, &[]), 0);
    let text = read(out.join("firmware.spdx.json"));
    assert!(!text.contains("main.c") && !text.contains("tasks.c"));
    assert!(read(out.join("evidence.json")).contains("main.c"));
    let depends = relations(&out, "dependsOn");
    assert_eq!(depends.len(), 1);
    assert!(has(&depends, "demo application", "FreeRTOS-Kernel"));
    let elements = graph(&out);
    let signed = elements.iter().find(|e| e["name"] == "signed.bin").unwrap();
    let algorithms: Vec<&str> = signed["verifiedUsing"].as_array().unwrap().iter().map(|h| s(&h["algorithm"])).collect();
    assert_eq!(algorithms, ["sha256", "sha512"]);
    assert!(elements
        .iter()
        .any(|e| e.get("externalIdentifier").and_then(Value::as_array).is_some_and(|ids| ids.iter().any(|i| i["identifier"] == "sbom@acme.example"))));
}

#[test]
fn missing_shipped_image_is_incomplete() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let project = project(&t);
    let absent = t.p("absent.bin").display().to_string();
    assert_eq!(scan(&t, &project, &t.p("out"), &["--image", &absent]), 2);
}

const TOOLCHAIN: &str = "set(CMAKE_SYSTEM_NAME Generic)\nset(CMAKE_C_COMPILER arm-none-eabi-gcc)\nset(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)\n";

const STAND_IN: &str = r#"cmake_minimum_required(VERSION 3.20)
project(app C)
set(CMAKE_C_FLAGS "-mcpu=cortex-m4 -mthumb -ffunction-sections")
include_directories(${ZEPHYR_BASE}/include ${CMAKE_CURRENT_SOURCE_DIR}/../modules/hal/vendor)
add_library(zephyr STATIC ${ZEPHYR_BASE}/lib/printk.c ../modules/hal/vendor/driver.c)
set_target_properties(zephyr PROPERTIES ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/zephyr)
add_executable(zephyr_final src/main.c)
target_link_libraries(zephyr_final zephyr)
set_target_properties(zephyr_final PROPERTIES OUTPUT_NAME zephyr SUFFIX .elf
                      RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/zephyr)
target_link_options(zephyr_final PRIVATE -nostdlib -Wl,-e,main -Wl,--gc-sections
                    -Wl,-Map=${CMAKE_BINARY_DIR}/zephyr/zephyr.map)
"#;

/// A stand-in with Zephyr's file layout. It is not Zephyr.
#[test]
fn zephyr_layout_from_a_real_cmake_ninja_build() {
    needs!("arm-none-eabi-gcc", "cmake", "ninja");
    let t = T::new();
    let top = t.p("ws");
    let base = top.join("zephyr");
    write(base.join("VERSION"), "VERSION_MAJOR = 4\nVERSION_MINOR = 5\nPATCHLEVEL = 0\nEXTRAVERSION =\n");
    write(base.join("include/zephyr/kernel.h"), "int printk(void);\n");
    write(base.join("lib/printk.c"), "#include <zephyr/kernel.h>\nint printk(void) { return 0; }\n");
    let vendor = top.join("modules/hal/vendor");
    write(vendor.join("driver.h"), "int drive(void);\n");
    write(vendor.join("driver.c"), "#include \"driver.h\"\nint drive(void) { return 0; }\n");
    write(vendor.join("zephyr/module.yml"), "security:\n  external-references:\n    - pkg:github/acme/vendor@v2.1.0\n");
    write(top.join("app/src/main.c"), "#include <zephyr/kernel.h>\n#include \"driver.h\"\nint main(void) { return printk() + drive(); }\n");
    write(top.join("app/CMakeLists.txt"), STAND_IN);
    write(top.join("toolchain.cmake"), TOOLCHAIN);
    let build = top.join("build");
    sh(
        &top,
        "cmake",
        &[
            "-G",
            "Ninja",
            "-S",
            &top.join("app").display().to_string(),
            "-B",
            &build.display().to_string(),
            &format!("-DCMAKE_TOOLCHAIN_FILE={}", top.join("toolchain.cmake").display()),
            &format!("-DZEPHYR_BASE:PATH={}", base.display()),
            "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
        ],
    );
    sh(&top, "cmake", &["--build", &build.display().to_string()]);
    write(build.join("zephyr_modules.txt"), &format!("\"vendor\":\"{}\":\"\"\n", vendor.display()));
    let out = t.p("out");
    assert_eq!(t.code(&["scan".as_ref(), "--zephyr".as_ref(), build.as_os_str(), "-o".as_ref(), out.as_os_str()]), 0);
    let found = packages(&out);
    assert_eq!(found["Zephyr"]["software_packageVersion"], "4.5.0");
    assert_eq!(found["vendor"]["software_packageVersion"], "2.1.0");
    let depends = relations(&out, "dependsOn");
    assert!(has(&depends, "app code", "Zephyr") && has(&depends, "app code", "vendor"));
    let rows = evidence(&out);
    assert_eq!(rows["lib/printk.c"]["linked"], true);
    assert!(rows.contains_key("include/zephyr/kernel.h"));
}

// --- 0.3.0: opaque components, evidence levels and --strict, build ID and
// variant, explicit vendored roots.

#[test]
fn gnu_build_id_is_read_from_the_elf() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let project = project(&t);
    let build = project.join("Release");
    let list = read(build.join("objects.list"));
    let objects: Vec<&str> = list.split_whitespace().map(|x| x.trim_matches('"')).collect();
    let mut args = vec!["-mcpu=cortex-m4", "-mthumb", "-nostdlib", "-Wl,-e,_start", "-Wl,--build-id=0xdeadbeef01", "-o", "id.elf"];
    args.extend(objects);
    sh(&build, "arm-none-eabi-gcc", &args);
    assert_eq!(flashwarden::gnu::elf_build_id(&build.join("id.elf")).as_deref(), Some("deadbeef01"));
    assert_eq!(flashwarden::gnu::elf_build_id(&write(build.join("not.elf"), "text")), None);
}

#[test]
fn strict_fails_on_unknown_versions_and_passes_once_declared() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let project = project(&t);
    let out = t.p("out");
    assert_eq!(scan(&t, &project, &out, &[]), 0);
    assert_eq!(scan(&t, &project, &out, &["--strict"]), 3);
    let text = summary(&out);
    assert!(text.contains("## Strict check failed") && text.contains("demo application: version unknown"));
    write(project.join("flashwarden.yaml"), "supplier: Acme\nversion: '1.2.0'\n");
    assert_eq!(scan(&t, &project, &out, &["--strict"]), 0);
    assert!(notes(&out, "FreeRTOS-Kernel").contains(&"evidence level: observed; name from: files; version from: files".to_string()));
    assert!(notes(&out, "demo application").iter().any(|n| n.starts_with("evidence level: declared")));
    let levels: std::collections::BTreeSet<String> = evidence(&out).values().map(|r| s(&r["evidence"]).to_string()).collect();
    assert_eq!(levels, ["declared", "observed"].iter().map(|x| x.to_string()).collect());
    assert_valid_spdx(&out);
}

#[test]
fn strict_fails_on_missing_evidence() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let project = project(&t);
    write(project.join("flashwarden.yaml"), "version: '1.2.0'\n");
    std::fs::remove_file(project.join("Release/demo.map")).unwrap();
    assert_eq!(scan(&t, &project, &t.p("out"), &[]), 2);
    assert_eq!(scan(&t, &project, &t.p("out"), &["--strict"]), 3);
}

#[test]
fn opaque_component_flashed_separately() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let project = project(&t);
    let blob = write(project.join("blobs/ble.bin"), "radio stack");
    let digest = sha256(&blob);
    write(
        project.join("flashwarden.yaml"),
        &format!(
            "supplier: Acme\nversion: '1.2.0'\nopaque:\n  - name: BLE stack\n    version: '1.17.0'\n    supplier: STMicroelectronics\n    sha256: '{digest}'\n    file: blobs/ble.bin\n    source: https://example.com/stm32cubewb\n    license: LicenseRef-ST-SLA0044\n    support_end: 2028-12-31\n    shipped: separately\n  - name: Bootloader\n    version: '2.0.1'\n    sha256: {SHA}\n    source: built by the boot team, release 2.0.1\n    shipped: separately\n"
        ),
    );
    let out = t.p("out");
    assert_eq!(scan(&t, &project, &out, &["--strict"]), 0);
    let found = packages(&out);
    let ble = &found["BLE stack"];
    assert_eq!(ble["software_packageVersion"], "1.17.0");
    assert_eq!(ble["verifiedUsing"][0]["hashValue"], digest.as_str());
    assert_eq!(ble["software_downloadLocation"], "https://example.com/stm32cubewb");
    assert_eq!(ble["validUntilTime"], "2028-12-31T23:59:59Z");
    assert_eq!(ble["software_primaryPurpose"], "firmware");
    let boot = &found["Bootloader"];
    assert_eq!(boot["software_sourceInfo"], "built by the boot team, release 2.0.1");
    assert_eq!(boot["verifiedUsing"][0]["hashValue"], SHA);
    let prerequisites = relations(&out, "hasPrerequisite");
    assert_eq!(prerequisites.len(), 2);
    assert!(has(&prerequisites, "demo", "BLE stack") && has(&prerequisites, "demo", "Bootloader"));
    assert!(!has(&relations(&out, "contains"), "demo", "BLE stack"));
    assert!(has(&licences(&out, "hasDeclaredLicense"), "BLE stack", "LicenseRef-ST-SLA0044"));
    let ble_notes = notes(&out, "BLE stack");
    assert!(ble_notes.contains(&"SHA-256 in flashwarden.yaml matches the file".to_string()));
    assert!(ble_notes.iter().any(|n| n.contains("end of support: 2028-12-31")));
    assert!(!read(out.join("firmware.spdx.json")).contains(&project.display().to_string()));
    assert_valid_spdx(&out);
}

#[test]
fn opaque_hash_mismatch_is_missing_evidence() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let project = project(&t);
    write(project.join("blobs/ble.bin"), "radio stack");
    write(
        project.join("flashwarden.yaml"),
        &format!(
            "version: '1.2.0'\nopaque:\n  - name: BLE stack\n    version: '1.17.0'\n    sha256: {SHA}\n    file: blobs/ble.bin\n    shipped: separately\n"
        ),
    );
    let out = t.p("out");
    assert_eq!(scan(&t, &project, &out, &[]), 2);
    assert!(summary(&out).contains("does not match the SHA-256"));
}

#[test]
fn opaque_declaration_describes_a_prebuilt_library_the_linker_used() {
    needs!("arm-none-eabi-gcc", "arm-none-eabi-ar");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = make_project(
        &t.p("demo"),
        "#include \"task.h\"\nint helper(void);\nint vend(void);\nint main(void) { return helper() + vend(); }\nvoid _start(void) { main(); }\n",
    );
    let build = root.join("Release");
    write(t.p("vend.c"), "int vend(void) { return 3; }\n");
    std::fs::create_dir_all(&build).unwrap();
    sh(&t.tmp, "arm-none-eabi-gcc", &["-mcpu=cortex-m4", "-mthumb", "-c", "vend.c", "-o", "vend.o"]);
    sh(&t.tmp, "arm-none-eabi-ar", &["rcs", &build.join("libvendor.a").display().to_string(), "vend.o"]);
    compile_project(&root, &["Core/Src/main.c", "Middlewares/FreeRTOS/Source/tasks.c"], &["libvendor.a"]);
    let out = t.p("out");
    write(root.join("flashwarden.yaml"), "version: '1.2.0'\n");
    assert_eq!(scan(&t, &root, &out, &["--strict"]), 3);
    assert!(packages(&out).contains_key("libvendor.a"));
    write(
        root.join("flashwarden.yaml"),
        "version: '1.2.0'\nopaque:\n  - name: Vendor DSP library\n    version: '4.1'\n    supplier: Vendor Inc\n    file: Release/libvendor.a\n    shipped: in-image\n",
    );
    assert_eq!(scan(&t, &root, &out, &["--strict"]), 0);
    let found = packages(&out);
    assert!(!found.contains_key("libvendor.a"));
    assert_eq!(found["Vendor DSP library"]["verifiedUsing"][0]["hashValue"], sha256(&build.join("libvendor.a")).as_str());
    assert!(has(&relations(&out, "hasStaticLink"), "demo", "Vendor DSP library"));
    assert_valid_spdx(&out);
}

#[test]
fn build_id_and_variant() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let project = project(&t);
    let out = t.p("out");
    write(project.join("flashwarden.yaml"), "variant: eu-868\n");
    assert_eq!(scan(&t, &project, &out, &[]), 0);
    let elements = graph(&out);
    let build = elements.iter().find(|e| e["type"] == "build_Build").unwrap();
    let elf = project.join("Release/demo.elf");
    let default = s(&build["build_buildId"]).to_string();
    let gnu_id = flashwarden::gnu::elf_build_id(&elf).unwrap_or_default();
    assert!(default == format!("sha256:{}", sha256(&elf)) || default == format!("gnu-build-id:{gnu_id}"), "{default}");
    let variant = json!({"key": "variant", "value": "eu-868", "type": "DictionaryEntry"});
    assert!(build["build_parameter"].as_array().unwrap().contains(&variant));
    assert_eq!(elements.iter().find(|e| e["type"] == "SpdxDocument").unwrap()["name"], "SBOM for demo (eu-868)");
    assert_eq!(scan(&t, &project, &out, &["--variant", "us-915", "--build-id", "ci-1234"]), 0);
    let elements = graph(&out);
    let build = elements.iter().find(|e| e["type"] == "build_Build").unwrap();
    assert_eq!(build["build_buildId"], "ci-1234");
    let variant = json!({"key": "variant", "value": "us-915", "type": "DictionaryEntry"});
    assert!(build["build_parameter"].as_array().unwrap().contains(&variant));
    // The build ID is tied to the image it made, and the image carries its hash.
    assert!(relations(&out, "hasOutput").contains(&(None, Some("demo.elf".to_string())))); // from the build element
    let elf_hash = &elements.iter().find(|e| e["name"] == "demo.elf").unwrap()["verifiedUsing"][0];
    assert_eq!(elf_hash["hashValue"], sha256(&elf).as_str());
    assert!(notes(&out, "demo").iter().any(|n| n.contains("build ID: ci-1234") && n.contains(&sha256(&elf))));
    let text = summary(&out);
    assert!(text.contains("Build ID: ci-1234") && text.contains("Variant: us-915"));
    assert_valid_spdx(&out);
}

#[test]
fn vendored_root_in_settings_names_a_third_party_tree() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let root = make_project(
        &t.p("demo"),
        "#include \"task.h\"\n#include \"acme.h\"\nint helper(void);\nint main(void) { return helper() + acme(); }\nvoid _start(void) { main(); }\n",
    );
    write(root.join("Middlewares/Third_Party/acme/acme.h"), "int acme(void);\n");
    write(root.join("Middlewares/Third_Party/acme/acme.c"), "#include \"acme.h\"\nint acme(void) { return 2; }\n");
    compile_project(&root, &["Core/Src/main.c", "Middlewares/FreeRTOS/Source/tasks.c", "Middlewares/Third_Party/acme/acme.c"], &[]);
    let out = t.p("out");
    write(root.join("flashwarden.yaml"), "version: '1.2.0'\n");
    assert_eq!(scan(&t, &root, &out, &["--strict"]), 3);
    assert!(summary(&out).contains("acme: named only from its folder"));
    write(
        root.join("flashwarden.yaml"),
        "version: '1.2.0'\ncomponents:\n  - name: app\n    paths: [Core/, Middlewares/]\nvendored:\n  - path: Middlewares/Third_Party/acme\n    name: acme-crypto\n    version: '2.3.1'\n    supplier: Acme Crypto Ltd\n    license: BSD-3-Clause\n    purl: pkg:github/acme/crypto@v2.3.1\n  - path: Middlewares/Third_Party/missing\n    name: ghost\n",
    );
    assert_eq!(scan(&t, &root, &out, &["--strict"]), 0);
    let found = packages(&out);
    assert!(!found.contains_key("acme"));
    assert_eq!(found["acme-crypto"]["software_packageVersion"], "2.3.1");
    assert_eq!(found["acme-crypto"]["software_packageUrl"], "pkg:github/acme/crypto@v2.3.1");
    assert!(has(&licences(&out, "hasDeclaredLicense"), "acme-crypto", "BSD-3-Clause"));
    // The deeper vendored root wins over the broader first-party path.
    assert!(has(&relations(&out, "contains"), "demo", "acme-crypto"));
    assert!(summary(&out).contains("vendored root for ghost not found"));
    assert_eq!(scan(&t, &root, &out, &["--include-files"]), 0);
    assert_valid_spdx(&out);
}

// --- 0.3.1: licences from linked files only, versions from the .ioc, no doubled name

#[test]
fn licence_counts_only_files_in_the_image() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let root = make_project(
        &t.p("demo"),
        "#include \"task.h\"\n#include \"../Inc/mit.h\"\nint helper(void);\nint main(void) { return helper() + MIT; }\nvoid _start(void) { main(); }\n",
    );
    write(root.join("Core/Inc/mit.h"), "/* SPDX-License-Identifier: MIT */\n#define MIT 1\n");
    write(root.join("Core/Inc/pid.h"), &format!("{GPL}int pid_step(int);\n"));
    write(root.join("Core/Src/pid.c"), &format!("{GPL}#include \"../Inc/pid.h\"\nint pid_step(int e) {{ return e * 3; }}\n"));
    compile_project(&root, &["Core/Src/main.c", "Core/Src/pid.c", "Middlewares/FreeRTOS/Source/tasks.c"], &[]);
    let out = t.p("out");
    assert_eq!(scan(&t, &root, &out, &[]), 0);
    assert_eq!(declared(&out, "demo application"), "MIT");
    let rows = evidence(&out);
    assert_eq!(rows["Core/Src/pid.c"]["linked"], false);
    assert_eq!(rows["Core/Inc/pid.h"]["linked"], false); // included only by pid.c
    assert_eq!(rows["Core/Inc/mit.h"]["linked"], true); // included by main.c, which is linked
    assert!(summary(&out).contains("GPL-3.0-or-later is only in files not linked into the image (Core/Inc/pid.h, Core/Src/pid.c)"));
    assert!(!read(out.join("firmware.spdx.json")).contains("pid.c")); // names stay local
}

#[test]
fn licence_of_a_header_used_by_linked_code_still_counts() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let root = make_project(
        &t.p("demo"),
        "#include \"task.h\"\n#include \"../Inc/pid.h\"\nint helper(void);\nint main(void) { return helper(); }\nvoid _start(void) { main(); }\n",
    );
    write(root.join("Core/Inc/pid.h"), &format!("{GPL}int pid_step(int);\n"));
    write(root.join("Core/Src/pid.c"), &format!("{GPL}#include \"../Inc/pid.h\"\nint pid_step(int e) {{ return e * 3; }}\n"));
    compile_project(&root, &["Core/Src/main.c", "Core/Src/pid.c", "Middlewares/FreeRTOS/Source/tasks.c"], &[]);
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    assert_eq!(declared(&out, "demo application"), "GPL-3.0-or-later");
    assert!(!summary(&out).contains("not linked into the image"));
}

#[test]
fn ll_only_project_takes_its_versions_from_the_ioc() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let root = ll_project(&t.p("demo"), Some("STM32Cube FW_F3 V1.11.5"), false);
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let found = packages(&out);
    let (hal, device) = (&found["STM32F3xx HAL/LL Driver"], &found["CMSIS Device STM32F3xx"]);
    assert_eq!(hal["software_packageVersion"], "1.11.5");
    assert_eq!(device["software_packageVersion"], "1.11.5");
    assert_eq!(hal["software_packageUrl"], "pkg:github/STMicroelectronics/STM32CubeF3@v1.11.5");
    let rows = evidence(&out);
    let row = &rows["Src/stm32f3xx_ll_gpio.c"];
    // 0.3.4: a version from the package the .ioc names is "package", not "observed".
    assert_eq!(row["version_from"], "ioc");
    assert_eq!(row["evidence"], "package");
    assert!(s(&row["version_detail"]).contains("STM32Cube FW_F3 V1.11.5"));
    assert!(read(out.join("firmware.spdx.json")).contains("version from: ioc (ProjectManager.FirmwarePackage in the .ioc"));
    assert!(!summary(&out).contains("HAL/LL Driver: version unknown"));
}

#[test]
fn version_from_the_files_beats_the_ioc() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let root = ll_project(&t.p("demo"), Some("STM32Cube FW_F3 V1.11.5"), true);
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    assert_eq!(packages(&out)["CMSIS Device STM32F3xx"]["software_packageVersion"], "2.3.9");
    assert_eq!(evidence(&out)["Include/stm32f3xx.h"]["version_from"], "files");
}

#[test]
fn no_ioc_leaves_the_ll_version_unknown() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let root = ll_project(&t.p("demo"), None, false);
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    assert!(packages(&out)["STM32F3xx HAL/LL Driver"].get("software_packageVersion").is_none());
    assert!(summary(&out).contains("STM32F3xx HAL/LL Driver: version unknown"));
}

#[test]
fn project_named_application() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let root = make_project(&t.p("Application"), MAIN_C);
    write(root.join(".project"), "<projectDescription><name>Application</name></projectDescription>");
    compile_project(&root, &["Core/Src/main.c", "Middlewares/FreeRTOS/Source/tasks.c"], &[]);
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let names = packages(&out);
    assert!(names.contains_key("Application code") && !names.contains_key("Application application"));
    assert!(summary(&out).contains("| Application code |"));
}

// --- 0.3.2: every component, wherever it sits; licences from licence texts

#[test]
fn every_component_of_an_f3_style_project_is_found() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = f3_project(&t.p("Application"), "");
    let out = t.p("out");
    scan(&t, &root, &out, &["--include-files"]);
    let found = packages(&out);
    let rows = evidence(&out);
    let by_file = |name: &str| s(&rows[name]["component"]).to_string();
    // libopencm3 copied under your Drivers/ folder is found by its headers, the
    // header without one beside it goes with it, and its licence is read.
    assert_eq!(by_file("inc/cm3/scb.h"), "libopencm3");
    assert_eq!(by_file("inc/dispatch_nvic.h"), "libopencm3");
    assert_eq!(declared(&out, "libopencm3"), "LGPL-3.0-or-later");
    assert_eq!(found["libopencm3"]["software_packageUrl"], "pkg:github/libopencm3/libopencm3");
    assert!(s(&found["libopencm3"]["software_copyrightText"]).contains("Piotr Esden-Tempski"));
    // ST's generated files are ST's; main.c with USER CODE stays yours.
    assert_eq!(by_file("Core/Src/system_stm32f3xx.c"), "STM32CubeMX generated files");
    assert_eq!(by_file("Core/Src/syscalls.c"), "STM32CubeMX generated files");
    assert_eq!(by_file("Core/Src/main.c"), "Application code");
    assert_eq!(found["STM32CubeMX generated files"]["software_packageVersion"], "6.14.1");
    // FreeModbus by its files, with its BSD licence and its port layer noted.
    assert_eq!(declared(&out, "FreeModbus"), "BSD-3-Clause");
    assert!(!found.contains_key("freemodbus"));
    let all_notes: String = graph(&out).iter().filter(|e| e["type"] == "Annotation").map(|e| s(&e["statement"]).to_string()).collect::<Vec<_>>().join(" ");
    assert!(all_notes.contains("1 file(s) outside modbus/ (port_generic)"));
    // The CMSIS-RTOS2 wrapper is not FreeRTOS.
    assert_eq!(by_file("cmsis_os2.c"), "CMSIS-RTOS2 wrapper for FreeRTOS");
    assert_eq!(declared(&out, "FreeRTOS-Kernel"), "NOASSERTION");
    // CMSIS Device: the files point to a LICENSE file; the known licence is concluded.
    assert!(has(&licences(&out, "hasConcludedLicense"), "CMSIS Device STM32F3xx", "Apache-2.0"));
    assert!(all_notes.contains("LICENSE file at the package root"));
    // Objects the link adds: the toolchain's startup object and a prebuilt blob.
    assert!(found.contains_key("blob.o"));
    assert!(has(&relations(&out, "hasStaticLink"), "Application", "blob.o"));
    assert!(has(&licences(&out, "hasConcludedLicense"), "libgcc", "GPL-3.0-or-later WITH GCC-exception-3.1"));
    assert!(all_notes.contains("startup object crti.o"));
    // The compiler is a tool of the build, not something in the image.
    assert_eq!(found["GNU Arm Embedded GCC"]["software_primaryPurpose"], "application");
    let inside: Vec<_> = relations(&out, "contains").into_iter().chain(relations(&out, "hasStaticLink")).collect();
    assert!(!inside.iter().any(|(_, b)| b.as_deref() == Some("GNU Arm Embedded GCC")));
    let text = summary(&out);
    for expected in [
        "## Your code by folder",
        "| Core/SAC | 1 |",
        "Core/mach/OMM has copyright lines naming Example Drives GmbH",
        "c_lib: all its files are in ctr_lib/",
        "blob.o: object file linked with no source",
        "| libopencm3 | unknown | third-party | partial |",
        "| LGPL-3.0-or-later | files |",
    ] {
        assert!(text.contains(expected), "{expected}");
    }
    assert_valid_spdx(&out);
}

#[test]
fn copyright_holders_in_settings_are_yours() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = f3_project(&t.p("Application"), "Rajas Motors");
    write(root.join("flashwarden.yaml"), "supplier: Rajas Motors\ncopyright_holders: [R. Joshi]\n");
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    assert!(!summary(&out).contains("Core/mach/OMM has copyright lines"));
}

#[test]
fn library_files_among_your_own_are_taken_one_by_one() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let root = make_project(
        &t.p("demo"),
        "#include \"task.h\"\n#include \"../Inc/scb.h\"\nint helper(void); int mine(void);\nint main(void) { return helper() + mine() + SCB; }\nvoid _start(void) { main(); }\n",
    );
    write(root.join("Core/Inc/scb.h"), &format!("{LGPL3}#define SCB 1\n"));
    write(root.join("Core/Src/mine.c"), "int mine(void) { return 3; }\n");
    write(root.join("Core/Src/other.c"), "int other(void) { return 3; }\n");
    compile_project(&root, &["Core/Src/main.c", "Core/Src/mine.c", "Core/Src/other.c", "Middlewares/FreeRTOS/Source/tasks.c"], &[]);
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let rows = evidence(&out);
    assert_eq!(rows["Core/Inc/scb.h"]["component"], "libopencm3");
    assert_eq!(rows["Core/Src/mine.c"]["component"], "demo application");
    assert!(summary(&out).contains("libopencm3: 1 file(s) found among other code in Core"));
}

#[test]
fn unrecognised_folder_under_drivers_is_flagged() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let root = make_project(
        &t.p("demo"),
        "#include \"task.h\"\nint helper(void); int api(void);\nint main(void) { return helper() + api(); }\nvoid _start(void) { main(); }\n",
    );
    write(root.join("Drivers/Vendor/src/api.c"), "int api(void) { return 3; }\n");
    compile_project(&root, &["Core/Src/main.c", "Drivers/Vendor/src/api.c", "Middlewares/FreeRTOS/Source/tasks.c"], &[]);
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    assert!(summary(&out).contains("Drivers/Vendor is not a library Flashwarden knows, but sits under Drivers/"));
}

// --- 0.3.3: configuration templates, ST footers, where a copy came from,
// versions inferred from upstream fingerprints

const FREERTOS_CONFIG: &str = "/* USER CODE BEGIN Header */\n/*\n * FreeRTOS Kernel V10.0.1\n * Copyright (C) 2017 Amazon.com, Inc. or its affiliates.  All Rights Reserved.\n * Permission is hereby granted, free of charge, to any person obtaining a copy\n */\n/* USER CODE END Header */\n#define configUSE_PREEMPTION 1\n";

fn bsd3_mb(n: i32) -> String {
    format!("{BSD3}#include \"include/mb.h\"\nint mb(void) {{ return {n}; }}\n")
}

/// Upstream history: each step's files, and its tag.
/// Each step's files, and the tag it gets.
type Step = (Vec<(&'static str, String)>, Option<&'static str>);

fn upstream_steps() -> Vec<Step> {
    vec![
        (
            vec![
                ("modbus/mb.c", bsd3_mb(1)),
                ("modbus/include/mb.h", format!("{BSD3}int mb(void);\n")),
                ("modbus/rtu/mbrtu.c", format!("{BSD3}int rtu(void) {{ return 1; }}\n")),
                ("modbus/rtu/mbcrc.c", format!("{BSD3}int crc(void) {{ return 1; }}\n")),
            ],
            Some("v1.5"),
        ),
        (vec![("modbus/rtu/mbcrc.c", format!("{BSD3}int crc(void) {{ return 2; }}\n"))], Some("v1.6")),
        (vec![("modbus/mb.c", bsd3_mb(3))], None),
    ]
}

/// A small upstream repository: each step writes files and may add a tag.
fn upstream_repo(root: &std::path::Path) -> std::path::PathBuf {
    std::fs::create_dir_all(root).unwrap();
    let git = |args: &[&str]| sh(root, "git", args);
    git(&["init", "-q"]);
    git(&["config", "user.email", "t@example.org"]);
    git(&["config", "user.name", "t"]);
    for (step, (files, tag)) in upstream_steps().into_iter().enumerate() {
        for (name, text) in files {
            write(root.join(name), &text);
        }
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", &format!("step {step}"), "--date", &format!("2020-01-{:02}T00:00:00", step + 1)]);
        if let Some(tag) = tag {
            git(&["tag", tag]);
        }
    }
    root.to_path_buf()
}

#[test]
fn fingerprints_command() {
    needs!("git");
    let t = T::new();
    let repo = upstream_repo(&t.p("upstream"));
    let target = t.p("mine.json.gz");
    let given = format!("freemodbus={}", repo.display());
    let target_s = target.display().to_string();
    assert_eq!(t.code(&["fingerprints", "--repo", &given, "--url", "freemodbus=https://example.org/freemodbus", "-o", &target_s]), 0);
    let loaded = flashwarden::fingerprints::load(std::slice::from_ref(&target), false).unwrap();
    assert_eq!(loaded["freemodbus"].repo.as_deref(), Some("https://example.org/freemodbus"));
    assert_eq!(t.code(&["fingerprints", "--repo", &repo.display().to_string(), "-o", &target_s]), 1);
}

#[test]
fn f3_project_with_templates_footers_origins_and_inferred_versions() {
    needs!("arm-none-eabi-gcc", "git");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = f3_project(&t.p("Application"), "");
    // FreeRTOS's configuration template with your settings, included by main.c.
    write(root.join("Core/Inc/FreeRTOSConfig.h"), FREERTOS_CONFIG);
    let main_c = root.join("Core/Src/main.c");
    let old = read(&main_c);
    write(&main_c, &format!("#include \"../Inc/FreeRTOSConfig.h\"\n{old}"));
    // ST-style footers in the small libraries.
    let ramp = root.join("third_party/c_lib/ctr_lib/ramp/ramp.h");
    let old = read(&ramp);
    write(&ramp, &format!("{old}/******************* (C) COPYRIGHT Melecs *****END OF FILE****/\n"));
    // FreeModbus as copied from release v1.5 upstream, include paths unchanged.
    for (name, text) in &upstream_steps()[0].0 {
        write(root.join("third_party/freemodbus").join(name), text);
    }
    write(
        root.join("flashwarden.yaml"),
        "supplier: Example Drives\ncontact: fw@example.org\nvendored:\n  - path: third_party/c_lib\n    name: c_lib\n    source: https://git.example.org/c_lib\n    copied_on: '2021-03'\n",
    );
    let repo = upstream_repo(&t.p("upstream"));
    let prints = t.p("prints.json.gz");
    let given = format!("freemodbus={}", repo.display());
    assert_eq!(t.code(&["fingerprints", "--repo", &given, "--url", "freemodbus=https://example.org/freemodbus", "-o", &prints.display().to_string()]), 0);
    // Rebuild: main.c and FreeModbus changed.
    let mut sources: Vec<&str> = F3_SOURCES.iter().copied().filter(|s| !s.contains("port_generic") && !s.contains("c_lib")).collect();
    sources.extend([
        "third_party/freemodbus/modbus/rtu/mbrtu.c",
        "third_party/freemodbus/modbus/rtu/mbcrc.c",
        "third_party/freemodbus/port_generic/src/portserial.c",
        "third_party/c_lib/ctr_lib/ramp/ramp.c",
    ]);
    let crti = t.p("tc/arm-none-eabi/lib/crti.o").display().to_string();
    let blob = root.join("Lib/blob.o").display().to_string();
    compile_project(&root, &sources, &[&crti, &blob]);
    let build = root.join("Release");
    for suffix in [".elf", ".map"] {
        std::fs::rename(build.join(format!("demo{suffix}")), build.join(format!("Application{suffix}"))).unwrap();
    }
    let out = t.p("out");
    let code = scan(&t, &root, &out, &["--fingerprints", &prints.display().to_string(), "--strict"]);
    let text = summary(&out);
    let rows = evidence(&out);
    let found = packages(&out);
    // 1. The template's MIT licence and Amazon line are not yours.
    assert_eq!(rows["Core/Inc/FreeRTOSConfig.h"]["class"], "FreeRTOS configuration template, holds your settings");
    assert_eq!(declared(&out, "Application code"), "NOASSERTION");
    assert!(!text.contains("naming Amazon"));
    assert!(text.contains("- Core/Inc/FreeRTOSConfig.h: FreeRTOS template (MIT, Amazon.com, Inc. or its affiliates)"));
    assert!(text.contains("Application code: your files state no licence"));
    // 2. A clean holder from the ST footer.
    assert_eq!(found["c_lib"]["software_copyrightText"], "Copyright Melecs");
    // 3. Where c_lib came from, and that it needs a check by hand.
    assert_eq!(found["c_lib"]["software_downloadLocation"], "https://git.example.org/c_lib");
    assert!(s(&found["c_lib"]["software_sourceInfo"]).contains("copied on 2021-03"));
    assert!(notes(&out, "c_lib").iter().any(|n| n.starts_with("CVE check: by hand") && n.contains("2021-03")));
    assert!(text.contains("## Check by hand for known vulnerabilities"));
    assert!(text.contains("- c_lib: copied from https://git.example.org/c_lib on 2021-03"));
    // 4. FreeModbus placed at v1.5 by its hashes, marked as inferred.
    assert_eq!(found["FreeModbus"]["software_packageVersion"], "1.5");
    assert_eq!(found["FreeModbus"]["software_packageUrl"], "pkg:github/cwalter-at/freemodbus@v1.5");
    assert!(text.contains("| FreeModbus | 1.5 (inferred) | third-party | inferred |"));
    assert!(notes(&out, "FreeModbus").iter().any(|n| n.contains("version from: inferred")));
    assert!(text.contains("FreeModbus: version 1.5 inferred from file hashes"));
    // libopencm3 is not in these fingerprints' history: check it by hand.
    assert!(text.contains("- libopencm3:"));
    // --strict: c_lib's declared origin is enough; libopencm3 still fails it.
    assert_eq!(code, 3);
    let strict = strict_section(&text);
    assert!(!strict.contains("c_lib") && !strict.contains("FreeModbus") && strict.contains("libopencm3"));
    assert_valid_spdx(&out);
}

// --- 0.3.4: your defaults, your library list, the CMSIS-RTOS2 wrapper from the .ioc

#[test]
fn defaults_file_sets_supplier_contact_and_licence_for_every_project() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let defaults = write(
        t.config().join("defaults.yaml"),
        "supplier: Example Drives\ncontact: security@example.org\nlicense: LicenseRef-Proprietary\ncopyright_holders: [Example Drives GmbH]\n",
    );
    let root = f3_project(&t.p("Application"), "");
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let text = summary(&out);
    let from = shown(&defaults);
    assert!(text.contains(&format!("- Supplier: Example Drives (from {from})")));
    assert!(text.contains(&format!("- Contact: security@example.org (from {from})")));
    assert!(text.contains(&format!("- Licence of your code: LicenseRef-Proprietary (from {from})")));
    assert!(!text.contains("no supplier set") && !text.contains("no contact set"));
    assert!(!text.contains("your files state no licence"));
    // The defaults' copyright holders count as yours.
    assert!(!text.contains("Core/mach/OMM has copyright lines"));
    assert_eq!(declared(&out, "Application code"), "LicenseRef-Proprietary");
    assert!(text.contains("| LicenseRef-Proprietary | defaults.yaml |"));
    assert!(packages(&out)["Application"].get("suppliedBy").is_some());
    assert!(notes(&out, "Application code").iter().any(|n| n.contains("your defaults.yaml")));
    assert_valid_spdx(&out);
}

#[test]
fn project_settings_and_options_beat_the_defaults() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    write(t.config().join("defaults.yaml"), "supplier: Example Drives\ncontact: security@example.org\nlicense: MIT\n");
    let root = f3_project(&t.p("Application"), "");
    let settings = write(root.join("flashwarden.yaml"), "supplier: Other Corp\nlicense: LicenseRef-Proprietary\n");
    let out = t.p("out");
    scan(&t, &root, &out, &["--contact", "psirt@other.example"]);
    let text = summary(&out);
    assert!(text.contains(&format!("- Supplier: Other Corp (from {})", shown(&settings))));
    assert!(text.contains("- Contact: psirt@other.example (from --contact)"));
    assert!(text.contains("- Licence of your code: LicenseRef-Proprietary (from"));
    assert!(text.contains("| LicenseRef-Proprietary | flashwarden.yaml |"));
    // --no-defaults: only the project's own file counts.
    let out2 = t.p("out2");
    scan(&t, &root, &out2, &["--no-defaults"]);
    assert!(summary(&out2).contains("- Contact: not set"));
    assert!(summary(&out2).contains("no contact set; add 'contact'"));
}

#[test]
fn missing_defaults_file_given_on_the_command_line_is_an_error() {
    let t = T::new();
    let root = t.p("p");
    write(root.join(".project"), "<projectDescription><name>p</name></projectDescription>");
    let missing = t.p("nope.yaml").display().to_string();
    assert_eq!(t.code(&["scan", "--cubeide", &root.display().to_string(), "--defaults", &missing]), 1);
}

#[test]
fn library_list_names_copied_libraries_in_any_project() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = f3_project(&t.p("Application"), "");
    write(
        t.config().join("libraries/c_lib.yaml"),
        "name: c_lib\nsupplier: Example Drives\nsource: https://git.example.org/c_lib\ncopied_on: '2021-03'\nlicense: LicenseRef-Proprietary\n",
    );
    let out = t.p("out");
    scan(&t, &root, &out, &["--include-files"]);
    let text = summary(&out);
    assert_eq!(packages(&out)["c_lib"]["software_downloadLocation"], "https://git.example.org/c_lib");
    assert!(text.contains("| c_lib | unknown | third-party | partial |")); // no version
    assert!(text.contains("| LicenseRef-Proprietary | library list |"));
    assert!(!text.contains("c_lib: named only from its folder"));
    assert!(text.contains("- c_lib: copied from https://git.example.org/c_lib on 2021-03"));
    assert!(text.contains("## Libraries from your library list"));
    assert!(text.contains("| c_lib | third_party/c_lib | library list"));
    assert!(notes(&out, "c_lib").contains(&"origin: copied from https://git.example.org/c_lib on 2021-03 (from your library list)".to_string()));
    assert_valid_spdx(&out);
}

#[test]
fn library_list_recognises_a_recorded_copy_under_another_name() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = f3_project(&t.p("Application"), "");
    let folder = root.join("third_party/c_lib").display().to_string();
    assert_eq!(
        t.code(&["library", "control-lib", "--folder", &folder, "--folder-name", "control-lib", "--version", "2.1", "--license", "LicenseRef-Proprietary"]),
        0
    );
    let out = t.p("out");
    scan(&t, &root, &out, &["--include-files", "--strict"]);
    let text = summary(&out);
    let rows = evidence(&out);
    assert_eq!(rows["ctr_lib/ramp/ramp.c"]["component"], "control-lib");
    assert_eq!(rows["ctr_lib/ramp/ramp.c"]["evidence"], "declared");
    assert!(text.contains("| control-lib | 2.1 | third-party | declared |"));
    assert!(text.contains("2 of 2 compiled file(s) match recorded hashes"));
    assert!(!strict_section(&text).contains("control-lib"));
}

#[test]
fn the_projects_own_vendored_entry_beats_the_library_list() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = f3_project(&t.p("Application"), "");
    write(t.config().join("libraries/c_lib.yaml"), "name: c_lib\nversion: '9.9'\n");
    write(root.join("flashwarden.yaml"), "vendored:\n  - path: third_party/c_lib\n    name: c_lib\n    version: '1.0'\n");
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let text = summary(&out);
    assert_eq!(packages(&out)["c_lib"]["software_packageVersion"], "1.0");
    assert!(text.contains("| c_lib | third_party/c_lib | library list"));
    assert!(text.contains("no: the project's flashwarden.yaml names it"));
}

#[test]
fn team_library_list_from_the_command_line_and_defaults() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let team = write(t.p("team/libraries.yaml"), "libraries:\n  - name: ctr\n    folders: [ctr_lib]\n    version: '3.0'\n");
    let root = f3_project(&t.p("Application"), "");
    let out = t.p("out");
    scan(&t, &root, &out, &["--libraries", &team.display().to_string()]);
    assert_eq!(packages(&out)["ctr"]["software_packageVersion"], "3.0");
    // The same list named in defaults.yaml.
    write(t.config().join("defaults.yaml"), &format!("libraries: [{}]\n", team.display()));
    let out2 = t.p("out2");
    scan(&t, &root, &out2, &[]);
    assert_eq!(packages(&out2)["ctr"]["software_packageVersion"], "3.0");
}

#[test]
fn cmsis_rtos2_wrapper_takes_the_package_version_from_the_ioc() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = f3_project(&t.p("Application"), "");
    let out = t.p("out");
    scan(&t, &root, &out, &["--include-files"]);
    let name = "CMSIS-RTOS2 wrapper for FreeRTOS";
    let wrapper = &packages(&out)[name];
    assert_eq!(wrapper["software_packageVersion"], "1.12.0");
    assert_eq!(wrapper["software_packageUrl"], "pkg:github/STMicroelectronics/STM32CubeF3@v1.12.0");
    let row = &evidence(&out)["cmsis_os2.c"];
    assert_eq!((s(&row["version_from"]), s(&row["evidence"]), s(&row["cve_check"])), ("ioc", "package", "automatic"));
    let text = summary(&out);
    assert!(text.contains("| CMSIS-RTOS2 wrapper for FreeRTOS | 1.12.0 | third-party | package |"));
    assert!(!text.contains("- CMSIS-RTOS2 wrapper for FreeRTOS:")); // off the check-by-hand list
    assert!(notes(&out, name).join(" ").contains("CMSIS-FreeRTOS version of these files is not known"));
    assert!(has(&relations(&out, "descendantOf"), name, "CMSIS-FreeRTOS"));
    assert_valid_spdx(&out);
}

// --- the old name, MCUSBOM, still read after the rename to Flashwarden

#[test]
fn old_project_settings_file_is_still_read() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let root = f3_project(&t.p("Application"), "");
    let old = write(root.join("mcusbom.yaml"), "supplier: Old Corp\n");
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let text = summary(&out);
    assert!(text.contains(&format!("- Supplier: Old Corp (from {})", shown(&old))));
    assert!(text.contains("the old name (MCUSBOM); rename it to flashwarden.yaml"));
    // With both files, flashwarden.yaml wins and the old one is named as ignored.
    write(root.join("flashwarden.yaml"), "supplier: New Corp\n");
    let out2 = t.p("out2");
    scan(&t, &root, &out2, &[]);
    let text = summary(&out2);
    assert!(text.contains("- Supplier: New Corp (from"));
    assert!(text.contains(&format!("{} is ignored because flashwarden.yaml is there", shown(&old))));
    // --settings names the file outright: no warning.
    let out3 = t.p("out3");
    scan(&t, &root, &out3, &["--settings", &old.display().to_string()]);
    let text = summary(&out3);
    assert!(text.contains("- Supplier: Old Corp (from"));
    assert!(!text.contains("old name") && !text.contains("is ignored"));
}

#[test]
fn old_config_folder_is_read_until_the_new_one_exists() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: binary-only components are marked (summary.md, scan.json, the SBOM)
    let old = t.xdg.join("mcusbom");
    write(old.join("defaults.yaml"), "supplier: Example Drives\n");
    write(old.join("libraries/c_lib.yaml"), "name: c_lib\nversion: '9.9'\n");
    let root = f3_project(&t.p("Application"), "");
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let text = summary(&out);
    assert!(text.contains(&format!("- Supplier: Example Drives (from {})", shown(&old.join("defaults.yaml")))));
    assert_eq!(packages(&out)["c_lib"]["software_packageVersion"], "9.9");
    assert!(text.contains(&format!("your settings were read from {}, the folder's old name (MCUSBOM); move it to {}", shown(&old), shown(&t.config()))));
    // --no-defaults: nothing read from it, so no warning.
    let out2 = t.p("out2");
    scan(&t, &root, &out2, &["--no-defaults"]);
    assert!(!summary(&out2).contains("old name"));
    // Once ~/.config/flashwarden exists, only it is read.
    write(t.config().join("defaults.yaml"), "contact: fw@example.org\n");
    let out3 = t.p("out3");
    scan(&t, &root, &out3, &[]);
    let text = summary(&out3);
    assert!(text.contains("- Supplier: not set") && text.contains("- Contact: fw@example.org (from"));
    assert!(!text.contains("old name"));
    let found = packages(&out3);
    assert!(found.get("c_lib").is_none_or(|c| c.get("software_packageVersion").and_then(Value::as_str) != Some("9.9")));
}

#[test]
fn sbom_names_flashwarden_as_its_tool() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let project = project(&t);
    let out = t.p("out");
    scan(&t, &project, &out, &[]);
    let text = read(out.join("firmware.spdx.json"));
    assert!(!text.to_lowercase().contains("mcusbom"));
    let elements = graph(&out);
    let tool = format!("flashwarden {}", flashwarden::VERSION);
    assert!(elements.iter().any(|e| e["type"] == "Tool" && e["name"] == tool.as_str()));
    let build_type = format!("{}/build/", flashwarden::HOMEPAGE);
    assert!(elements.iter().any(|e| e["type"] == "build_Build" && s(&e["build_buildType"]).starts_with(&build_type)));
    assert!(elements.iter().any(|e| s(&e["spdxId"]).starts_with("https://spdx.org/spdxdocs/flashwarden-")));
}

// --- 0.5.1: modified copies, folders changed since recorded, matching against a repository

#[test]
fn recorded_folder_unchanged_then_modified() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference();
    let root = f3_project(&t.p("Application"), "");
    let folder = root.join("third_party/c_lib");
    let folder_s = folder.display().to_string();
    assert_eq!(t.code(&["library", "c_lib", "--folder", &folder_s, "--source", "https://git.example.org/c_lib", "--copied-on", "2021-03"]), 0);
    let recorded = read(t.config().join("libraries/c_lib.yaml"));
    assert!(recorded.contains("folder_sha256:"));
    // As recorded: nothing to say.
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let text = summary(&out);
    assert!(text.contains("folder name c_lib and 2 of 2 compiled file(s) match recorded hashes | yes | unchanged |"), "{text}");
    assert!(!text.contains("## Modified copies"));
    assert_eq!(scan_json(&out)["libraries"][0]["since_recorded"]["status"], "unchanged");
    // Changed in this project: ramp.c edited, a new header added.
    let ramp = folder.join("ctr_lib/ramp/ramp.c");
    let old = read(&ramp);
    write(&ramp, &format!("{old}/* local fix */\n"));
    write(folder.join("ctr_lib/extra.h"), "#define EXTRA 1\n");
    let out = t.p("out2");
    scan(&t, &root, &out, &["--include-files"]);
    let text = summary(&out);
    assert!(text.contains("## Modified copies"), "{text}");
    assert!(text.contains("- c_lib: 1 of 2 file(s) differ from the copy recorded in your library list: ctr_lib/ramp/ramp.c"), "{text}");
    assert!(text.contains("| yes | 1 changed, 1 added, 0 missing |"), "{text}");
    assert!(text.contains("c_lib: its folder third_party/c_lib changed since it was recorded in"));
    assert!(text.contains("1 changed (ctr_lib/ramp/ramp.c), 1 added (ctr_lib/extra.h)"));
    let record = scan_json(&out);
    let c_lib = record["components"].as_array().unwrap().iter().find(|c| c["name"] == "c_lib").unwrap().clone();
    assert_eq!(c_lib["modified"]["files"], json!(["ctr_lib/ramp/ramp.c"]));
    assert_eq!(record["libraries"][0]["since_recorded"]["added"], json!(["ctr_lib/extra.h"]));
    let rows = evidence(&out);
    assert_eq!(rows["ctr_lib/ramp/ramp.c"]["modified"], json!(true));
    assert!(rows["ctr_lib/ramp/ramp.h"].get("modified").is_none());
    assert!(s(&packages(&out)["c_lib"]["software_sourceInfo"]).contains("modified copy: 1 of 2 file(s) differ from the copy recorded in your library list"));
    assert!(notes(&out, "c_lib").iter().any(|n| n.starts_with("modified copy:")));
    assert_valid_spdx(&out);
    // Recording it again makes this copy a known one.
    assert_eq!(t.code(&["library", "c_lib", "--folder", &folder_s]), 0);
    let out = t.p("out3");
    scan(&t, &root, &out, &[]);
    let text = summary(&out);
    assert!(text.contains("| yes | unchanged |") && !text.contains("## Modified copies"), "{text}");
}

#[test]
fn library_recorded_from_evidence_reports_changed_files_only() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference();
    let root = f3_project(&t.p("Application"), "");
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let evidence_s = out.join("evidence.json").display().to_string();
    assert_eq!(t.code(&["library", "c_lib", "--evidence", &evidence_s, "--folder-name", "ctr_lib"]), 0);
    // A file nobody compiles is no news without a recorded folder digest.
    write(root.join("third_party/c_lib/ctr_lib/notes.h"), "#define NOTE 1\n");
    let out = t.p("out2");
    scan(&t, &root, &out, &[]);
    let text = summary(&out);
    assert!(text.contains("| no recorded file changed |"), "{text}");
    assert!(!text.contains("changed since it was recorded"));
}

/// The upstream repository of upstream_repo(), with a licence file and an
/// origin on GitHub, as a clone of it would have.
fn upstream_with_origin(root: &std::path::Path) -> std::path::PathBuf {
    write(root.join("LICENSE"), &BSD3.replace("/*", "").replace(" */", "").replace(" * ", ""));
    let repo = upstream_repo(root);
    sh(&repo, "git", &["remote", "add", "origin", "https://github.com/cwalter-at/freemodbus.git"]);
    repo
}

#[test]
fn library_command_matches_a_copy_with_a_repository() {
    needs!("git");
    let t = T::new();
    let repo = upstream_with_origin(&t.p("upstream"));
    let copy = t.p("copy/freemodbus");
    for (name, text) in &upstream_steps()[0].0 {
        write(copy.join(name), text);
    }
    let copy_s = copy.display().to_string();
    let repo_s = repo.display().to_string();
    let (code, stdout, stderr) = t.run(&["library", "freemodbus", "--folder", &copy_s, "--repo", &repo_s]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("matches commit"), "{stdout}");
    assert!(stdout.contains("release v1.5"), "{stdout}");
    let recorded = read(t.config().join("libraries/freemodbus.yaml"));
    assert!(recorded.contains("version: '1.5'") || recorded.contains("version: \"1.5\"") || recorded.contains("version: 1.5"), "{recorded}");
    assert!(recorded.contains("repo: https://github.com/cwalter-at/freemodbus.git"), "{recorded}");
    assert!(recorded.contains("source: https://github.com/cwalter-at/freemodbus.git"), "{recorded}");
    assert!(recorded.contains("license: BSD-3-Clause"), "{recorded}");
    assert!(recorded.contains("purl: pkg:github/cwalter-at/freemodbus@v1.5"), "{recorded}");
    let tagged = String::from_utf8(std::process::Command::new("git").args(["-C", &repo_s, "rev-parse", "v1.5^{commit}"]).output().unwrap().stdout).unwrap();
    assert!(recorded.contains(&format!("commit: {}", tagged.trim())), "{recorded}");
    // The file a scan reads back.
    let libs = flashwarden::libraries::load(&[t.config().join("libraries")]).unwrap();
    assert_eq!(libs[0].commit.as_deref(), Some(tagged.trim()));
    assert_eq!(libs[0].folder_sha256.len(), 1);
    // A URL is cloned into the cache, and fetched again on the next run.
    let url = format!("file://{repo_s}");
    let (code, stdout, stderr) = t.run(&["library", "freemodbus2", "--folder", &copy_s, "--repo", &url, "-o", &t.p("fm2.yaml").display().to_string()]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stdout.contains("release v1.5"), "{stdout}");
    let cached: Vec<_> = std::fs::read_dir(t.cache.join("flashwarden/repos")).unwrap().collect();
    assert_eq!(cached.len(), 1);
    assert_eq!(t.code(&["library", "freemodbus2", "--folder", &copy_s, "--repo", &url, "-o", &t.p("fm2.yaml").display().to_string()]), 0);
    // --repo needs the files themselves.
    assert_ne!(t.code(&["library", "freemodbus", "--evidence", &t.p("nope.json").display().to_string(), "--repo", &repo_s]), 0);
    // A copy that matches nothing records nothing from the repository.
    let other = t.p("other/lib");
    write(other.join("x.c"), "int x(void) { return 42; }\n");
    let (code, stdout, _) = t.run(&["library", "other", "--folder", &other.display().to_string(), "--repo", &repo_s]);
    assert_eq!(code, 0);
    assert!(stdout.contains("nothing was recorded from the repository"), "{stdout}");
    assert!(!read(t.config().join("libraries/other.yaml")).contains("commit:"));
}

#[test]
fn scan_matches_a_copy_with_a_repository_named_on_the_command_line() {
    needs!("arm-none-eabi-gcc", "git");
    let t = T::new();
    t.changed_since_reference();
    let root = f3_project(&t.p("Application"), "");
    for (name, text) in &upstream_steps()[0].0 {
        write(root.join("third_party/freemodbus").join(name), text);
    }
    let mut sources: Vec<&str> = F3_SOURCES.iter().copied().filter(|s| !s.contains("port_generic")).collect();
    sources.extend([
        "third_party/freemodbus/modbus/rtu/mbrtu.c",
        "third_party/freemodbus/modbus/rtu/mbcrc.c",
        "third_party/freemodbus/port_generic/src/portserial.c",
    ]);
    let crti = t.p("tc/arm-none-eabi/lib/crti.o").display().to_string();
    let blob = root.join("Lib/blob.o").display().to_string();
    compile_project(&root, &sources, &[&crti, &blob]);
    let build = root.join("Release");
    for suffix in [".elf", ".map"] {
        std::fs::rename(build.join(format!("demo{suffix}")), build.join(format!("Application{suffix}"))).unwrap();
    }
    let repo = upstream_with_origin(&t.p("upstream"));
    let given = format!("FreeModbus={}", repo.display());
    let out = t.p("out");
    scan(&t, &root, &out, &["--no-fingerprints", "--repo", &given, "--repo", &format!("nosuch={}", repo.display())]);
    let text = summary(&out);
    let found = packages(&out);
    assert_eq!(found["FreeModbus"]["software_packageVersion"], "1.5");
    assert!(text.contains("| FreeModbus | 1.5 (inferred) | third-party | inferred |"), "{text}");
    let tagged =
        String::from_utf8(std::process::Command::new("git").args(["-C", &repo.display().to_string(), "rev-parse", "v1.5^{commit}"]).output().unwrap().stdout)
            .unwrap();
    let record = scan_json(&out);
    let fm = record["components"].as_array().unwrap().iter().find(|c| c["name"] == "FreeModbus").unwrap().clone();
    assert_eq!(fm["upstream_commit"], tagged.trim());
    assert!(notes(&out, "FreeModbus").iter().any(|n| n.starts_with("upstream match: commit") && n.contains("github.com/cwalter-at/freemodbus")));
    assert!(text.contains("--repo nosuch: no copied library of that name in this build"));
    // --repo-ref reads another branch or tag; one for a name without --repo is an error.
    let out2 = t.p("out2");
    assert_eq!(scan(&t, &root, &out2, &["--no-fingerprints", "--repo", &given, "--repo-ref", "freemodbus=v1.5"]), 0);
    assert_eq!(packages(&out2)["FreeModbus"]["software_packageVersion"], "1.5");
    assert_eq!(scan(&t, &root, &t.p("out3"), &["--repo-ref", "freemodbus=v1.5"]), 1);
    assert_valid_spdx(&out);
}

#[test]
fn library_list_records_the_upstream_commit_and_files_changed_from_it() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference();
    let root = f3_project(&t.p("Application"), "");
    write(
        t.config().join("libraries/c_lib.yaml"),
        "name: c_lib\nrepo: https://github.com/acme/c_lib.git\ncommit: 9462ad85e7aba28ae27c4fae45520dbaa59b50ae\nmodified: [ctr_lib/ramp/ramp.c]\n",
    );
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let text = summary(&out);
    assert!(text.contains("- c_lib: copied from https://github.com/acme/c_lib.git at commit 9462ad85e7ab"), "{text}");
    assert!(
        text.contains("- c_lib: 1 of 2 file(s) differ from upstream https://github.com/acme/c_lib.git at commit 9462ad85e7ab (as your library list records): ctr_lib/ramp/ramp.c"),
        "{text}"
    );
    assert!(s(&packages(&out)["c_lib"]["software_sourceInfo"]).contains("upstream commit 9462ad85e7aba28ae27c4fae45520dbaa59b50ae"));
    assert_valid_spdx(&out);
}

// --- 0.5.2: supplier SBOMs, binary-only components, folders out of scope

/// A CycloneDX SBOM laid out like ST's sbom_cdx.json for STM32CubeF3.
fn st_sbom(package_version: &str, hal: &str, cmsis: &str) -> String {
    serde_json::json!({
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"authors": [{"name": "STMicroelectronics NV"}],
                     "component": {"type": "application", "name": "STM32CubeF3", "version": package_version},
                     "supplier": {"name": "STMicroelectronics NV"}},
        "components": [
            {"type": "library", "name": "STM32F3xx_HAL_Driver", "version": hal, "licenses": [{"license": {"id": "BSD-3-Clause"}}], "author": "STMicroelectronics"},
            {"type": "library", "name": "STM32F3xx CMSIS", "version": cmsis, "licenses": [{"license": {"id": "Apache-2.0"}}], "author": "STMicroelectronics"},
            {"type": "library", "name": "FreeRTOS Real Time Kernel", "version": "10.3.1", "licenses": [{"license": {"id": "MIT"}}]},
            {"type": "library", "name": "FreeRTOS Real Time Kernel", "version": "10.3.1",
             "cpe": "cpe:2.3:a:amazon:freertos:10.3.1:*:*:*:*:*:*:*", "licenses": [{"license": {"id": "MIT"}}]},
            {"type": "library", "name": "STM32_USB_Device_Library", "version": "2.11.6", "licenses": [{"license": {"name": "Ultimate Liberty license (SLA0044)"}}]}
        ]
    })
    .to_string()
}

fn component<'a>(scan: &'a Value, name: &str) -> &'a Value {
    scan["components"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap_or_else(|| panic!("no component {name}"))
}

const HAL: &str = "STM32F3xx HAL/LL Driver";
const CMSIS: &str = "CMSIS Device STM32F3xx";

#[test]
fn st_sbom_in_the_stm32cube_package_folder_names_the_driver_versions() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    let root = ll_project(&t.p("demo"), Some("STM32Cube FW_F3 V1.12.0"), true);
    let repository = t.p("STM32Cube/Repository");
    write(repository.join("STM32Cube_FW_F3_V1.12.0/sbom_cdx.json"), &st_sbom("1.12.0", "1.5.9", "2.3.9"));
    let out = t.p("out");
    // without the package folder: as before
    scan(&t, &root, &out, &[]);
    assert_eq!(component(&scan_json(&out), HAL)["version"], "1.12.0");
    assert!(scan_json(&out).get("supplier_sboms").is_none());
    t.changed_since_reference(); // 0.5.2: the supplier SBOM is read
    t.use_cube_repository(&repository);
    scan(&t, &root, &out, &[]);
    let record = scan_json(&out);
    let hal = component(&record, HAL);
    assert_eq!((s(&hal["version"]), s(&hal["version_from"]), s(&hal["evidence"])), ("1.5.9", "supplier-sbom", "supplier"));
    assert_eq!(hal["supplier_sbom"]["name"], "STM32F3xx_HAL_Driver");
    let package = &packages(&out)[HAL];
    assert_eq!(package["software_packageUrl"], "pkg:github/STMicroelectronics/stm32f3xx-hal-driver@v1.5.9");
    let hal_notes = notes(&out, HAL).join(" ");
    assert!(hal_notes.contains("ST's SBOM for STM32CubeF3 1.12.0 lists STM32F3xx_HAL_Driver 1.5.9"), "{hal_notes}");
    assert!(!hal_notes.contains("firmware package named in the .ioc ("), "{hal_notes}");
    // the files' own version and the SBOM agree
    let cmsis = component(&record, CMSIS);
    assert_eq!((s(&cmsis["version"]), s(&cmsis["version_from"])), ("2.3.9", "files"));
    assert!(notes(&out, CMSIS).join(" ").contains("its files state the same version as the supplier SBOM"));
    let used = &record["supplier_sboms"][0];
    assert_eq!((s(&used["package"]), s(&used["from"])), ("STM32CubeF3 1.12.0", "the STM32Cube package folder"));
    assert!(used["problem"].is_null());
    let for_names: Vec<&str> = used["used_for"].as_array().unwrap().iter().map(s).collect();
    assert!(for_names.contains(&HAL) && for_names.contains(&CMSIS) && for_names.contains(&"FreeRTOS-Kernel"), "{for_names:?}");
    let text = summary(&out);
    assert!(text.contains("- Supplier SBOM: STM32CubeF3 1.12.0 by STMicroelectronics NV ("), "{text}");
    assert!(text.contains(&format!("| {HAL} | 1.5.9 | third-party | supplier |")), "{text}");
    assert!(read(out.join("firmware.spdx.json")).contains("supplier SBOM read: STM32CubeF3 1.12.0 (sbom_cdx.json, by STMicroelectronics NV, SHA-256 "));
    assert_valid_spdx(&out);
    // --no-supplier-sboms: as before
    scan(&t, &root, &out, &["--no-supplier-sboms"]);
    assert_eq!(component(&scan_json(&out), HAL)["version"], "1.12.0");
}

#[test]
fn a_supplier_sbom_that_disagrees_with_the_files_sets_no_version() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: --supplier-sbom
    let root = ll_project(&t.p("demo"), Some("STM32Cube FW_F3 V1.12.0"), true);
    // like ST's real SBOM for STM32CubeF3 1.12.0: older driver versions than the package ships
    let sbom = write(t.p("st/sbom_cdx.json"), &st_sbom("1.12.0", "1.5.8", "2.3.8"));
    let out = t.p("out");
    scan(&t, &root, &out, &["--supplier-sbom", &sbom.display().to_string()]);
    let record = scan_json(&out);
    let hal = component(&record, HAL);
    assert_eq!((s(&hal["version"]), s(&hal["version_from"])), ("1.12.0", "ioc"));
    let problem = s(&record["supplier_sboms"][0]["problem"]);
    assert!(problem.contains("STM32F3xx CMSIS 2.3.8 (the files say 2.3.9)") && problem.contains("out of date"), "{problem}");
    assert_eq!(record["supplier_sboms"][0]["from"], "--supplier-sbom");
    assert!(summary(&out).contains("it may be out of date"));
    assert!(notes(&out, CMSIS).join(" ").contains("the supplier SBOM says 2.3.8, its files say 2.3.9; the files' version is kept"));

    // an SBOM of another package version is not used
    let other = write(t.p("st/old.json"), &st_sbom("1.11.0", "1.5.8", "2.3.9"));
    scan(&t, &root, &out, &["--supplier-sbom", &other.display().to_string()]);
    let record = scan_json(&out);
    assert!(s(&record["supplier_sboms"][0]["problem"]).contains("it describes STM32CubeF3 1.11.0, but the .ioc names STM32CubeF3 1.12.0"));
    assert_eq!(component(&record, HAL)["version"], "1.12.0");

    // SPDX is not read as a supplier SBOM, and a missing file is an error
    let spdx = write(t.p("st/sbom.spdx.json"), "{\"spdxVersion\": \"SPDX-2.3\"}");
    let (code, _, err) =
        t.run(&["scan", "--cubeide", &root.display().to_string(), "-o", &out.display().to_string(), "--supplier-sbom", &spdx.display().to_string()]);
    assert_eq!(code, 1);
    assert!(err.contains("an SPDX document; Flashwarden reads supplier SBOMs in CycloneDX JSON"), "{err}");
    let (code, _, err) = t.run(&["scan", "--cubeide", &root.display().to_string(), "-o", &out.display().to_string(), "--supplier-sbom", "nowhere.json"]);
    assert!(code == 1 && err.contains("supplier SBOM not found"), "{err}");
}

#[test]
fn the_stm32cube_packages_own_driver_files_beat_a_stale_sbom() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: the STM32Cube package folder is read
    let root = ll_project(&t.p("demo"), Some("STM32Cube FW_F3 V1.12.0"), true);
    let package = t.p("cube/STM32Cube_FW_F3_V1.12.0");
    write(package.join("sbom_cdx.json"), &st_sbom("1.12.0", "1.5.8", "2.3.9"));
    let hal = package.join("Drivers/STM32F3xx_HAL_Driver");
    write(
        hal.join("Src/stm32f3xx_hal.c"),
        "#define __STM32F3xx_HAL_VERSION_MAIN   (0x01U)\n#define __STM32F3xx_HAL_VERSION_SUB1   (0x05U)\n#define __STM32F3xx_HAL_VERSION_SUB2   (0x09U)\n",
    );
    for rel in ["Inc/stm32f3xx_ll_gpio.h", "Src/stm32f3xx_ll_gpio.c"] {
        write(hal.join(rel), &read(root.join("Drivers/STM32F3xx_HAL_Driver").join(rel)));
    }
    t.use_cube_repository(&t.p("cube"));
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let record = scan_json(&out);
    let row = component(&record, HAL);
    assert_eq!((s(&row["version"]), s(&row["version_from"]), s(&row["evidence"])), ("1.5.9", "package-files", "package"));
    let warnings: Vec<&str> = record["warnings"].as_array().unwrap().iter().map(s).collect();
    assert!(warnings.iter().any(|w| w.contains("SBOM says 1.5.8, but the package's own copy of the driver says 1.5.9")), "{warnings:?}");
    assert!(notes(&out, HAL).join(" ").contains("2 of 2 of your copies of its files are identical to the package's"));
    // your copy differs from the package's: neither is used
    write(hal.join("Src/stm32f3xx_ll_gpio.c"), "/* changed */\n");
    scan(&t, &root, &out, &[]);
    let row = component(&scan_json(&out), HAL).clone();
    assert_eq!(row["version"], "1.12.0");
    assert!(notes(&out, HAL).join(" ").contains("1 of 2 of your copies of its files differ from the package's"));
}

#[test]
fn folders_out_of_scope_are_left_out_unless_in_the_image() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: out_of_scope
    let root = make_project(&t.p("demo"), MAIN_C);
    write(root.join("Tests/test_main.c"), "int test_only(void) { return 3; }\n");
    write(root.join("Tests/test_util.h"), "int test_util(void);\n");
    write(root.join("Tests/test_util.c"), "#include \"test_util.h\"\nint test_util(void) { return 4; }\n");
    compile_project(&root, &["Core/Src/main.c", "Middlewares/FreeRTOS/Source/tasks.c", "Tests/test_main.c", "Tests/test_util.c"], &[]);
    write(root.join("flashwarden.yaml"), "out_of_scope:\n  - path: Tests/\n    reason: unit tests, not in the image\n  - Tools\n  - Middlewares/FreeRTOS\n");
    let out = t.p("out");
    assert_eq!(scan(&t, &root, &out, &[]), 0);
    let rows = evidence(&out);
    assert!(!rows.keys().any(|k| k.contains("test_")), "{:?}", rows.keys());
    assert!(rows.contains_key("tasks.c")); // in the image: kept
    let record = scan_json(&out);
    let scope = record["out_of_scope"].as_array().unwrap();
    assert_eq!((s(&scope[0]["folder"]), scope[0]["left_out"].as_u64(), scope[0]["kept"].as_u64()), ("Tests/", Some(3), Some(0)));
    assert_eq!(scope[2]["kept"].as_u64(), Some(2));
    let warnings: Vec<&str> = record["warnings"].as_array().unwrap().iter().map(s).collect();
    assert!(warnings.contains(&"out_of_scope Tools: no compiled file is in it"), "{warnings:?}");
    assert!(warnings.iter().any(|w| w.starts_with("out_of_scope Middlewares/FreeRTOS: 2 of its compiled file(s) are in the image")), "{warnings:?}");
    let text = summary(&out);
    assert!(text.contains("## Left out of scope") && text.contains("| Tests/ | unit tests, not in the image | 3 | 0 |"), "{text}");
    assert!(read(out.join("firmware.spdx.json")).contains("out of scope (flashwarden.yaml): Tests/ (unit tests, not in the image): 3 compiled file(s)"));
    assert_valid_spdx(&out);
    // bad entries are errors
    write(root.join("flashwarden.yaml"), "out_of_scope:\n  - path: Tests/\n    why: x\n");
    let (code, _, err) = t.run(&["scan", "--cubeide", &root.display().to_string(), "-o", &out.display().to_string()]);
    assert!(code == 1 && err.contains("unknown keys: why (allowed: path, reason)"), "{err}");
}

#[test]
fn a_binary_only_library_recorded_in_the_library_list() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: library --archive and binary-only components
    let root = f3_project(&t.p("Application"), "");
    let blob = root.join("Lib/blob.o");
    let (code, stdout, err) = t.run(&[
        "library",
        "vendor-blob",
        "--archive",
        &blob.display().to_string(),
        "--version",
        "2.0.1",
        "--supplier",
        "Vendor Inc",
        "--license",
        "LicenseRef-Vendor",
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(stdout.contains("vendor-blob: recorded 1 file(s), 1 new hash(es)"), "{stdout}");
    let file = read(t.config().join("libraries/vendor-blob.yaml"));
    assert!(file.contains("archives:") && file.contains(&format!("blob.o: {}", sha256(&blob))) && !file.contains("folders"), "{file}");
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let record = scan_json(&out);
    let row = component(&record, "vendor-blob");
    assert_eq!((s(&row["version"]), s(&row["category"]), s(&row["evidence"])), ("2.0.1", "prebuilt", "declared"));
    assert_eq!((row["binary_only"].as_bool(), s(&row["declared_by"]), s(&row["sha256"])), (Some(true), "library list", sha256(&blob).as_str()));
    let text = summary(&out);
    assert!(text.contains("## Binary-only components"), "{text}");
    assert!(text.lines().any(|l| l.starts_with("| vendor-blob | blob.o | ") && l.contains("| 2.0.1 | library list | ")), "{text}");
    let sbom = read(out.join("firmware.spdx.json"));
    assert!(sbom.contains("binary only (library list): its source is not part of the build"));
    assert_eq!(declared(&out, "vendor-blob"), "LicenseRef-Vendor");
    assert_valid_spdx(&out);
    // another build of it, by the same name, is warned about and not named
    write(root.join("Lib/blob.c"), "int blob(void) { return 13; }\n");
    sh(&root.join("Lib"), "arm-none-eabi-gcc", &["-ffunction-sections", "-c", "blob.c", "-o", "blob.o"]);
    compile_project(&root, F3_SOURCES, &[&root.parent().unwrap().join("tc/arm-none-eabi/lib/crti.o").display().to_string(), &blob.display().to_string()]);
    scan(&t, &root, &out, &[]);
    let record = scan_json(&out);
    assert!(record["components"].as_array().unwrap().iter().all(|c| c["name"] != "vendor-blob"));
    let warnings: Vec<&str> = record["warnings"].as_array().unwrap().iter().map(s).collect();
    assert!(warnings.iter().any(|w| w.starts_with("blob.o: named like the archive your library list records for vendor-blob")), "{warnings:?}");
}

#[test]
fn an_opaque_entry_finds_its_linked_binary_by_sha256() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.5.2: matched by SHA-256; binary-only components are marked
    let root = f3_project(&t.p("Application"), "");
    let sha = sha256(&root.join("Lib/blob.o"));
    write(root.join("flashwarden.yaml"), &format!("opaque:\n  - name: Vendor blob\n    version: \"3.1\"\n    sha256: \"{sha}\"\n    shipped: in-image\n"));
    let out = t.p("out");
    scan(&t, &root, &out, &[]);
    let record = scan_json(&out);
    let row = component(&record, "Vendor blob");
    assert_eq!((s(&row["category"]), s(&row["version"]), s(&row["declared_by"])), ("prebuilt", "3.1", "flashwarden.yaml"));
    assert!(record["components"].as_array().unwrap().iter().all(|c| c["name"] != "blob.o"));
}
