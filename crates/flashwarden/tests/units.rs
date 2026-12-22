// SPDX-License-Identifier: Apache-2.0
//! Tests of the library's parts: settings and library files as they are
//! loaded, component detection, upstream fingerprints, and the parsers the
//! check uses. Ported from the Python release's tests.

use std::path::{Path, PathBuf};

use flashwarden::identify::{self, Found};
use flashwarden::{check, compiledb, fingerprints, libraries, quality, settings};
use indexmap::IndexMap;
use serde_json::json;

const SHA: &str = "abababababababababababababababababababababababababababababababab";

fn tmp() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().canonicalize().unwrap();
    (dir, path)
}

fn write(path: impl AsRef<Path>, text: &str) -> PathBuf {
    let path = path.as_ref();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
    path.to_path_buf()
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn config(dir: &Path, text: &str) -> flashwarden::Result<settings::Config> {
    settings::load_config(Some(&write(dir.join("flashwarden.yaml"), text)))
}

fn error_of<T: std::fmt::Debug>(result: flashwarden::Result<T>) -> String {
    result.unwrap_err().to_string()
}

fn none() -> IndexMap<PathBuf, Found> {
    IndexMap::new()
}

// --- settings

#[test]
fn opaque_entries_are_checked_when_loaded() {
    let (_d, t) = tmp();
    let good = config(
        &t,
        &format!(
            "opaque:\n  - name: BLE stack\n    version: '1.17.0'\n    sha256: {}\n    shipped: separately\n    support_end: 2028-12-31\n",
            SHA.to_uppercase()
        ),
    )
    .unwrap();
    assert_eq!(good.opaque[0].sha256.as_deref(), Some(SHA));
    assert_eq!(good.opaque[0].support_end.as_deref(), Some("2028-12-31"));
    let ones = "1".repeat(64);
    for (body, message) in [
        ("    sha256: 'abc'\n    shipped: separately\n".to_string(), "64 hexadecimal"),
        (format!("    sha256: {SHA}\n"), "'shipped' must be"),
        ("    shipped: separately\n".to_string(), "sha256, or the file"),
        (format!("    sha256: {SHA}\n    shipped: separately\n    version: 1.10\n"), "quotes"),
        (format!("    sha256: {SHA}\n    shipped: separately\n    support_end: soon\n"), "YYYY-MM-DD"),
        (format!("    sha256: {SHA}\n    shipped: separately\n    colour: red\n"), "unknown keys"),
        (format!("    sha256: {ones}\n    shipped: separately\n"), "in quotes"),
    ] {
        let error = error_of(config(&t, &format!("opaque:\n  - name: blob\n{body}")));
        assert!(error.contains(message), "{message}: {error}");
    }
}

#[test]
fn vendored_entries_need_a_path_and_a_name() {
    let (_d, t) = tmp();
    assert!(error_of(config(&t, "vendored:\n  - name: acme\n")).contains("'path' is required"));
    assert!(error_of(config(&t, "vendored:\n  - path: lib/acme\n")).contains("'name' is required"));
}

#[test]
fn copyright_holders_setting_is_checked() {
    let (_d, t) = tmp();
    assert!(error_of(config(&t, "copyright_holders: [1, 2]\n")).contains("copyright_holders"));
    assert_eq!(config(&t, "copyright_holders: Acme\n").unwrap().copyright_holders, ["Acme"]);
}

#[test]
fn origin_of_a_copy_is_checked_when_loaded() {
    let (_d, t) = tmp();
    let base = "vendored:\n  - path: lib/c_lib\n    name: c_lib\n    source: https://x.example/c_lib\n";
    for (value, expected) in [("'2021'", "2021"), ("'2021-03'", "2021-03"), ("2021-03-04", "2021-03-04")] {
        let loaded = config(&t, &format!("{base}    copied_on: {value}\n")).unwrap();
        let v = &loaded.vendored[0];
        assert_eq!((v.copied_on.as_deref(), v.source.as_deref()), (Some(expected), Some("https://x.example/c_lib")));
    }
    for value in ["March 2021", "'2021-13'", "'21-03'"] {
        assert!(error_of(config(&t, &format!("{base}    copied_on: {value}\n"))).contains("copied_on must be a date"), "{value}");
    }
}

#[test]
fn example_files_load() {
    let here = repo_root();
    let defaults = libraries::load_defaults(&here.join("defaults.example.yaml")).unwrap();
    assert_eq!(defaults.license.as_deref(), Some("LicenseRef-Proprietary"));
    let example = libraries::load(&[here.join("library.example.yaml")]).unwrap().remove(0);
    assert_eq!(example.name, "c_lib");
    assert_eq!(example.files["ctr_lib/ramp/ramp.h"].len(), 2);
    assert_eq!(settings::load_config(Some(&here.join("flashwarden.example.yaml"))).unwrap().supplier.as_deref(), Some("Acme"));
}

#[test]
fn defaults_file_is_checked() {
    let (_d, t) = tmp();
    assert!(error_of(libraries::load_defaults(&write(t.join("d.yaml"), "suplier: Acme\n"))).contains("unknown keys: suplier"));
    assert!(error_of(libraries::load_defaults(&write(t.join("d.yaml"), "license: 'closed, all rights'\n"))).contains("SPDX licence expression"));
    let loaded = libraries::load_defaults(&write(t.join("d.yaml"), "supplier: Acme\nlibraries: [team/libs]\n")).unwrap();
    assert_eq!(loaded.supplier.as_deref(), Some("Acme"));
    assert_eq!(loaded.libraries, Some(vec![t.join("team/libs")]));
    assert!(loaded.contact.is_none() && loaded.license.is_none() && loaded.copyright_holders.is_none());
}

/// One test, as it changes XDG_CONFIG_HOME for this process.
#[test]
fn config_folders() {
    let (_d, t) = tmp();
    std::env::set_var("XDG_CONFIG_HOME", &t);
    assert_eq!(libraries::config_dir(), t.join("flashwarden"));
    let new = t.join("flashwarden");
    let old = t.join("mcusbom");
    assert_eq!(libraries::active_config_dir(), (new.clone(), false));
    std::fs::create_dir(&old).unwrap();
    assert_eq!(libraries::active_config_dir(), (old, true));
    std::fs::create_dir(&new).unwrap();
    assert_eq!(libraries::active_config_dir(), (new, false));
    std::env::remove_var("XDG_CONFIG_HOME");
    let home = PathBuf::from(std::env::var_os("HOME").unwrap());
    assert_eq!(libraries::config_dir(), home.join(".config/flashwarden"));
}

// --- finding components

#[test]
fn mcuboot_version_is_not_taken_from_release_notes() {
    let (_d, t) = tmp();
    let source = write(t.join("mcuboot/boot/bootutil/src/loader.c"), "");
    write(t.join("mcuboot/docs/release-notes.md"), "## Version 9.9.9\n");
    let found = identify::find_component(&source, &none(), &none()).unwrap();
    assert!(found.version.is_none() && found.evidence.contains("9.9.9"));
}

fn explicit(root: &Path, key: &str, name: &str, version: Option<&str>) -> IndexMap<PathBuf, Found> {
    let mut found = Found::new(key, name, root).identity("settings").version(version.map(String::from));
    found.explicit = true;
    IndexMap::from([(root.to_path_buf(), found)])
}

#[test]
fn explicit_root_names_the_tree_and_keeps_what_its_files_say() {
    let (_d, t) = tmp();
    let root = t.join("FreeRTOS");
    write(root.join("include/task.h"), "#define tskKERNEL_VERSION_NUMBER \"V10.3.1\"\n");
    let source = write(root.join("tasks.c"), "");
    let mut declared = explicit(&root, "vendored-rtos", "our-rtos", None);
    declared[0].supplier = Some("Us".into());
    let found = identify::find_component(&source, &none(), &declared).unwrap();
    assert_eq!((found.name.as_str(), found.version.as_deref(), found.version_from.as_deref()), ("our-rtos", Some("10.3.1"), Some("files")));
    assert!(found.cpe.as_deref().unwrap().starts_with("cpe:2.3:a:amazon:freertos:10.3.1:"));
    let pinned = identify::find_component(&source, &none(), &explicit(&root, "vendored-rtos", "our-rtos", Some("10.4.0"))).unwrap();
    assert_eq!(pinned.version.as_deref(), Some("10.4.0"));
    assert!(pinned.cpe.as_deref().unwrap().contains(":10.4.0:"));
    assert!(pinned.evidence.contains("10.3.1") && !pinned.purl.unwrap_or_default().contains('@'));
}

#[test]
fn explicit_root_does_not_hide_a_library_bundled_inside_it() {
    let (_d, t) = tmp();
    let bundle = t.join("third_party/acme");
    write(bundle.join("mbedtls/include/mbedtls/build_info.h"), "#define MBEDTLS_VERSION_STRING \"3.6.2\"\n");
    let inner = write(bundle.join("mbedtls/library/aes.c"), "");
    let outer = write(bundle.join("src/acme.c"), "");
    let declared = explicit(&bundle, "vendored-acme", "acme", None);
    assert_eq!(identify::find_component(&inner, &none(), &declared).unwrap().name, "Mbed TLS");
    assert_eq!(identify::find_component(&outer, &none(), &declared).unwrap().name, "acme");
    assert_eq!(identify::find_component(&outer, &none(), &none()).unwrap().identity_from, "location");
    // the 0.2.0 guess
}

const FREERTOS_CONFIG: &str = "/* USER CODE BEGIN Header */\n/*\n * FreeRTOS Kernel V10.0.1\n * Copyright (C) 2017 Amazon.com, Inc. or its affiliates.  All Rights Reserved.\n * Permission is hereby granted, free of charge, to any person obtaining a copy\n */\n/* USER CODE END Header */\n#define configUSE_PREEMPTION 1\n";

#[test]
fn configuration_templates_are_recognised() {
    let (_d, t) = tmp();
    assert_eq!(identify::config_template(&write(t.join("a/FreeRTOSConfig.h"), FREERTOS_CONFIG)).as_deref(), Some("FreeRTOS"));
    // Written from scratch: no FreeRTOS header, so it is plain code of yours.
    assert_eq!(identify::config_template(&write(t.join("b/FreeRTOSConfig.h"), "#define configUSE_PREEMPTION 1\n")), None);
    assert_eq!(identify::config_template(&write(t.join("c/config.h"), FREERTOS_CONFIG)), None);
}

// --- library lists

fn h(c: char) -> String {
    c.to_string().repeat(64)
}

fn lib(t: &Path, files: &[(&str, char)], name: &str) -> libraries::Library {
    libraries::Library {
        name: name.into(),
        folders: vec![name.into()],
        declared_in: t.join(format!("{name}.yaml")),
        version: None,
        supplier: None,
        license: None,
        purl: None,
        cpe: None,
        source: None,
        copied_on: None,
        repo: None,
        commit: None,
        modified: Vec::new(),
        files: files.iter().map(|(k, c)| (k.to_string(), vec![h(*c)])).collect(),
        folder_sha256: Vec::new(),
        archives: IndexMap::new(),
    }
}

fn hashes(project: &Path, files: &[(&str, char)]) -> IndexMap<PathBuf, String> {
    files.iter().map(|(k, c)| (project.join(k), h(*c))).collect()
}

#[test]
fn library_found_by_folder_name() {
    let (_d, t) = tmp();
    let project = t.join("proj");
    let mut warnings = Vec::new();
    let found = libraries::find(
        &[lib(&t, &[], "c_lib")],
        &hashes(&project, &[("third_party/c_lib/ctr_lib/ramp/ramp.c", 'a'), ("Core/Src/main.c", 'b')]),
        &project,
        &mut warnings,
    );
    assert_eq!(found.iter().map(|m| (m.root.clone(), m.by_folder)).collect::<Vec<_>>(), [(project.join("third_party/c_lib"), true)]);
    assert!(warnings.is_empty());
}

#[test]
fn library_found_by_hashes_in_a_renamed_folder() {
    let (_d, t) = tmp();
    let project = t.join("proj");
    let recorded = lib(&t, &[("ctr_lib/ramp/ramp.c", 'a'), ("ctr_lib/ramp/ramp.h", 'b'), ("ctr_lib/sys.h", 'c')], "c_lib");
    let files = hashes(
        &project,
        &[("Libs/control/ctr_lib/ramp/ramp.c", 'a'), ("Libs/control/ctr_lib/ramp/ramp.h", 'b'), ("Libs/control/ctr_lib/sys.h", 'd'), ("Core/Src/main.c", 'e')],
    );
    let found = libraries::find(&[recorded], &files, &project, &mut Vec::new());
    assert_eq!(found.len(), 1);
    let m = &found[0];
    assert!(m.root == project.join("Libs/control") && !m.by_folder);
    assert_eq!((m.same, m.total), (2, 3));
    assert!(m.how().contains("2 of 3 compiled file(s) match recorded hashes"));
}

#[test]
fn library_files_moved_around_are_still_found() {
    let (_d, t) = tmp();
    let project = t.join("proj");
    let recorded = lib(&t, &[("ctr_lib/ramp/ramp.c", 'a'), ("ctr_lib/ramp/ramp.h", 'b')], "c_lib");
    let found =
        libraries::find(&[recorded], &hashes(&project, &[("Middlewares/ctrl/ramp.c", 'a'), ("Middlewares/ctrl/ramp.h", 'b')]), &project, &mut Vec::new());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].root, project.join("Middlewares/ctrl"));
}

#[test]
fn one_matching_file_among_many_is_not_a_library() {
    let (_d, t) = tmp();
    let project = t.join("proj");
    let recorded = lib(&t, &[("ramp.c", 'a'), ("ramp.h", 'b')], "c_lib");
    let files = hashes(&project, &[("Core/Src/ramp.c", 'a'), ("Core/Src/main.c", 'c'), ("Core/Src/io.c", 'd')]);
    assert!(libraries::find(std::slice::from_ref(&recorded), &files, &project, &mut Vec::new()).is_empty());
    // A library never takes the whole project, even when every file matches.
    assert!(libraries::find(&[recorded], &hashes(&project, &[("ramp.c", 'a'), ("ramp.h", 'b')]), &project, &mut Vec::new()).is_empty());
}

#[test]
fn library_by_folder_name_whose_files_match_no_recorded_hash_is_flagged() {
    let (_d, t) = tmp();
    let project = t.join("proj");
    let recorded = lib(&t, &[("ctr_lib/ramp/ramp.c", 'a')], "c_lib");
    let mut warnings = Vec::new();
    let found = libraries::find(&[recorded], &hashes(&project, &[("x/c_lib/ctr_lib/ramp/ramp.c", 'e')]), &project, &mut warnings);
    assert_eq!(found.len(), 1);
    assert!(found[0].by_folder && found[0].same == 0);
    assert!(warnings[0].contains("c_lib: found by its folder name, but none of its 1 compiled file(s) match"));
}

#[test]
fn library_files_are_checked_when_loaded() {
    let (_d, t) = tmp();
    let folder = t.join("libs");
    write(
        folder.join("c_lib.yaml"),
        &format!(
            "name: c_lib\nsource: https://git.example.org/c_lib\ncopied_on: '2021-03'\nlicense: LicenseRef-Proprietary\nfiles:\n  ctr_lib/ramp/ramp.c: '{}'\n",
            h('a')
        ),
    );
    write(folder.join("team.yml"), "libraries:\n  - name: ntc_lib\n    folders: [ntc_lib, ntc]\n");
    write(folder.join("notes.txt"), "not a library\n");
    let found: IndexMap<String, libraries::Library> =
        libraries::load(std::slice::from_ref(&folder)).unwrap().into_iter().map(|l| (l.name.clone(), l)).collect();
    assert_eq!(found["c_lib"].folders, ["c_lib"]);
    assert_eq!(found["c_lib"].copied_on.as_deref(), Some("2021-03"));
    assert_eq!(found["c_lib"].files, IndexMap::from([("ctr_lib/ramp/ramp.c".to_string(), vec![h('a')])]));
    assert_eq!(found["ntc_lib"].folders, ["ntc_lib", "ntc"]);
    write(folder.join("dup.yaml"), "name: C_LIB\n");
    assert!(error_of(libraries::load(std::slice::from_ref(&folder))).contains("described twice"));
    for (text, error) in [
        ("name: x\nfiles:\n  a.c: '12'\n".to_string(), "SHA-256"),
        ("name: x\nfolders: [a/b]\n".to_string(), "no slashes"),
        ("name: x\ncopied_on: March\n".to_string(), "copied_on"),
        (format!("name: x\nfiles:\n  ../a.c: '{}'\n", h('a')), "inside the library"),
        ("name: x\nlicence: MIT\n".to_string(), "unknown keys"),
    ] {
        let message = error_of(libraries::load(&[write(t.join("bad.yaml"), &text)]));
        assert!(message.contains(error), "{error}: {message}");
    }
    assert!(error_of(libraries::load(&[t.join("missing")])).contains("not found"));
}

// --- 0.5.1: modified copies, folder drift, upstream records in library files

#[test]
fn changed_and_unrecorded_compiled_files_of_a_copy() {
    let (_d, t) = tmp();
    let project = t.join("proj");
    let recorded = lib(&t, &[("ctr_lib/ramp/ramp.c", 'a'), ("ctr_lib/ramp/ramp.h", 'b'), ("ctr_lib/sys.h", 'c')], "c_lib");
    let files = hashes(
        &project,
        &[("x/c_lib/ctr_lib/ramp/ramp.c", 'a'), ("x/c_lib/ctr_lib/ramp/ramp.h", 'z'), ("x/c_lib/ctr_lib/new.c", 'y'), ("x/c_lib/ctr_lib/sys.h", 'c')],
    );
    let found = libraries::find(&[recorded], &files, &project, &mut Vec::new());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].changed, ["ctr_lib/ramp/ramp.h"]);
    assert_eq!(found[0].unrecorded, ["ctr_lib/new.c"]);
}

#[test]
fn folder_drift_against_the_library_list() {
    let (_d, t) = tmp();
    let root = t.join("c_lib");
    write(root.join("ramp.c"), "int ramp;\n");
    write(root.join("ramp.h"), "int ramp(void);\n");
    write(root.join(".git/x.c"), "hidden\n");
    write(root.join("README"), "not code\n");
    let files = libraries::code_files(&root).unwrap();
    assert_eq!(files.keys().collect::<Vec<_>>(), ["ramp.c", "ramp.h"]);
    let digest = libraries::folder_digest(&files);
    let mut recorded =
        libraries::Library { name: "c_lib".into(), files: files.iter().map(|(k, v)| (k.clone(), vec![v.clone()])).collect(), ..Default::default() };
    // Recorded from evidence (no folder digest): unchanged files are no news.
    let d = libraries::drift(&recorded, &root).unwrap();
    assert!(!d.changed_since_recorded() && !d.whole_folder);
    assert_eq!(d.short(), "no recorded file changed");
    // Recorded with its folder: the same folder is "unchanged".
    recorded.folder_sha256 = vec![digest.clone()];
    let d = libraries::drift(&recorded, &root).unwrap();
    assert!(d.same_as_recorded && d.digest == digest);
    assert_eq!(d.short(), "unchanged");
    // A changed file, an added one and a removed one.
    write(root.join("ramp.c"), "int ramp = 2;\n");
    write(root.join("extra.h"), "#define X 1\n");
    std::fs::remove_file(root.join("ramp.h")).unwrap();
    let d = libraries::drift(&recorded, &root).unwrap();
    assert!(d.changed_since_recorded());
    assert_eq!((d.changed.clone(), d.added.clone(), d.missing.clone()), (vec!["ramp.c".to_string()], vec!["extra.h".to_string()], vec!["ramp.h".to_string()]));
    assert_eq!(d.short(), "1 changed, 1 added, 1 missing");
    assert_eq!(d.detail(), "1 changed (ramp.c), 1 added (extra.h), 1 missing (ramp.h)");
    // Without the folder digest only the changed file counts.
    recorded.folder_sha256.clear();
    let d = libraries::drift(&recorded, &root).unwrap();
    assert_eq!(d.short(), "1 changed");
    assert!(d.added.is_empty() && d.missing.is_empty());
}

#[test]
fn library_files_take_the_upstream_keys_of_0_5_1() {
    let (_d, t) = tmp();
    let text =
        format!("name: c_lib\nrepo: https://github.com/acme/c_lib.git\ncommit: 9462AD85E7AB\nmodified: [ctr_lib/ramp/ramp.c]\nfolder_sha256: ['{}']\n", h('f'));
    let found = libraries::load(&[write(t.join("c_lib.yaml"), &text)]).unwrap();
    assert_eq!(found[0].repo.as_deref(), Some("https://github.com/acme/c_lib.git"));
    assert_eq!(found[0].commit.as_deref(), Some("9462ad85e7ab"));
    assert_eq!(found[0].modified, ["ctr_lib/ramp/ramp.c"]);
    assert_eq!(found[0].folder_sha256, [h('f')]);
    for (text, error) in [
        ("name: x\ncommit: main\n".to_string(), "git commit hash"),
        ("name: x\nfolder_sha256: ['12']\n".to_string(), "folder_sha256"),
        ("name: x\nmodified: {a: 1}\n".to_string(), "modified"),
    ] {
        let message = error_of(libraries::load(&[write(t.join("bad.yaml"), &text)]));
        assert!(message.contains(error), "{error}: {message}");
    }
    // Written back the way it was read.
    let entry = libraries::Entry {
        name: "c_lib".into(),
        repo: found[0].repo.clone(),
        commit: found[0].commit.clone(),
        modified: found[0].modified.clone(),
        folder_sha256: found[0].folder_sha256.clone(),
        files: IndexMap::from([("ctr_lib/ramp/ramp.c".to_string(), vec![h('a')])]),
        ..Default::default()
    };
    let path = t.join("out/c_lib.yaml");
    libraries::write_library(&path, &entry).unwrap();
    let back = libraries::load(&[path]).unwrap();
    assert_eq!(
        (back[0].commit.clone(), back[0].modified.clone(), back[0].folder_sha256.clone()),
        (found[0].commit.clone(), found[0].modified.clone(), found[0].folder_sha256.clone())
    );
}

// --- upstream fingerprints

const BSD3: &str = "/*\n * FreeModbus Libary: A portable Modbus implementation for Modbus ASCII/RTU.\n * Copyright (c) 2006-2018 Christian Walter <cwalter@embedded-solutions.at>\n * All rights reserved.\n *\n * Redistribution and use in source and binary forms, with or without\n * modification, are permitted provided that the following conditions\n * are met:\n * 3. The name of the author may not be used to endorse or promote products\n *    derived from this software without specific prior written permission.\n */\n";

/// Each step's files, and the tag it gets.
type Step = (Vec<(&'static str, String)>, Option<&'static str>);

fn upstream_steps() -> Vec<Step> {
    let mb = |n: i32| format!("{BSD3}#include \"include/mb.h\"\nint mb(void) {{ return {n}; }}\n");
    vec![
        (
            vec![
                ("modbus/mb.c", mb(1)),
                ("modbus/include/mb.h", format!("{BSD3}int mb(void);\n")),
                ("modbus/rtu/mbrtu.c", format!("{BSD3}int rtu(void) {{ return 1; }}\n")),
                ("modbus/rtu/mbcrc.c", format!("{BSD3}int crc(void) {{ return 1; }}\n")),
            ],
            Some("v1.5"),
        ),
        (vec![("modbus/rtu/mbcrc.c", format!("{BSD3}int crc(void) {{ return 2; }}\n"))], Some("v1.6")),
        (vec![("modbus/mb.c", mb(3))], None),
    ]
}

fn have_git() -> bool {
    std::process::Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success())
}

/// A small upstream repository and its fingerprints.
fn upstream(t: &Path) -> (PathBuf, serde_json::Value) {
    let root = t.join("upstream");
    std::fs::create_dir_all(&root).unwrap();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git").arg("-C").arg(&root).args(args).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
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
    let package = fingerprints::build_package(&root, "FreeModbus", Some("https://example.org/freemodbus"), "HEAD").unwrap();
    (root, package)
}

fn copy_of(step: usize, edit: &dyn Fn(String) -> String) -> Vec<(String, Vec<u8>)> {
    let mut state: IndexMap<&str, String> = IndexMap::new();
    for (files, _) in upstream_steps().into_iter().take(step + 1) {
        for (name, text) in files {
            state.insert(name, text);
        }
    }
    state.into_iter().map(|(n, t)| (n.to_string(), edit(t).into_bytes())).collect()
}

fn as_package(value: &serde_json::Value, t: &Path) -> fingerprints::Package {
    let file = t.join("one.json.gz");
    fingerprints::write(&file, &IndexMap::from([("freemodbus".to_string(), value.clone())])).unwrap();
    fingerprints::load(&[file], false).unwrap().shift_remove("freemodbus").unwrap()
}

#[test]
fn fingerprints_place_a_copy_in_upstream_history() {
    if !have_git() {
        return;
    }
    let (_d, t) = tmp();
    let (_, value) = upstream(&t);
    assert_eq!(value["releases"], json!({"v1.5": 0, "v1.6": 1}));
    let package = as_package(&value, &t);
    let same = |x: String| x;
    let exact = fingerprints::match_copy(&package, "freemodbus", &copy_of(0, &same)).unwrap();
    assert!(exact.confident() && exact.version().as_deref() == Some("1.5") && exact.identical == 4);
    // Include paths rewritten, comments dropped, Windows line endings: same code.
    let rewrite = |x: String| x.replace("#include \"include/mb.h\"", "#include \"mb.h\"").replace(BSD3, "").replace('\n', "\r\n");
    let edited = fingerprints::match_copy(&package, "freemodbus", &copy_of(1, &rewrite)).unwrap();
    assert!(edited.version().as_deref() == Some("1.6") && edited.same_code >= 1);
    let later = fingerprints::match_copy(&package, "freemodbus", &copy_of(2, &same)).unwrap();
    assert!(later.confident() && later.version().is_none() && later.before.as_deref() == Some("v1.6"));
    assert!(later.describe().contains("after release v1.6"));
    // Most files edited: no version is named.
    let changed = fingerprints::match_copy(&package, "freemodbus", &copy_of(0, &|x| x + "int mine;\n")).unwrap();
    assert!(!changed.confident() && changed.version().is_none() && changed.changed == 4);
    assert!(changed.describe().contains("none of the 4 file(s) matches"));
}

#[test]
fn fingerprint_files_round_trip_and_are_checked() {
    if !have_git() {
        return;
    }
    let (_d, t) = tmp();
    let (_, value) = upstream(&t);
    let target = t.join("prints.json.gz");
    fingerprints::write(&target, &IndexMap::from([("freemodbus".to_string(), value)])).unwrap();
    let loaded = fingerprints::load(std::slice::from_ref(&target), false).unwrap();
    assert_eq!(loaded["freemodbus"].releases, [("v1.5".to_string(), 0), ("v1.6".to_string(), 1)]);
    assert_eq!(loaded["freemodbus"].from, "prints.json.gz");
    let bad = write(t.join("bad.json"), "{\"format\": \"other\"}");
    assert!(error_of(fingerprints::load(&[bad], false)).contains("not a Flashwarden fingerprint file"));
}

#[test]
fn bundled_fingerprints_cover_freemodbus_and_libopencm3() {
    let bundled = fingerprints::load(&[], true).unwrap();
    assert_eq!(bundled["freemodbus"].releases, [("1.6.0".to_string(), 1)]);
    assert!(bundled["libopencm3"].releases.iter().any(|(tag, _)| tag == "v0.8.0"));
    assert_eq!(bundled["libopencm3"].repo.as_deref(), Some("https://github.com/libopencm3/libopencm3"));
    assert!(bundled["libopencm3"].files.iter().take(50).all(|e| e.1.len() == 16));
    assert_eq!(bundled["freemodbus"].from, "bundled with Flashwarden");
}

#[test]
fn old_fingerprint_files_are_still_read() {
    let (_d, t) = tmp();
    let target = t.join("old.json.gz");
    let text =
        json!({"format": "mcusbom-fingerprints/1", "packages": {"freemodbus": {"releases": {"v1.6": 0}, "commits": [], "paths": [], "files": []}}}).to_string();
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, text.as_bytes()).unwrap();
    std::fs::write(&target, encoder.finish().unwrap()).unwrap();
    assert_eq!(fingerprints::load(&[target], false).unwrap()["freemodbus"].releases, [("v1.6".to_string(), 0)]);
}

// --- the check's policy and parsers

#[test]
fn default_policy_and_example_file_agree() {
    let example = check::load_policy(Some(&repo_root().join("flashwarden-check.example.yaml"))).unwrap();
    let default = check::load_policy(None).unwrap();
    let shown = |mut p: check::Policy| {
        p.config = None;
        p.base = None;
        format!("{p:?}")
    };
    assert_eq!(shown(example), shown(default));
}

#[test]
fn policy_rejects_unknown_keys() {
    let (_d, t) = tmp();
    let path = write(t.join("flashwarden-check.yaml"), "fail_on:\n  warnings: 3\n");
    assert!(error_of(check::load_policy(Some(&path))).contains("unknown setting 'warnings'"));
}

#[test]
fn compiler_findings_resolve_against_the_build_folder() {
    let (_d, t) = tmp();
    let log = "../Core/Src/led.c:22:9: warning: unused variable 'x' [-Wunused-variable]\n../Core/Src/main.c:3:1: error: expected ';' before '}' token\nmake: *** [Core/Src/subdir.mk:19: Core/Src/main.o] Error 1\n";
    let found = quality::compiler_findings(log, &t.join("Release"));
    let short: Vec<(&str, &str, Option<u64>)> = found.iter().map(|f| (f.rule.as_str(), f.severity.as_str(), f.line)).collect();
    assert_eq!(short, [("-Wunused-variable", "warning", Some(22)), ("error", "error", Some(3))]);
    assert_eq!(found[0].file.as_deref(), Some(t.join("Core/Src/led.c").to_str().unwrap()));
}

#[test]
fn clang_tidy_paths_are_relative_to_the_build_folder() {
    let (_d, t) = tmp();
    let text = "../Core/Src/main.c:24:5: warning: function 'busy' has cognitive complexity of 15 (threshold 5) [readability-function-cognitive-complexity]\n../Core/Src/main.c:27:5: note: +1, including nesting penalty of 0\n/abs/x.c:1:2: warning: narrowing [bugprone-narrowing-conversions,cppcoreguidelines-narrowing-conversions]\n";
    let found = quality::clang_tidy_findings(text, &t.join("Release"));
    let short: Vec<(&str, &str)> = found.iter().map(|f| (f.tool.as_str(), f.rule.as_str())).collect();
    assert_eq!(short, [("complexity", "readability-function-cognitive-complexity"), ("clang-tidy", "bugprone-narrowing-conversions")]);
    assert_eq!(found[0].file.as_deref(), Some(t.join("Core/Src/main.c").to_str().unwrap()));
    assert_eq!(found[1].file.as_deref(), Some("/abs/x.c"));
}

#[test]
fn cppcheck_xml() {
    let (_d, t) = tmp();
    let xml = write(
        t.join("c.xml"),
        r#"<?xml version="1.0"?><results version="2"><errors>
<error id="arrayIndexOutOfBounds" severity="error" msg="Array 'a[4]' accessed at index 4.">
  <location file="/p/a.c" line="25" column="8"/><location file="/p/a.c" line="20" column="1"/>
</error>
<error id="misra-c2012-8.4" severity="style"
  msg="misra violation (use --rule-texts=&lt;file&gt; to get proper output)">
  <location file="/p/a.c" line="19" column="5"/></error>
<error id="missingIncludeSystem" severity="information" msg="x"/>
</errors></results>"#,
    );
    let found = quality::cppcheck_findings(&xml).unwrap();
    let short: Vec<(&str, &str, Option<u64>)> = found.iter().map(|f| (f.tool.as_str(), f.rule.as_str(), f.line)).collect();
    assert_eq!(short, [("cppcheck", "arrayIndexOutOfBounds", Some(25)), ("misra", "misra-c2012-8.4", Some(19))]);
    assert_eq!(found[1].message, "MISRA C:2012 rule 8.4");
}

#[test]
fn stack_usage_files() {
    let (_d, t) = tmp();
    write(t.join("Release/Core/Src/main.su"), "../Core/Src/main.c:9:5:main\t24\tstatic\n../Core/Src/main.c:30:6:work\t64\tdynamic,bounded\n");
    let mut rows: Vec<(String, u64, String)> = quality::stack_usage(&t.join("Release")).into_iter().map(|r| (r.function, r.bytes, r.kind)).collect();
    rows.sort();
    assert_eq!(rows, [("main".to_string(), 24, "static".to_string()), ("work".to_string(), 64, "dynamic,bounded".to_string())]);
}

#[test]
fn baseline_key_ignores_numbers_and_lines() {
    let (_d, t) = tmp();
    let file = Some(t.join("src/a.c").display().to_string());
    let a = quality::Finding::new("cppcheck", "arrayIndexOutOfBounds", "error", "Array 'arr[4]' accessed at index 4").at(file.clone(), Some(25), None);
    let b = quality::Finding::new("cppcheck", "arrayIndexOutOfBounds", "error", "Array 'arr[8]' accessed at index 8").at(file, Some(90), None);
    assert_eq!(quality::baseline_key(&a, &t), quality::baseline_key(&b, &t));
    assert!(quality::baseline_key(&a, &t).contains("src/a.c"));
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

#[test]
fn path_map_is_guessed_applied_and_put_back() {
    let (_d, t) = tmp();
    let demo = t.join("f3-demo");
    copy_tree(&repo_root().join("examples/cubeide-f3-demo"), &demo);
    let old_workspace = "/home/dev/STM32CubeIDE/workspace_2.0.0/f3-demo";
    let build = demo.join("Release");
    let before = std::fs::read(build.join("makefile")).unwrap();
    let missing = quality::missing_build_inputs(&build);
    assert_eq!(missing, [format!("{old_workspace}/STM32F303RETX_FLASH.ld")]);
    let pairs = quality::guess_path_map(&missing, &demo);
    assert_eq!(pairs, [(old_workspace.to_string(), demo.display().to_string())]);
    let mut originals = IndexMap::new();
    assert_eq!(quality::rewrite_paths(&build, &pairs, &mut originals).unwrap(), 1);
    assert!(quality::missing_build_inputs(&build).is_empty());
    quality::restore_files(&mut originals);
    assert_eq!(std::fs::read(build.join("makefile")).unwrap(), before);
}

#[test]
fn dry_run_gives_compile_commands() {
    let (_d, t) = tmp();
    let text = "arm-none-eabi-gcc \"../Core/Src/main.c\" -mcpu=cortex-m4 -std=gnu11 -c -I../Core/Inc -Os -MMD -MP -MF\"Core/Src/main.d\" -MT\"Core/Src/main.o\" -o \"Core/Src/main.o\"\narm-none-eabi-gcc -o \"f3.elf\" @\"objects.list\" -T\"/x.ld\"\n";
    let commands = quality::parse_dry_run(text, &t.join("Release"));
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].file, t.join("Core/Src/main.c"));
    assert!(commands[0].arguments.contains(&"-I../Core/Inc".to_string()));
}

#[test]
fn compile_command_words() {
    let words = compiledb::arguments(&json!({"command": "ccache arm-none-eabi-gcc -c -DA=1 -D B -MF\"o/x.d\" -o o/x.o src/x.c"}));
    assert!(compiledb::compiles(&words));
    assert_eq!(compiledb::option_value(&words, "-o").as_deref(), Some("o/x.o"));
    assert_eq!(compiledb::option_value(&words, "-MF").as_deref(), Some("o/x.d"));
    assert_eq!(compiledb::source_word(&words).as_deref(), Some("src/x.c"));
    let other: Vec<String> = ["gcc", "-DA=1", "-c", "y.c"].map(String::from).to_vec();
    assert_eq!(compiledb::common_defines(&[words, other]), ["A=1"]);
    assert!(!compiledb::compiles(&["gcc", "-E", "-c", "x.c"].map(String::from)));
    assert!(!compiledb::compiles(&["gcc", "-MM", "x.c"].map(String::from)));
    assert_eq!(compiledb::arguments(&json!({"arguments": ["gcc", "-c", "x.c"]})), ["gcc", "-c", "x.c"]);
}

#[test]
fn dry_run_follows_recursive_make_folders() {
    let (_d, t) = tmp();
    let lib = t.join("lib");
    let text = format!(
        "make: Entering directory '{0}'\narm-none-eabi-gcc -c -Iinc -o build/main.o src/main.c\nmake[1]: Entering directory '{1}'\nccache arm-none-eabi-gcc -c -o util.o util.c\nmake[1]: Leaving directory '{1}'\narm-none-eabi-gcc -c -o build/led.o src/led.c\nmake: Leaving directory '{0}'\n",
        t.display(),
        lib.display()
    );
    let commands: IndexMap<PathBuf, quality::CompileCommand> = quality::parse_dry_run(&text, &t).into_iter().map(|c| (c.file.clone(), c)).collect();
    let mut files: Vec<&PathBuf> = commands.keys().collect();
    files.sort();
    assert_eq!(files, [&lib.join("util.c"), &t.join("src/led.c"), &t.join("src/main.c")]);
    assert_eq!(commands[&lib.join("util.c")].directory, lib);
    assert_eq!(commands[&t.join("src/led.c")].directory, t);
}

#[test]
fn load_compile_commands_leaves_out_what_compiles_nothing() {
    let (_d, t) = tmp();
    let path = write(
        t.join("compile_commands.json"),
        &json!([
            {"directory": t, "file": "a.c", "arguments": ["gcc", "-c", "a.c"]},
            {"directory": t, "file": "b.c", "command": "gcc -E b.c"},
            {"directory": t, "file": "c.c", "command": "ccache gcc -c -o o/c.o c.c"}])
        .to_string(),
    );
    let commands = quality::load_compile_commands(&path).unwrap();
    let names: Vec<String> = commands.iter().map(|c| c.file.file_name().unwrap().to_string_lossy().into_owned()).collect();
    assert_eq!(names, ["a.c", "c.c"]);
    assert_eq!(commands[1].arguments[0], "gcc");
    assert_eq!(commands[1].output.as_deref(), Some("o/c.o"));
}

// --- 0.5.2: binary-only libraries, folders out of scope, supplier SBOMs

#[test]
fn library_files_take_archives_for_binary_only_libraries() {
    let (_d, t) = tmp();
    let text = format!("name: vendor-dsp\nversion: '4.1'\narchives:\n  libvendor_dsp.a: '{}'\n", h('A'));
    let found = libraries::load(&[write(t.join("vendor-dsp.yaml"), &text)]).unwrap();
    assert_eq!(found[0].archives["libvendor_dsp.a"], [h('a')]);
    assert!(found[0].folders.is_empty(), "a binary-only library is not found by a folder name");
    for (text, error) in [
        (format!("name: x\narchives:\n  lib/x.a: '{}'\n", h('a')), "must be a file name"),
        ("name: x\narchives:\n  x.a: '12'\n".to_string(), "archives: x.a: give SHA-256"),
        ("name: x\narchives: [x.a]\n".to_string(), "'archives' must map"),
    ] {
        let message = error_of(libraries::load(&[write(t.join("bad.yaml"), &text)]));
        assert!(message.contains(error), "{error}: {message}");
    }
    let entry = libraries::Entry { name: "vendor-dsp".into(), archives: IndexMap::from([("libvendor_dsp.a".to_string(), vec![h('b')])]), ..Default::default() };
    let path = t.join("out/vendor-dsp.yaml");
    libraries::write_library(&path, &entry).unwrap();
    let back = libraries::load(&[path]).unwrap();
    assert_eq!((back[0].archives.clone(), back[0].folders.clone()), (entry.archives, Vec::<String>::new()));
}

#[test]
fn settings_take_out_of_scope_and_supplier_sboms() {
    let (_d, t) = tmp();
    let path = write(t.join("flashwarden.yaml"), "out_of_scope:\n  - Tests\n  - path: Tools/\n    reason: host tools\nsupplier_sboms: [st/sbom_cdx.json]\n");
    let config = settings::load_config(Some(&path)).unwrap();
    assert_eq!(
        config.out_of_scope.iter().map(|o| (o.path.as_str(), o.reason.as_deref())).collect::<Vec<_>>(),
        [("Tests", None), ("Tools/", Some("host tools"))]
    );
    assert_eq!(config.supplier_sboms[0].0, t.canonicalize().unwrap().join("st/sbom_cdx.json"));
    for (text, error) in [
        ("out_of_scope: [.]\n", "would leave out the whole project"),
        ("out_of_scope: [Tests, Tests]\n", "listed twice"),
        ("out_of_scope: {path: x}\n", "must be a list of folders"),
        ("supplier_sboms: {a: b}\n", "'supplier_sboms' must be a list"),
    ] {
        let message = error_of(settings::load_config(Some(&write(t.join("bad.yaml"), text))));
        assert!(message.contains(error), "{error}: {message}");
    }
}

#[test]
fn supplier_sboms_are_read_from_cyclonedx() {
    let (_d, t) = tmp();
    let file = write(
        t.join("sbom_cdx.json"),
        r#"{"bomFormat": "CycloneDX", "specVersion": "1.5",
            "metadata": {"component": {"name": "STM32CubeH5", "version": "v1.7.0"}},
            "components": [
              {"name": "mbed TLS", "version": "3.6.6", "licenses": [{"license": {"id": "Apache-2.0"}}],
               "components": [{"name": "mbed TLS_STM32", "version": "3.6.6 / ST modified 20260511"}]},
              {"name": "mbed TLS", "version": "3.6.6", "purl": "pkg:github/mbed-tls/mbedtls@v3.6.6"}]}"#,
    );
    let sbom = flashwarden::supplier::read(&file, "test").unwrap();
    assert_eq!(sbom.label(), "STM32CubeH5 1.7.0");
    assert_eq!(sbom.components.len(), 2); // nested entries are read; duplicates merged
    assert_eq!(sbom.components[0].purl.as_deref(), Some("pkg:github/mbed-tls/mbedtls@v3.6.6"));
    assert_eq!(sbom.components[0].license.as_deref(), Some("Apache-2.0"));
    assert_eq!(sbom.sha256.len(), 64);
}
