// SPDX-License-Identifier: Apache-2.0
//! CycloneDX export, known vulnerabilities and VEX (0.6.0), on a made-up
//! project with FreeRTOS 10.0.1 laid out like the STM32F3 firmware's: the
//! queue and heap_4 are linked, stream buffers are compiled but not linked.
//! The vulnerability data are test data in the NVD API 2.0 and OSV formats;
//! no test uses the network.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use serde_json::{json, Value};

fn cve(id: &str, description: &str, vector: &str, score: f64, severity: &str, cpe_match: Value) -> Value {
    json!({"cve": {
        "id": id, "sourceIdentifier": "cve@mitre.org", "published": "2021-04-22T21:15:08.597", "lastModified": "2024-11-21T06:05:59.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": description}],
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
            "cvssData": {"version": "3.1", "vectorString": vector, "baseScore": score, "baseSeverity": severity}}]},
        "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-190"}]}],
        "configurations": [{"nodes": [{"operator": "OR", "negate": false, "cpeMatch": [cpe_match]}]}],
        "references": [{"url": "https://github.com/FreeRTOS/FreeRTOS-Kernel/pull/1", "source": "cve@mitre.org"}]
    }})
}

const CRITICAL: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";

/// FreeRTOS records shaped like the NVD's answer for amazon:freertos.
fn nvd_freertos() -> Value {
    let before = |end: &str| json!({"vulnerable": true, "criteria": "cpe:2.3:a:amazon:freertos:*:*:*:*:*:*:*:*", "versionEndExcluding": end});
    let items = vec![
        cve("CVE-2021-31571", "The kernel in Amazon Web Services FreeRTOS before 10.4.3 has an integer overflow in queue.c for queue creation.", CRITICAL, 9.8, "CRITICAL", before("10.4.3")),
        cve("CVE-2021-31572", "The kernel in Amazon Web Services FreeRTOS before 10.4.3 has an integer overflow in stream_buffer.c for a stream buffer.", CRITICAL, 9.8, "CRITICAL", before("10.4.3")),
        cve("CVE-2021-32020", "The kernel in Amazon Web Services FreeRTOS before 10.4.3 has insufficient bounds checking during management of heap memory.", CRITICAL, 9.8, "CRITICAL", before("10.4.3")),
        cve(
            "CVE-2021-43997",
            "FreeRTOS versions 10.2.0 through 10.4.5 do not prevent non-kernel code from calling the xPortRaisePrivilege and vPortResetPrivilege internal functions on ARMv7-M MPU ports.",
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
            7.8,
            "HIGH",
            json!({"vulnerable": true, "criteria": "cpe:2.3:a:amazon:freertos:*:*:*:*:*:*:*:*", "versionStartIncluding": "10.2.0", "versionEndIncluding": "10.4.5"}),
        ),
        cve(
            "CVE-2018-16526",
            "FreeRTOS up to V10.0.1 (with FreeRTOS+TCP) allows remote attackers to leak information or execute arbitrary code because of a Buffer Overflow in generating a protocol checksum in usGenerateProtocolChecksum and prvProcessIPPacket.",
            CRITICAL,
            9.8,
            "CRITICAL",
            json!({"vulnerable": true, "criteria": "cpe:2.3:a:amazon:freertos:*:*:*:*:*:*:*:*", "versionEndIncluding": "10.0.1"}),
        ),
    ];
    json!({"resultsPerPage": items.len(), "startIndex": 0, "totalResults": items.len(), "format": "NVD_CVE", "version": "2.0",
           "timestamp": "2026-12-22T15:00:00.000", "vulnerabilities": items})
}

/// An OSV record as OSV publishes CVE-2018-16525 (shortened): the NVD's
/// FreeRTOS CPE range is under unresolved_ranges.
fn osv_16525() -> Value {
    json!({
        "schema_version": "1.9.0", "id": "CVE-2018-16525", "modified": "2026-10-20T10:50:03.662385491Z", "published": "2018-12-06T23:29:00.503Z",
        "details": "Amazon Web Services (AWS) FreeRTOS through 1.3.1, FreeRTOS up to V10.0.1 (with FreeRTOS+TCP), and WITTENSTEIN WHIS Connect middleware TCP/IP component allow remote attackers to execute arbitrary code or leak information because of a Buffer Overflow during parsing of DNS\\LLMNR packets in prvParseDNSReply.",
        "affected": [{"ranges": [{"type": "GIT", "repo": "https://github.com/aws/amazon-freertos",
            "events": [{"introduced": "0"}, {"last_affected": "1fc5e966a0f8e541c0942bd02bb3504a4a6be9c6"}]}],
            "versions": ["v1.3.1", "v1.3.0"]}],
        "database_specific": {"unresolved_ranges": [{"cpes": ["cpe:2.3:a:amazon:freertos:*:*:*:*:*:*:*:*"],
            "extracted_events": [{"range": [{"last_affected": "10.0.1"}], "source": "CPE_RANGE"}], "vendor_product": "amazon:freertos"}]},
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
    })
}

const FREERTOS_MAIN: &str =
    "#include \"task.h\"\nint helper(void); int q(void); int h(void);\nint main(void) { return helper() + q() + h(); }\nvoid _start(void) { main(); }\n";

/// A CubeIDE-style project with FreeRTOS 10.0.1: tasks.c, queue.c and
/// heap_4.c linked, stream_buffer.c compiled but not linked.
fn freertos_project(t: &T) -> PathBuf {
    let root = t.p("demo");
    write(root.join(".project"), "<projectDescription><name>demo</name></projectDescription>");
    write(root.join(".cproject"), CPROJECT);
    write(root.join("Core/Src/main.c"), FREERTOS_MAIN);
    let rtos = root.join("Middlewares/FreeRTOS/Source");
    write(rtos.join("include/task.h"), "#define tskKERNEL_VERSION_NUMBER \"V10.0.1\"\n");
    write(rtos.join("tasks.c"), "#include \"task.h\"\nint helper(void) { return 0; }\n");
    write(rtos.join("queue.c"), "#include \"task.h\"\nint q(void) { return 1; }\n");
    write(rtos.join("stream_buffer.c"), "#include \"task.h\"\nint sb(void) { return 2; }\n");
    write(rtos.join("portable/MemMang/heap_4.c"), "#include \"task.h\"\nint h(void) { return 3; }\n");
    compile_project(
        &root,
        &[
            "Core/Src/main.c",
            "Middlewares/FreeRTOS/Source/tasks.c",
            "Middlewares/FreeRTOS/Source/queue.c",
            "Middlewares/FreeRTOS/Source/stream_buffer.c",
            "Middlewares/FreeRTOS/Source/portable/MemMang/heap_4.c",
        ],
        &[],
    );
    root
}

fn scan(t: &T, root: &Path, out: &Path, extra: &[&str]) -> (i32, String, String) {
    let mut args = vec!["scan".to_string(), "--cubeide".into(), root.display().to_string(), "-o".into(), out.display().to_string()];
    args.extend(extra.iter().map(|a| a.to_string()));
    t.run(&args)
}

/// id -> (status, justification) of scan.json's statements.
fn statuses(out: &Path) -> std::collections::BTreeMap<String, (String, Option<String>)> {
    scan_json(out)["vulnerabilities"]["statements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (s(&x["id"]).to_string(), (s(&x["status"]).to_string(), x["justification"].as_str().map(String::from))))
        .collect()
}

fn assert_valid_cdx(path: &Path) {
    let problems = flashwarden::api::validate(path);
    assert!(problems.is_empty(), "{}: {problems:?}", path.display());
}

#[test]
fn cyclonedx_export_is_valid_and_matches_the_spdx_document() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.6.0: --cyclonedx is new
    let project = project(&t);
    let out = t.p("out");
    let (code, stdout, _) = scan(&t, &project, &out, &["--cyclonedx"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("firmware.cdx.json (CycloneDX 1.6)"));
    let path = out.join("firmware.cdx.json");
    assert_valid_cdx(&path);
    assert_valid_spdx(&out);
    let bom = json(&path);
    assert_eq!(bom["specVersion"], "1.6");
    assert!(s(&bom["serialNumber"]).starts_with("urn:uuid:"));
    assert_eq!(bom["metadata"]["component"]["type"], "firmware");
    assert_eq!(bom["metadata"]["component"]["name"], "demo");
    assert_eq!(bom["metadata"]["tools"]["components"][0]["name"], "flashwarden");
    let comps = bom["components"].as_array().unwrap();
    let rtos = comps.iter().find(|c| c["name"] == "FreeRTOS-Kernel").unwrap();
    assert_eq!(rtos["version"], "10.3.1");
    assert_eq!(rtos["purl"], "pkg:github/FreeRTOS/FreeRTOS-Kernel@V10.3.1");
    assert!(s(&rtos["cpe"]).starts_with("cpe:2.3:a:amazon:freertos:10.3.1:"));
    assert_eq!(rtos["bom-ref"], "pkg-freertos-kernel");
    let props: Vec<String> = rtos["properties"].as_array().unwrap().iter().map(|p| format!("{}={}", s(&p["name"]), s(&p["value"]))).collect();
    assert!(props.contains(&"flashwarden:cve_check=automatic".to_string()), "{props:?}");
    let deps = bom["dependencies"].as_array().unwrap();
    assert!(deps[0]["ref"] == "firmware" && deps[0]["dependsOn"].as_array().unwrap().contains(&json!("pkg-freertos-kernel")));
    // the same components as the SPDX document, and no local paths
    let spdx_names: std::collections::BTreeSet<String> = packages(&out).keys().filter(|n| *n != "demo").cloned().collect();
    let cdx_names: std::collections::BTreeSet<String> = comps.iter().map(|c| s(&c["name"]).to_string()).collect();
    assert_eq!(spdx_names, cdx_names);
    assert!(!read(&path).contains(&t.tmp.display().to_string()));
    // the same build gives the same document
    let again = t.p("again");
    assert_eq!(scan(&t, &project, &again, &["--cyclonedx"]).0, 0);
    assert_eq!(read(&path), read(again.join("firmware.cdx.json")));
    // without the option there is no CycloneDX file
    let plain = t.p("plain");
    assert_eq!(scan(&t, &project, &plain, &[]).0, 0);
    assert!(!plain.join("firmware.cdx.json").exists() && !plain.join("firmware.vex.cdx.json").exists());
    assert!(!summary(&plain).contains("Known vulnerabilities"));
}

#[test]
fn freertos_10_0_1_badalloc_from_the_linker_map() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.6.0: --cve is new
    let project = freertos_project(&t);
    let nvd = write(t.p("data/nvd-freertos.json"), &nvd_freertos().to_string());
    let osv = write(t.p("data/osv/CVE-2018-16525.json"), &osv_16525().to_string());
    let out = t.p("out");
    let data = [nvd.display().to_string(), osv.parent().unwrap().display().to_string()];
    let (code, stdout, err) = scan(&t, &project, &out, &["--cve-offline", "--cve-data", &data[0], "--cve-data", &data[1]]);
    assert_eq!(code, 0, "{err}");
    assert!(stdout.contains("firmware.openvex.json (VEX)"));
    let found = statuses(&out);
    assert_eq!(found["CVE-2021-31571"].0, "affected"); // queue.c is linked
    assert_eq!(found["CVE-2021-32020"].0, "affected"); // heap_4.c is linked
    assert_eq!(found["CVE-2021-31572"], ("not_affected".into(), Some("vulnerable_code_not_present".into()))); // stream_buffer.c is not
    assert_eq!(found["CVE-2018-16526"], ("not_affected".into(), Some("vulnerable_code_not_present".into()))); // no FreeRTOS+TCP
    assert_eq!(found["CVE-2018-16525"].0, "not_affected"); // from the OSV file's CPE range
    assert!(!found.contains_key("CVE-2021-43997")); // 10.2.0 to 10.4.5 only
    let record = scan_json(&out)["vulnerabilities"].clone();
    let first = &record["statements"][0];
    assert_eq!(first["severity"], "critical");
    assert_eq!(first["fixed_in"], "10.4.3");
    assert!(s(&first["detail"]).contains("is in the image"));
    let text = summary(&out);
    assert!(text.contains("## Known vulnerabilities"));
    assert!(text.contains("| CVE-2021-31571 | FreeRTOS-Kernel | critical 9.8 | affected |"), "{text}");
    assert!(text.contains("stream_buffer.c is compiled but not linked"));
    assert!(text.contains("offline: 2 affected"));

    // CycloneDX: the BOM, and the VEX whose refs are the BOM's bom-refs
    let bom = json(out.join("firmware.cdx.json"));
    let vex_path = out.join("firmware.vex.cdx.json");
    assert_valid_cdx(&out.join("firmware.cdx.json"));
    assert_valid_cdx(&vex_path);
    let vex = json(&vex_path);
    let refs: Vec<&str> = bom["components"].as_array().unwrap().iter().map(|c| s(&c["bom-ref"])).collect();
    let vulns = vex["vulnerabilities"].as_array().unwrap();
    assert_eq!(vulns.len(), 5);
    for v in vulns {
        assert!(refs.contains(&s(&v["affects"][0]["ref"])));
    }
    let v = vulns.iter().find(|v| v["id"] == "CVE-2021-31572").unwrap();
    assert_eq!(v["analysis"]["state"], "not_affected");
    assert_eq!(v["analysis"]["justification"], "code_not_present");
    let v = vulns.iter().find(|v| v["id"] == "CVE-2021-31571").unwrap();
    assert_eq!(v["analysis"]["state"], "exploitable");
    assert_eq!(v["analysis"]["response"], json!(["update"]));
    assert_eq!(v["ratings"][0]["score"], 9.8);
    assert_eq!(v["ratings"][0]["method"], "CVSSv31");
    assert_eq!(v["recommendation"], "Update FreeRTOS-Kernel to 10.4.3 or later");
    assert_eq!(v["source"]["url"], "https://nvd.nist.gov/vuln/detail/CVE-2021-31571");
    assert_eq!(v["cwes"], json!([190]));
    let osv_one = vulns.iter().find(|v| v["id"] == "CVE-2018-16525").unwrap();
    assert_eq!(osv_one["ratings"][0]["score"], 8.1); // worked out from the vector

    // OpenVEX
    let open = json(out.join("firmware.openvex.json"));
    assert_eq!(open["@context"], "https://openvex.dev/ns/v0.2.0");
    let st: Vec<&Value> = open["statements"].as_array().unwrap().iter().collect();
    let affected = st.iter().find(|x| x["vulnerability"]["name"] == "CVE-2021-31571").unwrap();
    assert_eq!(affected["status"], "affected");
    assert!(s(&affected["action_statement"]).contains("10.4.3"));
    assert_eq!(affected["products"][0]["subcomponents"][0]["@id"], "pkg:github/FreeRTOS/FreeRTOS-Kernel@V10.0.1");
    let clean = st.iter().find(|x| x["vulnerability"]["name"] == "CVE-2021-31572").unwrap();
    assert_eq!(clean["justification"], "vulnerable_code_not_present");
    assert!(!read(out.join("firmware.openvex.json")).contains(&t.tmp.display().to_string()));
}

#[test]
fn online_lookups_are_cached_and_used_offline() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.6.0
    let project = freertos_project(&t);
    // stand-ins for the NVD and OSV APIs: curl reads file:// addresses too
    let nvd = write(t.p("api/nvd"), &nvd_freertos().to_string());
    write(t.p("api/osv/v1/query"), &json!({"vulns": [osv_16525()]}).to_string());
    let out = t.p("out");
    let args = ["scan".to_string(), "--cubeide".into(), project.display().to_string(), "-o".into(), out.display().to_string(), "--cve".into()];
    let run = |args: &[String], nvd_url: &str| {
        let mut c = std::process::Command::new(BIN);
        c.args(args)
            .env("XDG_CONFIG_HOME", &t.xdg)
            .env("XDG_CACHE_HOME", &t.cache)
            .env("STM32CUBE_REPOSITORY", t.p("none"))
            .env("SOURCE_DATE_EPOCH", "1798822920")
            .env("FLASHWARDEN_NVD_URL", nvd_url)
            .env("FLASHWARDEN_OSV_URL", format!("file://{}", t.p("api/osv").display()))
            .env_remove("NVD_API_KEY");
        c.output().unwrap()
    };
    if !have("curl") {
        eprintln!("skipped: needs curl");
        return;
    }
    let done = run(&args, &format!("file://{}", nvd.display()));
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    let record = scan_json(&out)["vulnerabilities"].clone();
    let how: Vec<String> = record["lookups"].as_array().unwrap().iter().map(|l| format!("{} {}", s(&l["source"]), s(&l["how"]))).collect();
    assert!(how.contains(&"NVD online".to_string()) && how.contains(&"OSV online".to_string()), "{how:?}");
    assert_eq!(statuses(&out)["CVE-2021-31571"].0, "affected");
    assert_eq!(statuses(&out)["CVE-2018-16525"].0, "not_affected"); // OSV answered it for the repository and tag
    assert!(t.cache.join("flashwarden/vulnerabilities/nvd/amazon_freertos.json").is_file());
    // offline, with no data file: the cache answers
    let offline = t.p("offline");
    let mut args2 = args.to_vec();
    args2[4] = offline.display().to_string();
    args2[5] = "--cve-offline".into();
    let done = run(&args2, "file:///nowhere");
    assert!(done.status.success());
    let how: Vec<String> = scan_json(&offline)["vulnerabilities"]["lookups"].as_array().unwrap().iter().map(|l| s(&l["how"]).to_string()).collect();
    assert!(how.iter().all(|h| h.starts_with("cache, fetched")), "{how:?}");
    assert_eq!(statuses(&offline), statuses(&out));
    // the network failing with nothing cached: not checked, never clean
    let fresh = t.p("fresh");
    std::fs::remove_dir_all(t.cache.join("flashwarden/vulnerabilities")).unwrap();
    let mut args3 = args.to_vec();
    args3[4] = fresh.display().to_string();
    let done = run(&args3, "file:///nowhere");
    assert!(done.status.success());
    let record = scan_json(&fresh)["vulnerabilities"].clone();
    assert!(record["lookups"].as_array().unwrap().iter().any(|l| s(&l["how"]).starts_with("could not be reached")));
    assert!(summary(&fresh).contains("Not looked up, so not known to be free of vulnerabilities"));
}

#[test]
fn vex_entries_in_flashwarden_yaml_override_with_a_reason() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.6.0
    let project = freertos_project(&t);
    write(
        project.join("flashwarden.yaml"),
        "supplier: Acme\nvex:\n  - id: CVE-2021-31571\n    status: not_affected\n    justification: vulnerable_code_cannot_be_controlled_by_adversary\n    reason: every queue is created at start-up with constant sizes\n  - id: CVE-2021-32020\n    component: FreeRTOS-Kernel\n    status: fixed\n    reason: the 10.4.3 bounds checks are back-ported into heap_4.c\n  - id: CVE-2099-0001\n    component: FreeRTOS-Kernel\n    status: under_investigation\n    reason: reported by our pen test\n  - id: CVE-2099-0002\n    status: affected\n    reason: matches nothing\n",
    );
    let nvd = write(t.p("nvd.json"), &nvd_freertos().to_string());
    let out = t.p("out");
    assert_eq!(scan(&t, &project, &out, &["--cve-offline", "--cve-data", &nvd.display().to_string()]).0, 0);
    let found = statuses(&out);
    assert_eq!(found["CVE-2021-31571"], ("not_affected".into(), Some("vulnerable_code_cannot_be_controlled_by_adversary".into())));
    assert_eq!(found["CVE-2021-32020"].0, "fixed");
    assert_eq!(found["CVE-2099-0001"].0, "under_investigation"); // stated for a component, though no source lists it
    assert!(!found.contains_key("CVE-2099-0002"));
    let record = scan_json(&out)["vulnerabilities"].clone();
    assert!(record["warnings"][0].as_str().unwrap().contains("CVE-2099-0002"));
    let row = record["statements"].as_array().unwrap().iter().find(|s| s["id"] == "CVE-2021-31571").unwrap().clone();
    assert_eq!(row["by"], "flashwarden.yaml");
    assert_eq!(row["detail"], "every queue is created at start-up with constant sizes");
    let vex = json(out.join("firmware.vex.cdx.json"));
    let v = vex["vulnerabilities"].as_array().unwrap().iter().find(|v| v["id"] == "CVE-2021-32020").unwrap();
    assert_eq!(v["analysis"]["state"], "resolved");
    assert_valid_cdx(&out.join("firmware.vex.cdx.json"));
    // a scan without --cve leaves the entries alone and says so
    let plain = t.p("plain");
    let (code, _, err) = scan(&t, &project, &plain, &[]);
    assert_eq!(code, 0);
    assert!(err.contains("vex entries; they are used with --cve"));

    for (bad, message) in [
        ("vex:\n  - id: CVE-1\n    status: not_affected\n    reason: x\n", "not_affected needs a justification"),
        ("vex:\n  - id: CVE-1\n    status: gone\n    reason: x\n", "status must be one of"),
        ("vex:\n  - id: CVE-1\n    status: affected\n", "'reason' is required"),
        ("vex:\n  - id: CVE-1\n    status: not_affected\n    justification: trust me\n    reason: x\n", "justification must be one of"),
        ("vex:\n  - id: CVE-1\n    status: affected\n    reason: x\n    note: y\n", "unknown keys: note"),
    ] {
        write(project.join("flashwarden.yaml"), bad);
        let (code, _, err) = scan(&t, &project, &t.p("bad"), &[]);
        assert_eq!(code, 1, "{bad}");
        assert!(err.contains(message), "{bad}: {err}");
    }
}

#[test]
fn binary_only_and_unversioned_components_are_never_called_clean() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.6.0
    let project = freertos_project(&t);
    write(
        project.join("flashwarden.yaml"),
        &format!(
            "opaque:\n  - name: Radio stack\n    version: '2.1.0'\n    sha256: {SHA}\n    cpe: 'cpe:2.3:a:acme:radio_stack:2.1.0:*:*:*:*:*:*:*'\n    shipped: separately\n"
        ),
    );
    // a FreeRTOS copy with no version: every FreeRTOS record is to check
    write(project.join("Middlewares/FreeRTOS/Source/include/task.h"), "/* no version here */\n");
    compile_project(
        &project,
        &[
            "Core/Src/main.c",
            "Middlewares/FreeRTOS/Source/tasks.c",
            "Middlewares/FreeRTOS/Source/queue.c",
            "Middlewares/FreeRTOS/Source/stream_buffer.c",
            "Middlewares/FreeRTOS/Source/portable/MemMang/heap_4.c",
        ],
        &[],
    );
    let mut data = nvd_freertos();
    data["vulnerabilities"].as_array_mut().unwrap().push(cve(
        "CVE-2099-1234",
        "Acme radio stack before 2.2.0 has a buffer overflow.",
        CRITICAL,
        9.8,
        "CRITICAL",
        json!({"vulnerable": true, "criteria": "cpe:2.3:a:acme:radio_stack:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.2.0"}),
    ));
    let nvd = write(t.p("nvd.json"), &data.to_string());
    let out = t.p("out");
    let (code, _, err) = scan(&t, &project, &out, &["--cve-offline", "--cve-data", &nvd.display().to_string()]);
    assert_eq!(code, 0, "{err}");
    let found = statuses(&out);
    assert_eq!(found["CVE-2099-1234"].0, "under_investigation"); // binary-only
    for id in ["CVE-2021-31571", "CVE-2021-31572", "CVE-2021-32020", "CVE-2021-43997", "CVE-2018-16526"] {
        assert_eq!(found[id].0, "under_investigation", "{id}"); // no version
    }
    let text = summary(&out);
    assert!(text.contains("is binary-only"));
    assert!(text.contains("has no known version"));
}

#[test]
fn check_reports_vulnerabilities_and_fails_by_policy() {
    needs!("arm-none-eabi-gcc", "make");
    let t = T::new();
    t.changed_since_reference(); // 0.6.0
    let project = t.p("f3-demo");
    copy(&repo_root().join("examples/make-cmake-f3-demo"), &project);
    let settings = read(project.join("flashwarden.yaml"))
        .replace("    license: MIT\n", "    license: MIT\n    cpe: 'cpe:2.3:a:ringbuf_authors:ringbuf:1.2.0:*:*:*:*:*:*:*'\n");
    write(project.join("flashwarden.yaml"), &settings);
    let data = json!({"vulnerabilities": [cve("CVE-2099-4242", "ringbuf before 1.3.0 reads past the end of the buffer.", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:H", 7.1, "HIGH",
        json!({"vulnerable": true, "criteria": "cpe:2.3:a:ringbuf_authors:ringbuf:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.3.0"}))]});
    let file = write(t.p("ringbuf-cves.json"), &data.to_string());
    let out = t.p("check");
    let args = |out: &Path| {
        vec![
            "check".to_string(),
            "--make".into(),
            project.display().to_string(),
            "-o".into(),
            out.display().to_string(),
            "-q".into(),
            "--skip".into(),
            "cppcheck".into(),
            "--skip".into(),
            "clang-tidy".into(),
            "--cve-offline".into(),
            "--cve-data".into(),
            file.display().to_string(),
        ]
    };
    let (code, _, err) = t.run(&args(&out));
    assert_eq!(code, 0, "{err}");
    let report = json(out.join("report.json"));
    let step = report["steps"].as_array().unwrap().iter().find(|s| s["name"] == "vulnerabilities").unwrap().clone();
    assert_eq!(step["status"], "passed");
    assert!(s(&step["detail"]).contains("1 affected"));
    assert!(report["findings"].as_array().unwrap().iter().any(|f| f["tool"] == "vulnerability" && f["rule"] == "CVE-2099-4242" && f["severity"] == "error"));
    assert!(s(&report["outputs"]["vex"]).ends_with("sbom/firmware.vex.cdx.json"));
    let md = read(out.join("report.md"));
    assert!(md.contains("## Known vulnerabilities") && md.contains("| CVE-2099-4242 | ringbuf | high | affected | 1.3.0 |"), "{md}");
    assert_valid_cdx(&out.join("sbom/firmware.cdx.json"));
    // the policy can make an affected vulnerability fail the check
    let policy = read(project.join("flashwarden-check.yaml")) + "fail_on:\n  vulnerabilities: affected\n";
    write(project.join("flashwarden-check.yaml"), &policy);
    let failed = t.p("check-fail");
    let (code, _, _) = t.run(&args(&failed));
    assert_eq!(code, 4);
    let report = json(failed.join("report.json"));
    assert!(report["failures"].as_array().unwrap().iter().any(|f| s(f).contains("vulnerabilities: ringbuf affected: CVE-2099-4242")));
    write(project.join("flashwarden-check.yaml"), "fail_on:\n  vulnerabilities: sometimes\n");
    let (code, _, err) = t.run(&args(&t.p("check-bad")));
    assert_eq!(code, 1);
    assert!(err.contains("fail_on.vulnerabilities must be none, affected or under_investigation"));
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if ["build", "cmake-build", "compile_commands.json"].contains(&name.as_str()) {
            continue;
        }
        let target = to.join(&name);
        if entry.file_type().unwrap().is_dir() {
            copy(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

#[test]
fn validate_command_checks_cyclonedx_files() {
    let t = T::new();
    let good = write(
        t.p("good.cdx.json"),
        &json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": [{"type": "library", "name": "x", "bom-ref": "a"}],
                "dependencies": [{"ref": "a", "dependsOn": ["b"]}]})
        .to_string(),
    );
    let (code, stdout, _) = t.run(&["validate".to_string(), good.display().to_string()]);
    assert_eq!(code, 1);
    assert!(stdout.contains("CycloneDX 1.6 JSON schema and references") && stdout.contains("dangling reference: b"), "{stdout}");
    let bad = write(t.p("bad.cdx.json"), &json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "no type"}]}).to_string());
    let (code, stdout, _) = t.run(&["validate".to_string(), bad.display().to_string()]);
    assert_eq!(code, 1);
    assert!(stdout.contains("type"), "{stdout}");
}

// --- 0.6.1: MPU-only FreeRTOS records, toolchain CPEs, duplicates ----------

/// NVD records shaped like the ones the STM32F3 firmware's 0.6.0 scan got:
/// three that only affect ports with the MPU, one made-up record whose
/// description alone says so, and the same link listed twice (the NVD lists
/// a link once for each organisation that added it).
fn nvd_mpu_records() -> Vec<Value> {
    let range = |start: Option<&str>, end: &str| {
        let mut m = json!({"vulnerable": true, "criteria": "cpe:2.3:a:amazon:freertos:*:*:*:*:*:*:*:*", "versionEndExcluding": end});
        if let Some(s) = start {
            m["versionStartIncluding"] = json!(s);
        }
        m
    };
    let high = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H";
    let mut out = vec![
        cve("CVE-2026-77234", "Improper input validation in FreeRTOS-Kernel before 11.3.1 might allow an unprivileged task on MPU-enabled ports to execute code in privileged kernel context.", high, 8.8, "HIGH", range(Some("7.0.0"), "11.3.1")),
        cve("CVE-2026-77237", "Missing queue-set type validation in xQueueAddToSet() in the FreeRTOS-Kernel before 11.3.1 might allow an unprivileged task on MPU-enabled ports with configUSE_QUEUE_SETS=1 to read privileged kernel memory.", high, 8.4, "HIGH", range(Some("7.4.0"), "11.3.1")),
        cve("CVE-2024-28115", "FreeRTOS Kernel versions through 10.6.1 do not sufficiently protect against local privilege escalation via Return Oriented Programming techniques. These issues affect ARMv7-M MPU ports, and ARMv8-M ports with Memory Protected Unit (MPU) support enabled (i.e. `configENABLE_MPU` set to 1).", high, 7.8, "HIGH", range(None, "10.6.2")),
        cve("CVE-2099-0077", "A made-up FreeRTOS record: an unprivileged task on MPU ports can read kernel memory.", high, 5.5, "MEDIUM", range(None, "99.0")),
    ];
    for r in out.iter_mut() {
        let url = json!({"url": format!("https://github.com/FreeRTOS/FreeRTOS-Kernel/security/advisories/{}", s(&r["cve"]["id"])), "source": "security-advisories@github.com"});
        let again = json!({"url": url["url"].clone(), "source": "af854a3a-2127-422b-91ae-364da2661108"});
        r["cve"]["references"] = json!([url, again]);
    }
    out
}

/// GCC and newlib records: one for arm64 with its range given as a date (as
/// the NVD lists CVE-2023-4039), one for any processor given as a date, one
/// that compares, and a newlib one fixed long ago.
fn nvd_toolchain_records() -> Vec<Value> {
    let gcc = |extra: Value| {
        let mut m = json!({"vulnerable": true, "criteria": "cpe:2.3:a:gnu:gcc:*:*:*:*:*:*:*:*"});
        for (k, v) in extra.as_object().unwrap() {
            m[k] = v.clone();
        }
        m
    };
    let medium = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L";
    vec![
        cve(
            "CVE-2023-4039",
            "A failure in the -fstack-protector feature in GCC-based toolchains that target AArch64.",
            medium,
            4.8,
            "MEDIUM",
            gcc(json!({"criteria": "cpe:2.3:a:gnu:gcc:*:*:*:*:*:*:arm64:*", "versionEndExcluding": "2023-09-12"})),
        ),
        cve("CVE-2099-0200", "A made-up GCC record whose range is a date.", medium, 4.8, "MEDIUM", gcc(json!({"versionEndExcluding": "2099-01-01"}))),
        cve(
            "CVE-2099-0201",
            "A made-up GCC record that generates wrong code.",
            medium,
            4.8,
            "MEDIUM",
            gcc(json!({"versionStartIncluding": "4.0", "versionEndExcluding": "99.0"})),
        ),
        cve(
            "CVE-2021-3420",
            "A flaw was found in newlib in versions prior to 4.0.0.",
            medium,
            4.8,
            "MEDIUM",
            json!({"vulnerable": true, "criteria": "cpe:2.3:a:newlib_project:newlib:*:*:*:*:*:*:*:*", "versionEndExcluding": "4.0.0"}),
        ),
    ]
}

/// The FreeRTOS project above, with a port (linked), the MPU wrappers
/// (compiled, not linked, as without portUSING_MPU_WRAPPERS), a
/// FreeRTOSConfig.h in your code, and newlib's libc_nano linked.
fn port_project(t: &T, name: &str, port: &str, config: &str) -> PathBuf {
    let root = t.p(name);
    write(root.join(".project"), "<projectDescription><name>demo</name></projectDescription>");
    write(root.join(".cproject"), CPROJECT);
    write(root.join("Core/Inc/FreeRTOSConfig.h"), config);
    write(
        root.join("Core/Src/main.c"),
        "#include <string.h>\n#include \"task.h\"\n#include \"../Inc/FreeRTOSConfig.h\"\nint helper(void); int q(void); int h(void); int port_start(void);\nchar demo_name[8];\nint main(void) { return helper() + q() + h() + port_start() + (int)strlen(demo_name); }\nvoid _start(void) { main(); }\n",
    );
    let rtos = root.join("Middlewares/FreeRTOS/Source");
    write(rtos.join("include/task.h"), "#define tskKERNEL_VERSION_NUMBER \"V10.0.1\"\n");
    write(rtos.join("tasks.c"), "#include \"task.h\"\nint helper(void) { return 0; }\n");
    write(rtos.join("queue.c"), "#include \"task.h\"\nint q(void) { return 1; }\n");
    write(rtos.join("portable/MemMang/heap_4.c"), "#include \"task.h\"\nint h(void) { return 3; }\n");
    write(rtos.join(format!("portable/GCC/{port}/port.c")), "#include \"task.h\"\nint port_start(void) { return 4; }\n");
    write(rtos.join("portable/Common/mpu_wrappers.c"), "#include \"task.h\"\nint mpu_wrapper(void) { return 5; }\n");
    let port_c = format!("Middlewares/FreeRTOS/Source/portable/GCC/{port}/port.c");
    compile_project(
        &root,
        &[
            "Core/Src/main.c",
            "Middlewares/FreeRTOS/Source/tasks.c",
            "Middlewares/FreeRTOS/Source/queue.c",
            "Middlewares/FreeRTOS/Source/portable/MemMang/heap_4.c",
            &port_c,
            "Middlewares/FreeRTOS/Source/portable/Common/mpu_wrappers.c",
        ],
        &["-lc_nano"],
    );
    root
}

fn statement<'a>(out: &'a Value, id: &str) -> &'a Value {
    out["vulnerabilities"]["statements"].as_array().unwrap().iter().find(|x| x["id"] == id).unwrap_or_else(|| panic!("no {id}"))
}

#[test]
fn mpu_only_freertos_records_follow_the_linked_port() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.6.1: the MPU port rule
    let mut data = nvd_freertos();
    data["vulnerabilities"].as_array_mut().unwrap().extend(nvd_mpu_records());
    let nvd = write(t.p("nvd.json"), &data.to_string());
    let args = |project: &Path, out: &Path| -> Vec<String> {
        ["scan", "--cubeide", &project.display().to_string(), "-o", &out.display().to_string(), "--cve-offline", "--cve-data", &nvd.display().to_string()]
            .iter()
            .map(|a| a.to_string())
            .collect()
    };

    // The STM32F3 firmware's case: the ARM_CM4F port, no MPU.
    let f3 = port_project(&t, "f3", "ARM_CM4F", "#define configUSE_QUEUE_SETS 0\n#define configENABLE_MPU 0\n");
    let out = t.p("out-f3");
    let (code, _, err) = t.run(&args(&f3, &out));
    assert_eq!(code, 0, "{err}");
    let found = statuses(&out);
    assert_eq!(found["CVE-2021-31571"].0, "affected");
    assert_eq!(found["CVE-2021-32020"].0, "affected");
    for id in ["CVE-2026-77234", "CVE-2026-77237", "CVE-2024-28115", "CVE-2099-0077"] {
        assert_eq!(found[id], ("not_affected".into(), Some("vulnerable_code_not_present".into())), "{id}");
    }
    let record = scan_json(&out);
    assert_eq!(record["vulnerabilities"]["counts"]["affected"], 2);
    let detail = s(&statement(&record, "CVE-2026-77234")["detail"]).to_string();
    assert!(detail.contains("only FreeRTOS ports that use the MPU are affected"), "{detail}");
    assert!(detail.contains("portable/GCC/ARM_CM4F/port.c, a port without MPU support"), "{detail}");
    assert!(detail.contains("MPU wrapper code is not linked (linker map)"), "{detail}");
    assert!(s(&statement(&record, "CVE-2099-0077")["detail"]).starts_with("the record's description says only FreeRTOS ports"));
    // each link once in the VEX
    let vex = json(out.join("firmware.vex.cdx.json"));
    for v in vex["vulnerabilities"].as_array().unwrap() {
        let urls: Vec<&str> = v["advisories"].as_array().map(|a| a.iter().map(|x| s(&x["url"])).collect()).unwrap_or_default();
        let unique: std::collections::BTreeSet<&&str> = urls.iter().collect();
        assert_eq!(urls.len(), unique.len(), "{}: {urls:?}", v["id"]);
    }
    assert_valid_cdx(&out.join("firmware.vex.cdx.json"));

    // An ARMv7-M MPU port: affected, except where FreeRTOSConfig.h turns off
    // what the record also needs (queue sets, off by default).
    let mpu = port_project(&t, "mpu", "ARM_CM4_MPU", "#define configUSE_PREEMPTION 1\n");
    let out = t.p("out-mpu");
    assert_eq!(t.run(&args(&mpu, &out)).0, 0);
    let found = statuses(&out);
    assert_eq!(found["CVE-2026-77234"].0, "affected");
    assert_eq!(found["CVE-2024-28115"].0, "affected");
    assert_eq!(found["CVE-2026-77237"], ("not_affected".into(), Some("vulnerable_code_not_present".into())));
    assert!(s(&statement(&scan_json(&out), "CVE-2026-77237")["detail"]).contains("FreeRTOSConfig.h leaves it out, so it is 0"));
    write(mpu.join("Core/Inc/FreeRTOSConfig.h"), "#define configUSE_QUEUE_SETS 1\n");
    let out = t.p("out-mpu-sets");
    assert_eq!(t.run(&args(&mpu, &out)).0, 0);
    assert_eq!(statuses(&out)["CVE-2026-77237"].0, "affected");

    // An ARMv8-M port: FreeRTOSConfig.h's configENABLE_MPU decides.
    let v8 = port_project(&t, "v8", "ARM_CM33_NTZ", "#define configENABLE_MPU 1\n");
    let out = t.p("out-v8");
    assert_eq!(t.run(&args(&v8, &out)).0, 0);
    assert_eq!(statuses(&out)["CVE-2024-28115"].0, "affected");
    write(v8.join("Core/Inc/FreeRTOSConfig.h"), "#define configENABLE_MPU 0\n");
    let out = t.p("out-v8-off");
    assert_eq!(t.run(&args(&v8, &out)).0, 0);
    assert_eq!(statuses(&out)["CVE-2024-28115"].0, "not_affected");
    write(v8.join("Core/Inc/FreeRTOSConfig.h"), "#define configUSE_PREEMPTION 1\n");
    let out = t.p("out-v8-unset");
    assert_eq!(t.run(&args(&v8, &out)).0, 0);
    assert_eq!(statuses(&out)["CVE-2024-28115"].0, "under_investigation");
}

#[test]
fn gcc_and_newlib_are_looked_up_by_their_nvd_cpes() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference(); // 0.6.1: GCC and newlib have CPEs
    let project = port_project(&t, "demo", "ARM_CM4F", "#define configUSE_QUEUE_SETS 0\n");
    // Debian's newlib keeps _newlib_version.h where the scan does not look
    // (Arm's toolchain and Arch's package keep it beside the libraries), so
    // the version is set here; a version set this way gets the CPE too
    write(project.join("flashwarden.yaml"), "overrides:\n  - component: newlib-c_nano\n    version: '4.5.0'\n");
    let nvd = write(t.p("nvd.json"), &json!({"vulnerabilities": nvd_toolchain_records()}).to_string());
    let out = t.p("out");
    let (code, _, err) = scan(&t, &project, &out, &["--cve-offline", "--cve-data", &nvd.display().to_string()]);
    assert_eq!(code, 0, "{err}");
    let record = scan_json(&out);
    let checked: Vec<&str> = record["vulnerabilities"]["checked"].as_array().unwrap().iter().map(s).collect();
    assert!(checked.contains(&"GNU Arm Embedded GCC"), "{checked:?}");
    assert!(checked.iter().any(|c| c.starts_with("newlib libc_nano")), "{checked:?}");
    let not_checked: Vec<String> = record["vulnerabilities"]["not_checked"].as_array().unwrap().iter().map(|c| s(&c["component"]).to_string()).collect();
    assert!(!not_checked.iter().any(|c| c == "GNU Arm Embedded GCC" || c.starts_with("newlib libc")), "{not_checked:?}");
    let found = statuses(&out);
    assert!(!found.contains_key("CVE-2023-4039")); // arm64 only
    assert!(!found.contains_key("CVE-2021-3420")); // fixed in newlib 4.0.0
    assert_eq!(found["CVE-2099-0200"].0, "under_investigation"); // a date is not a version
    assert!(s(&statement(&record, "CVE-2099-0200")["detail"]).contains("gives the affected versions by date"));
    assert_eq!(found["CVE-2099-0201"].0, "under_investigation"); // the compiler is not in the image
    assert!(s(&statement(&record, "CVE-2099-0201")["detail"]).contains("GCC is the compiler, not code in the image"));
    let bom = json(out.join("firmware.cdx.json"));
    let comps = bom["components"].as_array().unwrap();
    let gcc = comps.iter().find(|c| c["name"] == "GNU Arm Embedded GCC").unwrap();
    assert!(s(&gcc["cpe"]).starts_with("cpe:2.3:a:gnu:gcc:"), "{gcc}");
    let libc = comps.iter().find(|c| s(&c["name"]).starts_with("newlib libc_nano")).unwrap();
    assert!(s(&libc["cpe"]).starts_with("cpe:2.3:a:newlib_project:newlib:"), "{libc}");
    assert!(comps.iter().find(|c| c["name"] == "libgcc").is_none_or(|c| c.get("cpe").is_none()));
    if let Some(libgcc) = record["vulnerabilities"]["not_checked"].as_array().unwrap().iter().find(|c| c["component"] == "libgcc") {
        assert!(s(&libgcc["reason"]).contains("looked up for the compiler"));
    }
}

#[test]
fn components_sharing_a_package_url_are_looked_up_once_in_osv() {
    needs!("arm-none-eabi-gcc");
    if !have("curl") {
        eprintln!("skipped: needs curl");
        return;
    }
    let t = T::new();
    t.changed_since_reference(); // 0.6.1
    let project = freertos_project(&t);
    // a second component with FreeRTOS's package URL, as the HAL and the
    // CMSIS-RTOS2 wrapper of an STM32Cube package share theirs
    write(
        project.join("flashwarden.yaml"),
        &format!("opaque:\n  - name: FreeRTOS copy\n    version: 'V10.0.1'\n    sha256: {SHA}\n    purl: 'pkg:github/FreeRTOS/FreeRTOS-Kernel@V10.0.1'\n    shipped: separately\n"),
    );
    write(t.p("api/osv/v1/query"), &json!({"vulns": [osv_16525()]}).to_string());
    let out = t.p("out");
    let done = std::process::Command::new(BIN)
        .args(["scan", "--cubeide", &project.display().to_string(), "-o", &out.display().to_string(), "--cve", "--cve-source", "osv"])
        .env("XDG_CONFIG_HOME", &t.xdg)
        .env("XDG_CACHE_HOME", &t.cache)
        .env("STM32CUBE_REPOSITORY", t.p("none"))
        .env("SOURCE_DATE_EPOCH", "1798822920")
        .env("FLASHWARDEN_OSV_URL", format!("file://{}", t.p("api/osv").display()))
        .output()
        .unwrap();
    assert!(done.status.success(), "{}", String::from_utf8_lossy(&done.stderr));
    let record = scan_json(&out)["vulnerabilities"].clone();
    let osv: Vec<&Value> = record["lookups"].as_array().unwrap().iter().filter(|l| l["source"] == "OSV").collect();
    assert_eq!(osv.len(), 1, "{osv:?}");
    assert_eq!(osv[0]["how"], "online");
    // both components still get the answer
    let on: Vec<&str> = record["statements"].as_array().unwrap().iter().filter(|x| x["id"] == "CVE-2018-16525").map(|x| s(&x["component"])).collect();
    assert_eq!(on.len(), 2, "{on:?}");
}
