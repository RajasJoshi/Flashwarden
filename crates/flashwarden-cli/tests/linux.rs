// SPDX-License-Identifier: Apache-2.0
//! Linux images built with Yocto and Buildroot (0.7.0), on made-up build
//! folders laid out as those build systems leave them: Yocto's
//! license.manifest, image_license.manifest and cve-check JSON, Buildroot's
//! show-info JSON, legal-info manifest and .config. The vulnerability data
//! are test data in the NVD API 2.0 format; no test uses the network.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use serde_json::{json, Value};

fn cve(id: &str, criteria: &str, range: Value) -> Value {
    let mut m = json!({"vulnerable": true, "criteria": criteria});
    for (k, v) in range.as_object().unwrap() {
        m[k] = v.clone();
    }
    json!({"cve": {
        "id": id, "sourceIdentifier": "cve@mitre.org", "published": "2023-11-18T22:15:08.000", "lastModified": "2024-11-21T08:22:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": format!("Test record {id}.")}],
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
            "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "baseScore": 7.5, "baseSeverity": "HIGH"}}]},
        "configurations": [{"nodes": [{"operator": "OR", "negate": false, "cpeMatch": [m]}]}],
        "references": [{"url": format!("https://example.org/{id}"), "source": "cve@mitre.org"}]
    }})
}

fn nvd(t: &T, items: Vec<Value>) -> PathBuf {
    write(
        t.p("nvd.json"),
        &json!({"resultsPerPage": items.len(), "startIndex": 0, "totalResults": items.len(), "format": "NVD_CVE", "version": "2.0", "vulnerabilities": items})
            .to_string(),
    )
}

const LICENSE_MANIFEST: &str = "PACKAGE NAME: busybox
PACKAGE VERSION: 1.36.1
RECIPE NAME: busybox
LICENSE: GPL-2.0-only & bzip2-1.0.4

PACKAGE NAME: busybox-syslog
PACKAGE VERSION: 1.36.1
RECIPE NAME: busybox
LICENSE: GPL-2.0-only & bzip2-1.0.4

PACKAGE NAME: libc6
PACKAGE VERSION: 2.39+git0+abcdef
RECIPE NAME: glibc
LICENSE: GPL-2.0-only & LGPL-2.1-or-later

PACKAGE NAME: libcurl4
PACKAGE VERSION: 8.4.0
RECIPE NAME: curl
LICENSE: curl

PACKAGE NAME: libssl3
PACKAGE VERSION: 3.2.1
RECIPE NAME: openssl
LICENSE: Apache-2.0

PACKAGE NAME: kernel-module-loop
PACKAGE VERSION: 6.6.52+git
RECIPE NAME: linux-yocto
LICENSE: GPL-2.0-only

PACKAGE NAME: base-files
PACKAGE VERSION: 3.0.14
RECIPE NAME: base-files
LICENSE: GPLv2

PACKAGE NAME: packagegroup-core-boot
PACKAGE VERSION: 1.0
RECIPE NAME: packagegroup-core-boot
LICENSE: MIT

PACKAGE NAME: firmware-blob
PACKAGE VERSION: 1.0
RECIPE NAME: vendor-firmware
LICENSE: CLOSED
";

const IMAGE_LICENSE_MANIFEST: &str = "NAME: linux-yocto
VERSION: 6.6.52+git-r0
LICENSE: GPL-2.0-only
FILES: Image

NAME: u-boot
VERSION: 2024.01-r0
LICENSE: GPL-2.0-or-later
FILES: u-boot.bin
";

fn cve_check_json() -> Value {
    json!({"version": "1", "package": [
        {"name": "busybox", "layer": "meta", "version": "1.36.1",
         "products": [{"product": "busybox", "cvesInRecord": "Yes"}],
         "issue": [
            {"id": "CVE-2022-28391", "status": "Patched", "detail": "backported-patch", "patch-file": ["/work/meta/recipes-core/busybox/busybox/CVE-2022-28391_01.patch"], "link": "https://nvd.nist.gov/vuln/detail/CVE-2022-28391"},
            {"id": "CVE-2023-42363", "status": "Unpatched", "summary": "use-after-free in awk", "scorev3": "5.5", "vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"},
            {"id": "CVE-2021-42374", "status": "Ignored", "detail": "not-applicable-config", "description": "unlzma is disabled"},
            {"id": "CVE-2018-1000500", "status": "Patched", "detail": "fixed-version"}
         ]},
        {"name": "curl", "layer": "meta", "version": "8.4.0",
         "products": [{"product": "haxx:curl", "cvesInRecord": "Yes"}, {"product": "haxx:libcurl", "cvesInRecord": "Yes"}], "issue": []},
        {"name": "glibc", "layer": "meta", "version": "2.39+git", "products": [{"product": "glibc", "cvesInRecord": "Yes"}],
         "issue": [{"id": "CVE-2024-9999", "status": "Unpatched", "summary": "only Yocto knows", "scorev3": "9.1"}]},
        {"name": "openssl", "layer": "meta", "version": "3.2.1", "products": [{"product": "openssl:openssl", "cvesInRecord": "Yes"}], "issue": []},
        {"name": "linux-yocto", "layer": "meta", "version": "6.6.52+git", "products": [{"product": "linux_kernel", "cvesInRecord": "Yes"}],
         "issue": [{"id": "CVE-2024-3333", "status": "Ignored", "detail": "disputed", "description": "upstream says not a bug"}]},
        {"name": "base-files", "layer": "meta", "version": "3.0.14", "products": [], "issue": []},
        {"name": "vendor-firmware", "layer": "meta-acme", "version": "1.0", "products": [{"product": "vendor-firmware", "cvesInRecord": "No"}], "issue": []}
    ]})
}

/// A Yocto build folder after `bitbake core-image-minimal` for qemuarm64.
fn yocto(t: &T, with_cve_json: bool) -> PathBuf {
    let top = t.p("build");
    write(top.join("conf/local.conf"), "MACHINE ??= \"qemuarm64\"\nDISTRO ?= \"poky\"\n");
    std::fs::create_dir_all(top.join("tmp/work/x86_64-linux/gcc-cross-aarch64/13.3.0")).unwrap();
    let lic = top.join("tmp/deploy/licenses/core-image-minimal-qemuarm64.rootfs-20261223090000");
    write(lic.join("license.manifest"), LICENSE_MANIFEST);
    write(lic.join("image_license.manifest"), IMAGE_LICENSE_MANIFEST);
    let images = top.join("tmp/deploy/images/qemuarm64");
    write(images.join("core-image-minimal-qemuarm64.rootfs.ext4"), "an ext4 image");
    write(images.join("core-image-minimal-qemuarm64.rootfs.testdata.json"), "{\"TARGET_ARCH\": \"aarch64\"}");
    if with_cve_json {
        write(images.join("core-image-minimal-qemuarm64.rootfs.json"), &cve_check_json().to_string());
    }
    top
}

fn yocto_records(t: &T) -> PathBuf {
    let range = |end: &str| json!({"versionEndIncluding": end});
    nvd(
        t,
        vec![
            // in range; Yocto's recipe patches it
            cve("CVE-2022-28391", "cpe:2.3:a:busybox:busybox:*:*:*:*:*:*:*:*", range("1.36.1")),
            // in range, and Yocto reports it unpatched too
            cve("CVE-2023-42363", "cpe:2.3:a:busybox:busybox:*:*:*:*:*:*:*:*", range("1.36.1")),
            // not in range; Yocto's CVE_STATUS ignores it
            cve("CVE-2021-42374", "cpe:2.3:a:busybox:busybox:*:*:*:*:*:*:*:*", range("1.33.1")),
            // libcurl is curl's second CPE product
            cve("CVE-2024-0001", "cpe:2.3:a:haxx:libcurl:*:*:*:*:*:*:*:*", json!({"versionEndExcluding": "8.6.0"})),
            // for another processor only
            cve("CVE-2024-1111", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:x64:*", json!({"versionEndExcluding": "3.3.0"})),
            // for this processor
            cve("CVE-2024-1112", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:arm64:*", json!({"versionEndExcluding": "3.3.0"})),
            cve("CVE-2024-2222", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", json!({"versionStartIncluding": "6.6", "versionEndExcluding": "6.6.60"})),
            cve("CVE-2024-3333", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", json!({"versionStartIncluding": "6.1", "versionEndExcluding": "6.7"})),
        ],
    )
}

fn statement<'a>(record: &'a Value, id: &str, component: &str) -> &'a Value {
    record["vulnerabilities"]["statements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == id && s["component"] == component)
        .unwrap_or_else(|| panic!("no statement {id} for {component}: {:#}", record["vulnerabilities"]))
}

fn components(out: &Path) -> Vec<String> {
    scan_json(out)["components"].as_array().unwrap().iter().map(|c| s(&c["name"]).to_string()).collect()
}

#[test]
fn yocto_image_sbom_and_vex() {
    let t = T::new();
    t.changed_since_reference();
    let top = yocto(&t, true);
    let data = yocto_records(&t);
    let out = t.p("out");
    let (code, stdout, stderr) = t.run(&[
        "scan".as_ref(),
        "--yocto".as_ref(),
        top.as_os_str(),
        "--cve-offline".as_ref(),
        "--cve-data".as_ref(),
        data.as_os_str(),
        "-o".as_ref(),
        out.as_os_str(),
    ]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(components(&out), ["base-files", "busybox", "curl", "glibc", "linux-yocto", "openssl", "u-boot", "vendor-firmware"]);
    let record = scan_json(&out);
    assert_eq!(record["system"], "Yocto");
    assert_eq!(record["target_arch"], "aarch64");
    assert_eq!(record["product"], "core-image-minimal-qemuarm64");
    assert!(s(&record["build_id_from"]).contains("core-image-minimal-qemuarm64.rootfs.ext4"));

    // SPDX: packages, licences, CPEs, the operating system
    assert_valid_spdx(&out);
    let pk = packages(&out);
    assert_eq!(s(&pk["core-image-minimal-qemuarm64"]["software_primaryPurpose"]), "operatingSystem");
    assert_eq!(s(&pk["linux-yocto"]["software_primaryPurpose"]), "operatingSystem");
    assert_eq!(s(&pk["u-boot"]["software_primaryPurpose"]), "firmware");
    assert_eq!(s(&pk["busybox"]["software_packageVersion"]), "1.36.1");
    assert_eq!(declared(&out, "busybox"), "GPL-2.0-only AND LicenseRef-bzip2-1.0.4");
    assert_eq!(declared(&out, "base-files"), "GPL-2.0-only");
    assert_eq!(declared(&out, "vendor-firmware"), "LicenseRef-CLOSED");
    let cpes: Vec<&str> = pk["curl"]["externalIdentifier"].as_array().unwrap().iter().map(|e| s(&e["identifier"])).collect();
    assert_eq!(cpes, ["cpe:2.3:a:haxx:curl:8.4.0:*:*:*:*:*:*:*", "cpe:2.3:a:haxx:libcurl:8.4.0:*:*:*:*:*:*:*"]);
    assert_eq!(s(&pk["glibc"]["externalIdentifier"][0]["identifier"]), "cpe:2.3:a:*:glibc:2.39:*:*:*:*:*:*:*");
    assert_eq!(s(&pk["linux-yocto"]["externalIdentifier"][0]["identifier"]), "cpe:2.3:o:linux:linux_kernel:6.6.52:*:*:*:*:*:*:*");
    assert!(pk["base-files"].get("externalIdentifier").is_none());
    assert!(!pk.contains_key("packagegroup-core-boot"));
    assert!(notes(&out, "busybox").iter().any(|n| n == "packages in the image: busybox, busybox-syslog"));
    assert!(notes(&out, "linux-yocto").iter().any(|n| n == "deployed beside the root file system: Image"));

    // VEX: Yocto's patch and CVE_STATUS decide, the processor counts
    assert_eq!(statement(&record, "CVE-2022-28391", "busybox")["status"], "fixed");
    assert_eq!(statement(&record, "CVE-2022-28391", "busybox")["by"], "Yocto");
    assert!(s(&statement(&record, "CVE-2022-28391", "busybox")["detail"]).contains("CVE-2022-28391_01.patch"));
    assert_eq!(statement(&record, "CVE-2023-42363", "busybox")["status"], "affected");
    assert_eq!(statement(&record, "CVE-2023-42363", "busybox")["by"], "flashwarden");
    let ignored = statement(&record, "CVE-2021-42374", "busybox");
    assert_eq!((ignored["status"].clone(), ignored["justification"].clone()), (json!("not_affected"), json!("vulnerable_code_not_present")));
    assert_eq!(statement(&record, "CVE-2024-0001", "curl")["status"], "affected");
    assert_eq!(statement(&record, "CVE-2024-1112", "openssl")["status"], "affected");
    assert_eq!(statement(&record, "CVE-2024-2222", "linux-yocto")["status"], "affected");
    assert!(s(&statement(&record, "CVE-2024-2222", "linux-yocto")["detail"]).contains("Yocto records no patch"));
    let disputed = statement(&record, "CVE-2024-3333", "linux-yocto");
    assert_eq!((disputed["status"].clone(), disputed["justification"].clone()), (json!("not_affected"), Value::Null));
    // Yocto alone reports it; the records here do not cover glibc 2.39
    assert_eq!(statement(&record, "CVE-2024-9999", "glibc")["status"], "under_investigation");
    let ids: Vec<&str> = record["vulnerabilities"]["statements"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert!(!ids.contains(&"CVE-2024-1111"), "a record for x64 matched an aarch64 image");
    assert!(!ids.contains(&"CVE-2018-1000500"), "a fixed-version status is not a statement of its own");
    let not_checked = record["vulnerabilities"]["not_checked"].as_array().unwrap();
    assert!(not_checked.iter().any(|n| n["component"] == "base-files"));

    let openvex = json(out.join("firmware.openvex.json"));
    let st = openvex["statements"].as_array().unwrap().iter().find(|s| s["vulnerability"]["name"] == "CVE-2024-3333").unwrap();
    assert!(st.get("justification").is_none() && s(&st["impact_statement"]).contains("disputed"));
    for file in ["firmware.cdx.json", "firmware.vex.cdx.json"] {
        let problems = flashwarden::api::validate(&out.join(file));
        assert!(problems.is_empty(), "{file}: {problems:?}");
    }
    let cdx = json(out.join("firmware.cdx.json"));
    assert_eq!(cdx["metadata"]["component"]["type"], "operating-system");
    let summary = summary(&out);
    assert!(summary.contains("Linux image built with Yocto; target processor: aarch64"), "{summary}");
    assert!(summary.contains("| busybox | 1.36.1 | busybox, busybox-syslog |"), "{summary}");
    let evidence = json(out.join("evidence.json"));
    assert!(evidence.as_array().unwrap().iter().any(|r| r["package"] == "libc6" && r["component"] == "glibc"));
}

#[test]
fn yocto_without_cve_json_guesses_products() {
    let t = T::new();
    t.changed_since_reference();
    let top = yocto(&t, false);
    let out = t.p("out");
    let (code, stdout, stderr) = t.run(&["scan".as_ref(), "--yocto".as_ref(), top.as_os_str(), "-o".as_ref(), out.as_os_str()]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stderr.contains("INHERIT += \"vex\""), "{stderr}");
    let pk = packages(&out);
    assert_eq!(s(&pk["base-files"]["externalIdentifier"][0]["identifier"]), "cpe:2.3:a:*:base-files:3.0.14:*:*:*:*:*:*:*");
    assert_eq!(s(&pk["linux-yocto"]["externalIdentifier"][0]["identifier"]), "cpe:2.3:o:linux:linux_kernel:6.6.52:*:*:*:*:*:*:*");
    assert_eq!(s(&pk["u-boot"]["externalIdentifier"][0]["identifier"]), "cpe:2.3:a:denx:u-boot:2024.01:*:*:*:*:*:*:*");
    assert!(notes(&out, "busybox").iter().any(|n| n.starts_with("CPE product guessed from the recipe name")));
    assert!(!out.join("firmware.cdx.json").exists());
}

#[test]
fn yocto_picks_the_image() {
    let t = T::new();
    t.changed_since_reference();
    let top = yocto(&t, true);
    let other = top.join("tmp/deploy/licenses/core-image-base-qemuarm64.rootfs-20261223100000/license.manifest");
    write(&other, "PACKAGE NAME: bash\nPACKAGE VERSION: 5.2.21\nRECIPE NAME: bash\nLICENSE: GPL-3.0-or-later\n");
    let out = t.p("out");
    let (code, _, _) =
        t.run(&["scan".as_ref(), "--yocto".as_ref(), top.as_os_str(), "--yocto-image".as_ref(), "core-image-minimal".as_ref(), "-o".as_ref(), out.as_os_str()]);
    assert_eq!(code, 0);
    assert!(components(&out).contains(&"busybox".to_string()));
    let out2 = t.p("out2");
    let (code, _, _) = t.run(&["scan".as_ref(), "--yocto".as_ref(), top.as_os_str(), "-o".as_ref(), out2.as_os_str()]);
    assert_eq!(code, 0);
    assert_eq!(components(&out2), ["bash"]);
    assert!(scan_json(&out2)["warnings"].as_array().unwrap().iter().any(|w| s(w).contains("choose one with --yocto-image")));
    let (code, _, stderr) =
        t.run(&["scan".as_ref(), "--yocto".as_ref(), top.as_os_str(), "--yocto-image".as_ref(), "nope".as_ref(), "-o".as_ref(), out2.as_os_str()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("the images built are: core-image-base-qemuarm64, core-image-minimal-qemuarm64"), "{stderr}");
    // a license.manifest named directly
    let out3 = t.p("out3");
    assert_eq!(t.code(&["scan".as_ref(), "--yocto".as_ref(), other.as_os_str(), "-o".as_ref(), out3.as_os_str()]), 0);
    assert_eq!(components(&out3), ["bash"]);
    // firmware-only options
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--yocto".as_ref(), top.as_os_str(), "--map".as_ref(), "x.map".as_ref(), "-o".as_ref(), out3.as_os_str()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("--map: only for firmware builds"), "{stderr}");
}

fn show_info() -> Value {
    json!({
        "busybox": {"type": "target", "name": "busybox", "virtual": false, "version": "1.36.1", "licenses": "GPL-2.0, bzip2-1.0.4 (libbb/bz2)",
            "dl_dir": "busybox", "downloads": [{"source": "busybox-1.36.1.tar.bz2", "uris": ["https+https://www.busybox.net/downloads", "http|urlencode+http://sources.buildroot.net/busybox"]}],
            "install_target": true, "install_staging": false, "install_images": false,
            "dependencies": ["host-skeleton", "skeleton", "libtirpc"], "reverse_dependencies": [],
            "cpe-id": "cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*", "ignore_cves": ["CVE-2022-28391"]},
        "libtirpc": {"type": "target", "name": "libtirpc", "virtual": false, "version": "1.3.4", "licenses": "BSD-3-Clause",
            "install_target": true, "install_staging": true, "install_images": false, "dependencies": [], "cpe-id": "cpe:2.3:a:libtirpc_project:libtirpc:1.3.4:*:*:*:*:*:*:*"},
        "linux": {"type": "target", "name": "linux", "virtual": false, "version": "6.1.61", "licenses": "GPL-2.0 (kernel), GPL-2.0 (kernel)",
            "install_target": true, "install_staging": false, "install_images": true, "dependencies": ["host-kmod"],
            "cpe-id": "cpe:2.3:o:linux:linux_kernel:6.1.61:*:*:*:*:*:*:*"},
        "uboot": {"type": "target", "name": "uboot", "virtual": false, "version": "2024.01", "licenses": "GPL-2.0+",
            "install_target": false, "install_staging": false, "install_images": true, "dependencies": [], "cpe-id": "cpe:2.3:a:denx:u-boot:2024.01:*:*:*:*:*:*:*"},
        "skeleton": {"type": "target", "name": "skeleton", "virtual": true, "version": "", "install_target": true, "dependencies": []},
        "skeleton-init-sysv": {"type": "target", "name": "skeleton-init-sysv", "virtual": false, "version": "", "licenses": "",
            "install_target": true, "install_staging": false, "install_images": false, "dependencies": []},
        "host-skeleton": {"type": "host", "name": "host-skeleton", "virtual": false, "version": ""},
        "host-kmod": {"type": "host", "name": "host-kmod", "virtual": false, "version": "31"},
        "rootfs-ext2": {"type": "rootfs", "name": "rootfs-ext2", "dependencies": []}
    })
}

fn buildroot(t: &T, info: bool) -> PathBuf {
    let out = t.p("br-out");
    write(out.join(".config"), "#\n# Automatically generated file; DO NOT EDIT.\n# Buildroot 2024.02.1 Configuration\n#\nBR2_ARCH=\"arm\"\nBR2_DEFCONFIG=\"/src/buildroot/configs/raspberrypi3_defconfig\"\n");
    write(out.join("images/rootfs.ext2"), "rootfs");
    write(out.join("images/zImage"), "kernel");
    std::os::unix::fs::symlink("rootfs.ext2", out.join("images/rootfs.ext4")).unwrap();
    if info {
        write(out.join("show-info.json"), &show_info().to_string());
    }
    write(
        out.join("legal-info/manifest.csv"),
        "\"PACKAGE\",\"VERSION\",\"LICENSE\",\"LICENSE FILES\",\"SOURCE ARCHIVE\",\"SOURCE SITE\",\"DEPENDENCIES WITH LICENSES\"\n\"busybox\",\"1.36.1\",\"GPL-2.0, bzip2-1.0.4 (libbb/bz2)\",\"LICENSE\",\"busybox-1.36.1.tar.bz2\",\"https://www.busybox.net/downloads\",\"\"\n\"zlib\",\"1.3.1\",\"Zlib\",\"README\",\"zlib-1.3.1.tar.xz\",\"https://www.zlib.net\",\"\"\n",
    );
    out
}

#[test]
fn buildroot_image_sbom_and_vex() {
    let t = T::new();
    t.changed_since_reference();
    let br = buildroot(&t, true);
    let range = |end: &str| json!({"versionEndExcluding": end});
    let data = nvd(
        &t,
        vec![
            cve("CVE-2022-28391", "cpe:2.3:a:busybox:busybox:*:*:*:*:*:*:*:*", range("1.37.0")),
            cve("CVE-2024-4444", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", range("6.1.70")),
            cve("CVE-2024-5555", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:arm64:*", range("6.1.70")),
            cve("CVE-2024-6666", "cpe:2.3:a:denx:u-boot:*:*:*:*:*:*:*:*", range("2024.04")),
        ],
    );
    let out = t.p("out");
    let (code, stdout, stderr) = t.run(&[
        "scan".as_ref(),
        "--buildroot".as_ref(),
        br.as_os_str(),
        "--cve-offline".as_ref(),
        "--cve-data".as_ref(),
        data.as_os_str(),
        "-o".as_ref(),
        out.as_os_str(),
    ]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(components(&out), ["busybox", "libtirpc", "linux", "skeleton-init-sysv", "uboot"]);
    let record = scan_json(&out);
    assert_eq!((record["system"].clone(), record["target_arch"].clone(), record["product"].clone()), (json!("Buildroot"), json!("arm"), json!("raspberrypi3")));
    assert_valid_spdx(&out);
    assert_eq!(declared(&out, "busybox"), "GPL-2.0-only AND LicenseRef-bzip2-1.0.4");
    assert_eq!(declared(&out, "linux"), "GPL-2.0-only");
    assert_eq!(declared(&out, "uboot"), "GPL-2.0-or-later");
    let pk = packages(&out);
    assert_eq!(s(&pk["busybox"]["software_downloadLocation"]), "https://www.busybox.net/downloads/busybox-1.36.1.tar.bz2");
    assert!(has(&relations(&out, "dependsOn"), "busybox", "libtirpc"));
    // rootfs.ext4 links to rootfs.ext2: listed once
    let files: Vec<String> = graph(&out).iter().filter(|e| e["type"] == "software_File").map(|e| s(&e["name"]).to_string()).collect();
    assert_eq!(files.len(), 2, "{files:?}");

    let ignored = statement(&record, "CVE-2022-28391", "busybox");
    assert_eq!((ignored["status"].clone(), ignored["by"].clone()), (json!("not_affected"), json!("Buildroot")));
    assert!(s(&ignored["detail"]).contains("BUSYBOX_IGNORE_CVES"));
    assert_eq!(statement(&record, "CVE-2024-4444", "linux")["status"], "affected");
    assert_eq!(statement(&record, "CVE-2024-6666", "uboot")["status"], "affected");
    let ids: Vec<&str> = record["vulnerabilities"]["statements"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert!(!ids.contains(&"CVE-2024-5555"));
    let not_checked = record["vulnerabilities"]["not_checked"].as_array().unwrap();
    assert!(not_checked.iter().any(|n| n["component"] == "skeleton-init-sysv"));
    for file in ["firmware.cdx.json", "firmware.vex.cdx.json"] {
        let problems = flashwarden::api::validate(&out.join(file));
        assert!(problems.is_empty(), "{file}: {problems:?}");
    }
    assert!(summary(&out).contains("Linux image built with Buildroot; target processor: arm"));
}

#[test]
fn buildroot_legal_info_and_errors() {
    let t = T::new();
    t.changed_since_reference();
    let br = buildroot(&t, false);
    let out = t.p("out");
    let (code, stdout, stderr) = t.run(&["scan".as_ref(), "--buildroot".as_ref(), br.as_os_str(), "-o".as_ref(), out.as_os_str()]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stderr.contains("make show-info"), "{stderr}");
    assert_eq!(components(&out), ["busybox", "zlib"]);
    assert_eq!(declared(&out, "zlib"), "Zlib");
    assert_eq!(s(&packages(&out)["zlib"]["software_downloadLocation"]), "https://www.zlib.net/zlib-1.3.1.tar.xz");
    std::fs::remove_file(br.join("legal-info/manifest.csv")).unwrap();
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--buildroot".as_ref(), br.as_os_str(), "-o".as_ref(), out.as_os_str()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("no show-info.json or legal-info/manifest.csv"), "{stderr}");
    // show-info given elsewhere
    let info = write(t.p("info.json"), &show_info().to_string());
    let (code, _, _) =
        t.run(&["scan".as_ref(), "--buildroot".as_ref(), br.as_os_str(), "--show-info".as_ref(), info.as_os_str(), "-o".as_ref(), out.as_os_str()]);
    assert_eq!(code, 0);
    assert!(components(&out).contains(&"libtirpc".to_string()));
}

// --- 0.7.1: Yocto's SPDX 3 and sbom-cve-check, the kernel's compiled sources, Rust crates

fn spdx_pkg(id: &str, name: &str, extra: Value) -> Value {
    let mut p = json!({"type": "software_Package", "spdxId": id, "name": name});
    for (k, v) in extra.as_object().unwrap() {
        p[k] = v.clone();
    }
    p
}

/// Yocto 6.0's image SPDX document, as sbom-cve-check enriches it.
fn yocto_image_spdx() -> Value {
    json!({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
        {"type": "Organization", "spdxId": "urn:oe", "name": "OpenEmbedded"},
        spdx_pkg("urn:busybox", "busybox", json!({"software_packageVersion": "1.36.1", "suppliedBy": "urn:oe",
            "software_packageUrl": "pkg:yocto/core/busybox@1.36.1",
            "software_downloadLocation": "https://busybox.net/downloads/busybox-1.36.1.tar.bz2",
            "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "cpe23", "identifier": "cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*"}]})),
        spdx_pkg("urn:base-files", "base-files", json!({"externalIdentifier": [
            {"type": "ExternalIdentifier", "externalIdentifierType": "cpe23", "identifier": "cpe:2.3:a:openembedded:base-files:3.0.14:*:*:*:*:*:*:*"}]})),
        spdx_pkg("urn:rg", "ripgrep", json!({"software_packageVersion": "14.1.0"})),
        {"type": "build_Build", "spdxId": "urn:rg-fetch", "name": "recipe-ripgrep:do_fetch"},
        {"type": "software_File", "spdxId": "urn:memchr", "name": "memchr-2.7.4.crate", "software_packageUrl": "pkg:cargo/memchr@2.7.4"},
        {"type": "software_File", "spdxId": "urn:smallvec", "name": "smallvec-1.13.2.crate", "software_downloadLocation": "crate://crates.io/smallvec/1.13.2"},
        {"type": "Relationship", "spdxId": "urn:r1", "from": "urn:rg-fetch", "relationshipType": "hasInput", "to": ["urn:memchr", "urn:smallvec"]},
        {"type": "security_Vulnerability", "spdxId": "urn:v1", "name": "CVE-2023-42363",
            "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "cve", "identifier": "CVE-2023-42363"}]},
        {"type": "security_VexNotAffectedVulnAssessmentRelationship", "spdxId": "urn:x1", "from": "urn:v1", "relationshipType": "doesNotAffect",
            "to": ["urn:busybox"], "security_justificationType": "vulnerableCodeNotPresent", "security_impactStatement": "awk is not built"}
    ]})
}

fn kernel_recipe_spdx(files: &[&str]) -> Value {
    let mut g = vec![spdx_pkg("urn:k", "linux-yocto", json!({"software_packageVersion": "6.6.52+git"}))];
    for (i, f) in files.iter().enumerate() {
        g.push(json!({"type": "software_File", "spdxId": format!("urn:f{i}"), "name": format!("linux-6.6.52/{f}"), "software_primaryPurpose": "source"}));
    }
    json!({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": g})
}

/// A kernel CNA record (CVE JSON 5) as the vulns repository holds it.
fn cna_record(id: &str, files: &[&str]) -> Value {
    json!({"dataType": "CVE_RECORD", "dataVersion": "5.1", "cveMetadata": {"cveId": id, "assignerShortName": "Linux"},
    "containers": {"cna": {"affected": [
        {"vendor": "Linux", "product": "Linux", "programFiles": files, "repo": "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git", "versions": []}
    ]}}})
}

fn kernel_vulns(t: &T, records: &[(&str, &[&str])]) -> PathBuf {
    let dir = t.p("vulns");
    for (id, files) in records {
        let year = &id[4..8];
        write(dir.join(format!("cve/published/{year}/{id}.json")), &cna_record(id, files).to_string());
        write(dir.join(format!("cve/published/{year}/{id}.sha1")), "abc");
    }
    dir
}

fn rust_osv(t: &T) -> PathBuf {
    write(
        t.p("osv.json"),
        &json!([
            {"id": "RUSTSEC-2025-0001", "aliases": ["CVE-2025-1111"], "summary": "memchr: out-of-bounds read", "modified": "2025-01-01T00:00:00Z",
             "affected": [{"package": {"ecosystem": "crates.io", "name": "memchr"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.7.5"}]}]}]},
            {"id": "RUSTSEC-2025-0002", "summary": "smallvec: old bug", "modified": "2025-01-01T00:00:00Z",
             "affected": [{"package": {"ecosystem": "crates.io", "name": "smallvec"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]}]}
        ])
        .to_string(),
    )
}

fn inputs(out: &Path) -> Vec<String> {
    scan_json(out)["inputs"].as_array().unwrap().iter().map(|i| s(&i["what"]).to_string()).collect()
}

#[test]
fn yocto_spdx_sbom_cve_check_kernel_and_crates() {
    let t = T::new();
    t.changed_since_reference();
    let top = yocto(&t, false);
    let lic = top.join("tmp/deploy/licenses/core-image-minimal-qemuarm64.rootfs-20261223090000/license.manifest");
    write(&lic, &format!("{LICENSE_MANIFEST}\nPACKAGE NAME: ripgrep\nPACKAGE VERSION: 14.1.0\nRECIPE NAME: ripgrep\nLICENSE: MIT | Unlicense\n"));
    let images = top.join("tmp/deploy/images/qemuarm64");
    write(images.join("core-image-minimal-qemuarm64.rootfs.sbom-cve-check.yocto.json"), &cve_check_json().to_string());
    write(images.join("core-image-minimal-qemuarm64.rootfs.sbom-cve-check.spdx.json"), &yocto_image_spdx().to_string());
    write(
        top.join("tmp/deploy/spdx/3.0.1/qemuarm64/recipes/recipe-linux-yocto.spdx.json"),
        &kernel_recipe_spdx(&["drivers/net/tun.c", "net/core/sock.c", "include/linux/skbuff.h"]).to_string(),
    );
    let more = nvd(&t, vec![cve("CVE-2024-7777", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", json!({"versionEndExcluding": "6.6.70"}))]);
    std::fs::rename(&more, t.p("nvd-kernel.json")).unwrap();
    let data = yocto_records(&t);
    let osv = rust_osv(&t);
    let vulns = kernel_vulns(&t, &[("CVE-2024-2222", &["net/sctp/socket.c"]), ("CVE-2024-7777", &["drivers/net/tun.c", "drivers/net/tap.c"])]);
    let out = t.p("out");
    let mut args: Vec<&std::ffi::OsStr> = vec!["scan".as_ref(), "--yocto".as_ref(), top.as_os_str(), "--cve-offline".as_ref()];
    let kernel_data = t.p("nvd-kernel.json");
    for d in [&data, &kernel_data, &osv] {
        args.push("--cve-data".as_ref());
        args.push(d.as_os_str());
    }
    args.extend(["--kernel-vulns".as_ref(), vulns.as_os_str(), "-o".as_ref(), out.as_os_str()]);
    let (code, stdout, stderr) = t.run(&args);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let ins = inputs(&out);
    for want in ["sbom-cve-check JSON", "Yocto SPDX 3", "kernel compiled sources"] {
        assert!(ins.iter().any(|i| i == want), "{ins:?}");
    }
    assert!(components(&out).contains(&"memchr".to_string()) && components(&out).contains(&"smallvec".to_string()));
    assert_valid_spdx(&out);
    let pk = packages(&out);
    assert_eq!(s(&pk["memchr"]["software_packageUrl"]), "pkg:cargo/memchr@2.7.4");
    assert_eq!(s(&pk["busybox"]["software_packageUrl"]), "pkg:yocto/core/busybox@1.36.1");
    assert_eq!(s(&pk["busybox"]["software_downloadLocation"]), "https://busybox.net/downloads/busybox-1.36.1.tar.bz2");
    let deps = relations(&out, "dependsOn");
    assert!(has(&deps, "ripgrep", "memchr") && has(&deps, "ripgrep", "smallvec"), "{deps:?}");
    // the JSON's CPEs win over the SPDX's
    assert_eq!(s(&pk["base-files"].get("externalIdentifier").map(|_| json!("x")).unwrap_or(json!("none"))), "none");

    let record = scan_json(&out);
    // Yocto's SPDX VEX outranks the JSON's Unpatched
    let awk = statement(&record, "CVE-2023-42363", "busybox");
    assert_eq!(
        (awk["status"].clone(), awk["by"].clone(), awk["justification"].clone()),
        (json!("not_affected"), json!("Yocto"), json!("vulnerable_code_not_present"))
    );
    assert!(s(&awk["detail"]).contains("awk is not built"));
    assert!(s(&statement(&record, "CVE-2023-42363", "busybox")["detail"]).contains("sbom-cve-check.spdx.json"));
    // the kernel: not compiled -> not_affected, compiled -> affected with the file named
    let sctp = statement(&record, "CVE-2024-2222", "linux-yocto");
    assert_eq!((sctp["status"].clone(), sctp["justification"].clone()), (json!("not_affected"), json!("vulnerable_code_not_present")));
    assert!(s(&sctp["detail"]).contains("net/sctp/socket.c") && s(&sctp["detail"]).contains("SPDX_INCLUDE_COMPILED_SOURCES"), "{sctp}");
    let tun = statement(&record, "CVE-2024-7777", "linux-yocto");
    assert_eq!(tun["status"], "affected");
    assert!(s(&tun["detail"]).contains("drivers/net/tun.c is compiled into this kernel"), "{tun}");
    // Yocto's own CVE_STATUS stays as it was
    assert_eq!(statement(&record, "CVE-2024-3333", "linux-yocto")["status"], "not_affected");
    // crates: OSV data by ecosystem and name
    let rust = statement(&record, "CVE-2025-1111", "memchr");
    assert_eq!(rust["status"], "affected");
    let ids: Vec<&str> = record["vulnerabilities"]["statements"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert!(!ids.contains(&"RUSTSEC-2025-0002"), "smallvec 1.13.2 is fixed");
    for file in ["firmware.cdx.json", "firmware.vex.cdx.json"] {
        let problems = flashwarden::api::validate(&out.join(file));
        assert!(problems.is_empty(), "{file}: {problems:?}");
    }
    let cdx = json(out.join("firmware.cdx.json"));
    assert!(cdx["components"].as_array().unwrap().iter().any(|c| c["purl"] == "pkg:cargo/smallvec@1.13.2"));

    // --no-yocto-spdx: as 0.7.0, the kernel from its build folder only, no crates
    let out2 = t.p("out2");
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--yocto".as_ref(), top.as_os_str(), "--no-yocto-spdx".as_ref(), "-o".as_ref(), out2.as_os_str()]);
    assert_eq!(code, 0, "{stderr}");
    assert!(!components(&out2).contains(&"memchr".to_string()));
    assert!(!inputs(&out2).iter().any(|i| i == "Yocto SPDX 3" || i == "kernel compiled sources"));
    assert!(stderr.contains("SPDX_INCLUDE_COMPILED_SOURCES:pn-linux-yocto"), "{stderr}");
}

#[test]
fn yocto_spdx_without_cve_json_names_cpes() {
    let t = T::new();
    t.changed_since_reference();
    let top = yocto(&t, false);
    write(top.join("tmp/deploy/images/qemuarm64/core-image-minimal-qemuarm64.rootfs.spdx.json"), &yocto_image_spdx().to_string());
    let out = t.p("out");
    let (code, stdout, stderr) = t.run(&["scan".as_ref(), "--yocto".as_ref(), top.as_os_str(), "-o".as_ref(), out.as_os_str()]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stderr.contains("core/yocto/sbom-cve-check"), "{stderr}");
    let pk = packages(&out);
    assert_eq!(s(&pk["base-files"]["externalIdentifier"][0]["identifier"]), "cpe:2.3:a:openembedded:base-files:3.0.14:*:*:*:*:*:*:*");
    assert!(notes(&out, "base-files").iter().any(|n| n == "CPE product from Yocto's SPDX (openembedded:base-files)"));
    // still guessed where the SPDX names none
    assert!(notes(&out, "glibc").iter().any(|n| n.starts_with("CPE product guessed")));
    // an SPDX 2.2 file found is left out with a warning; given, it is an error
    write(top.join("tmp/deploy/images/qemuarm64/core-image-minimal-qemuarm64.rootfs.spdx.json"), "{\"spdxVersion\": \"SPDX-2.2\"}");
    let (code, _, _) = t.run(&["scan".as_ref(), "--yocto".as_ref(), top.as_os_str(), "-o".as_ref(), out.as_os_str()]);
    assert_eq!(code, 0);
    assert!(scan_json(&out)["warnings"].as_array().unwrap().iter().any(|w| s(w).contains("SPDX 2.2 output is not read")));
    let old = top.join("tmp/deploy/images/qemuarm64/core-image-minimal-qemuarm64.rootfs.spdx.json");
    let (code, _, stderr) =
        t.run(&["scan".as_ref(), "--yocto".as_ref(), top.as_os_str(), "--yocto-spdx".as_ref(), old.as_os_str(), "-o".as_ref(), out.as_os_str()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("not an SPDX 3 JSON-LD document"), "{stderr}");
}

/// Buildroot's kernel build folder (built in place) with kbuild .cmd files.
fn buildroot_kernel(br: &Path) {
    let k = br.join("build/linux-6.1.61");
    write(k.join(".config"), "CONFIG_NET=y\n");
    write(k.join("Module.symvers"), "");
    write(
        k.join("net/core/.sock.o.cmd"),
        "savedcmd_net/core/sock.o := gcc -Wp,-MMD,net/core/.sock.o.d ...\n\nsource_net/core/sock.o := net/core/sock.c\n\ndeps_net/core/sock.o := \\\n  include/linux/compiler-version.h \\\n    $(wildcard include/config/CC_VERSION_TEXT) \\\n  include/linux/skbuff.h \\\n\nnet/core/sock.o: $(deps_net/core/sock.o)\n\n$(deps_net/core/sock.o):\n",
    );
    write(k.join("drivers/net/.tun.o.cmd"), "source_drivers/net/tun.o := drivers/net/tun.c\n\ndeps_drivers/net/tun.o := \\\n  include/linux/if_tun.h \\\n\n");
}

#[test]
fn buildroot_kernel_sources_and_crates() {
    let t = T::new();
    t.changed_since_reference();
    let br = buildroot(&t, true);
    let mut info = show_info();
    info["ripgrep"] = json!({"type": "target", "name": "ripgrep", "virtual": false, "version": "14.1.0", "licenses": "MIT or Unlicense",
        "install_target": true, "install_staging": false, "install_images": false, "dependencies": ["host-rustc"]});
    write(br.join("show-info.json"), &info.to_string());
    write(
        br.join("build/ripgrep-14.1.0/Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"memchr\"\nversion = \"2.7.4\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"ripgrep\"\nversion = \"14.1.0\"\n\n[[package]]\nname = \"grep-git\"\nversion = \"0.1.0\"\nsource = \"git+https://example.org/grep#abc\"\n",
    );
    buildroot_kernel(&br);
    let data = nvd(
        &t,
        vec![
            cve("CVE-2024-4444", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", json!({"versionEndExcluding": "6.1.70"})),
            cve("CVE-2024-4445", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", json!({"versionEndExcluding": "6.1.70"})),
            cve("CVE-2024-4446", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", json!({"versionEndExcluding": "6.1.70"})),
        ],
    );
    let osv = rust_osv(&t);
    let vulns = kernel_vulns(&t, &[("CVE-2024-4444", &["drivers/gpu/drm/drm_gem.c"]), ("CVE-2024-4445", &["include/linux/skbuff.h"])]);
    let out = t.p("out");
    let run = |extra: &[&std::ffi::OsStr], out: &Path| {
        let mut args: Vec<&std::ffi::OsStr> = vec!["scan".as_ref(), "--buildroot".as_ref(), br.as_os_str(), "--cve-offline".as_ref()];
        args.extend(["--cve-data".as_ref(), data.as_os_str(), "--cve-data".as_ref(), osv.as_os_str(), "--kernel-vulns".as_ref(), vulns.as_os_str()]);
        args.extend(extra);
        args.extend(["-o".as_ref(), out.as_os_str()]);
        t.run(&args)
    };
    let (code, stdout, stderr) = run(&[], &out);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(inputs(&out).iter().any(|i| i == "kernel compiled sources"));
    assert!(inputs(&out).iter().any(|i| i == "Cargo.lock of ripgrep"));
    assert!(has(&relations(&out, "dependsOn"), "ripgrep", "memchr"));
    assert!(!components(&out).contains(&"grep-git".to_string()));
    let record = scan_json(&out);
    assert!(record["warnings"].as_array().unwrap().iter().any(|w| s(w).contains("1 crate(s) from git")));
    let drm = statement(&record, "CVE-2024-4444", "linux");
    assert_eq!(drm["status"], "not_affected");
    assert!(s(&drm["detail"]).contains(".cmd files"), "{drm}");
    // a header the compiled files include counts as compiled
    assert_eq!(statement(&record, "CVE-2024-4445", "linux")["status"], "affected");
    // no record in the vulns clone: left as matched by version, with a warning
    assert_eq!(statement(&record, "CVE-2024-4446", "linux")["status"], "affected");
    assert!(
        record["vulnerabilities"]["warnings"].as_array().unwrap().iter().any(|w| s(w).contains("no file list from the kernel CNA")),
        "{}",
        record["vulnerabilities"]
    );
    assert_eq!(statement(&record, "CVE-2025-1111", "memchr")["status"], "affected");

    // a list given with --kernel-sources wins
    let list = write(t.p("compiled.txt"), "# what the kernel compiled\ndrivers/gpu/drm/drm_gem.c\n./net/core/sock.c\n");
    let out2 = t.p("out2");
    let (code, _, stderr) = run(&["--kernel-sources".as_ref(), list.as_os_str()], &out2);
    assert_eq!(code, 0, "{stderr}");
    let record = scan_json(&out2);
    let drm = statement(&record, "CVE-2024-4444", "linux");
    assert_eq!(drm["status"], "affected");
    assert!(s(&drm["detail"]).contains("--kernel-sources"), "{drm}");
    assert_eq!(statement(&record, "CVE-2024-4445", "linux")["status"], "not_affected");
}

#[test]
fn linux_only_options() {
    let t = T::new();
    t.changed_since_reference();
    let list = write(t.p("k.txt"), "net/core/sock.c\n");
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--cubeide".as_ref(), t.p("nope").as_os_str(), "--kernel-sources".as_ref(), list.as_os_str()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("--kernel-sources and --kernel-vulns: only with --yocto, --buildroot or --openwrt"), "{stderr}");
    let br = buildroot(&t, true);
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--buildroot".as_ref(), br.as_os_str(), "--no-yocto-spdx".as_ref()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("only with --yocto"), "{stderr}");
    let empty = write(t.p("empty.txt"), "# nothing\n");
    let (code, _, stderr) =
        t.run(&["scan".as_ref(), "--buildroot".as_ref(), br.as_os_str(), "--kernel-sources".as_ref(), empty.as_os_str(), "-o".as_ref(), t.p("o").as_os_str()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("no file paths in it"), "{stderr}");
    let (code, _, stderr) = t.run(&[
        "scan".as_ref(),
        "--buildroot".as_ref(),
        br.as_os_str(),
        "--cve-offline".as_ref(),
        "--kernel-vulns".as_ref(),
        t.p("nodir").as_os_str(),
        "-o".as_ref(),
        t.p("o").as_os_str(),
    ]);
    // no kernel CVE matched (no data), so the folder is never read
    assert_eq!(code, 0, "{stderr}");
}
