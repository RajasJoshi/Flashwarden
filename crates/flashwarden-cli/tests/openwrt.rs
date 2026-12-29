// SPDX-License-Identifier: Apache-2.0
//! OpenWrt images (0.7.2), on made-up build trees laid out as OpenWrt
//! leaves them: the image's CycloneDX SBOM (CONFIG_JSON_CYCLONEDX_SBOM, as
//! scripts/package-metadata.pl writes it), its .manifest, profiles.json,
//! tmp/.packageinfo and the kernel's build folder. The vulnerability data are
//! test data in the NVD API 2.0 format; no test uses the network.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use serde_json::{json, Value};

const IMAGE: &str = "openwrt-24.10.0-mediatek-filogic-bananapi_bpi-r4";

fn cve(id: &str, criteria: &str, range: Value) -> Value {
    let mut m = json!({"vulnerable": true, "criteria": criteria});
    for (k, v) in range.as_object().unwrap() {
        m[k] = v.clone();
    }
    json!({"cve": {
        "id": id, "sourceIdentifier": "cve@mitre.org", "published": "2024-11-18T22:15:08.000", "lastModified": "2024-11-21T08:22:00.000",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": format!("Test record {id}.")}],
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary",
            "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "baseScore": 7.5, "baseSeverity": "HIGH"}}]},
        "configurations": [{"nodes": [{"operator": "OR", "negate": false, "cpeMatch": [m]}]}],
        "references": [{"url": format!("https://example.org/{id}"), "source": "cve@mitre.org"}]
    }})
}

fn nvd(t: &T) -> PathBuf {
    let items = vec![
        cve("CVE-2024-5535", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", json!({"versionStartIncluding": "3.0.0", "versionEndExcluding": "3.0.15"})),
        cve("CVE-2024-9143", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", json!({"versionStartIncluding": "3.0.0", "versionEndExcluding": "3.0.16"})),
        cve("CVE-2025-0001", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:*:*:*:*:*:*:*:*", json!({"versionEndExcluding": "2025.87"})),
        cve("CVE-2025-1000", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", json!({"versionStartIncluding": "6.6", "versionEndExcluding": "6.6.80"})),
        cve("CVE-2025-1001", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", json!({"versionStartIncluding": "6.6", "versionEndExcluding": "6.6.80"})),
    ];
    write(
        t.p("nvd.json"),
        &json!({"resultsPerPage": items.len(), "startIndex": 0, "totalResults": items.len(), "format": "NVD_CVE", "version": "2.0", "vulnerabilities": items})
            .to_string(),
    )
}

fn kernel_vulns(t: &T) -> PathBuf {
    let dir = t.p("vulns");
    for (id, files) in [("CVE-2025-1000", ["drivers/gpu/drm/drm_gem.c"]), ("CVE-2025-1001", ["net/core/sock.c"])] {
        let record = json!({"dataType": "CVE_RECORD", "dataVersion": "5.1", "cveMetadata": {"cveId": id, "assignerShortName": "Linux"},
            "containers": {"cna": {"affected": [{"vendor": "Linux", "product": "Linux", "programFiles": files, "versions": []}]}}});
        write(dir.join(format!("cve/published/2025/{id}.json")), &record.to_string());
    }
    dir
}

/// The image's SBOM as OpenWrt 24.10 writes it: CPE 2.2 with the version,
/// licence expressions split into names.
fn sbom() -> Value {
    json!({
        "bomFormat": "CycloneDX", "specVersion": "1.4", "serialNumber": "urn:uuid:3b8f0c1e-4a2d-4c6b-9e1f-2a3b4c5d6e7f", "version": 1,
        "metadata": {"timestamp": "2025-02-03T12:00:00Z"},
        "components": [
            {"name": "base-files", "version": "1631", "licenses": [{"license": {"name": "GPL-2.0"}}], "type": "application"},
            {"name": "busybox", "version": "1.36.1", "licenses": [{"license": {"name": "GPL-2.0"}}], "cpe": "cpe:/a:busybox:busybox:1.36.1", "type": "application"},
            {"name": "dropbear", "version": "2024.86", "licenses": [{"license": {"name": "MIT"}}], "cpe": "cpe:/a:dropbear_ssh_project:dropbear_ssh:2024.86", "type": "application"},
            {"name": "jsonfilter", "version": "2024.01.23~594cfa86", "licenses": [{"license": {"name": "ISC"}}], "type": "application"},
            {"name": "kernel", "version": "6.6.73", "licenses": [{"license": {"name": "GPL-2.0"}}], "cpe": "cpe:/o:linux:linux_kernel:6.6.73", "type": "operating-system"},
            {"name": "kmod-nft-core", "version": "6.6.73", "licenses": [{"license": {"name": "GPL-2.0"}}], "type": "application"},
            {"name": "libopenssl3", "version": "3.0.15", "licenses": [{"license": {"name": "Apache-2.0"}}], "cpe": "cpe:/a:openssl:openssl:3.0.15", "type": "library"},
            {"name": "libustream-mbedtls20201210", "version": "2024.07.28~99bd3d2b", "licenses": [{"license": {"name": "ISC"}}], "type": "library"},
            {"name": "mt7988-wo-firmware", "version": "20241110", "licenses": [{"license": {"name": "GPL-2.0-or-later"}}, {"license": {"name": "OR"}}, {"license": {"name": "MIT"}}], "type": "firmware"}
        ]
    })
}

const MANIFEST: &str = "base-files - 1631-r1\nbusybox - 1.36.1-r2\ndropbear - 2024.86-r1\njsonfilter - 2024.01.23~594cfa86-r1\nkernel - 6.6.73~4f2d3c1e53b1d2c6a5f1d1aab0e1a1d2-r1\nkmod-nft-core - 6.6.73-r1\nlibopenssl3 - 3.0.15-r1\nlibustream-mbedtls20201210 - 2024.07.28~99bd3d2b-r1\nmt7988-wo-firmware - 20241110-r1\n";

const PACKAGEINFO: &str = "Source-Makefile: package/base-files/Makefile
Package: base-files
Version: 1631-r1
Depends: +netifd +jsonfilter +fstools
License: GPL-2.0
Category: Base system

Source-Makefile: package/utils/busybox/Makefile
Package: busybox
Version: 1.36.1-r2
Depends: +libc +BUSYBOX_CONFIG_PAM:libpam
License: GPL-2.0
CPE-ID: cpe:/a:busybox:busybox
Category: Base system

Source-Makefile: package/network/services/dropbear/Makefile
Package: dropbear
Version: 2024.86-r1
Depends: +libc @!USE_UCLIBC
License: MIT
CPE-ID: cpe:/a:dropbear_ssh_project:dropbear_ssh
Category: Base system

Source-Makefile: package/libs/openssl/Makefile
Package: libopenssl
Version: 3.0.15-r1
Depends: +libc +libatomic
License: Apache-2.0
CPE-ID: cpe:/a:openssl:openssl
Category: Libraries
ABI-Version: 3

Source-Makefile: package/libs/ustream-ssl/Makefile
Package: libustream-mbedtls
Version: 2024.07.28~99bd3d2b-r1
Depends: +libubox +libmbedtls
License: ISC
Category: Libraries
ABI-Version: 20201210

Source-Makefile: package/utils/jsonfilter/Makefile
Package: jsonfilter
Version: 2024.01.23~594cfa86-r1
Depends: +libubox +libjson-c
License: ISC
Category: Utilities

Source-Makefile: package/kernel/linux/Makefile
Package: kmod-nft-core
Version: 6.6.73-r1
Depends: +kmod-nfnetlink
Category: Kernel modules

Source-Makefile: package/firmware/linux-firmware/Makefile
Package: mt7988-wo-firmware
Version: 20241110-r1
License: GPL-2.0-or-later OR MIT
Category: Firmware
";

/// An OpenWrt build tree with one built image.
fn openwrt(t: &T, with_sbom: bool, with_packageinfo: bool) -> PathBuf {
    let top = t.p("openwrt");
    write(top.join("rules.mk"), "# rules\n");
    write(top.join("include/image.mk"), "# image\n");
    write(top.join(".config"), "CONFIG_TARGET_mediatek=y\nCONFIG_TARGET_BOARD=\"mediatek\"\nCONFIG_TARGET_SUBTARGET=\"filogic\"\nCONFIG_ARCH=\"aarch64\"\n");
    let bin = top.join("bin/targets/mediatek/filogic");
    if with_sbom {
        write(bin.join(format!("{IMAGE}.bom.cdx.json")), &sbom().to_string());
    }
    write(bin.join(format!("{IMAGE}.manifest")), MANIFEST);
    write(bin.join(format!("{IMAGE}-squashfs-sysupgrade.itb")), "a sysupgrade image");
    write(bin.join("sha256sums"), "abc *x\n");
    write(bin.join("packages/Packages.bom.cdx.json"), "{\"bomFormat\": \"CycloneDX\", \"components\": []}");
    write(
        bin.join("profiles.json"),
        &json!({"arch_packages": "aarch64_cortex-a53", "target": "mediatek/filogic", "version_number": "24.10.0", "version_code": "r28427-6df0e3d02a",
            "profiles": {"bananapi_bpi-r4": {"titles": [{"vendor": "Bananapi", "model": "BPi-R4"}]}}})
        .to_string(),
    );
    if with_packageinfo {
        write(top.join("tmp/.packageinfo"), PACKAGEINFO);
    }
    top
}

fn kernel_build(top: &Path) {
    let k = top.join("build_dir/target-aarch64_cortex-a53_musl/linux-mediatek_filogic/linux-6.6.73");
    write(k.join(".config"), "CONFIG_NET=y\n");
    write(k.join("vmlinux"), "elf");
    write(k.join("net/core/.sock.o.cmd"), "source_net/core/sock.o := net/core/sock.c\n\ndeps_net/core/sock.o := \\\n  include/linux/skbuff.h \\\n\n");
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

fn inputs(out: &Path) -> Vec<String> {
    scan_json(out)["inputs"].as_array().unwrap().iter().map(|i| s(&i["what"]).to_string()).collect()
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().map(|x| s(x).to_string()).collect()).unwrap_or_default()
}

#[test]
fn openwrt_sbom_cve_vex_and_kernel() {
    let t = T::new();
    t.changed_since_reference();
    let top = openwrt(&t, true, true);
    kernel_build(&top);
    let (data, vulns) = (nvd(&t), kernel_vulns(&t));
    let out = t.p("out");
    let (code, stdout, stderr) = t.run(&[
        "scan".as_ref(),
        "--openwrt".as_ref(),
        top.as_os_str(),
        "--cve-offline".as_ref(),
        "--cve-data".as_ref(),
        data.as_os_str(),
        "--kernel-vulns".as_ref(),
        vulns.as_os_str(),
        "-o".as_ref(),
        out.as_os_str(),
    ]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert_eq!(
        components(&out),
        ["base-files", "busybox", "dropbear", "jsonfilter", "kernel", "kmod-nft-core", "libopenssl3", "libustream-mbedtls20201210", "mt7988-wo-firmware"]
    );
    let record = scan_json(&out);
    assert_eq!(record["system"], "OpenWrt");
    assert_eq!(record["target_arch"], "aarch64");
    assert_eq!(record["product"], IMAGE);
    let ins = inputs(&out);
    assert!(ins.contains(&"OpenWrt's CycloneDX SBOM (1.4)".to_string()), "{ins:?}");
    assert!(ins.contains(&"OpenWrt's package information".to_string()), "{ins:?}");
    assert!(ins.contains(&"kernel compiled sources".to_string()), "{ins:?}");
    assert!(!ins.iter().any(|i| i.contains("manifest")), "the SBOM is read, not the manifest: {ins:?}");
    assert!(s(&record["build_id_from"]).contains("squashfs-sysupgrade.itb"), "{}", record["build_id_from"]);

    // SPDX: versions, licences, CPE 2.3, purposes
    assert_valid_spdx(&out);
    let pk = packages(&out);
    assert_eq!(s(&pk["kernel"]["software_primaryPurpose"]), "operatingSystem");
    assert_eq!(s(&pk["mt7988-wo-firmware"]["software_primaryPurpose"]), "firmware");
    assert_eq!(s(&pk["libopenssl3"]["software_primaryPurpose"]), "library");
    assert_eq!(s(&pk["dropbear"]["software_primaryPurpose"]), "application");
    assert_eq!(s(&pk["libopenssl3"]["software_packageVersion"]), "3.0.15");
    assert_eq!(s(&pk["libopenssl3"]["externalIdentifier"][0]["identifier"]), "cpe:2.3:a:openssl:openssl:3.0.15:*:*:*:*:*:*:*");
    assert_eq!(s(&pk["kernel"]["externalIdentifier"][0]["identifier"]), "cpe:2.3:o:linux:linux_kernel:6.6.73:*:*:*:*:*:*:*");
    assert!(pk["base-files"].get("externalIdentifier").is_none());
    assert_eq!(declared(&out, "busybox"), "GPL-2.0-only");
    // 24.10 splits "GPL-2.0-or-later OR MIT" into three names
    assert_eq!(declared(&out, "mt7988-wo-firmware"), "GPL-2.0-or-later OR MIT");
    // dependencies come from tmp/.packageinfo, ABI names included
    let deps = relations(&out, "dependsOn");
    assert!(has(&deps, "base-files", "jsonfilter"), "{deps:?}");
    assert!(notes(&out, "kmod-nft-core").iter().any(|n| n.contains("kernel module")));

    // VEX: NVD by CPE, the kernel narrowed by its compiled files
    assert_eq!(statement(&record, "CVE-2024-9143", "libopenssl3")["status"], "affected");
    let ids: Vec<&str> = record["vulnerabilities"]["statements"].as_array().unwrap().iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert!(!ids.contains(&"CVE-2024-5535"), "3.0.15 is fixed: {ids:?}");
    assert_eq!(statement(&record, "CVE-2025-0001", "dropbear")["status"], "affected");
    let drm = statement(&record, "CVE-2025-1000", "kernel");
    assert_eq!(drm["status"], "not_affected");
    assert!(s(&drm["detail"]).contains(".cmd files"), "{drm}");
    assert_eq!(statement(&record, "CVE-2025-1001", "kernel")["status"], "affected");
    for file in ["firmware.cdx.json", "firmware.vex.cdx.json"] {
        let problems = flashwarden::api::validate(&out.join(file));
        assert!(problems.is_empty(), "{file}: {problems:?}");
    }
    let cdx = json(out.join("firmware.cdx.json"));
    assert_eq!(cdx["metadata"]["component"]["type"], "operating-system");
    let summary = summary(&out);
    assert!(summary.contains("Linux image built with OpenWrt; target processor: aarch64"), "{summary}");
    // hints go to the terminal
    assert!(stderr.contains("1 kernel module package(s)"), "{stderr}");
    assert!(stderr.contains("have no CPE"), "{stderr}");
}

#[test]
fn openwrt_manifest_when_no_sbom() {
    let t = T::new();
    t.changed_since_reference();
    let top = openwrt(&t, false, true);
    let out = t.p("out");
    let (code, stdout, stderr) = t.run(&["scan".as_ref(), "--openwrt".as_ref(), top.as_os_str(), "-o".as_ref(), out.as_os_str()]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(inputs(&out).contains(&"the image's package manifest".to_string()));
    // the same facts as the SBOM: versions without -r1, the kernel's version, licences and CPEs
    let pk = packages(&out);
    assert_eq!(s(&pk["kernel"]["software_packageVersion"]), "6.6.73");
    assert_eq!(s(&pk["busybox"]["software_packageVersion"]), "1.36.1");
    assert_eq!(s(&pk["libopenssl3"]["externalIdentifier"][0]["identifier"]), "cpe:2.3:a:openssl:openssl:3.0.15:*:*:*:*:*:*:*");
    assert_eq!(declared(&out, "mt7988-wo-firmware"), "GPL-2.0-or-later OR MIT");
    assert_eq!(s(&pk["mt7988-wo-firmware"]["software_primaryPurpose"]), "firmware");
    assert_eq!(s(&pk["libustream-mbedtls20201210"]["software_primaryPurpose"]), "library");
    assert!(stderr.contains("CONFIG_JSON_CYCLONEDX_SBOM"), "{stderr}");
    assert!(stderr.contains("no kernel build folder"), "{stderr}");

    // no .packageinfo either: names and versions; the kernel keeps its CPE
    let t2 = T::new();
    t2.changed_since_reference();
    let bare = openwrt(&t2, false, false);
    let target = bare.join("bin/targets/mediatek/filogic");
    let out2 = t2.p("out");
    let (code, _, stderr) = t2.run(&["scan".as_ref(), "--openwrt".as_ref(), target.as_os_str(), "-o".as_ref(), out2.as_os_str()]);
    assert_eq!(code, 0, "{stderr}");
    let pk = packages(&out2);
    assert!(pk["libopenssl3"].get("externalIdentifier").is_none());
    assert_eq!(s(&pk["kernel"]["externalIdentifier"][0]["identifier"]), "cpe:2.3:o:linux:linux_kernel:6.6.73:*:*:*:*:*:*:*");
    assert!(stderr.contains("no tmp/.packageinfo"), "{stderr}");
}

#[test]
fn openwrt_release_sbom_alone_and_profiles() {
    let t = T::new();
    t.changed_since_reference();
    // a release image's SBOM, downloaded beside the image: no build tree
    let sbom_file = write(t.p("downloads").join(format!("{IMAGE}.bom.cdx.json")), &sbom().to_string());
    let out = t.p("out");
    let (code, stdout, stderr) = t.run(&["scan".as_ref(), "--openwrt".as_ref(), sbom_file.as_os_str(), "-o".as_ref(), out.as_os_str()]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    let record = scan_json(&out);
    assert_eq!(record["product"], IMAGE);
    assert_eq!(record["target_arch"], "unknown");
    assert_eq!(components(&out).len(), 9);

    // two images in a target folder: the newest, with a warning, or the one asked for
    let top = openwrt(&t, true, true);
    let bin = top.join("bin/targets/mediatek/filogic");
    let other = "openwrt-24.10.0-mediatek-filogic-glinet_gl-mt6000";
    let mut second = sbom();
    second["components"].as_array_mut().unwrap().truncate(2);
    write(bin.join(format!("{other}.bom.cdx.json")), &second.to_string());
    let out2 = t.p("out2");
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--openwrt".as_ref(), top.as_os_str(), "-o".as_ref(), out2.as_os_str()]);
    assert_eq!(code, 0, "{stderr}");
    assert!(texts(&scan_json(&out2)["warnings"]).iter().any(|w| w.contains("several images were built")));
    let out3 = t.p("out3");
    let (code, _, stderr) = t.run(&[
        "scan".as_ref(),
        "--openwrt".as_ref(),
        top.as_os_str(),
        "--openwrt-profile".as_ref(),
        "glinet_gl-mt6000".as_ref(),
        "-o".as_ref(),
        out3.as_os_str(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(scan_json(&out3)["product"], other);
    assert_eq!(components(&out3), ["base-files", "busybox"]);
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--openwrt".as_ref(), top.as_os_str(), "--openwrt-profile".as_ref(), "nope".as_ref()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("--openwrt-profile nope: no image of that profile"), "{stderr}");

    // --openwrt-sbom with the build tree: the tree's package information and kernel still count
    let out4 = t.p("out4");
    let (code, _, stderr) =
        t.run(&["scan".as_ref(), "--openwrt".as_ref(), top.as_os_str(), "--openwrt-sbom".as_ref(), sbom_file.as_os_str(), "-o".as_ref(), out4.as_os_str()]);
    assert_eq!(code, 0, "{stderr}");
    assert!(inputs(&out4).contains(&"OpenWrt's package information".to_string()));
}

#[test]
fn openwrt_errors_and_options() {
    let t = T::new();
    t.changed_since_reference();
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--openwrt".as_ref(), t.p("nope").as_os_str()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("OpenWrt build folder not found"), "{stderr}");
    let empty = t.p("empty");
    std::fs::create_dir_all(empty.join("bin/targets/x/y")).unwrap();
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--openwrt".as_ref(), empty.as_os_str()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("no image found"), "{stderr}");
    let not_cdx = write(t.p("x.bom.cdx.json"), "{\"spdxVersion\": \"SPDX-2.3\"}");
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--openwrt".as_ref(), not_cdx.as_os_str()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("not a CycloneDX document"), "{stderr}");
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--cubeide".as_ref(), t.p("nope").as_os_str(), "--openwrt-profile".as_ref(), "x".as_ref()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("only with --openwrt"), "{stderr}");
    let top = openwrt(&t, true, false);
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--openwrt".as_ref(), top.as_os_str(), "--map".as_ref(), "x.map".as_ref()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("--map: only for firmware builds, not with --yocto, --buildroot or --openwrt"), "{stderr}");
    // a package feed's SBOM is read only when given, with a warning
    let feed = top.join("bin/targets/mediatek/filogic/packages/Packages.bom.cdx.json");
    write(&feed, &sbom().to_string());
    let out = t.p("feed-out");
    let (code, _, stderr) = t.run(&["scan".as_ref(), "--openwrt".as_ref(), feed.as_os_str(), "-o".as_ref(), out.as_os_str()]);
    assert_eq!(code, 0, "{stderr}");
    assert!(texts(&scan_json(&out)["warnings"]).iter().any(|w| w.contains("package feed's SBOM")));
}

#[test]
fn merge_an_openwrt_image_and_mcu_firmware() {
    needs!("arm-none-eabi-gcc");
    let t = T::new();
    t.changed_since_reference();
    let top = openwrt(&t, true, true);
    let data = nvd(&t);
    let router = t.p("router");
    let (code, _, stderr) = t.run(&[
        "scan".as_ref(),
        "--openwrt".as_ref(),
        top.as_os_str(),
        "--cve-offline".as_ref(),
        "--cve-data".as_ref(),
        data.as_os_str(),
        "--supplier".as_ref(),
        "Example GmbH".as_ref(),
        "-o".as_ref(),
        router.as_os_str(),
    ]);
    assert_eq!(code, 0, "{stderr}");
    let project = project(&t);
    let mcu = t.p("mcu");
    let (code, _, stderr) = t.run(&[
        "scan".as_ref(),
        "--cubeide".as_ref(),
        project.as_os_str(),
        "--cyclonedx".as_ref(),
        "--supplier".as_ref(),
        "Example GmbH".as_ref(),
        "-o".as_ref(),
        mcu.as_os_str(),
    ]);
    assert!(code == 0 || code == 2, "{stderr}");
    let out = t.p("product");
    let (code, stdout, stderr) =
        t.run(&["merge".as_ref(), router.as_os_str(), mcu.as_os_str(), "--product".as_ref(), "Gateway X".as_ref(), "-o".as_ref(), out.as_os_str()]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains(&format!("{IMAGE}: 9 component(s)")), "{stdout}");
    assert!(stderr.contains("no VEX documents beside its SBOM"), "{stderr}");
    for file in ["product.cdx.json", "product.vex.cdx.json"] {
        let problems = flashwarden::api::validate(&out.join(file));
        assert!(problems.is_empty(), "{file}: {problems:?}");
    }
    let bom = json(out.join("product.cdx.json"));
    assert_eq!(bom["metadata"]["component"]["name"], "Gateway X");
    assert_eq!(bom["metadata"]["component"]["type"], "device");
    assert_eq!(bom["metadata"]["supplier"]["name"], "Example GmbH");
    let parts = bom["components"].as_array().unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0]["name"], IMAGE);
    assert_eq!(parts[0]["type"], "operating-system");
    let inner: Vec<&str> = parts[0]["components"].as_array().unwrap().iter().map(|c| s(&c["bom-ref"])).collect();
    assert!(inner.iter().all(|r| r.starts_with(&format!("{}/", s(&parts[0]["bom-ref"])))), "{inner:?}");
    assert!(parts[1]["components"].as_array().unwrap().iter().any(|c| c["name"] == "FreeRTOS-Kernel"));
    assert_eq!(bom["dependencies"][0]["ref"], "product");
    // every statement points into the product's BOM
    let vex = json(out.join("product.vex.cdx.json"));
    let serial = s(&bom["serialNumber"]).trim_start_matches("urn:uuid:").to_string();
    let vulns = vex["vulnerabilities"].as_array().unwrap();
    assert!(vulns.iter().any(|v| v["id"] == "CVE-2024-9143"));
    for v in vulns {
        for a in v["affects"].as_array().unwrap() {
            assert!(s(&a["ref"]).starts_with(&format!("urn:cdx:{serial}/1#")), "{a}");
        }
    }
    let openvex = json(out.join("product.openvex.json"));
    let st = openvex["statements"].as_array().unwrap().iter().find(|x| x["vulnerability"]["name"] == "CVE-2024-9143").unwrap();
    assert_eq!(s(&st["products"][0]["@id"]), format!("urn:cdx:{serial}/1#{}", s(&parts[0]["bom-ref"])));
    let summary = read(out.join("summary.md"));
    assert!(summary.contains("| Gateway X") || summary.contains("Product SBOM: Gateway X"), "{summary}");
    assert!(summary.contains("not checked"), "{summary}");

    // the same parts give the same document
    let again = t.p("product2");
    assert_eq!(
        t.code(&["merge".as_ref(), router.as_os_str(), mcu.as_os_str(), "--product".as_ref(), "Gateway X".as_ref(), "-o".as_ref(), again.as_os_str()]),
        0
    );
    assert_eq!(read(out.join("product.cdx.json")), read(again.join("product.cdx.json")));
    // one part is not enough; a folder without a CycloneDX SBOM is an error
    let (code, _, _) = t.run(&["merge".as_ref(), router.as_os_str()]);
    assert_ne!(code, 0);
    let (code, _, stderr) = t.run(&["merge".as_ref(), router.as_os_str(), t.p("nothing-here").as_os_str()]);
    assert_eq!(code, 1);
    assert!(stderr.contains("not found"), "{stderr}");
}
