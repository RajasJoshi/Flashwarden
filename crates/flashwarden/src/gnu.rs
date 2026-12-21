// SPDX-License-Identifier: Apache-2.0
//! Readers for GNU toolchain outputs: dependency files, linker maps, ELF, and
//! Ninja's dependency log.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;

use crate::util;

static TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:\\ |\\#|\S)+").unwrap());

/// Prerequisites of the first rule in a .d file (source first).
pub fn parse_depfile(text: &str) -> Vec<String> {
    let logical = text.replace("\\\r\n", " ").replace("\\\n", " ");
    for line in util::splitlines(&logical) {
        // The rule's colon is followed by white space or the end; a drive
        // letter's colon is followed by a slash.
        let bytes = line.as_bytes();
        let mut at = None;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b':' {
                match line[i + 1..].chars().next() {
                    None => {
                        at = Some(i + 1);
                        break;
                    }
                    Some(c) if c.is_whitespace() => {
                        at = Some(i + 1);
                        break;
                    }
                    _ => {}
                }
            }
        }
        if let Some(end) = at {
            return TOKEN.find_iter(&line[end..]).map(|t| t.as_str().replace("\\ ", " ").replace("\\#", "#").replace("$$", "$")).collect();
        }
    }
    Vec::new()
}

static CONTRIB: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s+(?:\S+\s+)?0x[0-9a-fA-F]+\s+0x([0-9a-fA-F]+)\s+(\S.*?\.(?:o|obj)\)?|\S.*?\.a\(.+\))\s*$").unwrap());
const NOT_IN_IMAGE: [&str; 5] = [".debug", ".comment", ".ARM.attributes", ".stab", "/DISCARD/"];

/// Bytes each object or archive member contributes to the linked image.
pub fn parse_map(text: &str) -> IndexMap<String, u64> {
    let mut sizes: IndexMap<String, u64> = IndexMap::new();
    let mut in_map = false;
    let mut section = String::new();
    for line in util::splitlines(text) {
        if line.starts_with("Linker script and memory map") {
            in_map = true;
            continue;
        }
        if !in_map || line.is_empty() {
            continue;
        }
        if line.starts_with("Cross Reference Table") {
            break;
        }
        if !line.chars().next().is_some_and(|c| c.is_whitespace()) {
            section = line.split_whitespace().next().unwrap_or("").to_string();
            continue;
        }
        if NOT_IN_IMAGE.iter().any(|p| section.starts_with(p)) {
            continue;
        }
        if let Some(c) = CONTRIB.captures(line) {
            let size = u64::from_str_radix(&c[1], 16).unwrap_or(0);
            if size > 0 {
                *sizes.entry(c[2].to_string()).or_insert(0) += size;
            }
        }
    }
    sizes
}

static MEMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(.*\.a)\((.+)\)$").unwrap());

/// 'dir/libc_nano.a(memcpy.o)' -> ('dir/libc_nano.a', 'memcpy.o').
pub fn split_member(name: &str) -> (String, Option<String>) {
    match MEMBER.captures(name) {
        Some(c) => (c[1].to_string(), Some(c[2].to_string())),
        None => (name.to_string(), None),
    }
}

struct Reader<'a> {
    data: &'a [u8],
    little: bool,
}

impl Reader<'_> {
    fn u16(&self, at: usize) -> Option<u64> {
        let b = self.data.get(at..at + 2)?;
        let v = if self.little { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) };
        Some(v as u64)
    }
    fn u32(&self, at: usize) -> Option<u64> {
        let b: [u8; 4] = self.data.get(at..at + 4)?.try_into().ok()?;
        Some(if self.little { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) } as u64)
    }
    fn u64(&self, at: usize) -> Option<u64> {
        let b: [u8; 8] = self.data.get(at..at + 8)?.try_into().ok()?;
        Some(if self.little { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) })
    }
}

/// (name, type, offset, size) of an ELF section.
type Section = (Vec<u8>, u64, u64, u64);

/// Each section of an ELF file, or [].
fn sections(data: &[u8]) -> Vec<Section> {
    fn read(data: &[u8]) -> Option<Vec<Section>> {
        if data.len() < 6 || &data[..4] != b"\x7fELF" {
            return None;
        }
        let r = Reader { data, little: data[5] == 1 };
        let is32 = data[4] == 1;
        let (shoff, entsize, num, strndx) =
            if is32 { (r.u32(32)?, r.u16(46)?, r.u16(48)?, r.u16(50)?) } else { (r.u64(40)?, r.u16(58)?, r.u16(60)?, r.u16(62)?) };
        let mut headers = Vec::new();
        for i in 0..num {
            let at = (shoff + i * entsize) as usize;
            let h = if is32 {
                (r.u32(at)?, r.u32(at + 4)?, r.u32(at + 16)?, r.u32(at + 20)?)
            } else {
                (r.u32(at)?, r.u32(at + 4)?, r.u64(at + 24)?, r.u64(at + 32)?)
            };
            headers.push(h);
        }
        let names = headers.get(strndx as usize)?.2;
        let mut found = Vec::new();
        for (name, kind, offset, size) in headers {
            let start = (names + name) as usize;
            let rest = data.get(start..)?;
            let end = rest.iter().position(|&b| b == 0)?;
            found.push((rest[..end].to_vec(), kind, offset, size));
        }
        Some(found)
    }
    read(data).unwrap_or_default()
}

/// Compiler identification strings from an ELF .comment section.
pub fn elf_compilers(path: &Path) -> Vec<String> {
    let Ok(data) = std::fs::read(path) else { return Vec::new() };
    for (name, _kind, offset, size) in sections(&data) {
        if name == b".comment" {
            let start = offset as usize;
            let end = (offset + size) as usize;
            let body = data.get(start..end.min(data.len())).unwrap_or(&[]);
            let found: BTreeSet<String> = body.split(|&b| b == 0).filter(|p| !p.is_empty()).map(|p| String::from_utf8_lossy(p).into_owned()).collect();
            return found.into_iter().collect();
        }
    }
    Vec::new()
}

/// The GNU build ID the linker wrote (-Wl,--build-id), as hex, if any.
pub fn elf_build_id(path: &Path) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    if data.len() < 6 || &data[..4] != b"\x7fELF" {
        return None;
    }
    let r = Reader { data: &data, little: data[5] == 1 };
    for (_name, kind, offset, size) in sections(&data) {
        if kind != 7 {
            continue; // SHT_NOTE
        }
        let mut position = offset;
        while position + 12 <= offset + size {
            let (Some(namesz), Some(descsz), Some(note)) = (r.u32(position as usize), r.u32(position as usize + 4), r.u32(position as usize + 8)) else {
                break;
            };
            let owner = position + 12;
            let desc = owner + ((namesz + 3) & !3);
            let owner_name = data.get(owner as usize..(owner + namesz) as usize).unwrap_or(&[]);
            let trimmed: &[u8] = {
                let mut end = owner_name.len();
                while end > 0 && owner_name[end - 1] == 0 {
                    end -= 1;
                }
                &owner_name[..end]
            };
            if note == 3 && trimmed == b"GNU" && descsz > 0 {
                let start = desc as usize;
                let end = ((desc + descsz) as usize).min(data.len());
                return Some(util::hex(data.get(start..end).unwrap_or(&[])));
            }
            position = desc + ((descsz + 3) & !3);
        }
    }
    None
}

const NINJA_SIGNATURE: &[u8] = b"# ninjadeps\n";

/// Read Ninja's dependency log (.ninja_deps) without running anything.
///
/// Ninja deletes the compiler's .d files and keeps their content here. Layout:
/// a signature, a version, then records. A path record is the path padded to
/// four bytes plus a checksum; a dependency record (high bit of the size set)
/// is the output's path number, a timestamp, then the numbers of the files it
/// depends on.
pub fn read_ninja_deps(path: &Path) -> Result<IndexMap<String, Vec<String>>, String> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !data.starts_with(NINJA_SIGNATURE) {
        return Err(".ninja_deps has an unknown signature".into());
    }
    let le32 = |at: usize| -> Option<u32> { Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?)) };
    let version = le32(NINJA_SIGNATURE.len()).ok_or(".ninja_deps is truncated")? as i32;
    if version != 3 && version != 4 {
        return Err(format!(".ninja_deps version {version} is not supported"));
    }
    let skip = if version == 4 { 3 } else { 2 }; // output number + 64-bit or 32-bit time
    let mut offset = NINJA_SIGNATURE.len() + 4;
    let mut paths: Vec<String> = Vec::new();
    let mut deps: IndexMap<String, Vec<String>> = IndexMap::new();
    while offset + 4 <= data.len() {
        let raw = le32(offset).unwrap_or(0);
        let is_deps = raw >> 31 == 1;
        let size = (raw & 0x7FFF_FFFF) as usize;
        offset += 4;
        if offset + size > data.len() || !size.is_multiple_of(4) {
            break; // a truncated last record, as after an interrupted build
        }
        if is_deps {
            let numbers: Vec<u32> = (0..size / 4).filter_map(|i| le32(offset + 4 * i)).collect();
            if let Some(&out) = numbers.first() {
                if (out as usize) < paths.len() {
                    let list = numbers.iter().skip(skip).filter(|&&n| (n as usize) < paths.len()).map(|&n| paths[n as usize].clone()).collect();
                    deps.insert(paths[out as usize].clone(), list);
                }
            }
        } else {
            let mut raw_path = &data[offset..offset + size.saturating_sub(4)];
            while let [rest @ .., 0] = raw_path {
                raw_path = rest;
            }
            paths.push(String::from_utf8_lossy(raw_path).into_owned());
        }
        offset += size;
    }
    Ok(deps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn depfile_windows_paths_spaces_and_phony_rules() {
        let text = "Core/Src/main.o: ../Core/Src/main.c C:/ST/my\\ libs/a.h \\\n ../Core/Inc/main.h\n\n../Core/Inc/main.h:\n";
        assert_eq!(parse_depfile(text), vec!["../Core/Src/main.c", "C:/ST/my libs/a.h", "../Core/Inc/main.h"]);
    }

    #[test]
    fn map_counts_only_bytes_that_reach_the_image() {
        let text = "Discarded input sections\n .text.dead     0x00000000       0x10 ./gone.o\n\nLinker script and memory map\n\n.text           0x08000000      0x100\n .text.main     0x08000000       0x40 ./main.o\n .text.a_very_long_function_name\n                0x08000040       0x20 ./main.o\n .text.memcpy   0x08000060       0x10 /tc/libc_nano.a(memcpy.o)\n.debug_info     0x00000000      0x500\n .debug_info    0x00000000      0x500 ./debugonly.o\n";
        let sizes = parse_map(text);
        assert_eq!(sizes.len(), 2);
        assert_eq!(sizes.get("./main.o"), Some(&0x60));
        assert_eq!(sizes.get("/tc/libc_nano.a(memcpy.o)"), Some(&0x10));
        assert_eq!(split_member("/x/libc_nano.a(memcpy.o)"), ("/x/libc_nano.a".into(), Some("memcpy.o".into())));
        assert_eq!(split_member("./a.o"), ("./a.o".into(), None));
    }
}
