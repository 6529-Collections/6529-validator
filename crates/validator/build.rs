//! Embeds what the binary was built from (docs/node/ARCHITECTURE.md
//! section 14). Lane packaging.
//!
//! - `VALIDATOR_CODE_COMMIT`: the git commit, from the environment variable
//!   of that name when the release build sets it
//!   (`packaging/scripts/build_release.py`), else from `git rev-parse HEAD`
//!   when the source is a git checkout, else not set (the binary then says
//!   "unknown"). Only the commit is embedded, never a path, a time or a
//!   host name, so two builds of one commit stay byte-identical.
//! - `VALIDATOR_TARGET`: the target triple, which finds the binary's entry
//!   in a release's `release.json` (packaging/README.md, "The release
//!   manifest").
//!
//! On Windows (MSVC), the program carries two resources (packaging/README.md,
//! "Icons"): 6529's logo, `packaging/icons/6529.ico`, which Explorer, the
//! Start-menu entry and the taskbar show, and its version information,
//! which Task Manager and the file's Properties show ("6529 Validator
//! service" in the product "6529 Validator", by 6529 Collection LLC; the
//! app, validator-app.exe, is "6529 Validator"). Its FileVersion and
//! ProductVersion strings name the release, node-api's `RELEASE`
//! (`0.1.0-rc.10`); its numeric version is `0.1.0.0` for every candidate
//! and the release (windows_version.rs), which an older release's
//! installer must find no newer than its own.
//! The resource file is written here, the bytes rc.exe writes for the same
//! script, so no resource compiler is needed and it depends on the `.ico`
//! and the release alone; other targets' builds are unchanged.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=VALIDATOR_CODE_COMMIT");
    println!("cargo:rerun-if-changed=build.rs");
    if let Ok(target) = std::env::var("TARGET") {
        println!("cargo:rustc-env=VALIDATOR_TARGET={target}");
    }
    windows_resources();
    let from_env = std::env::var("VALIDATOR_CODE_COMMIT").ok().filter(|c| !c.is_empty());
    let commit = match from_env {
        Some(c) if is_commit(&c) => Some(c),
        Some(c) => {
            println!("cargo:warning=VALIDATOR_CODE_COMMIT={c:?} is not a hex commit; ignored");
            from_git()
        }
        None => from_git(),
    };
    if let Some(c) = commit {
        println!("cargo:rustc-env=VALIDATOR_CODE_COMMIT={c}");
    }
}

/// The resources of a Windows build, written as a `.res` file, which the
/// MSVC linker (link.exe, lld-link) takes as an input.
fn windows_resources() {
    let var = |k: &str| std::env::var(k).unwrap_or_default();
    if var("CARGO_CFG_TARGET_OS") != "windows" {
        return;
    }
    if var("CARGO_CFG_TARGET_ENV") != "msvc" {
        println!("cargo:warning=no icon or version resource: only MSVC builds for Windows carry them");
        return;
    }
    let ico = PathBuf::from(var("CARGO_MANIFEST_DIR")).join("../../packaging/icons/6529.ico");
    println!("cargo:rerun-if-changed={}", ico.display());
    let bytes = std::fs::read(&ico).unwrap_or_else(|e| panic!("{}: {e}", ico.display()));
    let mut res = icon_resource(&bytes).unwrap_or_else(|e| panic!("{}: {e}", ico.display()));
    let lib = PathBuf::from(var("CARGO_MANIFEST_DIR")).join("../node-api/src/lib.rs");
    println!("cargo:rerun-if-changed={}", lib.display());
    let text = std::fs::read_to_string(&lib).unwrap_or_else(|e| panic!("{}: {e}", lib.display()));
    let release = release_of(&text).unwrap_or_else(|| panic!("{}: no `pub const RELEASE: &str`", lib.display()));
    let file = file_version(release).unwrap_or_else(|e| panic!("{}: {e}", lib.display()));
    res.extend(resource_entry(RT_VERSION, 1, 0x0030, &version_info(release, file)));
    let out = PathBuf::from(var("OUT_DIR")).join("6529-validator.res");
    std::fs::write(&out, res).unwrap_or_else(|e| panic!("{}: {e}", out.display()));
    println!("cargo:rustc-link-arg-bins={}", out.display());
}

const RT_VERSION: u16 = 16;

// release_of, file_version and dotted, which crates/app/build.rs shares.
include!("windows_version.rs");

/// What Task Manager, the file's Properties and the services list show.
/// The copyright is NOTICE's. Task Manager names a process by its
/// FileDescription: "6529 Validator service" here, the app "6529 Validator"
/// (owner, rc.6: "6529 Validator (2)" in Task Manager, "why two").
const VERSION_STRINGS: [(&str, &str); 6] = [
    ("CompanyName", "6529 Collection LLC"),
    ("FileDescription", "6529 Validator service"),
    ("InternalName", "validator"),
    ("LegalCopyright", "Copyright 2026 The 6529validator Authors. Apache License 2.0."),
    ("OriginalFilename", "validator.exe"),
    ("ProductName", "6529 Validator"),
];

/// A VS_VERSIONINFO: the fixed part (file and product version `file`,
/// `0.1.0.0`; an application for Windows NT, no flags, no date), the
/// strings in US English with FileVersion and ProductVersion the release's
/// name (`0.1.0-rc.10`), and the translation they are in. Laid out as
/// rc.exe lays out a VERSIONINFO statement.
fn version_info(release: &str, file: [u16; 4]) -> Vec<u8> {
    let [major, minor, patch, build] = file;
    let ms = (u32::from(major) << 16) | u32::from(minor);
    let ls = (u32::from(patch) << 16) | u32::from(build);
    let fixed: Vec<u8> = [0xFEEF_04BD, 0x0001_0000, ms, ls, ms, ls, 0x3F, 0, 0x0004_0004, 1, 0, 0, 0]
        .iter()
        .flat_map(|v: &u32| v.to_le_bytes())
        .collect();
    let mut strings: Vec<(&str, &str)> = VERSION_STRINGS.to_vec();
    strings.extend([("FileVersion", release), ("ProductVersion", release)]);
    strings.sort_unstable();
    let text = |key: &str, value: &str| {
        let v = utf16z(value);
        version_block(key, 1, &v, v.len() / 2, &[])
    };
    let table = version_block("040904b0", 1, &[], 0, &strings.iter().map(|(k, v)| text(k, v)).collect::<Vec<_>>());
    let string_info = version_block("StringFileInfo", 1, &[], 0, &[table]);
    // US English (0x0409) in Unicode (1200).
    let translation = version_block("Translation", 0, &[0x09, 0x04, 0xB0, 0x04], 4, &[]);
    let var_info = version_block("VarFileInfo", 1, &[], 0, &[translation]);
    version_block("VS_VERSION_INFO", 0, &fixed, fixed.len(), &[string_info, var_info])
}

/// One block of a version resource: its length, its value's length (in
/// characters for text, bytes otherwise), its type (1 text, 0 binary), its
/// key, the value and the children, each starting at a multiple of four.
fn version_block(key: &str, kind: u16, value: &[u8], value_len: usize, children: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0; 6];
    b.extend(utf16z(key));
    b.resize(b.len().next_multiple_of(4), 0);
    b.extend_from_slice(value);
    for child in children {
        b.resize(b.len().next_multiple_of(4), 0);
        b.extend_from_slice(child);
    }
    let length = u16::try_from(b.len()).unwrap_or(u16::MAX);
    b[0..2].copy_from_slice(&length.to_le_bytes());
    b[2..4].copy_from_slice(&u16::try_from(value_len).unwrap_or(u16::MAX).to_le_bytes());
    b[4..6].copy_from_slice(&kind.to_le_bytes());
    b
}

/// UTF-16 little-endian with a final NUL.
fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

/// A `.res` file (the format rc.exe writes) holding one icon: each image
/// of the `.ico` as an RT_ICON resource numbered from 1, and the icon's
/// directory as RT_GROUP_ICON 1, the one Explorer shows. Language neutral.
fn icon_resource(ico: &[u8]) -> Result<Vec<u8>, String> {
    const RT_ICON: u16 = 3;
    const RT_GROUP_ICON: u16 = 14;
    let u16_at = |at: usize| ico.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |at: usize| ico.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let (Some(0), Some(1), Some(count)) = (u16_at(0), u16_at(2), u16_at(4)) else {
        return Err("not a Windows icon".into());
    };
    if count == 0 {
        return Err("an icon without images".into());
    }
    // The null resource that starts every .res file.
    let mut res = resource_entry(0, 0, 0, &[]);
    let mut group = [0u16.to_le_bytes(), 1u16.to_le_bytes(), count.to_le_bytes()].concat();
    for n in 0..count {
        let entry = 6 + 16 * usize::from(n);
        let (Some(size), Some(at)) = (u32_at(entry + 8), u32_at(entry + 12)) else {
            return Err(format!("image {n}: a short directory"));
        };
        let (Ok(size), Ok(at)) = (usize::try_from(size), usize::try_from(at)) else {
            return Err(format!("image {n}: out of range"));
        };
        let image = ico.get(at..at.saturating_add(size)).ok_or_else(|| format!("image {n}: past the end"))?;
        let id = n + 1;
        res.extend(resource_entry(RT_ICON, id, 0x1010, image));
        // GRPICONDIRENTRY: the ICONDIRENTRY's first 12 bytes, then the
        // image's resource number in place of its file offset.
        group.extend_from_slice(&ico[entry..entry + 12]);
        group.extend_from_slice(&id.to_le_bytes());
    }
    res.extend(resource_entry(RT_GROUP_ICON, 1, 0x1030, &group));
    Ok(res)
}

/// One resource of a `.res` file: its header (type and name as numbers,
/// language neutral), the data, padding to four bytes.
fn resource_entry(kind: u16, name: u16, memory_flags: u16, data: &[u8]) -> Vec<u8> {
    let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(32 + data.len() + 3);
    out.extend_from_slice(&size.to_le_bytes()); // DataSize
    out.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize
    for v in [0xFFFF, kind, 0xFFFF, name] {
        out.extend_from_slice(&u16::to_le_bytes(v)); // TYPE, NAME (numbers)
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    out.extend_from_slice(&memory_flags.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // LanguageId: neutral
    out.extend_from_slice(&[0; 8]); // Version, Characteristics
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

/// 7 to 64 lowercase hex digits (an abbreviated or full SHA-1 or SHA-256).
fn is_commit(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn git(args: &[&str]) -> Option<String> {
    let dir = std::env::var("CARGO_MANIFEST_DIR").ok()?;
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// HEAD's commit, and a rerun whenever HEAD moves: the HEAD file, the
/// branch's ref and `packed-refs` (in a worktree, `--git-path` finds them).
fn from_git() -> Option<String> {
    let commit = git(&["rev-parse", "HEAD"]).filter(|c| is_commit(c))?;
    let mut watch = vec!["HEAD".to_string(), "packed-refs".to_string()];
    if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"]) {
        watch.push(r);
    }
    for w in watch {
        if let Some(p) = git(&["rev-parse", "--path-format=absolute", "--git-path", &w]) {
            if Path::new(&p).is_file() {
                println!("cargo:rerun-if-changed={p}");
            }
        }
    }
    Some(commit)
}
