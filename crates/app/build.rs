//! The release's full name, for every target: node-api's `RELEASE`
//! (`0.1.0-rc.6`), read from its source as `VALIDATOR_APP_RELEASE`, since
//! Cargo's version is `0.1.0` for every candidate and the app does not link
//! node-api. The app's log names it (`validator_app::RELEASE`, whose test
//! checks it against node-api's own).
//!
//! The Windows program's resources, written as a `.res` file the MSVC
//! linker takes as an input (as crates/validator/build.rs does for its
//! icon), so no resource compiler is needed and the bytes depend on the
//! inputs alone (reproducible builds):
//!
//! - the icon: 6529's logo, `packaging/icons/6529.ico`, every image;
//! - the version: "6529 Validator" (the name Task Manager lists under Apps),
//!   6529 Collection LLC, the release's version: FileVersion and
//!   ProductVersion `0.1.0-rc.10`, the numeric version `0.1.0.0`
//!   (crates/validator/windows_version.rs, as validator.exe);
//! - the manifest: run as the user (asInvoker), Windows 10 and 11,
//!   per-monitor DPI, the common controls' current look.
//!
//! Other targets get no resources.
//!
//! `VALIDATOR_APP_GUI_TESTS=1` at build time sets `cfg(gui_tests)`: the
//! tests that start the app's window (tests/helper_windows.rs) run only then.

use std::path::PathBuf;

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const RT_VERSION: u16 = 16;
const RT_MANIFEST: u16 = 24;
/// U.S. English, the language of the version's strings.
const EN_US: u16 = 0x0409;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let var = |k: &str| std::env::var(k).unwrap_or_default();
    println!("cargo:rerun-if-env-changed=VALIDATOR_APP_GUI_TESTS");
    println!("cargo:rustc-check-cfg=cfg(gui_tests)");
    if var("VALIDATOR_APP_GUI_TESTS") == "1" {
        println!("cargo:rustc-cfg=gui_tests");
    }
    let lib = PathBuf::from(var("CARGO_MANIFEST_DIR")).join("../node-api/src/lib.rs");
    println!("cargo:rerun-if-changed={}", lib.display());
    let text = std::fs::read_to_string(&lib).unwrap_or_else(|e| panic!("{}: {e}", lib.display()));
    let release = release_of(&text).unwrap_or_else(|| panic!("{}: no `pub const RELEASE: &str`", lib.display()));
    println!("cargo:rustc-env=VALIDATOR_APP_RELEASE={release}");
    if var("CARGO_CFG_TARGET_OS") != "windows" {
        return;
    }
    if var("CARGO_CFG_TARGET_ENV") != "msvc" {
        println!("cargo:warning=no resources: only MSVC builds for Windows carry the icon and version");
        return;
    }
    let ico = PathBuf::from(var("CARGO_MANIFEST_DIR")).join("../../packaging/icons/6529.ico");
    println!("cargo:rerun-if-changed={}", ico.display());
    let bytes = std::fs::read(&ico).unwrap_or_else(|e| panic!("{}: {e}", ico.display()));
    let file = file_version(release).unwrap_or_else(|e| panic!("{}: {e}", lib.display()));
    let mut res = resource(0, 0, 0, 0, &[]);
    res.extend(icon_resources(&bytes).unwrap_or_else(|e| panic!("{}: {e}", ico.display())));
    res.extend(resource(RT_VERSION, 1, 0x0030, EN_US, &version_info(release, file)));
    res.extend(resource(RT_MANIFEST, 1, 0x0030, EN_US, manifest(file).as_bytes()));
    let out = PathBuf::from(var("OUT_DIR")).join("validator-app.res");
    std::fs::write(&out, res).unwrap_or_else(|e| panic!("{}: {e}", out.display()));
    println!("cargo:rustc-link-arg-bins={}", out.display());
}

// release_of, file_version and dotted, as crates/validator/build.rs has them.
include!("../validator/windows_version.rs");

/// Each image of the `.ico` as RT_ICON 1.., and its directory as
/// RT_GROUP_ICON 1, the icon Explorer and the taskbar show.
fn icon_resources(ico: &[u8]) -> Result<Vec<u8>, String> {
    let u16_at = |at: usize| ico.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_at = |at: usize| ico.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let (Some(0), Some(1), Some(count)) = (u16_at(0), u16_at(2), u16_at(4)) else {
        return Err("not a Windows icon".into());
    };
    let mut res = Vec::new();
    let mut group = [0u16.to_le_bytes(), 1u16.to_le_bytes(), count.to_le_bytes()].concat();
    for n in 0..count {
        let entry = 6 + 16 * usize::from(n);
        let (Some(size), Some(at)) = (u32_at(entry + 8), u32_at(entry + 12)) else {
            return Err(format!("image {n}: a short directory"));
        };
        let (size, at) = (size as usize, at as usize);
        let image = ico.get(at..at.saturating_add(size)).ok_or_else(|| format!("image {n}: past the end"))?;
        let id = n + 1;
        res.extend(resource(RT_ICON, id, 0x1010, 0, image));
        group.extend_from_slice(&ico[entry..entry + 12]);
        group.extend_from_slice(&id.to_le_bytes());
    }
    res.extend(resource(RT_GROUP_ICON, 1, 0x1030, 0, &group));
    Ok(res)
}

/// One resource of a `.res` file: its header (type and name as numbers),
/// the data, padding to four bytes.
fn resource(kind: u16, name: u16, memory_flags: u16, language: u16, data: &[u8]) -> Vec<u8> {
    let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
    let mut r = Vec::with_capacity(32 + data.len() + 3);
    r.extend_from_slice(&size.to_le_bytes());
    r.extend_from_slice(&32u32.to_le_bytes());
    r.extend_from_slice(&[0xff, 0xff]);
    r.extend_from_slice(&kind.to_le_bytes());
    r.extend_from_slice(&[0xff, 0xff]);
    r.extend_from_slice(&name.to_le_bytes());
    r.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    r.extend_from_slice(&memory_flags.to_le_bytes());
    r.extend_from_slice(&language.to_le_bytes());
    r.extend_from_slice(&0u32.to_le_bytes()); // Version
    r.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    r.extend_from_slice(data);
    pad4(&mut r);
    r
}

fn pad4(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

/// A version block: length, value length, type, key, the value, the
/// children, each starting on four bytes.
fn block(key: &str, kind: u16, value: &[u8], value_length: u16, children: &[Vec<u8>]) -> Vec<u8> {
    let mut v = vec![0, 0];
    v.extend_from_slice(&value_length.to_le_bytes());
    v.extend_from_slice(&kind.to_le_bytes());
    v.extend(utf16z(key));
    pad4(&mut v);
    v.extend_from_slice(value);
    for c in children {
        pad4(&mut v);
        v.extend_from_slice(c);
    }
    let len = u16::try_from(v.len()).expect("a version resource under 64 KB");
    v[0..2].copy_from_slice(&len.to_le_bytes());
    v
}

/// VS_VERSIONINFO: the fixed file information (file and product version
/// `file`, `0.1.0.0`: windows_version.rs) and the strings Explorer's
/// Details tab and Task Manager read (FileVersion and ProductVersion the
/// release's name, `0.1.0-rc.10`).
fn version_info(release: &str, file: [u16; 4]) -> Vec<u8> {
    let [major, minor, patch, build] = file;
    let ms = (u32::from(major) << 16) | u32::from(minor);
    let ls = (u32::from(patch) << 16) | u32::from(build);
    let fixed: Vec<u8> = [
        0xFEEF_04BDu32, // signature
        0x0001_0000,    // structure version
        ms,
        ls, // file version
        ms,
        ls,          // product version
        0x3f,        // flags mask
        0,           // flags
        0x0004_0004, // VOS_NT_WINDOWS32
        1,           // VFT_APP
        0,
        0,
        0, // no date
    ]
    .iter()
    .flat_map(|x| x.to_le_bytes())
    .collect();
    // As crates/validator/build.rs names validator.exe (the copyright is
    // NOTICE's); icons.py check-app-exe reads them back.
    let strings = [
        ("CompanyName", "6529 Collection LLC"),
        ("FileDescription", "6529 Validator"),
        ("FileVersion", release),
        ("InternalName", "validator-app"),
        ("LegalCopyright", "Copyright 2026 The 6529validator Authors. Apache License 2.0."),
        ("OriginalFilename", "validator-app.exe"),
        ("ProductName", "6529 Validator"),
        ("ProductVersion", release),
    ];
    let children: Vec<Vec<u8>> = strings
        .iter()
        .map(|(k, v)| {
            let value = utf16z(v);
            block(k, 1, &value, u16::try_from(value.len() / 2).unwrap_or(0), &[])
        })
        .collect();
    let table = block("040904b0", 1, &[], 0, &children);
    let string_info = block("StringFileInfo", 1, &[], 0, &[table]);
    let translation = block("Translation", 0, &[0x09, 0x04, 0xb0, 0x04], 4, &[]);
    let var_info = block("VarFileInfo", 1, &[], 0, &[translation]);
    block("VS_VERSION_INFO", 0, &fixed, 52, &[string_info, var_info])
}

fn manifest(file: [u16; 4]) -> String {
    let version = dotted(file);
    // The common controls' assembly version (version 6: the current look).
    let controls = "6.0.0.0"; // scrub-check: allow(ipv4)
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="io.6529.validator.app" version="{version}" processorArchitecture="amd64"/>
  <description>6529 Validator</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application><supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/></application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="{controls}" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
</assembly>
"#
    )
}
