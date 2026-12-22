//! `softwareId` (P53 §7.5, packaging/README.md "The software ID"): the
//! keccak-256 of the release manifest `release.json` next to the running
//! executable, when the manifest lists this binary (its target's `sha256`
//! is the executable's); otherwise the build is a development build and the
//! id is the keccak-256 of `validator <version>+<commit>`.
//!
//! The executable is found through its links (`/usr/bin/validator` of the
//! `.deb` is a link to `/usr/lib/6529-validator/validator`, beside its
//! manifest). In a macOS universal binary (the app's: both release binaries
//! joined by `lipo`, each slice byte for byte the archive's), the slice of
//! this target's processor is what the manifest lists.

use sha2::Digest;
use std::path::Path;

/// Where a software ID came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The release manifest beside the executable lists this binary.
    Release,
    /// No manifest, or one that does not list this binary.
    Development(String),
}

/// `progress.json`'s `build_kind` (agreed with the display lane): `RELEASE`;
/// `MIXED`, a release's folder whose `release.json` doesn't vouch for this
/// program (another binary copied in, or another platform's manifest); or
/// `DEVELOPMENT`, no manifest at all. The page and the app read it in
/// place of matching `development`'s words.
pub fn build_kind(kind: &Kind) -> &'static str {
    match kind {
        Kind::Release => "RELEASE",
        Kind::Development(why) if why == NO_FOLDER || why.starts_with(NO_MANIFEST) => "DEVELOPMENT",
        Kind::Development(_) => "MIXED",
    }
}

/// [`software_id_of`]'s reason when the executable has no folder.
const NO_FOLDER: &str = "the executable has no folder";

/// The start of [`missing_manifest`]'s words: no release.json at all.
const NO_MANIFEST: &str = "there is no release.json in ";

/// The commit this binary was built from (build.rs), or `unknown`.
pub fn code_commit() -> &'static str {
    option_env!("VALIDATOR_CODE_COMMIT").unwrap_or("unknown")
}

/// The target triple this binary was built for (build.rs).
pub fn target() -> &'static str {
    option_env!("VALIDATOR_TARGET").unwrap_or("unknown")
}

/// A development build's id: keccak-256 of `validator <version>+<commit>`.
pub fn development_id(commit: &str) -> [u8; 32] {
    keys::keccak256(format!("validator {}+{commit}", node_api::RELEASE).as_bytes())
}

/// The id for the executable `exe`, built for `target`: the release
/// manifest's when `release.json` beside it lists `exe`'s SHA-256 for that
/// target, else the development id of `commit` with the reason.
pub fn software_id_of(exe: &Path, target: &str, commit: &str) -> ([u8; 32], Kind) {
    let dev = |why: String| (development_id(commit), Kind::Development(why));
    let Some(dir) = exe.parent() else { return dev(NO_FOLDER.into()) };
    let manifest = dir.join("release.json");
    let bytes = match std::fs::read(&manifest) {
        Ok(b) => b,
        Err(_) => return dev(missing_manifest(dir)),
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return dev("release.json is not JSON".into());
    };
    let Some(listed) = v.pointer(&format!("/targets/{target}/sha256")).and_then(|s| s.as_str()) else {
        return dev(format!("release.json lists no binary for {target}"));
    };
    let Ok(binary) = std::fs::read(exe) else { return dev("the executable cannot be read".into()) };
    let Some(program) = program_of(&binary, target) else {
        return dev(format!("a universal binary without a slice for {target}"));
    };
    let actual: String = sha2::Sha256::digest(program).iter().map(|b| format!("{b:02x}")).collect();
    if !listed.eq_ignore_ascii_case(&actual) {
        return dev("release.json lists another binary".into());
    }
    (keys::keccak256(&bytes), Kind::Release)
}

/// Why a program without its manifest is a development build, and what
/// gives it its release back (rc.5 known issue 7: a program copied out of
/// its archive without release.json called itself a development build, and
/// nothing said why). The software ID itself can't be built in: it is the
/// hash of release.json, which lists the program's own SHA-256.
fn missing_manifest(dir: &Path) -> String {
    format!(
        "{NO_MANIFEST}{}. A release's program names its release only with the release.json from the same \
         download beside it: copy that file into this folder, or run the program from the folder it came in",
        dir.display()
    )
}

/// The bytes the manifest lists for `target`: the whole executable, or, in a
/// Mach-O universal binary, the slice of `target`'s processor (None when it
/// has none, or the header is malformed).
fn program_of<'a>(exe: &'a [u8], target: &str) -> Option<&'a [u8]> {
    const FAT_MAGIC: u32 = 0xcafe_babe;
    const FAT_MAGIC_64: u32 = 0xcafe_babf;
    let be32 = |at: usize| exe.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    let be64 = |at: usize| exe.get(at..at + 8).map(|b| u64::from_be_bytes(b.try_into().unwrap_or([0; 8])));
    let magic = be32(0).unwrap_or(0);
    if magic != FAT_MAGIC && magic != FAT_MAGIC_64 {
        return Some(exe);
    }
    // CPU_TYPE_ARM64, CPU_TYPE_X86_64 (mach/machine.h).
    let want: u32 = match target {
        "aarch64-apple-darwin" => 0x0100_000c,
        "x86_64-apple-darwin" => 0x0100_0007,
        _ => return None,
    };
    let count = usize::try_from(be32(4)?).ok()?;
    let entry = if magic == FAT_MAGIC { 20 } else { 32 };
    for i in 0..count.min(64) {
        let at = 8 + i * entry;
        if be32(at)? != want {
            continue;
        }
        let (offset, size) = if magic == FAT_MAGIC {
            (u64::from(be32(at + 8)?), u64::from(be32(at + 12)?))
        } else {
            (be64(at + 8)?, be64(at + 16)?)
        };
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(usize::try_from(size).ok()?)?;
        return exe.get(start..end);
    }
    None
}

/// This process's id.
pub fn software_id() -> ([u8; 32], Kind) {
    // Without Windows' `\\?\` (round 5's operator: "no release.json beside
    // \\?\D:\...\validator.exe" in the run log).
    match std::env::current_exe().and_then(|p| p.canonicalize()) {
        Ok(exe) => software_id_of(&crate::common::strip_verbatim(exe), target(), code_commit()),
        Err(e) => (development_id(code_commit()), Kind::Development(format!("the executable's path: {e}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manifest_that_lists_the_binary_names_the_release_and_any_other_a_development_build() {
        let dir = std::env::temp_dir().join(format!("validator-swid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("validator");
        std::fs::write(&exe, b"a binary").unwrap();
        let sha: String = sha2::Sha256::digest(b"a binary").iter().map(|b| format!("{b:02x}")).collect();
        let dev = development_id("abc1234");
        assert_eq!(dev, keys::keccak256(format!("validator {}+abc1234", node_api::RELEASE).as_bytes()));
        assert_ne!(dev, development_id("def5678"), "the commit is part of a development id");
        // No manifest: the program says where it looked and what to do
        // (rc.5 known issue 7).
        let (id, kind) = software_id_of(&exe, "x86_64-unknown-linux-gnu", "abc1234");
        assert_eq!(id, dev);
        let Kind::Development(why) = kind else { panic!("{kind:?}") };
        assert_eq!(
            why,
            format!(
                "there is no release.json in {}. A release's program names its release only with the release.json \
                 from the same download beside it: copy that file into this folder, or run the program from the \
                 folder it came in",
                dir.display()
            )
        );
        // A manifest that lists this binary.
        let manifest = format!(
            "{{\n  \"format\": 1,\n  \"targets\": {{\n    \"x86_64-unknown-linux-gnu\": {{\n      \"sha256\": \"{sha}\"\n    }}\n  }}\n}}\n"
        );
        std::fs::write(dir.join("release.json"), &manifest).unwrap();
        let (id, kind) = software_id_of(&exe, "x86_64-unknown-linux-gnu", "abc1234");
        assert_eq!((id, kind), (keys::keccak256(manifest.as_bytes()), Kind::Release));
        assert_eq!(build_kind(&Kind::Release), "RELEASE");
        // Another target, or another binary: a development build, and a
        // mixed install, since a release's manifest is there.
        let other_target = software_id_of(&exe, "aarch64-apple-darwin", "abc1234").1;
        assert!(matches!(other_target, Kind::Development(_)));
        assert_eq!(build_kind(&other_target), "MIXED");
        std::fs::write(&exe, b"another binary").unwrap();
        let (id, other_binary) = software_id_of(&exe, "x86_64-unknown-linux-gnu", "abc1234");
        assert_eq!(id, dev);
        assert_eq!(build_kind(&other_binary), "MIXED");
        std::fs::write(dir.join("release.json"), "not json").unwrap();
        assert_eq!(build_kind(&software_id_of(&exe, "x86_64-unknown-linux-gnu", "abc1234").1), "MIXED");
        // No manifest at all: a development build, not a mixed one.
        std::fs::remove_file(dir.join("release.json")).unwrap();
        assert_eq!(build_kind(&software_id_of(&exe, "x86_64-unknown-linux-gnu", "abc1234").1), "DEVELOPMENT");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A universal binary as `lipo -create` lays it out: the fat header, then
    /// each slice at its offset.
    fn universal(slices: &[(u32, &[u8])], wide: bool) -> Vec<u8> {
        let entry = if wide { 32 } else { 20 };
        let mut at = 0x1000usize;
        let mut head = Vec::new();
        head.extend_from_slice(&(if wide { 0xcafe_babf_u32 } else { 0xcafe_babe }).to_be_bytes());
        head.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        let mut body = Vec::new();
        for (cpu, data) in slices {
            head.extend_from_slice(&cpu.to_be_bytes());
            head.extend_from_slice(&0u32.to_be_bytes());
            if wide {
                head.extend_from_slice(&(at as u64).to_be_bytes());
                head.extend_from_slice(&(data.len() as u64).to_be_bytes());
                head.extend_from_slice(&[0; 8]);
            } else {
                head.extend_from_slice(&(at as u32).to_be_bytes());
                head.extend_from_slice(&(data.len() as u32).to_be_bytes());
                head.extend_from_slice(&14u32.to_be_bytes());
            }
            body.push((at, data.to_vec()));
            at += data.len().div_ceil(0x1000) * 0x1000;
        }
        assert_eq!(head.len(), 8 + entry * slices.len());
        let mut out = head;
        for (offset, data) in body {
            out.resize(offset, 0);
            out.extend_from_slice(&data);
        }
        out
    }

    #[test]
    fn the_app_s_universal_binary_is_the_release_by_its_own_slice() {
        let dir = std::env::temp_dir().join(format!("validator-swid-fat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (arm, intel) = (b"the signed arm64 program".as_slice(), b"the signed x86_64 program".as_slice());
        let hex = |d: &[u8]| -> String { sha2::Sha256::digest(d).iter().map(|b| format!("{b:02x}")).collect() };
        let manifest = format!(
            "{{\"targets\": {{\"aarch64-apple-darwin\": {{\"sha256\": \"{}\"}}, \"x86_64-apple-darwin\": {{\"sha256\": \"{}\"}}}}}}\n",
            hex(arm),
            hex(intel)
        );
        std::fs::write(dir.join("release.json"), &manifest).unwrap();
        let exe = dir.join("validator");
        for wide in [false, true] {
            std::fs::write(&exe, universal(&[(0x0100_0007, intel), (0x0100_000c, arm)], wide)).unwrap();
            for target in ["aarch64-apple-darwin", "x86_64-apple-darwin"] {
                assert_eq!(software_id_of(&exe, target, "abc").1, Kind::Release, "{target}, wide {wide}");
            }
            // A Linux target never reads a slice.
            assert!(matches!(software_id_of(&exe, "x86_64-unknown-linux-gnu", "abc").1, Kind::Development(_)));
        }
        // A slice that is not the release's, or a missing slice: a development build.
        std::fs::write(&exe, universal(&[(0x0100_0007, intel), (0x0100_000c, b"another program")], false)).unwrap();
        assert!(matches!(software_id_of(&exe, "aarch64-apple-darwin", "abc").1, Kind::Development(_)));
        assert_eq!(software_id_of(&exe, "x86_64-apple-darwin", "abc").1, Kind::Release);
        std::fs::write(&exe, universal(&[(0x0100_0007, intel)], false)).unwrap();
        assert!(matches!(software_id_of(&exe, "aarch64-apple-darwin", "abc").1, Kind::Development(_)));
        // A truncated header is no slice.
        std::fs::write(&exe, &universal(&[(0x0100_000c, arm)], false)[..12]).unwrap();
        assert!(matches!(software_id_of(&exe, "aarch64-apple-darwin", "abc").1, Kind::Development(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
