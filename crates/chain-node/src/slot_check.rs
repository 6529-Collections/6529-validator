//! A release's genesis files against the `genesis.hashes` the tree commits:
//! the one check build.rs runs before it compiles the files in, and the
//! crate's tests run on its own terms. Std alone, so build.rs can take it
//! by path.
//!
//! - **The files:** `network-id`, `roster`, `schedule` and `left-out`, all of
//!   them or none ([`FILES`]).
//! - **genesis.hashes:** exactly one `name 0x<64 hex digits>` line each for
//!   `networkId`, `roster`, `schedule`, `leftOut` and `genesisFilesRoot`,
//!   and no other ([`LINES`]); blank lines and `#` comments aside.
//!   - `roster`, `schedule` and `leftOut` hold the keccak256 of each file.
//!   - `networkId` holds the chain's NETWORK_ID itself, which `network-id`
//!     must name.
//!   - `genesisFilesRoot` is the anchor's, which the validator checks when
//!     it builds the anchor, and the release's verify job in the built
//!     program.
//! - **Files present need genesis.hashes**, so nothing compiles in
//!   unchecked.
//! - **A release build sets GENESIS_REQUIRED.** Then a slot with none of the
//!   files fails too, so a release can't ship the chain dormant by mistake.
//!   A dev or devnet build without it may ship it dormant.

use std::path::Path;

/// The slot's files: a release carries all of them or none.
pub const FILES: [&str; 4] = ["network-id", "roster", "schedule", "left-out"];

/// The imports' files (P61 1.14, 1.15), each a kind's: a release carries
/// one when its schedule sets the kind's file hash (`importFileHash` for
/// `identities`, `wavesImportFileHash` for `waves`), and the node's start
/// check holds it to that hash, not genesis.hashes. chain-exec's
/// `import::kinds()` names the same files (a test holds them equal).
pub const IMPORT_FILES: [&str; 2] = ["identities", "waves"];

/// Whether `name` is a handle fixes file's (P61 "Handle corrections: rule
/// version 13", 4.7): `handleFixes-` and 64 lowercase
/// hex digits, the file's keccak256. A release carries each such file its
/// schedule may need beside the genesis files, and the node's start check
/// holds each to the hash its name gives, not genesis.hashes; one it does
/// not need is never read.
pub fn is_handle_fix_name(name: &str) -> bool {
    name.strip_prefix("handleFixes-")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// Why `bytes` is no Handle fixes v1 file (P61 4.7, in
/// draft A), `None` when it is one: the release build's own reading,
/// with no crate beside std, of what chain-tx's `handle_fix::read` holds a
/// file to (a test holds the two equal). Exact CE: uint16 0x411E, uint16
/// 1, a uint32 count of at most 65,536 entries, each a 32-byte principal
/// and a string of at most 15 bytes (a uint32 length and the bytes), and
/// nothing after; then the rules: at least one entry, principals strictly
/// ascending, each handle 3 to 15 bytes of [a-z0-9_], no handle twice.
pub fn handle_fix_rules_fault(bytes: &[u8]) -> Option<String> {
    let at = |a: usize, n: usize| a.checked_add(n).and_then(|end| bytes.get(a..end));
    let be = |s: &[u8]| s.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    match (at(0, 2).map(be), at(2, 2).map(be)) {
        (Some(0x411E), Some(1)) => {}
        _ => return Some("not Handle fixes v1".into()),
    }
    let Some(count) = at(4, 4).map(be) else { return Some("no list count".into()) };
    if count > 65_536 {
        return Some("more than 65,536 entries".into());
    }
    let (mut pos, mut prev): (usize, Option<&[u8]>) = (8, None);
    let mut seen = std::collections::BTreeSet::new();
    for i in 0..count {
        let Some(principal) = at(pos, 32) else { return Some(format!("entry {i}: short")) };
        let Some(len) = at(pos + 32, 4).map(be) else { return Some(format!("entry {i}: short")) };
        if len > 15 {
            return Some(format!("entry {i}: a handle over 15 bytes"));
        }
        let Some(handle) = at(pos + 36, len as usize) else { return Some(format!("entry {i}: short")) };
        if prev.is_some_and(|p| principal <= p) {
            return Some(format!("entry {i}: principals not strictly ascending"));
        }
        let allowed = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_';
        if handle.len() < 3 || !handle.iter().all(allowed) {
            return Some(format!("entry {i}: not a valid handle"));
        }
        if !seen.insert(handle) {
            return Some(format!("entry {i}: a handle twice"));
        }
        prev = Some(principal);
        pos += 36 + len as usize;
    }
    if count == 0 {
        return Some("no entry".into());
    }
    if pos != bytes.len() {
        return Some("bytes after the list".into());
    }
    None
}

/// The handle fixes files the genesis slot `dir` holds (P61 "Handle
/// corrections: rule version 13"), by name, ascending: every file whose
/// name starts `handleFixes-`, each held to its name, the prefix and the
/// keccak256 of its bytes in 64 lowercase hex digits (`keccak_hex`), and
/// to Handle fixes v1 (`handle_fix_rules_fault`). The release build embeds
/// these alone, and refuses the build for any that fails. The cut
/// (`release_schedule::handle_fix_faults`) checks that each run the
/// schedule starts has its file. A slot with none gives none.
pub fn handle_fix_files(dir: &Path, keccak_hex: &dyn Fn(&[u8]) -> String) -> Result<Vec<String>, String> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Ok(Vec::new()) };
    let mut names: Vec<String> = Vec::new();
    for e in entries {
        let e = e.map_err(|why| format!("{}: {why}", dir.display()))?;
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with("handleFixes-") {
            continue;
        }
        if !is_handle_fix_name(&name) {
            return Err(format!("{name} is not handleFixes- and 64 lowercase hex digits"));
        }
        let bytes = std::fs::read(dir.join(&name)).map_err(|why| format!("{name}: {why}"))?;
        let hash = keccak_hex(&bytes);
        if name.strip_prefix("handleFixes-") != Some(hash.as_str()) {
            return Err(format!("{name}'s keccak256 is {hash}, not the hash its name gives"));
        }
        if let Some(why) = handle_fix_rules_fault(&bytes) {
            return Err(format!("{name} breaks Handle fixes v1: {why}"));
        }
        names.push(name);
    }
    names.sort();
    Ok(names)
}

/// The files `genesis.hashes` commits a keccak256 of, each with its line.
pub const HASHED: [(&str, &str); 3] = [("roster", "roster"), ("schedule", "schedule"), ("left-out", "leftOut")];

/// Every line `genesis.hashes` holds, each exactly once.
pub const LINES: [&str; 5] = ["networkId", "roster", "schedule", "leftOut", "genesisFilesRoot"];

/// The value of line `name`, its hex digits in lower case without `0x`.
pub fn committed(hashes: &str, name: &str) -> Option<String> {
    hashes.lines().map(str::trim).find_map(|l| {
        let (n, v) = l.split_once(char::is_whitespace)?;
        (n == name).then(|| v.trim().trim_start_matches("0x").to_ascii_lowercase())
    })
}

/// Refuses a `genesis.hashes` that isn't exactly [`LINES`], each once, each
/// `0x` and 64 hex digits.
pub fn lines(hashes: &str) -> Result<(), String> {
    let mut seen: Vec<&str> = Vec::new();
    for line in hashes.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (name, value) =
            line.split_once(char::is_whitespace).ok_or_else(|| format!("a line that doesn't read: {line:?}"))?;
        if !LINES.contains(&name) {
            return Err(format!("genesis.hashes names {name}, which no slot file is"));
        }
        let hex = value.trim().strip_prefix("0x").unwrap_or("");
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("genesis.hashes' {name} isn't 0x and 64 hex digits"));
        }
        if seen.contains(&name) {
            return Err(format!("genesis.hashes names {name} twice"));
        }
        seen.push(name);
    }
    match LINES.iter().find(|n| !seen.contains(n)) {
        Some(n) => Err(format!("genesis.hashes has no {n} line")),
        None => Ok(()),
    }
}

/// Whether `dir` holds a genesis to compile in. `Ok(false)`: none of the
/// files, and not `required`, so the chain ships dormant. `Ok(true)`: all
/// of them, matching `hashes` line for line. Otherwise why the build must
/// stop. `keccak_hex` is keccak256 in lower-case hex.
pub fn check(
    dir: &Path,
    hashes: Option<&str>,
    required: bool,
    keccak_hex: &dyn Fn(&[u8]) -> String,
) -> Result<bool, String> {
    let present: Vec<&str> = FILES.iter().copied().filter(|f| dir.join(f).is_file()).collect();
    if present.is_empty() {
        if required {
            return Err(format!(
                "GENESIS_REQUIRED is set, but {} holds none of the genesis files: a release builds the chain's \
                 genesis in",
                dir.display()
            ));
        }
        return Ok(false);
    }
    if present.len() != FILES.len() {
        return Err(format!(
            "{} holds {present:?} but not all of {FILES:?}: a release carries all of them or none",
            dir.display()
        ));
    }
    let Some(h) = hashes else {
        return Err(format!(
            "{} holds the genesis files, but the tree commits no genesis.hashes to check them against",
            dir.display()
        ));
    };
    lines(h)?;
    let read = |f: &str| std::fs::read(dir.join(f)).map_err(|e| format!("{}: {e}", dir.join(f).display()));
    for (file, name) in HASHED {
        if committed(h, name) != Some(keccak_hex(&read(file)?)) {
            return Err(format!("{} isn't the {file} genesis.hashes commits ({name})", dir.join(file).display()));
        }
    }
    let id = String::from_utf8_lossy(&read("network-id")?).trim().trim_start_matches("0x").to_ascii_lowercase();
    if committed(h, "networkId") != Some(id) {
        return Err(format!(
            "{} isn't the NETWORK_ID genesis.hashes commits (networkId)",
            dir.join("network-id").display()
        ));
    }
    Ok(true)
}
