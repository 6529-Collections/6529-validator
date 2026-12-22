//! `schedule-cut`: the release's rule schedule at the cut (P61 3.3; the
//! core plan's 8.6). It reads `crates/chain-node/release/` and
//! `genesis/genesis.hashes`, or the folder `--dir` names and its
//! `../genesis/genesis.hashes`.
//!
//! ```text
//! schedule-cut --set rv2=2026-11-17 [--set rvN=YYYY-MM-DD]... [--check] [--published SECONDS]
//! schedule-cut --check [--published SECONDS]
//! schedule-cut --write
//! schedule-cut ... --identities rvN=FILE [--waves rvN=FILE]
//! schedule-cut --set rvN=YYYY-MM-DD --import-fail-safe rvN
//! schedule-cut ... [--handle-fixes rvN=FILE] [--slot DIR | --slot-later]
//! schedule-cut --check-slot DIR
//! schedule-cut ... --eth-start rvN=NODE_FILE --eth-start rvN=LIGHT_CLIENT_FILE
//! ```
//!
//! - `--set` writes each day into `schedule.json`, makes `schedule.bin`
//!   again from it, and then checks the two as `--check` does: the cut's
//!   step, with the owner's days. A rule version `schedule.json` doesn't
//!   list yet, the next after its last row, gets its row (so
//!   `--set rv3=...` adds rule version 3). `--check` beside it changes
//!   nothing.
//! - `--check` changes nothing: `schedule.bin` must be the file
//!   `schedule.json` makes, the core's cut check must pass it (entry 0 the
//!   genesis's, `schedule.prev.bin` its prefix, no placeholder, a schedule
//!   a node runs), and each new entry must give 3.3's notice after
//!   `--published`, the release list's publish time in Unix seconds, or
//!   after now. The release workflow runs it before it signs.
//! - `--write` makes `schedule.bin` again from `schedule.json`, a
//!   placeholder allowed, and checks nothing: for a development branch
//!   that adds an entry.
//!
//! - `--identities rvN=FILE` (P61 1.14, the data cut): with `--set`,
//!   writes the keccak256 of the Identities v1 file FILE into rule version
//!   N's row as `importFileHash`; with `--check`, refuses a row whose hash
//!   is another. Either way FILE must pass a node's start check against the
//!   schedule made (P61 4.7's rules), and the release must carry FILE as
//!   `identities` in its genesis slot.
//! - `--waves rvN=FILE` (P61 1.15, rule version 7's data cut): the same for
//!   the Waves v1 file FILE, rule version N's `wavesImportFileHash`, and the
//!   genesis slot's `waves`. The start check holds FILE to the identities
//!   file too (4.7's rules 2 and 3), so give `--identities` beside it.
//! - `--import-fail-safe rvN`, with `--set`: writes `"importFailSafe":
//!   true` into rule version N's row, so its entry ships importFileHash
//!   zero on purpose and 1.14's gate refuses every identity operation until
//!   a later rule version. Without it or `--identities`, a dated entry that
//!   sets importFileHash zero is refused.
//! - `--eth-start rvN=FILE`, given twice (the Ethereum input's start,
//!   ethStart): the two files are one Ethereum node's answer to
//!   `eth_getBlockByNumber` and one light client's finality update (the
//!   beacon API's `light_client/finality_update`), and they must name the
//!   same block by number, hash and timestamp, else the cut is refused.
//!   With `--set`, the block must be made in the hour before the cut, and
//!   its start is written into rule version N's row; with `--check`, the
//!   row's start must be that block. Fetch the light client's update first,
//!   then the node's block of the number it names. A dated entry that
//!   registers ethStart without one is refused.
//!
//! - `--handle-fixes rvN=FILE` (P61 "Handle corrections: rule version
//!   13"): with `--set`, writes the keccak256 of the Handle fixes v1 file
//!   FILE into rule version N's row as `handleFixFileHash`; with `--check`,
//!   refuses a row whose hash is another, and, with `--slot`, a slot that
//!   doesn't hold FILE's bytes under its hash's name. FILE is never counted
//!   as carried: the release ships the slot.
//! - `--slot DIR`: the genesis slot folder, whose `handleFixes-` files the
//!   cut checks, the release's carried files alone. A node starts only from
//!   genesis, so a release carries the file of every run any entry of its
//!   schedule starts, each named `handleFixes-` and its keccak256 and
//!   passing Handle fixes v1's rules, and no other such file. A schedule
//!   that starts a run needs `--slot`; one that starts none needs it not.
//! - `--slot-later`, with `--check`, in place of `--slot`: the slot is not
//!   fetched yet, so that check waits for `--check-slot`; every other
//!   check runs, and the runs the schedule starts are printed.
//! - `--check-slot DIR`, alone: only the genesis slot DIR's `handleFixes-`
//!   files against the runs of `schedule.bin`, the file the release ships:
//!   the release's build job runs it once it has fetched the slot.
//!
//! It prints each entry, with the importFileHash it sets, then what fails,
//! and exits 0 when the files may ship, 1 when they may not, and 2 on a
//! usage or input error.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use chain_node::release_schedule::{self as rs, date_of, day_of_date, Cut, Source};
use chain_tx::hash::ZERO32;
use chain_tx::rules::{EthStart, DAY_MS};
use chain_tx::schedule::decode_schedule_file;
use chain_tx::schedule::is_placeholder;

const USAGE: &str =
    "usage: schedule-cut (--set rvN=YYYY-MM-DD... | --check | --write) [--published SECONDS] [--dir DIR] \
                     [--identities rvN=FILE] [--waves rvN=FILE] [--import-fail-safe rvN] [--handle-fixes rvN=FILE] \
                     [--eth-start rvN=NODE_FILE --eth-start rvN=LIGHT_CLIENT_FILE] [--slot DIR | --slot-later] \
                     | schedule-cut --check-slot DIR [--dir DIR]";

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("schedule-cut: {e}");
            ExitCode::from(2)
        }
    }
}

/// What the command line asks.
struct Args {
    dir: PathBuf,
    sets: Vec<(u32, u32)>,
    check: bool,
    write: bool,
    published_ms: Option<u64>,
    /// The rule version whose `importFileHash` names the file, and the file.
    identities: Option<(u32, PathBuf)>,
    /// The rule version whose `wavesImportFileHash` names the file, and the
    /// file.
    waves: Option<(u32, PathBuf)>,
    /// The rule versions whose rows `--set` marks `importFailSafe`.
    fail_safe: Vec<u32>,
    /// The rule version whose `handleFixFileHash` names the file, and the
    /// file.
    handle_fixes: Option<(u32, PathBuf)>,
    /// The genesis slot folder, whose `handleFixes-` files the cut checks.
    slot: Option<PathBuf>,
    /// `--slot-later`: the slot check waits for `--check-slot`.
    slot_later: bool,
    /// `--check-slot DIR`: only the slot check, on DIR.
    check_slot: Option<PathBuf>,
    /// The rule version whose `ethStart` the two sources give, and the two
    /// files.
    eth_start: Vec<(u32, PathBuf)>,
}

fn args(a: Vec<String>) -> Result<Args, String> {
    let mut out = Args {
        dir: rs::tree_dir(),
        sets: Vec::new(),
        check: false,
        write: false,
        published_ms: None,
        identities: None,
        waves: None,
        fail_safe: Vec::new(),
        handle_fixes: None,
        slot: None,
        slot_later: false,
        check_slot: None,
        eth_start: Vec::new(),
    };
    let mut it = a.into_iter();
    while let Some(k) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{k} needs a value. {USAGE}"));
        match k.as_str() {
            "--dir" => out.dir = PathBuf::from(value()?),
            "--check" => out.check = true,
            "--write" => out.write = true,
            "--set" => {
                let v = value()?;
                let parsed = v
                    .strip_prefix("rv")
                    .and_then(|r| r.split_once('='))
                    .and_then(|(n, d)| Some((n.parse::<u32>().ok()?, day_of_date(d)?)));
                out.sets.push(parsed.ok_or_else(|| format!("--set {v:?}: give rvN=YYYY-MM-DD, as rv2=2026-11-17"))?);
            }
            "--identities" => {
                let v = value()?;
                let parsed = v
                    .strip_prefix("rv")
                    .and_then(|r| r.split_once('='))
                    .and_then(|(n, f)| Some((n.parse::<u32>().ok()?, PathBuf::from(f))));
                out.identities = Some(parsed.ok_or_else(|| format!("--identities {v:?}: give rvN=FILE"))?);
            }
            "--waves" => {
                let v = value()?;
                let parsed = v
                    .strip_prefix("rv")
                    .and_then(|r| r.split_once('='))
                    .and_then(|(n, f)| Some((n.parse::<u32>().ok()?, PathBuf::from(f))));
                out.waves = Some(parsed.ok_or_else(|| format!("--waves {v:?}: give rvN=FILE"))?);
            }
            "--handle-fixes" => {
                let v = value()?;
                let parsed = v
                    .strip_prefix("rv")
                    .and_then(|r| r.split_once('='))
                    .and_then(|(n, f)| Some((n.parse::<u32>().ok()?, PathBuf::from(f))));
                out.handle_fixes = Some(parsed.ok_or_else(|| format!("--handle-fixes {v:?}: give rvN=FILE"))?);
            }
            "--slot" => out.slot = Some(PathBuf::from(value()?)),
            "--slot-later" => out.slot_later = true,
            "--check-slot" => out.check_slot = Some(PathBuf::from(value()?)),
            "--eth-start" => {
                let v = value()?;
                let parsed = v
                    .strip_prefix("rv")
                    .and_then(|r| r.split_once('='))
                    .and_then(|(n, f)| Some((n.parse::<u32>().ok()?, PathBuf::from(f))));
                out.eth_start.push(parsed.ok_or_else(|| format!("--eth-start {v:?}: give rvN=FILE"))?);
            }
            "--import-fail-safe" => {
                let v = value()?;
                let rv = v.strip_prefix("rv").and_then(|n| n.parse::<u32>().ok());
                out.fail_safe.push(rv.ok_or_else(|| format!("--import-fail-safe {v:?}: give rvN, as rv6"))?);
            }
            "--published" => {
                let v = value()?;
                let s: u64 = v.parse().map_err(|_| format!("--published {v:?}: Unix seconds"))?;
                out.published_ms = Some(s.checked_mul(1_000).ok_or("--published: too large")?);
            }
            _ => return Err(format!("{k}: no such option. {USAGE}")),
        }
    }
    // --check-slot is a mode of its own, with --dir alone.
    if out.check_slot.is_some() {
        let others = !out.sets.is_empty()
            || out.check
            || out.write
            || out.slot.is_some()
            || out.slot_later
            || out.identities.is_some()
            || out.waves.is_some()
            || out.handle_fixes.is_some()
            || !out.eth_start.is_empty()
            || !out.fail_safe.is_empty()
            || out.published_ms.is_some();
        if others {
            return Err(format!("--check-slot goes alone, with --dir at most. {USAGE}"));
        }
        return Ok(out);
    }
    // --set checks after it writes, so --set with --check is --set.
    let sets_or_check = !out.sets.is_empty() || out.check;
    if out.write == sets_or_check {
        return Err(format!("give --set or --check, or --write alone. {USAGE}"));
    }
    if out.slot_later && (out.slot.is_some() || !sets_or_check) {
        return Err(format!("--slot-later goes with --check or --set, in place of --slot. {USAGE}"));
    }
    if !out.fail_safe.is_empty() && out.sets.is_empty() {
        return Err(format!("--import-fail-safe writes schedule.json, so it goes with --set. {USAGE}"));
    }
    match out.eth_start.as_slice() {
        [] => {}
        [(a, _), (b, _)] if a == b => {}
        _ => {
            return Err(format!(
                "give --eth-start rvN=FILE twice for one rule version: one Ethereum node's block and one light \
                 client's finality update. {USAGE}"
            ))
        }
    }
    Ok(out)
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn run(a: Vec<String>) -> Result<bool, String> {
    let a = args(a)?;
    if let Some(dir) = &a.check_slot {
        return check_slot(&a.dir, dir);
    }
    let (source_path, file_path, prev_path) = (a.dir.join(rs::SOURCE), a.dir.join(rs::FILE), a.dir.join(rs::PREVIOUS));
    let hashes_path = a.dir.join("..").join("genesis").join(chain_node::genesis::HASHES_FILE);
    let text = String::from_utf8(read(&source_path)?).map_err(|_| format!("{} isn't UTF-8", source_path.display()))?;
    let previous = read(&prev_path)?;
    let prev_entries =
        decode_schedule_file(&previous).map_err(|e| format!("{} doesn't decode: {e:?}", rs::PREVIOUS))?;
    let mut source = Source::parse(&text)?;
    let identities = match &a.identities {
        Some((rv, path)) => Some((*rv, read(path)?)),
        None => None,
    };
    let waves = match &a.waves {
        Some((rv, path)) => Some((*rv, read(path)?)),
        None => None,
    };
    let handle_fixes = match &a.handle_fixes {
        Some((rv, path)) => Some((*rv, read(path)?)),
        None => None,
    };
    // The release carries the slot's files alone, never `--handle-fixes`'
    // FILE.
    let slot = a.slot.as_deref().map(rs::slot_handle_fix_files).transpose()?;
    let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    // ethStart from its two sources, which must name the same block; at the
    // cut (--set), one made in the hour before it.
    let eth = match a.eth_start.as_slice() {
        [(rv, fa), (_, fb)] => {
            let text = |p: &PathBuf| -> Result<(String, String), String> {
                let t = String::from_utf8(read(p)?).map_err(|_| format!("{} isn't UTF-8", p.display()))?;
                Ok((p.display().to_string(), t))
            };
            let cut_s = (!a.sets.is_empty()).then_some(now_ms / 1_000);
            let start = rs::eth_start_of_sources(&[text(fa)?, text(fb)?], cut_s)?;
            println!(
                "{} and {} name the same block: number {}, hash {}, timestamp {}",
                fa.display(),
                fb.display(),
                start.number,
                chain_tx::hash::hex(&start.hash),
                start.timestamp
            );
            Some((*rv, start))
        }
        _ => None,
    };
    // A waves file is held to the identities file at every node's start
    // (P61 4.7 rules 2 and 3), so a release that carries one carries both
    // (the coordinator's ruling, rc29 GATES): refused before anything is
    // written, naming the hash schedule.json gives.
    if waves.is_some() && identities.is_none() {
        let named = source.rows.iter().find_map(|r| r.import_file_hash);
        return Err(format!(
            "--waves needs --identities: the release must carry the identities file too, since every node's start \
             check holds the waves file to it; {}",
            match named {
                Some(h) => format!("schedule.json's importFileHash is {}", chain_tx::hash::hex(&h)),
                None => "schedule.json sets no importFileHash".to_string(),
            }
        ));
    }
    if a.write || !a.sets.is_empty() {
        for (rv, day) in &a.sets {
            source.set(*rv, *day)?;
        }
        for rv in &a.fail_safe {
            source.set_import_fail_safe(*rv)?;
        }
        if let Some((rv, bytes)) = &identities {
            source.set_import_file_hash(*rv, chain_tx::hash::keccak256(bytes))?;
        }
        if let Some((rv, bytes)) = &waves {
            source.set_waves_import_file_hash(*rv, chain_tx::hash::keccak256(bytes))?;
        }
        if let Some((rv, bytes)) = &handle_fixes {
            source.set_handle_fix_file_hash(*rv, chain_tx::hash::keccak256(bytes))?;
        }
        if let Some((rv, start)) = &eth {
            source.set_eth_start(*rv, *start)?;
        }
        let made = rs::file(&source, &prev_entries)?;
        if !a.sets.is_empty() {
            write(&source_path, source.text().as_bytes())?;
        }
        write(&file_path, &made)?;
        println!("wrote {} and {}", rs::SOURCE, rs::FILE);
        if a.write {
            return Ok(true);
        }
    }
    let text = source.text();
    let file = read(&file_path)?;
    let hashes = String::from_utf8(read(&hashes_path)?).map_err(|_| "genesis.hashes isn't UTF-8".to_string())?;
    let published_ms = a.published_ms.unwrap_or(now_ms);
    if let Ok(entries) = decode_schedule_file(&file) {
        for (i, e) in entries.iter().enumerate() {
            let when = if is_placeholder(e) {
                rs::PLACEHOLDER_DAY.to_string()
            } else {
                let day = u32::try_from(e.activation_time_ms / DAY_MS).unwrap_or(u32::MAX);
                format!("{} (slot {})", date_of(day), e.activation_slot)
            };
            let shipped = if i < prev_entries.len() { ", shipped before" } else { "" };
            // The hash the entry itself carries, as the node will read it.
            let hash = match rs::import_hash_of(e) {
                None => String::new(),
                Some(ZERO32) => ", importFileHash zero: 1.14's gate refuses every identity operation".into(),
                Some(h) => format!(", importFileHash {}", chain_tx::hash::hex(&h)),
            };
            let waves = match rs::waves_hash_of(e) {
                None => String::new(),
                Some(ZERO32) => ", wavesImportFileHash zero: 1.15's gate refuses every row-7 operation".into(),
                Some(h) => format!(", wavesImportFileHash {}", chain_tx::hash::hex(&h)),
            };
            let fixes = match rs::handle_fix_hash_of(e) {
                None | Some(ZERO32) => String::new(),
                Some(h) => format!(", handleFixFileHash {}", chain_tx::hash::hex(&h)),
            };
            let eth = match rs::eth_start_of(e) {
                None => String::new(),
                Some(s) if s.number == 0 || s.hash == ZERO32 || s.timestamp == 0 => {
                    ", ethStart zero: the rule set's rule 2 refuses it".into()
                }
                Some(s) => format!(
                    ", ethStart block {} ({}, timestamp {})",
                    s.number,
                    chain_tx::hash::hex(&s.hash),
                    s.timestamp
                ),
            };
            println!("entry {i}: rule version {} from {when}{shipped}{hash}{waves}{fixes}{eth}", e.rule_version);
        }
    }
    let at = |ms: u64| {
        let (day, hm) = (u32::try_from(ms / DAY_MS).unwrap_or(u32::MAX), ms % DAY_MS / 60_000);
        format!("{} {:02}:{:02} UTC", date_of(day), hm / 60, hm % 60)
    };
    let entries = decode_schedule_file(&file).ok();
    if let Some(by) = entries.as_ref().and_then(|e| rs::publish_by(e, prev_entries.len(), source.network_id)) {
        // The release tooling reads this line's time (the cut's PUBLISH_BY):
        // its words up to "UTC" stay as they are.
        println!(
            "the release list that first names this release must be published by {} (P61 3.3), for a release \
             marked urgent",
            at(by)
        );
    }
    if let Some(by) = entries.as_ref().and_then(|e| rs::publish_by_normal(e, prev_entries.len(), source.network_id)) {
        println!(
            "a release not marked urgent needs that list out by {} for validators on rc.24 or older: they \
             download it up to 12 hours after the list, and nothing installs from 23:15 UTC until the day's vote",
            at(by)
        );
        println!(
            "validators running rc.25 or newer download any release within 30 minutes, so it arrives about \
             1 h 45 min after the list (the hourly list check, the download, the updater's 15-minute run), but \
             nothing installs from 23:15 UTC until the day's vote"
        );
        println!(
            "whatever release a validator runs, one not marked urgent also waits while the updater still \
             checks the release it installed before, through that release's first day's vote"
        );
    }
    let mut faults =
        rs::cut_faults(&Cut { source: &text, file: &file, previous: &previous, hashes: &hashes, published_ms });
    faults.extend(identities_faults(&source, &file, identities.as_ref()));
    faults.extend(waves_faults(&source, &file, identities.as_ref(), waves.as_ref()));
    if a.slot_later {
        // The release's build job runs --check-slot once it has fetched the
        // slot: here only the row's hash, and the runs, printed.
        if let Some((rv, bytes)) = &handle_fixes {
            faults.extend(rs::handle_fix_row_fault(&source, *rv, bytes));
        }
        // cut_faults already refuses a schedule file that doesn't decode.
        if let Ok(entries) = decode_schedule_file(&file) {
            let starts = rs::handle_fix_starts(&chain_tx::schedule::Schedule::new(entries, source.network_id));
            if !starts.is_empty() {
                let all: Vec<String> = starts.iter().map(|h| chain_tx::hash::hex(&h[..])).collect();
                println!(
                    "the schedule starts handle corrections runs, handleFixFileHash {}: the genesis slot is checked \
                     for their files once fetched (--check-slot)",
                    all.join(", ")
                );
            }
        }
    } else {
        faults.extend(handle_fix_faults(&source, &file, handle_fixes.as_ref(), slot.as_deref()));
    }
    faults.extend(eth_start_faults(&source, &file, eth.as_ref()));
    if faults.is_empty() {
        // With --slot-later and runs started, the slot's check is still to come.
        let later = a.slot_later
            && decode_schedule_file(&file).is_ok_and(|entries| {
                !rs::handle_fix_starts(&chain_tx::schedule::Schedule::new(entries, source.network_id)).is_empty()
            });
        match later {
            true => println!("the schedule may ship once --check-slot passes on the fetched genesis slot"),
            false => println!("the schedule may ship"),
        }
        return Ok(true);
    }
    for f in &faults {
        println!("refused: {f}");
    }
    Ok(false)
}

/// `--check-slot DIR`: the genesis slot DIR's `handleFixes-` files against
/// the runs of the schedule file `dir` holds, the one the release ships
/// (`release_schedule::check_slot_faults`).
fn check_slot(dir: &Path, slot: &Path) -> Result<bool, String> {
    let text = read(&dir.join(rs::SOURCE))?;
    let text = String::from_utf8(text).map_err(|_| format!("{} isn't UTF-8", rs::SOURCE))?;
    let source = Source::parse(&text)?;
    let file = read(&dir.join(rs::FILE))?;
    let files = rs::slot_handle_fix_files(slot)?;
    for (name, bytes) in &files {
        println!("{name}: {} bytes", bytes.len());
    }
    let faults = rs::check_slot_faults(&file, source.network_id, &files);
    if faults.is_empty() {
        println!("the genesis slot carries the file of every handle corrections run the schedule starts");
        return Ok(true);
    }
    for f in &faults {
        println!("refused: {f}");
    }
    Ok(false)
}

/// P61 "Handle corrections: rule version 13" at the cut, on the schedule
/// made (`release_schedule::handle_fix_cut_faults`): the slot's files are
/// the release's carried ones, and `--handle-fixes` only names the row's
/// hash and the bytes the slot must hold.
fn handle_fix_faults(
    source: &Source,
    file: &[u8],
    handle_fixes: Option<&(u32, Vec<u8>)>,
    slot: Option<&[(String, Vec<u8>)]>,
) -> Vec<String> {
    // cut_faults already refuses a schedule file that doesn't decode.
    let Ok(entries) = decode_schedule_file(file) else { return Vec::new() };
    let sched = chain_tx::schedule::Schedule::new(entries, source.network_id);
    rs::handle_fix_cut_faults(source, &sched, handle_fixes.map(|(rv, b)| (*rv, &b[..])), slot)
}

/// The Ethereum input's start at the cut: a row named by `--eth-start`
/// must carry the block its two sources give. Without the sources, a
/// schedule that sets ethStart is pointed at them.
fn eth_start_faults(source: &Source, file: &[u8], eth: Option<&(u32, EthStart)>) -> Vec<String> {
    let hex = chain_tx::hash::hex;
    if let Some((rv, want)) = eth {
        let row = source.rows.iter().skip(1).find(|r| r.rule_version == *rv);
        if row.and_then(|r| r.eth_start) != Some(*want) {
            return vec![format!(
                "rule version {rv}'s ethStart isn't block {} ({}), the one its two sources name",
                want.number,
                hex(&want.hash)
            )];
        }
        return Vec::new();
    }
    let entries = decode_schedule_file(file).unwrap_or_default();
    let set = |e: &chain_tx::schedule::Entry| rs::eth_start_of(e).filter(|s| s.number != 0);
    if let Some((e, s)) = entries.iter().find_map(|e| Some((e, set(e)?))) {
        println!(
            "rule version {}'s entry sets ethStart block {} ({}): give --eth-start twice, an Ethereum node's block \
             and a light client's finality update, to check it",
            e.rule_version,
            s.number,
            hex(&s.hash)
        );
    }
    Vec::new()
}

/// P61 1.14 at the cut: the schedule made, and the identities file a node's
/// start check would hold to its `importFileHash`. A row named by
/// `--identities` must carry the file's hash, and a schedule that sets one
/// needs the file, which must pass 4.7's rules.
fn identities_faults(source: &Source, file: &[u8], identities: Option<&(u32, Vec<u8>)>) -> Vec<String> {
    // cut_faults already refuses a schedule file that doesn't decode.
    let Ok(entries) = decode_schedule_file(file) else { return Vec::new() };
    let sched = chain_tx::schedule::Schedule::new(entries, source.network_id);
    let mut out = Vec::new();
    if let Some((rv, bytes)) = identities {
        let want = chain_tx::hash::keccak256(bytes);
        let row = source.rows.iter().skip(1).find(|r| r.rule_version == *rv);
        if row.and_then(|r| r.import_file_hash) != Some(want) {
            out.push(format!(
                "rule version {rv}'s importFileHash isn't the identities file's, {}",
                chain_tx::hash::hex(&want)
            ));
        }
    }
    match (chain_exec::import::scheduled_hash(&sched), identities) {
        (None, _) => {}
        (Some((_, want)), None) => println!(
            "the schedule sets importFileHash {}: the release must carry that file as identities (give --identities \
             to check it)",
            chain_tx::hash::hex(&want)
        ),
        (Some(_), Some((_, bytes))) => match chain_exec::import::verify_file(&sched, Some(bytes)) {
            Ok(Some(plan)) => println!(
                "the identities file, keccak256 {}, passes the start check: {} units",
                chain_tx::hash::hex(&chain_tx::hash::keccak256(bytes)),
                plan.count()
            ),
            Ok(None) => {}
            Err(e) => out.push(format!("a node's start check refuses the identities file: {e}")),
        },
    }
    out
}

/// P61 1.15 at the cut: the schedule made, and the waves file a node's
/// start check would hold to its `wavesImportFileHash` and to the
/// identities file. A row named by `--waves` must carry the file's hash,
/// and a schedule that sets one needs the file, which must pass 4.7's
/// rules against the identities file `--identities` gives.
fn waves_faults(
    source: &Source,
    file: &[u8],
    identities: Option<&(u32, Vec<u8>)>,
    waves: Option<&(u32, Vec<u8>)>,
) -> Vec<String> {
    use chain_exec::import::waves::{FILE, WAVES_IMPORT_FILE_HASH};
    // cut_faults already refuses a schedule file that doesn't decode.
    let Ok(entries) = decode_schedule_file(file) else { return Vec::new() };
    let sched = chain_tx::schedule::Schedule::new(entries, source.network_id);
    let mut out = Vec::new();
    // The identities file a waves release carries too: checked when the
    // cut is given the waves file; without it (release.yml's --check), a
    // schedule no node would start is refused and genesis_slot.py checks
    // the slot's files.
    match waves {
        Some(_) => out.extend(rs::waves_carry_fault(&sched, identities.map(|(_, b)| &b[..]))),
        None => match rs::waves_carry(&sched) {
            Err(e) => out.push(e),
            Ok(Some((_, ids))) => println!(
                "the release must also carry the identities file, importFileHash {}, which every node's start \
                 check holds the waves file to",
                chain_tx::hash::hex(&ids)
            ),
            Ok(None) => {}
        },
    }
    if let Some((rv, bytes)) = waves {
        // 4.7's waves rule 1, which every node checks before it hashes
        // the file.
        if let Err(e) = chain_tx::waves_file::check_length(bytes.len() as u64) {
            out.push(format!("the waves file breaks {e}"));
        }
        let want = chain_tx::hash::keccak256(bytes);
        // The snapshot tooling's commit the file names, beside its hash, for
        // the cut's log; scripts/check_waves_revision.py holds it to the
        // provenance pin where the repository's history is.
        if let Ok(f) = chain_tx::waves_file::WavesFile::decode(bytes) {
            println!(
                "the waves file: wavesImportFileHash {}, exporterRevision {} (check it with \
                 scripts/check_waves_revision.py)",
                chain_tx::hash::hex(&want),
                chain_tx::hash::hex(&f.header.exporter_revision)
            );
        }
        let row = source.rows.iter().skip(1).find(|r| r.rule_version == *rv);
        if row.and_then(|r| r.waves_import_file_hash) != Some(want) {
            out.push(format!(
                "rule version {rv}'s wavesImportFileHash isn't the waves file's, {}",
                chain_tx::hash::hex(&want)
            ));
        }
    }
    match (chain_exec::import::scheduled(&sched, WAVES_IMPORT_FILE_HASH), waves) {
        (None, _) => {}
        (Some((_, want)), None) => println!(
            "the schedule sets wavesImportFileHash {}: the release must carry that file as waves (give --waves and \
             --identities to check it)",
            chain_tx::hash::hex(&want)
        ),
        (Some(_), Some((_, bytes))) => {
            let mut files: Vec<(&str, &[u8])> = vec![(FILE, &bytes[..])];
            if let Some((_, ids)) = identities {
                files.push((chain_exec::import::identities::FILE, &ids[..]));
            }
            match chain_exec::import::verify_files(&sched, &files) {
                Ok(imports) => {
                    if let Some(plan) = imports.waves() {
                        println!(
                            "the waves file passes the start check: {} units",
                            chain_exec::import::Plan::count(plan)
                        );
                    }
                }
                Err(e) => out.push(format!("a node's start check refuses the release's import files: {e}")),
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    fn refusal(a: &[&str]) -> Option<String> {
        super::args(a.iter().map(|s| (*s).to_string()).collect()).err()
    }

    /// `--check-slot` is a mode of its own: an option of the cut beside it,
    /// the Ethereum input's two files among them, is refused, never
    /// ignored.
    #[test]
    fn check_slot_goes_alone() {
        let alone = "--check-slot goes alone";
        let eth = refusal(&["--check-slot", "SLOT", "--eth-start", "rv13=NODE", "--eth-start", "rv13=LIGHT"]);
        assert!(eth.is_some_and(|e| e.starts_with(alone)), "--eth-start beside --check-slot");
        let fixes = refusal(&["--check-slot", "SLOT", "--handle-fixes", "rv13=FILE"]);
        assert!(fixes.is_some_and(|e| e.starts_with(alone)), "--handle-fixes beside --check-slot");
        assert_eq!(refusal(&["--check-slot", "SLOT", "--dir", "DIR"]), None, "--dir goes with it");
    }
}
