//! `chain-schedule`: the release tooling's check of a release list's
//! `chainSchedule` (CHAIN-SPEC 3.3), and its encoder and decoder.
//!
//! ```text
//! chain-schedule check --network-id HEX --list FILE --published SECONDS
//!                      --release NAME=FILE@CUT_SECONDS... [--earlier SECONDS=FILE]...
//!                      [--max-hex-chars N]
//! chain-schedule encode --items FILE        JSON items in, ListSchedule v1 hex out
//! chain-schedule decode --list FILE         ListSchedule v1 in, JSON items out
//! chain-schedule decode --schedule FILE     ScheduleFile v1 in, JSON entries out
//! chain-schedule genesis-check --network-id HEX --roster FILE --schedule FILE
//!                      [--reservations FILE] [--used FILE]... [--first-genesis]
//! chain-schedule genesis-record --network-id HEX --roster FILE --schedule FILE
//!                      [--reservations FILE] --used FILE
//!                      [--chain-id NAME] [--genesis-commitment HEX] [--note TEXT]
//! chain-schedule genesis-close --network-id HEX --chain-id NAME --used FILE --note TEXT
//!                      [--genesis-commitment HEX]
//! chain-schedule genesis-schedule --network-id HEX --t0 SECONDS --out FILE
//! chain-schedule genesis-roster --network-id HEX --schedule FILE --authorizations FILE
//!                      --wallets FILE [--wallet-root HEX | --devnet CHAIN_ID] --out FILE
//! chain-schedule genesis-release --grants FILE --wallets FILE --t0-ms MS (--out-dir DIR | --dry-run)
//!                      (--daily-roster FILE --cycle-record FILE [--cutoff-block N]
//!                       | --devnet CHAIN_ID [--cutoff-block N])
//!                      [--chain-k K] [--network-id HEX] [--registry-domain HEX] [--wallet-root HEX]
//! ```
//!
//! Times are in seconds, as the release list's `published` is; the tool
//! compares them with entries' `announcedMs` at x 1,000. `check` takes one
//! `--release` for each release at or above the list's `min_supported`:
//! its schedule file and the time it was cut, which every release has, so
//! the rule that a release carries every entry announced before its cut is
//! never skipped. `--earlier` gives each list published before. A
//! ListSchedule or ScheduleFile is read as raw bytes or as hex text.
//!
//! `check` prints a JSON report and exits 0 when every rule passes, 1 when
//! one refuses the list, and 2 on a usage or input error.
//!
//! `genesis-check` judges a genesis's NETWORK_ID against the used list the
//! tool was built with and each `--used` list. It refuses an ID that is
//! closed or has another genesis, so a relaunch cannot reuse one, and a
//! roster whose wallets signed for another NETWORK_ID. The genesis files
//! are read as the release ships them, raw bytes. Without
//! `--first-genesis` it passes only a genesis the built-in list records:
//! a `--used` list can add a refusal, never a pass. So the release gate is
//! `genesis-check` without `--first-genesis`, run from a build of the
//! merged list: it passes only the genesis the repository's list records.
//! It exits as `check` does.
//!
//! `genesis-record` runs the same check as a first genesis and, when the
//! ID is new or held, writes the genesis into its one `--used` file,
//! which must hold every entry of the built-in list at least as strictly:
//! the repository's list. A new ID needs `--chain-id` and `--note`, and
//! must be that chain's NETWORK_ID under `--genesis-commitment`, or under
//! a devnet's commitment when none is given. `genesis-close` closes an ID
//! to any genesis, for a chain given up or a devnet name spent; its
//! `--chain-id` must be the listed one's. Neither
//! writes anything on a refusal. Every report names each list it read and
//! its keccak256.
//!
//! `genesis-schedule` and `genesis-roster` write rule version 1's two
//! genesis files (`chain_block::genesis::forms` gives the input files'
//! forms).
//! `genesis-schedule` writes the file `schedule`, entry 0 alone at T0, a
//! UTC day start. `genesis-roster` writes the file `roster` from the signed
//! authorizations and a TDH day's wallet list: each weight by CHAIN-SPEC
//! 8.1's rule, weightless wallets left out and listed, and every
//! authorization checked through the anchor every node builds, and every
//! refused one listed. The wallet list must give its `walletRoot`, in the
//! file or by `--wallet-root`, which must be the leaves' root, so the cut
//! compares it with the day's certificate; only a devnet's list, named by
//! `--devnet` with the devnet's chain ID, may leave it out. `--devnet` also
//! names the registry domain the authorizations are signed in, a chain
//! authorization's from rc.18 (CHAIN-SPEC 8.1): the devnet family's, and
//! without it the main family's, the 6529 chain's. Each prints a
//! JSON report and exits 1 with the rule broken on a refusal, writing
//! nothing then and removing an `--out` file an earlier run left, so no
//! stale file follows a refusal. It exits 2 on a usage or input error. The
//! files then go through `genesis-check` and `genesis-record` like any
//! genesis.
//!
//! `genesis-release` writes the first chain's genesis at the cut, from the
//! daily grants every node holds (CHAIN-SPEC 8.1's RosterFile v2): a synced
//! node's grants book (`node/books/grants.bin` as the node keeps it, its
//! SHA-256 trailer included; a node still syncing may lack grants the
//! daily network honours), the newest TDH day's wallet list before the cut
//! with its cutoff block, and T0 in Unix ms, an epoch boundary of its day.
//! The grants are those the daily network honours for cycle
//! N = tdhDay + 1. `--cycle-record` is that node's record of cycle N
//! (`node/cycles/<N>.json`), its certificate final: the grants are read at
//! its header's cutoff block, B_N, at or after the list's own, and a
//! `--cutoff-block` given must be that block. They are seated only for an
//! identity on `--daily-roster`, that node's roster for cycle N
//! (`node/rosters/<rosterRoot>.ce`, sealed the same way), whose root must
//! be the rosterRoot the record's final certificate names. The record is
//! read as the node keeps it, its certificate's signatures not checked
//! here: take both files from a synced validator's own node, and from a
//! second one to compare. A devnet has no
//! daily network: `--devnet` takes neither file, and its grants are read
//! at the list's cutoff block unless `--cutoff-block` gives another.
//! The chain is 6529-chain-k, its NETWORK_ID 1.1's, k 1 unless `--chain-k`
//! gives a relaunch's; another `--network-id` is refused unless `--devnet`
//! names the devnet it is, and the daily network's own ID always is. The
//! grants are the daily network's, under keys::provisional's
//! registryDomain, the main network's, unless `--registry-domain` gives
//! one: only a devnet's chain may, since the 6529 chain anchors only under
//! the main one, and the anchor is built under the domain the grants are
//! read under, as the network's nodes are given it. It seats exactly
//! the grants the daily network honours on the TDH day: per identity the
//! resolve's pick, no pooled key, on the daily roster
//! (`chain_node::grant_roster`). It writes
//! `network-id`, `schedule`, `roster`, `left-out` and `genesis.hashes` into
//! `--out-dir`, which must lie outside every git work tree, relative or
//! absolute, with no `..` component: the roster and `left-out` hold
//! validators' wallets, and the cut commits only `genesis.hashes`.
//! `--dry-run` writes nothing and prints the same report: every account,
//! the authVersion-0 count, every wallet left out and why, and on a
//! refusal every refused wallet with its check. Before it writes, the
//! release builds the anchor from the files, as every node does at its
//! start, and refuses files the anchor refuses. The five files are
//! written under temporary names in `--out-dir`, then renamed into place
//! one at a time, `genesis.hashes` last: a set left half-renamed fails its
//! own hashes, which the release build checks. A refusal exits 1 and
//! changes nothing in `--out-dir`. Files an
//! earlier run left there stay as they were, and the report names them
//! (`earlierFiles`). An input error, a bad book among them, exits 2.

use std::process::ExitCode;

use chain_block::genesis::forms::{read_authorizations, read_wallet_day, read_wallets_rooted};
use chain_schedule::networks::{self, judge_genesis, parse_used, GenesisFiles};
use chain_schedule::{
    entry_from_json, entry_to_json, items_to_json, judge, read_list, read_schedule_file, Input, Release,
    DEFAULT_MAX_HEX_CHARS,
};
use chain_tx::hash::{hex, unhex32};
use chain_tx::schedule::{decode_list_schedule, encode_list_schedule, ListItem};
use serde_json::json;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("chain-schedule: {e}");
            ExitCode::from(2)
        }
    }
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

/// The value after flag `args[*i]`, moving `i` past it.
fn value<'a>(args: &'a [String], i: &mut usize) -> Result<&'a str, String> {
    let flag = &args[*i];
    *i += 1;
    args.get(*i).map(String::as_str).ok_or_else(|| format!("{flag} needs a value"))
}

/// Seconds as given, in milliseconds.
/// A value of 10^11 or more, past the year 5000, is refused as milliseconds
/// given by mistake.
fn seconds_ms(s: &str, what: &str) -> Result<u64, String> {
    let secs: u64 = s.parse().map_err(|_| format!("{what}: not a whole number of seconds: {s}"))?;
    if secs >= 100_000_000_000 {
        return Err(format!("{what}: {s} is too large for seconds; is it milliseconds?"));
    }
    Ok(secs * 1_000)
}

/// Sets a flag that may be given once.
fn once<T>(slot: &mut Option<T>, v: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{flag} given twice"));
    }
    *slot = Some(v);
    Ok(())
}

fn check(args: &[String]) -> Result<ExitCode, String> {
    let (mut list, mut published_ms, mut network_id, mut max_hex_chars) = (None, None, None, None);
    let (mut earlier, mut releases) = (Vec::new(), Vec::new());
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--list" => once(&mut list, read_list(&read(value(args, &mut i)?)?)?, "--list")?,
            "--published" => once(&mut published_ms, seconds_ms(value(args, &mut i)?, "--published")?, "--published")?,
            "--earlier" => {
                let v = value(args, &mut i)?;
                let (secs, path) = v.split_once('=').ok_or("--earlier takes SECONDS=FILE")?;
                earlier.push((seconds_ms(secs, "--earlier")?, read_list(&read(path)?)?));
            }
            "--release" => {
                let v = value(args, &mut i)?;
                let (name, rest) = v.split_once('=').ok_or("--release takes NAME=FILE@CUT_SECONDS")?;
                let (path, cut) = rest.rsplit_once('@').ok_or("--release takes NAME=FILE@CUT_SECONDS: the cut time")?;
                let entries = read_schedule_file(&read(path)?).map_err(|e| format!("{path}: {e}"))?;
                releases.push(Release { name: name.to_string(), entries, cut_ms: seconds_ms(cut, "--release's cut")? });
            }
            "--network-id" => {
                let id = unhex32(value(args, &mut i)?).ok_or("--network-id: not 32 bytes of hex")?;
                once(&mut network_id, id, "--network-id")?;
            }
            "--max-hex-chars" => {
                let n = value(args, &mut i)?.parse().map_err(|_| "--max-hex-chars: not a whole number")?;
                once(&mut max_hex_chars, n, "--max-hex-chars")?;
            }
            other => return Err(format!("check: unknown argument {other}")),
        }
        i += 1;
    }
    if releases.is_empty() {
        return Err("check needs at least one --release".into());
    }
    let input = Input {
        network_id: network_id.ok_or("check needs --network-id")?,
        list: list.ok_or("check needs --list")?,
        published_ms: published_ms.ok_or("check needs --published")?,
        earlier,
        releases,
        max_hex_chars: max_hex_chars.unwrap_or(DEFAULT_MAX_HEX_CHARS),
    };
    let report = judge(&input);
    println!("{}", serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
    Ok(if report["ok"] == true { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// Which genesis command runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GenesisCmd {
    Check,
    Record,
    Close,
}

/// The flags of `genesis-check`, `genesis-record` and `genesis-close`,
/// and the files they name.
struct GenesisArgs {
    network_id: [u8; 32],
    /// None for `genesis-close`, which reads no genesis files.
    roster: Option<Vec<u8>>,
    schedule: Option<Vec<u8>>,
    reservations: Option<Vec<u8>>,
    used: Vec<String>,
    first_genesis: bool,
    chain_id: Option<String>,
    commitment: Option<[u8; 32]>,
    note: Option<String>,
}

fn genesis_args(args: &[String], cmd: GenesisCmd) -> Result<GenesisArgs, String> {
    let (mut network_id, mut roster, mut schedule, mut reservations) = (None, None, None, None);
    let (mut used, mut first_genesis, mut chain_id, mut commitment, mut note) = (Vec::new(), false, None, None, None);
    let writes = cmd != GenesisCmd::Check;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--network-id" => {
                let id = unhex32(value(args, &mut i)?).ok_or("--network-id: not 32 bytes of hex")?;
                once(&mut network_id, id, "--network-id")?;
            }
            "--roster" if cmd != GenesisCmd::Close => once(&mut roster, read(value(args, &mut i)?)?, "--roster")?,
            "--schedule" if cmd != GenesisCmd::Close => once(&mut schedule, read(value(args, &mut i)?)?, "--schedule")?,
            "--reservations" if cmd != GenesisCmd::Close => {
                once(&mut reservations, read(value(args, &mut i)?)?, "--reservations")?
            }
            "--used" => used.push(value(args, &mut i)?.to_string()),
            "--first-genesis" if cmd == GenesisCmd::Check => {
                if first_genesis {
                    return Err("--first-genesis given twice".into());
                }
                first_genesis = true;
            }
            "--chain-id" if writes => once(&mut chain_id, value(args, &mut i)?.to_string(), "--chain-id")?,
            "--genesis-commitment" if writes => {
                let c = unhex32(value(args, &mut i)?).ok_or("--genesis-commitment: not 32 bytes of hex")?;
                once(&mut commitment, c, "--genesis-commitment")?;
            }
            "--note" if writes => once(&mut note, value(args, &mut i)?.to_string(), "--note")?,
            other => return Err(format!("{}: unknown argument {other}", args[0])),
        }
        i += 1;
    }
    let needs = |flag: &str| format!("{} needs {flag}", args[0]);
    if writes && used.len() != 1 {
        return Err(format!("{} needs one --used, the file it writes", args[0]));
    }
    if cmd != GenesisCmd::Close && (roster.is_none() || schedule.is_none()) {
        return Err(needs("--roster and --schedule"));
    }
    Ok(GenesisArgs {
        network_id: network_id.ok_or_else(|| needs("--network-id"))?,
        roster,
        schedule,
        reservations,
        used,
        first_genesis,
        chain_id,
        commitment,
        note,
    })
}

/// A used list from a file, with its text.
fn read_used(path: &str) -> Result<(networks::UsedList, String), String> {
    let text = String::from_utf8(read(path)?).map_err(|_| format!("{path}: not UTF-8"))?;
    Ok((parse_used(&text).map_err(|e| format!("{path}: {e}"))?, text))
}

/// `genesis-check`, `genesis-record` and `genesis-close`. The report names
/// each list read and its hash, the built-in list first.
fn genesis(args: &[String], cmd: GenesisCmd) -> Result<ExitCode, String> {
    let g = genesis_args(args, cmd)?;
    let built_in = parse_used(networks::BUILT_IN).map_err(|e| format!("the built-in list: {e}"))?;
    let extra = g.used.iter().map(|p| read_used(p)).collect::<Result<Vec<_>, _>>()?;
    let mut lists = vec![&built_in];
    lists.extend(extra.iter().map(|(l, _)| l));
    let used = networks::merge(&lists)?;
    let mut sources = vec![json!({ "list": "built-in", "keccak256": hex(&networks::list_hash(networks::BUILT_IN)) })];
    for (path, (_, text)) in g.used.iter().zip(&extra) {
        sources.push(json!({ "list": path, "keccak256": hex(&networks::list_hash(text)) }));
    }
    // A list that is written must hold the built-in list's every entry at
    // least as strictly: the repository's list, not a scratch file.
    if cmd != GenesisCmd::Check {
        networks::covers(&extra[0].0, &built_in).map_err(|e| format!("{}: {e}", g.used[0]))?;
    }
    let nid = g.network_id;
    let mut report = if cmd == GenesisCmd::Close {
        let closed = networks::close(
            &extra[0].0,
            &nid,
            g.chain_id.as_deref().unwrap_or(""),
            g.commitment.as_ref(),
            g.note.as_deref().unwrap_or(""),
        )?;
        write_atomic(&g.used[0], networks::to_text(&closed).as_bytes())?;
        json!({ "ok": true, "networkId": hex(&nid), "closed": g.used[0] })
    } else {
        let (Some(roster), Some(schedule)) = (&g.roster, &g.schedule) else {
            return Err(format!("{} needs --roster and --schedule", args[0]));
        };
        let files = GenesisFiles { roster, schedule, reservations: g.reservations.as_deref() };
        // A record is a first genesis by what it does.
        let mut report =
            judge_genesis(&built_in.networks, &used, &nid, &files, g.first_genesis || cmd == GenesisCmd::Record);
        if cmd == GenesisCmd::Record
            && report["ok"] == true
            && (report["finding"] == "new" || report["finding"] == "held")
        {
            let root = networks::files_root(&files)?;
            let written = networks::record(
                &extra[0].0,
                &nid,
                g.chain_id.as_deref(),
                g.commitment.as_ref(),
                &root,
                g.note.as_deref(),
            )?;
            write_atomic(&g.used[0], networks::to_text(&written).as_bytes())?;
            report["recorded"] = json!(g.used[0]);
        }
        report
    };
    report["lists"] = json!(sources);
    println!("{}", serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
    Ok(if report["ok"] == true { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// `genesis-schedule` (`roster` false) and `genesis-roster`: the genesis
/// file written to `--out` and the report printed, or the refusal printed
/// and nothing written.
fn genesis_write(args: &[String], roster: bool) -> Result<ExitCode, String> {
    let (mut network_id, mut t0_ms, mut out) = (None, None, None);
    let (mut schedule, mut auths, mut wallets, mut root, mut devnet) = (None, None, None, None, None);
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--network-id" => {
                let id = unhex32(value(args, &mut i)?).ok_or("--network-id: not 32 bytes of hex")?;
                once(&mut network_id, id, "--network-id")?;
            }
            "--t0" if !roster => once(&mut t0_ms, seconds_ms(value(args, &mut i)?, "--t0")?, "--t0")?,
            "--schedule" if roster => once(&mut schedule, read(value(args, &mut i)?)?, "--schedule")?,
            "--authorizations" if roster => once(&mut auths, value(args, &mut i)?.to_string(), "--authorizations")?,
            "--wallets" if roster => {
                once(&mut wallets, read_wallets_rooted(&read(value(args, &mut i)?)?)?, "--wallets")?
            }
            "--wallet-root" if roster => {
                let r = unhex32(value(args, &mut i)?).ok_or("--wallet-root: not 32 bytes of hex")?;
                once(&mut root, r, "--wallet-root")?;
            }
            "--devnet" if roster => once(&mut devnet, value(args, &mut i)?.to_string(), "--devnet")?,
            "--out" => once(&mut out, value(args, &mut i)?.to_string(), "--out")?,
            other => return Err(format!("{}: unknown argument {other}", args[0])),
        }
        i += 1;
    }
    let needs = |flag: &str| format!("{} needs {flag}", args[0]);
    let nid = network_id.ok_or_else(|| needs("--network-id"))?;
    let out = out.ok_or_else(|| needs("--out"))?;
    let (mut report, file) = if roster {
        let path = auths.ok_or_else(|| needs("--authorizations"))?;
        let auths = read_authorizations(&read(&path)?, &nid).map_err(|e| format!("{path}: {e}"))?;
        let schedule = schedule.ok_or_else(|| needs("--schedule"))?;
        let (wallets, given) = wallets.ok_or_else(|| needs("--wallets"))?;
        let leaves_root = chain_exec::tdh::wallet_root(&wallets.leaves);
        if let Some(r) = root {
            if r != leaves_root {
                return Err(format!("--wallet-root {} is not the leaves' root {}", hex(&r), hex(&leaves_root)));
            }
        }
        match devnet {
            Some(chain_id) if !chain_schedule::genesis::is_devnet(&nid, &chain_id) => {
                return Err(format!("--devnet {chain_id}: {} is not that devnet's NETWORK_ID", hex(&nid)));
            }
            Some(_) => {}
            None if given.is_none() && root.is_none() => {
                return Err(
                    "the wallet list gives no walletRoot: give it in the file or by --wallet-root, or name a devnet by --devnet"
                        .into(),
                );
            }
            None => {}
        }
        let domain = chain_schedule::genesis::family_domain(devnet.is_some());
        chain_schedule::genesis::roster(&nid, &domain, &schedule, &auths, &wallets)
    } else {
        chain_schedule::genesis::schedule(&nid, t0_ms.ok_or_else(|| needs("--t0"))?)
    };
    if let Some(f) = &file {
        write_atomic(&out, f)?;
        report["file"] = json!(out);
    } else if std::path::Path::new(&out).exists() {
        // An earlier run's file would pass for this run's.
        std::fs::remove_file(&out).map_err(|e| format!("{out}: {e}"))?;
        report["removed"] = json!(out);
    }
    println!("{}", serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
    Ok(if file.is_some() { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// `genesis-release`: the first chain's genesis files from the daily
/// grants, written to `--out-dir` outside every work tree, or with
/// `--dry-run` the report alone.
fn genesis_release(args: &[String]) -> Result<ExitCode, String> {
    let (mut grants, mut wallets, mut t0_ms, mut out, mut dry) = (None, None, None, None, false);
    let (mut nid, mut domain, mut cutoff, mut root, mut devnet) = (None, None, None, None, None);
    let (mut chain_k, mut daily, mut record) = (None, None, None);
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--grants" => once(&mut grants, read(value(args, &mut i)?)?, "--grants")?,
            "--wallets" => once(&mut wallets, read_wallet_day(&read(value(args, &mut i)?)?)?, "--wallets")?,
            "--t0-ms" => {
                let t: u64 = value(args, &mut i)?.parse().map_err(|_| "--t0-ms: not a whole number of ms")?;
                once(&mut t0_ms, t, "--t0-ms")?;
            }
            "--out-dir" => once(&mut out, value(args, &mut i)?.to_string(), "--out-dir")?,
            "--dry-run" => {
                if dry {
                    return Err("--dry-run given twice".into());
                }
                dry = true;
            }
            "--network-id" => {
                let id = unhex32(value(args, &mut i)?).ok_or("--network-id: not 32 bytes of hex")?;
                once(&mut nid, id, "--network-id")?;
            }
            "--registry-domain" => {
                let d = unhex32(value(args, &mut i)?).ok_or("--registry-domain: not 32 bytes of hex")?;
                once(&mut domain, d, "--registry-domain")?;
            }
            "--cutoff-block" => {
                let c: u64 = value(args, &mut i)?.parse().map_err(|_| "--cutoff-block: not a block number")?;
                once(&mut cutoff, c, "--cutoff-block")?;
            }
            "--wallet-root" => {
                let r = unhex32(value(args, &mut i)?).ok_or("--wallet-root: not 32 bytes of hex")?;
                once(&mut root, r, "--wallet-root")?;
            }
            "--devnet" => once(&mut devnet, value(args, &mut i)?.to_string(), "--devnet")?,
            "--daily-roster" => once(&mut daily, read(value(args, &mut i)?)?, "--daily-roster")?,
            "--cycle-record" => {
                let r = chain_schedule::genesis::read_cycle_record(&read(value(args, &mut i)?)?)
                    .map_err(|e| format!("--cycle-record: {e}"))?;
                once(&mut record, r, "--cycle-record")?;
            }
            "--chain-k" => {
                let k: u32 = value(args, &mut i)?.parse().map_err(|_| "--chain-k: not a whole number")?;
                once(&mut chain_k, k, "--chain-k")?;
            }
            other => return Err(format!("genesis-release: unknown argument {other}")),
        }
        i += 1;
    }
    let needs = |flag: &str| format!("genesis-release needs {flag}");
    if dry == out.is_some() {
        return Err("genesis-release takes --out-dir or --dry-run, one of them".into());
    }
    let day = wallets.ok_or_else(|| needs("--wallets"))?;
    let chain_k = chain_k.unwrap_or(1);
    let nid = match nid {
        Some(n) => n,
        None => chain_block::genesis::chain_network_id(chain_k).ok_or("--chain-k: a chain launch k starts at 1")?,
    };
    let leaves_root = chain_exec::tdh::wallet_root(&day.list.leaves);
    if root.is_some_and(|r| r != leaves_root) {
        return Err(format!("--wallet-root is not the leaves' root {}", hex(&leaves_root)));
    }
    match &devnet {
        Some(chain_id) if !chain_schedule::genesis::is_devnet(&nid, chain_id) => {
            return Err(format!("--devnet {chain_id}: {} is not that devnet's NETWORK_ID", hex(&nid)));
        }
        Some(_) => {}
        None if day.root.is_none() && root.is_none() => {
            return Err("the wallet list gives no walletRoot: give it in the file or by --wallet-root".into());
        }
        None => {}
    }
    if devnet.is_some() && (daily.is_some() || record.is_some()) {
        return Err("--daily-roster or --cycle-record with --devnet: a devnet has no daily network".into());
    }
    // B_N, cycle tdhDay + 1's cutoff block: its record's, or for a devnet
    // the list's own unless --cutoff-block gives another.
    let cycle_n = day.list.day.checked_add(1).ok_or("tdhDay past 2^32")?;
    let (cutoff_block, daily_roster) = match (&record, &daily) {
        _ if devnet.is_some() => match cutoff.or(day.cutoff_block) {
            Some(c) => (c, None),
            None => return Err("give the TDH day's cutoff block in the wallet list or by --cutoff-block".into()),
        },
        (Some(r), Some(bytes)) => {
            if r.day != cycle_n {
                return Err(format!(
                    "--cycle-record is cycle {}'s; the TDH day {} weighs cycle {cycle_n}'s",
                    r.day, day.list.day
                ));
            }
            if let Some(c) = cutoff.filter(|c| *c != r.cutoff_block) {
                return Err(format!("--cutoff-block {c} is not cycle {cycle_n}'s cutoff block {}", r.cutoff_block));
            }
            (r.cutoff_block, Some((bytes.as_slice(), r.roster_root)))
        }
        _ => {
            return Err(needs(
                "--daily-roster and --cycle-record: cycle tdhDay + 1's roster and record \
                 (node/rosters/<rosterRoot>.ce, node/cycles/<N>.json)",
            ))
        }
    };
    match day.cutoff_block {
        Some(f) if cutoff_block < f => {
            return Err(format!(
                "cycle {cycle_n}'s cutoff block {cutoff_block} is before the wallet list's cutoff block {f}"
            ))
        }
        Some(_) => {}
        // The list's own cutoff block, which B_N must not precede.
        None if devnet.is_none() => return Err("the wallet list gives no cutoff block, the TDH day's own".into()),
        None => {}
    }
    if let Some(dir) = &out {
        if let Some(why) = chain_schedule::genesis::out_dir_fault(std::path::Path::new(dir)) {
            return Err(why);
        }
    }
    let grants_book = grants.ok_or_else(|| needs("--grants"))?;
    let input = chain_schedule::genesis::ReleaseInput {
        chain_nid: nid,
        t0_ms: t0_ms.ok_or_else(|| needs("--t0-ms"))?,
        registry_domain: domain.unwrap_or_else(keys::provisional::registry_domain),
        grants_book: &grants_book,
        wallets: &day.list,
        cutoff_block,
        daily_roster,
        devnet: devnet.as_deref(),
        chain_k,
    };
    let (mut report, files) = chain_schedule::genesis::release(&input)?;
    report["listCutoffBlock"] = json!(day.cutoff_block);
    if let Some(dir) = &out {
        let dir = std::path::Path::new(dir);
        match &files {
            Some(f) => {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                // The folder as made, every link followed, before a byte is
                // written in it.
                let made = std::fs::canonicalize(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                if let Some(why) = chain_schedule::genesis::out_dir_fault(&made) {
                    return Err(why);
                }
                write_set(dir, &f.files)?;
                report["written"] = json!(dir.display().to_string());
            }
            None => {
                // A refusal changes nothing in the folder: files there may
                // be a good earlier run an operator means to keep. So that
                // they aren't taken for this run's, the report names them.
                let earlier: Vec<&str> = RELEASE_FILES.iter().copied().filter(|n| dir.join(n).exists()).collect();
                if !earlier.is_empty() {
                    report["earlierFiles"] = json!(format!(
                        "This run wrote nothing; {} in {} are an earlier run's, not this run's.",
                        earlier.join(", "),
                        dir.display()
                    ));
                }
            }
        }
    }
    println!("{}", serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?);
    Ok(if files.is_some() { ExitCode::SUCCESS } else { ExitCode::from(1) })
}

/// The files `genesis-release` writes, by name.
const RELEASE_FILES: [&str; 5] = ["network-id", "schedule", "roster", "left-out", "genesis.hashes"];

/// Writes the release's files into `dir`: each under a temporary name
/// beside it, named for this process, then, once all of them are written,
/// each renamed into place in `files`' order, `genesis.hashes` last. A
/// write that fails removes
/// this run's temporary files and leaves the folder as it was.
fn write_set(dir: &std::path::Path, files: &[(&'static str, Vec<u8>)]) -> Result<(), String> {
    use std::io::Write;
    let tmp_of = |name: &str| dir.join(format!("{name}.{}.tmp", std::process::id()));
    let mut written = vec![];
    let all = files.iter().try_for_each(|(name, bytes)| {
        let tmp = tmp_of(name);
        written.push(tmp.clone());
        let mut f = std::fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(bytes).and_then(|()| f.sync_all()).map_err(|e| format!("{}: {e}", tmp.display()))
    });
    if let Err(e) = all {
        for tmp in &written {
            let _ = std::fs::remove_file(tmp);
        }
        return Err(e);
    }
    for (name, _) in files {
        let path = dir.join(name);
        std::fs::rename(tmp_of(name), &path).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// Writes `bytes` to `path` through a file beside it named for this
/// process, so a reader sees the old file or the new one.
fn write_atomic(path: &str, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let tmp = format!("{path}.{}.tmp", std::process::id());
    let mut f = std::fs::File::create(&tmp).map_err(|e| format!("{tmp}: {e}"))?;
    f.write_all(bytes).and_then(|()| f.sync_all()).map_err(|e| format!("{tmp}: {e}"))?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| format!("{path}: {e}"))
}

/// One item of `encode`'s list: an entry with `announcedMs` beside its
/// fields, or the vectors' form, `{ "entry": {...}, "announcedMs": n }`.
fn item(n: usize, it: &serde_json::Value) -> Result<ListItem, String> {
    let entry = it.get("entry").unwrap_or(it);
    let entry = entry_from_json(entry).map_err(|e| format!("item {n}: {e}"))?;
    let announced_ms = match it.get("announcedMs") {
        None => return Err(format!("item {n}: announcedMs missing")),
        Some(v) => v.as_u64().ok_or(format!("item {n}: announcedMs is not a whole number"))?,
    };
    Ok(ListItem { entry, announced_ms })
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let Some(cmd) = args.first() else {
        return Err(
            "usage: chain-schedule check|encode|decode|genesis-check|genesis-record|genesis-close|genesis-schedule|genesis-roster|genesis-release ... (see the source's first lines)"
                .into(),
        );
    };
    match cmd.as_str() {
        "check" => check(args),
        "genesis-check" => genesis(args, GenesisCmd::Check),
        "genesis-record" => genesis(args, GenesisCmd::Record),
        "genesis-close" => genesis(args, GenesisCmd::Close),
        "genesis-schedule" => genesis_write(args, false),
        "genesis-roster" => genesis_write(args, true),
        "genesis-release" => genesis_release(args),
        "encode" => {
            if args.get(1).map(String::as_str) != Some("--items") || args.len() != 3 {
                return Err("encode takes --items FILE".into());
            }
            let v: serde_json::Value =
                serde_json::from_slice(&read(&args[2])?).map_err(|e| format!("{}: {e}", args[2]))?;
            let list = v.as_array().ok_or("--items: not a JSON list")?;
            let items = list.iter().enumerate().map(|(n, it)| item(n, it)).collect::<Result<Vec<_>, _>>()?;
            let bytes = encode_list_schedule(&items).map_err(|e| format!("does not encode: {e:?}"))?;
            println!("{}", hex(&bytes));
            Ok(ExitCode::SUCCESS)
        }
        "decode" => {
            if args.len() != 3 {
                return Err("decode takes --list FILE or --schedule FILE".into());
            }
            let contents = read(&args[2])?;
            let out = match args[1].as_str() {
                "--list" => {
                    let bytes = read_list(&contents)?;
                    items_to_json(&decode_list_schedule(&bytes).map_err(|e| format!("not a ListSchedule v1: {e:?}"))?)
                }
                "--schedule" => {
                    serde_json::Value::Array(read_schedule_file(&contents)?.iter().map(entry_to_json).collect())
                }
                other => return Err(format!("decode: unknown argument {other}")),
            };
            println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown command {other}")),
    }
}
