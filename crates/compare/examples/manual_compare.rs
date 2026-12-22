//! The documented manual run of the comparison (crate `compare`).
//!
//! ```text
//! manual-compare check <consolidated.csv> <wallet.csv> --cycle N [--memes M]
//!     Open both uploads through the blind gate for cycle N (their own date
//!     must name N), print their date, block, row counts, SHA-256 and
//!     Keccak-256, and run L1 on every row. M is the number of eligible
//!     Memes for the boost check (default: the highest Meme id listed).
//!
//! manual-compare fetch <consolidated-id> <wallet-id> <out-dir> --cycle N
//!         [--sha256 HEX]...
//!     (feature `http`) Fetch both uploads by Arweave id from the default
//!     gateways with the generic User-Agent and random delays, verify each
//!     against its transaction (the uploader's signature, `data_root`) and
//!     any reported SHA-256, open them for cycle N, save them and run
//!     `check`.
//!
//! manual-compare independent --input FILE --consolidated FILE
//!         --wallet FILE [--api-totals FILE] [--show N] [--anonymize]
//!     Compare the uploads with TDH v1.4 computed from independent inputs:
//!     FILE is a cycle's input written by the `eth` crate (P53 M2): every
//!     log of the contracts of A_N through B_N, B_N and its timestamp as
//!     the eth crate's cutoff rule found them (P26 §4.2), and the claim
//!     `totalMax` values proven at B_N. The logs are decoded and the
//!     clusters, eligibility and TDH computed by `tdh-core` here; nothing
//!     comes from 6529.io except the uploads under test.
//!
//!     The input is a JSON object written one member per line, then one
//!     log per line: `"day"`, `"mode"` (the eth crate's history mode),
//!     `"tool"`, `"cutoff"` (`number`, `hash`, `timestamp` and
//!     `next_timestamp` of B_N and B_N + 1), `"claim_total_max"` (Meme id
//!     to `totalMax`, as the eth crate's `floors::claim_total_max`), and
//!     `"logs"`, each an `eth_getLogs` object with `blockTimestamp`. The run
//!     checks the cutoff against P26 §4.2 (`ts(B_N) < t_N <= ts(B_N + 1)`)
//!     before using it. The eth crate (P53 M2) is not in this workspace, so
//!     the writer is a small program on it: its `dev_cycle` example, with
//!     `Store::logs` and the cutoff and floors it proves written out.
//!
//! manual-compare replay --cache DIR --snapshot FILE --consolidated FILE
//!         --wallet FILE --rows-through BLOCK --block B --timestamp T
//!         [--logs FILE] [--claims FILE] [--api-totals FILE] [--show N]
//!     The earlier replay, kept for diagnosis only: its transfers are
//!     6529.io's own indexed rows and its clusters the uploads' own, so it
//!     cannot see clustering (T6), ingestion (T3) or cutoff (T2)
//!     differences. Use `independent` for evidence.
//! ```
//!
//! # The gate
//!
//! A manual run has no signer state, so it runs in observer mode, which
//! every subcommand turns on explicitly (`ObserverConfig { enabled: true }`)
//! and prints. The files are opened only through
//! [`FetchedFile::open`](compare::fetch::FetchedFile::open) with the token
//! of the cycle the operator names; a file whose own date names another
//! cycle is refused.
//!
//! # Anonymized output
//!
//! `--anonymize` prints identities and wallets as `identity-1`,
//! `wallet-1`, ... in the order they are printed, never their addresses.

use compare::api::ApiTotals;
use compare::blind::{BlindToken, KeyCycleState, KeyId, ObserverConfig, SignerStateView};
use compare::engine::{compare, CompareOptions, LiveInput, OurSnapshot};
use compare::fetch::{FetchedFile, OpenedFile};
use compare::hash::hex;
use compare::l1::{self, L1Summary};
use compare::notes::NoteSet;
use compare::record::Level;
use compare::upload::{RowKey, Upload, UploadKind};
use compare::{Class, CompareResult};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;
use tdh_core::bignum::U256;
use tdh_core::consolidation::{DelegationEvent, EventKind};
use tdh_core::decode::{check_raw_or_decoded, decode_logs, decode_transfer_log, DecodedLogs, Log};
use tdh_core::json::{self, Value};
use tdh_core::registry::{Registry, ALL_COLLECTIONS};
use tdh_core::snapshot::{compute, CycleInput};
use tdh_core::types::{parse_hex, parse_quantity, parse_word, Address, Collection, Transfer};

/// A node without keys.
struct NoKeys;

impl SignerStateView for NoKeys {
    fn node_keys(&self) -> Result<Vec<KeyId>, String> {
        Ok(vec![])
    }

    fn key_state(&self, _key: &KeyId, _cycle_day: u32) -> Result<KeyCycleState, String> {
        Ok(KeyCycleState::Open)
    }
}

/// Observer mode, turned on for the manual run.
fn observer(cycle: u32) -> Result<BlindToken<'static>, String> {
    eprintln!("observer mode (manual run, no signer state): reading live data of cycle {}", cycle);
    BlindToken::issue_observer(&NoKeys, &ObserverConfig { enabled: true }, cycle).map_err(|e| e.to_string())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("check") => check(&args[1..]),
        Some("fetch") => fetch(&args[1..]),
        Some("independent") => independent(&args[1..]),
        Some("replay") => replay(&args[1..]),
        _ => Err("usage: manual-compare check|fetch|independent|replay ... (see the source header)".into()),
    };
    if let Err(e) = r {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }
}

fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {}", path, e))
}

fn cycle_arg(args: &[String]) -> Result<u32, String> {
    flag(args, "--cycle")
        .ok_or("--cycle N is required: the gate opens one named cycle")?
        .parse()
        .map_err(|_| "--cycle is not a number".into())
}

/// Open a local upload through the gate.
fn load(token: &BlindToken<'_>, path: &str, kind: UploadKind) -> Result<OpenedFile, String> {
    let bytes = read(path)?;
    let t = Instant::now();
    let f = FetchedFile::from_bytes(token, bytes, None, "local file").map_err(|e| e.to_string())?;
    let opened = f.open_as(token, kind).map_err(|e| format!("{}: {}", path, e))?;
    let (u, d) = (opened.upload(), opened.source().digest());
    println!(
        "{} upload {}: date {} (cycle {}), block {}, {} rows, {} bytes, parsed in {} ms",
        kind.name(),
        path,
        u.date(),
        u.cycle_day(),
        u.block(),
        u.rows().len(),
        d.bytes,
        t.elapsed().as_millis()
    );
    println!("  sha256    {}", hex(&d.sha256));
    println!("  keccak256 {}", hex(&d.keccak256));
    Ok(opened)
}

fn print_l1(label: &str, s: &L1Summary, names: &Names) {
    println!(
        "L1 {}: {} rows, {} tokens: {} consistent, {} input only, {} our arithmetic, {} outside rule",
        label, s.rows, s.tokens, s.consistent, s.input_only, s.our_arithmetic, s.outside_rule
    );
    for (k, e) in s.examples.iter().take(10) {
        println!("  {} {}", names.label(k), e);
    }
}

fn max_meme_id(u: &Upload) -> u64 {
    u.rows().iter().flat_map(|r| r.tokens[0].iter()).filter_map(|t| t.id.to_u128()).max().unwrap_or(0) as u64
}

/// Keys as printed: themselves, or anonymous labels.
struct Names {
    anonymize: bool,
    seen: RefCell<BTreeMap<String, String>>,
}

impl Names {
    fn new(anonymize: bool) -> Names {
        Names { anonymize, seen: RefCell::new(BTreeMap::new()) }
    }

    fn label(&self, key: &str) -> String {
        if !self.anonymize {
            return key.to_string();
        }
        let mut seen = self.seen.borrow_mut();
        // A multi-wallet identity, or an address (a wallet and its own
        // one-wallet identity share the label).
        let kind = if key.contains('-') { "identity" } else { "holder" };
        let n = seen.values().filter(|v| v.starts_with(kind)).count() + 1;
        seen.entry(key.to_string()).or_insert_with(|| format!("{}-{}", kind, n)).clone()
    }

    /// A field line with addresses replaced (the wallets field).
    fn text(&self, s: &str) -> String {
        if !self.anonymize {
            return s.to_string();
        }
        let mut out = String::new();
        let mut rest = s;
        while let Some(i) = rest.find("0x") {
            let cand = &rest[i..];
            if cand.len() >= 42 && cand.as_bytes()[2..42].iter().all(|c| c.is_ascii_hexdigit()) {
                out.push_str(&rest[..i]);
                out.push_str(&self.label(&cand[..42]));
                rest = &cand[42..];
            } else {
                out.push_str(&rest[..i + 2]);
                rest = &cand[2..];
            }
        }
        out.push_str(rest);
        out
    }
}

fn check(args: &[String]) -> Result<(), String> {
    if args.len() < 2 {
        return Err("check <consolidated.csv> <wallet.csv> --cycle N [--memes M]".into());
    }
    let token = observer(cycle_arg(args)?)?;
    let c = load(&token, &args[0], UploadKind::Consolidated)?;
    let w = load(&token, &args[1], UploadKind::Wallet)?;
    let (c, w) = (c.upload(), w.upload());
    if c.block() != w.block() {
        return Err("the two uploads have different blocks".into());
    }
    let n = match flag(args, "--memes") {
        Some(n) => n.parse().map_err(|_| "--memes is not a number")?,
        None => max_meme_id(c),
    };
    let reg = Registry::v1_0();
    let elig = l1::eligibility_for_meme_count(n, &reg);
    let wallet_rows = w.by_key();
    let t = Instant::now();
    let li = l1::check_upload(c.rows(), Level::Identity, Some(&wallet_rows), Some(&elig), &reg, None);
    let lw = l1::check_upload(w.rows(), Level::Wallet, None, Some(&elig), &reg, None);
    println!("L1 with {} eligible Memes, in {} ms", n, t.elapsed().as_millis());
    let names = Names::new(args.iter().any(|a| a == "--anonymize"));
    print_l1("identities", &li, &names);
    print_l1("wallets", &lw, &names);
    let sinks: Vec<String> = reg.sinks.iter().map(|a| a.to_string()).collect();
    let total: u64 = c.rows().iter().map(|r| r.boosted_tdh).sum();
    let no_sinks: u64 = c.rows().iter().filter(|r| !sinks.contains(&r.key.text())).map(|r| r.boosted_tdh).sum();
    let base: u64 = c.rows().iter().map(|r| r.tdh).sum();
    let raw: u64 = c.rows().iter().map(|r| r.tdh_raw).sum();
    println!("live totals: final {} (without sinks {}), base {}, raw {}", total, no_sinks, base, raw);
    let multi: usize =
        c.rows().iter().filter(|r| matches!(&r.key, RowKey::Identity { wallets, .. } if wallets.len() > 1)).count();
    println!("identities with more than one wallet: {}", multi);
    Ok(())
}

#[cfg(feature = "http")]
fn fetch(args: &[String]) -> Result<(), String> {
    use compare::fetch::{ArweaveId, ArweaveSource, Gateways, Politeness, ProcessRandom, ThreadPause};
    use compare::hash::{parse_digest, ReportedHash};
    if args.len() < 3 {
        return Err("fetch <consolidated-id> <wallet-id> <out-dir> --cycle N [--sha256 HEX]...".into());
    }
    let reported: Vec<ReportedHash> = args
        .windows(2)
        .filter(|w| w[0] == "--sha256")
        .map(|w| parse_digest(&w[1]).map(ReportedHash::Sha256))
        .collect::<Result<_, _>>()?;
    let fetcher = compare::http::UreqFetcher::new(std::time::Duration::from_secs(600));
    let mut polite = Politeness::generic();
    polite.min_delay = std::time::Duration::from_millis(500);
    polite.max_delay = std::time::Duration::from_millis(3000);
    let mut src = ArweaveSource::new(
        &fetcher,
        Gateways::default_list(),
        compare::ArweaveAddress::known_uploader(),
        polite,
        Box::new(ThreadPause),
        Box::new(ProcessRandom::new()),
    );
    let token = observer(cycle_arg(args)?)?;
    let mut paths = Vec::new();
    for (i, kind) in [UploadKind::Consolidated, UploadKind::Wallet].into_iter().enumerate() {
        let id = ArweaveId::parse(&args[i]).map_err(|e| e.to_string())?;
        let t = Instant::now();
        let f = src.fetch(&token, &id, &reported).map_err(|e| e.to_string())?;
        println!(
            "fetched {} {} from {} in {} ms (verified against its transaction: {}; {} of {} reported hashes matched; {} conflicting)",
            kind.name(),
            id,
            f.source().served_by(),
            t.elapsed().as_millis(),
            f.source().arweave_verified(),
            f.source().peer_reports_matched(),
            f.source().peer_reports(),
            f.source().peer_conflicts().len()
        );
        let opened = f.open_as(&token, kind).map_err(|e| e.to_string())?;
        let path = Path::new(&args[2]).join(format!("{}.csv", id));
        std::fs::write(&path, opened.raw_for_storage(&token).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        paths.push(path.to_string_lossy().to_string());
    }
    let mut rest = paths;
    rest.extend(args[3..].iter().filter(|a| *a != "--sha256").cloned());
    check(&rest)
}

#[cfg(not(feature = "http"))]
fn fetch(_args: &[String]) -> Result<(), String> {
    Err("fetch needs the `http` feature: cargo run -p compare --features http --example manual-compare -- fetch ..."
        .into())
}

fn print_result(r: &CompareResult, show: usize, names: &Names) {
    println!("status {:?}, cycle {}", r.status, r.cycle_day);
    if let Some(c) = r.cutoff {
        println!("cutoff: ours {}, live {}", c.ours, c.live);
    }
    for (name, s) in [("identities", &r.identity), ("wallets", &r.wallet)] {
        println!(
            "{}: ours {}, live {}, compared {}, matched {}, differing {}, only ours {}, only live {}; by class A {} B {} C {} D {}",
            name, s.ours_records, s.live_records, s.compared, s.matched, s.differing, s.only_ours, s.only_live,
            s.by_class[0], s.by_class[1], s.by_class[2], s.by_class[3]
        );
    }
    for f in r.fields.iter().filter(|f| f.differing > 0) {
        println!("  field {:?} {}: {} of {} differ", f.level, f.field, f.differing, f.compared);
    }
    println!("causes: {}", r.causes.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(", "));
    println!("causesHash 0x{}", hex(&r.causes_hash));
    println!("diffRoot 0x{} over {} leaves", hex(&r.diff_root), r.diff_count);
    if let Some(t) = &r.totals {
        println!(
            "totals ours: final {} (without sinks {}), base {}, raw {}, {} identities, {} wallets",
            t.ours.final_tdh, t.ours.final_excluding_sinks, t.ours.base, t.ours.raw, t.ours.identities, t.ours.wallets
        );
        println!(
            "totals live: final {} (without sinks {}), base {}, raw {}, {} identities, {} wallets",
            t.live.final_tdh, t.live.final_excluding_sinks, t.live.base, t.live.raw, t.live.identities, t.live.wallets
        );
        if let Some(a) = &t.api {
            println!(
                "totals API: final {}, base {}, raw {}, {} identities, {} wallets (block {})",
                a.total_boosted_tdh(),
                a.total_tdh(),
                a.total_tdh_raw(),
                a.total_consolidated_wallets(),
                a.total_wallets(),
                a.block()
            );
        }
    }
    if let Some((g, i)) = r.t1_groups {
        println!("T1 signature: {} same-block groups in {} identities", g, i);
    }
    if let Some(s) = &r.l1_identities {
        print_l1("identities", s, names);
    }
    if let Some(s) = &r.l1_wallets {
        print_l1("wallets", s, names);
    }
    for a in &r.alerts {
        println!("alert {:?}: {}", a.level, a.reason);
    }
    for w in &r.warnings {
        println!("warning: {}", w);
    }
    let mut diffs: Vec<_> = r.diffs.iter().collect();
    diffs.sort_by_key(|d| {
        std::cmp::Reverse((
            d.classification.class == Class::D,
            d.ours_final.unwrap_or(0).abs_diff(d.live_final.unwrap_or(0)),
        ))
    });
    for d in diffs.iter().take(show) {
        println!(
            "diff {:?} {}: ours {:?}, live {:?}: class {:?} by {:?} ({})",
            d.level,
            names.label(&d.key),
            d.ours_final,
            d.live_final,
            d.classification.class,
            d.classification.step,
            d.classification.causes.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(", ")
        );
        for f in d.fields.iter().take(8) {
            println!("    {}", names.text(&f.to_string()));
        }
        for h in &d.classification.hints {
            println!("    hint {:?}: {}", h.group, h.detail);
        }
        for p in d.l1.iter().take(3) {
            println!("    L1: {}", p);
        }
    }
}

// ----------------------------------------------------------- independent

/// A dump line of `"key":value` members, as the members.
fn header_values(line: &str) -> Result<Vec<(String, Value)>, String> {
    let v = json::parse(&format!("{{{}}}", line.trim_end().trim_end_matches(',')))?;
    Ok(v.as_object().ok_or("not members")?.to_vec())
}

fn log_of(v: &Value) -> Result<(Log, u64), String> {
    let s = |k: &str| v.get(k).and_then(Value::as_str).ok_or(format!("log field {}", k));
    let log = Log {
        address: Address::parse(s("address")?)?,
        topics: v
            .get("topics")
            .and_then(Value::as_array)
            .ok_or("topics")?
            .iter()
            .map(|t| parse_word(t.as_str().ok_or("topic")?))
            .collect::<Result<_, _>>()?,
        data: parse_hex(s("data")?)?,
        block: parse_quantity(s("blockNumber")?)?,
        tx_index: parse_quantity(s("transactionIndex")?)?,
        log_index: parse_quantity(s("logIndex")?)?,
        tx_hash: parse_word(s("transactionHash")?)?,
        // P26 §3.1: a log marked removed is not an input. `removed`, when
        // present, is a JSON boolean; any other value is malformed.
        removed: match v.get("removed") {
            None => false,
            Some(r) => r.as_bool().ok_or("log field removed is not a boolean (P26 §3.1)")?,
        },
    };
    Ok((log, parse_quantity(s("blockTimestamp")?)?))
}

fn independent(args: &[String]) -> Result<(), String> {
    let need = |n: &str| flag(args, n).ok_or(format!("{} is required", n));
    let reg = Registry::v1_0();
    let names = Names::new(args.iter().any(|a| a == "--anonymize"));
    let t0 = Instant::now();
    let text = String::from_utf8(read(need("--input")?)?).map_err(|e| e.to_string())?;
    let mut header: BTreeMap<String, Value> = BTreeMap::new();
    let (mut logs, mut stamps) = (Vec::new(), BTreeMap::new());
    for line in text.lines() {
        if line.starts_with("{\"address\"") {
            let v = json::parse(line.trim_end().trim_end_matches(','))?;
            let (log, ts) = log_of(&v)?;
            if *stamps.entry(log.block).or_insert(ts) != ts {
                return Err(format!("two header timestamps for block {}", log.block));
            }
            logs.push(log);
        } else if line.starts_with('"') && !line.trim_end().ends_with('[') {
            header.extend(header_values(line)?);
        }
    }
    let get = |k: &str| header.get(k).ok_or(format!("input has no {}", k));
    let day = get("day")?.as_u64().ok_or("day")? as u32;
    let cutoff = get("cutoff")?;
    let num = |v: &Value, k: &str| v.get(k).and_then(Value::as_u64).ok_or(format!("cutoff {}", k));
    let (b_n, ts, next_ts) = (num(cutoff, "number")?, num(cutoff, "timestamp")?, num(cutoff, "next_timestamp")?);
    // P26 §4.2: B_N is the last block stamped before t_N.
    let t_n = day as u64 * 86_400;
    let rule = ts < t_n && t_n <= next_ts;
    println!(
        "input: {} ({}), cycle {}, B_N {} stamped {}, B_N + 1 stamped {}: {} P26 §4.2 (t_N {})",
        get("tool")?.as_str().unwrap_or("?"),
        get("mode")?.as_str().unwrap_or("?"),
        day,
        b_n,
        ts,
        next_ts,
        if rule { "meets" } else { "FAILS" },
        t_n
    );
    if !rule {
        return Err("the input's cutoff does not meet P26 §4.2".into());
    }
    // P26 §3.1, §3.2, §4.2 and §6.1 on the raw logs, as tdh-core decodes
    // them: positions and order, ignored logs included, and the header set
    // with B_N stamped T.
    let decoded = decode_logs(&logs, &stamps, b_n, ts, &reg)?;
    let mut claim_total_max = BTreeMap::new();
    for (id, v) in get("claim_total_max")?.as_object().ok_or("claim_total_max")? {
        claim_total_max.insert(U256::from_dec_str(id).ok_or("claim id")?, v.as_u128().ok_or("totalMax")?);
    }
    println!(
        "{} logs ({} neither transfers nor delegation events), {} transfers, {} delegation events, {} claim totalMax values; read in {} ms",
        logs.len(),
        decoded.ignored.len(),
        decoded.transfers.len(),
        decoded.events.len(),
        claim_total_max.len(),
        t0.elapsed().as_millis()
    );
    let input = CycleInput {
        cutoff_block: b_n,
        cutoff_timestamp: ts,
        transfers: decoded.transfers,
        delegation_events: decoded.events,
        claim_total_max,
        ignored_logs: decoded.ignored,
        consolidation: Default::default(),
    };
    let t1 = Instant::now();
    let out = compute(&input, &reg)?;
    let multi = out.clusters.clusters.iter().filter(|c| c.len() > 1).count();
    println!(
        "TDH v1.4 (tdh-core): {} identities ({} of several wallets), {} wallets, H {}, {} eligible Memes, total {} (without sinks {}), in {} ms",
        out.identities.len(),
        multi,
        out.wallets.len(),
        out.eligibility.h,
        out.eligibility.eligible_memes.len(),
        out.totals.final_tdh,
        out.totals.final_excluding_sinks,
        t1.elapsed().as_millis()
    );
    let token = observer(day)?;
    let c = load(&token, need("--consolidated")?, UploadKind::Consolidated)?;
    let w = load(&token, need("--wallet")?, UploadKind::Wallet)?;
    let mut live = LiveInput::admit(&token, c, w).map_err(|e| e.to_string())?;
    if let Some(p) = flag(args, "--api-totals") {
        if let Some(t) = compare::api::open_saved_totals(&token, &read(p)?).map_err(|e| e.to_string())? {
            live = live.with_api_totals(&token, t, None).map_err(|e| e.to_string())?;
        }
    }
    let ours = OurSnapshot {
        cycle_day: day,
        cutoff_block: b_n,
        cutoff_timestamp: ts,
        output: &out,
        transfers: Some(&input.transfers),
    };
    let t2 = Instant::now();
    let r = compare(&ours, None, &live, &NoteSet::empty(day), &reg, &CompareOptions::default())
        .map_err(|e| e.to_string())?;
    println!("compared in {} ms", t2.elapsed().as_millis());
    let show = flag(args, "--show").and_then(|s| s.parse().ok()).unwrap_or(20);
    print_result(&r, show, &names);
    print_t1_evidence(&r, &out, &input.transfers, &names);
    Ok(())
}

/// For each record T1 explained: the same-block groups of its differing
/// tokens, as the order of movements in and out of the holder's wallets
/// (no block, transaction or counterparty is printed).
fn print_t1_evidence(r: &CompareResult, out: &tdh_core::snapshot::CycleOutput, transfers: &[Transfer], names: &Names) {
    use compare::class::Step;
    for d in r.diffs.iter().filter(|d| matches!(d.classification.step, Step::T1Order { .. })) {
        let wallets: Vec<Address> = match d.level {
            Level::Identity => out.identities.get(&d.key).map(|x| x.wallets.clone()).unwrap_or_default(),
            Level::Wallet => Address::parse(&d.key).map(|a| vec![a]).unwrap_or_default(),
        };
        let tokens: std::collections::BTreeSet<_> = d.fields.iter().filter_map(|f| f.token).collect();
        for k in tokens {
            let mine: Vec<&Transfer> = transfers
                .iter()
                .filter(|t| t.token_key() == k && t.amount > 0 && t.from != t.to)
                .filter(|t| wallets.contains(&t.from) || wallets.contains(&t.to))
                .collect();
            let mut per_block: BTreeMap<u64, Vec<&Transfer>> = BTreeMap::new();
            for t in &mine {
                per_block.entry(t.block).or_default().push(t);
            }
            for group in per_block.values().filter(|g| g.len() >= 2) {
                let txs: std::collections::BTreeSet<_> = group.iter().map(|t| t.tx_hash).collect();
                let moves: Vec<&str> = group
                    .iter()
                    .map(|t| match (wallets.contains(&t.from), wallets.contains(&t.to)) {
                        (true, true) => "inside",
                        (true, false) => "out",
                        _ => "in",
                    })
                    .collect();
                println!(
                    "T1 evidence {:?} {} {}: one block, {} transaction(s), movements in log order: {}",
                    d.level,
                    names.label(&d.key),
                    tdh_core::types::token_label(&k),
                    txs.len(),
                    moves.join(", ")
                );
            }
        }
    }
}

// ---------------------------------------------------------------- replay

fn json_file(path: &str) -> Result<Value, String> {
    let text = String::from_utf8(read(path)?).map_err(|e| e.to_string())?;
    json::parse(&text).map_err(|e| format!("{}: {}", path, e))
}

/// `YYYY-MM-DDTHH:MM:SS...` as Unix seconds.
fn iso_to_unix(s: &str) -> Result<u64, String> {
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return Err(format!("{:?} is not an ISO time", s));
    }
    let day = tdh_core::cycle::day_number(&format!("{}{}{}", &s[0..4], &s[5..7], &s[8..10]))?;
    let num = |r: std::ops::Range<usize>| s[r].parse::<u64>().map_err(|_| format!("{:?} is not an ISO time", s));
    Ok(day as u64 * 86_400 + num(11..13)? * 3600 + num(14..16)? * 60 + num(17..19)?)
}

struct Row {
    block: u64,
    ts: u64,
    tx: [u8; 32],
    collection: Collection,
    token: U256,
    from: Address,
    to: Address,
    count: u128,
}

fn load_rows(dir: &Path, reg: &Registry, through: u64) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    let mut names: Vec<_> = std::fs::read_dir(dir).map_err(|e| e.to_string())?.filter_map(|e| e.ok()).collect();
    names.sort_by_key(|e| e.file_name());
    for e in names {
        let v = json_file(&e.path().to_string_lossy())?;
        for r in v.get("rows").and_then(Value::as_array).ok_or("no rows")? {
            let s = |k: &str| r.get(k).and_then(Value::as_str).ok_or(format!("row field {}", k));
            let n = |k: &str| r.get(k).and_then(Value::as_u64).ok_or(format!("row field {}", k));
            let block = n("block")?;
            if block > through {
                continue;
            }
            let contract = Address::parse(s("contract")?)?;
            let collection = reg.collection_at(&contract).ok_or("row of another contract")?;
            rows.push(Row {
                block,
                ts: iso_to_unix(s("transaction_date")?)?,
                tx: parse_word(&s("transaction")?.to_ascii_lowercase())?,
                collection,
                token: U256::from_u128(n("token_id")? as u128),
                from: Address::parse(s("from_address")?)?,
                to: Address::parse(s("to_address")?)?,
                count: n("token_count")? as u128,
            });
        }
    }
    // As the reference's load_api_rows: (block, tx, from, to, contract, token).
    rows.sort_by(|a, b| {
        (a.block, a.tx, a.from, a.to, a.collection, a.token).cmp(&(b.block, b.tx, b.from, b.to, b.collection, b.token))
    });
    Ok(rows)
}

/// The reference's `to_v1_transfers` with no preference: within a block,
/// rows in order, deferring a row whose sender does not yet hold the amount.
///
/// Indexed rows carry no transaction or log index, so each gets a stand-in
/// position that P26 §3.1 accepts. As in the reference, each run of rows
/// with one transaction hash gets its own `txIndex`, so §7.1 nets within a
/// transaction and never across transactions of one block (and §3.2's one
/// timestamp and `txHash` per transaction holds). Each row is its own log,
/// at the next `logIndex` of its block: transfers at one position must
/// share contract, sender and recipient (the reference, vectors
/// 85-87), which rows of one block need not, and `txIndex` then never
/// decreases as `logIndex` increases.
fn stand_in_order(rows: Vec<Row>, reg: &Registry) -> Vec<Transfer> {
    let mut out: Vec<Transfer> = Vec::with_capacity(rows.len());
    let mut bal: BTreeMap<(Collection, U256, Address), i128> = BTreeMap::new();
    let mut i = 0;
    let mut rows: Vec<Option<Row>> = rows.into_iter().map(Some).collect();
    while i < rows.len() {
        let block = rows[i].as_ref().expect("present").block;
        let mut j = i;
        while j < rows.len() && rows[j].as_ref().expect("present").block == block {
            j += 1;
        }
        let mut pending: Vec<Row> = rows[i..j].iter_mut().map(|r| r.take().expect("present")).collect();
        while !pending.is_empty() {
            let feasible = pending.iter().position(|r| {
                reg.is_sink(&r.from)
                    || r.from == r.to
                    || bal.get(&(r.collection, r.token, r.from)).copied().unwrap_or(0) >= r.count as i128
            });
            let r = pending.remove(feasible.unwrap_or(0));
            if !reg.is_sink(&r.from) {
                *bal.entry((r.collection, r.token, r.from)).or_insert(0) -= r.count as i128;
            }
            *bal.entry((r.collection, r.token, r.to)).or_insert(0) += r.count as i128;
            // The previous row's position, if it is of this block.
            let (tx_index, log_index) = match out.last().filter(|p| p.block == r.block) {
                Some(p) => (p.tx_index + u64::from(p.tx_hash != r.tx), p.log_index + 1),
                None => (0, 0),
            };
            out.push(Transfer {
                block: r.block,
                tx_index,
                log_index,
                batch_pos: 0,
                timestamp: r.ts,
                tx_hash: r.tx,
                collection: r.collection,
                token: r.token,
                from: r.from,
                to: r.to,
                amount: r.count,
            });
        }
        i = j;
    }
    out
}

/// The transfers of the raw logs of blocks `after + 1 ..= through`. A log
/// that yields none, or a delegation log (this run uses the uploads'
/// clusters), keeps its position in `ignored`, so [`check_raw_or_decoded`]
/// sees every raw log given.
fn load_logs(path: &str, reg: &Registry, after: u64, through: u64) -> Result<DecodedLogs, String> {
    let v = json_file(path)?;
    let mut out = DecodedLogs::default();
    for l in v.as_array().ok_or("logs file is not a JSON array")? {
        // every field at its type, a removed log's too (P26 §3.1)
        let (log, ts) = log_of(l)?;
        if log.removed || log.block <= after || log.block > through {
            continue;
        }
        let transfers = match reg.collection_at(&log.address) {
            Some(_) => decode_transfer_log(&log, ts, reg)?,
            None => Vec::new(),
        };
        if transfers.is_empty() {
            out.ignored.insert((log.block, log.log_index), log.tx_index);
        }
        out.transfers.extend(transfers);
    }
    Ok(out)
}

/// Delegation events that give exactly the uploads' clusters: every pair of
/// each multi-wallet identity registered both ways (P26 §6.2 confirms it),
/// each stamped `t`, the cutoff's timestamp, so that a four-wallet identity
/// passes §6.3's gate whenever `t` is at or after the gate's activation
/// (D136); §4.2 allows no event stamped after `t`.
fn cluster_events(c: &Upload, reg: &Registry, t: u64) -> Vec<DelegationEvent> {
    let mut ev = Vec::new();
    let mut pos = 0u64;
    for r in c.rows() {
        if let RowKey::Identity { wallets, .. } = &r.key {
            for (i, a) in wallets.iter().enumerate() {
                for b in &wallets[i + 1..] {
                    for (w1, w2) in [(*a, *b), (*b, *a)] {
                        pos += 1;
                        ev.push(DelegationEvent {
                            position: (1, 0, pos),
                            kind: EventKind::Register,
                            w1,
                            w2,
                            collection: ALL_COLLECTIONS,
                            use_case: reg.consolidation_use_case,
                            timestamp: Some(t),
                        });
                    }
                }
            }
        }
    }
    ev
}

fn floors(snapshot: &str, reg: &Registry) -> Result<BTreeMap<U256, u128>, String> {
    let v = json_file(snapshot)?;
    let mut out = BTreeMap::new();
    for n in v.get("nfts").and_then(Value::as_array).ok_or("snapshot has no nfts")? {
        let contract = n.get("contract").and_then(Value::as_str).ok_or("nft contract")?;
        if Address::parse(&contract.to_ascii_lowercase())? != reg.memes {
            continue;
        }
        if let (Some(id), Some(f)) =
            (n.get("id").and_then(Value::as_u128), n.get("edition_size_floor").and_then(Value::as_u128))
        {
            if f > 0 {
                out.insert(U256::from_u128(id), f);
            }
        }
    }
    Ok(out)
}

/// `totalMax` at `B` read from the claim contract (P26 §5.2), as a JSON
/// object of Meme id to `{"totalMax": n}`; entries without one (no claim,
/// a reverted call) are skipped. They override the snapshot's floors.
fn claims(path: &str) -> Result<BTreeMap<U256, u128>, String> {
    let v = json_file(path)?;
    let mut out = BTreeMap::new();
    for (id, c) in v.as_object().ok_or("claims file is not a JSON object")? {
        if let Some(tm) = c.get("totalMax").and_then(Value::as_u128) {
            out.insert(U256::from_dec_str(id).ok_or("claims key is not an id")?, tm);
        }
    }
    Ok(out)
}

fn replay(args: &[String]) -> Result<(), String> {
    let need = |n: &str| flag(args, n).ok_or(format!("{} is required", n));
    let num = |n: &str| -> Result<u64, String> { need(n)?.parse().map_err(|_| format!("{} is not a number", n)) };
    eprintln!("replay: diagnosis only (6529.io's indexed rows and clusters); `independent` is the evidence run");
    let reg = Registry::v1_0();
    let block = num("--block")?;
    let timestamp = num("--timestamp")?;
    let token = observer((timestamp / 86_400 + 1) as u32)?;
    let c = load(&token, need("--consolidated")?, UploadKind::Consolidated)?;
    let w = load(&token, need("--wallet")?, UploadKind::Wallet)?;
    let through = num("--rows-through")?;
    let t0 = Instant::now();
    let rows = load_rows(&Path::new(need("--cache")?).join("api").join("tx"), &reg, through.min(block))?;
    println!("{} indexed rows through block {}", rows.len(), through.min(block));
    let mut transfers = stand_in_order(rows, &reg);
    let events = cluster_events(c.upload(), &reg, timestamp);
    if let Some(logs) = flag(args, "--logs") {
        let raw = load_logs(logs, &reg, through, block)?;
        println!("{} transfers decoded from logs of blocks {}..={}", raw.transfers.len(), through + 1, block);
        // P26 §3.1: a log is given raw or decoded, never both. The indexed
        // rows end at `through` and the raw logs start after it, so no row
        // or stand-in event may sit at a raw log's position. tdh-core's
        // compute then checks every position across both: once each, in
        // order, and the transfers at one position one log's (the network
        // draft A), which the stand-in positions keep.
        check_raw_or_decoded(&raw, &transfers, &events, block)?;
        transfers.extend(raw.transfers);
    }
    let mut claim_total_max = floors(need("--snapshot")?, &reg)?;
    if let Some(p) = flag(args, "--claims") {
        let read = claims(p)?;
        println!("{} claim totalMax values from {}", read.len(), p);
        claim_total_max.extend(read);
    }
    let input = CycleInput {
        cutoff_block: block,
        cutoff_timestamp: timestamp,
        transfers,
        delegation_events: events,
        claim_total_max,
        ignored_logs: BTreeMap::new(),
        consolidation: Default::default(),
    };
    let out = compute(&input, &reg)?;
    println!(
        "TDH v1.4: {} identities, {} wallets, H {}, {} eligible Memes, total {} (without sinks {}), in {} ms",
        out.identities.len(),
        out.wallets.len(),
        out.eligibility.h,
        out.eligibility.eligible_memes.len(),
        out.totals.final_tdh,
        out.totals.final_excluding_sinks,
        t0.elapsed().as_millis()
    );
    let mut live = LiveInput::admit(&token, c, w).map_err(|e| e.to_string())?;
    if let Some(p) = flag(args, "--api-totals") {
        let t: Option<ApiTotals> = compare::api::open_saved_totals(&token, &read(p)?).map_err(|e| e.to_string())?;
        if let Some(t) = t {
            live = live.with_api_totals(&token, t, None).map_err(|e| e.to_string())?;
        }
    }
    let ours = OurSnapshot {
        cycle_day: live.cycle_day(),
        cutoff_block: block,
        cutoff_timestamp: timestamp,
        output: &out,
        transfers: Some(&input.transfers),
    };
    let r = compare(&ours, None, &live, &NoteSet::empty(live.cycle_day()), &reg, &CompareOptions::default())
        .map_err(|e| e.to_string())?;
    let show = flag(args, "--show").and_then(|s| s.parse().ok()).unwrap_or(20);
    print_result(&r, show, &Names::new(args.iter().any(|a| a == "--anonymize")));
    Ok(())
}
