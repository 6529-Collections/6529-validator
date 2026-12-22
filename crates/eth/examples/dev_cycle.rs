//! The development mode end to end (P53 M2, VA21): one cycle's TDH from
//! public servers, with the history taken from `eth_getLogs` on trust.
//!
//! 1. The light client runs from a checkpoint to a finalized execution
//!    block (the anchor).
//! 2. B_(N-1) and B_N are located and linked to the anchor: every header
//!    from B_(N-1) up to the anchor is checked, so the cutoff and
//!    stateRoot(B_N) are authenticated.
//! 3. The history of A_N from its first deployment through B_N comes from
//!    `eth_getLogs` (an archive-capable server), unchecked, into a store
//!    that resumes after a restart.
//! 4. The floors of the read set are proven at B_N by block hash against
//!    stateRoot(B_N) (an archive server: B_N is days old).
//! 5. tdh-core computes the cycle; `commit` builds the export and the
//!    cycle root. The input's type is `CanonicalInput<UncheckedHistory>`:
//!    never signable.
//!
//! ```text
//! cargo run --release -p eth --example dev_cycle -- [--day 20737] [--store DIR]
//! ```
//!
//! Set `ETH_CHECKPOINT` to a trusted finalized beacon block root.
//! Servers: `ETH_RPC` and `ETH_BEACON` as in `measure`; `ETH_HISTORY_RPC`
//! (default Tenderly's public gateway; a comma-separated list replaces it)
//! for `eth_getLogs`;
//! `ETH_ARCHIVE_RPC` (default dRPC, then Blast) for the proofs at B_N.
//! Steps 2 and 3 run at once, on different servers. The walk keeps only
//! one wave of headers in memory and the witnesses it finds.

mod common;

use eth::canonical::prepare_unchecked;
use eth::contracts::{address_set, HISTORY_START};
use eth::floors::read_floors_at;
use eth::history::ingest_unchecked;
use eth::{Endpoint, RetryPolicy, RpcClient, ScanConfig, Scanner, SegmentSink, Store};
use ethverify::Schedule;
use std::path::PathBuf;
use std::time::{Duration, Instant};

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn endpoints(var: &str, defaults: &[(&str, &str)], rate: f64) -> Vec<Endpoint> {
    let list: Vec<(String, String)> = match std::env::var(var) {
        Ok(v) => v.split(',').enumerate().map(|(i, u)| (format!("{var}{i}"), u.trim().to_string())).collect(),
        Err(_) => defaults.iter().map(|(n, u)| (n.to_string(), u.to_string())).collect(),
    };
    list.into_iter()
        .map(|(n, u)| Endpoint::new(n, u).with_rate(rate).with_batch(10).with_timeout(Duration::from_secs(120)))
        .collect()
}

/// Ingests the history into `store` up to `to`, resuming after its last commit.
fn ingest(history: &RpcClient, store: &mut Store, to: u64) {
    let from = store.last_commit().map_or(HISTORY_START, |c| c.to() + 1);
    if from > to {
        return;
    }
    let t = Instant::now();
    let mut last_print = Instant::now();
    let report =
        ingest_unchecked(history, store, &Schedule::mainnet(), &address_set(), from, to, 250_000, |block, logs| {
            if last_print.elapsed() > Duration::from_secs(30) {
                eprintln!("  eth_getLogs through block {block}: {logs} logs in the open segment");
                last_print = Instant::now();
            }
        })
        .expect("eth_getLogs history");
    eprintln!(
        "history {from}-{to}: {} logs, {} requests, {} splits, {} headers, {:.0} s",
        report.logs,
        report.requests,
        report.splits,
        report.headers,
        t.elapsed().as_secs_f64()
    );
}

fn main() {
    let day: u64 = arg("--day").map_or(20_737, |d| d.parse().expect("--day N"));
    let dir = PathBuf::from(arg("--store").unwrap_or_else(|| "target/dev-cycle-store".into()));
    let started = Instant::now();
    let transport = common::transport();
    let beacon = common::beacon(transport.clone());
    let rpc = common::rpc(transport.clone());
    let history = RpcClient::new(
        transport.clone(),
        endpoints("ETH_HISTORY_RPC", &[("tenderly", "https://gateway.tenderly.co/public/mainnet")], 4.0),
        RetryPolicy { attempts: 3, ..RetryPolicy::default() },
    )
    .expect("history endpoints");
    let archive = RpcClient::new(
        transport,
        endpoints(
            "ETH_ARCHIVE_RPC",
            &[("drpc", "https://eth.drpc.org"), ("blast", "https://eth-mainnet.public.blastapi.io")],
            5.0,
        ),
        RetryPolicy::default(),
    )
    .expect("archive endpoints");
    let schedule = Schedule::mainnet();

    // 1. The anchor.
    let anchor = common::anchor(&beacon);

    // 2 and 3 at once: B_(N-1) and B_N linked to the anchor on one thread
    // (the execution servers), the history from eth_getLogs on this one
    // (the history servers), up to a B_N candidate from a search.
    let mut cfg = ScanConfig::mainnet();
    cfg.workers = 6;
    let link_start = Instant::now();
    let progress = move |p: eth::Progress| {
        if let eth::Progress::Linked { headers, down_to } = p {
            if headers % 6_000 < 1_200 {
                eprintln!("  linked {headers} headers down to {down_to} ({:.0} s)", link_start.elapsed().as_secs_f64());
            }
        }
    };
    let scanner = Scanner::new(&rpc, cfg).expect("scanner").with_progress(&progress);
    let candidate = eth::cutoff::cutoff_candidate(&rpc, &schedule, &anchor, day).expect("a B_N candidate");
    eprintln!("B_N candidate from the search (unauthenticated): {candidate}");
    let mut store = Store::open(&dir).expect("store");
    let (cutoff, prev, b_n) = std::thread::scope(|s| {
        let link = s.spawn(|| {
            let t = Instant::now();
            let prev_candidate =
                eth::cutoff::cutoff_candidate(&rpc, &schedule, &anchor, day - 1).expect("a B_(N-1) candidate");
            let found = scanner.link_boundaries(&anchor, prev_candidate).expect("headers linked to the anchor");
            let n = found.iter().find(|l| l.boundary().day() == day).expect("day N's boundary under the anchor");
            let p = found.iter().find(|l| l.boundary().day() == day - 1).expect("day N-1's boundary");
            eprintln!(
                "linked {} headers from B_(N-1) = {} to the anchor {} in {:.0} s",
                anchor.number() - prev_candidate + 1,
                p.boundary().number(),
                anchor.number(),
                t.elapsed().as_secs_f64()
            );
            (*n.boundary(), *p.boundary(), n.b_n().clone())
        });
        ingest(&history, &mut store, candidate);
        link.join().expect("the linking thread")
    });
    eprintln!(
        "B_N = {} {} stamped {}; B_N + 1 stamped {}; B_(N-1) = {}",
        cutoff.number(),
        cutoff.hash(),
        cutoff.timestamp(),
        cutoff.next_timestamp(),
        prev.number()
    );
    // The search's candidate was a hint: take any blocks it fell short of.
    ingest(&history, &mut store, cutoff.number());
    let logs = store.logs(HISTORY_START, cutoff.number()).expect("stored logs");
    eprintln!("{} logs of A_N in blocks {HISTORY_START}-{}", logs.len(), cutoff.number());

    // 4. Floors, proven at B_N.
    let prepared = prepare_unchecked(logs, cutoff, Some(prev)).expect("canonical input");
    eprintln!("read set: {} Memes {:?}", prepared.read_set().len(), prepared.read_set());
    let t = Instant::now();
    let floors = read_floors_at(&archive, &b_n, &prepared).expect("floor proofs at B_N");
    for e in floors.entries() {
        eprintln!("  Meme {}: claim {} instance {} totalMax {}", e.meme_id, e.has_claim, e.instance_id, e.total_max);
    }
    for a in floors.accounts() {
        eprintln!("  code of {}: {} (implementation {:?})", a.address, a.code_hash, a.implementation);
    }
    eprintln!("floors and code proven against stateRoot(B_N) in {:.1} s", t.elapsed().as_secs_f64());
    store.put_floors(&floors).expect("floors stored");
    let input = prepared.finish(floors).expect("finish");

    // 5. TDH v1.4 and the roots.
    let t = Instant::now();
    let out = input.compute().expect("TDH v1.4");
    let compute = t.elapsed();
    let reg = input.registry();
    let export = commit::tdh::build_export(&out, reg, commit::tdh::Sinks::Left).expect("export");
    let rule = commit::tdh::rule_id(tdh_core::RULE_VERSION, &reg.registry_hash());
    let header = commit::tdh::CycleHeader::new(
        day as u32,
        rule,
        (cutoff.number(), cutoff.hash().0, cutoff.timestamp()),
        &export,
    )
    .expect("cycle header");
    let root = header.root(&commit::network::v1_network_id());
    let (log_count, ignored) = input.log_counts();
    println!("cycle {day} (t_N {}), mode {:?}", day * 86_400, input.mode());
    println!("B_N {} {} T {}; B_(N-1) {}", cutoff.number(), cutoff.hash(), cutoff.timestamp(), prev.number());
    println!(
        "input: {log_count} logs ({ignored} not transfers or delegation events), {} transfers, {} delegation events",
        input.input().transfers.len(),
        input.input().delegation_events.len()
    );
    println!("wallet records {}, identity records {}", out.wallets.len(), out.identities.len());
    println!("total final {}, without sinks {}", out.totals.final_tdh, out.totals.final_excluding_sinks);
    println!(
        "export: walletCount {}, identityCount {}, totalTDH {}, tokenCount {}",
        header.wallet_count, header.identity_count, header.total_tdh, header.token_count
    );
    println!("walletRoot {}", commit::hex32(&header.wallet_root));
    println!("tokenRoot {}", commit::hex32(&header.token_root));
    println!("cycleRoot {}", commit::hex32(&root));
    if let Some(c) = input.cycle_logs() {
        println!("logsRoot (B_(N-1), B_N] {} over {} logs", c.root, c.count);
    }
    let h = input.history();
    println!("historyRoot {} over {} logs; floorsHash {}", h.root, h.count, input.floors_hash());
    if let Some(p) = input.prev_history() {
        println!("prevHistoryRoot {} over {} logs", p.root, p.count);
    }
    println!("TDH compute {:.2} s; whole run {:.0} s", compute.as_secs_f64(), started.elapsed().as_secs_f64());
    println!("P53 M2 (D131 netting): 11,130 wallets, 10,280 identities, total 2,061,888,816");
}
