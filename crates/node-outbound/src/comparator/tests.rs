//! The comparator over a scripted fetcher: TDH v1.4 results from the
//! conformance vectors, rendered as uploads in 6529.io's exact format by
//! the compare crate's own test helpers.

use super::*;
use compare::blind::{KeyCycleState, KeyId, SignerStateView};
use compare::fetch::{FetchError, Method, Request};
use compare::hash::keccak256;
use node_api::types::ComputedRecords;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

#[path = "../../../compare/tests/common/mod.rs"]
mod common;

use common::{date_of, render, rows, Row, Voted};

/// The vectors' cycle, 2026-10-11.
const DAY: u32 = 20_737;
const GW: &str = "https://gw.example";

fn id(c: char) -> String {
    format!("{}A", c.to_string().repeat(42))
}

/// A fetcher that answers from a table and records every request.
#[derive(Default)]
struct Scripted {
    replies: Mutex<HashMap<String, Result<Vec<u8>, FetchError>>>,
    asked: Mutex<Vec<(String, bool)>>,
    agents: Mutex<Vec<(String, String)>>,
}

impl Scripted {
    fn serve(&self, url: String, body: Vec<u8>) {
        self.replies.lock().unwrap().insert(url, Ok(body));
    }

    fn fail(&self, url: String, e: FetchError) {
        self.replies.lock().unwrap().insert(url, Err(e));
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().iter().map(|(u, _)| u.clone()).collect()
    }

    /// (URL, User-Agent) of every request.
    fn agents(&self) -> Vec<(String, String)> {
        self.agents.lock().unwrap().clone()
    }
}

impl Fetcher for Scripted {
    fn fetch(&self, r: &Request) -> Result<Vec<u8>, FetchError> {
        self.asked.lock().unwrap().push((r.url.clone(), matches!(r.method, Method::Post { .. })));
        self.agents.lock().unwrap().push((r.url.clone(), r.user_agent.clone()));
        assert!(r.user_agent == "test-agent" || r.user_agent == "test-project", "{}", r.user_agent);
        self.replies.lock().unwrap().get(&r.url).cloned().unwrap_or(Err(FetchError::Status(404)))
    }
}

struct NoPause;
impl Pause for NoPause {
    fn pause(&mut self, _d: Duration) {}
}

fn run(fetcher: &Scripted, now_unix: u64) -> Run<'_> {
    Run {
        fetcher,
        uploader: ArweaveAddress::known_uploader(),
        gateways: Gateways::new(&[GW]).unwrap(),
        politeness: Politeness {
            user_agent: "test-agent".into(),
            min_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
        },
        pause: Box::new(NoPause),
        rng: Box::new(ProcessRandom::seeded(7)),
        now_unix,
        api: None,
    }
}

const API: &str = "https://api.example/api";

/// [`run`] for a node that opted in to the API (`compare.api_opt_in`).
fn run_opted_in(fetcher: &Scripted, now_unix: u64) -> Run<'_> {
    Run {
        api: Some(ApiOptIn {
            base: API.into(),
            politeness: Politeness {
                user_agent: "test-project".into(),
                min_delay: Duration::ZERO,
                max_delay: Duration::ZERO,
            },
            pause: Box::new(NoPause),
            rng: Box::new(ProcessRandom::seeded(8)),
            clock: Box::new(At(now_unix)),
        }),
        ..run(fetcher, now_unix)
    }
}

/// The time at each read: `first` for the first, `then` after it.
struct Steps {
    first: u64,
    then: u64,
    reads: std::cell::Cell<u32>,
}

impl compare::fetch::Clock for Steps {
    fn now_unix(&self) -> u64 {
        let n = self.reads.get();
        self.reads.set(n + 1);
        if n == 0 {
            self.first
        } else {
            self.then
        }
    }
}

/// The API serves today's values: a run that reaches midnight between
/// two pages reads nothing more, since after midnight they are the next
/// day's, whose keys haven't signed. Before, the run's start time was
/// used for every page, so a late retry read the new day's values as the
/// old day's.
#[test]
fn an_api_read_after_midnight_is_refused() {
    let c = cycle("23-identity-sums.json", |_| {});
    let (a, b) = (id('C'), id('W'));
    let peers = [reported(&a, &c.consolidated), reported(&b, &c.wallet)];
    let f = Scripted::default();
    f.serve(format!("{GW}/{a}"), c.consolidated.clone());
    f.serve(format!("{GW}/{b}"), c.wallet.clone());
    f.serve(format!("{API}/tdh_global_history?page_size=50&page=1"), totals_page(c.input.header.cutoff_number, 1));
    f.serve(
        format!("{API}/tdh/consolidated_metrics?page_size=500&page=1"),
        br#"{"count":0,"page":1,"next":null,"data":[]}"#.to_vec(),
    );
    let mut r = run_opted_in(&f, T_N + 7200);
    let midnight = T_N + 86_400;
    if let Some(api) = r.api.as_mut() {
        api.clock = Box::new(Steps { first: midnight - 1, then: midnight + 1, reads: std::cell::Cell::new(0) });
    }
    let body = compared(r.compare(&c.input, &Voted, &peers).unwrap()).body;
    let asked: Vec<String> = f.asked().into_iter().filter(|u| u.starts_with(API)).collect();
    assert_eq!(asked, [format!("{API}/tdh_global_history?page_size=50&page=1")], "nothing after midnight");
    assert_eq!(body.status, CompareStatus::Compared, "the records are still compared");
}

/// The vector's result as the node holds it, and its two uploads rendered.
struct Cycle {
    input: ComparisonInput,
    consolidated: Vec<u8>,
    wallet: Vec<u8>,
}

fn cycle(vector: &str, edit: impl FnOnce(&mut Vec<Row>)) -> Cycle {
    let (reg, input) = common::load(vector);
    let out = common::run(&input, &reg);
    let mut ids = rows(&out, UploadKind::Consolidated);
    edit(&mut ids);
    let ws = rows(&out, UploadKind::Wallet);
    let date = date_of(DAY);
    let consolidated = render(&ids, UploadKind::Consolidated, &date, input.cutoff_block).into_bytes();
    let wallet = render(&ws, UploadKind::Wallet, &date, input.cutoff_block).into_bytes();
    let header = node_api::types::CycleHeader {
        cycle_day: DAY,
        boundary: u64::from(DAY) * 86_400,
        tdh_rule_id: [0; 32],
        cutoff_number: input.cutoff_block,
        cutoff_hash: [0; 32],
        cutoff_timestamp: input.cutoff_timestamp,
        wallet_root: [0; 32],
        wallet_count: 0,
        identity_count: 0,
        total_tdh: 0,
        token_root: [0; 32],
        token_count: 0,
    };
    let records =
        ComputedRecords { output: out, transfers: input.transfers.clone(), registry: reg, delegation_events: None };
    Cycle { input: ComparisonInput { day: DAY, header, records: Arc::new(records) }, consolidated, wallet }
}

fn reported(id: &str, body: &[u8]) -> ReportedUpload {
    ReportedUpload { arweave_id: id.to_string(), file_hash: keccak256(body) }
}

/// A gateway index answer listing `(id, block time)` CSV transactions.
fn index(txs: &[(&str, u64)]) -> Vec<u8> {
    let edges: Vec<String> = txs
        .iter()
        .map(|(id, ts)| {
            format!(
                r#"{{"node":{{"id":"{id}","data":{{"size":"10","type":"text/csv"}},"block":{{"height":1,"timestamp":{ts}}}}}}}"#
            )
        })
        .collect();
    format!(r#"{{"data":{{"transactions":{{"edges":[{}]}}}}}}"#, edges.join(",")).into_bytes()
}

fn compared(o: CompareOutcome) -> Compared {
    match o {
        CompareOutcome::Compared(c) => *c,
        other => panic!("not compared: {other:?}"),
    }
}

const T_N: u64 = DAY as u64 * 86_400;

#[test]
fn uploads_peers_reported_are_fetched_checked_against_their_hashes_and_compared() {
    let c = cycle("23-identity-sums.json", |_| {});
    let f = Scripted::default();
    let (a, b) = (id('C'), id('W'));
    f.serve(format!("{GW}/{a}"), c.consolidated.clone());
    f.serve(format!("{GW}/{b}"), c.wallet.clone());
    let peers = [reported(&b, &c.wallet), reported(&a, &c.consolidated), reported(&a, &c.consolidated)];
    let got = compared(run(&f, T_N + 7200).compare(&c.input, &Voted, &peers).unwrap());
    let body = &got.body;
    assert_eq!(body.status, CompareStatus::Compared);
    let out = &c.input.records.output;
    assert_eq!(body.identities.compared as usize, out.identities.len());
    assert_eq!(body.identities.matched, body.identities.compared);
    assert_eq!(body.wallets.matched as usize, out.wallets.len());
    assert_eq!((body.identities.differing, body.wallets.differing, body.diff_count), (0, 0, 0));
    assert_eq!(body.by_class, [0; 4]);
    assert!(body.causes.is_empty());
    assert_eq!(body.diff_root, compare::report::diff_root(&[]));
    assert_eq!((body.ours_with_sinks, body.ours_without_sinks), (body.live_with_sinks, body.live_without_sinks));
    assert!(body.ours_with_sinks > 0);
    // Both files, ascending by Arweave id, with their keccak256.
    assert_eq!(body.live_sources.len(), 2);
    assert!(body.live_sources[0].arweave_id < body.live_sources[1].arweave_id);
    let hashes: Vec<_> = body.live_sources.iter().map(|s| s.file_hash).collect();
    assert!(hashes.contains(&keccak256(&c.consolidated)) && hashes.contains(&keccak256(&c.wallet)));
    // The summary says the same.
    assert_eq!(got.view.status, "COMPARED");
    assert_eq!(got.view.identities_compared, body.identities.compared);
    assert_eq!(got.view.compared_unix, Some(T_N + 7200));
    assert_eq!(got.view.totals, Some((body.ours_with_sinks, body.live_with_sinks)));
    // No index was needed; the transactions were asked for (and missing).
    assert!(!f.asked().iter().any(|u| u.ends_with("/graphql")));
    assert!(f.asked().contains(&format!("{GW}/tx/{a}")));
}

#[test]
fn a_difference_is_classified_and_committed() {
    let c = cycle("23-identity-sums.json", |ids| ids[0].boosted_tdh += 1);
    let f = Scripted::default();
    let (a, b) = (id('C'), id('W'));
    f.serve(format!("{GW}/{a}"), c.consolidated.clone());
    f.serve(format!("{GW}/{b}"), c.wallet.clone());
    let peers = [reported(&a, &c.consolidated), reported(&b, &c.wallet)];
    let body = compared(run(&f, T_N + 7200).compare(&c.input, &Voted, &peers).unwrap()).body;
    assert_eq!(body.status, CompareStatus::Compared);
    assert_eq!(body.identities.differing, 1);
    assert!(body.diff_count >= 1);
    assert!(body.by_class.iter().sum::<u32>() >= 1);
    assert_ne!(body.diff_root, compare::report::diff_root(&[]));
    assert_ne!(body.ours_with_sinks, body.live_with_sinks);
    assert!(body.causes.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn the_blind_gate_shut_reads_nothing() {
    struct Open;
    impl SignerStateView for Open {
        fn node_keys(&self) -> Result<Vec<KeyId>, String> {
            Ok(vec![[7; 32]])
        }
        fn key_state(&self, _key: &KeyId, _day: u32) -> Result<KeyCycleState, String> {
            Ok(KeyCycleState::Open)
        }
    }
    let c = cycle("23-identity-sums.json", |_| {});
    let f = Scripted::default();
    match run(&f, T_N).compare(&c.input, &Open, &[reported(&id('C'), &c.consolidated)]).unwrap() {
        // Shut while a key is open: tried again later, never recorded.
        CompareOutcome::GateShut(why) => assert!(why.contains("blind gate"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert!(f.asked().is_empty(), "a request before the gate opened");
}

#[test]
fn the_index_finds_the_days_uploads_and_unverified_files_without_reports_are_refused() {
    let c = cycle("23-identity-sums.json", |_| {});
    let f = Scripted::default();
    let (a, b, other, old) = (id('C'), id('W'), id('O'), id('P'));
    f.serve(
        format!("{GW}/graphql"),
        index(&[(&a, T_N + 700), (&b, T_N + 760), (&other, T_N + 800), (&old, T_N - 86_400 + 700)]),
    );
    f.serve(format!("{GW}/{a}"), c.consolidated.clone());
    f.serve(format!("{GW}/{b}"), c.wallet.clone());
    // The headers do not verify here, and no peer reported a hash: nothing
    // is accepted, so the uploads are still pending.
    assert!(matches!(run(&f, T_N + 7200).compare(&c.input, &Voted, &[]).unwrap(), CompareOutcome::Pending));
    let asked = f.asked();
    assert!(asked.contains(&format!("{GW}/graphql")));
    for x in [&a, &b, &other] {
        assert!(asked.contains(&format!("{GW}/tx/{x}")), "the day's transaction {x} was looked at");
    }
    assert!(!asked.iter().any(|u| u.contains(&old)), "another day's transaction was fetched");
    assert!(!asked.contains(&format!("{GW}/{a}")), "a body was fetched with nothing to check it against");
}

#[test]
fn one_upload_from_peers_and_one_from_the_index() {
    let c = cycle("23-identity-sums.json", |_| {});
    let f = Scripted::default();
    let (a, b) = (id('C'), id('W'));
    f.serve(format!("{GW}/graphql"), index(&[(&a, T_N + 700), (&b, T_N + 760)]));
    f.serve(format!("{GW}/{a}"), c.consolidated.clone());
    f.serve(format!("{GW}/{b}"), c.wallet.clone());
    // Peers reported only the consolidated upload; the wallet upload's
    // transaction is listed but cannot be checked: still pending.
    let o = run(&f, T_N + 7200).compare(&c.input, &Voted, &[reported(&a, &c.consolidated)]).unwrap();
    assert!(matches!(o, CompareOutcome::Pending), "{o:?}");
    // With both reported, compared.
    let peers = [reported(&a, &c.consolidated), reported(&b, &c.wallet)];
    assert_eq!(
        compared(run(&f, T_N + 9000).compare(&c.input, &Voted, &peers).unwrap()).body.status,
        CompareStatus::Compared
    );
}

#[test]
fn a_body_that_differs_from_every_reported_hash_is_not_used() {
    let c = cycle("23-identity-sums.json", |_| {});
    let f = Scripted::default();
    let (a, b) = (id('C'), id('W'));
    f.serve(format!("{GW}/{a}"), c.consolidated.clone());
    f.serve(format!("{GW}/{b}"), c.wallet.clone());
    f.serve(format!("{GW}/graphql"), index(&[]));
    let peers = [reported(&a, b"another file"), reported(&b, &c.wallet)];
    assert!(matches!(run(&f, T_N + 7200).compare(&c.input, &Voted, &peers).unwrap(), CompareOutcome::Pending));
}

#[test]
fn nothing_found_is_pending_and_no_index_without_peers_is_unavailable() {
    let c = cycle("23-identity-sums.json", |_| {});
    let f = Scripted::default();
    f.serve(format!("{GW}/graphql"), index(&[]));
    assert!(matches!(run(&f, T_N + 3600).compare(&c.input, &Voted, &[]).unwrap(), CompareOutcome::Pending));
    let g = Scripted::default();
    g.fail(format!("{GW}/graphql"), FetchError::Transport("over Tor to gw.example:443: timed out".into()));
    match run(&g, T_N + 3600).compare(&c.input, &Voted, &[]) {
        Err(PortError::Unavailable(m)) => assert!(m.contains("index"), "{m}"),
        other => panic!("{other:?}"),
    }
}

/// A file peers reported that does not parse, unsigned by the uploader:
/// passed over, never a schema pause, so a peer cannot stop the
/// comparison.
#[test]
fn an_unsigned_file_that_does_not_parse_is_passed_over() {
    let c = cycle("23-identity-sums.json", |_| {});
    let text = String::from_utf8(c.consolidated.clone()).unwrap();
    // A changed column name in a file of the right date.
    let broken = text.replacen("consolidation_key", "consolidation_id", 1).into_bytes();
    let f = Scripted::default();
    let a = id('C');
    f.serve(format!("{GW}/{a}"), broken.clone());
    f.serve(format!("{GW}/graphql"), index(&[]));
    let o = run(&f, T_N + 7200).compare(&c.input, &Voted, &[reported(&a, &broken)]).unwrap();
    assert!(matches!(o, CompareOutcome::Pending), "{o:?}");
}

/// The signed path: the wallet upload found in the gateway's index and
/// verified against its transaction (the compare crate's synthetic
/// transaction over the generated wallet fixture, signed by a
/// throwaway key standing in for the uploader's), the consolidated upload
/// from a peer's report.
#[test]
fn a_signed_upload_from_the_index_is_used_and_another_cycles_is_passed_over() {
    let fixtures = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../compare/tests/fixtures");
    let header = std::fs::read(fixtures.join("arweave/synthetic-tx-wallet-20261014.json")).unwrap();
    let wallet = std::fs::read(fixtures.join("wallet-20261014.csv")).unwrap();
    let tx = compare::arweave::TxHeader::parse(&header).unwrap();
    let signer = ArweaveAddress::of_owner(&tx.owner);
    let w = tx.id.clone();
    // The fixture's cycle and block.
    let day = 20_740u32;
    let t_n = u64::from(day) * 86_400;
    let mut c = cycle("23-identity-sums.json", |_| {});
    c.input.day = day;
    c.input.header.cycle_day = day;
    let (reg, input) = common::load("23-identity-sums.json");
    let out = common::run(&input, &reg);
    let consolidated =
        render(&rows(&out, UploadKind::Consolidated), UploadKind::Consolidated, &date_of(day), 26_187_014).into_bytes();
    let a = id('C');

    let f = Scripted::default();
    f.serve(format!("{GW}/graphql"), index(&[(&w, t_n + 758)]));
    f.serve(format!("{GW}/tx/{w}"), header.clone());
    f.serve(format!("{GW}/{w}"), wallet.clone());
    f.serve(format!("{GW}/{a}"), consolidated.clone());
    let mut r = run(&f, t_n + 7200);
    r.uploader = signer.clone();
    let got = compared(r.compare(&c.input, &Voted, &[reported(&a, &consolidated)]).unwrap());
    assert_eq!(got.body.status, CompareStatus::Compared);
    let ids: Vec<_> = got.body.live_sources.iter().map(|s| s.arweave_id).collect();
    let w_bytes: [u8; 32] = compare::hash::b64url_decode(&w).unwrap().try_into().unwrap();
    assert!(ids.contains(&w_bytes), "the signed upload is a live source");
    assert!(got.body.live_sources.iter().any(|s| s.file_hash == keccak256(&wallet)));
    // The wallet fixture is not vector 23's: differences, classified.
    assert!(got.body.diff_count > 0 && got.body.by_class.iter().sum::<u32>() > 0);

    // The same signed file reported (with a wrong hash) for the next
    // cycle: it verifies, but the gate refuses its date before parsing, so
    // it is passed over and the next cycle's uploads are pending.
    let g = Scripted::default();
    g.serve(format!("{GW}/tx/{w}"), header);
    g.serve(format!("{GW}/{w}"), wallet);
    let mut r = run(&g, t_n + 7200);
    r.uploader = signer;
    let mut other = cycle("23-identity-sums.json", |_| {});
    other.input.day = day + 1;
    g.serve(format!("{GW}/graphql"), index(&[]));
    let o = r.compare(&other.input, &Voted, &[ReportedUpload { arweave_id: w.clone(), file_hash: [0; 32] }]).unwrap();
    assert!(matches!(o, CompareOutcome::Pending), "{o:?}");
}

#[test]
fn another_cycles_upload_is_never_used() {
    let c = cycle("23-identity-sums.json", |_| {});
    let other = cycle("23-identity-sums.json", |_| {});
    // Re-render the consolidated upload under the next day's date.
    let text = String::from_utf8(other.consolidated).unwrap().replace(&date_of(DAY), &date_of(DAY + 1));
    let f = Scripted::default();
    let (a, b) = (id('C'), id('W'));
    f.serve(format!("{GW}/{a}"), text.clone().into_bytes());
    f.serve(format!("{GW}/{b}"), c.wallet.clone());
    f.serve(format!("{GW}/graphql"), index(&[]));
    let peers = [reported(&a, text.as_bytes()), reported(&b, &c.wallet)];
    assert!(matches!(run(&f, T_N + 7200).compare(&c.input, &Voted, &peers).unwrap(), CompareOutcome::Pending));
}

/// Two uploads of the cycle that do not belong together (written at
/// different blocks): skipped with the reason, not an error to retry.
#[test]
fn uploads_that_do_not_belong_together_are_skipped() {
    let (reg, input) = common::load("23-identity-sums.json");
    let out = common::run(&input, &reg);
    let c = cycle("23-identity-sums.json", |_| {});
    let date = date_of(DAY);
    let wallet =
        render(&rows(&out, UploadKind::Wallet), UploadKind::Wallet, &date, input.cutoff_block + 1).into_bytes();
    let f = Scripted::default();
    let (a, b) = (id('C'), id('W'));
    f.serve(format!("{GW}/{a}"), c.consolidated.clone());
    f.serve(format!("{GW}/{b}"), wallet.clone());
    let peers = [reported(&a, &c.consolidated), reported(&b, &wallet)];
    match run(&f, T_N + 7200).compare(&c.input, &Voted, &peers).unwrap() {
        CompareOutcome::Skipped(why) => assert!(why.contains("not admitted"), "{why}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn off_is_skipped_without_a_request() {
    let c = cycle("23-identity-sums.json", |_| {});
    let section = node_api::config::CompareSection { enabled: false, ..Default::default() };
    let comparator = ArweaveComparator::new(OutboundFetcher::new(crate::RoutePolicy {
        tor_ethereum: true,
        tor_fetches: true,
        direct: vec![],
    }))
    .with_config(&section)
    .unwrap();
    match comparator.compare(&c.input, &Voted, &[]).unwrap() {
        CompareOutcome::Skipped(why) => assert!(why.contains("compare.enabled = false"), "{why}"),
        other => panic!("{other:?}"),
    }
    let bad = node_api::config::CompareSection { gateways: vec!["http://gw.example".into()], ..Default::default() };
    assert!(ArweaveComparator::new(OutboundFetcher::new(crate::RoutePolicy {
        tor_ethereum: true,
        tor_fetches: true,
        direct: vec![],
    }))
    .with_config(&bad)
    .is_err());
}

/// `/tdh_global_history`'s first page with one row for `DAY` (2026-10-11),
/// every total `v`.
fn totals_page(block: u64, v: u64) -> Vec<u8> {
    format!(
        r#"{{"count":1,"page":1,"next":null,"data":[{{"date":"2026-10-11","block":{block},"total_boosted_tdh":{v},"total_tdh":{v},"total_tdh__raw":{v},"total_consolidated_wallets":{v},"total_wallets":{v}}}]}}"#
    )
    .into_bytes()
}

/// Conformance C12.3: `compare.api_opt_in` is honoured. An opted-in node
/// reads the API after the uploads, under the same token, with the
/// project's User-Agent (every other request keeps the generic one), and
/// the comparison takes what it read: totals that differ from ours are
/// class D leaves. A node that has not opted in never asks the API, and a
/// failed API read leaves the comparison as it was.
#[test]
fn the_api_is_read_only_by_an_opted_in_node_and_feeds_the_comparison() {
    let c = cycle("23-identity-sums.json", |_| {});
    let (a, b) = (id('C'), id('W'));
    let peers = [reported(&a, &c.consolidated), reported(&b, &c.wallet)];
    let serve = |f: &Scripted| {
        f.serve(format!("{GW}/{a}"), c.consolidated.clone());
        f.serve(format!("{GW}/{b}"), c.wallet.clone());
        f.serve(format!("{API}/tdh_global_history?page_size=50&page=1"), totals_page(c.input.header.cutoff_number, 1));
        f.serve(
            format!("{API}/tdh/consolidated_metrics?page_size=500&page=1"),
            br#"{"count":0,"page":1,"next":null,"data":[]}"#.to_vec(),
        );
    };

    // Not opted in: the API is never asked; the records match.
    let f = Scripted::default();
    serve(&f);
    let body = compared(run(&f, T_N + 7200).compare(&c.input, &Voted, &peers).unwrap()).body;
    assert!(!f.asked().iter().any(|u| u.starts_with(API)), "a node that has not opted in asked the API");
    assert_eq!((body.diff_count, body.by_class), (0, [0; 4]));

    // Opted in: totals, rules and the capture asked with the project's
    // User-Agent, after the uploads; the five differing totals are class D.
    let f = Scripted::default();
    serve(&f);
    let body = compared(run_opted_in(&f, T_N + 7200).compare(&c.input, &Voted, &peers).unwrap()).body;
    let agents = f.agents();
    let api: Vec<&(String, String)> = agents.iter().filter(|(u, _)| u.starts_with(API)).collect();
    let asked: Vec<&str> = api.iter().map(|(u, _)| u.as_str()).collect();
    assert_eq!(
        asked,
        [
            format!("{API}/tdh_global_history?page_size=50&page=1"),
            format!("{API}/tdh/rules"),
            format!("{API}/tdh/consolidated_metrics?page_size=500&page=1"),
        ]
    );
    assert!(api.iter().all(|(_, ua)| ua == "test-project"), "the API with the project's User-Agent");
    assert!(
        agents.iter().filter(|(u, _)| !u.starts_with(API)).all(|(_, ua)| ua == "test-agent"),
        "every other request with the generic one"
    );
    let first_api = agents.iter().position(|(u, _)| u.starts_with(API)).unwrap();
    assert!(agents[..first_api].iter().any(|(u, _)| *u == format!("{GW}/{a}")), "the uploads first");
    assert_eq!(body.status, CompareStatus::Compared);
    assert_eq!(body.identities.differing, 0, "the records still match");
    assert_eq!(body.by_class[3], 5, "five API totals differ from ours: class D");
    assert_eq!(body.diff_count, 5);

    // Opted in, but the API answers nothing: compared without it.
    let f = Scripted::default();
    f.serve(format!("{GW}/{a}"), c.consolidated.clone());
    f.serve(format!("{GW}/{b}"), c.wallet.clone());
    let body = compared(run_opted_in(&f, T_N + 7200).compare(&c.input, &Voted, &peers).unwrap()).body;
    assert!(f.asked().iter().any(|u| u.starts_with(API)));
    assert_eq!((body.status, body.diff_count), (CompareStatus::Compared, 0));

    // `[compare] api_opt_in` reaches the comparator; off by default.
    let policy = || crate::RoutePolicy { tor_ethereum: true, tor_fetches: true, direct: vec![] };
    let on = node_api::config::CompareSection { api_opt_in: true, ..Default::default() };
    assert!(ArweaveComparator::new(OutboundFetcher::new(policy())).with_config(&on).unwrap().api_opt_in());
    let off = node_api::config::CompareSection::default();
    assert!(!ArweaveComparator::new(OutboundFetcher::new(policy())).with_config(&off).unwrap().api_opt_in());
}

/// A devnet's day lasts minutes: its comparison pauses about a second
/// between requests, with the generic User-Agent (the stage-B devnet's S9).
#[test]
fn a_devnet_compares_at_a_seconds_pace() {
    let policy = crate::RoutePolicy { tor_ethereum: true, tor_fetches: true, direct: vec![] };
    let mainnet = ArweaveComparator::new(OutboundFetcher::new(policy.clone()));
    let devnet = ArweaveComparator::new(OutboundFetcher::new(policy)).for_devnet();
    assert_eq!(mainnet.politeness().min_delay, Duration::from_secs(2));
    assert!(devnet.politeness().max_delay <= Duration::from_secs(3));
    assert!(devnet.politeness().min_delay >= Duration::from_secs(1));
    assert_eq!(devnet.politeness().user_agent, mainnet.politeness().user_agent);
}

#[test]
fn live_gap_and_skipped_bodies_carry_no_counts() {
    for status in [CompareStatus::LiveGap, CompareStatus::Skipped] {
        let c = ArweaveComparator::not_compared(DAY, status, T_N + 86_400);
        assert_eq!(c.body.status, status);
        assert!(c.body.live_sources.is_empty() && c.body.causes.is_empty());
        assert_eq!((c.body.diff_count, c.body.by_class), (0, [0; 4]));
        assert_eq!(c.body.diff_root, compare::report::diff_root(&[]));
        assert_eq!(c.view.status, if status == CompareStatus::LiveGap { "LIVE_GAP" } else { "SKIPPED" });
        assert_eq!(c.view.totals, None);
    }
}
