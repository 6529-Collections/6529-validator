//! The prove route (`eth_prove`) over a head that holds the Ethereum input
//! and the devnet proof's block (eth-fixtures.json's `proof`: block 64 of
//! the Ethereum input devnet, its account DEEP and slots 7 and 0), with a
//! source that answers from the fixture; the reach by CHILD and by HISTORY
//! from headers made from the fixture's (`made`); and API mode's
//! `/v1/eth/prove` with its rate per client.

use std::path::PathBuf;
use std::sync::Arc;

use chain_exec::eth::proof::HISTORY_CONTRACT;
use chain_exec::typed::{self, EthHeader, EthInput, SOURCE_HEAD};
use chain_state::{keys, State};
use chain_tx::eth_input::EthHead;
use chain_tx::hash::{keccak256, unhex, unhex32, B32};
use chain_tx::rules::{EthStart, Rules};
use chain_tx::schedule::{Entry, Schedule};
use node_api::chain::{
    eth_state_oldest, EthBlockRef, EthProveRequest, EthProveWhat, EthReachVia, IdAnswer, ETH_STATE_KEEP_BLOCKS,
    ETH_STATE_NOT_HELD_WORDS,
};
use node_api::config::ChainEthProveSection;
use node_api::hex::{h, h32};
use node_api::ports::{take_reads, EthProofAsk, EthProofInputs, EthProofsFn, ProofWindow, ReadBudget};
use node_api::PortError;
use serde_json::Value;

use crate::api_mode::http::{client_key, Limits, Request, UNKNOWN_PEER};
use crate::api_mode::{Config, Hub, Point, Side, Views};
use crate::eth_prove::{
    history_slot, prove, state_oldest_now, with_state_oldest, ProveHandles, ProveLimits, ProveSettings, ProveSource,
    RateCounts,
};

const NID: B32 = [0x42; 32];
const T0: u64 = 1_800_000_000_000;
const SIGNER: &str = "0xabababababababababababababababababababab";

fn fixtures() -> Value {
    serde_json::from_str(include_str!("../../chain-tx/vectors/spec/eth-fixtures.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

/// The fixture's header: its RLP, number, hash and timestamp.
fn header() -> (Vec<u8>, u64, B32, u64) {
    let rlp = unhex(s(&fixtures()["proof"]["header"])).unwrap();
    let f = chain_tx::eth_proof::header_fields(&rlp, &chain_tx::eth_proof::HEADER_ITEMS).unwrap();
    let hash = keccak256(&rlp);
    (rlp, f.number, hash, f.timestamp)
}

/// RLP, for the headers and tries the tests make.
mod rlp {
    fn prefix(base: u8, n: usize) -> Vec<u8> {
        if n < 56 {
            return vec![base + n as u8];
        }
        let l: Vec<u8> = n.to_be_bytes().iter().copied().skip_while(|x| *x == 0).collect();
        let mut o = vec![base + 55 + l.len() as u8];
        o.extend(l);
        o
    }

    pub fn str(b: &[u8]) -> Vec<u8> {
        if b.len() == 1 && b[0] < 0x80 {
            return b.to_vec();
        }
        let mut o = prefix(0x80, b.len());
        o.extend_from_slice(b);
        o
    }

    pub fn uint(n: u64) -> Vec<u8> {
        let b: Vec<u8> = n.to_be_bytes().iter().copied().skip_while(|x| *x == 0).collect();
        str(&b)
    }

    pub fn list(items: &[Vec<u8>]) -> Vec<u8> {
        let body = items.concat();
        let mut o = prefix(0xc0, body.len());
        o.extend(body);
        o
    }
}

/// The fixture's header with its parent hash, state root and number
/// replaced: a header the chain's shape check takes.
fn made(parent: &B32, state_root: &B32, number: u64) -> Vec<u8> {
    let (rlp, ..) = header();
    let x = chain_tx::eth_proof::decode(&rlp, chain_tx::eth_proof::LEN_FIELD_MAX).unwrap();
    let mut items: Vec<Vec<u8>> = x.items().unwrap().iter().map(|i| rlp::str(i.as_str().unwrap())).collect();
    items[0] = rlp::str(parent);
    items[3] = rlp::str(state_root);
    items[8] = rlp::uint(number);
    rlp::list(&items)
}

/// The headers from the fixture's block up to `top`, each the next one's
/// parent, `top`'s with `top_state` as its state root.
fn chain_up(top: u64, top_state: &B32) -> Vec<Vec<u8>> {
    let (rlp, number, ..) = header();
    let f = chain_tx::eth_proof::header_fields(&rlp, &chain_tx::eth_proof::HEADER_ITEMS).unwrap();
    let mut out = vec![rlp];
    for n in number + 1..=top {
        let root = if n == top { *top_state } else { f.state_root };
        out.push(made(&keccak256(out.last().unwrap()), &root, n));
    }
    out
}

/// A trie of one leaf, `key` (hashed) to `value`: its root and its proof.
fn one_leaf(key: &[u8], value: &[u8]) -> (B32, Vec<Vec<u8>>) {
    let mut path = vec![0x20];
    path.extend_from_slice(&keccak256(key));
    let node = rlp::list(&[rlp::str(&path), rlp::str(value)]);
    (keccak256(&node), vec![node])
}

/// A state trie of one account, `address` with `storage_root` and some
/// code: its root and the account's proof.
fn state_of(address: &[u8; 20], storage_root: &B32) -> (B32, Vec<Vec<u8>>) {
    let account = rlp::list(&[rlp::uint(1), rlp::uint(0), rlp::str(storage_root), rlp::str(&keccak256(&[0x60, 0x00]))]);
    one_leaf(address, &account)
}

fn rules(input: bool) -> Schedule {
    Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(move |r| {
        if input {
            Rules::eth_input_preview(NID, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 })
        } else {
            r.clone()
        }
    })
}

/// A head that holds `held` (each a header's RLP) as committed heads',
/// the last the newest (EthInput's head).
fn views_with(input: bool, held: &[&[u8]]) -> Views {
    let mut st = State::new();
    for rlp in held {
        let f = chain_tx::eth_proof::header_fields(rlp, &chain_tx::eth_proof::HEADER_ITEMS).unwrap();
        let rec = EthHeader {
            hash: keccak256(rlp),
            state_root: f.state_root,
            receipts_root: f.receipts_root,
            timestamp: f.timestamp,
            source: SOURCE_HEAD,
            added_ms: T0,
            next: 0,
        };
        typed::put(&mut st, &keys::eth_header(f.number), &rec).unwrap();
        let head = EthHead {
            number: f.number,
            hash: rec.hash,
            state_root: f.state_root,
            receipts_root: f.receipts_root,
            timestamp: f.timestamp,
        };
        typed::put(&mut st, &keys::eth_input(), &EthInput { seq: 1, head, event_total: 0, oldest_head: 0 }).unwrap();
    }
    let sched = rules(input);
    let point = |height: u64| Point {
        height,
        slot: height,
        root: [height as u8; 32],
        time_ms: sched.slot_start_ms(height).expect("a slot's start"),
    };
    let head = point(12);
    Views {
        head: Side { state: st.fork(), at: head, binding: None },
        finalized: Side { state: st.fork(), at: point(10), binding: None },
        above: Vec::new(),
        schedule: Arc::new(sched.clone()),
        network_id: NID,
        made_ms: head.time_ms,
    }
}

/// A head that holds block 64's header, or none.
fn views(input: bool, held: bool) -> Views {
    let (rlp, ..) = header();
    let list: Vec<&[u8]> = if held { vec![&rlp[..]] } else { Vec::new() };
    views_with(input, &list)
}

/// What a source serves besides the fixture: the headers above block 64
/// (`chain_up`) and the history contract's proofs at the top one.
#[derive(Default)]
struct Above {
    chain: Vec<Vec<u8>>,
    history_account: Vec<Vec<u8>>,
    history_slot: Vec<Vec<u8>>,
}

/// The source, answering from the fixture: block 64, DEEP's proof, its
/// slots' proofs and its one-byte code; with `above`, the CHILD chain and
/// the history proofs.
fn source_above(above: &Above, ask: &EthProofAsk) -> Result<EthProofInputs, PortError> {
    let fx = fixtures();
    let p = &fx["proof"];
    let (rlp, number, _, _) = header();
    let nodes = |v: &Value| -> Vec<Vec<u8>> { v.as_array().unwrap().iter().map(|n| unhex(s(n)).unwrap()).collect() };
    let mut out = EthProofInputs { number, header: rlp, ..EthProofInputs::default() };
    if ask.account.is_some() {
        out.account_proof = nodes(&p["accountProof"]);
        for slot in &ask.slots {
            let sp = p["storage"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| unhex32(s(&x["key"])).unwrap() == *slot)
                .expect("a fixture slot");
            out.storage_proofs.push(nodes(&sp["proof"]));
        }
        out.code = Some(vec![0x00]);
    }
    if let Some(top) = ask.headers_from {
        let k = usize::try_from(top - number).unwrap();
        out.chain = above.chain[..=k].iter().rev().cloned().collect();
    }
    if let Some(hs) = ask.history {
        assert_eq!((hs.account, hs.slot), (HISTORY_CONTRACT, history_slot(number)));
        out.history_account = above.history_account.clone();
        out.history_slot = above.history_slot.clone();
    }
    Ok(out)
}

fn source(ask: &EthProofAsk) -> Result<EthProofInputs, PortError> {
    source_above(&Above::default(), ask)
}

fn request(block: EthBlockRef, slots: Option<Vec<String>>) -> EthProveRequest {
    let fx = fixtures();
    EthProveRequest {
        signer: SIGNER.into(),
        principal: None,
        nonce: None,
        nonce_lane: 0,
        block,
        prove: EthProveWhat::Account { account: s(&fx["proof"]["address"]).to_lowercase(), slots },
    }
}

fn slot_keys() -> Vec<String> {
    fixtures()["proof"]["storage"].as_array().unwrap().iter().map(|x| s(&x["key"]).to_string()).collect()
}

#[test]
fn an_account_and_its_slots_at_a_held_block() {
    let (_, number, hash, timestamp) = header();
    let v = views(true, true);
    let req = request(EthBlockRef::Number(number), Some(slot_keys()));
    let p = prove(&v, None, &req, &source, ProveLimits::default()).unwrap();
    // The block as the node checked it: its own header's timestamp.
    let b = &p.block;
    assert_eq!((b.number, b.hash.clone(), b.timestamp, b.held), (number, h32(&hash), timestamp, true));
    assert_eq!((p.reach.via, p.reach.from), (EthReachVia::Held, number));
    // The account's STATE steps, then each slot's STORAGE steps, each on
    // the next nonce from the one the chain expects.
    assert!(!p.steps.is_empty());
    for (i, st) in p.steps.iter().enumerate() {
        assert_eq!(st.n as usize, i + 1);
        assert_eq!((st.op.as_str(), st.op_type.as_str()), ("EXTERNAL_INPUT_SUBMIT", "0x0d02"));
        assert_eq!(st.draft["envelope"]["header"]["nonce"], i.to_string(), "step {}", st.n);
        assert_eq!(st.body["number"], number.to_string());
    }
    let tries: Vec<u64> = p.steps.iter().map(|st| st.body["trie"].as_u64().unwrap()).collect();
    assert_eq!(tries.first(), Some(&1), "STATE first");
    assert!(tries.iter().skip_while(|t| **t == 1).all(|t| *t == 2), "then STORAGE");
    assert_eq!(p.fee_total.0, p.steps.iter().map(|st| st.fee.0).sum::<u128>());
    // The pool's window, as the rule set in force gives it.
    let rules = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
    assert_eq!(p.nonce_window, rules.nonce_window);
    assert_eq!(p.nonce_window, 16);
    // The account and its slots as the proofs give them.
    let acct = p.account.as_ref().unwrap();
    assert!(acct.exists);
    assert_eq!(acct.code.as_deref(), Some("0x00"));
    assert_eq!(acct.code_hash, h32(&keccak256(&[0x00])));
    let slots = p.slots.as_ref().unwrap();
    let fx = fixtures();
    for (got, want) in slots.iter().zip(fx["proof"]["storage"].as_array().unwrap()) {
        assert_eq!(got.slot, s(&want["key"]).to_lowercase());
        let word = format!("0x{:0>64}", s(&want["value"]).trim_start_matches("0x").to_lowercase());
        assert_eq!(got.value, word, "slot {}", got.slot);
    }
    // The records: the account after its last STATE step, each slot after
    // its last STORAGE step.
    let fams: Vec<&str> = p.records.iter().map(|r| r.family.as_str()).collect();
    assert_eq!(fams.first(), Some(&"EthAccount"));
    assert_eq!(fams.iter().filter(|f| **f == "EthSlot").count(), slot_keys().len());
    let acct_key = h(&keys::eth_account(number, &unhex(s(&fx["proof"]["address"])).unwrap().try_into().unwrap()));
    assert_eq!(p.records[0].key, acct_key);
}

#[test]
fn head_is_the_newest_committed_head() {
    let (_, number, hash, _) = header();
    let req = request(EthBlockRef::Head, None);
    let p = prove(&views(true, true), None, &req, &source, ProveLimits::default()).unwrap();
    assert_eq!((p.block.number, p.block.hash.clone(), p.block.held), (number, h32(&hash), true));
    assert_eq!(p.reach.via, EthReachVia::Held);
}

#[test]
fn the_block_timestamp_is_the_checked_headers() {
    let (rlp, number, _, timestamp) = header();
    let req = request(EthBlockRef::Number(number), None);
    let p = prove(&views(true, true), None, &req, &source, ProveLimits::default()).unwrap();
    let x = chain_tx::eth_proof::decode(&rlp, chain_tx::eth_proof::LEN_FIELD_MAX).unwrap();
    let ts = chain_tx::eth_proof::int(&x.items().unwrap()[11], 8).unwrap() as u64;
    assert_eq!(p.block.timestamp, ts);
    assert_eq!(p.block.timestamp, timestamp);
}

#[test]
fn child_steps_from_a_held_header_two_blocks_above() {
    let (rlp, number, hash, _) = header();
    let f = chain_tx::eth_proof::header_fields(&rlp, &chain_tx::eth_proof::HEADER_ITEMS).unwrap();
    let above = Above { chain: chain_up(number + 2, &f.state_root), ..Above::default() };
    let v = views_with(true, &[&above.chain[2][..]]);
    let req = request(EthBlockRef::Number(number), None);
    let p = prove(&v, None, &req, &|a: &EthProofAsk| source_above(&above, a), ProveLimits::default()).unwrap();
    assert_eq!((p.reach.via, p.reach.from), (EthReachVia::Child, number + 2));
    assert_eq!((p.block.hash.clone(), p.block.held), (h32(&hash), false));
    // Two CHILD steps first, block 65's header then 64's, then the
    // account's.
    assert_eq!(p.steps.iter().filter(|st| st.op_type == "0x0d01").count(), 2);
    assert!(p.steps[..2].iter().all(|st| st.op_type == "0x0d01"), "the reach first");
    assert_eq!(p.records[0].key, h(&keys::eth_header(number + 1)));
    assert_eq!(p.records[1].key, h(&keys::eth_header(number)));
    assert_eq!((p.records[0].after_step, p.records[1].after_step), (1, 2));
    // A chain whose top isn't the held header disagrees.
    let other = Above { chain: chain_up(number + 2, &[7; 32]), ..Above::default() };
    let e = prove(&v, None, &req, &|a: &EthProofAsk| source_above(&other, a), ProveLimits::default()).unwrap_err();
    assert_eq!((e.status, e.code), (502, "source_disagrees"));
}

#[test]
fn history_from_a_held_anchor_ten_blocks_above() {
    let (_, number, hash, _) = header();
    let top = number + 10;
    let slot = history_slot(number);
    let word: Vec<u8> = hash.iter().copied().skip_while(|x| *x == 0).collect();
    let (storage_root, history_slot_proof) = one_leaf(&slot, &rlp::str(&word));
    let (state_root, history_account) = state_of(&HISTORY_CONTRACT, &storage_root);
    let above = Above { chain: chain_up(top, &state_root), history_account, history_slot: history_slot_proof };
    let v = views_with(true, &[&above.chain[10][..]]);
    let req = request(EthBlockRef::Number(number), None);
    let p = prove(&v, None, &req, &|a: &EthProofAsk| source_above(&above, a), ProveLimits::default()).unwrap();
    assert_eq!((p.reach.via, p.reach.from), (EthReachVia::History, top));
    // The history contract's STATE step and its slot's STORAGE step at the
    // anchor, then the HISTORY step, then the account's.
    assert_eq!((p.steps[0].op_type.as_str(), p.steps[1].op_type.as_str()), ("0x0d02", "0x0d02"));
    assert_eq!((p.steps[0].body["trie"].as_u64(), p.steps[1].body["trie"].as_u64()), (Some(1), Some(2)));
    assert_eq!(p.steps[0].body["number"], top.to_string());
    assert_eq!(p.steps[1].body["number"], top.to_string());
    assert_eq!(p.steps[2].op_type, "0x0d01");
    let at = |st: &node_api::chain::EthProveStep| st.body["number"].as_str().and_then(|x| x.parse::<u64>().ok());
    assert!(p.steps[3..].iter().all(|st| st.op_type == "0x0d02" && at(st) == Some(number)));
    let fams: Vec<(&str, u32)> = p.records.iter().take(3).map(|r| (r.family.as_str(), r.after_step)).collect();
    assert_eq!(fams, vec![("EthAccount", 1), ("EthSlot", 2), ("EthHeader", 3)]);
    assert_eq!(p.records[1].key, h(&keys::eth_slot(top, &HISTORY_CONTRACT, &slot)));
    assert_eq!(p.records[2].key, h(&keys::eth_header(number)));
    // A slot that holds another hash: the source's header isn't the one
    // the history contract names.
    let (sr2, sp2) = one_leaf(&slot, &rlp::str(&[0x11; 32]));
    let (st2, ha2) = state_of(&HISTORY_CONTRACT, &sr2);
    let bad = Above { chain: chain_up(top, &st2), history_account: ha2, history_slot: sp2 };
    let v2 = views_with(true, &[&bad.chain[10][..]]);
    let e = prove(&v2, None, &req, &|a: &EthProofAsk| source_above(&bad, a), ProveLimits::default()).unwrap_err();
    assert_eq!((e.status, e.code), (502, "source_disagrees"));
}

#[test]
fn child_steps_where_the_history_contract_does_not_exist() {
    let (_, number, _, _) = header();
    let top = number + 10;
    // The anchor's state holds another account only.
    let (state_root, proof) = state_of(&[0x11; 20], &chain_tx::eth_proof::empty_trie());
    let above = Above { chain: chain_up(top, &state_root), history_account: proof, history_slot: Vec::new() };
    let v = views_with(true, &[&above.chain[10][..]]);
    let req = request(EthBlockRef::Number(number), None);
    let src = |a: &EthProofAsk| source_above(&above, a);
    let p = prove(&v, None, &req, &src, ProveLimits::default()).unwrap();
    assert_eq!((p.reach.via, p.reach.from), (EthReachVia::Child, top));
    assert_eq!(p.steps.iter().filter(|st| st.op_type == "0x0d01").count(), 10);
    // Beyond the CHILD limit: not reachable, the message naming the anchor.
    let e = prove(&v, None, &req, &src, ProveLimits { child_steps: 9, ..ProveLimits::default() }).unwrap_err();
    assert_eq!((e.status, e.code), (409, "not_reachable"));
    assert!(e.message.contains(&top.to_string()), "{}", e.message);
}

#[test]
fn refusals() {
    let (_, number, _, _) = header();
    let run = |v: &Views, req: &EthProveRequest, limits: ProveLimits| {
        prove(v, None, req, &source, limits).map(|_| ()).map_err(|e| (e.status, e.code))
    };
    let at = request(EthBlockRef::Number(number), None);
    let all = ProveLimits::default();
    // No input at the head.
    assert_eq!(run(&views(false, true), &at, all), Err((422, "not_admitted")));
    // No held header within EIP-2935's window.
    assert_eq!(run(&views(true, false), &at, all), Err((409, "not_reachable")));
    // "head" with no committed head yet.
    assert_eq!(run(&views(true, false), &request(EthBlockRef::Head, None), all), Err((409, "not_reachable")));
    // A block above the newest head: not reachable yet, at once.
    let above = request(EthBlockRef::Number(number + 1), None);
    assert_eq!(run(&views(true, true), &above, all), Err((409, "not_reachable")));
    let far = request(EthBlockRef::Number(u64::MAX), None);
    assert_eq!(run(&views(true, true), &far, all), Err((409, "not_reachable")));
    // Too many slots.
    let few = ProveLimits { slots: 1, ..all };
    let two = request(EthBlockRef::Number(number), Some(slot_keys()));
    assert_eq!(run(&views(true, true), &two, few), Err((422, "bad_request")));
    // A header the chain holds under another hash.
    let mut v = views(true, true);
    let mut rec = typed::get::<EthHeader, _>(&v.head.state, &keys::eth_header(number)).unwrap();
    rec.hash = [9; 32];
    typed::put(&mut v.head.state, &keys::eth_header(number), &rec).unwrap();
    assert_eq!(run(&v, &at, all), Err((502, "source_disagrees")));
}

#[test]
fn rate_counts_by_minute_and_by_day() {
    let r = RateCounts::default();
    let day = 20_000 * 86_400_000;
    let t = day + 10_000;
    assert!(r.take("a", t, 2, 3).is_ok());
    assert!(r.take("a", t + 1, 2, 3).is_ok());
    let e = r.take("a", t + 2, 2, 3).unwrap_err();
    assert_eq!((e.status, e.code), (429, "rate_limited"));
    assert!(e.message.contains("50 s"), "{}", e.message);
    // Another client has its own count; the next minute starts again.
    assert!(r.take("b", t + 2, 2, 3).is_ok());
    assert!(r.take("a", t + 60_000, 2, 3).is_ok());
    // The day's limit.
    let e = r.take("a", t + 60_001, 2, 3).unwrap_err();
    assert!(e.message.contains("today"), "{}", e.message);
    assert!(r.take("a", day + 86_400_000, 2, 3).is_ok(), "the next UTC day");
    // 0 refuses every request.
    assert!(r.take("c", t, 0, 3).is_err());
}

/// The client is a listed proxy's forwarded address, and otherwise the
/// connection's own: a forwarded header from a peer nobody listed, a
/// private or loopback one included (an onion service's), is ignored.
#[test]
fn the_client_is_a_listed_proxys_forwarded_address() {
    let proxy: std::net::IpAddr = "10.0.0.5".parse().unwrap();
    let mut req = Request::post("/v1/eth/prove", b"{}");
    assert_eq!(req.client(&[]), "local");
    req.headers.push(("x-forwarded-for".into(), "203.0.113.9, 198.51.100.7".into()));
    assert_eq!(req.client(&[]), "198.51.100.7", "a request made in the process");
    req.peer = Some(proxy);
    assert_eq!(req.client(&[proxy]), "198.51.100.7", "a listed proxy: the address it added last");
    assert_eq!(req.client(&[]), "10.0.0.5", "a private peer nobody listed: its own address");
    req.peer = Some("::ffff:10.0.0.5".parse().unwrap());
    assert_eq!(req.client(&[proxy]), "198.51.100.7", "the listed proxy's IPv4-mapped form");
    for (unlisted, key) in [
        ("10.0.0.6", "10.0.0.6"),
        ("fd00::5", "fd00::/64"),
        ("127.0.0.1", "127.0.0.1"),
        ("::1", "::/64"),
        ("198.51.100.20", "198.51.100.20"),
    ] {
        req.peer = Some(unlisted.parse().unwrap());
        assert_eq!(req.client(&[proxy]), key, "{unlisted}");
    }
    // A connection whose address couldn't be read: one client, never a
    // proxy, even where `::` is listed.
    req.peer = Some(UNKNOWN_PEER);
    assert_eq!(req.client(&[proxy, UNKNOWN_PEER]), "::/64");
    req.peer = Some(proxy);
    req.headers[0].1 = "not an address".into();
    assert_eq!(req.client(&[proxy]), "10.0.0.5");
}

/// A listed proxy that adds an `X-Forwarded-For` line of its own after the
/// client's (HAProxy's `option forwardfor`) names the client in the last
/// line: the client's own line doesn't pick its key.
#[test]
fn the_client_is_the_proxys_own_forwarded_line() {
    let proxy: std::net::IpAddr = "10.0.0.5".parse().unwrap();
    let mut req = Request::post("/v1/eth/prove", b"{}");
    req.peer = Some(proxy);
    req.headers.push(("x-forwarded-for".into(), "203.0.113.77".into()));
    req.headers.push(("x-forwarded-for".into(), "198.51.100.7".into()));
    assert_eq!(req.client(&[proxy]), "198.51.100.7");
    req.headers[1].1 = "203.0.113.78, 198.51.100.8".into();
    assert_eq!(req.client(&[proxy]), "198.51.100.8");
    // An entry with a port, or in brackets: its address.
    for (entry, key) in [
        ("198.51.100.7:4711", "198.51.100.7"),
        ("[2001:db8:1:2::7]:4711", "2001:db8:1:2::/64"),
        ("[2001:db8:1:2::7]", "2001:db8:1:2::/64"),
        (" 198.51.100.9 ", "198.51.100.9"),
    ] {
        req.headers[1].1 = format!("203.0.113.79, {entry}");
        assert_eq!(req.client(&[proxy]), key, "{entry}");
    }
    req.headers[1].1 = "203.0.113.79, not-an-address:80".into();
    assert_eq!(req.client(&[proxy]), "10.0.0.5", "not an address: the proxy's own");
}

/// IPv6 clients are keyed by their /64: a host can't take a new key for
/// each address of its prefix. IPv4, and an IPv4-mapped address, is keyed
/// by itself.
#[test]
fn ipv6_clients_share_their_64_prefix() {
    let key = |s: &str| client_key(s.parse().unwrap());
    assert_eq!(key("2001:db8:1:2:aaaa::1"), "2001:db8:1:2::/64");
    assert_eq!(key("2001:db8:1:2:ffff:ffff:ffff:ffff"), "2001:db8:1:2::/64");
    assert_ne!(key("2001:db8:1:3::1"), key("2001:db8:1:2::1"), "another /64");
    assert_eq!((key("198.51.100.7"), key("::ffff:198.51.100.7")), ("198.51.100.7".into(), "198.51.100.7".into()));
    // NAT64's well-known prefix: the IPv4 address it carries.
    assert_eq!(key("64:ff9b::c633:6407"), "198.51.100.7");
    assert_eq!(key("64:ff9b::c633:6408"), "198.51.100.8", "another IPv4 address, another key");
    assert_eq!(key("64:ff9b:1::c633:6407"), "64:ff9b:1::/64", "not the well-known /96");
    // Through the route's count: two addresses of one /64 share its limit.
    let r = crate::eth_prove::RateCounts::default();
    let t = 1_800_000_000_000;
    let req = |peer: &str| {
        let mut q = Request::post("/v1/eth/prove", b"{}");
        q.peer = Some(peer.parse().unwrap());
        q.client(&[])
    };
    assert!(r.take(&req("2001:db8:1:2::a"), t, 1, 10).is_ok());
    assert!(r.take(&req("2001:db8:1:2::b"), t, 1, 10).is_err(), "the same /64");
    assert!(r.take(&req("2001:db8:1:3::a"), t, 1, 10).is_ok(), "another /64");
}

/// The handles a test's hub serves: `proofs`, the source's finalized block
/// `finalized`, `settings`, and a budget of `reads` a minute.
fn handles(proofs: EthProofsFn, finalized: Option<u64>, settings: ProveSettings, reads: &ReadBudget) -> ProveSource {
    let reads = reads.clone();
    Arc::new(move || {
        Some(ProveHandles {
            proofs: proofs.clone(),
            finalized: Arc::new(move || finalized),
            window: Arc::new(|| ProofWindow::Covers),
            settings,
            reads: reads.clone(),
        })
    })
}

fn retry_after(r: &crate::api_mode::http::Response) -> Option<u64> {
    r.headers.iter().find(|(k, _)| k == "Retry-After").and_then(|(_, v)| v.parse().ok())
}

/// Waits out the last seconds of a minute, so a test's requests share one
/// of the budget's windows.
fn same_minute() {
    let ms = now_ms() % 60_000;
    if ms > 50_000 {
        std::thread::sleep(std::time::Duration::from_millis(60_500 - ms));
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

#[test]
fn api_mode_route_rate_limited_per_client() {
    let (_, number, _, _) = header();
    let hub = Hub::local();
    hub.set_views(views(true, true));
    let lim = Limits::of(&Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new()));
    let body = serde_json::to_vec(&request(EthBlockRef::Number(number), None)).unwrap();
    let post_from = |peer: &str, client: &str| {
        let mut r = Request::post("/v1/eth/prove", &body);
        r.peer = Some(peer.parse().unwrap());
        r.headers.push(("x-forwarded-for".into(), client.into()));
        crate::api_mode::routes::handle(&hub, &r, &lim)
    };
    let post = |client: &str| post_from("10.0.0.5", client);
    // No source yet: 503.
    let r = post("198.51.100.7");
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (503, Value::from("source_unavailable")));
    let settings = ProveSettings { per_minute: 100, per_day: 2, ..ProveSettings::default() };
    hub.set_eth_prove(handles(Arc::new(source), Some(number + 100), settings, &ReadBudget::new(300)));
    hub.set_trusted_proxies(vec!["10.0.0.5".parse().unwrap()]);
    for _ in 0..2 {
        let r = post("198.51.100.7");
        assert_eq!(r.status, 200, "{}", r.json());
        assert_eq!(r.json()["data"]["block"]["number"], number);
    }
    let r = post("198.51.100.7");
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (429, Value::from("rate_limited")));
    assert!(retry_after(&r).is_some_and(|s| s > 0 && s <= 86_400), "Retry-After to the next UTC day");
    assert_eq!(post("198.51.100.8").status, 200, "another client");
    // A proxy nobody listed: its forwarded addresses are one client, its own.
    for _ in 0..2 {
        assert_eq!(post_from("10.0.0.6", "198.51.100.9").status, 200);
    }
    let r = post_from("10.0.0.6", "198.51.100.10");
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (429, Value::from("rate_limited")));
}

/// From outside the node, a block older than EIP-2935's window below the
/// finalized block, or an account's older than the blocks the servers keep
/// state, is refused before any server is asked; one within both is
/// answered. The holder's own route has the source's limits alone.
#[test]
fn api_mode_refuses_old_blocks_before_any_server_read() {
    let (_, number, _, _) = header();
    let hub = Hub::local();
    hub.set_views(views(true, true));
    let calls = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counted = calls.clone();
    let proofs: EthProofsFn = Arc::new(move |a: &EthProofAsk| {
        counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        source(a)
    });
    let ask = |finalized: u64, keep: u64, slots: bool| {
        let mut settings = ProveSettings::default();
        settings.limits.state_keep_blocks = keep;
        hub.set_eth_prove(handles(proofs.clone(), Some(finalized), settings, &ReadBudget::new(300)));
        let req = request(EthBlockRef::Number(number), slots.then(slot_keys));
        let r = Request::post("/v1/eth/prove", &serde_json::to_vec(&req).unwrap());
        crate::eth_prove::api_mode_answer(&hub, &r).map(|_| ()).map_err(|e| (e.status, e.code))
    };
    let made = || calls.load(std::sync::atomic::Ordering::Relaxed);
    // More than 8,191 blocks below the finalized block: no server asked.
    assert_eq!(ask(number + 8_192, ETH_STATE_KEEP_BLOCKS, false), Err((409, "not_reachable")));
    assert_eq!(made(), 0);
    // An account older than the servers keep state: none asked either.
    assert_eq!(ask(number + 101, 100, true), Err((409, "state_not_held")));
    assert_eq!(made(), 0);
    // Within both: answered, the servers asked.
    assert_eq!(ask(number + 8_191, ETH_STATE_KEEP_BLOCKS, true), Ok(()));
    assert!(made() > 0);
    assert_eq!(ask(number + 100, 100, true), Ok(()));
    // The holder's own route takes the old block to the source.
    let before = made();
    let body = serde_json::to_vec(&request(EthBlockRef::Number(number), None)).unwrap();
    let own = crate::eth_prove::answer(&hub, &source, ProveLimits::default(), &body);
    assert_eq!(own.status, 200);
    assert_eq!(made(), before, "the own route's source isn't the counted one");
}

/// The node's reads for others: once a minute's are used, a request is
/// 429 `busy` with Retry-After and no server is asked, whoever asks; the
/// holder's own route, whose asks carry no budget, still reads.
#[test]
fn api_mode_budget_refuses_once_spent_and_the_node_still_reads() {
    let (_, number, _, _) = header();
    let hub = Hub::local();
    hub.set_views(views(true, true));
    let reads = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counted = reads.clone();
    // A source that reads its servers twice for each ask.
    let metered = move |a: &EthProofAsk| {
        take_reads(a, 2)?;
        counted.fetch_add(2, std::sync::atomic::Ordering::Relaxed);
        source(a)
    };
    let proofs: EthProofsFn = Arc::new(metered.clone());
    let budget = ReadBudget::new(5);
    hub.set_eth_prove(handles(proofs, Some(number + 100), ProveSettings::default(), &budget));
    let post = |client: &str| {
        let mut r =
            Request::post("/v1/eth/prove", &serde_json::to_vec(&request(EthBlockRef::Number(number), None)).unwrap());
        r.peer = Some(client.parse().unwrap());
        crate::api_mode::routes::handle(
            &hub,
            &r,
            &Limits::of(&Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new())),
        )
    };
    let made = || reads.load(std::sync::atomic::Ordering::Relaxed);
    same_minute();
    assert_eq!(post("198.51.100.1").status, 200);
    assert_eq!(post("198.51.100.2").status, 200);
    assert_eq!(made(), 4);
    // One read left, two asked: refused, none made.
    let r = post("198.51.100.3");
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (429, Value::from("busy")));
    assert!(retry_after(&r).is_some_and(|s| (1..=60).contains(&s)));
    assert_eq!(made(), 4);
    assert_eq!(budget.left_at(now_ms()), 1);
    budget.take(1).unwrap();
    // None left: refused before the source.
    let r = post("198.51.100.4");
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (429, Value::from("busy")));
    assert!(retry_after(&r).is_some());
    assert_eq!(made(), 4);
    // The node's own reads take nothing from it.
    let body = serde_json::to_vec(&request(EthBlockRef::Number(number), None)).unwrap();
    assert_eq!(crate::eth_prove::answer(&hub, &metered, ProveLimits::default(), &body).status, 200);
    assert_eq!(made(), 6);
    // More reads than a minute's: 409, try again shortly.
    let tiny = ReadBudget::new(1);
    let ask = EthProofAsk { budget: Some(tiny), ..EthProofAsk::default() };
    let e = take_reads(&ask, 2).unwrap_err();
    assert!(
        matches!(&e, PortError::Refused(m) if m.starts_with("not_reachable: ") && m.contains("try again shortly")),
        "{e:?}"
    );
}

/// Puts DEEP's account at block 64 and each fixture slot on the head as
/// proven facts expiring at `account` and `slots` (none for `None`).
fn hold_facts(v: &mut Views, account: Option<u64>, slots: Option<u64>) {
    use chain_exec::typed::{EthAccount, EthSlot};
    let (_, number, _, _) = header();
    let fx = fixtures();
    let a: [u8; 20] = unhex(s(&fx["proof"]["address"])).unwrap().try_into().unwrap();
    if let Some(e) = account {
        let rec = EthAccount { exists: 1, expires_ms: e, ..EthAccount::default() };
        typed::put(&mut v.head.state, &keys::eth_account(number, &a), &rec).unwrap();
    }
    if let Some(e) = slots {
        for k in slot_keys() {
            let rec = EthSlot { proven: 1, word: [1; 32], expires_ms: e };
            typed::put(&mut v.head.state, &keys::eth_slot(number, &a, &unhex32(&k).unwrap()), &rec).unwrap();
        }
    }
}

#[test]
fn a_held_fact_gets_no_steps() {
    let (_, number, _, _) = header();
    let mut v = views(true, true);
    let later = v.made_ms + 2 * 3_600_000;
    hold_facts(&mut v, Some(later), None);
    let req = request(EthBlockRef::Number(number), Some(slot_keys()));
    let p = prove(&v, None, &req, &source, ProveLimits::default()).unwrap();
    // The account is held: no STATE step, listed in `held`; the slots are
    // proved, each after its STORAGE steps.
    assert_eq!(p.held.len(), 1);
    assert_eq!((p.held[0].family.as_str(), p.held[0].expires_ms), ("EthAccount", later));
    assert!(!p.steps.is_empty() && p.steps.iter().all(|st| st.body["trie"].as_u64() == Some(2)), "STORAGE only");
    assert!(p.records.iter().all(|r| r.family == "EthSlot"));
    assert_eq!(p.steps[0].draft["envelope"]["header"]["nonce"], "0", "the first step takes the next nonce");
    assert!(p.account.is_some() && p.slots.is_some(), "the values still answered");
}

#[test]
fn every_fact_held_no_steps_and_no_reach() {
    let (rlp, number, _, _) = header();
    let f = chain_tx::eth_proof::header_fields(&rlp, &chain_tx::eth_proof::HEADER_ITEMS).unwrap();
    let above = Above { chain: chain_up(number + 2, &f.state_root), ..Above::default() };
    let mut v = views_with(true, &[&above.chain[2][..]]);
    let later = v.made_ms + 2 * 3_600_000;
    hold_facts(&mut v, Some(later), Some(later));
    let req = request(EthBlockRef::Number(number), Some(slot_keys()));
    let p = prove(&v, None, &req, &|a: &EthProofAsk| source_above(&above, a), ProveLimits::default()).unwrap();
    assert!(p.steps.is_empty(), "no fact to prove: the CHILD steps dropped too");
    assert!(p.records.is_empty() && p.fee_total.0 == 0);
    assert_eq!(p.held.len(), 1 + slot_keys().len());
    assert_eq!(p.reach.via, EthReachVia::Child, "the reach still says how the block is reached");
}

#[test]
fn a_fact_expiring_within_the_hour_is_proved_again() {
    let (_, number, _, _) = header();
    let mut v = views(true, true);
    let soon = v.made_ms + 30 * 60_000;
    hold_facts(&mut v, Some(soon), Some(soon));
    let req = request(EthBlockRef::Number(number), Some(slot_keys()));
    let p = prove(&v, None, &req, &source, ProveLimits::default()).unwrap();
    assert!(p.held.is_empty());
    assert_eq!(p.steps.first().map(|st| st.body["trie"].as_u64()), Some(Some(1)), "the account's STATE again");
    assert_eq!(p.records.iter().filter(|r| r.family == "EthSlot").count(), slot_keys().len());
}

/// eth-fixtures.json's `receipts`: a mainnet block's header and, for a few
/// transactions, the receipt's path in its receipts trie, the leaf last.
/// The first transaction whose receipt has a log: (header, its number, the
/// transaction's index, its path, the receipt).
fn receipt_fixture() -> (Vec<u8>, u64, u16, Vec<Vec<u8>>, chain_tx::eth_proof::Receipt) {
    let fx = fixtures();
    let r = &fx["receipts"];
    let rlp = unhex(s(&r["header"])).unwrap();
    let number = chain_tx::eth_proof::header_fields(&rlp, &chain_tx::eth_proof::HEADER_ITEMS).unwrap().number;
    let mut paths: Vec<(u16, Vec<Vec<u8>>)> = r["paths"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.parse().unwrap(), v.as_array().unwrap().iter().map(|n| unhex(s(n)).unwrap()).collect()))
        .collect();
    paths.sort();
    for (i, nodes) in paths {
        let node = chain_tx::eth_proof::decode(nodes.last().unwrap(), chain_tx::eth_proof::NODE_LEN_FIELD_MAX).unwrap();
        let receipt = chain_tx::eth_proof::value_receipt(node.items().unwrap()[1].as_str().unwrap()).unwrap();
        if !receipt.logs.is_empty() {
            return (rlp, number, i, nodes, receipt);
        }
    }
    panic!("no receipt with a log in the fixture");
}

fn log_request(number: u64, tx: &str, log: u16) -> EthProveRequest {
    EthProveRequest {
        signer: SIGNER.into(),
        principal: None,
        nonce: None,
        nonce_lane: 0,
        block: EthBlockRef::Number(number),
        prove: EthProveWhat::Log { tx: tx.into(), log },
    }
}

#[test]
fn a_logs_event_is_the_proved_receipts() {
    let (rlp, number, i, nodes, receipt) = receipt_fixture();
    let tx = format!("0x{}", "ab".repeat(32));
    let src = |_: &EthProofAsk| -> Result<EthProofInputs, PortError> {
        Ok(EthProofInputs {
            number,
            header: rlp.clone(),
            receipt: Some(node_api::ports::EthReceiptPath { tx_index: i, nodes: nodes.clone() }),
            ..EthProofInputs::default()
        })
    };
    let v = views_with(true, &[&rlp[..]]);
    let k = u16::try_from(receipt.logs.len() - 1).unwrap();
    let p = prove(&v, None, &log_request(number, &tx, k), &src, ProveLimits::default()).unwrap();
    let e = p.event.as_ref().expect("a log request's event");
    let want = &receipt.logs[usize::from(k)];
    assert_eq!((e.tx_hash.as_str(), e.tx_index, e.log_index), (tx.as_str(), i, k));
    assert_eq!(e.address, h(&want.address));
    assert_eq!(e.topics, want.topics.iter().map(h32).collect::<Vec<_>>());
    // The plan's EthLog is the event's: (block, txIndex, logIndex).
    assert_eq!(p.records.last().map(|r| r.key.clone()), Some(h(&keys::eth_log(number, i, k))));
    assert!(p.account.is_none() && p.slots.is_none());
    // A log the receipt doesn't have.
    let none = log_request(number, &tx, k + 1);
    let err = prove(&v, None, &none, &src, ProveLimits::default()).unwrap_err();
    assert_eq!((err.status, err.code), (422, "bad_request"));
    // A transaction the source doesn't know: refused as before.
    let unknown = |_: &EthProofAsk| -> Result<EthProofInputs, PortError> {
        Err(PortError::Refused(format!("no transaction {tx} on this source's chain")))
    };
    let err = prove(&v, None, &log_request(number, &tx, 0), &unknown, ProveLimits::default()).unwrap_err();
    assert_eq!((err.status, err.code), (422, "bad_request"));
    assert!(err.message.contains("no transaction"), "{}", err.message);
}

#[test]
fn a_given_nonce_starts_the_drafts() {
    // The page sends the nonce after the last one it sent while earlier
    // steps are pending: the drafts take it and the ones after it, not the
    // head state's next nonce.
    let (_, number, _, _) = header();
    let mut req = request(EthBlockRef::Number(number), Some(slot_keys()));
    req.nonce = Some(5);
    let p = prove(&views(true, true), None, &req, &source, ProveLimits::default()).unwrap();
    assert!(p.steps.len() >= 2);
    for (i, st) in p.steps.iter().enumerate() {
        assert_eq!(st.draft["envelope"]["header"]["nonce"], (5 + i).to_string(), "step {}", st.n);
    }
}

/// `block.state_oldest`: the source's finalized block less `[ethereum]
/// state_keep_blocks` (9,950 by default: reth's least prune distance,
/// 10,064 from its head, less the finalized block's lag), at least 0.
#[test]
fn state_oldest_is_the_sources_finalized_less_the_kept_blocks() {
    assert_eq!(ETH_STATE_KEEP_BLOCKS, 9_950);
    assert_eq!((eth_state_oldest(30_000, 9_950), eth_state_oldest(5, 9_950)), (20_050, 0));
    let (_, number, _, _) = header();
    let finalized = number + 20_000;
    let src = |a: &EthProofAsk| {
        source(a).map(|mut o| {
            o.finalized = finalized;
            o
        })
    };
    let req = request(EthBlockRef::Number(number), None);
    let v = views(true, true);
    let p = prove(&v, None, &req, &src, ProveLimits::default()).unwrap();
    assert_eq!(p.block.state_oldest, finalized - 9_950);
    let kept = ProveLimits { state_keep_blocks: 30_000, ..ProveLimits::default() };
    assert_eq!(prove(&v, None, &req, &src, kept).unwrap().block.state_oldest, 0, "never below 0");
    // The settings carry the config's value, with or without
    // `[chain.eth_prove]`.
    assert_eq!(ProveSettings::of(None, 500).limits.state_keep_blocks, 500);
    let section = ChainEthProveSection { slots_max: Some(2), ..ChainEthProveSection::default() };
    let s = ProveSettings::of(Some(&section), 500);
    assert_eq!((s.limits.slots, s.limits.state_keep_blocks), (2, 500));
}

/// A source whose servers no longer keep the block's state refuses
/// `state_not_held`: the route's 409 with its words, the block named.
#[test]
fn pruned_state_is_409_state_not_held() {
    let (_, number, _, _) = header();
    let req = request(EthBlockRef::Number(number), Some(slot_keys()));
    let v = views(true, true);
    let pruned = |_: &EthProofAsk| Err(PortError::Refused(format!("state_not_held: block {number}")));
    let e = prove(&v, None, &req, &pruned, ProveLimits::default()).unwrap_err();
    assert_eq!((e.status, e.code), (409, "state_not_held"));
    assert!(e.message.starts_with(ETH_STATE_NOT_HELD_WORDS), "{}", e.message);
    assert!(e.message.contains(&number.to_string()), "{}", e.message);
    let later = |_: &EthProofAsk| Err(PortError::Refused(format!("not_final: block {number} is above")));
    let e = prove(&v, None, &req, &later, ProveLimits::default()).unwrap_err();
    assert_eq!((e.status, e.code), (409, "not_final"));
    let other = |_: &EthProofAsk| Err(PortError::Refused("something else".into()));
    assert_eq!(prove(&v, None, &req, &other, ProveLimits::default()).unwrap_err().status, 422);
}

/// The local API's `eth/held` gets `data.stateOldest` from the node's own
/// source: null without one, and only on a 200 whose data is an object.
#[test]
fn eth_held_gets_the_sources_state_oldest() {
    let held = |data: Value| IdAnswer {
        status: 200,
        body: serde_json::to_vec(&serde_json::json!({ "read": { "height": 9 }, "data": data })).unwrap(),
    };
    let json = |a: &IdAnswer| serde_json::from_slice::<Value>(&a.body).unwrap();
    let open = serde_json::json!({ "newest": { "number": 30_000, "timestamp": 1 }, "historyWindow": 8191 });
    let a = with_state_oldest(held(open.clone()), Some(19_936), Some(ProofWindow::Covers));
    assert_eq!(json(&a)["data"]["stateOldest"], 19_936);
    assert_eq!(json(&a)["data"]["proofWindow"], "ok");
    assert_eq!(json(&a)["data"]["historyWindow"], 8191, "the rest unchanged");
    assert_eq!(json(&a)["read"]["height"], 9);
    let none = json(&with_state_oldest(held(open.clone()), None, None));
    assert!(none["data"]["stateOldest"].is_null() && none["data"]["proofWindow"].is_null());
    // A source whose servers refuse state at the finalized block: `short`.
    let short = json(&with_state_oldest(held(open), Some(19_936), Some(ProofWindow::Short)));
    assert_eq!(short["data"]["proofWindow"], "short");
    // Before the Ethereum input opens (data null), and a refusal: as given.
    let closed = held(Value::Null);
    assert_eq!(with_state_oldest(closed.clone(), Some(1), Some(ProofWindow::Short)), closed);
    let refused = IdAnswer::error(404, "not_found", "no such route");
    assert_eq!(with_state_oldest(refused.clone(), Some(1), Some(ProofWindow::Short)), refused);
    // The node's source: its finalized block less the kept blocks.
    assert_eq!(state_oldest_now(None), None);
    let with = |finalized: Option<u64>| -> ProveSource {
        handles(Arc::new(source), finalized, ProveSettings::default(), &ReadBudget::new(1))
    };
    assert_eq!(state_oldest_now(Some(&with(Some(30_000)))), Some(30_000 - ETH_STATE_KEEP_BLOCKS));
    assert_eq!(crate::eth_prove::proof_window_now(Some(&with(Some(30_000)))), Some(ProofWindow::Covers));
    assert_eq!(crate::eth_prove::proof_window_now(None), None);
    assert_eq!(state_oldest_now(Some(&with(None))), None, "no finalized block yet");
    let none: ProveSource = Arc::new(|| None);
    assert_eq!(state_oldest_now(Some(&none)), None, "no source yet");
}
