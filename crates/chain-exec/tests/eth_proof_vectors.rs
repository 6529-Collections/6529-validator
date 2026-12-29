//! Rule version 13's reading by proof against its vectors (P61 "Reading
//! Ethereum by proof: rule version 13", vectors-eth.json
//! over eth-fixtures.json): 0x0D02's handler on real mainnet tries (an
//! account in two steps, four storage slots, a receipt's logs, an ABSENT
//! index), each verifier refusal on crafted tries, the handler's checks 1 to
//! 4 and the replacement rule; a 6,113-byte receipt leaf in three parts, its
//! records after each; 0x0D01 by CHILD and by HISTORY with each refusal; and
//! ETH_PROOF_END's five cases. Each step writes and deletes exactly the
//! vectors' records, and refusals write nothing. Queue records are compared
//! by count: the reference keeps its queue apart.

use chain_exec::eth::proof::{self, HISTORY_CONTRACT};
use chain_exec::eth::proof_end;
use chain_exec::handlers::Cx;
use chain_exec::meter::Meter;
use chain_exec::typed::{self, EthAccount, EthHeader, EthLog, EthSlot, SOURCE_HEAD, SOURCE_PROVEN};
use chain_exec::{Block, Fail, Params, Signer};
use chain_state::keys::{self, family_of};
use chain_state::queue::{self, EXPIRY};
use chain_state::queue::{Item, ETH_PROOF_END};
use chain_state::state::{Diff, StateScan, StateView};
use chain_state::{Overlay, State};
use chain_tx::eth_ops::{check_checkpoint, check_input, ExternalCheckpointSubmit, ExternalInputSubmit};
use chain_tx::eth_proof as ep;
use chain_tx::hash::{hex, keccak256, unhex, unhex32, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids::NETWORK_ID_CHAIN_1;
use chain_tx::rules::{EthStart, Rules};
use serde_json::Value;

const NOW: u64 = 1_765_065_600_000;
const DAY: u64 = 86_400_000;
const KEEP: u64 = 604_800_000;
const PROVER: [u8; 20] = [0xa1; 20];

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../chain-tx/vectors/spec/vectors-eth.json")).unwrap()
}

fn fixtures() -> Value {
    serde_json::from_str(include_str!("../../chain-tx/vectors/spec/eth-fixtures.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v}"))
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(s(v)).unwrap()
}

/// A copy of a state, through its entries.
fn copy(st: &State) -> State {
    let d: Diff = st.range(&[], None, usize::MAX).unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect();
    let mut out = State::new();
    out.apply(&d).unwrap();
    out
}

fn rules() -> Rules {
    Rules::eth_input_preview(NETWORK_ID_CHAIN_1, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 })
}

fn input_body(b: &Value) -> ExternalInputSubmit {
    ExternalInputSubmit {
        trie: n(&b["trie"]) as u8,
        number: n(&b["number"]),
        account: bytes(&b["account"]).try_into().unwrap(),
        key: unhex32(s(&b["key"])).unwrap(),
        skip: n(&b["skip"]) as u8,
        nodes: b["nodes"].as_array().unwrap().iter().map(bytes).collect(),
        log_pos: n(&b["logPos"]) as u16,
        line: n(&b["line"]) as u16,
        last: n(&b["last"]) as u8,
    }
}

fn checkpoint_body(b: &Value) -> ExternalCheckpointSubmit {
    ExternalCheckpointSubmit {
        header: bytes(&b["header"]),
        via: n(&b["via"]) as u8,
        child: bytes(&b["child"]),
        anchor: n(&b["anchor"]),
    }
}

/// A header held as the reference's `held` puts it.
fn held(st: &mut State, raw: &[u8], source: u8, added: u64) -> u64 {
    let f = ep::header_fields(raw, &ep::HEADER_ITEMS).unwrap();
    let h = EthHeader {
        hash: keccak256(raw),
        state_root: f.state_root,
        receipts_root: f.receipts_root,
        timestamp: f.timestamp,
        source,
        added_ms: added,
        next: 0,
    };
    typed::put(st, &keys::eth_header(f.number), &h).unwrap();
    f.number
}

/// What a step did: its code and detail, the records of group 0x0E it
/// wrote (hex key to hex value) and deleted, and the queue items it added.
#[derive(Debug, PartialEq, Eq)]
struct Ran {
    code: u64,
    detail: u64,
    writes: std::collections::BTreeMap<String, String>,
    deletes: Vec<String>,
    queued: usize,
}

/// Step 6 and the handler of 0x0D02, as one case.
fn run_input(st: &mut State, b: &ExternalInputSubmit, now: u64, r: &Rules) -> Ran {
    let verdict = check_input(b, r).map_err(Fail::Rule).map(|()| {
        let p = Params::new(r.clone());
        let header = TxHeader::default();
        let signer = Signer::Wallet { address: PROVER };
        let block = Block { height: 7, time_ms: now };
        let meter = Meter::unlimited();
        let no_tdh = chain_exec::tdh::HeldLists::new();
        let cx = Cx {
            header: &header,
            tx_id: &[0x33; 32],
            signer: &signer,
            block: &block,
            params: &p,
            tdh: &no_tdh,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut o = Overlay::new(&*st);
        let r = proof::input(&mut o, &cx, b);
        (r, o.into_diff())
    });
    finish(st, verdict)
}

fn finish(st: &mut State, verdict: Result<(Result<(), Fail>, Diff), Fail>) -> Ran {
    let (code, detail, diff) = match verdict {
        Ok((Ok(()), diff)) => (0, 0, Some(diff)),
        Ok((Err(Fail::Rule(r)), _)) | Err(Fail::Rule(r)) => (u64::from(r.code), u64::from(r.detail), None),
        Ok((Err(Fail::Stop(e)), _)) | Err(Fail::Stop(e)) => panic!("{e:?}"),
    };
    let (writes, deletes, queued) = diffs_of(st, diff);
    Ran { code, detail, writes, deletes, queued }
}

fn diffs_of(st: &mut State, diff: Option<Diff>) -> (std::collections::BTreeMap<String, String>, Vec<String>, usize) {
    let mut writes = std::collections::BTreeMap::new();
    let mut deletes = Vec::new();
    let mut queued = 0;
    let Some(diff) = diff else { return (writes, deletes, queued) };
    for (k, v) in &diff {
        let fam = family_of(k).unwrap();
        if fam == keys::family::QUEUE_ITEM && v.is_some() {
            queued += 1;
        }
        if fam >> 8 != 0x0E {
            continue;
        }
        match v {
            Some(v) => {
                writes.insert(hex(k), hex(v));
            }
            None => deletes.push(hex(k)),
        }
    }
    deletes.sort();
    st.apply(&diff).unwrap();
    (writes, deletes, queued)
}

/// The vector's code, detail, writes and deletes.
fn want(c: &Value) -> (u64, u64, std::collections::BTreeMap<String, String>, Vec<String>) {
    let writes = c["writes"].as_object().map_or_else(Default::default, |m| {
        m.iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect::<std::collections::BTreeMap<_, _>>()
    });
    let mut deletes: Vec<String> =
        c["deletes"].as_array().map_or_else(Vec::new, |d| d.iter().map(|x| s(x).to_string()).collect());
    deletes.sort();
    (n(&c["code"]), c["detail"].as_u64().unwrap_or(0), writes, deletes)
}

fn check(name: &str, got: &Ran, c: &Value) {
    let (code, detail, writes, deletes) = want(c);
    assert_eq!((got.code, got.detail), (code, detail), "{name}");
    assert_eq!(got.writes, writes, "{name}: writes");
    assert_eq!(got.deletes, deletes, "{name}: deletes");
    if code != 0 {
        assert_eq!(got.queued, 0, "{name}: a refusal queues nothing");
    }
}

#[test]
fn an_account_its_storage_and_the_same_step_again() {
    let v = vectors();
    let a = &v["verifier"]["account"];
    let r = rules();
    let mut st = State::new();
    held(&mut st, &bytes(&a["header"]), SOURCE_HEAD, NOW);
    for c in a["cases"].as_array().unwrap() {
        let name = s(&c["name"]);
        // A case on a fresh state runs on one that holds the header alone.
        let mut fresh = State::new();
        let on = if name.contains("on a fresh state") {
            held(&mut fresh, &bytes(&a["header"]), SOURCE_HEAD, NOW);
            &mut fresh
        } else {
            &mut st
        };
        let got = run_input(on, &input_body(&c["body"]), NOW, &r);
        check(name, &got, c);
        assert_eq!(got.queued, got.writes.len(), "{name}: an item for each new record");
    }
    // The account's fact as the vectors give it.
    let f = &a["fact"];
    let acct: [u8; 20] = bytes(&a["address"]).try_into().unwrap();
    let rec = typed::get::<EthAccount, _>(&st, &keys::eth_account(n(&a["number"]), &acct)).unwrap();
    assert_eq!((rec.exists, rec.nonce, rec.expires_ms), (1, n(&f["nonce"]), n(&f["expiresMs"])));
    assert_eq!(u128::from_be_bytes(rec.balance[16..].try_into().unwrap()), u128::from(n(&f["balance"])));
    // And as chain_exec::eth::facts reads it for a later operation.
    let fact = chain_exec::eth::facts::eth_account(&st, n(&a["number"]), &acct).unwrap().unwrap();
    assert_eq!(fact, rec);
    assert_eq!(chain_exec::eth::facts::eth_account(&st, 1, &acct).unwrap(), None);
}

/// `verifier.deepAccount` (spec round 3): a crafted nine-node path,
/// 3,919 bytes. The whole path in one step is refused at its seventh node
/// (0x0109, field 6, item 7: past maxEthStepBytes), and step 2 alone, with
/// no EthStep at depth 6, at its start (0x1002, field 5). Then step 1, six
/// full branches, ends at depth 6 (CONTINUE), and step 2 is PRESENT.
#[test]
fn a_deep_account_in_two_steps() {
    let v = vectors();
    let d = &v["verifier"]["deepAccount"];
    let r = rules();
    let mut st = State::new();
    let state_root: B32 = bytes(&d["stateRoot"]).try_into().unwrap();
    let header = EthHeader {
        hash: keccak256(b"deep"),
        state_root,
        receipts_root: ZERO32,
        timestamp: 1_700_000_000,
        source: SOURCE_HEAD,
        added_ms: NOW,
        next: 0,
    };
    typed::put(&mut st, &keys::eth_header(n(&d["number"])), &header).unwrap();
    let sizes: Vec<u64> = d["nodeBytes"].as_array().unwrap().iter().map(n).collect();
    let cases = d["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        let name = s(&c["name"]);
        let b = input_body(&c["body"]);
        // The first six nodes are full branches, a nibble each: a step
        // from depth `skip` starts at node `skip`.
        let at = usize::from(b.skip);
        let want: Vec<u64> = sizes[at..at + b.nodes.len()].to_vec();
        assert_eq!(b.nodes.iter().map(|x| x.len() as u64).collect::<Vec<_>>(), want, "{name}: the nodes");
        check(name, &run_input(&mut st, &b, NOW, &r), c);
    }
}

#[test]
fn a_receipts_logs_and_an_absent_index() {
    let v = vectors();
    let rc = &v["verifier"]["receipts"];
    let r = rules();
    let mut st = State::new();
    let number = held(&mut st, &bytes(&rc["header"]), SOURCE_HEAD, NOW);
    for c in rc["cases"].as_array().unwrap() {
        check(s(&c["name"]), &run_input(&mut st, &input_body(&c["body"]), NOW, &r), c);
    }
    let lg = chain_exec::eth::facts::eth_log(&st, number, 3, 1).unwrap().unwrap();
    assert_eq!(lg.status, 1);
}

#[test]
fn each_verifier_refusal() {
    let v = vectors();
    let a = &v["verifier"]["account"];
    let r = rules();
    // The account's state after its cases, as the reference's refusals
    // start from it.
    let mut base = State::new();
    held(&mut base, &bytes(&a["header"]), SOURCE_HEAD, NOW);
    for c in a["cases"].as_array().unwrap() {
        run_input(&mut base, &input_body(&c["body"]), NOW, &r);
    }
    let cases = v["verifier"]["refusals"].as_array().unwrap();
    let control = input_body(&cases[0]["body"]);
    for c in cases {
        let name = s(&c["name"]);
        let b = input_body(&c["body"]);
        let root = if name.starts_with("rule 3: the first node does not hash") {
            keccak256(b"x")
        } else if name.starts_with("rule 3: no node, and the root is not") {
            keccak256(&control.nodes[0])
        } else if name.starts_with("rule 3: no node under the empty trie") {
            ep::empty_trie()
        } else {
            keccak256(&b.nodes[0])
        };
        let mut st = copy(&base);
        let synth = EthAccount { exists: 1, storage_root: root, expires_ms: NOW + DAY, ..EthAccount::default() };
        typed::put(&mut st, &keys::eth_account(b.number, &b.account), &synth).unwrap();
        check(name, &run_input(&mut st, &b, NOW, &r), c);
    }
}

#[test]
fn the_handlers_checks_and_the_replacement_rule() {
    let v = vectors();
    let a = &v["verifier"]["account"];
    let raw = bytes(&a["header"]);
    let cases = v["verifier"]["handler"].as_array().unwrap();
    let r = rules();
    let mut base = State::new();
    held(&mut base, &raw, SOURCE_HEAD, NOW);
    let horizon = Rules { eth_known_until: ep::header_fields(&raw, &ep::HEADER_ITEMS).unwrap().timestamp, ..r.clone() };
    let frozen = Rules { eth_input_frozen: 1, ..r.clone() };
    let go = |c: &Value, st: &mut State, now: u64, rr: &Rules| {
        let got = run_input(st, &input_body(&c["body"]), now, rr);
        check(s(&c["name"]), &got, c);
        got
    };
    go(&cases[0], &mut copy(&base), NOW, &frozen);
    go(&cases[1], &mut State::new(), NOW, &r);
    go(&cases[2], &mut copy(&base), NOW, &horizon);
    go(&cases[3], &mut copy(&base), NOW, &r);
    go(&cases[4], &mut copy(&base), NOW, &r);
    // Steps 1 and 2 of the account, then step 2 again: a second before its
    // expiresMs it writes and queues nothing; at it, it replaces the fact
    // and queues an item of its own.
    let mut st = copy(&base);
    let steps = a["cases"].as_array().unwrap();
    run_input(&mut st, &input_body(&steps[0]["body"]), NOW, &r);
    run_input(&mut st, &input_body(&steps[1]["body"]), NOW, &r);
    let early = go(&cases[5], &mut st, NOW + KEEP - 1_000, &r);
    assert_eq!(early.queued, 0);
    let at = go(&cases[6], &mut st, NOW + KEEP, &r);
    assert_eq!(at.queued, 1);
}

#[test]
fn a_leaf_in_three_parts() {
    let v = vectors();
    let lp = &v["leafParts"];
    let r = rules();
    let mut st = State::new();
    let number = held(&mut st, &bytes(&lp["header"]), SOURCE_HEAD, NOW);
    let parts = lp["parts"].as_array().unwrap();
    for (i, c) in parts.iter().enumerate() {
        let got = run_input(&mut st, &input_body(&c["body"]), NOW, &r);
        check(s(&c["name"]), &got, c);
        // An item for the walk's EthStep, the leaf's record (once), and the
        // log; none for the parts after the first.
        assert_eq!(got.queued, usize::from(i != 2), "{}", s(&c["name"]));
    }
    let lg = chain_exec::eth::facts::eth_log(&st, number, 104, n(&lp["logPos"]) as u16).unwrap().unwrap();
    assert_eq!(lg.status, 1);
    // A MIDDLE part with no record: 0x1102, field 9, nothing written.
    let mut fresh = State::new();
    held(&mut fresh, &bytes(&lp["header"]), SOURCE_HEAD, NOW);
    let middle = input_body(&parts[2]["body"]);
    let got = run_input(&mut fresh, &middle, NOW, &r);
    assert_eq!((got.code, got.detail, got.writes.len()), (0x1102, 9 << 16, 0));
    // A restart: the FIRST part again a second later keeps expiresMs and
    // queues nothing.
    let mut st = State::new();
    held(&mut st, &bytes(&lp["header"]), SOURCE_HEAD, NOW);
    run_input(&mut st, &input_body(&parts[0]["body"]), NOW, &r);
    let first = input_body(&parts[1]["body"]);
    assert_eq!(run_input(&mut st, &first, NOW, &r).queued, 1);
    let again = run_input(&mut st, &first, NOW + 1_000, &r);
    assert_eq!((again.code, again.queued), (0, 0));
    let restart = lp["refusals"].as_array().unwrap().iter().find(|c| s(&c["name"]).starts_with("a restart")).unwrap();
    let lk = keys::eth_leaf(&PROVER, number, 104, n(&lp["logPos"]) as u16);
    let rec = typed::get::<chain_exec::typed::EthLeaf, _>(&st, &lk).unwrap();
    assert_eq!(rec.expires_ms, n(&restart["expiresMs"]), "the first part's expiresMs");
}

/// The leaf parser's refusals of a receipt that fits no leaf rule: one with
/// no log, and a whole leaf sent as a FIRST part.
#[test]
fn a_receipt_with_no_log_and_a_whole_leaf_as_a_first_part() {
    let v = vectors();
    let fx = fixtures();
    let rc = &fx["receipts"];
    let r = rules();
    for c in v["leafParts"]["refusals"].as_array().unwrap().iter().filter(|c| c.get("txIndex").is_some()) {
        let name = s(&c["name"]);
        let mut st = State::new();
        let number = held(&mut st, &bytes(&rc["header"]), SOURCE_HEAD, NOW);
        let idx = n(&c["txIndex"]);
        let nodes: Vec<Vec<u8>> = rc["paths"][idx.to_string()].as_array().unwrap().iter().map(bytes).collect();
        let mut key = ZERO32;
        key[24..].copy_from_slice(&idx.to_be_bytes());
        let walk = ExternalInputSubmit {
            trie: ep::trie::RECEIPTS,
            number,
            key,
            nodes: nodes[..nodes.len() - 1].to_vec(),
            ..ExternalInputSubmit::default()
        };
        assert_eq!(run_input(&mut st, &walk, NOW, &r).code, 0, "{name}: the walk");
        let leaf = nodes.last().unwrap().clone();
        assert_eq!(hex(&keccak256(&leaf)), s(&c["partHash"]), "{name}");
        let part = ExternalInputSubmit {
            trie: ep::trie::RECEIPT_LEAF,
            skip: n(&c["skip"]) as u8,
            nodes: vec![leaf],
            last: ep::part::FIRST,
            ..walk.clone()
        };
        let got = run_input(&mut st, &part, NOW, &r);
        assert_eq!((got.code, got.detail, got.writes.len()), (n(&c["code"]), n(&c["detail"]), 0), "{name}");
    }
}

/// Step 6 and the handler of 0x0D01, as one case.
fn run_checkpoint(st: &mut State, b: &ExternalCheckpointSubmit, now: u64, r: &Rules) -> Ran {
    let verdict = check_checkpoint(b, r).map_err(Fail::Rule).map(|()| {
        let p = Params::new(r.clone());
        let header = TxHeader::default();
        let signer = Signer::Wallet { address: PROVER };
        let block = Block { height: 7, time_ms: now };
        let meter = Meter::unlimited();
        let no_tdh = chain_exec::tdh::HeldLists::new();
        let cx = Cx {
            header: &header,
            tx_id: &[0x33; 32],
            signer: &signer,
            block: &block,
            params: &p,
            tdh: &no_tdh,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut o = Overlay::new(&*st);
        let r = proof::checkpoint(&mut o, &cx, b);
        (r, o.into_diff())
    });
    finish(st, verdict)
}

#[test]
fn checkpoints_by_child_and_by_history() {
    let v = vectors();
    let cases = v["checkpoint"].as_array().unwrap();
    let r = rules();
    let raw = bytes(&cases[0]["body"]["header"]);
    let child = bytes(&cases[0]["body"]["child"]);
    let m = ep::header_fields(&raw, &ep::HEADER_ITEMS).unwrap().number;
    let mut st = State::new();
    held(&mut st, &child, SOURCE_HEAD, NOW);
    let mut both = copy(&st);
    held(&mut both, &raw, SOURCE_HEAD, NOW);
    let anchor = m + 100;
    let mut slot = ZERO32;
    slot[24..].copy_from_slice(&(m % 8_191).to_be_bytes());
    let fact = |word: B32| EthSlot { proven: 1, word, expires_ms: NOW + DAY };
    let mut hs = State::new();
    typed::put(&mut hs, &keys::eth_slot(anchor, &HISTORY_CONTRACT, &slot), &fact(keccak256(&raw))).unwrap();
    let mut bad = State::new();
    typed::put(&mut bad, &keys::eth_slot(anchor, &HISTORY_CONTRACT, &slot), &fact([1; 32])).unwrap();
    let horizon = Rules { eth_known_until: ep::header_fields(&raw, &ep::HEADER_ITEMS).unwrap().timestamp, ..r.clone() };
    let frozen = Rules { eth_input_frozen: 1, ..r.clone() };
    let states: Vec<(State, &Rules)> = vec![
        (copy(&st), &r),
        (State::new(), &r),
        (both, &r),
        (copy(&st), &r),
        (copy(&st), &r),
        (copy(&st), &r),
        (copy(&hs), &r),
        (copy(&hs), &r),
        (State::new(), &r),
        (bad, &r),
        (copy(&st), &horizon),
        (copy(&st), &frozen),
    ];
    assert_eq!(states.len(), cases.len());
    for (c, (mut st, rr)) in cases.iter().zip(states) {
        let name = s(&c["name"]);
        let got = run_checkpoint(&mut st, &checkpoint_body(&c["body"]), NOW, rr);
        check(name, &got, c);
        if got.code == 0 {
            assert_eq!(got.queued, 1, "{name}: its ETH_PROOF_END");
            let h = typed::get::<EthHeader, _>(&st, &keys::eth_header(m)).unwrap();
            assert_eq!((h.source, h.added_ms, h.next), (SOURCE_PROVEN, NOW, 0));
        }
    }
}

fn end_item(key: &[u8], due: u64) -> Item {
    Item { kind: ETH_PROOF_END, due_time: due, object_ref: ZERO32, data: key.to_vec() }
}

fn put_log(st: &mut State, key: &[u8], word: u8, expires: u64) {
    typed::put(st, key, &EthLog { status: 1, log_hash: [word; 32], expires_ms: expires }).unwrap();
}

/// ETH_PROOF_END's five cases, as the vectors run them.
#[test]
fn the_items_five_cases() {
    let v = vectors();
    let want: Vec<&Value> = v["proofEnd"].as_array().unwrap().iter().collect();
    let r = rules();
    let k = keys::eth_log(26_000_000, 5, 0);
    let item = end_item(&k, NOW + KEEP);
    let mut st = State::new();
    put_log(&mut st, &k, 7, NOW + KEEP);
    // Case 3: due, deleted.
    let mut a = copy(&st);
    assert_eq!(proof_end::run(&mut a, &item, NOW + KEEP, &r).unwrap(), n(&want[0]["case"]) as u8);
    assert!(a.get(&k).unwrap().is_none());
    // Case 1: gone.
    assert_eq!(proof_end::run(&mut State::new(), &item, NOW + KEEP, &r).unwrap(), n(&want[1]["case"]) as u8);
    // Case 2: a committed head in a header's place.
    let hk = keys::eth_header(26_000_100);
    let header = |source: u8| EthHeader { hash: [1; 32], timestamp: 1, source, added_ms: NOW, ..EthHeader::default() };
    let mut head = State::new();
    typed::put(&mut head, &hk, &header(SOURCE_HEAD)).unwrap();
    assert_eq!(proof_end::run(&mut head, &end_item(&hk, NOW + KEEP), NOW + KEEP, &r).unwrap(), 2);
    assert_eq!(n(&want[2]["case"]), 2);
    // Case 4: a recorded header after a release doubled the keep time adds
    // itself again, due at the new expiry; its price is 16,100.
    let mut pr = State::new();
    typed::put(&mut pr, &hk, &header(SOURCE_PROVEN)).unwrap();
    let doubled = Rules { eth_proof_keep_ms: 2 * KEEP, ..r.clone() };
    assert_eq!(proof_end::run(&mut pr, &end_item(&hk, NOW + KEEP), NOW + KEEP, &doubled).unwrap(), 4);
    let (_, _, again) = queue::next_due(&mut pr, EXPIRY, u64::MAX).unwrap().expect("the item added again");
    assert_eq!((again.kind, again.due_time, again.data), (ETH_PROOF_END, n(&want[3]["dueTime"]), hk.clone()));
    assert_eq!((proof_end::case_cost(4), proof_end::case_cost(3)), (16_100, 8_700));
    assert_eq!((proof_end::fit_cost(&end_item(&hk, 0)), proof_end::fit_cost(&item)), (16_100, 8_700));
    // Case 5: a record replaced from its expiresMs on: the old item ends.
    let mut rp = copy(&st);
    put_log(&mut rp, &k, 8, NOW + 2 * KEEP);
    assert_eq!(proof_end::run(&mut rp, &item, NOW + KEEP + 1, &r).unwrap(), n(&want[4]["case"]) as u8);
    assert!(rp.get(&k).unwrap().is_some());
    // The old item runs after the new record is due: case 3, then the new
    // item finds it gone, case 1.
    let mut late = copy(&st);
    put_log(&mut late, &k, 8, NOW + 2 * KEEP);
    let c3 = proof_end::run(&mut late, &item, NOW + 2 * KEEP, &r).unwrap();
    let c1 = proof_end::run(&mut late, &end_item(&k, NOW + 2 * KEEP), NOW + 2 * KEEP, &r).unwrap();
    let pair: Vec<u64> = want[5]["cases"].as_array().unwrap().iter().map(n).collect();
    assert_eq!(vec![u64::from(c3), u64::from(c1)], pair);
}

/// The facts' reads see nothing before a proof and the record after it.
#[test]
fn the_facts_reads() {
    let mut st = State::new();
    assert_eq!(chain_exec::eth::facts::eth_head(&st).unwrap(), None);
    assert_eq!(chain_exec::eth::facts::eth_slot(&st, 5, &[1; 20], &[2; 32]).unwrap(), None);
    typed::put(&mut st, &keys::eth_slot(5, &[1; 20], &[2; 32]), &EthSlot { proven: 1, word: ZERO32, expires_ms: 9 })
        .unwrap();
    assert_eq!(chain_exec::eth::facts::eth_slot(&st, 5, &[1; 20], &[2; 32]).unwrap(), Some(ZERO32));
    assert_eq!(chain_exec::eth::facts::read_price(&rules()), (3_700, 2_400));
}

// ------------------------------------------------- proofMore

/// `proofMore`'s synthetic block number, its storage slot and account.
const SYNTH: u64 = 26_000_000;

fn len_prefix(n: usize, base: u8) -> Vec<u8> {
    if n <= 55 {
        return vec![base + n as u8];
    }
    let b = (n as u64).to_be_bytes();
    let lead = b.iter().position(|&x| x != 0).unwrap_or(7);
    let mut out = vec![base + 55 + (8 - lead) as u8];
    out.extend_from_slice(&b[lead..]);
    out
}

/// RLP of a string in shortest form.
fn senc(b: &[u8]) -> Vec<u8> {
    if b.len() == 1 && b[0] < 0x80 {
        return b.to_vec();
    }
    let mut out = len_prefix(b.len(), 0x80);
    out.extend_from_slice(b);
    out
}

/// RLP of a list of encoded items.
fn lenc(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.concat();
    let mut out = len_prefix(body.len(), 0xC0);
    out.extend(body);
    out
}

/// The reference's `a_log(n)`: address 0xa5.., topics 0x01.. to n, data 01 02.
fn a_log(topics: u8) -> Vec<u8> {
    let t: Vec<Vec<u8>> = (1..=topics).map(|i| senc(&[i; 32])).collect();
    lenc(&[senc(&[0xa5; 20]), lenc(&t), senc(&[1, 2])])
}

/// The reference's `synth_leaf`: a receipt's leaf of path (8, 0), built byte
/// by byte; `gas` is the gas item's bytes.
fn synth_leaf(logs: &[Vec<u8>], status: &[u8], gas: &[u8]) -> Vec<u8> {
    let payload: Vec<u8> = logs.concat();
    let mut logs_item = len_prefix(payload.len(), 0xC0);
    logs_item.extend(payload);
    let mut rec_payload = status.to_vec();
    rec_payload.extend_from_slice(gas);
    rec_payload.extend_from_slice(&[0xB9, 0x01, 0x00]);
    rec_payload.extend([0u8; 256]);
    rec_payload.extend(logs_item);
    let mut rec = len_prefix(rec_payload.len(), 0xC0);
    rec.extend(rec_payload);
    let mut val_item = len_prefix(rec.len(), 0x80);
    val_item.extend(rec);
    // compact_encode([8, 0], leaf): even, flag 0x20.
    let mut body = senc(&[0x20, 0x80]);
    body.extend(val_item);
    let mut out = len_prefix(body.len(), 0xC0);
    out.extend(body);
    out
}

/// The reference's `synth_block`: a held header whose receipts trie is
/// `leaf` alone.
fn synth_block(st: &mut State, leaf: &[u8]) {
    let h = EthHeader {
        hash: keccak256(format!("synthetic {SYNTH}").as_bytes()),
        state_root: ZERO32,
        receipts_root: keccak256(leaf),
        timestamp: 1_700_000_000,
        source: SOURCE_HEAD,
        added_ms: NOW,
        next: 0,
    };
    typed::put(st, &keys::eth_header(SYNTH), &h).unwrap();
}

/// `proofMore.verifier`: crafted storage tries under an account fact the
/// vectors choose (an embedded leaf walked in place, an extension that
/// leaves the path, a leaf of a path's prefix, and each refusal).
#[test]
fn more_of_the_verifier() {
    let v = vectors();
    let r = rules();
    let cases = v["proofMore"]["verifier"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for c in cases {
        let name = s(&c["name"]);
        let b = input_body(&c["body"]);
        let root = unhex32(s(&c["storageRoot"])).unwrap();
        let mut st = State::new();
        let h = EthHeader {
            hash: keccak256(b"h"),
            state_root: ZERO32,
            receipts_root: ZERO32,
            timestamp: 1_700_000_000,
            source: SOURCE_HEAD,
            added_ms: NOW,
            next: 0,
        };
        typed::put(&mut st, &keys::eth_header(b.number), &h).unwrap();
        let fact = EthAccount { exists: 1, storage_root: root, expires_ms: NOW + DAY, ..EthAccount::default() };
        typed::put(&mut st, &keys::eth_account(b.number, &b.account), &fact).unwrap();
        if b.skip == 1 {
            let path = ep::path_storage(&b.key);
            let step = chain_exec::typed::EthStep { node_hash: keccak256(&b.nodes[0]), expires_ms: NOW + DAY };
            typed::put(&mut st, &keys::eth_step(&ep::step_key(&root, 1, &path[..1])), &step).unwrap();
        }
        check(name, &run_input(&mut st, &b, NOW, &r), c);
    }
}

/// `proofMore.receipts`: real receipts of types 0, 1, 3 and 4, and
/// one-transaction blocks of crafted receipts (a status of 0x02, a log of
/// five topics).
#[test]
fn more_receipts() {
    let v = vectors();
    let fx = fixtures();
    let r = rules();
    let cases = v["proofMore"]["receipts"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let name = s(&c["name"]);
        let b = input_body(&c["body"]);
        let mut st = State::new();
        match c.get("receiptsRoot") {
            Some(root) => {
                assert_eq!(hex(&keccak256(&b.nodes[0])), s(root), "{name}: a one-node trie");
                synth_block(&mut st, &b.nodes[0]);
            }
            None => {
                let raw = ["receipts", "child", "type1", "leaf"]
                    .iter()
                    .map(|k| bytes(&fx[k]["header"]))
                    .find(|raw| ep::header_fields(raw, &ep::HEADER_ITEMS).unwrap().number == b.number)
                    .unwrap_or_else(|| panic!("{name}: no fixture header"));
                held(&mut st, &raw, SOURCE_HEAD, NOW);
            }
        }
        check(name, &run_input(&mut st, &b, NOW, &r), c);
    }
}

/// `proofMore.leaf`: the parser in parts on crafted leaves: a wanted log
/// of five topics, a gas item of 0x81 0x05, 4-byte length fields whose
/// sums hold, 69,536 logs where `item` stays at 65,535, and rule 18 with a
/// live EthLog (kept) and a due one (replaced).
#[test]
fn more_of_the_leaf_in_parts() {
    let v = vectors();
    let r = rules();
    let cases = v["proofMore"]["leaf"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    let lg = a_log(5);
    let leaf5 = synth_leaf(&[a_log(1), lg.clone()], &[1], &[5]);
    let leafn = synth_leaf(&[a_log(1)], &[1], &[0x81, 0x05]);
    // A receipt whose logs are 2^24 bytes: only its front and a log.
    let l24: usize = 1 << 24;
    let rr = 1 + 1 + 259 + 5 + l24;
    let vv = 5 + rr;
    let path_item = senc(&[0x20, 0x80]);
    let nn = path_item.len() + 5 + vv;
    let mut first = vec![0xFB];
    first.extend((nn as u32).to_be_bytes());
    first.extend(&path_item);
    first.push(0xBB);
    first.extend((vv as u32).to_be_bytes());
    first.push(0xFB);
    first.extend((rr as u32).to_be_bytes());
    first.extend([0x01, 0x05, 0xB9, 0x01, 0x00]);
    first.extend([0u8; 256]);
    first.push(0xFB);
    first.extend((l24 as u32).to_be_bytes());
    first.extend(a_log(1));
    let mut many: Vec<Vec<u8>> = vec![vec![0xC0]; 65_535];
    many.push(a_log(2));
    many.extend(vec![vec![0xC0]; 4_000]);
    let leafm = synth_leaf(&many, &[1], &[5]);
    let wl = a_log(2).len();
    let ws = leafm.len() - 4_000 - wl;
    let mut cuts_m = Vec::new();
    let mut x = 3_000;
    while x < leafm.len() {
        if ws < x && x < ws + wl {
            x = ws;
        }
        cuts_m.push(x);
        x += 3_500;
    }
    let leafr = synth_leaf(&[a_log(1), a_log(2)], &[1], &[5]);
    let log_key = keys::eth_log(SYNTH, 0, 1);
    let pre = |st: &mut State, expires: u64| {
        let rec = EthLog { status: 1, log_hash: [0x0e; 32], expires_ms: expires };
        typed::put(st, &log_key, &rec).unwrap();
    };
    /// A run: the leaf, its cuts, the log, whether only its first part
    /// goes, and what the state holds before it.
    type Run<'a> = (&'a [u8], Vec<usize>, u16, bool, Option<&'a dyn Fn(&mut State)>);
    let live = |st: &mut State| pre(st, NOW + 5);
    let due = |st: &mut State| pre(st, NOW);
    let runs: [Run<'_>; 6] = [
        (&leaf5, vec![leaf5.len() - lg.len()], 1, false, None),
        (&leafn, vec![leafn.len() - 10], 0, false, None),
        (&first, vec![first.len() - 5], 1, true, None),
        (&leafm, cuts_m, 65_535, false, None),
        (&leafr, vec![leafr.len() - a_log(2).len()], 1, false, Some(&live as &dyn Fn(&mut State))),
        (&leafr, vec![leafr.len() - a_log(2).len()], 1, false, Some(&due as &dyn Fn(&mut State))),
    ];
    for (c, (leaf, cuts, lp, first_only, pre)) in cases.iter().zip(runs) {
        let name = s(&c["name"]);
        assert_eq!(hex(&keccak256(leaf)), s(&c["leafHash"]), "{name}: the leaf");
        assert_eq!(leaf.len() as u64, n(&c["leafBytes"]), "{name}");
        let want_cuts: Vec<usize> = c["cuts"].as_array().unwrap().iter().map(|x| n(x) as usize).collect();
        assert_eq!(cuts, want_cuts, "{name}: the cuts");
        let mut st = State::new();
        synth_block(&mut st, leaf);
        if let Some(f) = pre {
            f(&mut st);
        }
        let mut parts: Vec<&[u8]> = Vec::new();
        let mut p0 = 0;
        for &x in cuts.iter().chain(std::iter::once(&leaf.len())) {
            parts.push(&leaf[p0..x]);
            p0 = x;
        }
        if first_only {
            parts.truncate(1);
        }
        let (mut got, mut items, mut ran) = (None, Vec::new(), 0);
        let count = parts.len();
        for (i, part) in parts.into_iter().enumerate() {
            let last = if i == 0 {
                ep::part::FIRST
            } else if i == count - 1 && !first_only {
                ep::part::LAST
            } else {
                ep::part::MIDDLE
            };
            let b = ExternalInputSubmit {
                trie: ep::trie::RECEIPT_LEAF,
                number: SYNTH,
                nodes: vec![part.to_vec()],
                log_pos: lp,
                last,
                ..ExternalInputSubmit::default()
            };
            let one = run_input(&mut st, &b, NOW, &r);
            ran = i + 1;
            let failed = one.code != 0;
            got = Some(one);
            if failed {
                break;
            }
            let lk = keys::eth_leaf(&PROVER, SYNTH, 0, lp);
            if chain_state::records::exists(&st, &lk).unwrap() {
                items.push(u64::from(typed::get::<chain_exec::typed::EthLeaf, _>(&st, &lk).unwrap().item));
            }
        }
        let got = got.unwrap();
        assert_eq!(ran as u64, n(&c["partsRun"]), "{name}: parts run");
        assert_eq!((got.code, got.detail), (n(&c["code"]), n(&c["detail"])), "{name}");
        let want_items: Vec<u64> = c["itemAfterEachPart"].as_array().unwrap().iter().map(n).collect();
        assert_eq!(items, want_items, "{name}: item after each part");
        let want_w: std::collections::BTreeMap<String, String> =
            c["writes"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect();
        assert_eq!(got.writes, want_w, "{name}: the last part's writes");
    }
}

/// `proofMore.checkpoint`: CHILD's two link checks apart, step 6's fields
/// 3 and 4, a header of number 2^64 - 1 (m + 1 in exact integers), a
/// HISTORY anchor below 8,191, an extraData in a long header (refused) and
/// as a list (admitted by step 6, the link failing).
#[test]
fn more_checkpoints() {
    let v = vectors();
    let fx = fixtures();
    let r = rules();
    let cases = v["proofMore"]["checkpoint"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    let raw = bytes(&fx["leaf"]["header"]);
    let child = bytes(&fx["child"]["header"]);
    let items: Vec<Vec<u8>> = ep::decode(&raw, 8)
        .unwrap()
        .items()
        .unwrap()
        .iter()
        .map(|x| x.as_str().expect("a Prague header's items are strings").to_vec())
        .collect();
    let with = |i: usize, val: &[u8]| {
        let mut it: Vec<Vec<u8>> = items.iter().map(|x| senc(x)).collect();
        it[i] = senc(val);
        lenc(&it)
    };
    let raw_item12 = |enc12: Vec<u8>| {
        let mut it: Vec<Vec<u8>> = items.iter().map(|x| senc(x)).collect();
        it[12] = enc12;
        lenc(&it)
    };
    let held_child = |hash: Option<B32>| {
        let mut st = State::new();
        held(&mut st, &child, SOURCE_HEAD, NOW);
        if let Some(h) = hash {
            let k = keys::eth_header(ep::header_fields(&child, &ep::HEADER_ITEMS).unwrap().number);
            let mut rec = typed::get::<EthHeader, _>(&st, &k).unwrap();
            rec.hash = h;
            typed::put(&mut st, &k, &rec).unwrap();
        }
        st
    };
    let cb =
        |header: Vec<u8>, via: u8, child: Vec<u8>, anchor: u64| ExternalCheckpointSubmit { header, via, child, anchor };
    let ed = &items[12];
    let mut long = vec![0xB8, ed.len() as u8];
    long.extend_from_slice(ed);
    let bodies: Vec<(ExternalCheckpointSubmit, State)> = vec![
        (cb(raw.clone(), 1, child.clone(), 0), held_child(Some([1; 32]))),
        (cb(with(12, b"another extraData"), 1, child.clone(), 0), held_child(None)),
        (cb(raw.clone(), 1, child.clone(), 7), held_child(None)),
        (cb(raw.clone(), 2, child.clone(), 9), State::new()),
        (cb(raw.clone(), 2, Vec::new(), 0), State::new()),
        (cb(with(8, &u64::MAX.to_be_bytes()), 1, child.clone(), 0), held_child(None)),
        (cb(with(8, &[3]), 2, Vec::new(), 5), State::new()),
        (cb(with(8, &[3]), 2, Vec::new(), 3), State::new()),
        (cb(raw_item12(long), 1, child.clone(), 0), held_child(None)),
        (cb(raw_item12(vec![0xC1, 0x01]), 1, child.clone(), 0), held_child(None)),
    ];
    for (c, (b, mut st)) in cases.iter().zip(bodies) {
        let name = s(&c["name"]);
        let shown = if b.header.len() < 80 { hex(&b.header) } else { hex(&keccak256(&b.header)) };
        assert_eq!(shown, s(&c["header"]), "{name}: the header");
        assert_eq!((u64::from(b.via), b.anchor), (n(&c["via"]), n(&c["anchor"])), "{name}");
        let got = run_checkpoint(&mut st, &b, NOW, &r);
        assert_eq!((got.code, got.detail), (n(&c["code"]), n(&c["detail"])), "{name}");
        assert!(got.writes.is_empty() && got.queued == 0, "{name}: a refusal writes nothing");
    }
}

/// `proofMore.charges`: each operation's whole opWork is added when its
/// handler starts, before check 1, so a step refused at check 2 pays it
/// all; and the opWork and ruUsed of a successful step and of a CHILD.
#[test]
fn the_whole_opwork_when_the_handler_starts() {
    use chain_tx::work::eth as w;
    let v = vectors();
    let fx = fixtures();
    let ch = &v["proofMore"]["charges"];
    let r = rules();
    let ru_used = |op: u64, bytes: u64| op + chain_tx::work::SECP256K1_SIG_WORK + 50 * bytes;
    // Eight nodes of 450 bytes, the header not held: refused at check 2,
    // with its nodes already charged.
    let b8 = ExternalInputSubmit {
        trie: ep::trie::STATE,
        number: 1,
        account: [1; 20],
        nodes: vec![vec![1; 450]; 8],
        ..ExternalInputSubmit::default()
    };
    let p = Params::new(r.clone());
    let header = TxHeader::default();
    let signer = Signer::Wallet { address: PROVER };
    let block = Block { height: 7, time_ms: NOW };
    let meter = Meter::unlimited();
    let no_tdh = chain_exec::tdh::HeldLists::new();
    let cx = Cx {
        header: &header,
        tx_id: &[0x33; 32],
        signer: &signer,
        block: &block,
        params: &p,
        tdh: &no_tdh,
        rosters: &chain_exec::consensus::NoRosters,
        meter: &meter,
        fee: None,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let st = State::new();
    let mut o = Overlay::new(&st);
    match proof::input(&mut o, &cx, &b8) {
        Err(Fail::Rule(rj)) => assert_eq!(rj.code, chain_tx::codes::STALE_REFERENCE),
        other => panic!("{other:?}"),
    }
    let op = w::INPUT_START + meter.op_work();
    let f = &ch["failedAtCheck2"];
    assert_eq!((op, ru_used(op, 0)), (n(&f["opWork"]), n(&f["ruUsed"])));
    // The deep account's second step: three nodes from depth 6.
    let a = &ch["accountStep2"];
    let deep = &v["verifier"]["deepAccount"]["cases"];
    let step2 = deep.as_array().unwrap().iter().find(|c| s(&c["name"]).starts_with("step 2:")).unwrap();
    let nodes: Vec<Vec<u8>> = step2["body"]["nodes"].as_array().unwrap().iter().map(bytes).collect();
    assert_eq!(n(&step2["body"]["skip"]), 6);
    let bytes_of: u64 = nodes.iter().map(|x| x.len() as u64).sum();
    let op = w::INPUT_START + w::input_nodes(nodes.len() as u64, bytes_of);
    assert_eq!(op, n(&a["opWork"]));
    assert_eq!(ru_used(op, n(&a["newStateBytes"])), n(&a["ruUsed"]));
    // A CHILD: 12 a byte of header and child.
    let c = &ch["checkpointChild"];
    let (hb, cb) = (bytes(&fx["leaf"]["header"]).len() as u64, bytes(&fx["child"]["header"]).len() as u64);
    assert_eq!((hb, cb), (n(&c["headerBytes"]), n(&c["childBytes"])));
    assert_eq!(w::CHECKPOINT_START + w::checkpoint_bytes(hb + cb), n(&c["opWork"]));
}

/// `proofEdges` (spec round 3): RLP and node-size
/// edges, a list-valued leaf refused at the leaf before its path and
/// before a trailing node, an absent account's storage, an account of a
/// 9-byte nonce, and receipts of a 9-byte gas used; and the round's eight
/// bounds: a 32-byte storage word whose first byte is 0xa5 (PRESENT, the
/// word as it stands) and a 33-byte one (refused), balances of 9 and 32
/// bytes (PRESENT) and 33 (refused), a code hash of 31 and of 33 bytes
/// and a storage root of 31 bytes (refused).
#[test]
fn the_verifiers_edges() {
    let v = vectors();
    let r = rules();
    let pe = &v["proofEdges"];
    let header = |state_root: B32| EthHeader {
        hash: keccak256(b"h"),
        state_root,
        receipts_root: ZERO32,
        timestamp: 1_700_000_000,
        source: SOURCE_HEAD,
        added_ms: NOW,
        next: 0,
    };
    let cases = pe["verifier"].as_array().unwrap();
    assert_eq!(cases.len(), 19);
    for c in cases {
        let name = s(&c["name"]);
        let b = input_body(&c["body"]);
        let mut st = State::new();
        if b.trie == ep::trie::STATE {
            typed::put(&mut st, &keys::eth_header(b.number), &header(keccak256(&b.nodes[0]))).unwrap();
        } else {
            typed::put(&mut st, &keys::eth_header(b.number), &header(ZERO32)).unwrap();
            let exists = if name.contains("exists 0") { 0 } else { 1 };
            let fact = EthAccount {
                exists,
                storage_root: keccak256(&b.nodes[0]),
                expires_ms: NOW + DAY,
                ..EthAccount::default()
            };
            typed::put(&mut st, &keys::eth_account(b.number, &b.account), &fact).unwrap();
        }
        check(name, &run_input(&mut st, &b, NOW, &r), c);
    }
    let cases = pe["receipts"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for c in cases {
        let b = input_body(&c["body"]);
        let mut st = State::new();
        synth_block(&mut st, &b.nodes[0]);
        check(s(&c["name"]), &run_input(&mut st, &b, NOW, &r), c);
    }
}

/// `proofEdges.leaf`: the parser's FIRST parts at their edges (a status of
/// 0x00, a 9-byte gas used and an 8-byte one, a log whose header and
/// payload pass `left` by one and one that ends at it), rule 15 at a log's
/// end, and a FIRST part again at exactly the record's expiresMs.
#[test]
fn the_parsers_edges() {
    let v = vectors();
    let r = rules();
    let cases = v["proofEdges"]["leaf"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let first = |part: &[u8], lp: u16| ExternalInputSubmit {
        trie: ep::trie::RECEIPT_LEAF,
        number: SYNTH,
        nodes: vec![part.to_vec()],
        log_pos: lp,
        last: ep::part::FIRST,
        ..ExternalInputSubmit::default()
    };
    for c in &cases[..5] {
        let name = s(&c["name"]);
        let part = bytes(&c["part"]);
        let mut st = State::new();
        synth_block(&mut st, &part);
        let got = run_input(&mut st, &first(&part, n(&c["logPos"]) as u16), NOW, &r);
        assert_eq!((got.code, got.detail), (n(&c["code"]), n(&c["detail"])), "{name}");
    }
    // Rule 15: a LAST part that ends at a log's end, one log short.
    let lfr = synth_leaf(&[a_log(1), a_log(2), a_log(3)], &[1], &[5]);
    let cut1 = lfr.len() - a_log(2).len() - a_log(3).len();
    let cut2 = lfr.len() - a_log(3).len();
    let mut st = State::new();
    synth_block(&mut st, &lfr);
    assert_eq!(run_input(&mut st, &first(&lfr[..cut1], 1), NOW, &r).code, 0);
    let last = ExternalInputSubmit { nodes: vec![lfr[cut1..cut2].to_vec()], last: ep::part::LAST, ..first(&[], 1) };
    let got = run_input(&mut st, &last, NOW, &r);
    assert_eq!((got.code, got.detail), (n(&cases[5]["code"]), n(&cases[5]["detail"])), "{}", s(&cases[5]["name"]));
    // The FIRST part again at exactly expiresMs: a new record, a new
    // expiresMs and an item of its own.
    let mut st = State::new();
    synth_block(&mut st, &lfr);
    let b1 = first(&lfr[..cut1], 1);
    assert_eq!(run_input(&mut st, &b1, NOW, &r).code, 0);
    let lk = keys::eth_leaf(&PROVER, SYNTH, 0, 1);
    let e1 = typed::get::<chain_exec::typed::EthLeaf, _>(&st, &lk).unwrap().expires_ms;
    let again = run_input(&mut st, &b1, e1, &r);
    let e2 = typed::get::<chain_exec::typed::EthLeaf, _>(&st, &lk).unwrap().expires_ms;
    let c = &cases[6];
    assert_eq!((again.code, e2, again.queued as u64), (n(&c["code"]), n(&c["expiresMs"]), n(&c["queued"])));
    assert_eq!(e2, e1 + KEEP);
}
