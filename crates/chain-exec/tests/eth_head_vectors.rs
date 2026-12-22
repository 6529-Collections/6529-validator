//! Rule version 13's Ethereum input against its vectors (P61 "Ethereum
//! input: rule version 13", vectors-eth.json from
//! eth_input.py): the opening's record and `ethInputRoot`; a roster of
//! four keys weighing 40, 30, 20 and 10, the bar passing at 67 and not at
//! 66; two items that commit a head, a key passed over, each refusal with
//! its code and detail, two roots in one pair; the clean-up's five units;
//! a head a week later that deletes the oldest; and the chain of heads,
//! its item leaves, `ethItemAcc` and `ethInputRoot`. The reference does
//! not compute BLS: here the keys sign for real (`keys::bls`), and an
//! aggregate the vectors call bad is left unsigned.

mod common;

use chain_exec::attest::AttestCx;
use chain_exec::consensus::{Refused, RosterEntry, RosterLists};
use chain_exec::eth::head::{self, EthHeadAttest};
use chain_exec::typed::{self, Roster};
use chain_exec::{ExecError, Params};
use chain_state::keys::{self, family_of};
use chain_state::state::StateScan;
use chain_state::{Overlay, State};
use chain_tx::eth_input as ei;
use chain_tx::hash::{hex, keccak256, list_root, unhex, unhex32, ListAcc, B32};
use chain_tx::ids::NETWORK_ID_CHAIN_1;
use chain_tx::rules::{EthStart, Rules, DAY_MS};
use chain_tx::schema::Reader;
use common::bls::KeysBls;
use serde_json::Value;
use std::collections::BTreeMap;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../chain-tx/vectors/spec/vectors-eth.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v}"))
}

struct Key {
    sk: blst::min_pk::SecretKey,
    entry: RosterEntry,
}

/// Four keys ascending by keyId, as a roster list is, weighing 40, 30, 20
/// and 10 in that order.
struct List(Vec<Key>);

impl RosterLists for List {
    fn len(&self, _: u32) -> Result<u32, ExecError> {
        Ok(self.0.len() as u32)
    }
    fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
        Ok(self.0[i as usize].entry)
    }
}

fn list() -> List {
    let mut ks: Vec<Key> = (0..4u8)
        .map(|i| {
            let ikm = keccak256(format!("eth head test key {i}").as_bytes());
            let k = ::keys::bls::SecretKey::from_ikm(&ikm).unwrap();
            let pubkey = k.public_key().to_bytes();
            let sk = blst::min_pk::SecretKey::from_bytes(::keys::test_utils::secret_bytes(&k).as_ref()).unwrap();
            let entry = RosterEntry {
                key_id: ::keys::digests::key_id(&pubkey),
                pubkey,
                account: [i; 32],
                weight: 0,
                first: false,
                active: true,
            };
            Key { sk, entry }
        })
        .collect();
    ks.sort_by_key(|k| k.entry.key_id);
    for (k, w) in ks.iter_mut().zip([40, 30, 20, 10]) {
        k.entry.weight = w;
    }
    List(ks)
}

/// The item the vector writes, its aggregate signed by its set keys, or
/// left as the vector has it (all zero, no signature) when `good` is false.
fn item(l: &List, hex_item: &str, r: &Rules, good: bool) -> EthHeadAttest {
    let bytes = unhex(hex_item).unwrap();
    assert_eq!(u16::from_be_bytes([bytes[0], bytes[1]]), ei::ETH_HEAD_ATTEST);
    let mut a = EthHeadAttest::decode_body(&mut Reader::new(&bytes[2..])).unwrap();
    assert_eq!(a.system_item(), bytes, "the item's bytes");
    if !good {
        return a;
    }
    let set: Vec<usize> =
        (0..a.signers.len() * 8).filter(|&i| a.signers[i / 8] >> (i % 8) & 1 == 1 && i < l.0.len()).collect();
    if set.is_empty() {
        return a;
    }
    let digest = a.digest(&r.network_id, r.eth_chain_id);
    let sigs: Vec<blst::min_pk::Signature> =
        set.iter().map(|&i| l.0[i].sk.sign(&digest, ::keys::bls::SIG_DST, &[])).collect();
    let refs: Vec<&blst::min_pk::Signature> = sigs.iter().collect();
    a.aggregate = blst::min_pk::AggregateSignature::aggregate(&refs, false).unwrap().to_signature().compress();
    a
}

/// Every record of group 0x0E, hex key to hex value.
fn eth_records(st: &State) -> BTreeMap<String, String> {
    st.range(&[], None, usize::MAX)
        .unwrap()
        .into_iter()
        .filter(|(k, _)| family_of(k).is_some_and(|f| f >> 8 == 0x0E))
        .map(|(k, v)| (hex(&k), hex(&v)))
        .collect()
}

fn roster(st: &mut State, day: u32) {
    let r = Roster { roster_root: [1; 32], keys: 4, accounts: 4, w: 100, x: 100, ..Roster::default() };
    typed::put(st, &keys::roster(day), &r).unwrap();
}

fn start(v: &Value) -> EthStart {
    let st = &v["opening"]["start"];
    EthStart { number: n(&st["number"]), hash: unhex32(s(&st["hash"])).unwrap(), timestamp: n(&st["timestamp"]) }
}

#[test]
fn the_opening() {
    let v = vectors();
    let o = &v["opening"];
    let r = Rules::eth_input_preview(NETWORK_ID_CHAIN_1, start(&v));
    let mut st = State::new();
    assert_eq!(head::input_root(&st, &head::item_acc()).unwrap(), [0; 32], "zero before the opening");
    assert_eq!(head::open(&mut st, &r).unwrap(), 6_900);
    let want: BTreeMap<String, String> =
        o["ethInput"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect();
    assert_eq!(eth_records(&st), want);
    assert_eq!(hex(&head::item_acc().root()), s(&o["ethItemAcc"]));
    assert_eq!(hex(&list_root(ei::ITEM_ACC_CLASS, &[])), s(&o["ethItemAcc"]));
    assert_eq!(hex(&head::input_root(&st, &head::item_acc()).unwrap()), s(&o["ethInputRoot"]));
}

#[test]
fn items_the_bar_the_commits_and_the_clean_up() {
    let v = vectors();
    let r = Rules::eth_input_preview(NETWORK_ID_CHAIN_1, start(&v));
    let p = Params::new(r.clone());
    let l = list();
    // The reference's times: an hour after the proof fixture's block.
    let real_ts = n(&v["headDigests"]["head"]["timestamp"]);
    let tau0 = (real_ts + 3_600) * 1_000;
    let keep = r.eth_header_keep_ms;
    let mut st = State::new();
    head::open(&mut st, &r).unwrap();
    roster(&mut st, (tau0 / DAY_MS) as u32);
    roster(&mut st, ((tau0 + keep) / DAY_MS) as u32);
    let mut acc: ListAcc = head::item_acc();
    for c in v["attest"].as_array().unwrap() {
        let name = s(&c["name"]);
        if name.starts_with("the clean-up") {
            let before = eth_records(&st);
            let cleaned = head::clean(&mut st, &r, tau0 + 60_000, u64::MAX, 16).unwrap();
            assert_eq!(u64::from(cleaned.units), n(&c["units"]), "{name}");
            assert_eq!(cleaned.work, n(&c["work"]), "{name}: 21,200 a unit, no stop write");
            assert_eq!(cleaned.work, 5 * 21_200 + 7_400, "{name}: 21,200 a unit, the first also the step's two reads");
            let want: BTreeMap<String, String> =
                c["records"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect();
            assert_eq!(eth_records(&st), want, "{name}");
            assert!(before.len() > want.len());
            continue;
        }
        let tau = if name.starts_with("younger than ethMinAgeMs") {
            let a = item(&l, s(&c["item"]), &r, false);
            a.head.timestamp * 1_000 + 719_999
        } else if name.contains("a minute later") {
            tau0 + 60_000
        } else if name.starts_with("a head a week later") {
            tau0 + keep
        } else {
            tau0
        };
        let good = !name.starts_with("the aggregate does not verify");
        let a = item(&l, s(&c["item"]), &r, good);
        let cx = AttestCx { params: &p, time_ms: tau, bls: &KeysBls, rosters: &l };
        let before = eth_records(&st);
        let mut o = Overlay::new(&st);
        let got = head::apply_items(&mut o, std::slice::from_ref(&a), &cx).unwrap();
        let diff = o.into_diff();
        let code = n(&c["code"]);
        match got {
            Ok(ran) => {
                assert_eq!(code, 0, "{name}: {ran:?}");
                let it = &ran.items[0];
                assert_eq!(
                    (u64::from(it.new), it.added, it.weight, it.committed),
                    (n(&c["new"]), n(&c["added"]), n(&c["weight"]), c["passed"].as_bool().unwrap()),
                    "{name}"
                );
                assert_eq!(it.work, 496_000 + 218 * set_bits(&a) + 49_800 + if it.committed { 49_300 } else { 0 });
                st.apply(&diff).unwrap();
                for leaf in ran.leaves {
                    acc.push(leaf);
                }
            }
            Err(Refused { item: 0, reject }) => {
                assert_eq!(u64::from(reject.code), code, "{name}");
                assert_eq!(u64::from(reject.detail), c["detail"].as_u64().unwrap_or(0), "{name}");
            }
            Err(e) => panic!("{name}: {e:?}"),
        }
        let after = eth_records(&st);
        let writes: BTreeMap<String, String> =
            after.iter().filter(|(k, v)| before.get(*k) != Some(*v)).map(|(k, v)| (k.clone(), v.clone())).collect();
        let deletes: Vec<String> = before.keys().filter(|k| !after.contains_key(*k)).cloned().collect();
        let want_w: BTreeMap<String, String> =
            c["writes"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect();
        let mut want_d: Vec<String> = c["deletes"].as_array().unwrap().iter().map(|x| s(x).to_string()).collect();
        want_d.sort();
        assert_eq!(writes, want_w, "{name}: writes");
        assert_eq!(deletes, want_d, "{name}: deletes");
        assert_eq!(hex(&head::input_root(&st, &acc).unwrap()), s(&c["ethInputRoot"]), "{name}: ethInputRoot");
    }
    // The chain of heads.
    let hc = &v["headChain"];
    let leaves: Vec<String> = hc["itemLeaves"].as_array().unwrap().iter().map(|x| s(x).to_string()).collect();
    assert_eq!(acc.len(), leaves.len() as u64);
    let roots: Vec<B32> = leaves.iter().map(|x| unhex32(x).unwrap()).collect();
    assert_eq!(hex(&list_root(ei::ITEM_ACC_CLASS, &roots)), s(&hc["ethItemAcc"]));
    assert_eq!(hex(&acc.root()), s(&hc["ethItemAcc"]));
    assert_eq!(hex(&head::input_root(&st, &acc).unwrap()), s(&hc["ethInputRoot"]));
    for (number, h) in hc["heads"].as_object().unwrap() {
        let rec = chain_exec::eth::facts::eth_header(&st, number.parse().unwrap()).unwrap().unwrap();
        assert_eq!(hex(&rec.hash), s(&h["hash"]));
        assert_eq!((rec.source, rec.added_ms, rec.next), (1, n(&h["addedMs"]), n(&h["next"])));
    }
    for (k, val) in hc["ethInput"].as_object().unwrap() {
        assert_eq!(eth_records(&st).get(k), Some(&s(val).to_string()));
    }
}

fn set_bits(a: &EthHeadAttest) -> u64 {
    a.signers.iter().map(|b| u64::from(b.count_ones())).sum()
}

/// An item's size: 251 + ceil(n / 8) with its kind, 289 at 300 keys and
/// 1,976 at 13,796 (`headDigests`, `systemBytes`).
#[test]
fn an_items_size() {
    let v = vectors();
    let d = &v["headDigests"];
    let a = item(&list(), s(&d["item"]), &Rules::eth_input_preview(NETWORK_ID_CHAIN_1, start(&v)), false);
    assert_eq!(a.system_item().len() as u64, n(&d["itemBytes300"]));
    assert_eq!(hex(&a.attest_root()), s(&d["attestRoot"]));
    let big = EthHeadAttest { signers: vec![0; 1_725], ..a.clone() };
    assert_eq!(big.system_item().len() as u64, n(&d["itemBytes13796"]));
    let over = EthHeadAttest { signers: vec![0; 4_001], ..a.clone() };
    let bytes = over.system_item();
    assert_eq!(
        EthHeadAttest::decode_body(&mut Reader::new(&bytes[2..])).map(|_| ()),
        Err(chain_tx::codes::Reject::new(chain_tx::codes::FIELD_BOUND))
    );
    for row in v["systemBytes"]["rows"].as_array().unwrap() {
        let k = n(&row["keys"]) as usize;
        let e = EthHeadAttest { signers: vec![0; k.div_ceil(8)], ..a.clone() };
        assert_eq!(e.system_item().len() as u64, n(&row["ethHeadAttest"]), "{k} keys");
    }
}

/// Before the Ethereum input the item is no SystemItem: kind 4 is 0x0410
/// as any unknown kind, and the items refuse themselves the same way. Row
/// 8's handle limits are before the input in any table.
#[test]
fn kind_4_before_the_input() {
    let v = vectors();
    let before = Rules::handles_preview(NETWORK_ID_CHAIN_1);
    let a = item(&list(), s(&v["headDigests"]["item"]), &before, false);
    assert_eq!(
        chain_exec::daily::SystemItem::decode(&a.system_item(), &before),
        Err(chain_tx::codes::Reject::new(chain_tx::codes::SYSTEM_TX_MISMATCH))
    );
    let after = Rules::eth_input_preview(NETWORK_ID_CHAIN_1, start(&v));
    assert_eq!(
        chain_exec::daily::SystemItem::decode(&a.system_item(), &after),
        Ok(chain_exec::daily::SystemItem::EthAttest(a.clone()))
    );
    let p = Params::new(before);
    let l = list();
    let cx = AttestCx { params: &p, time_ms: 0, bls: &KeysBls, rosters: &l };
    let mut st = State::new();
    assert_eq!(
        head::apply_items(&mut st, &[a], &cx).unwrap(),
        Err(Refused { item: 0, reject: chain_tx::codes::Reject::new(chain_tx::codes::SYSTEM_TX_MISMATCH) })
    );
}

// ------------------------------------------------- more vectors

/// Four keys ascending by keyId, as `list`, with `weights` and `active` by
/// roster index.
fn list_with(weights: &[u64], active: &[bool]) -> List {
    let mut l = list();
    for (i, k) in l.0.iter_mut().enumerate() {
        k.entry.weight = weights[i];
        k.entry.active = active[i];
    }
    l
}

fn roster_wfx(st: &mut State, day: u32, w: u64, f: u64, x: u64) {
    let r = Roster { roster_root: [1; 32], keys: 4, accounts: 4, w, x, f, ..Roster::default() };
    typed::put(st, &keys::roster(day), &r).unwrap();
}

/// The reference's world (`_world`): a start three grid steps below the
/// real block's grid, stamped 480 s before it, and the time an hour after
/// the real block.
fn world(v: &Value) -> (EthStart, u64) {
    let real = &v["headDigests"]["head"];
    let number = n(&real["number"]) / 32 * 32 - 3 * 32 + 5;
    let start = EthStart { number, hash: [0x5a; 32], timestamp: n(&real["timestamp"]) - 40 * 12 };
    (start, (n(&real["timestamp"]) + 3_600) * 1_000)
}

/// The reference's `_head(start, n)`.
fn head_at(start: &EthStart, number: u64) -> ei::EthHead {
    ei::EthHead {
        number,
        hash: keccak256(format!("h{number}").as_bytes()),
        state_root: keccak256(format!("s{number}").as_bytes()),
        receipts_root: keccak256(format!("r{number}").as_bytes()),
        timestamp: start.timestamp + (number - start.number) * 12,
    }
}

/// The reference's `_item`: `set` signing for real unless `good` is false
/// (then the aggregate stays zero).
fn item_at(l: &List, r: &Rules, h: ei::EthHead, set: &[usize], round: u32, good: bool) -> EthHeadAttest {
    let mut signers = vec![0u8; 1];
    for &i in set {
        signers[i / 8] |= 1 << (i % 8);
    }
    let mut a =
        EthHeadAttest { head: h, events_root: ei::no_events(), round, source_class: 1, signers, aggregate: [0; 96] };
    if good && !set.is_empty() {
        let digest = a.digest(&r.network_id, r.eth_chain_id);
        let sigs: Vec<blst::min_pk::Signature> =
            set.iter().map(|&i| l.0[i].sk.sign(&digest, ::keys::bls::SIG_DST, &[])).collect();
        let refs: Vec<&blst::min_pk::Signature> = sigs.iter().collect();
        a.aggregate = blst::min_pk::AggregateSignature::aggregate(&refs, false).unwrap().to_signature().compress();
    }
    a
}

/// What one item did on `st` at `tau`.
struct One {
    code: u64,
    detail: u64,
    writes: Value,
    deletes: Vec<String>,
    committed: bool,
}

/// One item on `st` at `tau`: its code and detail, and the records of
/// group 0x0E it wrote and deleted (applied when it ran).
fn run_one(st: &mut State, r: &Rules, l: &List, a: &EthHeadAttest, tau: u64) -> One {
    let p = Params::new(r.clone());
    let cx = AttestCx { params: &p, time_ms: tau, bls: &KeysBls, rosters: l };
    let before = eth_records(st);
    let mut o = Overlay::new(&*st);
    let got = head::apply_items(&mut o, std::slice::from_ref(a), &cx).unwrap();
    let diff = o.into_diff();
    let (code, detail, committed) = match got {
        Ok(ran) => {
            st.apply(&diff).unwrap();
            (0, 0, ran.items[0].committed)
        }
        Err(Refused { item: 0, reject }) => (u64::from(reject.code), u64::from(reject.detail), false),
        Err(e) => panic!("{e:?}"),
    };
    let after = eth_records(st);
    let writes: serde_json::Map<String, Value> = after
        .iter()
        .filter(|(k, v)| before.get(*k) != Some(*v))
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect();
    let mut deletes: Vec<String> = before.keys().filter(|k| !after.contains_key(*k)).cloned().collect();
    deletes.sort();
    One { code, detail, writes: Value::Object(writes), deletes, committed }
}

fn check_rule(c: &Value, got: &One) {
    let name = s(&c["name"]);
    assert_eq!((got.code, got.detail), (n(&c["code"]), c["detail"].as_u64().unwrap_or(0)), "{name}");
    assert_eq!(got.writes, c["writes"], "{name}: writes");
    let mut want: Vec<String> = c["deletes"].as_array().unwrap().iter().map(|x| s(x).to_string()).collect();
    want.sort();
    assert_eq!(got.deletes, want, "{name}: deletes");
}

/// `attestRules`: head rules 1 and 5, the window's top at exactly
/// ethMinAgeMs and one millisecond before it (rule 6), the order of checks
/// 2 and 3 and of 4 and 5, 0x042A with 64 pairs listed, an inactive first
/// signer whose tally holds keys 1 and weight 0, and a commit that deletes
/// two old heads.
#[test]
fn the_head_rules_at_their_edges_and_old_heads() {
    let v = vectors();
    let (start, tau) = world(&v);
    let r = Rules::eth_input_preview(NETWORK_ID_CHAIN_1, start);
    let l = list();
    let day = (tau / DAY_MS) as u32;
    let g1 = (start.number / 32 + 1) * 32;
    let top = ei::window_top(start.number, r.eth_grid_blocks, r.eth_attest_window).unwrap();
    let fresh = |rules: &Rules| {
        let mut st = State::new();
        head::open(&mut st, rules).unwrap();
        roster(&mut st, day);
        st
    };
    let cases = v["attestRules"].as_array().unwrap();
    assert_eq!(cases.len(), 12);
    let mut it = cases.iter();
    let mut next = || it.next().unwrap();

    let r1 = Rules { eth_input_frozen: 1, ..r.clone() };
    let a = item_at(&l, &r1, head_at(&start, g1), &[0, 1, 2], day, true);
    check_rule(next(), &run_one(&mut fresh(&r1), &r1, &l, &a, tau));
    let late = head_at(&start, g1);
    let r5 = Rules { eth_known_until: late.timestamp, ..r.clone() };
    let a = item_at(&l, &r5, late, &[0, 1, 2], day, true);
    check_rule(next(), &run_one(&mut fresh(&r5), &r5, &l, &a, tau));

    // Rule 6 at its edge: one millisecond early, then exactly.
    let h = head_at(&start, top);
    let edge = h.timestamp * 1_000 + u64::from(r.eth_min_age_ms);
    let mut ct = fresh(&r);
    roster(&mut ct, ((edge - 1) / DAY_MS) as u32);
    roster(&mut ct, (edge / DAY_MS) as u32);
    let early = item_at(&l, &r, h, &[0, 1, 2], ((edge - 1) / DAY_MS) as u32, true);
    check_rule(next(), &run_one(&mut ct, &r, &l, &early, edge - 1));
    let exact = item_at(&l, &r, h, &[0, 1, 2], (edge / DAY_MS) as u32, true);
    let got = run_one(&mut ct, &r, &l, &exact, edge);
    assert!(got.committed, "it commits");
    check_rule(next(), &got);
    assert_eq!(chain_exec::eth::facts::eth_head(&ct).unwrap().unwrap().number, top);

    // The order of the checks.
    let mut co = fresh(&r);
    let off = item_at(&l, &r, head_at(&start, g1 + 1), &[0, 1, 2], day - 1, true);
    check_rule(next(), &run_one(&mut co, &r, &l, &off, tau));
    let none = item_at(&l, &r, head_at(&start, g1), &[], day, false);
    check_rule(next(), &run_one(&mut co, &r, &l, &none, tau));

    // 0x042A: EthClean holds 64 pairs.
    let mut cf = fresh(&r);
    let pairs: Vec<typed::EthPair> = (0..64).map(|i| typed::EthPair { number: 1_000 + i, round: day - 1 }).collect();
    for p in &pairs {
        let rd = typed::EthRound { roots: 0, signed: vec![0] };
        typed::put(&mut cf, &keys::eth_round(p.number, p.round), &rd).unwrap();
    }
    typed::put(&mut cf, &keys::eth_clean(), &typed::EthClean { pairs }).unwrap();
    let a = item_at(&l, &r, head_at(&start, g1), &[0, 1, 2], day, true);
    check_rule(next(), &run_one(&mut cf, &r, &l, &a, tau));

    // An inactive first signer.
    let li = list_with(&[40, 30, 20, 10], &[true, true, true, false]);
    let mut ci = State::new();
    head::open(&mut ci, &r).unwrap();
    roster_wfx(&mut ci, day, 100, 0, 90);
    let a = item_at(&li, &r, head_at(&start, g1), &[3], day, true);
    check_rule(next(), &run_one(&mut ci, &r, &li, &a, tau));
    let t = typed::get::<typed::EthTally, _>(&ci, &keys::eth_tally(g1, day, &a.attest_root())).unwrap();
    assert_eq!((t.keys, t.weight, t.weight_class1, t.weight_class2), (1, 0, 0, 0));

    // Four heads, the fourth a week after the third: heads 1 and 2 go.
    let keep = r.eth_header_keep_ms;
    let mut cd = fresh(&r);
    for (k, at) in [(0u64, tau), (32, tau + 60_000), (64, tau + 120_000)] {
        let a = item_at(&l, &r, head_at(&start, g1 + k), &[0, 1, 2], day, true);
        check_rule(next(), &run_one(&mut cd, &r, &l, &a, at));
    }
    let later = tau + 120_000 + keep;
    let later_day = (later / DAY_MS) as u32;
    roster(&mut cd, later_day);
    let a = item_at(&l, &r, head_at(&start, g1 + 96), &[0, 1, 2], later_day, true);
    check_rule(next(), &run_one(&mut cd, &r, &l, &a, later));
    let input = chain_exec::eth::facts::eth_input(&cd).unwrap().unwrap();
    assert_eq!(input.oldest_head, g1 + 64);
    assert_eq!(chain_exec::eth::facts::eth_header(&cd, g1).unwrap(), None);
    assert_eq!(chain_exec::eth::facts::eth_header(&cd, g1 + 32).unwrap(), None);
}

/// `bar`: 8.10's bar at its edges: exactly two thirds does not pass;
/// inactive keys add nothing; the floor of three quarters of W - F; X as
/// the base where W would be higher.
#[test]
fn the_bar_at_its_edges() {
    let v = vectors();
    let (start, tau) = world(&v);
    let r = Rules::eth_input_preview(NETWORK_ID_CHAIN_1, start);
    let day = (tau / DAY_MS) as u32;
    let g1 = (start.number / 32 + 1) * 32;
    let cases = v["bar"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for c in cases {
        let name = s(&c["name"]);
        let weights: Vec<u64> = c["weights"].as_array().unwrap().iter().map(n).collect();
        let active: Vec<bool> = c["active"].as_array().unwrap().iter().map(|x| n(x) == 1).collect();
        let set: Vec<usize> = c["set"].as_array().unwrap().iter().map(|x| n(x) as usize).collect();
        let (w, f, x) = (n(&c["W"]), n(&c["F"]), n(&c["X"]));
        let l = list_with(&weights, &active);
        let mut st = State::new();
        head::open(&mut st, &r).unwrap();
        roster_wfx(&mut st, day, w, f, x);
        let a = item_at(&l, &r, head_at(&start, g1), &set, day, true);
        let got = run_one(&mut st, &r, &l, &a, tau);
        assert_eq!(got.code, 0, "{name}");
        assert_eq!(got.committed, c["passed"].as_bool().unwrap(), "{name}");
        let t = typed::get::<typed::EthTally, _>(&st, &keys::eth_tally(g1, day, &a.attest_root())).unwrap();
        assert_eq!(t.weight, n(&c["weight"]), "{name}");
        // The vector's sides: w x 12 against 2 x max(4X, 3(W - F)).
        assert_eq!((t.weight * 12, 2 * (4 * x).max(3 * (w - f))), (n(&c["lhs"]), n(&c["rhs"])), "{name}");
    }
}

/// `work`: an item's own work, a commit's and a clean-up unit's at rule
/// version 13's prices, an item at the roster limit, and the most BLS work
/// SYSTEM's 2,048 bytes allow a block, TDH's items and these together.
#[test]
fn the_items_work() {
    let v = vectors();
    let w = &v["work"];
    let r = Rules::eth_input_preview(NETWORK_ID_CHAIN_1, start(&v));
    let p = head::HeadPrices::of(&r);
    let own = p.item(0) - p.verify;
    assert_eq!((own, p.commit(), p.unit()), (n(&w["itemOwn"]), n(&w["commit"]), n(&w["cleanUnit"])));
    // 1.19's clean-up: the stop write, the cap and the records a block
    // (the units' two each, EthRound at a stop and EthClean); the step's
    // own reads, paid by its first unit; the most work a block.
    assert_eq!(
        (p.stop_write(), u64::from(head::CLEAN_UNITS_MAX), 2 * u64::from(head::CLEAN_UNITS_MAX) + 2),
        (n(&w["cleanStopWrite"]), n(&w["cleanUnitsMax"]), n(&w["cleanRecordsPerBlockMax"]))
    );
    assert_eq!((p.step_reads(), p.unit() + p.step_reads()), (n(&w["cleanStepReads"]), n(&w["cleanFirstUnit"])));
    let most = u64::from(head::CLEAN_UNITS_MAX) * p.unit() + p.step_reads() + p.stop_write();
    assert_eq!(most, n(&w["cleanWorkPerBlockMax"]));
    assert_eq!(p.item(13_796), n(&w["itemAt13796"]));
    // The worst block: t TDH items and e of these within 2,048 bytes, each
    // at its size for so many keys (183 and 251 bytes and the bitlist).
    let tdh_fixed = chain_exec::attest::TdhAttest::FIXED_LEN as u64 + 2;
    assert_eq!(tdh_fixed, 183);
    let mut worst = 0;
    for keys in 1..13_797u64 {
        let b = keys.div_ceil(8);
        let (tdh, eth) = (tdh_fixed + b, 251 + b);
        for t in 0..3u64 {
            for e in 0..3u64 {
                if t + e > 0 && t * tdh + e * eth <= 2_048 {
                    worst = worst.max((t + e) * (p.verify + p.signer * keys));
                }
            }
        }
    }
    assert_eq!(worst, n(&w["worstSystemBlsPerBlock"]));
}

/// `attestEdges` (spec round 2): a start stamped two
/// hours late, whose first head commits all the same (rule 4 binds only
/// once a head is committed), then rule 4 on the second head; the bar
/// where F matters; check 7 on an open pair while EthClean holds 64; and
/// the clean-up of a pair whose round has ended.
#[test]
fn the_edges_of_round_2() {
    let v = vectors();
    let (start, tau) = world(&v);
    let l = list();
    let day = (tau / DAY_MS) as u32;
    let g1 = (start.number / 32 + 1) * 32;
    let cases = v["attestEdges"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    let fresh = |rules: &Rules| {
        let mut st = State::new();
        head::open(&mut st, rules).unwrap();
        roster(&mut st, day);
        st
    };

    // A start stamped two hours late: its EthInput.head carries that time.
    let late = EthStart { timestamp: start.timestamp + 7_200, ..start };
    let rl = Rules::eth_input_preview(NETWORK_ID_CHAIN_1, late);
    let mut cl = fresh(&rl);
    let a = item_at(&l, &rl, head_at(&start, g1), &[0, 1, 2], day, true);
    assert!(a.head.timestamp < late.timestamp);
    let got = run_one(&mut cl, &rl, &l, &a, tau);
    assert!(got.committed);
    check_rule(&cases[0], &got);
    let inp = chain_exec::eth::facts::eth_input(&cl).unwrap().unwrap();
    assert_eq!((inp.seq, inp.head.number), (1, g1));
    let h2 = ei::EthHead { timestamp: head_at(&start, g1).timestamp, ..head_at(&start, g1 + 32) };
    check_rule(&cases[1], &run_one(&mut cl, &rl, &l, &item_at(&l, &rl, h2, &[0, 1, 2], day, true), tau));
    let a = item_at(&l, &rl, head_at(&start, g1 + 32), &[0, 1, 2], day, true);
    check_rule(&cases[2], &run_one(&mut cl, &rl, &l, &a, tau));

    // The bar where F matters.
    let r = Rules::eth_input_preview(NETWORK_ID_CHAIN_1, start);
    for (c, weights) in cases[3..5].iter().zip([[31u64, 30, 20, 19], [30, 31, 20, 19]]) {
        let (w, f, x) = (n(&c["W"]), n(&c["F"]), n(&c["X"]));
        let lw = list_with(&weights, &[true; 4]);
        let mut st = State::new();
        head::open(&mut st, &r).unwrap();
        roster_wfx(&mut st, day, w, f, x);
        let got = run_one(&mut st, &r, &lw, &item_at(&lw, &r, head_at(&start, g1), &[0], day, true), tau);
        assert_eq!((got.code, got.committed), (0, c["passed"].as_bool().unwrap()), "{}", s(&c["name"]));
    }

    // Check 7: an item that adds a key to an open pair is taken while
    // EthClean holds 64.
    let mut co = fresh(&r);
    check_rule(&cases[5], &run_one(&mut co, &r, &l, &item_at(&l, &r, head_at(&start, g1), &[0], day, true), tau));
    let mut cl64 = typed::get::<typed::EthClean, _>(&co, &keys::eth_clean()).unwrap();
    for i in 0..63u64 {
        let p = typed::EthPair { number: 1_000 + i, round: day - 1 };
        let rd = typed::EthRound { roots: 0, signed: vec![0] };
        typed::put(&mut co, &keys::eth_round(p.number, p.round), &rd).unwrap();
        cl64.pairs.push(p);
    }
    assert_eq!(cl64.pairs.len(), 64);
    typed::put(&mut co, &keys::eth_clean(), &cl64).unwrap();
    check_rule(&cases[6], &run_one(&mut co, &r, &l, &item_at(&l, &r, head_at(&start, g1), &[1], day, true), tau));
    assert_eq!(typed::get::<typed::EthClean, _>(&co, &keys::eth_clean()).unwrap().pairs.len(), 64);

    // The clean-up: a pair above the head, opened today, dies the next day.
    let mut cc = fresh(&r);
    let a = item_at(&l, &r, head_at(&start, g1 + 64), &[3], day, true);
    check_rule(&cases[7], &run_one(&mut cc, &r, &l, &a, tau));
    let same = head::clean(&mut cc, &r, tau, u64::MAX, 16).unwrap();
    let next = head::clean(&mut cc, &r, (u64::from(day) + 1) * DAY_MS, u64::MAX, 16).unwrap();
    assert_eq!(
        (u64::from(same.units), u64::from(next.units)),
        (n(&cases[8]["unitsSameDay"]), n(&cases[8]["unitsNextDay"]))
    );
    assert!(typed::get::<typed::EthClean, _>(&cc, &keys::eth_clean()).unwrap().pairs.is_empty());
}

/// A state of the vectors' records, hex key to hex value.
fn load(records: &Value) -> State {
    let d: chain_state::state::Diff =
        records.as_object().unwrap().iter().map(|(k, v)| (unhex(k).unwrap(), Some(unhex(s(v)).unwrap()))).collect();
    let mut st = State::new();
    st.apply(&d).unwrap();
    st
}

/// 1.19's clean-up, block by block: `cleanStop`, a
/// 4-root pair at 70,000 RU a block (two units and EthRound's stop write,
/// then two more and the stop write with roots 0, then the end with none)
/// and from the same pair at 70,500, 70,499 and 0 (the first unit always
/// runs); `cleanCap`, a 20-root pair with budget to spare (16 units, the
/// cap, and the stop write; then the rest and the end). Each block's
/// units, work, the pair's stored roots (none once it ended), its writes
/// and deletes, and the records after it.
#[test]
fn the_clean_ups_stop_write_and_cap() {
    let v = vectors();
    let r = Rules::eth_input_preview(NETWORK_ID_CHAIN_1, start(&v));
    for key in ["cleanStop", "cleanCap"] {
        let cases = v[key].as_array().unwrap();
        let first = &cases[0];
        // The pair's EthRound: its number and round, dead the day after.
        let round_key = first["records"]
            .as_object()
            .unwrap()
            .keys()
            .find(|k| k.starts_with("0x0e0e"))
            .map(|k| unhex(k).unwrap())
            .expect("the pair's EthRound");
        let number = u64::from_be_bytes(round_key[2..10].try_into().unwrap());
        let round = u32::from_be_bytes(round_key[10..14].try_into().unwrap());
        assert_eq!(round_key, keys::eth_round(number, round));
        let tau = (u64::from(round) + 1) * DAY_MS;
        let mut chained = load(&first["records"]);
        for c in &cases[1..] {
            let name = format!("{key}: {}", s(&c["name"]));
            let fresh = s(&c["name"]).starts_with("from the pair");
            let mut st = if fresh { load(&first["records"]) } else { std::mem::replace(&mut chained, State::new()) };
            let before = eth_records(&st);
            let got = head::clean(&mut st, &r, tau, n(&c["left"]), head::CLEAN_UNITS_MAX).unwrap();
            assert_eq!((u64::from(got.units), got.work), (n(&c["units"]), n(&c["work"])), "{name}");
            let after = eth_records(&st);
            let writes: BTreeMap<String, String> =
                after.iter().filter(|(k, v)| before.get(*k) != Some(*v)).map(|(k, v)| (k.clone(), v.clone())).collect();
            let want_writes: BTreeMap<String, String> =
                c["writes"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect();
            assert_eq!(writes, want_writes, "{name}: writes");
            let mut deletes: Vec<String> = before.keys().filter(|k| !after.contains_key(*k)).cloned().collect();
            let mut want_deletes: Vec<String> =
                c["deletes"].as_array().unwrap().iter().map(|d| s(d).to_string()).collect();
            deletes.sort();
            want_deletes.sort();
            assert_eq!(deletes, want_deletes, "{name}: deletes");
            let held = chain_state::records::exists(&st, &round_key).unwrap();
            match c["roots"].as_u64() {
                Some(roots) => {
                    assert!(held, "{name}: EthRound kept");
                    assert_eq!(
                        u64::from(typed::get::<typed::EthRound, _>(&st, &round_key).unwrap().roots),
                        roots,
                        "{name}"
                    );
                }
                None => assert!(!held, "{name}: the pair ended"),
            }
            if let Some(records) = c.get("records") {
                let want: BTreeMap<String, String> =
                    records.as_object().unwrap().iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect();
                assert_eq!(after, want, "{name}: records");
            }
            if !fresh {
                chained = st;
            }
        }
    }
}

/// A clean-up edge's state before its block, from what the vector gives:
/// the records after it, its writes and its deletes. Each pair's EthRound
/// (number and round from its key) holds the roots of its EthRootAt keys,
/// before or after; a deleted EthRootAt names a deleted EthTally of its
/// pair (in index and key order: every one of them goes); the pairs whose
/// EthRound the block deletes come first on EthClean.
fn edge_before(c: &Value, tally: &str) -> State {
    let after: BTreeMap<String, String> =
        c["records"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect();
    let writes: BTreeMap<String, String> =
        c["writes"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect();
    let deletes: Vec<String> = c["deletes"].as_array().unwrap().iter().map(|d| s(d).to_string()).collect();
    let mut st = State::new();
    for (k, v) in after.iter().filter(|(k, _)| !writes.contains_key(*k)) {
        st.apply(&[(unhex(k).unwrap(), Some(unhex(v).unwrap()))].into_iter().collect()).unwrap();
    }
    let pair_of = |k: &str| -> (u64, u32) {
        let b = unhex(k).unwrap();
        (u64::from_be_bytes(b[2..10].try_into().unwrap()), u32::from_be_bytes(b[10..14].try_into().unwrap()))
    };
    let mut ended: Vec<(u64, u32)> = deletes.iter().filter(|k| k.starts_with("0x0e0e")).map(|k| pair_of(k)).collect();
    let mut kept: Vec<(u64, u32)> = writes.keys().filter(|k| k.starts_with("0x0e0e")).map(|k| pair_of(k)).collect();
    ended.sort();
    kept.sort();
    let mut pairs = Vec::new();
    for (number, round) in ended.iter().chain(kept.iter()).copied() {
        let at = |k: &&String| k.starts_with("0x0e0f") && pair_of(k) == (number, round);
        let roots = after.keys().filter(at).count() + deletes.iter().filter(at).count();
        let mut gone_at: Vec<&String> = deletes.iter().filter(at).collect();
        let mut gone_tally: Vec<&String> =
            deletes.iter().filter(|k| k.starts_with("0x0e0d") && pair_of(k) == (number, round)).collect();
        gone_at.sort();
        gone_tally.sort();
        assert_eq!(gone_at.len(), gone_tally.len());
        for (ak, tk) in gone_at.into_iter().zip(gone_tally) {
            let root: B32 = unhex(tk).unwrap()[14..46].try_into().unwrap();
            typed::put(&mut st, &unhex(ak).unwrap(), &typed::EthRootAt { attest_root: root }).unwrap();
            st.apply(&[(unhex(tk).unwrap(), Some(unhex(tally).unwrap()))].into_iter().collect()).unwrap();
        }
        let rk = keys::eth_round(number, round);
        let signed = match writes.get(&hex(&rk)) {
            Some(v) => {
                let mut t = State::new();
                t.apply(&[(rk.clone(), Some(unhex(v).unwrap()))].into_iter().collect()).unwrap();
                typed::get::<typed::EthRound, _>(&t, &rk).unwrap().signed
            }
            None => vec![0x0f],
        };
        typed::put(&mut st, &rk, &typed::EthRound { roots: u32::try_from(roots).unwrap(), signed }).unwrap();
        pairs.push(typed::EthPair { number, round });
    }
    typed::put(&mut st, &keys::eth_clean(), &typed::EthClean { pairs }).unwrap();
    st
}

/// 1.19's clean-up at its edges (`cleanEdges`): a 15-root pair whose end is
/// the 16th unit, so no stop write; pairs of 2 and 20 roots, the cap
/// reached in the second, one stop write, 33 records. Each block's units,
/// work, stored roots, writes, deletes, records after it and the records
/// it touched.
#[test]
fn the_clean_ups_edges() {
    let v = vectors();
    let r = Rules::eth_input_preview(NETWORK_ID_CHAIN_1, start(&v));
    // An EthTally's value as the vectors hold one (the clean-up only
    // deletes it).
    let tally = v["cleanCap"][0]["records"]
        .as_object()
        .unwrap()
        .iter()
        .find(|(k, _)| k.starts_with("0x0e0d"))
        .map(|(_, v)| s(v).to_string())
        .unwrap();
    for c in v["cleanEdges"].as_array().unwrap() {
        let name = s(&c["name"]);
        let mut st = edge_before(c, &tally);
        let before = eth_records(&st);
        let round = typed::get::<typed::EthClean, _>(&st, &keys::eth_clean()).unwrap().pairs[0].round;
        let tau = (u64::from(round) + 1) * DAY_MS;
        let got = head::clean(&mut st, &r, tau, n(&c["left"]), head::CLEAN_UNITS_MAX).unwrap();
        assert_eq!((u64::from(got.units), got.work), (n(&c["units"]), n(&c["work"])), "{name}");
        let after = eth_records(&st);
        let writes: BTreeMap<String, String> =
            after.iter().filter(|(k, v)| before.get(*k) != Some(*v)).map(|(k, v)| (k.clone(), v.clone())).collect();
        let want_writes: BTreeMap<String, String> =
            c["writes"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect();
        assert_eq!(writes, want_writes, "{name}: writes");
        let mut deletes: Vec<String> = before.keys().filter(|k| !after.contains_key(*k)).cloned().collect();
        let mut want_deletes: Vec<String> = c["deletes"].as_array().unwrap().iter().map(|d| s(d).to_string()).collect();
        deletes.sort();
        want_deletes.sort();
        assert_eq!(deletes, want_deletes, "{name}: deletes");
        assert_eq!((writes.len() + deletes.len()) as u64, n(&c["recordsTouched"]), "{name}: records touched");
        let want: BTreeMap<String, String> =
            c["records"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), s(v).to_string())).collect();
        assert_eq!(after, want, "{name}: records");
        match c["roots"].as_u64() {
            Some(roots) => {
                let kept = got.pairs.len();
                let p = typed::get::<typed::EthClean, _>(&st, &keys::eth_clean()).unwrap().pairs[0];
                let rd = typed::get::<typed::EthRound, _>(&st, &keys::eth_round(p.number, p.round)).unwrap();
                assert_eq!((u64::from(rd.roots), kept), (roots, 1), "{name}: the stored roots");
            }
            None => {
                assert!(!chain_state::records::exists(&st, &keys::eth_clean()).unwrap(), "{name}: every pair ended")
            }
        }
    }
}
