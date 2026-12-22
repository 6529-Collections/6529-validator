//! Rule version 14's market: the stateful vectors of `vectors-market.json`
//! (the reference's `vectors_market.py` from `market.py`; the fixture manifest
//! pins the copy in chain-tx's `vectors/spec`), replayed through the
//! handlers and the clearing step. The stateless ones are chain-tx's
//! `tests/market_vectors.rs`.
//!
//! `marketHandlers`: one world from a work to the switch; each step (an
//! NFT transaction that builds the world, a market transaction, a block's
//! clearing step, or ORDER_END) runs on the world the steps before left,
//! and its result and whole world after are the vectors': every NFT and
//! market record byte for byte, the MARKET queue's items, the numbers, and
//! every balance; a clearing step's outcome, each item's price and the
//! units each bid got, is the vectors' too. Then the first and the third
//! block's transactions, in other orders, clear to the same world. A fill,
//! a cancel and two listings run with a meter, which counts what each
//! handler adds. `marketAuctions`: one item's auction alone.
//!
//! The heir rule's kept part (P61 1.23) runs through
//! the same steps from `vectors-heirs.json`'s `heirMarket`, whose world
//! holds each principal's `mergedInto` and `mergedFrom`: a merged
//! creator's primary units, listed by a wallet now bound to the heir, are
//! kept for a buyer bound to the heir and sold to a stranger; a merging
//! creator's, before its merge's stage 5, are sold to the heir's buyer and
//! kept for a co-creator's. Each transaction's opWork is metered.
//!
//! The reference models no envelope but the Receivable it writes for its
//! signer: its handlers see the state after the fee reservation, as these
//! do, and each transaction proves its signing wallet first.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use chain_state::keys::{self, HolderKind};
use chain_state::queue::{self, Item};
use chain_state::state::StateWrite;
use chain_state::{Overlay, State};
use chain_tx::hash::{address_word, hex, unhex, unhex32, word_address, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader};
use serde_json::Value as Json;

use super::super::testkit::{NO_ORDINAL, NO_TDH};
use super::super::Cx;
use crate::error::Fail;
use crate::money;
use crate::numbers;
use crate::params::{Block, Params};
use crate::signer::Signer;
use crate::typed::{self, AddressBinding, FeeShares, Principal};

fn file() -> &'static Json {
    static F: OnceLock<Json> = OnceLock::new();
    F.get_or_init(|| {
        let path = format!("{}/../chain-tx/vectors/spec/vectors-market.json", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    })
}

/// The heir rule's vectors, whose `heirMarket` is in this file's format.
fn heir_file() -> &'static Json {
    static F: OnceLock<Json> = OnceLock::new();
    F.get_or_init(|| {
        let path = format!("{}/../chain-tx/vectors/spec/vectors-heirs.json", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    })
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap()
}

fn dec(j: &Json) -> u128 {
    s(j).parse().unwrap_or_else(|_| panic!("not a decimal: {j}"))
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap()
}

/// The families the reference writes, compared byte for byte: the NFT's
/// and the market's.
const FAMILIES: [u16; 14] =
    [0x1702, 0x1703, 0x1704, 0x1710, 0x1711, 0x1712, 0x1715, 0x1716, 0x1717, 0x1705, 0x1706, 0x1729, 0x172A, 0x172B];

/// The rule set the vectors run: the NFT's and the market's, the currency
/// `cur`.
fn params(cur: B32) -> Params {
    Params::new(Rules { currency_asset: cur, ..Rules::market_preview([0; 32]) })
}

/// The envelope's proof of an address word: its Receivable.
fn prove(st: &mut State, word: &B32) {
    chain_state::records::write(st, &keys::receivable(&word_address(word).unwrap()), vec![]).unwrap();
}

/// A world of the vectors as state. The heir rule's worlds give each
/// principal its `mergedInto` and `mergedFrom` too.
fn state_of(w: &Json) -> State {
    let mut st = State::new();
    for p in w["principals"].as_array().unwrap() {
        let (kind, status) = (p[1].as_u64().unwrap() as u8, p[2].as_u64().unwrap() as u8);
        let merged_into = p.get(3).map_or(ZERO32, b32);
        let merged_from = p.get(4).map_or_else(Vec::new, |l| l.as_array().unwrap().iter().map(b32).collect());
        let pr = Principal { kind, status, merged_into, merged_from, ..Principal::default() };
        typed::put(&mut st, &keys::principal(&b32(&p[0])), &pr).unwrap();
    }
    for b in w["bindings"].as_array().unwrap() {
        let a = word_address(&b32(&b[0])).unwrap();
        let bound = AddressBinding { principal_id: b32(&b[1]), via: 1, ..AddressBinding::default() };
        typed::put(&mut st, &keys::address_binding(&a), &bound).unwrap();
    }
    for b in w["balances"].as_array().unwrap() {
        let kind = HolderKind::from_u8(b[0].as_u64().unwrap() as u8).unwrap();
        money::credit(&mut st, kind, &b32(&b[1]), &b32(&b[2]), dec(&b[3])).unwrap();
    }
    let shares = FeeShares { unassigned: dec(&w["unassigned"]), ..FeeShares::default() };
    typed::put(&mut st, &keys::fee_shares(), &shares).unwrap();
    for (kind, list) in w["numbers"].as_object().unwrap() {
        let kind: u8 = kind.parse().unwrap();
        for (i, n) in list.as_array().unwrap().iter().enumerate() {
            assert_eq!(n[1].as_u64(), Some(i as u64 + 1), "numbers in order");
            numbers::assign(&mut st, kind, &ZERO32, &b32(&n[0]), 0).unwrap();
        }
    }
    for r in w["records"].as_array().unwrap() {
        st.set(&bytes(&r[0]), bytes(&r[1])).unwrap();
    }
    // the wallets that have signed (the 6529 NFT's held sends read them)
    for a in w["proven"].as_array().unwrap() {
        prove(&mut st, &b32(a));
    }
    // the 6529 NFT's own queue (RECEIPT_END) is empty throughout
    assert_eq!(w["queue"].as_array().map(Vec::len), Some(0), "no RECEIPT_END in the market's world");
    st
}

fn records(st: &State) -> BTreeSet<(Vec<u8>, Vec<u8>)> {
    st.entries()
        .unwrap()
        .into_iter()
        .filter(|(k, _)| keys::family_of(k).is_some_and(|f| FAMILIES.contains(&f)))
        .collect()
}

fn balances(st: &State) -> BTreeSet<(u8, B32, B32, u128)> {
    st.entries()
        .unwrap()
        .iter()
        .filter(|(k, _)| keys::family_of(k) == Some(keys::family::BALANCE))
        .map(|(k, _)| {
            let holder: B32 = k[3..35].try_into().unwrap();
            let asset: B32 = k[35..67].try_into().unwrap();
            (k[2], holder, asset, typed::get::<typed::Balance, _>(st, k).unwrap().amount)
        })
        .collect()
}

/// A queue item as the vectors list it: (kind, dueTime, objectRef, data).
type QueueRow = (u16, u64, B32, Vec<u8>);

/// The MARKET queue's item records: their keys and rows.
fn market_items(st: &State) -> Vec<(Vec<u8>, QueueRow)> {
    st.entries()
        .unwrap()
        .into_iter()
        .filter(|(k, _)| keys::family_of(k) == Some(keys::family::QUEUE_ITEM) && k[2] == queue::MARKET)
        .map(|(k, _)| {
            let bucket = u64::from_be_bytes(k[3..11].try_into().unwrap());
            let seq = u64::from_be_bytes(k[11..19].try_into().unwrap());
            let it = queue::item(st, queue::MARKET, bucket, seq).unwrap();
            (k, (it.kind, it.due_time, it.object_ref, it.data))
        })
        .collect()
}

/// `st` is the world `w`, whole.
fn is_world(st: &State, w: &Json, step: &str) {
    let want: BTreeSet<(Vec<u8>, Vec<u8>)> =
        w["records"].as_array().unwrap().iter().map(|r| (bytes(&r[0]), bytes(&r[1]))).collect();
    let got = records(st);
    for (k, v) in got.symmetric_difference(&want) {
        let side = if got.contains(&(k.clone(), v.clone())) { "ours" } else { "theirs" };
        eprintln!("{step}: {side} {} = {}", hex(k), hex(v));
    }
    assert_eq!(got, want, "{step}: the records");
    let want: BTreeSet<(u8, B32, B32, u128)> = w["balances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| (b[0].as_u64().unwrap() as u8, b32(&b[1]), b32(&b[2]), dec(&b[3])))
        .collect();
    assert_eq!(balances(st), want, "{step}: the balances");
    let proven: BTreeSet<B32> = st
        .entries()
        .unwrap()
        .iter()
        .filter(|(k, _)| keys::family_of(k) == Some(keys::family::RECEIVABLE))
        .map(|(k, _)| address_word(&k[2..22].try_into().unwrap()))
        .collect();
    let want: BTreeSet<B32> = w["proven"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(proven, want, "{step}: the addresses that have signed");
    assert_eq!(w["queue"].as_array().map(Vec::len), Some(0), "{step}: no RECEIPT_END");
    let want: BTreeSet<QueueRow> = w["marketQueue"]
        .as_array()
        .unwrap()
        .iter()
        .map(|q| {
            assert_eq!(q[0].as_u64(), Some(u64::from(queue::MARKET)), "{step}: the MARKET queue");
            (q[1].as_u64().unwrap() as u16, q[2].as_u64().unwrap(), b32(&q[3]), bytes(&q[4]))
        })
        .collect();
    let got: BTreeSet<QueueRow> = market_items(st).into_iter().map(|x| x.1).collect();
    assert_eq!(got, want, "{step}: the MARKET queue's items");
    for (kind, list) in w["numbers"].as_object().unwrap() {
        let kind: u8 = kind.parse().unwrap();
        let list = list.as_array().unwrap();
        for n in list {
            let got = numbers::number_of(st, kind, &ZERO32, &b32(&n[0])).unwrap();
            assert_eq!(got, n[1].as_u64(), "{step}: number kind {kind} of {}", s(&n[0]));
        }
        assert_eq!(numbers::next(st, kind, &ZERO32).unwrap(), list.len() as u64 + 1, "{step}: no other number");
    }
}

fn after(st: &State, o: Overlay<'_, State>) -> State {
    let d = o.into_diff();
    let mut a = st.copy_full();
    a.apply(&d).unwrap();
    a
}

/// One transaction step through the handlers: its result and the state
/// after (the state before on a failure).
fn run_tx(st: &State, c: &Json) -> (Result<(), Fail>, State) {
    run_tx_with(st, c, &crate::meter::UNMETERED)
}

/// `run_tx` with `meter` counting what the handler adds.
fn run_tx_with(st: &State, c: &Json, meter: &crate::meter::Meter) -> (Result<(), Fail>, State) {
    // The envelope proves the signing wallet, whatever the handler does.
    let mut proved = st.copy_full();
    prove(&mut proved, &b32(&c["signer"]));
    let st = &proved;
    let principal = if c["principal"].is_null() { ZERO32 } else { b32(&c["principal"]) };
    let signer_word = b32(&c["signer"]);
    let address = word_address(&signer_word).unwrap();
    let signer = match principal == ZERO32 {
        true => Signer::PreIdentity { address },
        false => Signer::Wallet { address },
    };
    let header = TxHeader { principal, key_type: 1, key_id: signer_word, ..TxHeader::default() };
    let params = params(b32(&c["currencyAsset"]));
    let tx_id = b32(&c["txId"]);
    let block = Block { height: 10, time_ms: c["timeMs"].as_u64().unwrap() };
    let cx = Cx {
        header: &header,
        tx_id: &tx_id,
        signer: &signer,
        block: &block,
        params: &params,
        tdh: &NO_TDH,
        rosters: &crate::consensus::NoRosters,
        meter,
        fee: None,
        entry_ordinal: &NO_ORDINAL,
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let code = u16::from_str_radix(&s(&c["op"])[2..], 16).unwrap();
    let r = registry();
    let name = format!("{}Body", r.primary_type(code, 1).unwrap());
    let body = r.decode_body(&name, &mut Reader::new(&bytes(&c["body"]))).unwrap();
    let op = Op::from_value(code, &body).unwrap();
    let mut o = Overlay::new(st);
    match super::super::run(&mut o, &cx, &op) {
        Ok(()) => (Ok(()), after(st, o)),
        Err(e) => (Err(e), st.copy_full()),
    }
}

/// A clearing step or an ORDER_END item. A clearing step's outcome is the
/// vectors' `cleared` (unless `outcome` is false: a block sent in another
/// order, where a fill refused is in no outcome). An item step takes its
/// item off the MARKET queue, as the queue's run does; the reference drops
/// it from its list.
fn run_step(st: &State, c: &Json, outcome: bool) -> State {
    let block = Block { height: c["height"].as_u64().unwrap_or(10), time_ms: c["timeMs"].as_u64().unwrap() };
    let params = params(chain_tx::ids::asset_fake6529());
    let mut o = Overlay::new(st);
    match s(&c["kind"]) {
        "clear" => {
            let out = super::clear(&mut o, &params, &block, &b32(&c["mix"])).unwrap();
            if outcome {
                is_cleared(&out, &c["cleared"], s(&c["name"]));
            }
        }
        "item" => {
            let it = Item {
                kind: super::ORDER_END,
                due_time: c["dueTime"].as_u64().unwrap(),
                object_ref: b32(&c["objectRef"]),
                data: Vec::new(),
            };
            super::order_end(&mut o, &it, block.time_ms).unwrap();
            let gone: Vec<Vec<u8>> =
                market_items(st).into_iter().filter(|(_, x)| x.2 == it.object_ref).map(|(k, _)| k).collect();
            assert_eq!(gone.len(), 1, "the order's one item");
            o.delete(&gone[0]).unwrap();
        }
        k => panic!("a step of kind {k}"),
    }
    after(st, o)
}

fn run_system(st: &State, c: &Json) -> State {
    run_step(st, c, true)
}

/// The step's outcomes are the vectors' `cleared` rows, `[item, price,
/// [[buyer, units]], [buyer]]`: by item, the taken bids with their units
/// and the returned bids, as sets; each fill's units are its pairs'.
fn is_cleared(out: &[super::FillOutcome], want: &Json, step: &str) {
    let want = want.as_array().unwrap();
    let items: BTreeSet<B32> = out.iter().map(|f| f.item).collect();
    assert_eq!(items.len(), want.len(), "{step}: the items cleared");
    for w in want {
        let item = b32(&w[0]);
        let mine: Vec<&super::FillOutcome> = out.iter().filter(|f| f.item == item).collect();
        let taken: BTreeSet<(B32, u64)> = mine.iter().filter(|f| f.units > 0).map(|f| (f.buyer, f.units)).collect();
        let want_taken: BTreeSet<(B32, u64)> =
            w[2].as_array().unwrap().iter().map(|t| (b32(&t[0]), s(&t[1]).parse().unwrap())).collect();
        assert_eq!(taken, want_taken, "{step}: the taken bids of {}", s(&w[0]));
        let returned: BTreeSet<B32> = mine.iter().filter(|f| f.units == 0).map(|f| f.buyer).collect();
        let want_returned: BTreeSet<B32> = w[3].as_array().unwrap().iter().map(b32).collect();
        assert_eq!(returned, want_returned, "{step}: the returned bids of {}", s(&w[0]));
        for f in &mine {
            assert_eq!(f.from.iter().map(|x| x.2).sum::<u64>(), f.units, "{step}: a fill's units are its pairs'");
            if f.units > 0 {
                assert_eq!(f.price, dec(&w[1]), "{step}: the price of {}", s(&w[0]));
            }
        }
    }
}

fn want(j: &Json) -> Result<(), Fail> {
    let (code, detail) = (j[0].as_u64().unwrap() as u16, j[1].as_u64().unwrap() as u32);
    match code {
        0 => Ok(()),
        _ => Err(Fail::Rule(chain_tx::codes::Reject { code, detail })),
    }
}

#[test]
fn every_step_and_its_whole_world() {
    let v = &file()["marketHandlers"];
    let mut st = state_of(&v["start"]);
    is_world(&st, &v["start"], "start");
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() >= 50, "{}", steps.len());
    for c in steps {
        let name = s(&c["name"]);
        st = match s(&c["kind"]) {
            "nft" | "tx" => {
                let (r, a) = run_tx(&st, c);
                assert_eq!(r, want(&c["result"]), "{name}");
                a
            }
            _ => run_system(&st, c),
        };
        is_world(&st, &c["after"], name);
    }
}

/// The world before step `at`, every step before it run.
fn world_before(at: usize) -> State {
    let v = &file()["marketHandlers"];
    let mut st = state_of(&v["start"]);
    for c in &v["steps"].as_array().unwrap()[..at] {
        st = match s(&c["kind"]) {
            "nft" | "tx" => run_tx(&st, c).1,
            _ => run_system(&st, c),
        };
    }
    st
}

/// A block's successful transactions, from the step after the one named
/// `after` to the `nth` clearing step, sent in every rotation and, on odd
/// turns, reversed, clear to the same world: no outcome reads a place in
/// the block. `may_fail` names a transaction some orders refuse, with its
/// one code: a fill sent after its order's cancel.
fn every_order(after: &str, nth: usize, may_fail: Option<(&str, u16)>) {
    let steps = file()["marketHandlers"]["steps"].as_array().unwrap();
    let clear = steps.iter().enumerate().filter(|(_, c)| s(&c["kind"]) == "clear").nth(nth).unwrap().0;
    let start = steps[..clear].iter().rposition(|c| s(&c["name"]).starts_with(after)).unwrap() + 1;
    let block: Vec<&Json> =
        steps[start..clear].iter().filter(|c| s(&c["kind"]) == "tx" && c["result"][0] == 0).collect();
    assert!(block.len() >= 4, "{}", block.len());
    let st0 = world_before(start);
    for turn in 0..block.len() {
        let mut order = block.clone();
        order.rotate_left(turn);
        if turn % 2 == 1 {
            order.reverse();
        }
        let mut st = st0.copy_full();
        let mut refused = false;
        for c in &order {
            let (r, a) = run_tx(&st, c);
            match (r, may_fail) {
                (Ok(()), _) => {}
                (Err(Fail::Rule(e)), Some((name, code))) if s(&c["name"]) == name && e.code == code => refused = true,
                (r, _) => panic!("{} in order {turn}: {r:?}", s(&c["name"])),
            }
            st = a;
        }
        let st = run_step(&st, &steps[clear], !refused);
        is_world(&st, &steps[clear]["after"], &format!("block {} in order {turn}", nth + 1));
    }
}

#[test]
fn the_block_order_changes_nothing() {
    every_order("create E", 0, None);
    every_order("create J", 2, Some(("fill: CAROL, 1 from J", chain_tx::codes::NOT_FOUND)));
}

/// What a handler adds to its fixed opWork, metered: a fill of pooled units
/// by a wallet that holds none of the class (each share of the two splits,
/// and its first Holding and two Owned), a cancel of two entries, a pooled
/// listing (its guard's absent Fill) and a numbered one (its LISTED).
#[test]
fn each_handler_meters_what_it_adds() {
    use chain_tx::work::market as price;
    let steps = file()["marketHandlers"]["steps"].as_array().unwrap();
    let p = params(chain_tx::ids::asset_fake6529());
    let cases: [(&str, u64); 4] = [
        ("fill: CAROL, 4 pooled at up to 130", 4 * price::FILL_PER_SHARE + price::holder_prepay(p.state_ru_per_byte)),
        ("cancel: BOB withdraws J, and a gone order is skipped", 2 * price::CANCEL_ENTRY),
        ("create A: BOB lists 10 pooled at 100", p.prices().absent()),
        ("create C: P's wallet lists unit 1, primary, at 500", price::EVENT),
    ];
    for (name, want) in cases {
        let at = steps.iter().position(|c| s(&c["name"]) == name).unwrap_or_else(|| panic!("{name}"));
        let st = world_before(at);
        let meter = crate::meter::Meter::new(u64::MAX, 0, u64::from(p.state_ru_per_byte));
        let (r, _) = run_tx_with(&st, &steps[at], &meter);
        assert_eq!(r, Ok(()), "{name}");
        assert_eq!(meter.op_work(), want, "{name}: what its handler adds");
    }
    assert_eq!(4 * price::FILL_PER_SHARE + price::holder_prepay(50), 100_250);
}

/// The heir rule's kept part (`heirMarket`), on a world where Q's merge
/// into P has ended and S's has taken its step 1. In one block QW, P's,
/// lists 4 of Q's primary units under a PRIMARY split half to QW and half
/// to RW, and SW2, P's from S's step 1, 4 of S's (half to SW2, half to
/// BOB). In the next, ALICE, P's, is kept on Q's (PRIMARY_KEPT, no split
/// paid, its `primaryQty` rises) and XW, X's, pays RW's half
/// (PRIMARY_SOLD); on S's, ALICE is sold to, since S is not in P's
/// `mergedFrom` before its stage 5, and BOB's half is paid, while TW, the
/// co-creator T's wallet, is kept. Each transaction's result, opWork
/// charged and whole world after; the clearing step's outcome and world,
/// every fill's escrow empty after it; and the four fills in every
/// rotation and its reverse clear to the same world. A settle that
/// ignores the rule pays RW from ALICE's pair too, and fails here.
#[test]
fn the_heirs_kept_part() {
    let v = &heir_file()["heirMarket"];
    let mut st = state_of(&v["start"]);
    is_world(&st, &v["start"], "heirs: start");
    let steps = v["steps"].as_array().unwrap();
    assert_eq!(steps.iter().filter(|c| s(&c["kind"]) == "clear").count(), 1, "one clearing step");
    let p = params(chain_tx::ids::asset_fake6529());
    assert!(p.heirs, "rule version 14's market sets the heir rule");
    let mut txs = Vec::new();
    for c in steps {
        let name = s(&c["name"]);
        st = match s(&c["kind"]) {
            "tx" => {
                let meter = crate::meter::Meter::new(u64::MAX, 0, u64::from(p.state_ru_per_byte));
                let code = u16::from_str_radix(&s(&c["op"])[2..], 16).unwrap();
                let (r, a) = run_tx_with(&st, c, &meter);
                assert_eq!(r, want(&c["result"]), "{name}");
                let charged = chain_tx::work::market::op_work(code).unwrap() + meter.op_work();
                assert_eq!(Some(charged), c["opWork"].as_u64(), "{name}: the opWork charged");
                txs.push((st.copy_full(), c));
                a
            }
            _ => {
                let a = run_system(&st, c);
                let held: Vec<_> = balances(&a).into_iter().filter(|b| b.0 == HolderKind::Escrow as u8).collect();
                assert!(held.is_empty(), "{name}: every fill's escrow ends empty: {held:?}");
                a
            }
        };
        is_world(&st, &c["after"], name);
    }
    // The fills' block, its four fills in every rotation and each
    // rotation's reverse, clears to the same world.
    let clear = steps.iter().find(|c| s(&c["kind"]) == "clear").unwrap();
    let fills: Vec<&Json> = txs.iter().map(|x| x.1).filter(|c| s(&c["name"]).starts_with("fill")).collect();
    assert_eq!(fills.len(), 4);
    let first = txs.iter().find(|x| s(&x.1["name"]).starts_with("fill")).unwrap();
    for turn in 0..fills.len() {
        let mut order = fills.clone();
        order.rotate_left(turn);
        let reverse: Vec<&Json> = order.iter().rev().copied().collect();
        for (way, o) in [("rotation", order), ("reverse", reverse)] {
            let mut st = first.0.copy_full();
            for c in &o {
                let (r, a) = run_tx(&st, c);
                assert_eq!(r, Ok(()), "{} in {way} {turn}", s(&c["name"]));
                st = a;
            }
            let st = run_step(&st, clear, true);
            is_world(&st, &clear["after"], &format!("heirs: the block in {way} {turn}"));
        }
    }
}

/// One item's auction alone, from its bids and asks.
#[test]
fn every_auction() {
    let cases = file()["marketAuctions"].as_array().unwrap();
    assert!(cases.len() >= 6);
    let three = |j: &Json| -> Vec<(u128, u64, B32)> {
        j.as_array().unwrap().iter().map(|x| (dec(&x[0]), s(&x[1]).parse().unwrap(), b32(&x[2]))).collect()
    };
    let index = |j: &Json| j.as_u64().unwrap() as usize;
    for c in cases {
        let name = s(&c["name"]);
        let got = super::auction(&three(&c["bids"]), &three(&c["asks"]));
        assert_eq!(got.price, dec(&c["price"]), "{name}");
        let taken: Vec<(usize, u64)> =
            c["taken"].as_array().unwrap().iter().map(|t| (index(&t[0]), s(&t[1]).parse().unwrap())).collect();
        assert_eq!(got.taken, taken, "{name}");
        let returned: Vec<usize> = c["returned"].as_array().unwrap().iter().map(index).collect();
        assert_eq!(got.returned, returned, "{name}");
        let pairs: Vec<(usize, usize, u64)> = c["pairs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (index(&x[0]), index(&x[1]), s(&x[2]).parse().unwrap()))
            .collect();
        assert_eq!(got.pairs, pairs, "{name}");
    }
}
