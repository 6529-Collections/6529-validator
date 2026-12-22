//! Rule version 12's 6529 NFT: the stateful vectors of `vectors-nft.json`
//! (the reference's `vectors_nft.py` from `nft.py`; the fixture manifest pins
//! the copy in chain-tx's `vectors/spec`), replayed through the handlers.
//! The stateless ones are chain-tx's `tests/nft_vectors.rs`.
//!
//! `nftHandlers`: one world, from a collection to a burn after the switch,
//! with sends and mints that wait in receipts, their claims and their
//! returns; each step's handler (or, for a step with `item`, RECEIPT_END)
//! runs on the world the steps before left, under the keys the step names,
//! and its result, detail and whole world after are the vectors': every
//! NFT record byte for byte, the COLLECTION and WORK numbers, every
//! balance, `FeeShares.unassigned`, the addresses that have signed and the
//! RECEIPT_END items queued.
//!
//! The reference models no envelope but the Receivable it writes for its
//! signer, which each step writes first: its handlers see the state after
//! the fee reservation, as these do. Each step is metered: its opWork
//! charged, the fixed opWork and what the handler added before it ended,
//! is the vectors' `opWork`. An item step takes its own item off
//! the queue; the queue's order is chain-state's, tested there.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use chain_state::keys::{self, HolderKind};
use chain_state::queue::{self, Item, EXPIRY};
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
        let path = format!("{}/../chain-tx/vectors/spec/vectors-nft.json", env!("CARGO_MANIFEST_DIR"));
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

/// The families the reference writes, compared byte for byte.
const NFT_FAMILIES: [u16; 11] =
    [0x1702, 0x1703, 0x1704, 0x1710, 0x1711, 0x1712, 0x1713, 0x1714, 0x1715, 0x1716, 0x1717];

/// The envelope's proof of an address word: its Receivable.
fn prove(st: &mut State, word: &B32) {
    chain_state::records::write(st, &keys::receivable(&word_address(word).unwrap()), vec![]).unwrap();
}

/// Every queued item: (bucket, seq, item).
fn queued(st: &State) -> Vec<(u64, u64, Item)> {
    st.entries()
        .unwrap()
        .iter()
        .filter(|(k, _)| keys::family_of(k) == Some(keys::family::QUEUE_ITEM))
        .map(|(k, _)| {
            assert_eq!(k[2], EXPIRY, "queue 1 alone");
            let bucket = u64::from_be_bytes(k[3..11].try_into().unwrap());
            let seq = u64::from_be_bytes(k[11..19].try_into().unwrap());
            (bucket, seq, queue::item(st, EXPIRY, bucket, seq).unwrap())
        })
        .collect()
}

/// A world of the vectors as state.
fn state_of(w: &Json) -> State {
    let mut st = State::new();
    for p in w["principals"].as_array().unwrap() {
        let (kind, status) = (p[1].as_u64().unwrap() as u8, p[2].as_u64().unwrap() as u8);
        typed::put(&mut st, &keys::principal(&b32(&p[0])), &Principal { kind, status, ..Principal::default() })
            .unwrap();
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
    for a in w["proven"].as_array().unwrap() {
        prove(&mut st, &b32(a));
    }
    for q in w["queue"].as_array().unwrap() {
        let kind = u16::from_str_radix(&s(&q[1])[2..], 16).unwrap();
        let it = Item { kind, due_time: q[0].as_u64().unwrap(), object_ref: b32(&q[2]), data: vec![] };
        queue::add(&mut st, EXPIRY, 0, it).unwrap();
    }
    st
}

/// Every record of the NFT's families: (key, value).
fn nft_records(st: &State) -> BTreeSet<(Vec<u8>, Vec<u8>)> {
    st.entries()
        .unwrap()
        .into_iter()
        .filter(|(k, _)| keys::family_of(k).is_some_and(|f| NFT_FAMILIES.contains(&f)))
        .collect()
}

/// Every Balance record: (kind, holder, asset, amount).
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

/// `st` is the world `w`, whole.
fn is_world(st: &State, w: &Json, step: &str) {
    let want: BTreeSet<(Vec<u8>, Vec<u8>)> =
        w["records"].as_array().unwrap().iter().map(|r| (bytes(&r[0]), bytes(&r[1]))).collect();
    let got = nft_records(st);
    for (k, v) in got.symmetric_difference(&want) {
        let side = if got.contains(&(k.clone(), v.clone())) { "ours" } else { "theirs" };
        eprintln!("{step}: {side} {} = {}", hex(k), hex(v));
    }
    assert_eq!(got, want, "{step}: the NFT's records");
    let want: BTreeSet<(u8, B32, B32, u128)> = w["balances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| (b[0].as_u64().unwrap() as u8, b32(&b[1]), b32(&b[2]), dec(&b[3])))
        .collect();
    assert_eq!(balances(st), want, "{step}: the balances");
    for (kind, list) in w["numbers"].as_object().unwrap() {
        let kind: u8 = kind.parse().unwrap();
        let list = list.as_array().unwrap();
        for n in list {
            let got = numbers::number_of(st, kind, &ZERO32, &b32(&n[0])).unwrap();
            assert_eq!(got, n[1].as_u64(), "{step}: number kind {kind} of {}", s(&n[0]));
        }
        assert_eq!(numbers::next(st, kind, &ZERO32).unwrap(), list.len() as u64 + 1, "{step}: no other number");
    }
    let shares = typed::get::<FeeShares, _>(st, &keys::fee_shares()).unwrap();
    assert_eq!(shares.unassigned, dec(&w["unassigned"]), "{step}: FeeShares.unassigned");
    let proven: BTreeSet<B32> = st
        .entries()
        .unwrap()
        .iter()
        .filter(|(k, _)| keys::family_of(k) == Some(keys::family::RECEIVABLE))
        .map(|(k, _)| address_word(&k[2..22].try_into().unwrap()))
        .collect();
    let want: BTreeSet<B32> = w["proven"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(proven, want, "{step}: the addresses that have signed");
    let mut items: Vec<(u64, String, B32)> =
        queued(st).into_iter().map(|(_, _, it)| (it.due_time, format!("0x{:04X}", it.kind), it.object_ref)).collect();
    items.sort();
    let want: Vec<(u64, String, B32)> = w["queue"]
        .as_array()
        .unwrap()
        .iter()
        .map(|q| (q[0].as_u64().unwrap(), s(&q[1]).to_string(), b32(&q[2])))
        .collect();
    assert_eq!(items, want, "{step}: the RECEIPT_END items queued");
}

/// The rule set a step runs under: rule version 12's two open functions,
/// with the step's currency, create fees and keys.
fn rules_of(c: &Json) -> Rules {
    let k = &c["keys"];
    let n = |name: &str| k[name].as_u64().unwrap_or_else(|| panic!("key {name}"));
    Rules {
        currency_asset: b32(&c["currencyAsset"]),
        collection_create_fee: c.get("collectionCreateFee").map_or(0, dec),
        work_create_fee: c.get("workCreateFee").map_or(0, dec),
        max_work_creators: n("maxWorkCreators") as u8,
        max_work_classes: n("maxWorkClasses") as u8,
        max_mint_units: n("maxMintUnits") as u16,
        max_receipts_per_recipient: n("maxReceiptsPerRecipient") as u32,
        max_receipts_per_sender: n("maxReceiptsPerSender") as u32,
        receipt_expiry_ms: n("receiptExpiryMs"),
        ..Rules::nft_held_preview([0; 32])
    }
}

/// Runs a step with `item`: RECEIPT_END for `objectRef` at `timeMs`, its
/// own item taken off the queue.
fn run_item(st: &State, c: &Json) -> State {
    let id = b32(&c["objectRef"]);
    let mut after = st.copy_full();
    let (bucket, seq, _) = queued(st)
        .into_iter()
        .find(|(_, _, it)| it.kind == crate::items::RECEIPT_END && it.object_ref == id)
        .expect("its item is queued");
    after.delete(&keys::queue_item(EXPIRY, bucket, seq)).unwrap();
    super::receipt_end(&mut after, &id, c["timeMs"].as_u64().unwrap()).unwrap();
    after
}

/// Runs one step's operation on `st` through the handlers, metered: the
/// result, the state after (the state before on a failure, as `tx` drops
/// it) and the opWork charged, the fixed opWork and what the handler added
/// before it ended.
fn run(st: &State, c: &Json) -> (Result<(), Fail>, State, u64) {
    let principal = b32(&c["principal"]);
    let signer_word = b32(&c["signer"]);
    let address = word_address(&signer_word).unwrap();
    let signer = match principal == ZERO32 {
        true => Signer::PreIdentity { address },
        false => Signer::Wallet { address },
    };
    let header = TxHeader { principal, key_type: 1, key_id: signer_word, ..TxHeader::default() };
    let params = Params::new(rules_of(c));
    let meter = crate::meter::Meter::unlimited();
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
        meter: &meter,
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
    let res = super::super::run(&mut o, &cx, &op);
    let charged = chain_tx::work::base_op_work_in(code, &params.rules).unwrap() + meter.op_work();
    match res {
        Ok(()) => {
            let d = o.into_diff();
            let mut after = st.copy_full();
            after.apply(&d).unwrap();
            (Ok(()), after, charged)
        }
        Err(e) => (Err(e), st.copy_full(), charged),
    }
}

/// A result `[code, detail]` as a handler's.
fn want(j: &Json) -> Result<(), Fail> {
    let (code, detail) = (j[0].as_u64().unwrap() as u16, j[1].as_u64().unwrap() as u32);
    match code {
        0 => Ok(()),
        _ => Err(Fail::Rule(chain_tx::codes::Reject { code, detail })),
    }
}

#[test]
fn every_handler_step_and_its_whole_world() {
    let v = &file()["nftHandlers"];
    let mut st = state_of(&v["start"]);
    is_world(&st, &v["start"], "start");
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() >= 50, "{}", steps.len());
    for c in steps {
        let name = s(&c["name"]);
        if c.get("item").is_some() {
            let after = run_item(&st, c);
            is_world(&after, &c["after"], name);
            st = after;
            continue;
        }
        // The envelope proves the signing wallet, whatever the handler does.
        prove(&mut st, &b32(&c["signer"]));
        let (r, after, charged) = run(&st, c);
        assert_eq!(r, want(&c["result"]), "{name}");
        assert_eq!(Some(charged), c["opWork"].as_u64(), "{name}: the opWork charged");
        is_world(&after, &c["after"], name);
        st = after;
    }
}
