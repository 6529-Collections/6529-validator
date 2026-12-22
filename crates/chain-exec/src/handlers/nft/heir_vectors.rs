//! Rule version 14's heir rule (P61 1.18, 1.22 and 1.23 in
//! draft A): `vectors-heirs.json` (the reference's `vectors_heirs.py` from
//! `nft.py`, `assets.py` and `market.py`; the fixture manifest pins the copy in
//! chain-tx's `vectors/spec`), replayed through the handlers.
//!
//! `heirHandlers`: one world where P has taken in Q past its merge's stage
//! 5 and R through Q, S is merging into P before stage 5 and X stands
//! apart, each merging identity's wallets bound to P from its merge's step
//! 1; each step runs under the heir rule or without it (`heirs`, over rule
//! version 12's rule set with its held sends), and its result, the opWork
//! charged and the whole world after are the vectors', as `nftHandlers`'
//! are (`vectors.rs`). `heirOpenings`: the opening where a draft's maker
//! and its collection's controller differ, each on its own hand-built
//! world. `heirAssets`: ASSET_MINT's controller test. `heirOf`: each
//! identity's heir and the Principal records read (`crate::heirs::heir`).
//! `heirAdmission`: each changed body's admission opWork with the rule and
//! without it. `heirMarket`, the market's kept part, runs through the
//! market's own replay (`handlers::market::vectors`).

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

/// The families the reference writes, compared byte for byte.
const NFT_FAMILIES: [u16; 11] =
    [0x1702, 0x1703, 0x1704, 0x1710, 0x1711, 0x1712, 0x1713, 0x1714, 0x1715, 0x1716, 0x1717];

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

/// The world's state: each principal with its `mergedInto` and
/// `mergedFrom`, as the reference keeps them.
fn state_of(w: &Json) -> State {
    let mut st = State::new();
    for p in w["principals"].as_array().unwrap() {
        let (kind, status) = (p[1].as_u64().unwrap() as u8, p[2].as_u64().unwrap() as u8);
        let merged_from = p[4].as_array().unwrap().iter().map(b32).collect();
        let pr = Principal { kind, status, merged_into: b32(&p[3]), merged_from, ..Principal::default() };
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

/// `st` is the world `w`: the NFT's records byte for byte, every balance,
/// the numbers, the addresses that have signed and the RECEIPT_END items.
fn is_world(st: &State, w: &Json, step: &str) {
    let want: BTreeSet<(Vec<u8>, Vec<u8>)> =
        w["records"].as_array().unwrap().iter().map(|r| (bytes(&r[0]), bytes(&r[1]))).collect();
    let got: BTreeSet<(Vec<u8>, Vec<u8>)> = st
        .entries()
        .unwrap()
        .into_iter()
        .filter(|(k, _)| keys::family_of(k).is_some_and(|f| NFT_FAMILIES.contains(&f)))
        .collect();
    for (k, v) in got.symmetric_difference(&want) {
        let side = if got.contains(&(k.clone(), v.clone())) { "ours" } else { "theirs" };
        eprintln!("{step}: {side} {} = {}", hex(k), hex(v));
    }
    assert_eq!(got, want, "{step}: the NFT's records");
    let balances: BTreeSet<(u8, B32, B32, u128)> = st
        .entries()
        .unwrap()
        .iter()
        .filter(|(k, _)| keys::family_of(k) == Some(keys::family::BALANCE))
        .map(|(k, _)| {
            let holder: B32 = k[3..35].try_into().unwrap();
            let asset: B32 = k[35..67].try_into().unwrap();
            (k[2], holder, asset, typed::get::<typed::Balance, _>(st, k).unwrap().amount)
        })
        .collect();
    let want: BTreeSet<(u8, B32, B32, u128)> = w["balances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| (b[0].as_u64().unwrap() as u8, b32(&b[1]), b32(&b[2]), dec(&b[3])))
        .collect();
    assert_eq!(balances, want, "{step}: the balances");
    for (kind, list) in w["numbers"].as_object().unwrap() {
        let kind: u8 = kind.parse().unwrap();
        let list = list.as_array().unwrap();
        for n in list {
            let got = numbers::number_of(st, kind, &ZERO32, &b32(&n[0])).unwrap();
            assert_eq!(got, n[1].as_u64(), "{step}: number kind {kind} of {}", s(&n[0]));
        }
        assert_eq!(numbers::next(st, kind, &ZERO32).unwrap(), list.len() as u64 + 1, "{step}: no other number");
    }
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

/// Rule version 12's rule set with its held sends, with the heir rule or
/// without it, at the step's currency, create fees and keys.
fn rules_of(c: &Json) -> Rules {
    let k = &c["keys"];
    let n = |name: &str| k[name].as_u64().unwrap_or_else(|| panic!("key {name}"));
    Rules {
        heirs: c["heirs"].as_bool().unwrap(),
        currency_asset: b32(&c["currencyAsset"]),
        collection_create_fee: dec(&c["collectionCreateFee"]),
        work_create_fee: dec(&c["workCreateFee"]),
        max_work_creators: n("maxWorkCreators") as u8,
        max_work_classes: n("maxWorkClasses") as u8,
        max_mint_units: n("maxMintUnits") as u16,
        max_receipts_per_recipient: n("maxReceiptsPerRecipient") as u32,
        max_receipts_per_sender: n("maxReceiptsPerSender") as u32,
        receipt_expiry_ms: n("receiptExpiryMs"),
        ..Rules::nft_held_preview([0; 32])
    }
}

/// One step through the handlers, metered: the result, the state after
/// (the state before on a failure) and the opWork charged.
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
    let op = op_of(&c["op"], &c["body"]);
    let code = op.code();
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

/// An operation from its code and body bytes.
fn op_of(code: &Json, body: &Json) -> Op {
    let code = u16::from_str_radix(&s(code)[2..], 16).unwrap();
    let r = registry();
    let name = format!("{}Body", r.primary_type(code, 1).unwrap());
    let body = r.decode_body(&name, &mut Reader::new(&bytes(body))).unwrap();
    Op::from_value(code, &body).unwrap()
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
fn every_heir_step_and_its_whole_world() {
    let v = &file()["heirHandlers"];
    let mut st = state_of(&v["start"]);
    is_world(&st, &v["start"], "start");
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() >= 20, "{}", steps.len());
    let ruled = steps.iter().filter(|c| c["heirs"].as_bool() == Some(true)).count();
    assert!(ruled > 0 && ruled < steps.len(), "steps under the rule and without it");
    for c in steps {
        let name = s(&c["name"]);
        // The envelope proves the signing wallet, whatever the handler does.
        prove(&mut st, &b32(&c["signer"]));
        let (r, after, charged) = run(&st, c);
        assert_eq!(r, want(&c["result"]), "{name}");
        assert_eq!(Some(charged), c["opWork"].as_u64(), "{name}: the opWork charged");
        is_world(&after, &c["after"], name);
        st = after;
    }
}

/// CREATOR_ACCEPT's opening where the draft's maker, P, and its
/// collection's controller differ, on worlds built by hand: controller X,
/// which shares no heir with P (refused, P's and X's Principal read under
/// the rule, 76,400), and controller S, merging into P before its stage 5,
/// whose heir along `mergedInto` is P (opened, 80,100). Without the rule
/// each is refused at 69,000. Every step runs from its case's world.
#[test]
fn each_opening_on_its_own_world() {
    let cases = file()["heirOpenings"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let st = state_of(&case["start"]);
        is_world(&st, &case["start"], s(&case["name"]));
        let steps = case["steps"].as_array().unwrap();
        assert_eq!(steps.len(), 2, "without the rule and under it");
        for c in steps {
            let name = s(&c["name"]);
            let mut before = st.copy_full();
            prove(&mut before, &b32(&c["signer"]));
            let (r, after, charged) = run(&before, c);
            assert_eq!(r, want(&c["result"]), "{name}");
            assert_eq!(Some(charged), c["opWork"].as_u64(), "{name}: the opWork charged");
            is_world(&after, &c["after"], name);
        }
    }
}

#[test]
fn each_identitys_heir_and_its_reads() {
    let st = state_of(&file()["heirHandlers"]["start"]);
    let cases = file()["heirOf"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for c in cases {
        let got = crate::heirs::heir(&st, &b32(&c["identity"])).unwrap();
        assert_eq!(got, (b32(&c["heir"]), c["reads"].as_u64().unwrap()), "{}", s(&c["identity"]));
    }
}

/// ASSET_MINT of an asset Q controls (cap 100, none issued; the
/// generator's asset 0x0a.. and 1 unit to ALICE, 0xa1..), by each signer
/// with its `mergedFrom`, under the rule and without it.
#[test]
fn the_asset_controller_by_the_heir_rule() {
    let cases = file()["heirAssets"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    const ONE: u128 = 1_000_000_000_000_000_000;
    let aid = [0x0a; 32];
    for c in cases {
        let heirs = c["heirs"].as_bool().unwrap();
        let p = b32(&c["principal"]);
        let mut st = State::new();
        let a = typed::Asset {
            kind: chain_tx::asset_ops::kind::TEMPLATE,
            decimals: 18,
            cap: 100 * ONE,
            controller: b32(&c["controller"]),
            symbol: "Q".into(),
            ..typed::Asset::default()
        };
        typed::put(&mut st, &keys::asset(&aid), &a).unwrap();
        let merged_from = c["mergedFrom"].as_array().unwrap().iter().map(b32).collect();
        let pr = Principal { kind: 1, merged_from, ..Principal::default() };
        typed::put(&mut st, &keys::principal(&p), &pr).unwrap();
        let alice = [0xa1; 20];
        let header = TxHeader { principal: p, key_type: 1, key_id: address_word(&alice), ..TxHeader::default() };
        let signer = Signer::Wallet { address: alice };
        let params = Params::new(Rules { heirs, ..Rules::assets_preview([0; 32]) });
        let cx = super::super::testkit::cx(&header, &signer, &params);
        let body = chain_tx::asset_ops::AssetMint {
            asset_id: aid,
            amount: ONE,
            recipient_kind: chain_tx::ops::RECIPIENT_ADDRESS,
            recipient: address_word(&alice),
        };
        let mut o = Overlay::new(&st);
        let got = super::super::asset::mint(&mut o, &cx, &body);
        assert_eq!(got, want(&c["result"]), "heirs {heirs}, {}", s(&c["principal"]));
    }
}

#[test]
fn each_changed_bodys_admission() {
    let rows = file()["heirAdmission"].as_array().unwrap();
    let without = Rules::nft_held_preview([0; 32]);
    let with = Rules { heirs: true, ..without.clone() };
    let market = Rules::market_preview([0; 32]);
    for r in rows {
        let op = op_of(&r["op"], &r["body"]);
        let name = s(&r["op"]);
        if op.code() == chain_tx::ops::code::ORDER_FILL {
            assert_eq!(chain_tx::work::admission_op_work(&op, &market), r["heirs"].as_u64(), "{name}");
            continue;
        }
        assert_eq!(chain_tx::work::admission_op_work(&op, &without), r["without"].as_u64(), "{name}");
        assert_eq!(chain_tx::work::admission_op_work(&op, &with), r["heirs"].as_u64(), "{name}");
    }
}
