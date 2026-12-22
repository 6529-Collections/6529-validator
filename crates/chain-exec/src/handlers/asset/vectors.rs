//! Rule version 12's created assets: the stateful vectors of
//! `vectors-assets.json` (the reference's `vectors_assets.py` from
//! `assets.py`; the fixture manifest pins the copy in chain-tx's
//! `vectors/spec`), replayed through the handlers. The stateless ones are
//! chain-tx's `tests/assets_vectors.rs`.
//!
//! - `assetsHandlers`: one world; each step's handler runs on the world
//!   the steps before left, and its result, detail and whole world after
//!   are the vectors': every Balance, Asset and AssetMeta record, the ASSET
//!   and ADDRESS numbers, and `FeeShares.unassigned`.
//! - `assetsTestAsset`: after the switch's number, each case's result.
//!
//! The reference models no envelope: its handlers see the state after
//! the fee reservation, as these do.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::{Overlay, State};
use chain_tx::asset_ops::{AssetBurn, AssetCreate, AssetMint};
use chain_tx::hash::{hex, unhex, unhex32, word_address, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, BalanceTransfer};
use chain_tx::rules::Rules;
use serde_json::Value as Json;

use super::super::testkit::{BLOCK, NO_ORDINAL, NO_TDH};
use super::super::Cx;
use crate::error::Fail;
use crate::money;
use crate::numbers;
use crate::params::Params;
use crate::signer::Signer;
use crate::typed::{self, Asset, AssetMeta, FeeShares};

fn file() -> &'static Json {
    static F: OnceLock<Json> = OnceLock::new();
    F.get_or_init(|| {
        let path = format!("{}/../chain-tx/vectors/spec/vectors-assets.json", env!("CARGO_MANIFEST_DIR"));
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

fn small<T: TryFrom<u128>>(j: &Json) -> T {
    T::try_from(dec(j)).ok().unwrap_or_else(|| panic!("out of range: {j}"))
}

fn holder_kind(k: u64) -> HolderKind {
    HolderKind::from_u8(k as u8).unwrap_or_else(|| panic!("holder kind {k}"))
}

/// A world of the vectors as state.
fn state_of(w: &Json) -> State {
    let mut s = State::new();
    for b in w["balances"].as_array().unwrap() {
        let kind = holder_kind(b[0].as_u64().unwrap());
        money::credit(&mut s, kind, &b32(&b[1]), &b32(&b[2]), dec(&b[3])).unwrap();
    }
    for a in w["assets"].as_array().unwrap() {
        typed::put(&mut s, &keys::asset(&b32(&a["assetId"])), &asset_of(a)).unwrap();
    }
    for m in w["meta"].as_array().unwrap() {
        typed::put(&mut s, &keys::asset_meta(&b32(&m["assetId"])), &meta_of(m)).unwrap();
    }
    for (kind, list) in w["numbers"].as_object().unwrap() {
        let kind: u8 = kind.parse().unwrap();
        for (i, n) in list.as_array().unwrap().iter().enumerate() {
            assert_eq!(n[1].as_u64(), Some(i as u64 + 1), "numbers in order");
            numbers::assign(&mut s, kind, &ZERO32, &b32(&n[0]), 0).unwrap();
        }
    }
    let shares = FeeShares { unassigned: dec(&w["unassigned"]), ..FeeShares::default() };
    typed::put(&mut s, &keys::fee_shares(), &shares).unwrap();
    s
}

fn asset_of(a: &Json) -> Asset {
    Asset {
        kind: a["kind"].as_u64().unwrap() as u8,
        decimals: a["decimals"].as_u64().unwrap() as u8,
        cap: dec(&a["cap"]),
        issued: dec(&a["issued"]),
        burned: dec(&a["burned"]),
        controller: b32(&a["controller"]),
        symbol: s(&a["symbol"]).to_owned(),
    }
}

fn meta_of(m: &Json) -> AssetMeta {
    AssetMeta {
        creator: b32(&m["creator"]),
        pending_controller: b32(&m["pendingController"]),
        created_ms: m["createdMs"].as_u64().unwrap(),
        metadata_cid: unhex(s(&m["metadataCid"])).unwrap(),
    }
}

/// Every Balance record of `s`: (kind, holder, asset, amount).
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

fn ids_of(st: &State, family: u16) -> BTreeSet<B32> {
    st.entries()
        .unwrap()
        .iter()
        .filter(|(k, _)| keys::family_of(k) == Some(family))
        .map(|(k, _)| k[2..34].try_into().unwrap())
        .collect()
}

/// `s` is the world `w`, whole.
fn is_world(st: &State, w: &Json, step: &str) {
    let want: BTreeSet<(u8, B32, B32, u128)> = w["balances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| (b[0].as_u64().unwrap() as u8, b32(&b[1]), b32(&b[2]), dec(&b[3])))
        .collect();
    assert_eq!(balances(st), want, "{step}: the balances");
    let assets = w["assets"].as_array().unwrap();
    assert_eq!(ids_of(st, keys::family::ASSET), assets.iter().map(|a| b32(&a["assetId"])).collect(), "{step}");
    for a in assets {
        let id = b32(&a["assetId"]);
        assert_eq!(typed::get::<Asset, _>(st, &keys::asset(&id)).unwrap(), asset_of(a), "{step}: {}", hex(&id));
    }
    let meta = w["meta"].as_array().unwrap();
    assert_eq!(ids_of(st, keys::family::ASSET_META), meta.iter().map(|m| b32(&m["assetId"])).collect(), "{step}");
    for m in meta {
        let id = b32(&m["assetId"]);
        assert_eq!(typed::get::<AssetMeta, _>(st, &keys::asset_meta(&id)).unwrap(), meta_of(m), "{step}");
    }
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
}

/// Runs one step's operation on `st` through the handlers: the result and
/// the state after (the state before on a failure).
fn run(st: &State, c: &Json, currency: B32, fee: u128) -> (Result<(), Fail>, State) {
    let principal = b32(&c["principal"]);
    let signer_word = b32(&c["signer"]);
    let address = word_address(&signer_word).unwrap();
    let signer = match principal == ZERO32 {
        true => Signer::PreIdentity { address },
        false => Signer::Wallet { address },
    };
    let header = TxHeader { principal, key_type: 1, key_id: signer_word, ..TxHeader::default() };
    let params =
        Params::new(Rules { currency_asset: currency, asset_create_fee: fee, ..Rules::assets_preview([0; 32]) });
    let tx_id = match c.get("txId") {
        Some(t) => b32(t),
        None => [0x7d; 32],
    };
    let cx = Cx {
        header: &header,
        tx_id: &tx_id,
        signer: &signer,
        block: &BLOCK,
        params: &params,
        tdh: &NO_TDH,
        rosters: &crate::consensus::NoRosters,
        meter: &crate::meter::UNMETERED,
        fee: None,
        entry_ordinal: &NO_ORDINAL,
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let b = &c["body"];
    let mut o = Overlay::new(st);
    let r = match u16::from_str_radix(&s(&c["op"])[2..], 16).unwrap() {
        code::ASSET_CREATE => super::create(
            &mut o,
            &cx,
            &AssetCreate {
                symbol: s(&b["symbol"]).to_owned(),
                decimals: small(&b["decimals"]),
                cap: dec(&b["cap"]),
                supply_mode: small(&b["supplyMode"]),
                initial_supply: dec(&b["initialSupply"]),
                metadata_cid: unhex(s(&b["metadataCid"])).unwrap(),
            },
        ),
        code::ASSET_MINT => super::mint(
            &mut o,
            &cx,
            &AssetMint {
                asset_id: b32(&b["assetId"]),
                amount: dec(&b["amount"]),
                recipient_kind: small(&b["recipientKind"]),
                recipient: b32(&b["recipient"]),
            },
        ),
        code::ASSET_BURN => {
            super::burn(&mut o, &cx, &AssetBurn { asset_id: b32(&b["assetId"]), amount: dec(&b["amount"]) })
        }
        code::BALANCE_TRANSFER => super::super::transfer::transfer(
            &mut o,
            &cx,
            &BalanceTransfer {
                asset_id: b32(&b["assetId"]),
                amount: dec(&b["amount"]),
                recipient_kind: small(&b["recipientKind"]),
                recipient: b32(&b["recipient"]),
                memo: b32(&b["memo"]),
            },
        ),
        other => panic!("0x{other:04X}"),
    };
    match r {
        Ok(()) => {
            let d = o.into_diff();
            let mut after = st.copy_full();
            after.apply(&d).unwrap();
            (Ok(()), after)
        }
        // A failed handler's overlay is dropped, as `tx` drops it.
        Err(e) => (Err(e), st.copy_full()),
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
    let v = &file()["assetsHandlers"];
    let mut st = state_of(&v["start"]);
    is_world(&st, &v["start"], "start");
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() >= 25, "{}", steps.len());
    for c in steps {
        let name = s(&c["name"]);
        let (r, after) = run(&st, c, b32(&c["currencyAsset"]), dec(&c["assetCreateFee"]));
        assert_eq!(r, want(&c["result"]), "{name}");
        is_world(&after, &c["after"], name);
        st = after;
    }
}

#[test]
fn a_test_asset_after_the_switch() {
    let v = &file()["assetsTestAsset"];
    let st = state_of(&v["world"]);
    is_world(&st, &v["world"], "the switched world");
    let currency = b32(&v["currencyAsset"]);
    for c in v["cases"].as_array().unwrap() {
        let name = s(&c["name"]);
        let id = b32(&c["body"]["assetId"]);
        let a = typed::get::<Asset, _>(&st, &keys::asset(&id)).unwrap();
        assert_eq!(super::is_test_asset(&st, &id, &a), Ok(c["testAsset"].as_bool().unwrap()), "{name}");
        let (r, _) = run(&st, c, currency, 0);
        assert_eq!(r, want(&c["result"]), "{name}");
    }
    assert!(records::exists(&st, &keys::asset(&b32(&v["before"]))).unwrap());
}
