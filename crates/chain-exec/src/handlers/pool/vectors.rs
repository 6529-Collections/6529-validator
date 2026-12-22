//! Rule version 19's pools: the stateful vectors of `vectors-pools.json`
//! (the reference's `vectors_pools.py` from `pools.py`; the fixture manifest
//! pins the copy in chain-tx's `vectors/spec`), replayed through the
//! handlers and the clearing step. The stateless ones are chain-tx's
//! `tests/pools_vectors.rs`.
//!
//! - `poolsHandlers`: one world across four blocks; each step's handler,
//!   or the block's clearing step, runs on the world the steps before
//!   left, and its result, detail and whole world after are the vectors':
//!   every Balance, Asset and number, every Pool, PoolPair, Swap, SwapList
//!   and SwapListAt record, and `FeeShares.unassigned`.
//! - `poolsClearing`: the step's choice alone, each swap's taken flag and
//!   output, and the sums.
//! - `poolsTestPool`: after the switch and its POOLS phase, each case's
//!   result and world.
//! - `poolsSwapPrepay`: each swap's result and the new state it prepays
//!   for the step's one new Balance, 0 or 151 bytes.
//!
//! The reference models no envelope: its handlers see the state after the
//! fee reservation, as these do.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use chain_state::keys::{self, HolderKind};
use chain_state::{Overlay, State};
use chain_tx::hash::{hex, unhex32, word_address, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::code;
use chain_tx::pool_ops::{PoolAddLiquidity, PoolCreate, PoolRemoveLiquidity, PoolSwap, BPS};
use chain_tx::rules::Rules;
use serde_json::Value as Json;

use super::super::testkit::{BLOCK, NO_ORDINAL, NO_TDH};
use super::super::Cx;
use super::{choose, Book};
use crate::error::Fail;
use crate::meter::Meter;
use crate::money;
use crate::numbers;
use crate::params::{Block, Params};
use crate::signer::Signer;
use crate::typed::{self, Asset, FeeShares, Pool, PoolPair, Swap, SwapList, SwapListAt};

fn file() -> &'static Json {
    static F: OnceLock<Json> = OnceLock::new();
    F.get_or_init(|| {
        let path = format!("{}/../chain-tx/vectors/spec/vectors-pools.json", env!("CARGO_MANIFEST_DIR"));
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

fn int(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not an integer: {j}"))
}

fn asset_of(a: &Json) -> Asset {
    Asset {
        kind: int(&a["kind"]) as u8,
        decimals: int(&a["decimals"]) as u8,
        cap: dec(&a["cap"]),
        issued: dec(&a["issued"]),
        burned: dec(&a["burned"]),
        controller: b32(&a["controller"]),
        symbol: s(&a["symbol"]).to_owned(),
    }
}

fn pool_of(p: &Json) -> Pool {
    Pool {
        asset_a: b32(&p["assetA"]),
        asset_b: b32(&p["assetB"]),
        lp_asset: b32(&p["lpAsset"]),
        fee_bps: int(&p["feeBps"]) as u16,
        pool_version: int(&p["poolVersion"]) as u8,
        held_a: dec(&p["heldA"]),
        held_b: dec(&p["heldB"]),
    }
}

fn swap_of(w: &Json) -> Swap {
    Swap {
        height: int(&w["height"]),
        side: int(&w["side"]) as u8,
        amount_in: dec(&w["amountIn"]),
        min_out: dec(&w["minOut"]),
        out: dec(&w["out"]),
        state: int(&w["state"]) as u8,
    }
}

/// A world of the vectors as state.
fn state_of(w: &Json) -> State {
    let mut st = State::new();
    for b in w["balances"].as_array().unwrap() {
        let kind = HolderKind::from_u8(int(&b[0]) as u8).unwrap();
        money::credit(&mut st, kind, &b32(&b[1]), &b32(&b[2]), dec(&b[3])).unwrap();
    }
    for a in w["assets"].as_array().unwrap() {
        typed::put(&mut st, &keys::asset(&b32(&a["assetId"])), &asset_of(a)).unwrap();
    }
    for (kind, list) in w["numbers"].as_object().unwrap() {
        let kind: u8 = kind.parse().unwrap();
        for (i, n) in list.as_array().unwrap().iter().enumerate() {
            assert_eq!(n[1].as_u64(), Some(i as u64 + 1), "numbers in order");
            numbers::assign(&mut st, kind, &ZERO32, &b32(&n[0]), 0).unwrap();
        }
    }
    for p in w["pools"].as_array().unwrap() {
        typed::put(&mut st, &keys::pool(&b32(&p["poolId"])), &pool_of(p)).unwrap();
    }
    for p in w["pairs"].as_array().unwrap() {
        let k = keys::pool_pair(&b32(&p[0]), &b32(&p[1]), int(&p[2]) as u16);
        typed::put(&mut st, &k, &PoolPair { pool_id: b32(&p[3]) }).unwrap();
    }
    for x in w["swaps"].as_array().unwrap() {
        typed::put(&mut st, &keys::swap(&b32(&x["poolId"]), &b32(&x["trader"])), &swap_of(x)).unwrap();
    }
    let list = SwapList { height: int(&w["swapList"]["height"]), count: int(&w["swapList"]["count"]) as u32 };
    if list != SwapList::default() {
        typed::put(&mut st, &keys::swap_list(), &list).unwrap();
    }
    for e in w["swapListAt"].as_array().unwrap() {
        let at = SwapListAt { pool_id: b32(&e[1]), trader: b32(&e[2]) };
        typed::put(&mut st, &keys::swap_list_at(int(&e[0]) as u32), &at).unwrap();
    }
    let shares = FeeShares { unassigned: dec(&w["unassigned"]), ..FeeShares::default() };
    typed::put(&mut st, &keys::fee_shares(), &shares).unwrap();
    st
}

/// Every key of a family in `st`.
fn keys_of(st: &State, family: u16) -> BTreeSet<Vec<u8>> {
    st.entries().unwrap().iter().filter(|(k, _)| keys::family_of(k) == Some(family)).map(|(k, _)| k.clone()).collect()
}

/// `st` is the world `w`, whole.
fn is_world(st: &State, w: &Json, step: &str) {
    let want: BTreeSet<Vec<u8>> = w["balances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| keys::balance(HolderKind::from_u8(int(&b[0]) as u8).unwrap(), &b32(&b[1]), &b32(&b[2])))
        .collect();
    assert_eq!(keys_of(st, keys::family::BALANCE), want, "{step}: the balances held");
    for b in w["balances"].as_array().unwrap() {
        let kind = HolderKind::from_u8(int(&b[0]) as u8).unwrap();
        let got = money::balance(st, kind, &b32(&b[1]), &b32(&b[2])).unwrap();
        assert_eq!(got, dec(&b[3]), "{step}: {kind:?} {} {}", s(&b[1]), s(&b[2]));
    }
    let assets = w["assets"].as_array().unwrap();
    let want: BTreeSet<Vec<u8>> = assets.iter().map(|a| keys::asset(&b32(&a["assetId"]))).collect();
    assert_eq!(keys_of(st, keys::family::ASSET), want, "{step}: the assets");
    for a in assets {
        let id = b32(&a["assetId"]);
        assert_eq!(typed::get::<Asset, _>(st, &keys::asset(&id)).unwrap(), asset_of(a), "{step}: {}", hex(&id));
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
    let pools = w["pools"].as_array().unwrap();
    let want: BTreeSet<Vec<u8>> = pools.iter().map(|p| keys::pool(&b32(&p["poolId"]))).collect();
    assert_eq!(keys_of(st, keys::family::POOL), want, "{step}: the pools");
    for p in pools {
        let got = typed::get::<Pool, _>(st, &keys::pool(&b32(&p["poolId"]))).unwrap();
        assert_eq!(got, pool_of(p), "{step}: pool {}", s(&p["poolId"]));
    }
    let pairs = w["pairs"].as_array().unwrap();
    assert_eq!(keys_of(st, keys::family::POOL_PAIR).len(), pairs.len(), "{step}: the pairs");
    for p in pairs {
        let k = keys::pool_pair(&b32(&p[0]), &b32(&p[1]), int(&p[2]) as u16);
        assert_eq!(typed::get::<PoolPair, _>(st, &k).unwrap().pool_id, b32(&p[3]), "{step}: a pair");
    }
    let swaps = w["swaps"].as_array().unwrap();
    assert_eq!(keys_of(st, keys::family::SWAP).len(), swaps.len(), "{step}: the swaps");
    for x in swaps {
        let k = keys::swap(&b32(&x["poolId"]), &b32(&x["trader"]));
        assert_eq!(typed::get::<Swap, _>(st, &k).unwrap(), swap_of(x), "{step}: a swap of {}", s(&x["trader"]));
    }
    let list = typed::get::<SwapList, _>(st, &keys::swap_list()).unwrap();
    assert_eq!(
        (list.height, u64::from(list.count)),
        (int(&w["swapList"]["height"]), int(&w["swapList"]["count"])),
        "{step}: SwapList"
    );
    let at = w["swapListAt"].as_array().unwrap();
    assert_eq!(keys_of(st, keys::family::SWAP_LIST_AT).len(), at.len(), "{step}: SwapListAt");
    for e in at {
        let got = typed::get::<SwapListAt, _>(st, &keys::swap_list_at(int(&e[0]) as u32)).unwrap();
        assert_eq!((got.pool_id, got.trader), (b32(&e[1]), b32(&e[2])), "{step}: SwapListAt {}", e[0]);
    }
    let shares = typed::get::<FeeShares, _>(st, &keys::fee_shares()).unwrap();
    assert_eq!(shares.unassigned, dec(&w["unassigned"]), "{step}: FeeShares.unassigned");
}

/// Runs one step's operation on `st` through the handlers, at the block
/// height and with the keys of the world after it, under `meter`: the
/// result and the state after (the state before on a failure).
fn run(st: &State, c: &Json, world: &Json, currency: B32, meter: &Meter) -> (Result<(), Fail>, State) {
    let signer_word = b32(&c["signer"]);
    let address = word_address(&signer_word).unwrap();
    let signer = Signer::PreIdentity { address };
    let header = TxHeader { principal: ZERO32, key_type: 1, key_id: signer_word, ..TxHeader::default() };
    let rules = Rules {
        currency_asset: currency,
        pool_create_fee: dec(&world["poolCreateFee"]),
        min_liquidity: int(&world["minLiquidity"]),
        ..Rules::rule19_preview([0; 32])
    };
    let params = Params::new(rules);
    let tx_id = b32(&c["txId"]);
    let block = Block { height: int(&world["height"]), time_ms: BLOCK.time_ms };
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
    let b = &c["body"];
    let mut o = Overlay::new(st);
    let op = c.get("op").map_or(code::POOL_SWAP, |x| u16::from_str_radix(&s(x)[2..], 16).unwrap());
    let r = match op {
        code::POOL_CREATE => super::create(
            &mut o,
            &cx,
            &PoolCreate {
                asset_a: b32(&b["assetA"]),
                asset_b: b32(&b["assetB"]),
                amount_a: dec(&b["amountA"]),
                amount_b: dec(&b["amountB"]),
                fee_bps: dec(&b["feeBps"]) as u16,
            },
        ),
        code::POOL_ADD_LIQUIDITY => super::add(
            &mut o,
            &cx,
            &PoolAddLiquidity {
                pool_id: b32(&b["poolId"]),
                max_a: dec(&b["maxA"]),
                max_b: dec(&b["maxB"]),
                min_shares: dec(&b["minShares"]),
            },
        ),
        code::POOL_REMOVE_LIQUIDITY => super::remove(
            &mut o,
            &cx,
            &PoolRemoveLiquidity {
                pool_id: b32(&b["poolId"]),
                shares: dec(&b["shares"]),
                min_a: dec(&b["minA"]),
                min_b: dec(&b["minB"]),
            },
        ),
        code::POOL_SWAP => super::swap(
            &mut o,
            &cx,
            &PoolSwap {
                pool_id: b32(&b["poolId"]),
                asset_in: b32(&b["assetIn"]),
                amount_in: dec(&b["amountIn"]),
                min_out: dec(&b["minOut"]),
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
        Err(e) => (Err(e), st.copy_full()),
    }
}

/// A result `[code, detail]` as a handler's.
fn want(j: &Json) -> Result<(), Fail> {
    let (code, detail) = (int(&j[0]) as u16, int(&j[1]) as u32);
    match code {
        0 => Ok(()),
        _ => Err(Fail::Rule(chain_tx::codes::Reject { code, detail })),
    }
}

#[test]
fn every_handler_step_and_clearing_step_and_its_whole_world() {
    let v = &file()["poolsHandlers"];
    let mut st = state_of(&v["start"]);
    is_world(&st, &v["start"], "start");
    let steps = v["steps"].as_array().unwrap();
    assert!(steps.len() >= 30, "{}", steps.len());
    let mut cleared = 0;
    for c in steps {
        let name = s(&c["name"]);
        let after = &c["after"];
        if s(&c["op"]) == "clearing" {
            let mut o = Overlay::new(&st);
            super::clearing_step(&mut o, int(&after["height"]), &b32(&c["mix"])).unwrap();
            let d = o.into_diff();
            let mut next = st.copy_full();
            next.apply(&d).unwrap();
            is_world(&next, after, name);
            st = next;
            cleared += 1;
            continue;
        }
        let (r, next) = run(&st, c, after, b32(&c["currencyAsset"]), &crate::meter::UNMETERED);
        assert_eq!(r, want(&c["result"]), "{name}");
        is_world(&next, after, name);
        st = next;
    }
    assert_eq!(cleared, 4, "four blocks, each with its clearing step");
}

#[test]
fn the_clearing_choice_alone() {
    for c in file()["poolsClearing"].as_array().unwrap() {
        let name = s(&c["name"]);
        let book = Book { x: dec(&c["x"]), y: dec(&c["y"]), g: BPS - int(&c["feeBps"]) as u128 };
        let swaps: Vec<(B32, Swap)> = c["swaps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                let sw = Swap {
                    height: 1,
                    side: int(&x["side"]) as u8,
                    amount_in: dec(&x["amountIn"]),
                    min_out: dec(&x["minOut"]),
                    out: 0,
                    state: 1,
                };
                (b32(&x["trader"]), sw)
            })
            .collect();
        let (mix, pool) = (b32(&c["mix"]), b32(&c["poolId"]));
        for (t, x) in swaps.iter().map(|(t, _)| t).zip(c["swaps"].as_array().unwrap()) {
            assert_eq!(super::draw(&mix, &pool, t), b32(&x["draw"]), "{name}: the draw");
        }
        let (taken, a, b) = choose(&book, &swaps, &mix, &pool).unwrap();
        assert_eq!((a, b), (dec(&c["a"]), dec(&c["b"])), "{name}: the sums");
        for ((t, sw), x) in swaps.iter().zip(c["swaps"].as_array().unwrap()) {
            assert_eq!(taken.contains(t), x["taken"].as_bool().unwrap(), "{name}: taken");
            let out = if taken.contains(t) { book.out(sw.side, sw.amount_in, a, b).unwrap() } else { 0 };
            assert_eq!(out, dec(&x["out"]), "{name}: the output");
        }
    }
}

#[test]
fn a_test_pool_after_the_switch() {
    let v = &file()["poolsTestPool"];
    let st = state_of(&v["world"]);
    is_world(&st, &v["world"], "the switched world");
    let currency = b32(&v["currencyAsset"]);
    for c in v["cases"].as_array().unwrap() {
        let name = s(&c["name"]);
        let (r, after) = run(&st, c, &v["world"], currency, &crate::meter::UNMETERED);
        assert_eq!(r, want(&c["result"]), "{name}");
        is_world(&after, &c["after"], name);
    }
}

/// `poolsSwapPrepay`: three swaps from one world, each on its own, under a
/// meter: the handler's new state is the vector's `prepaidBytes`, which
/// only the step's one new Balance makes (151 bytes), and the swap is held.
#[test]
fn what_each_swap_prepays() {
    let v = &file()["poolsSwapPrepay"];
    let start = &v["start"];
    let st = state_of(start);
    is_world(&st, start, "the prepay world");
    let currency = b32(&start["assets"][0]["assetId"]);
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for c in cases {
        let name = s(&c["name"]);
        let m = Meter::new(u64::MAX, 0, 50);
        let (r, _) = run(&st, c, start, currency, &m);
        assert_eq!(r, want(&c["result"]), "{name}");
        assert_eq!(m.handler_bytes(), int(&c["prepaidBytes"]), "{name}");
    }
    assert_eq!(chain_tx::work::asset::BALANCE_BYTES, 151);
}
