//! P61 3.6's sixth phase, POOLS (rule version 19, "Pools"), against the
//! reference's `poolsSwitch` (`vectors-pools.json`, from `switch.py`;
//! the fixture manifest pins the copy): the switch step and the deletion over a
//! tree of $fake6529, two created assets and two pools, one holding
//! $fake6529. With pools the walk visits ASSET numbers 2 to 5 after phase
//! 5, a block ends inside phase 6, and the pool's $fake6529 reserve is
//! burned. Without, the same tree runs phases 1 to 5 unit for unit the
//! same and leaves that reserve. Rule set L, at its 9 November prices, as
//! 3.6's other deletion vectors run. Whether the walk has phase 6 is the
//! rule set's: each block runs `switch::deletion_in`, the function system
//! work calls, under a rule set that runs POOL_SWAP or one that doesn't.
//! The tree's Pool records decode as 4.3 lays them out, and a chain with
//! pools and no created asset closes phase 6 in its opening unit.

mod common;
#[path = "common/switch.rs"]
mod switch_check;

use chain_exec::switch;
use chain_exec::typed::{self, Asset, Pool};
use chain_exec::Params;
use chain_state::state::StateWrite;
use chain_state::{keys, State};
use chain_tx::hash::{unhex32, B32};
use chain_tx::ops::code;
use chain_tx::rules::Rules;
use serde_json::Value as Json;
use switch_check::{block_eq, cursor_eq, step_eq};

fn vector() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-pools.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap();
    all["poolsSwitch"].clone()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    common::int(v) as u64
}

fn bytes(v: &Json) -> Vec<u8> {
    chain_tx::hash::unhex(v.as_str().unwrap()).unwrap()
}

fn hex(b: &[u8]) -> String {
    chain_tx::hash::hex(b)
}

const N0: u32 = 20_769;

fn load(records: &Json) -> State {
    let mut s = State::new();
    for r in records.as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    s
}

fn records(s: &State) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> =
        s.entries().unwrap().into_iter().filter(|(k, _)| k[0] != 0x0C).map(|(k, v)| (hex(&k), hex(&v))).collect();
    out.sort();
    out
}

fn want_records(v: &Json) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["stateKey"].as_str().unwrap().to_lowercase(), r["valueBytes"].as_str().unwrap().to_lowercase()))
        .collect();
    out.sort();
    out
}

/// The switch entry's rule set over `prev` (3.6).
fn after(prev: &Rules, day: u32) -> Rules {
    Rules {
        version: 2,
        min_tx_rule_version: 2,
        issuance_start_day: day,
        currency_asset: chain_tx::ids::asset_6529(),
        ..prev.clone()
    }
}

/// The rule set in force after the switch, as system work reads it: with
/// the pools' operations (`pools`) or without them, and the vector's
/// `systemChunkItems`.
fn in_force(next: &Rules, pools: bool, blocks: &Json) -> Params {
    let mut r = next.clone();
    r.ops.retain(|&(t, _)| !(code::POOL_CREATE..=code::POOL_SWAP).contains(&t));
    if pools {
        r.ops.extend((code::POOL_CREATE..=code::POOL_SWAP).map(|t| (t, 1)));
    }
    r.system_chunk_items = n(&blocks[0]["systemChunkItems"]) as u32;
    let p = Params::new(r);
    assert_eq!(p.pools(), pools, "the rule set runs POOL_SWAP or not");
    assert!(!p.is_linear(), "the vector's walk reads no VestEntries");
    p
}

/// The switch on the vector's tree, then its deletion block by block under
/// a rule set with or without pools, through `switch::deletion_in`; the
/// state after.
fn run(x: &Json, pools: bool, blocks: &Json, at: &str) -> State {
    let day = n(&x["switchDay"]) as u32;
    let mut s = load(&x["initialRecords"]);
    let mut prev = Rules::with_later_ops([0; 32]);
    prev.issuance_start_day = N0;
    let next = after(&prev, day);
    let got = switch::step(&mut s, &prev, &next, day, 1).unwrap();
    step_eq(&got, &x["switchStep"], at);
    let p = in_force(&next, pools, blocks);
    for (i, b) in blocks.as_array().unwrap().iter().enumerate() {
        let at = format!("{at}, block {i}");
        assert_eq!(n(&b["systemChunkItems"]), u64::from(p.system_chunk_items), "{at}");
        let d = switch::deletion_in(&mut s, n(&b["budget"]), &p).unwrap().unwrap();
        block_eq(&d, b, &at);
        match switch::cursor(&s).unwrap() {
            Some(c) => cursor_eq(&c, &b["cursor"], &at),
            None => assert!(b["cursor"].is_null(), "{at}: the cursor"),
        }
    }
    assert_eq!(switch::deletion_in(&mut s, 1, &p).unwrap(), None);
    s
}

#[test]
fn phase_6_burns_a_pools_fake6529_reserve() {
    let x = vector();
    // the tree's Pool records, which phase 6 never reads, as 4.3 lays
    // them out: the first pool's names $fake6529 and its share
    let s0 = load(&x["initialRecords"]);
    let fake = chain_tx::ids::asset_fake6529();
    for (pool, share) in [("pool", "share"), ("pool2", "share2")] {
        let p = typed::get::<Pool, _>(&s0, &keys::pool(&b32(&x["ids"][pool]))).unwrap();
        assert_eq!((p.lp_asset, p.fee_bps, p.pool_version, p.held_a, p.held_b), (b32(&x["ids"][share]), 30, 1, 0, 0));
        assert!(p.asset_a < p.asset_b);
        assert_eq!(pool == "pool", p.asset_a == fake || p.asset_b == fake, "{pool}");
    }
    let s = run(&x, true, &x["blocks"], "with pools");
    assert_eq!(records(&s), want_records(&x["records"]), "the records after");
    assert_eq!(s.roots().0, b32(&x["appStateRoot"]));
    let fa = typed::get::<Asset, _>(&s, &keys::asset(&chain_tx::ids::asset_fake6529())).unwrap();
    assert_eq!(fa.issued, fa.burned, "every $fake6529 issued is burned");
    let pool = b32(&x["ids"]["pool"]);
    let reserve = keys::balance(keys::HolderKind::PoolReserve, &pool, &chain_tx::ids::asset_fake6529());
    assert!(!chain_state::records::exists(&s, &reserve).unwrap());
}

#[test]
fn without_pools_phases_1_to_5_are_as_they_were() {
    let x = vector();
    let w = &x["withoutPools"];
    let s = run(&x, false, &w["blocks"], "without pools");
    assert_eq!(s.roots().0, b32(&w["appStateRoot"]));
    // The reserve the phase would have deleted is left, as no rule set
    // without pools can hold one.
    let pool = b32(&x["ids"]["pool"]);
    let reserve = keys::balance(keys::HolderKind::PoolReserve, &pool, &chain_tx::ids::asset_fake6529());
    assert!(chain_state::records::exists(&s, &reserve).unwrap());
    let left = w["reserveLeft"].as_array().unwrap();
    assert_eq!(left.len(), 1);
}

/// 3.6's figure for phase 6 on its own, a thousand created assets and a
/// thousand pools, at rule version 1's prices and its budget of
/// 2,000,000 RU, from chain-econ's switch prices.
#[test]
fn phase_6s_size_is_the_vectors() {
    let x = vector();
    let z = &x["size"];
    let p = chain_econ::switch::work::Prices::V1;
    let (created, pools, budget) = (n(&z["created"]), n(&z["pools"]), n(&z["budget"]));
    let ru = p.open_pools() + (created + pools) * p.asset_number() + pools * p.share();
    assert_eq!(ru, n(&z["ru"]));
    assert_eq!(ru.div_ceil(budget - p.block()), n(&z["blocks"]));
    assert_eq!((created + pools).max(1), n(&z["units"]));
}

#[test]
fn with_no_created_asset_phase_6_closes_in_its_opening() {
    let x = vector();
    let v = &x["noAssets"];
    let s = run(v, true, &v["blocks"], "no created asset");
    assert_eq!(s.roots().0, b32(&v["appStateRoot"]));
    let six: Vec<&Json> = v["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|b| b["units"].as_array().unwrap())
        .filter(|u| u["phase"] == "POOLS")
        .collect();
    assert_eq!(six.len(), 1, "the opening alone");
    assert!(six[0]["number"].is_null() && six[0]["closed"] == true);
}
