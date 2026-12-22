//! Rule version 19's pools: the stateless vectors of `vectors-pools.json`
//! (made by the reference's `vectors_pools.py` from `pools.py`;
//! the fixture manifest pins the copy), replayed against chain-tx:
//!
//! - `poolsTypes`: the four body types and their hashes, each body's CE
//!   bytes both ways, a poolId and its share's assetId;
//! - `poolsStep6`: every step-6 case of the four bodies, with its code and
//!   detail;
//! - `poolsSigners`: step 5's principal and signer rules, for a wallet of
//!   keyType 1, 5 or 6 and a session key;
//! - `poolsPrices`: each opWork, the record sizes, each type's new state at
//!   most and its admission figures;
//! - `poolsFeeRange`: 3.2's rules for `poolCreateFee` and `minLiquidity`.
//!
//! The handlers', the swap prepayment's and the clearing step's vectors run
//! in chain-exec (`handlers::pool`'s tests).

use chain_tx::codes::Reject;
use chain_tx::envelope::{check_header, SignedTx};
use chain_tx::hash::{hex, unhex, unhex32, B32, ZERO32};
use chain_tx::ops::{code, Op};
use chain_tx::pool_ops::{self as po, PoolAddLiquidity, PoolCreate, PoolRemoveLiquidity, PoolSwap};
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::work::{self, pool as price};
use chain_tx::{Rules, SigEntry, TxHeader};
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-pools.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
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

fn op_code(j: &Json) -> u16 {
    u16::from_str_radix(&s(j)[2..], 16).unwrap()
}

fn result(j: &Json) -> Result<(), Reject> {
    let (code, detail) = (j[0].as_u64().unwrap() as u16, j[1].as_u64().unwrap() as u32);
    if code == 0 {
        Ok(())
    } else {
        Err(Reject { code, detail })
    }
}

fn op_of(op: u16, b: &Json) -> Op {
    match op {
        code::POOL_CREATE => Op::PoolCreate(PoolCreate {
            asset_a: b32(&b["assetA"]),
            asset_b: b32(&b["assetB"]),
            amount_a: dec(&b["amountA"]),
            amount_b: dec(&b["amountB"]),
            fee_bps: dec(&b["feeBps"]) as u16,
        }),
        code::POOL_ADD_LIQUIDITY => Op::PoolAddLiquidity(PoolAddLiquidity {
            pool_id: b32(&b["poolId"]),
            max_a: dec(&b["maxA"]),
            max_b: dec(&b["maxB"]),
            min_shares: dec(&b["minShares"]),
        }),
        code::POOL_REMOVE_LIQUIDITY => Op::PoolRemoveLiquidity(PoolRemoveLiquidity {
            pool_id: b32(&b["poolId"]),
            shares: dec(&b["shares"]),
            min_a: dec(&b["minA"]),
            min_b: dec(&b["minB"]),
        }),
        code::POOL_SWAP => Op::PoolSwap(PoolSwap {
            pool_id: b32(&b["poolId"]),
            asset_in: b32(&b["assetIn"]),
            amount_in: dec(&b["amountIn"]),
            min_out: dec(&b["minOut"]),
        }),
        _ => panic!("0x{op:04X}"),
    }
}

#[test]
fn the_types_the_bytes_and_the_ids() {
    let v = &file()["poolsTypes"];
    let r = registry();
    let bodies = v["bodies"].as_array().unwrap();
    assert_eq!(bodies.len(), 4);
    for b in bodies {
        let c = op_code(&b["op"]);
        let primary = r.primary_type(c, 1).expect("a primary type");
        assert_eq!(primary, s(&b["primary"]), "0x{c:04X}");
        assert_eq!(r.op(c).unwrap().name, s(&b["name"]));
        let body = format!("{primary}Body");
        assert_eq!(r.encode_type(&body), s(&b["bodyType"]), "0x{c:04X}");
        assert_eq!(hex(&r.type_hash(&body)), s(&b["typeHash"]), "0x{c:04X}");
    }
    for b in v["bodyBytes"].as_array().unwrap() {
        let c = op_code(&b["op"]);
        let op = op_of(c, &b["body"]);
        let want = unhex(s(&b["bytes"])).unwrap();
        let name = format!("{}Body", r.primary_type(c, 1).unwrap());
        let name: &'static str = Box::leak(name.into_boxed_str());
        let mut out = Vec::new();
        r.encode(&Ty::Struct(name), &op.to_value(), &mut out).unwrap();
        assert_eq!(out, want, "0x{c:04X} to bytes");
        let back = r.decode_body(name, &mut Reader::new(&want)).unwrap();
        assert_eq!(Op::from_value(c, &back), Some(op), "0x{c:04X} from bytes");
    }
    let ids = &v["ids"];
    let pool_id = po::pool_id(&b32(&ids["txId"]));
    assert_eq!(hex(&pool_id), s(&ids["poolId"]));
    assert_eq!(hex(&po::lp_asset(&pool_id)), s(&ids["lpAsset"]));
}

#[test]
fn every_step_6_case() {
    let cases = file()["poolsStep6"].as_array().unwrap().clone();
    assert!(cases.len() >= 28, "{}", cases.len());
    let rules = Rules::pools_preview([3; 32]);
    let h = TxHeader::default();
    for c in &cases {
        let op = op_of(op_code(&c["op"]), &c["body"]);
        assert_eq!(op.check(&h, &rules), result(&c["result"]), "{}", s(&c["name"]));
    }
}

#[test]
fn step_5s_signer_rules() {
    // Rule version 19 comes after rule version 9, whose passkey and native
    // wallets (keyTypes 5 and 6, P61 1.29) sign as keyType 1 does; opening
    // them again changes nothing.
    let mut rules = Rules::rule19_preview([3; 32]);
    let mut d = chain_tx::versions::Definition::of(&rules);
    chain_tx::passkeys::open(&mut d);
    rules.define(&d);
    let w = chain_tx::hash::address_word(&[0xa1; 20]);
    let mut kinds = std::collections::BTreeSet::new();
    let cases = &file()["poolsSigners"];
    assert_eq!(cases.as_array().unwrap().len(), 68);
    for c in cases.as_array().unwrap() {
        rules.approvals_contract = match c.get("gate") {
            None => chain_tx::approvals::APPROVALS_CONTRACT,
            Some(gate) if gate == "shut" => [0; 20],
            other => panic!("unexpected pool signer gate: {other:?}"),
        };
        let op = op_code(&c["op"]);
        let key_type = c["keyType"].as_u64().unwrap() as u8;
        let principal = b32(&c["principal"]);
        kinds.insert(key_type);
        // A session key names its grant; a wallet its address.
        let wallet = key_type != 2;
        let header = TxHeader {
            rule_version: rules.version,
            principal,
            key_type,
            key_id: if wallet { w } else { [0x5a; 32] },
            auth_ref: if wallet { ZERO32 } else { [0x6a; 32] },
            not_before: 0,
            expires_at: 1_000,
            fee_mode: 3,
            ..TxHeader::default()
        };
        let body = match op {
            code::POOL_CREATE => Op::PoolCreate(PoolCreate::default()),
            code::POOL_ADD_LIQUIDITY => Op::PoolAddLiquidity(PoolAddLiquidity::default()),
            code::POOL_REMOVE_LIQUIDITY => Op::PoolRemoveLiquidity(PoolRemoveLiquidity::default()),
            _ => Op::PoolSwap(PoolSwap::default()),
        };
        let tx = SignedTx {
            network_id: [3; 32],
            header,
            op_type: op,
            op_version: 1,
            body: body.to_value(),
            signatures: vec![],
        };
        if matches!(key_type, 3 | 24) {
            // A nonzero but unrecognized approval contract must also remain closed.
            let mut wrong = rules.clone();
            wrong.approvals_contract = [0x77; 20];
            assert_eq!(check_header(&tx, &wrong), Err(Reject::header(chain_tx::codes::KEY_TYPE_NOT_ALLOWED, 3)));
        }
        assert_eq!(check_header(&tx, &rules), result(&c["result"]), "0x{op:04X} kt {key_type} {}", s(&c["principal"]));
    }
    assert_eq!(kinds.into_iter().collect::<Vec<_>>(), [1, 2, 3, 5, 6, 24], "every wallet key type and a session key");
}

#[test]
fn the_prices_and_the_admission() {
    let v = &file()["poolsPrices"];
    let rules = Rules::pools_preview([3; 32]);
    for (c, w) in v["opWork"].as_object().unwrap() {
        let c = u16::from_str_radix(&c[2..], 16).unwrap();
        assert_eq!(work::base_op_work_in(c, &rules), w.as_u64(), "0x{c:04X}");
    }
    let r = &v["records"];
    let want = [
        (price::POOL_BYTES, "pool"),
        (price::POOL_PAIR_BYTES, "poolPair"),
        (price::SWAP_BYTES, "swap"),
        (price::SWAP_LIST_BYTES, "swapList"),
        (price::SWAP_LIST_AT_BYTES, "swapListAt"),
        (price::SHARE_ASSET_BYTES, "shareAsset"),
        (work::asset::BALANCE_BYTES, "balance"),
        (work::asset::NUMBER_BYTES, "number"),
    ];
    for (mine, k) in want {
        assert_eq!(Some(mine), r[k].as_u64(), "{k}");
    }
    let sigs = [SigEntry { role: 0, key_type: 1, sig: vec![1; 65], proof: vec![] }];
    let body = |c: u16| match c {
        code::POOL_CREATE => Op::PoolCreate(PoolCreate::default()),
        code::POOL_ADD_LIQUIDITY => Op::PoolAddLiquidity(PoolAddLiquidity::default()),
        code::POOL_REMOVE_LIQUIDITY => Op::PoolRemoveLiquidity(PoolRemoveLiquidity::default()),
        _ => Op::PoolSwap(PoolSwap::default()),
    };
    for (c, a) in v["admission"].as_object().unwrap() {
        let c = u16::from_str_radix(&c[2..], 16).unwrap();
        let op = body(c);
        assert_eq!(Some(price::state_bytes(c).unwrap()), v["stateBytes"][format!("0x{c:04X}")].as_u64());
        assert_eq!(work::admission_op_work(&op, &rules), a["opWork"].as_u64(), "0x{c:04X}");
        assert_eq!(Some(work::handler_bound_bytes_under(&op, &rules)), a["handlerBytes"].as_u64(), "0x{c:04X}");
        assert_eq!(work::admission_bound(&op, &sigs, &rules, false), a["leastMaxWork"].as_u64(), "0x{c:04X}");
    }
}

/// 3.2's [19] rules, in the order the rule set holds them: the file's
/// faults are `Rules::faults`' exactly.
#[test]
fn the_keys_ranges() {
    let base = Rules::pools_preview([3; 32]);
    for c in file()["poolsFeeRange"].as_array().unwrap() {
        let mut r = base.clone();
        match s(&c["key"]) {
            "poolCreateFee" => r.pool_create_fee = dec(&c["value"]),
            "minLiquidity" => r.min_liquidity = dec(&c["value"]) as u64,
            k => panic!("{k}"),
        }
        let want: Vec<String> = c["faults"].as_array().unwrap().iter().map(|f| s(f).to_owned()).collect();
        assert_eq!(r.faults(), want, "{} {}", s(&c["key"]), s(&c["value"]));
    }
}
