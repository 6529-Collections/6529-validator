//! Rule version 12's created assets: the stateless vectors of
//! `vectors-assets.json` (made by the reference's `vectors_assets.py` from
//! `assets.py`; the fixture manifest pins the copy), replayed against chain-tx:
//!
//! - `assetsTypes`: the three body types and their hashes, each body's CE
//!   bytes both ways, an assetId;
//! - `assetsStep6`: every step-6 case of the three bodies and of
//!   BALANCE_TRANSFER's field 1, with its code and detail;
//! - `assetsSigners`: step 5's principal and signer rules, for a wallet of
//!   keyType 1, 5 or 6 and a session key;
//! - `assetsPrices`: each opWork, the transfer's extra and each type's new
//!   state at most;
//! - `assetsAdmission`: step 9's admission opWork, the handler state the
//!   work bound adds and the least maxWork of each type;
//! - `assetsFeeRange`: 3.2's rule for `assetCreateFee`.
//!
//! The handlers' vectors run in chain-exec (`handlers::asset`'s tests).

use chain_tx::asset_ops::{AssetBurn, AssetCreate, AssetMint};
use chain_tx::codes::Reject;
use chain_tx::envelope::{check_header, SignedTx};
use chain_tx::hash::{hex, unhex, unhex32, B32, ZERO32};
use chain_tx::ids;
use chain_tx::ops::{code, BalanceTransfer, Op};
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::work::{self, asset as price};
use chain_tx::{Rules, SigEntry, TxHeader};
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-assets.json", env!("CARGO_MANIFEST_DIR"));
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

fn small<T: TryFrom<u128>>(j: &Json) -> T {
    T::try_from(dec(j)).ok().unwrap_or_else(|| panic!("out of range: {j}"))
}

fn op_code(j: &Json) -> u16 {
    u16::from_str_radix(&s(j)[2..], 16).unwrap()
}

/// A result `[code, detail]`.
fn result(j: &Json) -> Result<(), Reject> {
    let (code, detail) = (j[0].as_u64().unwrap() as u16, j[1].as_u64().unwrap() as u32);
    if code == 0 {
        Ok(())
    } else {
        Err(Reject { code, detail })
    }
}

/// The typed body of operation `op` from the vectors' fields.
fn op_of(op: u16, b: &Json) -> Op {
    match op {
        code::ASSET_CREATE => Op::AssetCreate(AssetCreate {
            symbol: s(&b["symbol"]).to_owned(),
            decimals: small(&b["decimals"]),
            cap: dec(&b["cap"]),
            supply_mode: small(&b["supplyMode"]),
            initial_supply: dec(&b["initialSupply"]),
            metadata_cid: unhex(s(&b["metadataCid"])).unwrap(),
        }),
        code::ASSET_MINT => Op::AssetMint(AssetMint {
            asset_id: b32(&b["assetId"]),
            amount: dec(&b["amount"]),
            recipient_kind: small(&b["recipientKind"]),
            recipient: b32(&b["recipient"]),
        }),
        code::ASSET_BURN => Op::AssetBurn(AssetBurn { asset_id: b32(&b["assetId"]), amount: dec(&b["amount"]) }),
        code::BALANCE_TRANSFER => Op::BalanceTransfer(BalanceTransfer {
            asset_id: b32(&b["assetId"]),
            amount: dec(&b["amount"]),
            recipient_kind: small(&b["recipientKind"]),
            recipient: b32(&b["recipient"]),
            memo: b32(&b["memo"]),
        }),
        _ => panic!("0x{op:04X}"),
    }
}

/// The rule set a case names: created assets or not, and the currency in
/// force.
fn rules_of(assets: bool, currency: B32) -> Rules {
    let base = if assets { Rules::assets_preview([3; 32]) } else { Rules::ptdh_preview([3; 32]) };
    assert_eq!(base.assets(), assets);
    Rules { currency_asset: currency, ..base }
}

#[test]
fn the_types_the_bytes_and_an_asset_id() {
    let v = &file()["assetsTypes"];
    let r = registry();
    for b in v["bodies"].as_array().unwrap() {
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
    let a = &v["assetId"];
    assert_eq!(hex(&ids::object_id(&b32(&a["txId"]), 0, ids::kind::ASSET)), s(&a["assetId"]));
}

#[test]
fn every_step_6_case() {
    let v = file();
    let cases = v["assetsStep6"].as_array().unwrap();
    assert!(cases.len() >= 60, "{}", cases.len());
    for c in cases {
        let name = s(&c["name"]);
        let op = op_of(op_code(&c["op"]), &c["body"]);
        let rules = rules_of(c["assets"].as_bool().unwrap(), b32(&c["currencyAsset"]));
        let h = TxHeader { principal: b32(&c["principal"]), ..TxHeader::default() };
        assert_eq!(op.check(&h, &rules), result(&c["result"]), "{name}");
    }
}

#[test]
fn step_5s_signer_rules() {
    let v = file();
    // Rule version 12 comes after rule version 9, whose passkey and native
    // wallets (keyTypes 5 and 6, P61 1.29) sign as keyType 1 does.
    let mut rules = Rules::assets_preview([3; 32]);
    let mut d = chain_tx::versions::Definition::of(&rules);
    chain_tx::passkeys::open(&mut d);
    rules.define(&d);
    let w = chain_tx::hash::address_word(&[0xa1; 20]);
    let mut kinds = std::collections::BTreeSet::new();
    for c in v["assetsSigners"].as_array().unwrap() {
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
            code::ASSET_CREATE => Op::AssetCreate(AssetCreate::default()),
            code::ASSET_MINT => Op::AssetMint(AssetMint::default()),
            _ => Op::AssetBurn(AssetBurn::default()),
        };
        let tx = SignedTx {
            network_id: [3; 32],
            header,
            op_type: op,
            op_version: 1,
            body: body.to_value(),
            signatures: vec![],
        };
        assert_eq!(check_header(&tx, &rules), result(&c["result"]), "0x{op:04X} kt {key_type} {}", s(&c["principal"]));
    }
    assert_eq!(kinds.into_iter().collect::<Vec<_>>(), [1, 2, 5, 6], "every wallet key type and a session key");
}

/// `assetsAdmission`, with one wallet's signature and no policy: each
/// type's admission opWork, the handler state step 9's work bound adds,
/// and the least maxWork, the bound itself. "0x0901" is a created asset's
/// transfer; a transfer of the currency keeps 5.4's 55,300.
#[test]
fn the_admission_bounds() {
    let all = file();
    let v = &all["assetsAdmission"];
    let rules = Rules::assets_preview([3; 32]);
    assert_eq!(Some(u64::from(rules.state_ru_per_byte)), v["stateRuPerByte"].as_u64());
    assert_eq!(work::sig_work(1), v["sigWork"].as_u64());
    assert_eq!(Some(work::ENVELOPE_STATE_BYTES), v["envelopeBytes"].as_u64());
    let sigs = [SigEntry { role: 0, key_type: 1, sig: vec![1; 65], proof: vec![] }];
    let bodies = all["assetsTypes"]["bodyBytes"].as_array().unwrap();
    let created = b32(&bodies[1]["body"]["assetId"]);
    assert_ne!(created, rules.currency_asset);
    let mut to = ZERO32;
    to[12..].fill(0xA2);
    let transfer = |asset_id: B32| {
        Op::BalanceTransfer(BalanceTransfer {
            asset_id,
            amount: 1,
            recipient_kind: chain_tx::ops::RECIPIENT_ADDRESS,
            recipient: to,
            memo: ZERO32,
        })
    };
    let mut ops: Vec<(u16, Op)> =
        bodies.iter().map(|b| (op_code(&b["op"]), op_of(op_code(&b["op"]), &b["body"]))).collect();
    ops.push((code::BALANCE_TRANSFER, transfer(created)));
    let types = v["types"].as_object().unwrap();
    assert_eq!(types.len(), ops.len());
    for (c, op) in &ops {
        let t = &types[&format!("0x{c:04X}")];
        assert_eq!(work::admission_op_work(op, &rules), t["opWork"].as_u64(), "0x{c:04X}");
        assert_eq!(Some(work::handler_bound_bytes_under(op, &rules)), t["handlerBytes"].as_u64(), "0x{c:04X}");
        assert_eq!(work::admission_bound(op, &sigs, &rules, false), t["leastMaxWork"].as_u64(), "0x{c:04X}");
    }
    // The currency's transfer is untouched by the row.
    assert_eq!(work::admission_op_work(&transfer(rules.currency_asset), &rules), Some(55_300));
}

/// `assetsFeeRange`: over the created assets' rule set, `assetCreateFee`
/// at 0 and at 21e27 holds, above it is 3.2's one fault.
#[test]
fn the_create_fee_range() {
    let base = Rules::assets_preview([3; 32]);
    for c in file()["assetsFeeRange"].as_array().unwrap() {
        let r = Rules { asset_create_fee: dec(&c["assetCreateFee"]), ..base.clone() };
        let want: Vec<String> = c["faults"].as_array().unwrap().iter().map(|f| s(f).to_owned()).collect();
        assert_eq!(r.faults(), want, "{}", s(&c["assetCreateFee"]));
    }
}

#[test]
fn the_prices() {
    let v = &file()["assetsPrices"];
    let rules = Rules::assets_preview([3; 32]);
    for (c, w) in v["opWork"].as_object().unwrap() {
        let c = u16::from_str_radix(&c[2..], 16).unwrap();
        assert_eq!(work::base_op_work_in(c, &rules), w.as_u64(), "0x{c:04X}");
    }
    assert_eq!(work::base_op_work_in(code::BALANCE_TRANSFER, &rules), v["transferOpWork"].as_u64());
    assert_eq!(Some(price::transfer_extra_at(rules.prices())), v["transferExtra"].as_u64());
    let sb = &v["stateBytes"];
    assert_eq!(Some(price::CREATE_STATE_BYTES), sb["0x1401"].as_u64());
    assert_eq!(Some(price::MINT_STATE_BYTES), sb["0x1402"].as_u64());
    assert_eq!(Some(0), sb["0x1403"].as_u64());
    assert_eq!(Some(price::TRANSFER_STATE_BYTES), sb["0x0901"].as_u64());
    let r = &v["records"];
    assert_eq!(
        (
            Some(price::ASSET_BYTES),
            Some(price::ASSET_META_BYTES),
            Some(price::BALANCE_BYTES),
            Some(price::NUMBER_BYTES)
        ),
        (r["asset11"].as_u64(), r["assetMeta37"].as_u64(), r["balance"].as_u64(), r["number"].as_u64())
    );
}
