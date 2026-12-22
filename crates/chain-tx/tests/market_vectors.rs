//! Rule version 14's 6529 NFT market: the stateless vectors of
//! `vectors-market.json` (made by the reference's `vectors_market.py` from
//! `market.py`; the fixture manifest pins the copy), replayed against chain-tx:
//!
//! - `marketTypes`: the three body types and their hashes, each body's CE
//!   bytes both ways, an orderId, a fillId, a classId, a unitId and a draw;
//! - `marketStep6`: step-6 cases of the three bodies with their codes and
//!   details, and the catalogue's rules for values rule version 14 shuts,
//!   through `Open::TIER_1`;
//! - `marketSigners`: step 5's principal and signer rules;
//! - `marketPrices`: the read prices, each fixed opWork and its parts,
//!   ORDER_END's price and prepay, admission by body, and record sizes.
//!
//! The handlers' and the clearing step's vectors run in chain-exec
//! (`handlers::market`'s tests).

use chain_tx::codes::Reject;
use chain_tx::envelope::{check_header, SignedTx};
use chain_tx::hash::{hex, unhex, unhex32, Abi, B32, ZERO32};
use chain_tx::ids;
use chain_tx::market_ops::{self, Open};
use chain_tx::ops::Op;
use chain_tx::schema::{registry, Reader};
use chain_tx::work::{self, market as price};
use chain_tx::{Rules, TxHeader};
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-market.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap()
}

fn op_code(j: &Json) -> u16 {
    u16::from_str_radix(&s(j)[2..], 16).unwrap()
}

fn result(j: &Json) -> Result<(), Reject> {
    let (code, detail) = (j[0].as_u64().unwrap() as u16, j[1].as_u64().unwrap() as u32);
    match code {
        0 => Ok(()),
        _ => Err(Reject { code, detail }),
    }
}

fn op_of(op: u16, bytes: &Json) -> Op {
    let r = registry();
    let name = format!("{}Body", r.primary_type(op, 1).expect("a primary type"));
    let v = r.decode_body(&name, &mut Reader::new(&unhex(s(bytes)).unwrap())).unwrap();
    Op::from_value(op, &v).unwrap_or_else(|| panic!("0x{op:04X} from its fields"))
}

#[test]
fn the_types_the_bytes_and_the_ids() {
    let v = &file()["marketTypes"];
    let r = registry();
    let bodies = v["bodies"].as_array().unwrap();
    assert_eq!(bodies.len(), 3);
    for b in bodies {
        let c = op_code(&b["op"]);
        let primary = r.primary_type(c, 1).expect("a primary type");
        assert_eq!(primary, s(&b["primary"]), "0x{c:04X}");
        assert_eq!(r.op(c).unwrap().name, s(&b["name"]));
        let body = format!("{primary}Body");
        assert_eq!(r.encode_type(&body), s(&b["bodyType"]), "0x{c:04X}");
        assert_eq!(hex(&r.type_hash(&body)), s(&b["typeHash"]), "0x{c:04X}");
        let op = op_of(c, &b["bytes"]);
        let name: &'static str = Box::leak(body.into_boxed_str());
        let mut out = Vec::new();
        r.encode(&chain_tx::schema::Ty::Struct(name), &op.to_value(), &mut out).unwrap();
        assert_eq!(hex(&out), s(&b["bytes"]), "0x{c:04X} back to bytes");
    }
    let i = &v["ids"];
    let t = b32(&i["txId"]);
    assert_eq!(hex(&ids::object_id(&t, 0, ids::kind::ORDER)), s(&i["orderId"]));
    assert_eq!(hex(&ids::object_id(&t, 0, ids::kind::FILL)), s(&i["fillId"]));
    let w = b32(&i["workId"]);
    let (ci, serial) = (i["classIndex"].as_u64().unwrap(), i["serial"].as_u64().unwrap());
    let class_id = ids::derived_id(&w, ci, 0x1710);
    assert_eq!(hex(&class_id), s(&i["classId"]));
    let unit_id = ids::derived_id(&class_id, serial, 0x1711);
    assert_eq!(hex(&unit_id), s(&i["unitId"]));
    let draw = Abi::tagged("6529.MarketDraw.v1").bytes32(&b32(&i["mix"])).bytes32(&unit_id).bytes32(&t).hash();
    assert_eq!(hex(&draw), s(&i["draw"]));
}

#[test]
fn every_step_6_case() {
    let cases = file()["marketStep6"].as_array().unwrap().clone();
    assert!(cases.len() >= 35, "{}", cases.len());
    let rules = Rules::market_preview([3; 32]);
    for c in &cases {
        let name = s(&c["name"]);
        let op = op_of(op_code(&c["op"]), &c["body"]);
        let got = if c["tier1"].as_bool().unwrap() {
            match &op {
                Op::OrderCreate(o) => market_ops::check_create_open(o, &rules, &Open::TIER_1),
                Op::OrderCancel(o) => market_ops::check_cancel_open(o, &Open::TIER_1),
                Op::OrderFill(o) => market_ops::check_fill_open(o, &rules, &Open::TIER_1),
                _ => unreachable!(),
            }
        } else {
            op.check(&TxHeader::default(), &rules)
        };
        assert_eq!(got, result(&c["result"]), "{name}");
    }
}

/// `marketSigners` through the whole header check, with key types 5 and 6
/// open (`passkeys::open`, as rule version 9 opens them): a wallet signs
/// as key type 1, 5 or 6 with its address and no `authRef` (1.29); a
/// session key, key type 2, names its grant.
#[test]
fn step_5s_signer_rules() {
    let mut rules = Rules::market_preview([3; 32]);
    let mut d = chain_tx::versions::Definition::of(&rules);
    chain_tx::passkeys::open(&mut d);
    rules.define(&d);
    let w = chain_tx::hash::address_word(&[0xa1; 20]);
    let samples = &file()["marketTypes"]["bodies"];
    let mut kinds = std::collections::BTreeSet::new();
    for c in file()["marketSigners"].as_array().unwrap() {
        let op = op_code(&c["op"]);
        let key_type = c["keyType"].as_u64().unwrap() as u8;
        let principal = b32(&c["principal"]);
        kinds.insert(key_type);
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
        let sample = samples.as_array().unwrap().iter().find(|b| op_code(&b["op"]) == op).unwrap();
        let body = op_of(op, &sample["bytes"]);
        let tx = SignedTx {
            network_id: [3; 32],
            header,
            op_type: op,
            op_version: 1,
            body: body.to_value(),
            signatures: vec![],
        };
        let want = result(&c["result"]);
        assert_eq!(check_header(&tx, &rules), want, "0x{op:04X} kt {key_type} {}", s(&c["principal"]));
    }
    assert_eq!(kinds.into_iter().collect::<Vec<_>>(), [1, 2, 5, 6], "every wallet key type and a session key");
}

#[test]
fn the_prices() {
    let v = &file()["marketPrices"];
    let rules = Rules::market_preview([3; 32]);
    assert_eq!(Some(rules.prices().read()), v["read"].as_u64());
    assert_eq!(Some(rules.prices().absent()), v["absent"].as_u64());
    for (c, w) in v["opWork"].as_object().unwrap() {
        let c = u16::from_str_radix(&c[2..], 16).unwrap();
        assert_eq!(work::base_op_work_in(c, &rules), w.as_u64(), "0x{c:04X}");
    }
    assert_eq!(Some(price::ORDER_END_WORK), v["orderEndWork"].as_u64());
    assert_eq!(Some(price::ORDER_END_PREPAY), v["orderEndPrepay"].as_u64());
    assert_eq!(Some(price::FILL_PER_SHARE), v["fillPerShare"].as_u64());
    assert_eq!(Some(price::CANCEL_ENTRY), v["cancelEntry"].as_u64());
    let parts = &v["fillParts"];
    assert_eq!(
        (parts["hold"].as_u64(), parts["buyer"].as_u64(), parts["seller"].as_u64()),
        (Some(price::FILL_HOLD), Some(price::FILL_BUYER), Some(price::FILL_SELLER))
    );
    let r = &v["records"];
    for (k, x) in [
        ("order", price::ORDER_BYTES),
        ("makerOrders", price::MAKER_ORDERS_BYTES),
        ("fill", price::FILL_BYTES),
        ("fillList", price::FILL_LIST_BYTES),
        ("fillListAt", price::FILL_LIST_AT_BYTES),
        ("escrow", price::ESCROW_BYTES),
        ("queue", price::QUEUE_BYTES),
    ] {
        assert_eq!(r[k].as_u64(), Some(x), "{k}");
    }
    for a in v["admission"].as_array().unwrap() {
        let c = op_code(&a["op"]);
        let op = op_of(c, &a["body"]);
        assert_eq!(work::admission_op_work(&op, &rules), a["admissionOpWork"].as_u64(), "0x{c:04X} {op:?}");
    }
}
