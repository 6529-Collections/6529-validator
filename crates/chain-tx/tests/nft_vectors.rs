//! Rule version 12's 6529 NFT: the stateless vectors of `vectors-nft.json`
//! (made by the reference's `vectors_nft.py` from `nft.py`; the fixture manifest
//! pins the copy), replayed against chain-tx:
//!
//! - `nftTypes`: the eight body types and their hashes, each body's CE
//!   bytes both ways, a collectionId and a workId;
//! - `nftStep6`: step-6 cases of the eight bodies, each with its code and
//!   detail;
//! - `nftSigners`: step 5's principal and signer rules, for keyType 1, 5
//!   or 6 and a session key;
//! - `nftPrices`: the read prices, each fixed opWork, the held sends'
//!   figures, what the bodies add at admission, the new state at most
//!   that admission counts, and the record sizes.
//!
//! Each runs under rule version 12's two open functions, `nft::open` and
//! `nft_held::open` (`Rules::nft_held_preview`).
//!
//! The handlers' vectors run in chain-exec (`handlers::nft`'s tests).

use chain_tx::codes::Reject;
use chain_tx::envelope::{check_header, SignedTx};
use chain_tx::hash::{hex, unhex, unhex32, B32, ZERO32};
use chain_tx::ids;
use chain_tx::ops::Op;
use chain_tx::schema::{registry, Reader};
use chain_tx::work::{self, nft as price};
use chain_tx::{Rules, TxHeader};
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-nft.json", env!("CARGO_MANIFEST_DIR"));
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

/// The typed body of `op` from its CE bytes.
fn op_of(op: u16, bytes: &Json) -> Op {
    let r = registry();
    let name = format!("{}Body", r.primary_type(op, 1).expect("a primary type"));
    let v = r.decode_body(&name, &mut Reader::new(&unhex(s(bytes)).unwrap())).unwrap();
    Op::from_value(op, &v).unwrap_or_else(|| panic!("0x{op:04X} from its fields"))
}

#[test]
fn the_types_the_bytes_and_the_ids() {
    let v = &file()["nftTypes"];
    let r = registry();
    let bodies = v["bodies"].as_array().unwrap();
    assert_eq!(bodies.len(), 8);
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
    assert_eq!(hex(&ids::object_id(&t, 0, ids::kind::COLLECTION)), s(&i["collectionId"]));
    assert_eq!(hex(&ids::object_id(&t, 0, ids::kind::WORK)), s(&i["workId"]));
}

#[test]
fn every_step_6_case() {
    let cases = file()["nftStep6"].as_array().unwrap().clone();
    assert!(cases.len() >= 100, "{}", cases.len());
    let rules = Rules::nft_held_preview([3; 32]);
    for c in &cases {
        let name = s(&c["name"]);
        let op = op_of(op_code(&c["op"]), &c["body"]);
        assert_eq!(op.check(&TxHeader::default(), &rules), result(&c["result"]), "{name}");
    }
}

#[test]
fn step_5s_signer_rules() {
    // Rule version 12 comes after rule version 9, whose passkey and native
    // wallets (keyTypes 5 and 6, P61 1.29) sign as keyType 1 does.
    let mut rules = Rules::nft_held_preview([3; 32]);
    let mut d = chain_tx::versions::Definition::of(&rules);
    chain_tx::passkeys::open(&mut d);
    rules.define(&d);
    let w = chain_tx::hash::address_word(&[0xa1; 20]);
    let samples = &file()["nftTypes"]["bodies"];
    let mut kinds = std::collections::BTreeSet::new();
    for c in file()["nftSigners"].as_array().unwrap() {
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
    let v = &file()["nftPrices"];
    let rules = Rules::nft_held_preview([3; 32]);
    assert_eq!(Some(rules.prices().read()), v["read"].as_u64());
    assert_eq!(Some(rules.prices().absent()), v["absent"].as_u64());
    for (c, w) in v["opWork"].as_object().unwrap() {
        let c = u16::from_str_radix(&c[2..], 16).unwrap();
        assert_eq!(work::base_op_work_in(c, &rules), w.as_u64(), "0x{c:04X}");
    }
    assert_eq!(Some(price::ACCEPT_OPENS), v["acceptOpens"].as_u64());
    assert_eq!(Some(price::MINT_ENTRY), v["mintEntry"].as_u64());
    let p = rules.prices();
    assert_eq!(Some(p.read()), v["provenRead"].as_u64());
    assert_eq!(Some(price::receipt_open(p)), v["receiptOpen"].as_u64());
    assert_eq!(Some(price::receipt_end(p)), v["receiptEnd"].as_u64());
    assert_eq!(Some(price::minter_records(p)), v["minterRecords"].as_u64());
    let r = &v["records"];
    let want = [
        ("collection", price::COLLECTION_BYTES),
        ("ban", price::BAN_BYTES),
        ("work", price::WORK_BYTES),
        ("creator", price::CREATOR_BYTES),
        ("covenant", price::COVENANT_BYTES),
        ("power", price::POWER_BYTES),
        ("split", price::SPLIT_BYTES),
        ("share", price::SHARE_BYTES),
        ("class", price::CLASS_BYTES),
        ("unit", price::UNIT_BYTES),
        ("holding", price::HOLDING_BYTES),
        ("owned", price::OWNED_BYTES),
        ("seal", price::SEAL_BYTES),
        ("receipt", price::RECEIPT_BYTES),
        ("receiptCount", price::RECEIPT_COUNT_BYTES),
        ("number", price::NUMBER_BYTES),
        ("counter", price::COUNTER_BYTES),
    ];
    for (k, x) in want {
        assert_eq!(r[k].as_u64(), Some(x), "{k}");
    }
    for a in v["admission"].as_array().unwrap() {
        let c = op_code(&a["op"]);
        let op = op_of(c, &a["body"]);
        assert_eq!(work::admission_op_work(&op, &rules), a["admissionOpWork"].as_u64(), "0x{c:04X} {op:?}");
        assert_eq!(price::state_bytes(&op, &rules), a["admissionStateBytes"].as_u64(), "0x{c:04X} {op:?}");
        assert_eq!(work::handler_bound_bytes_under(&op, &rules), price::state_bytes(&op, &rules).unwrap());
    }
}
