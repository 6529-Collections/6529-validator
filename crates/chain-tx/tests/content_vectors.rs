//! Rule version 18's 6529 NFT content changes: the stateless vectors of
//! `vectors-nft-content.json` (made by the reference's
//! `vectors_nft_content.py` from `nft_content.py`; the fixture manifest pins the
//! copy), replayed against chain-tx:
//!
//! - `contentTypes`: the four body types and their hashes, and each sample
//!   body's CE bytes both ways;
//! - `contentStep6`: step 6's cases of the four bodies, each with its code
//!   and detail, and WORK_CREATE's two rules (PROPOSE needs an EDIT entry,
//!   an EDIT entry needs PROPOSE or DECLARED) under rule version 18's
//!   openings and under rule version 12's, where both values fail 0x010A;
//! - `contentSigners`: step 5's principal and signer rules, for keyType 1,
//!   5 or 6 and a session key;
//! - `contentPrices`: each fixed opWork, the record sizes, and for each
//!   body what admission counts, its opWork and the new state at most.
//!
//! Each runs under the reference's rule set for rule version 18: rule
//! version 14's market and heir rule (`Rules::market_preview`) with the
//! content changes opened over it (`content::opened`). The classes run in
//! chain-tx's wallet rules (`wallet_rules`' `content_classes` tests), the
//! handlers' world and the 64-version limit in chain-exec
//! (`handlers::nft::content`'s vectors).

use chain_tx::codes::Reject;
use chain_tx::envelope::{check_header, SignedTx};
use chain_tx::hash::{hex, unhex, unhex32, B32, ZERO32};
use chain_tx::ops::{code, Op};
use chain_tx::schema::{registry, Reader};
use chain_tx::work::{self, nft as price};
use chain_tx::{Rules, TxHeader};
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-nft-content.json", env!("CARGO_MANIFEST_DIR"));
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

/// Rule version 18's rule set as the reference's `rules()` gives it.
fn rules() -> Rules {
    chain_tx::content::opened(Rules::market_preview([3; 32]))
}

/// The four operations, in the reference's order.
const OPS: [u16; 4] = [code::POWER_RENOUNCE, code::CONTENT_SET, code::POWER_CANCEL, code::CONTENT_ACCEPT];

#[test]
fn the_types_and_the_bytes() {
    let r = registry();
    let types = file()["contentTypes"].as_array().unwrap().clone();
    assert_eq!(types.len(), 4);
    let mut seen: Vec<u16> = Vec::new();
    for b in &types {
        let c = op_code(&b["op"]);
        seen.push(c);
        let primary = r.primary_type(c, 1).expect("a primary type");
        assert_eq!(primary, s(&b["primary"]), "0x{c:04X}");
        assert_eq!(r.op(c).unwrap().name, s(&b["name"]), "0x{c:04X}");
        let body = format!("{primary}Body");
        assert_eq!(r.encode_type(&body), s(&b["bodyType"]), "0x{c:04X}");
        assert_eq!(hex(&r.type_hash(&body)), s(&b["typeHash"]), "0x{c:04X}");
        let op = op_of(c, &b["bytes"]);
        let name: &'static str = Box::leak(body.into_boxed_str());
        let mut out = Vec::new();
        r.encode(&chain_tx::schema::Ty::Struct(name), &op.to_value(), &mut out).unwrap();
        assert_eq!(hex(&out), s(&b["bytes"]), "0x{c:04X} back to bytes");
    }
    seen.sort_unstable();
    let mut want = OPS;
    want.sort_unstable();
    assert_eq!(seen, want, "the four");
}

/// Each case's step 6 under rule version 18's rule set; WORK_CREATE's
/// under rule version 12's too (`nft_held_preview`), which opens no
/// PROPOSE and no EDIT.
#[test]
fn every_step_6_case() {
    let cases = file()["contentStep6"].as_array().unwrap().clone();
    let (r18, r12) = (rules(), Rules::nft_held_preview([3; 32]));
    let (mut content, mut work) = (0, 0);
    for c in &cases {
        let name = s(&c["name"]);
        let op_type = op_code(&c["op"]);
        let op = op_of(op_type, &c["body"]);
        assert_eq!(op.check(&TxHeader::default(), &r18), result(&c["result"]), "{name}");
        if op_type == code::WORK_CREATE {
            let want = result(&c["resultRuleVersion12"]);
            assert_eq!(op.check(&TxHeader::default(), &r12), want, "{name}: rule version 12");
            work += 1;
        } else {
            assert!(OPS.contains(&op_type), "{name}");
            assert!(c.get("resultRuleVersion12").is_none(), "{name}");
            content += 1;
        }
    }
    assert_eq!((content, work), (47, 6), "every case");
}

#[test]
fn step_5s_signer_rules() {
    // Rule version 18 comes after rule version 9, whose passkey and native
    // wallets (keyTypes 5 and 6, P61 1.29) sign as keyType 1 does.
    let mut rules = rules();
    let mut d = chain_tx::versions::Definition::of(&rules);
    chain_tx::passkeys::open(&mut d);
    rules.define(&d);
    let w = chain_tx::hash::address_word(&[0xa1; 20]);
    let samples = file()["contentTypes"].clone();
    let mut kinds = std::collections::BTreeSet::new();
    let mut n = 0;
    for c in file()["contentSigners"].as_array().unwrap() {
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
        n += 1;
    }
    assert_eq!(kinds.into_iter().collect::<Vec<_>>(), [1, 2, 5, 6], "every wallet key type and a session key");
    assert_eq!(n, 28, "seven cases for each of the four");
}

#[test]
fn the_prices() {
    let v = &file()["contentPrices"];
    let rules = rules();
    let fixed = v["fixed"].as_object().unwrap();
    assert_eq!(fixed.len(), 4);
    for (c, w) in fixed {
        let c = u16::from_str_radix(&c[2..], 16).unwrap();
        assert!(OPS.contains(&c), "0x{c:04X}");
        assert_eq!(work::base_op_work_in(c, &rules), w.as_u64(), "0x{c:04X}");
        assert_eq!(work::content_op_work(c), w.as_u64(), "0x{c:04X}: the table's");
    }
    let z = &v["sizes"];
    let want = [
        ("standing", price::STANDING_BYTES),
        ("contentVersion", price::CONTENT_VERSION_BYTES),
        ("holdingVersion", price::HOLDING_VERSION_BYTES),
        ("care", price::CARE_BYTES),
    ];
    assert_eq!(z.as_object().unwrap().len(), want.len(), "every size");
    for (k, x) in want {
        assert_eq!(z[k].as_u64(), Some(x), "{k}");
    }
    let cases = v["admission"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for a in cases {
        let name = s(&a["name"]);
        let c = op_code(&a["op"]);
        let op = op_of(c, &a["body"]);
        assert_eq!(work::admission_op_work(&op, &rules), a["opWork"].as_u64(), "{name}");
        assert_eq!(price::state_bytes(&op, &rules), a["newState"].as_u64(), "{name}: its new state");
        assert_eq!(work::handler_bound_bytes_under(&op, &rules), price::state_bytes(&op, &rules).unwrap(), "{name}");
    }
}
