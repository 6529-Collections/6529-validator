//! 6529 AI's vectors for the AI row (P61 1.17, as 6529 AI's
//! docs/chain-transactions.md revises it):
//! `vectors/ai/chain-transactions-vectors.json`, 6529-ai draft A's
//! docs/chain-transactions-vectors.json (the fixture manifest). Until the chain
//! reference writes its own, they are the row's test: 117 in sequence (33
//! PROVIDER_REGISTER, 16 PROVIDER_UPDATE, 1 PROVIDER_EXIT and 67
//! SERVING_GRANT) and 26 crafted (25 SERVING_GRANT and 1 PROVIDER_UPDATE),
//! 143 in all.
//!
//! This test is the stateless half, steps 1 to 6 (chain-exec's
//! tests/ai_vectors.rs replays the 143 through step 9 and the handlers):
//! each transaction's bytes, its txId, headerHash, payloadHash, encodeType,
//! typeHash, domain separator and size, and that its signature recovers to
//! its signer; for a signed grant, that its body signature recovers to the
//! account over the ChainServingGrant the chain rebuilds. A refusal at
//! steps 1 to 6 is found by running the stages one at a time, the first
//! that fails giving the step, and `envelope::admit` must give the same
//! refusal.
//!
//! The rule set is `Rules::ai_preview_at` on the vectors' network at the
//! rule version the file names, 10, the one that opens the row: row 9's
//! definition with `ai::open` over it, so its passkeys, co-signers and
//! rules on any wallet are on beside the row. Step 4 takes a header's rule
//! version up to the one in force, so under 8 or 9 every vector that
//! passes steps 1 to 3 fails 0x0108 there.
//!
//! A body over its CE maxima, an opVersion the row doesn't run, a variant
//! case it doesn't define and PROVIDER_EXIT have no schema here that hashes
//! them, so their hashes are taken under a registry with the same type
//! strings and no maxima (`lenient`): EIP-712 hashes no maximum.

use chain_tx::ai_ops::{self, ServingGrant};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, check_header, check_signature_list, domain_separator, SignedTx};
use chain_tx::hash::{hex, keccak256_parts, unhex, word_address, B32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, Op};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader, Registry, Ty, Value};
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/vectors/ai/chain-transactions-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn x(v: &Json) -> Vec<u8> {
    unhex(s(v)).unwrap_or_else(|| panic!("not hex: {v}"))
}

fn b32(v: &Json) -> B32 {
    x(v).try_into().unwrap_or_else(|_| panic!("not 32 bytes: {v}"))
}

/// The 143: `vectors`, then `craftedVectors`.
fn all(f: &Json) -> Vec<&Json> {
    f["vectors"].as_array().unwrap().iter().chain(f["craftedVectors"].as_array().unwrap()).collect()
}

/// The rule set the vectors run under: `ai_preview` at the rule version
/// the file names, on their network.
fn rules(f: &Json) -> Rules {
    Rules::ai_preview_at(b32(&f["networkId"]), u32::try_from(f["ruleVersion"].as_u64().unwrap()).unwrap())
}

/// A type with no CE maximum, the inner types kept: EIP-712 names no
/// maximum, so the type strings stay as they are.
fn unbounded(t: &Ty) -> Ty {
    match t {
        Ty::Bytes(_) => Ty::Bytes(1 << 20),
        Ty::List(inner, _) => Ty::List(Box::new(unbounded(inner)), 1 << 10),
        other => other.clone(),
    }
}

/// A registry with the vectors' type strings and no CE maxima: the four
/// bodies, PROVIDER_EXIT's empty one, and the header.
fn lenient() -> Registry {
    let body = |name: &str| -> Vec<(&'static str, Ty)> {
        registry().fields(name).unwrap().iter().map(|(n, t)| (*n, unbounded(t))).collect()
    };
    let primary = |b: &'static str| vec![("header", Ty::Struct("TxHeader")), ("body", Ty::Struct(b))];
    Registry::with_structs(vec![
        ("TxHeader", registry().fields("TxHeader").unwrap().clone()),
        ("ProviderRegisterBody", body("ProviderRegisterBody")),
        ("ProviderRegister", primary("ProviderRegisterBody")),
        ("ProviderUpdateBody", body("ProviderUpdateBody")),
        ("ProviderUpdate", primary("ProviderUpdateBody")),
        ("ServingGrantPostBody", body("ServingGrantPostBody")),
        ("ServingGrantPost", primary("ServingGrantPostBody")),
        ("ServingGrantOwnBody", body("ServingGrantOwnBody")),
        ("ServingGrantOwn", primary("ServingGrantOwnBody")),
        ("ProviderExitBody", vec![]),
        ("ProviderExit", primary("ProviderExitBody")),
    ])
}

/// The parts of a transaction's bytes, read with `lenient`'s bodies: the
/// network, the header, the opType and opVersion, SERVING_GRANT's case,
/// the body as the vector's primary type reads it, and its signature list's
/// first `sig`.
struct Parts {
    network_id: B32,
    header: TxHeader,
    op_type: u16,
    op_version: u16,
    case: Option<u16>,
    body: Value,
    sig: Vec<u8>,
}

fn parts(raw: &[u8], primary: &'static str, lenient: &Registry) -> Parts {
    let mut r = Reader::new(raw);
    assert_eq!((r.u16().unwrap(), r.u16().unwrap()), (0x4001, 1));
    let network_id = r.b32().unwrap();
    let header = TxHeader::decode(&mut r).unwrap();
    let (op_type, op_version) = (r.u16().unwrap(), r.u16().unwrap());
    // A SERVING_GRANT body starts with its case, whatever the opVersion.
    let case = (op_type == code::SERVING_GRANT).then(|| r.u16().unwrap());
    let body_name = lenient.struct_names().find(|n| *n == format!("{primary}Body")).unwrap();
    let body = lenient.decode(&Ty::Struct(body_name), &mut r).unwrap();
    // The signature list: a count, then each entry's role, keyType, sig and
    // proof. The first entry's sig.
    let n = r.u32().unwrap();
    assert!(n >= 1);
    let (_role, _key_type) = (r.u8().unwrap(), r.u8().unwrap());
    let len = r.u32().unwrap() as usize;
    let sig = r.take(len).unwrap().to_vec();
    Parts { network_id, header, op_type, op_version, case, body, sig }
}

/// Steps 1 to 6 one at a time (P61 1.5): the first that refuses, with its
/// refusal, or `None` when all pass.
fn staged(raw: &[u8], rules: &Rules) -> Option<(u8, Reject)> {
    let tx = match SignedTx::decode_admitted(raw, rules) {
        Ok(tx) => tx,
        Err(r) => return Some((1, r)),
    };
    if raw.len() > rules.max_tx_bytes {
        return Some((2, Reject::new(codes::OVERSIZE)));
    }
    if tx.network_id != rules.network_id {
        return Some((3, Reject::new(codes::WRONG_NETWORK)));
    }
    if !rules.accepts_rule_version(tx.header.rule_version) {
        return Some((4, Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1)));
    }
    if let Err(r) = check_header(&tx, rules).and_then(|()| check_signature_list(&tx, rules)) {
        return Some((5, r));
    }
    // The AI row's bodies carry no string, so step 6's text rule passes.
    let op = Op::from_value(tx.op_type, &tx.body).expect("a run operation is typed");
    op.check(&tx.header, rules).err().map(|r| (6, r))
}

fn want_refusal(v: &Json) -> Option<(u8, Reject)> {
    let e = &v["expected"];
    let step = e["refusedAtStep"].as_u64()?;
    let code = u16::from_str_radix(s(&e["code"]).trim_start_matches("0x"), 16).unwrap();
    Some((step as u8, Reject { code, detail: e["detail"].as_u64().unwrap() as u32 }))
}

#[test]
fn the_files_frame() {
    let f = file();
    assert_eq!(f["ruleVersion"].as_u64(), Some(10), "the rule version the headers carry");
    let r = rules(&f);
    assert!(r.accepts_rule_version(10) && r.min_tx_rule_version == 1 && r.version == 10);
    assert!(chain_tx::ai::OPS.iter().all(|c| r.runs(*c, 1)));
    let count = |vs: &[&Json], c: &str| vs.iter().filter(|v| s(&v["opType"]) == c).count();
    let seq: Vec<&Json> = f["vectors"].as_array().unwrap().iter().collect();
    let crafted: Vec<&Json> = f["craftedVectors"].as_array().unwrap().iter().collect();
    let codes = ["0x1004", "0x1005", "0x1007", "0x1009"];
    assert_eq!(codes.map(|c| count(&seq, c)), [33, 16, 1, 67]);
    assert_eq!(codes.map(|c| count(&crafted, c)), [0, 1, 0, 25]);
    assert_eq!(all(&f).len(), 143);
    for v in all(&f) {
        let h = TxHeader::decode(&mut Reader::new(&x(&v["tx"]["ceHeader"]))).unwrap();
        assert_eq!(h.rule_version, 10, "{}", s(&v["name"]));
    }
    let fam = &f["families"];
    assert_eq!(fam["0x1202 Provider"]["value"].as_array().unwrap().len(), 11);
    assert_eq!(f["finalState"].as_array().unwrap().len(), 215);
    // The slot clock the blocks run on, from its genesis time, and the
    // RANDAO mixes kept 7 days (4.5), the anchor's bound.
    let clock = &f["slotClock"];
    let clock = ["genesisMs", "slotMs", "slotsPerEpoch"].map(|k| clock[k].as_u64().unwrap());
    assert_eq!(clock, [1_797_000_000_000, 30_000, 8]);
    assert_eq!(f["randaoMix"]["keepMs"].as_u64(), Some(ai_ops::MAX_GRANT_POST_MS));
    assert_eq!(
        chain_tx::hash::hex(&chain_tx::ids::network_id_p28_devnet()),
        s(&f["networkId"]),
        "the chain specification's devnet"
    );
}

/// The file's types, against this crate's registry: each primary type's
/// encodeType and typeHash, SERVING_GRANT's two cases among them, and the
/// wallet's ChainServingGrant under 6529 AI's domain.
#[test]
fn the_files_types() {
    let f = file();
    for (name, t) in f["types"].as_object().unwrap() {
        let primary = s(&t["primaryType"]);
        assert_eq!(registry().encode_type(primary), s(&t["encodeType"]), "{name}");
        assert_eq!(hex(&registry().type_hash(primary)), s(&t["typeHash"]), "{name}");
    }
    let cases: Vec<(u16, &str)> = chain_tx::schema::SERVING_GRANT_CASES.to_vec();
    assert_eq!(cases, [(1, "ServingGrantPost"), (2, "ServingGrantOwn")]);
    let g = &f["grant"];
    assert_eq!(ai_ops::grant_encode_type(), s(&g["encodeType"]));
    assert_eq!(hex(&ai_ops::grant_domain_separator()), s(&g["domainSeparator"]));
    assert_eq!(hex(&ai_ops::registry_domain()), s(&g["domain"]["salt"]));
    assert_eq!(ai_ops::GRANT_PURPOSE, s(&g["purpose"]));
    assert_eq!(ai_ops::MAX_GRANT_POST_MS, g["maxPostMs"].as_u64().unwrap());
}

#[test]
fn every_transactions_bytes_and_hashes() {
    let f = file();
    let lenient = lenient();
    let mut decoded = 0;
    for v in all(&f) {
        let name = s(&v["name"]);
        let t = &v["tx"];
        let raw = x(&t["signedTx"]);
        assert_eq!(t["size"].as_u64().unwrap() as usize, raw.len(), "{name}");
        let primary = lenient.struct_names().find(|n| *n == s(&t["primaryType"])).unwrap();
        let p = parts(&raw, primary, &lenient);
        let op_type = u16::from_str_radix(&s(&v["opType"])[2..], 16).unwrap();
        assert_eq!((p.op_type, u64::from(p.op_version)), (op_type, v["opVersion"].as_u64().unwrap()), "{name}");
        // The case, where the vector names it: one refused for its
        // opVersion names none, since step 1 never reads the body.
        if let Some(c) = v["variantCase"].as_u64() {
            assert_eq!(p.case.map(u64::from), Some(c), "{name}");
        }
        assert_eq!(b32(&t["domainSeparator"]), domain_separator(&p.network_id), "{name}");
        assert_eq!(b32(&t["headerHash"]), p.header.hash_struct(), "{name}");
        let mut ce_header = Vec::new();
        p.header.encode(&mut ce_header);
        assert_eq!(x(&t["ceHeader"]), ce_header, "{name}");
        assert_eq!(s(&t["encodeType"]), lenient.encode_type(primary), "{name}");
        assert_eq!(b32(&t["typeHash"]), lenient.type_hash(primary), "{name}");
        let body_name = lenient.struct_names().find(|n| *n == format!("{primary}Body")).unwrap();
        assert_eq!(b32(&t["payloadHash"]), lenient.hash_struct(body_name, &p.body).unwrap(), "{name}");
        let mut ce_body = p.case.map(|c| c.to_be_bytes().to_vec()).unwrap_or_default();
        ce_body.extend(lenient.encode_vec(&Ty::Struct(body_name), &p.body).unwrap());
        assert_eq!(x(&t["ceBody"]), ce_body, "{name}");
        let msg = lenient.hash_struct(primary, &Value::Struct(vec![p.header.to_value(), p.body.clone()])).unwrap();
        let tx_id = keccak256_parts(&[b"\x19\x01", &domain_separator(&p.network_id), &msg]);
        assert_eq!(b32(&t["txId"]), tx_id, "{name}");
        assert_eq!(x(&t["signature"]), p.sig, "{name}");
        // The signature is the signer's wallet's over the txId, whatever
        // the header names, but in the one vector step 8 refuses, whose
        // envelope another wallet signed.
        if let Ok(sig) = <[u8; 65]>::try_from(p.sig.as_slice()) {
            let a = chain_tx::sig::recover_secp256k1(&tx_id, &sig).unwrap();
            let step_8 = want_refusal(v).is_some_and(|(step, _)| step == 8);
            assert_eq!(hex(&a) == s(&v["signer"]), !step_8, "{name}");
        }
        // Where this crate's own schema reads it, which is wherever step 1
        // passes: the same hashes and one encoding.
        let step_1 = want_refusal(v).is_some_and(|(step, _)| step == 1);
        match SignedTx::decode(&raw) {
            Ok(tx) => {
                assert!(!step_1, "{name}: decoded, the vector refuses it at step 1");
                assert_eq!(tx.tx_id().unwrap(), tx_id, "{name}");
                assert_eq!(tx.payload_hash().unwrap(), b32(&t["payloadHash"]), "{name}");
                assert_eq!(tx.primary_type(), Some(primary), "{name}");
                assert_eq!(registry().encode_type(tx.primary_type().unwrap()), s(&t["encodeType"]), "{name}");
                assert_eq!(tx.encode().unwrap(), raw, "{name}: one encoding");
                decoded += 1;
            }
            Err(_) => assert!(step_1, "{name}: not decoded, and the vector passes step 1"),
        }
    }
    // All but the 13 refused at step 1: bodies over a CE maximum, the
    // opVersion 2 of each, two undefined cases and PROVIDER_EXIT.
    assert_eq!(decoded, 143 - 13);
}

#[test]
fn steps_1_to_6_one_stage_at_a_time() {
    let f = file();
    let r = rules(&f);
    let (mut refused, mut passed) = (0, 0);
    let mut steps = [0; 7];
    for v in all(&f) {
        let name = s(&v["name"]);
        let raw = x(&v["tx"]["signedTx"]);
        let got = staged(&raw, &r);
        // A refusal after step 6, or none, passes steps 1 to 6.
        let want = want_refusal(v).filter(|(step, _)| *step <= 6);
        assert_eq!(got, want, "{name}");
        // `admit` runs the same checks in one call: the same refusal.
        assert_eq!(envelope::admit(&raw, &r).err(), want.map(|(_, r)| r), "{name}");
        match want {
            Some((step, _)) => {
                refused += 1;
                steps[step as usize] += 1;
            }
            None => passed += 1,
        }
        // Step 1's refusals carry no detail.
        if let Some((1, rej)) = want {
            assert_eq!(rej.detail, 0, "{name}");
        }
    }
    assert_eq!((refused, passed), (66, 77));
    assert_eq!(steps, [0, 13, 1, 0, 0, 8, 44]);
}

/// Under a rule set at 8 or 9 every vector that passes steps 1 to 3 fails
/// step 4, 0x0108 naming header field 1: its header carries 10, above the
/// rule version in force.
#[test]
fn below_the_files_rule_version_step_4_refuses_them() {
    let f = file();
    let nid = b32(&f["networkId"]);
    for version in [8, 9] {
        let r = Rules::ai_preview_at(nid, version);
        for v in all(&f) {
            let raw = x(&v["tx"]["signedTx"]);
            let want = match want_refusal(v) {
                Some((step, w)) if step <= 3 => (step, w),
                _ => (4, Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1)),
            };
            assert_eq!(staged(&raw, &r), Some(want), "{} under {version}", s(&v["name"]));
        }
    }
}

/// The admitted transactions' bodies and headers as the row's rules take
/// them: principal zero, a wallet, and the signer's address word as
/// `keyId`. PROVIDER_REGISTER and PROVIDER_UPDATE name their signer as the
/// provider; a grant names its account, and in the own form that is the
/// signer.
#[test]
fn the_admitted_name_their_signer() {
    let f = file();
    let r = rules(&f);
    for v in all(&f).into_iter().filter(|v| want_refusal(v).is_none_or(|(step, _)| step > 6)) {
        let a = envelope::admit(&x(&v["tx"]["signedTx"]), &r).unwrap();
        let w = word_address(&a.tx.header.key_id).unwrap();
        assert_eq!(hex(&w), s(&v["signer"]), "{}", s(&v["name"]));
        assert_eq!(a.tx.header.principal, [0; 32]);
        assert!(chain_tx::ai::OPS.contains(&a.op.code()));
        if let Op::ServingGrant(ServingGrant::Own(g)) = &a.op {
            assert_eq!(g.account, w, "{}", s(&v["name"]));
        }
    }
}

/// The wallet's signature in each signed grant that reaches check 4 or
/// passes it, as the chain checks it: over the ChainServingGrant rebuilt on
/// the vectors' network, it recovers to the account for each grant
/// accepted or refused at checks 5 to 8 (0x3008, and 0x1006 naming field
/// 3), and to no address or another for each refused at check 4 (0x3043).
#[test]
fn a_signed_grants_signature_recovers_to_its_account() {
    let f = file();
    let r = rules(&f);
    let (mut recovered, mut refused) = (0, 0);
    for v in all(&f).into_iter().filter(|v| want_refusal(v).is_none_or(|(step, _)| step > 6)) {
        let a = envelope::admit(&x(&v["tx"]["signedTx"]), &r).unwrap();
        let Op::ServingGrant(ServingGrant::Post(g)) = &a.op else { continue };
        let want = match (s(&v["expected"]["code"]), v["expected"]["detail"].as_u64()) {
            ("0x0000" | "0x3008", _) => true,
            ("0x1006", Some(d)) if d == 3 << 16 => true,
            ("0x3043", _) => false,
            _ => continue,
        };
        let d = ai_ops::grant_digest(&r.network_id, g).unwrap();
        let sig: [u8; 65] = g.signature.as_slice().try_into().unwrap();
        let by_account = chain_tx::sig::recover_secp256k1(&d, &sig).is_ok_and(|w| w == g.account);
        assert_eq!(by_account, want, "{}", s(&v["name"]));
        if by_account {
            recovered += 1;
        } else {
            refused += 1;
        }
    }
    assert_eq!((recovered, refused), (26, 10));
}
