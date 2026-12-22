//! `tests/vectors/keys.json`: keyId, the possession proof, the vote and
//! report digests, and a grant digest with its wallet signature, all from
//! fixed test keys (P53 §17 milestone M3).
//!
//! Every value is deterministic: BLS signatures are, and secp256k1 uses
//! RFC 6979 nonces. Run with `KEYS_WRITE_VECTORS=1` to regenerate the file;
//! otherwise the test recomputes every value and asserts the file equals it.

use keys::bls::{PublicKey, SecretKey, Signature};
use keys::digests::{key_id, pop_digest, report_digest, vote_digest, ReportKind, SourceClass};
use keys::eip712::{self, GrantKey, ValidatorGrant};
use keys::hex::{decode_fixed, encode0x};
use keys::signer::SignerState;
use keys::{keccak256, provisional};
use serde_json::{json, Value};
use std::path::PathBuf;

const BLS_IKM_LABEL: &str = "6529 validator v1 test key 1";
const BLS2_IKM_LABEL: &str = "6529 validator v1 test key 2";
const WALLET_LABEL: &str = "6529 validator v1 test wallet 1";

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("vectors").join("keys.json")
}

fn compute() -> Value {
    let nid = provisional::network_id();
    let rd = provisional::registry_domain();

    let ikm = keccak256(BLS_IKM_LABEL.as_bytes());
    let sk = SecretKey::from_ikm(&ikm).unwrap();
    let pk = sk.public_key();
    let kid = key_id(pk.as_bytes());
    assert_eq!(kid, pk.key_id());
    let ikm2 = keccak256(BLS2_IKM_LABEL.as_bytes());
    let sk2 = SecretKey::from_ikm(&ikm2).unwrap();
    let pk2 = sk2.public_key();

    let wallet_secret = keccak256(WALLET_LABEL.as_bytes());
    let account = eip712::address_of_secret(&wallet_secret).unwrap();

    let pop_d = pop_digest(&rd, &kid, &account);
    let pop = sk.sign_pop(&rd, &account);
    assert!(pk.verify_pop(&pop_d, &pop));

    // Vote signatures exist only through the signer state (P53 §5.6).
    let cycle_day = 20_737u32;
    let cycle_root = keccak256(b"example cycle root");
    let vd = vote_digest(&nid, cycle_day, &cycle_root, SourceClass::OwnNode);
    let dir = std::env::temp_dir().join(format!("keys-vectors-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let state = SignerState::open(&dir, nid).unwrap();
    state.create_empty(&kid, cycle_day - 1).unwrap();
    state.create_empty(&pk2.key_id(), cycle_day - 1).unwrap();
    let vsig = state.sign_vote(&sk, cycle_day, &cycle_root, SourceClass::OwnNode).unwrap();
    let vsig2 = state.sign_vote(&sk2, cycle_day, &cycle_root, SourceClass::OwnNode).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    // The same bytes as blst signing the digest directly, outside the crate,
    // with the key IETF KeyGen derives from the same keying material.
    let raw = blst::min_pk::SecretKey::key_gen_v5(&ikm, keys::bls::KEYGEN_SALT, &[]).unwrap();
    assert_eq!(raw.sk_to_pk().compress(), pk.to_bytes());
    assert_eq!(vsig.to_bytes(), raw.sign(&vd, keys::bls::SIG_DST, &[]).compress());
    let vd2 = vote_digest(&nid, cycle_day, &cycle_root, SourceClass::Verified);

    let body_hash = keccak256(b"example CE body");
    let rdg = report_digest(&nid, cycle_day, &kid, ReportKind::Cycle, &body_hash);
    let rsig = sk.sign_report(&nid, cycle_day, ReportKind::Cycle, &body_hash);

    let grant = ValidatorGrant {
        account,
        auth_version: 1,
        ref_block_number: 26_165_481,
        ref_block_hash: keccak256(b"example reference block"),
        keys: vec![GrantKey { pubkey: pk.to_bytes(), share: 7_000 }, GrantKey { pubkey: pk2.to_bytes(), share: 3_000 }],
    };
    let domain = eip712::grant_domain(&rd);
    let gh = grant.digest(&rd);
    let gsig = eip712::sign(&wallet_secret, &gh).unwrap();
    assert_eq!(eip712::recover(&gh, &gsig).unwrap(), account);

    let agg = keys::bls::aggregate(&[&vsig, &vsig2]).unwrap();

    json!({
        "description": "Validator v1 key vectors. Test keys only.",
        "network_id": encode0x(&nid),
        "registry_domain": encode0x(&rd),
        "bls": {
            "dst_signature": String::from_utf8(keys::bls::SIG_DST.to_vec()).unwrap(),
            "dst_pop": String::from_utf8(keys::bls::POP_DST.to_vec()).unwrap(),
            "keygen": "IETF KeyGen (draft-irtf-cfrg-bls-signature-05), salt BLS-SIG-KEYGEN-SALT-, empty key_info",
            "ikm_label": BLS_IKM_LABEL,
            "ikm": encode0x(&ikm),
            "pubkey": encode0x(pk.as_bytes()),
            "key_id": encode0x(&kid),
            "second_ikm_label": BLS2_IKM_LABEL,
            "second_pubkey": encode0x(pk2.as_bytes()),
            "second_key_id": encode0x(&pk2.key_id()),
        },
        "pop": {
            "account": encode0x(&account.0),
            "pop_digest": encode0x(&pop_d),
            "signature": encode0x(pop.as_bytes()),
        },
        "vote": {
            "cycle_day": cycle_day,
            "cycle_root": encode0x(&cycle_root),
            "source_class": SourceClass::OwnNode.code(),
            "vote_digest": encode0x(&vd),
            "signature": encode0x(vsig.as_bytes()),
            "vote_digest_verified_class": encode0x(&vd2),
            "aggregate_with_second_key": encode0x(agg.as_bytes()),
        },
        "report": {
            "cycle_day": cycle_day,
            "kind": ReportKind::Cycle as u8,
            "body_hash": encode0x(&body_hash),
            "report_digest": encode0x(&rdg),
            "signature": encode0x(rsig.as_bytes()),
        },
        "grant": {
            "wallet_label": WALLET_LABEL,
            "account": encode0x(&account.0),
            "purpose": provisional::GRANT_PURPOSE,
            "auth_version": grant.auth_version,
            "ref_block_number": grant.ref_block_number,
            "ref_block_hash": encode0x(&grant.ref_block_hash),
            "keys": grant.keys.iter().map(|k| json!({ "pubkey": encode0x(&k.pubkey), "share": k.share }))
                .collect::<Vec<_>>(),
            "domain_type": domain.encode_type(),
            "domain_separator": encode0x(&domain.separator()),
            "grant_type": eip712::VALIDATOR_GRANT_ENCODED,
            "grant_type_hash": encode0x(&eip712::type_hash(eip712::VALIDATOR_GRANT_ENCODED)),
            "key_type_hash": encode0x(&eip712::type_hash(eip712::VALIDATOR_KEY_ENCODED)),
            "struct_hash": encode0x(&grant.struct_hash()),
            "grant_hash": encode0x(&gh),
            "wallet_signature": encode0x(&gsig),
        },
    })
}

#[test]
fn keys_vectors() {
    let computed = compute();
    if std::env::var_os("KEYS_WRITE_VECTORS").is_some() {
        let mut text = serde_json::to_string_pretty(&computed).unwrap();
        text.push('\n');
        std::fs::write(path(), text).unwrap();
    }
    let text = std::fs::read_to_string(path()).expect("tests/vectors/keys.json (run with KEYS_WRITE_VECTORS=1)");
    let stored: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(stored, computed, "keys.json differs from the computed vectors");
}

/// The stored signatures verify with the stored keys, independently of
/// `compute`.
#[test]
fn stored_vectors_verify() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap();
    let s = |p: &str| v.pointer(p).and_then(Value::as_str).unwrap().to_string();
    let pk = PublicKey::from_bytes(&decode_fixed::<48>(&s("/bls/pubkey")).unwrap()).unwrap();
    let pk2 = PublicKey::from_bytes(&decode_fixed::<48>(&s("/bls/second_pubkey")).unwrap()).unwrap();
    let sig = |p: &str| Signature::from_bytes(&decode_fixed::<96>(&s(p)).unwrap()).unwrap();
    let b32 = |p: &str| decode_fixed::<32>(&s(p)).unwrap();

    assert!(pk.verify_pop(&b32("/pop/pop_digest"), &sig("/pop/signature")));
    assert!(!pk.verify(&b32("/pop/pop_digest"), &sig("/pop/signature")));
    assert!(pk.verify(&b32("/vote/vote_digest"), &sig("/vote/signature")));
    assert!(pk.verify(&b32("/report/report_digest"), &sig("/report/signature")));
    assert!(keys::bls::fast_aggregate_verify(
        &[&pk, &pk2],
        &b32("/vote/vote_digest"),
        &sig("/vote/aggregate_with_second_key")
    ));
    let account = decode_fixed::<20>(&s("/grant/account")).unwrap();
    let wsig = decode_fixed::<65>(&s("/grant/wallet_signature")).unwrap();
    assert_eq!(eip712::recover(&b32("/grant/grant_hash"), &wsig).unwrap().0, account);
}
