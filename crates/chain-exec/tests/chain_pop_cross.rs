//! The chain's possession proof across crates (P61 §8.1). A proof that
//! crates/keys signs with `sign_chain_pop` must pass AUTH's check 5 as
//! chain-exec runs it: chain-tx's digest, verified through the `Bls` trait
//! the node implements with keys. A proof for another wallet, or P53's
//! daily-grant proof by the same key, must not.
//!
//! The cases are crates/keys/tests/vectors/chain-pop.json, an extract of
//! the network's section 8 vectors that the fixture manifest pins.

mod common;

use chain_exec::consensus::Bls;
use chain_tx::consensus::{pop_digest, validator_key_id};
use common::bls::KeysBls;
use keys::bls::SecretKey;
use keys::{keccak256, Address};
use serde_json::Value;

const FILE: &str = include_str!("../../keys/tests/vectors/chain-pop.json");

fn hex<const N: usize>(v: &Value, name: &str) -> [u8; N] {
    keys::hex::decode_fixed::<N>(v[name].as_str().unwrap()).unwrap()
}

/// The case's secret key, from its public label, checked against the file.
fn secret(c: &Value) -> SecretKey {
    let ikm = keccak256(c["ikmLabel"].as_str().unwrap().as_bytes());
    assert_eq!(ikm, hex::<32>(c, "ikm"), "{}", c["from"]);
    SecretKey::from_ikm(&ikm).unwrap()
}

#[test]
fn a_proof_keys_signs_passes_auths_check_5() {
    let v: Value = serde_json::from_str(FILE).unwrap();
    let nid: [u8; 32] = hex(&v, "networkId");
    let accepted = v["accepted"].as_array().unwrap();
    assert!(!accepted.is_empty());
    for c in accepted {
        let sk = secret(c);
        let pubkey: [u8; 48] = hex(c, "pubkey");
        assert_eq!(sk.public_key().to_bytes(), pubkey, "{}", c["from"]);
        let key_id = validator_key_id(&pubkey);
        assert_eq!(key_id, hex::<32>(c, "keyId"), "{}", c["from"]);
        let wallet: [u8; 20] = hex(c, "wallet");

        // One digest: chain-tx's, keys', and the spec's.
        let digest = pop_digest(&nid, &key_id, &wallet);
        assert_eq!(digest, hex::<32>(c, "digest"), "{}", c["from"]);
        assert_eq!(digest, keys::digests::chain_pop_digest(&nid, &key_id, &Address(wallet)), "{}", c["from"]);

        // keys signs the spec's proof, and check 5 accepts it.
        let pop = sk.sign_chain_pop(&nid, &Address(wallet)).to_bytes();
        assert_eq!(pop, hex::<96>(c, "pop"), "{}", c["from"]);
        assert!(KeysBls.verify_pop(&digest, &pubkey, &pop), "{}", c["from"]);

        // P53's daily-grant proof by the same key over the same words fails it.
        let daily = sk.sign_pop(&nid, &Address(wallet)).to_bytes();
        assert!(!KeysBls.verify_pop(&digest, &pubkey, &daily), "{}", c["from"]);

        // A proof made for another network fails it too.
        let mut other = nid;
        other[0] ^= 1;
        let elsewhere = sk.sign_chain_pop(&other, &Address(wallet)).to_bytes();
        assert!(!KeysBls.verify_pop(&digest, &pubkey, &elsewhere), "{}", c["from"]);
    }
}

#[test]
fn a_proof_for_another_wallet_fails_auths_check_5() {
    let v: Value = serde_json::from_str(FILE).unwrap();
    let nid: [u8; 32] = hex(&v, "networkId");
    let refused = v["refused"].as_array().unwrap();
    assert!(!refused.is_empty());
    for c in refused {
        let sk = secret(c);
        let pubkey: [u8; 48] = hex(c, "pubkey");
        let wallet: [u8; 20] = hex(c, "wallet");
        let digest = pop_digest(&nid, &validator_key_id(&pubkey), &wallet);
        assert_eq!(digest, hex::<32>(c, "digest"), "{}", c["from"]);
        let pop: [u8; 96] = hex(c, "pop");
        assert!(!KeysBls.verify_pop(&digest, &pubkey, &pop), "{}", c["from"]);
        // It is the proof keys signs for the other wallet the case names.
        let signed_for: [u8; 20] = hex(c, "signedFor");
        assert_eq!(sk.sign_chain_pop(&nid, &Address(signed_for)).to_bytes(), pop, "{}", c["from"]);
        assert_eq!(c["refusal"]["code"].as_u64(), Some(0x2C12), "{}", c["from"]);
    }
}
