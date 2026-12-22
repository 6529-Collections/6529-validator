//! All section 2 tests in this crate read the same JSON examples from
//! `crates/chain-tx/vectors/spec/chain-spec-vectors.json`.
#![allow(dead_code)]

use std::sync::OnceLock;

use chain_block::codec::{BlockContext, ResourceUse, SignedBlockHeader};
use chain_tx::hash::{unhex, B32};
use serde_json::Value;

/// The whole vectors file.
pub fn vectors() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| {
        let raw = include_str!("../../../chain-tx/vectors/spec/chain-spec-vectors.json");
        serde_json::from_str(raw).expect("the vectors file is JSON")
    })
}

/// Section 2.
pub fn s2() -> &'static Value {
    &vectors()["2"]
}

pub fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().expect("a hex string")).expect("hex")
}

pub fn b32(v: &Value) -> B32 {
    bytes(v).try_into().expect("32 bytes")
}

pub fn b96(v: &Value) -> [u8; 96] {
    bytes(v).try_into().expect("96 bytes")
}

pub fn b48(v: &Value) -> [u8; 48] {
    bytes(v).try_into().expect("48 bytes")
}

/// An integer the vectors give as a JSON number. Section 2's all fit in 64
/// bits, base fees and fees included.
pub fn uint(v: &Value) -> u128 {
    v.as_u64().map(u128::from).expect("an integer below 2^64")
}

pub fn u64_(v: &Value) -> u64 {
    v.as_u64().expect("a u64")
}

/// The network the section 2 vectors run on: chain 2's NETWORK_ID.
pub fn nid() -> B32 {
    b32(&s2()["anchor"]["header"]["networkId"])
}

/// A header from its JSON fields.
pub fn header(v: &Value) -> SignedBlockHeader {
    SignedBlockHeader {
        network_id: b32(&v["networkId"]),
        rule_version: u64_(&v["ruleVersion"]) as u32,
        slot: u64_(&v["slot"]),
        height: u64_(&v["height"]),
        parent_root: b32(&v["parentRoot"]),
        proposer_key_id: b32(&v["proposerKeyId"]),
        randao_reveal: b96(&v["randaoReveal"]),
        state_commitment: b32(&v["stateCommitment"]),
        body_root: b32(&v["bodyRoot"]),
        results_root: b32(&v["resultsRoot"]),
        body_bytes: u64_(&v["bodyBytes"]) as u32,
        body_encoding: u64_(&v["bodyEncoding"]) as u16,
        resources: v["resources"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|r| ResourceUse {
                resource: u64_(&r["resource"]) as u8,
                used: u64_(&r["used"]),
                base_fee: uint(&r["baseFee"]),
            })
            .collect(),
        signature: b96(&v["signature"]),
    }
}

/// A BlockContext from its JSON fields.
pub fn context(v: &Value) -> BlockContext {
    BlockContext {
        slot: u64_(&v["slot"]),
        time_ms: u64_(&v["timeMs"]),
        epoch: u64_(&v["epoch"]),
        cycle_day: u64_(&v["cycleDay"]) as u32,
        rule_version: u64_(&v["ruleVersion"]) as u32,
        parent_root: b32(&v["parentRoot"]),
        proposer_key_id: b32(&v["proposerKeyId"]),
        randao_mix: b32(&v["randaoMix"]),
    }
}

/// Real BLS for tests: chain-exec's `Bls` through the workspace's `keys`
/// crate, as a node gives it.
pub struct KeysBls;

impl chain_block::bls::Bls for KeysBls {
    fn decodes_pubkey(&self, pubkey: &[u8; 48]) -> bool {
        keys::bls::PublicKey::from_bytes(pubkey).is_ok()
    }

    fn decodes_signature(&self, sig: &[u8; 96]) -> bool {
        keys::bls::Signature::from_bytes(sig).is_ok()
    }

    fn verify_pop(&self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> bool {
        match (keys::bls::PublicKey::from_bytes(pubkey), keys::bls::Signature::from_bytes(pop)) {
            (Ok(k), Ok(p)) => k.verify_pop(digest, &p),
            _ => false,
        }
    }

    /// The counted key sum is each key repeated by its count, so
    /// FastAggregateVerify over that list checks the signature (8.3).
    fn verify_counted(&self, digest: &B32, counted: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> chain_block::bls::Counted {
        use chain_block::bls::Counted;
        let Ok(sig) = keys::bls::Signature::from_bytes(sig) else {
            return Counted::Undecodable;
        };
        let mut pks = Vec::new();
        for (k, c) in counted {
            let Ok(pk) = keys::bls::PublicKey::from_bytes(*k) else {
                return Counted::Fails;
            };
            pks.extend(std::iter::repeat_n(pk, usize::from(*c)));
        }
        let refs: Vec<&keys::bls::PublicKey> = pks.iter().collect();
        if keys::bls::fast_aggregate_verify(&refs, digest, &sig) {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }

    /// keys' running counted sum, every key decoded each time.
    fn key_sum(&self, start: Option<[u8; 48]>, counted: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        let mut pks = Vec::with_capacity(counted.len());
        for (k, c) in counted {
            pks.push((keys::bls::PublicKey::from_bytes(*k).ok()?, *c));
        }
        let refs: Vec<(&keys::bls::PublicKey, u16)> = pks.iter().map(|(k, c)| (k, *c)).collect();
        keys::bls::key_sum(start, &refs)
    }

    fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> chain_block::bls::Counted {
        use chain_block::bls::Counted;
        let Ok(sig) = keys::bls::Signature::from_bytes(sig) else {
            return Counted::Undecodable;
        };
        if keys::bls::verify_sum(digest, sum, &sig) {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }

    /// Every check decodes its keys, so nothing is kept.
    fn keep_roster(&self, _: &[[u8; 48]]) {}

    /// Every check decodes its keys, so nothing is kept.
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}
