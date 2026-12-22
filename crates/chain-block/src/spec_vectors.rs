//! Tests' access to CHAIN-SPEC's vectors (`vectors.json`), chain-tx's copy
//! at the spec commit the core crates pin, the one copy the crate's tests
//! read, and real BLS through the workspace's `keys` crate.

use chain_exec::consensus::{Bls, Counted};
use chain_tx::hash::{unhex, unhex32, B32};
use chain_tx::rules::Rules;
use serde_json::Value as Json;

/// The whole vector file.
pub fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("the vectors")).expect("JSON")
}

pub fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().expect("hex")).expect("32 bytes")
}

pub fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().expect("hex")).expect("hex")
}

/// The network the vectors sign for: the validator's network 2.
pub fn network_id(v: &Json) -> B32 {
    b32(&v["1"]["network"]["validator2"]["networkId"])
}

/// Rule version 1 with section 8's logs' values (`"8"."logRules"`):
/// 6-hour slots, two an epoch.
pub fn log_rules(v: &Json, network_id: B32) -> Rules {
    let l = &v["8"]["logRules"];
    let n = |k: &str| l[k].as_u64().expect("a logRules value");
    let mut r = Rules::v1(network_id);
    r.slot_ms = n("slotMs") as u32;
    r.slots_per_epoch = n("slotsPerEpoch") as u16;
    r.committee_cap = n("committeeCap") as u16;
    r.max_committees_per_slot = n("maxCommitteesPerSlot") as u16;
    r.max_roster_keys = n("maxRosterKeys") as u16;
    r.roster_fix_ms = n("rosterFixMs") as u32;
    r
}

/// `keys::bls` behind chain-exec's `Bls`, as a node gives it.
pub struct KeysBls;

impl Bls for KeysBls {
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
    fn verify_counted(&self, digest: &B32, counted: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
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

    fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> Counted {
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
