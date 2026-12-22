//! The interim signed event (D111): a drop write signed by a device key, in
//! the shape of the network P33's event header, under the EIP-712 domain
//! "6529 Network P2P" with the pre-genesis salt. Byte-compatible with
//! `lib/device-signing/interim-event.ts` and the backend.
//!
//! The device key signs the 32 raw bytes of the event id with Ed25519.

use crate::cjson::{self, Mode};
use crate::eip712::{
    digest, domain_name_version_salt, hash_struct, interim_salt, word_address, word_dynamic, word_string_array,
    word_u64,
};
use crate::eth::keccak256;
use crate::{Address, B32};
use ed25519_dalek::{Signature, VerifyingKey};

/// Event kinds of the interim format. 9 to 12 are the relay families'
/// (`wave-inbox` keeps their numbers): records, sealed items, log items and
/// deletions in per-person streams and messaging inboxes. They sign under
/// the `post` scope, which every grant carries. A wave's drops are kinds 1
/// to 4 only ([`Kind::is_drop`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Kind {
    Post = 1,
    Edit = 2,
    Tombstone = 3,
    React = 4,
    Record = 9,
    Sealed = 10,
    Log = 11,
    Del = 12,
}

impl Kind {
    pub fn from_u16(v: u16) -> Option<Kind> {
        match v {
            1 => Some(Kind::Post),
            2 => Some(Kind::Edit),
            3 => Some(Kind::Tombstone),
            4 => Some(Kind::React),
            9 => Some(Kind::Record),
            10 => Some(Kind::Sealed),
            11 => Some(Kind::Log),
            12 => Some(Kind::Del),
            _ => None,
        }
    }

    /// A wave drop's kind (POST, EDIT, TOMBSTONE, REACT): the kinds 6529.io
    /// signs and a wave carries.
    pub fn is_drop(self) -> bool {
        matches!(self, Kind::Post | Kind::Edit | Kind::Tombstone | Kind::React)
    }

    /// The grant scope that permits this kind.
    pub fn scope(self) -> &'static str {
        match self {
            Kind::Post => "post",
            Kind::Edit => "edit",
            Kind::Tombstone => "delete",
            Kind::React => "react",
            Kind::Record | Kind::Sealed | Kind::Log | Kind::Del => "post",
        }
    }
}

/// The schema version of every kind today.
pub const KIND_VERSION: u16 = 1;
/// keyType 2: Ed25519 (P28 section 7.8).
pub const ED25519_KEY_TYPE: u8 = 2;

const EVENT_TYPE: &str = "InterimEvent(uint16 kind,uint16 kindVersion,string wave,address author,uint8 keyType,bytes32 deviceKey,bytes32 authRef,uint64 seq,uint64 anchor,uint64 claimedTime,string[] refs,bytes32 bodyHash,uint32 bodySize)";

/// The signed fields of an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fields {
    pub kind: u16,
    pub kind_version: u16,
    pub wave: String,
    /// The grant's wallet.
    pub author: Address,
    pub key_type: u8,
    pub device_key: B32,
    /// The grant id.
    pub auth_ref: B32,
    pub seq: u64,
    pub anchor: u64,
    pub claimed_time: u64,
    pub refs: Vec<String>,
    pub body_hash: B32,
    pub body_size: u32,
}

impl Fields {
    /// The event id: the EIP-712 digest of these fields.
    pub fn event_id(&self) -> B32 {
        let domain = domain_name_version_salt("6529 Network P2P", "1", &interim_salt());
        let s = hash_struct(
            EVENT_TYPE,
            &[
                word_u64(u64::from(self.kind)),
                word_u64(u64::from(self.kind_version)),
                word_dynamic(self.wave.as_bytes()),
                word_address(&self.author),
                word_u64(u64::from(self.key_type)),
                self.device_key,
                self.auth_ref,
                word_u64(self.seq),
                word_u64(self.anchor),
                word_u64(self.claimed_time),
                word_string_array(&self.refs),
                self.body_hash,
                word_u64(u64::from(self.body_size)),
            ],
        );
        digest(&domain, &s)
    }
}

/// A body's hash and size: keccak256 of the canonical JSON's UTF-8 bytes, or
/// 32 zero bytes and 0 when there is no body.
pub fn body_commitment(canonical: Option<&str>) -> (B32, u32) {
    match canonical {
        None => ([0u8; 32], 0),
        Some(c) => (keccak256(c.as_bytes()), u32::try_from(c.len()).unwrap_or(u32::MAX)),
    }
}

/// Whether a served body is canonical and matches the committed hash and size.
pub fn body_matches(body: Option<&str>, hash: &B32, size: u32) -> bool {
    match body {
        None => *hash == [0u8; 32] && size == 0,
        Some(b) => cjson::is_canonical(b, Mode::Js) && body_commitment(Some(b)) == (*hash, size),
    }
}

/// Verifies an Ed25519 signature over the raw event id. Strict verification
/// (no small-order keys, canonical `s`).
pub fn verify_signature(device_key: &B32, event_id: &B32, signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(device_key) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    key.verify_strict(event_id, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_families_kinds_sign_under_post() {
        for (n, k) in [(9, Kind::Record), (10, Kind::Sealed), (11, Kind::Log), (12, Kind::Del)] {
            assert_eq!(Kind::from_u16(n), Some(k));
            assert_eq!(k.scope(), "post");
            assert!(!k.is_drop());
        }
        for n in [0, 5, 6, 7, 8, 13] {
            assert_eq!(Kind::from_u16(n), None, "{n}");
        }
        assert!([Kind::Post, Kind::Edit, Kind::Tombstone, Kind::React].iter().all(|k| k.is_drop()));
    }
}
