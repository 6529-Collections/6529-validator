//! Account and key numbers (CHAIN-SPEC §1.6).
//!
//! Every principal, asset, unbound address, REP category, and every session
//! key, grant and bound address of a principal gets an append-only number
//! when it is created or first credited. Numbers are never reused, so a
//! later compact encoding can name a 32-byte ID by a short number and old
//! blocks still decode with the current map. State assigns and commits
//! them; no transaction carries one yet, and the rule for using one on the
//! wire comes with that encoding.

/// What a number counts. Global kinds count in scope zero; per-principal
/// kinds count in the principal's scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum NumberKind {
    Principal = 1,
    Asset = 2,
    /// An unbound address, numbered when first credited.
    Address = 3,
    RepCategory = 4,
    /// A principal's bound address.
    BoundAddress = 5,
    SessionKey = 6,
    Grant = 7,
}

/// Waves, decisions and entries (P61 1.15, 1.6): assigned from rule version
/// 7, each with scope zero, when WAVE_CREATE, DECISION_CREATE or
/// SUBMISSION_CREATE creates the object, or from rule version 17
/// SUBMISSION_EDIT makes its new entry, and by the waves import in the
/// file's order. 6529 AI's providers (P61 1.17, 1.6): assigned from the
/// rule version that opens the AI row, with scope zero, when
/// PROVIDER_REGISTER creates the record. The pinned registry assigns all four; the reference's
/// vectors this crate pins still list them reserved, so `NumberKind`
/// leaves them out until they move, and chain-exec's `numbers` takes the
/// kind as a byte. 6529 AI's model list entries (part A): MODEL, kind 13,
/// with scope zero, assigned by an entry's first MODEL_REGISTER from the
/// rule version that opens the list; proposed in the pinned registry.
pub const KIND_WAVE: u8 = 8;
pub const KIND_DECISION: u8 = 9;
pub const KIND_ENTRY: u8 = 10;
pub const KIND_PROVIDER: u8 = 11;
pub const KIND_MODEL: u8 = 13;
/// The 6529 NFT's collections and works (catalogue NF1.9, rule version 12),
/// each with scope zero: COLLECTION_CREATE numbers its collection, and the
/// acceptance that opens a work numbers the work (a draft has none). Like
/// row 7's, chain-exec's `numbers` takes them as a byte.
pub const KIND_COLLECTION: u8 = 20;
pub const KIND_WORK: u8 = 21;
pub const RESERVED_KINDS: [u8; 7] =
    [KIND_WAVE, KIND_DECISION, KIND_ENTRY, KIND_PROVIDER, KIND_MODEL, KIND_COLLECTION, KIND_WORK];
/// The kinds rule version 7 assigns, all with scope zero.
pub const ROW7_KINDS: [u8; 3] = [KIND_WAVE, KIND_DECISION, KIND_ENTRY];

impl NumberKind {
    pub fn from_u8(v: u8) -> Option<NumberKind> {
        Some(match v {
            1 => NumberKind::Principal,
            2 => NumberKind::Asset,
            3 => NumberKind::Address,
            4 => NumberKind::RepCategory,
            5 => NumberKind::BoundAddress,
            6 => NumberKind::SessionKey,
            7 => NumberKind::Grant,
            _ => return None,
        })
    }

    /// Whether the kind counts per principal (scope = principalId) rather
    /// than across the chain (scope zero).
    pub fn per_principal(self) -> bool {
        matches!(self, NumberKind::BoundAddress | NumberKind::SessionKey | NumberKind::Grant)
    }
}

/// The first number of every counter. Zero means "none".
pub const FIRST_NUMBER: u64 = 1;

/// $fake6529's asset number.
pub const FAKE6529_ASSET_NUMBER: u64 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip() {
        for v in 1..=7u8 {
            assert_eq!(NumberKind::from_u8(v).map(|k| k as u8), Some(v));
        }
        for v in [0u8, 8, 9, 10, 11, 13, 255] {
            assert_eq!(NumberKind::from_u8(v), None);
        }
        assert!(NumberKind::Grant.per_principal() && !NumberKind::Principal.per_principal());
    }
}
