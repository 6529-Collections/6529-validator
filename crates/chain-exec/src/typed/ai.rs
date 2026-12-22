//! The AI row's records (P61 1.17, 4.3): a provider's record, one serving
//! key's life under one index, and a key's owner. Each in the app tree, no
//! rule of the AI row deletes one, and the switch keeps them (3.6).

use chain_state::keys::family as fam;
use chain_tx::hash::B32;
use chain_tx::schema::Value;

use super::{record, FieldValue};

/// A `list<bytes>`, a provider's contacts.
impl FieldValue for Vec<Vec<u8>> {
    fn from_value(v: &Value) -> Option<Vec<Vec<u8>>> {
        v.as_list()?.iter().map(<Vec<u8> as FieldValue>::from_value).collect()
    }
    fn to_value(&self) -> Value {
        Value::List(self.iter().map(FieldValue::to_value).collect())
    }
}

/// A `set<uint16>`, a provider's key indexes, strictly ascending, and a
/// messaging device's suites (`MlsDevice`).
impl FieldValue for Vec<u16> {
    fn from_value(v: &Value) -> Option<Vec<u16>> {
        v.as_list()?.iter().map(<u16 as FieldValue>::from_value).collect()
    }
    fn to_value(&self) -> Value {
        Value::List(self.iter().map(FieldValue::to_value).collect())
    }
}

record! {
    /// `Provider[provider]` (0x1202), keyed by the provider's address word.
    Provider = fam::PROVIDER;
    /// 1 at registration; PROVIDER_UPDATE adds 1.
    version: u32 = "version",
    /// 1 ACTIVE, 2 PAUSED (`chain_tx::ai_ops::status`).
    status: u8 = "status",
    /// Bits 0 to 4 (`chain_tx::ai_ops::offer`).
    offers: u8 = "offers",
    /// Bits 0 to 3 (`chain_tx::ai_ops::class`).
    classes: u8 = "classes",
    /// Empty, or a Cid of 36 or 37 bytes.
    doc_cid: Vec<u8> = "docCid",
    /// Zero exactly when `doc_cid` is empty.
    doc_hash: B32 = "docHash",
    /// 1 to 3 contacts, each one of the five forms.
    contact: Vec<Vec<u8>> = "contact",
    /// The `authVersion` of the last SERVING_GRANT; 0 before the first.
    grant_version: u64 = "grantVersion",
    /// The registering block's time, ms.
    registered_at: u64 = "registeredAt",
    /// The index the next new serving key takes.
    next_key_index: u16 = "nextKeyIndex",
    /// The indexes of the keys the last grant lists, ascending.
    keys: Vec<u16> = "keys",
}

record! {
    /// `ServingKey[(provider, keyIndex)]` (0x1203): one Ed25519 key's life
    /// under one index.
    ServingKey = fam::SERVING_KEY;
    public_key: B32 = "publicKey",
    /// The time, ms, from which its signatures count.
    active_from: u64 = "activeFrom",
    /// 0 while the last grant lists the key; else the time, ms, from which
    /// its signatures stop counting.
    retired_at: u64 = "retiredAt",
}

record! {
    /// `ServingKeyOwner[publicKey]` (0x1211): a key's 32 bytes, one
    /// provider's for good, and its newest index.
    ServingKeyOwner = fam::SERVING_KEY_OWNER;
    provider: B32 = "provider",
    key_index: u16 = "keyIndex",
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::check::check;

    #[test]
    fn each_record_fits_its_family() {
        check(Provider {
            version: 2,
            status: 2,
            offers: 3,
            classes: 1,
            doc_cid: vec![1; 36],
            doc_hash: [2; 32],
            contact: vec![vec![4; 8], vec![0x29; 20]],
            grant_version: 3,
            registered_at: 1_797_330_930_000,
            next_key_index: 5,
            keys: vec![1, 4],
        });
        check(ServingKey { public_key: [3; 32], active_from: 7_200_000, retired_at: 10_800_000 });
        check(ServingKeyOwner { provider: [5; 32], key_index: 65_534 });
    }
}
