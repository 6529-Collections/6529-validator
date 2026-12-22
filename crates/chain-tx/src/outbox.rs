//! The outbox, which opens at rule version 18 (P61 1.25, "Outbox", the network
//! draft A): the part of the catalogue's part N3 the bridge needs. An
//! operation writes an **entry**; `outboxRoot`, a field of the StateCommitment,
//! commits every entry ever written; the contract the entry names executes it
//! once on Ethereum and the closed register's `Consumed` event, delivered by
//! the listed contracts, ends it; an entry not executed by its deadline ends
//! EXPIRED.
//!
//! - **No switch of its own**: in rule version 18 only the bridge's
//!   BRIDGE_LOCK and BRIDGE_BURN append, and only role 6's events reach
//!   `on_consumed`, so the outbox runs where its callers do; `outboxRoot` is
//!   zero while no entry exists, and OUTBOX_END runs only once an append
//!   queued it. `open` adds nothing. Its keys' rules apply where the rule
//!   set holds them. It needs the listed contracts' records (a register is
//!   a line of role 6) and nothing of the bridge; the bridge needs it.
//! - **The keys**: outboxValueRegister (0x0F45) and outboxEndTries (0x0F48).
//!
//! ```text
//! entryId    = H("6529.OutboxEntry.v1", bytes32 NETWORK_ID, uint64 destinationChainId,
//!                uint64 index, uint8 issuerKind, bytes32 issuer, bytes32 policyHash,
//!                address line, uint64 seq, uint16 kind, bytes32 dataHash, uint64 notBefore,
//!                uint32 noticeSec, uint64 expiresAt, bytes32 origin, address register)
//! outboxRoot = 32 zero bytes while count is 0, else
//!              ROOT("6529.OutboxRoot.v2", [entryId of index 0, ..., entryId of index count - 1])
//! ```

use crate::hash::{list_root, Abi, ListAcc, B32, ZERO32};
use crate::params::{self, Param, KEYS_OUTBOX};
use crate::rules::Rules;
use crate::versions::Definition;

/// The outbox adds no operation (`open` adds nothing).
pub fn open(_d: &mut Definition) {}

/// The entry's values, keys ascending: outboxValueRegister 0 (until a
/// release lists the register) and outboxEndTries 1.
pub const ENTRY: [(u16, u128); 2] = [(params::OUTBOX_VALUE_REGISTER, 0), (params::OUTBOX_END_TRIES, 1)];

/// The row's entry params (3.3), keys ascending.
pub fn entry_params() -> Vec<Param> {
    let out: Vec<Param> = ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = params::key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect();
    debug_assert!(out.iter().map(|(k, _)| *k).eq(KEYS_OUTBOX));
    out
}

/// Puts the entry's values in force on `r` in place (`Rules::bridge_preview`).
pub fn set_entry_values(r: &mut Rules) {
    r.outbox_value_register = 0;
    r.outbox_end_tries = 1;
}

/// An entry's kind (an enumeration inside the entry, its home here).
pub mod kind {
    pub const CALL: u16 = 1;
    pub const VOID: u16 = 2;
    pub const MINT: u16 = 3;
    pub const WITHDRAW: u16 = 4;
    pub const RELEASE: u16 = 5;
    pub const LIMIT_LOWER: u16 = 6;
    pub const MIRROR_MINT: u16 = 7;
    pub const DECISION: u16 = 8;

    /// The kinds rule version 18 writes: the value entries.
    pub const fn value(k: u16) -> bool {
        matches!(k, MINT | WITHDRAW)
    }
}

/// How an entry ended, the hook's `outcome`.
pub mod outcome {
    pub const EXECUTED: u8 = 1;
    pub const EXPIRED: u8 = 2;
}

/// `outbox_settle`'s result.
pub mod settled {
    pub const GONE: u8 = 0;
    pub const PENDING: u8 = 1;
}

/// P61 9.3's principal kind of a protocol account: the bridge line's.
pub const ISSUER_SYSTEM: u8 = 3;

/// The list's most entries: a leaf's path has at most 32 siblings.
pub const LIST_MAX: u64 = (1 << 32) - 1;

/// OUTBOX_END is due an hour after the entry's deadline.
pub const END_LAG_MS: u64 = 3_600_000;

/// OUTBOX_END's classes, `data`'s first byte.
pub mod class {
    pub const CHECK: u8 = 1;
    pub const END: u8 = 2;
}

pub const ENTRY_TAG: &str = "6529.OutboxEntry.v1";
pub const ROOT_CLASS: &str = "6529.OutboxRoot.v2";

/// An entry's hashed fields, as `outbox_append` writes them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryFields {
    pub issuer_kind: u8,
    pub issuer: B32,
    pub policy_hash: B32,
    pub line: [u8; 20],
    pub seq: u64,
    pub kind: u16,
    pub data_hash: B32,
    pub not_before: u64,
    pub notice_sec: u32,
    pub expires_at: u64,
    pub origin: B32,
}

/// `entryId`: what the contract on Ethereum recomputes, with `register`
/// the register's address and `destination_chain_id` ethChainId.
pub fn entry_id(network_id: &B32, destination_chain_id: u64, index: u64, e: &EntryFields, register: &[u8; 20]) -> B32 {
    Abi::tagged(ENTRY_TAG)
        .bytes32(network_id)
        .uint(destination_chain_id.into())
        .uint(index.into())
        .uint(e.issuer_kind.into())
        .bytes32(&e.issuer)
        .bytes32(&e.policy_hash)
        .address(&e.line)
        .uint(e.seq.into())
        .uint(e.kind.into())
        .bytes32(&e.data_hash)
        .uint(e.not_before.into())
        .uint(e.notice_sec.into())
        .uint(e.expires_at.into())
        .bytes32(&e.origin)
        .address(register)
        .hash()
}

/// `outboxRoot` over every `entryId` in index order: 32 zero bytes for
/// none.
pub fn outbox_root(ids: &[B32]) -> B32 {
    match ids.is_empty() {
        true => ZERO32,
        false => list_root(ROOT_CLASS, ids),
    }
}

/// The node's frontier of the list, `outboxRoot` at every length
/// (`root_of`).
pub fn acc() -> ListAcc {
    ListAcc::new(ROOT_CLASS)
}

/// `outboxRoot` from the frontier: zero while it is empty.
pub fn root_of(acc: &ListAcc) -> B32 {
    match acc.is_empty() {
        true => ZERO32,
        false => acc.root(),
    }
}

/// `H("6529.OutboxRoot.v2", uint64 n, bytes32 top)`: what the contract
/// checks a leaf's path against.
pub fn root_from_top(n: u64, top: &B32) -> B32 {
    Abi::tagged(ROOT_CLASS).uint(n.into()).bytes32(top).hash()
}

/// The records' sizes with 4.1's 64 bytes.
pub mod size {
    pub const OUTBOX_ENTRY: u64 = 331;
    pub const OUTBOX_STATE: u64 = 78;
    pub const OUTBOX_REGISTER: u64 = 80;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keys_and_the_entry() {
        assert_eq!(KEYS_OUTBOX, [0x0F45, 0x0F48]);
        assert_eq!(entry_params(), vec![(0x0F45, vec![0, 0]), (0x0F48, vec![1])]);
        // Only the row that registers them, and the rows after it.
        let row = crate::versions::FIRST_CHAIN.iter().position(|r| r.keys_added.contains(&KEYS_OUTBOX[0]));
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            for k in KEYS_OUTBOX {
                let held = row.is_some_and(|i| v > i as u32);
                assert_eq!(params::is_registered(v, k), held, "rule version {v}, 0x{k:04X}");
            }
        }
        assert_eq!(params::key_name_type(0x0F45).map(|n| n.0), Some("outboxValueRegister".into()));
        assert_eq!(params::key_name_type(0x0F48).map(|n| n.0), Some("outboxEndTries".into()));
    }

    #[test]
    fn the_root_and_its_frontier() {
        assert_eq!(outbox_root(&[]), ZERO32);
        let ids: Vec<B32> = (1..=3u8).map(|i| [i; 32]).collect();
        let mut a = acc();
        assert_eq!(root_of(&a), ZERO32);
        for n in 1..=ids.len() {
            a.push(ids[n - 1]);
            assert_eq!(root_of(&a), outbox_root(&ids[..n]));
            assert_eq!(root_from_top(n as u64, &crate::hash::list_top(&ids[..n])), outbox_root(&ids[..n]));
        }
    }
}
