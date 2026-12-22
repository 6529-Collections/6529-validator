//! Numbers chain-tx, chain-state, chain-econ and chain-exec use while the
//! pinned spec still has them proposed (CHAIN-SPEC 9.5): a family's code
//! may come before the spec commit that assigns its numbers, and the spec
//! commit for the family's rule version flips them to assigned. The row
//! that opens the family takes them out of this list.
//!
//! `scripts/check_registry.py` passes a number in a proposed row only when
//! it is listed here, and refuses a listed one that:
//! - lies in a space not in [`SPACES`], or is a validator P2P schema ID
//!   (0x5300-0x53FF), which no row gates;
//! - lies in no proposed row of the pinned registry (an assigned one is
//!   dropped from the list with its flip);
//! - our code doesn't use;
//! - names as its gate anything but a listed operation or schedule key.
//!
//! chain-tx's tests/registry.rs holds the rest: each entry lies in a
//! proposed row of the pinned claims file, and no row of the first chain's
//! table, the switch included, runs a listed operation, registers a listed
//! schedule key, names a listed key type in its definition (`key_types`,
//! `grantee_key_types`: the envelope's key types, P28 7.8, not 6.1's
//! consensus key types, which share the numbers; a listed keyType says
//! which it means in a comment), or names a listed holder kind as a
//! transfer recipient kind (`transfer_recipient_kinds`).
//!
//! What the list can't show is that the code really sits behind its gate:
//! a reading of the family's code checks that, entry by entry. That covers an error code
//! a family adds in an assigned module's range, and most of all a holder
//! kind, which chain-state opens (`HolderKind::open_in_v1`) and balance
//! code writes, where no row field shows it.

/// The spaces a number may be listed in. Signature roles, body sections,
/// fee resources, number kinds and principal kinds are never listed: a row
/// doesn't gate them. A queue item kind is listed only where the claims
/// file puts it, in opType's space (its QUEUE: row), behind the operation
/// whose handler queues it. A SystemItem kind is listed behind the schedule
/// key without which no block carries it and no proposer builds it. An
/// object kind is listed when an operation that creates its objects is its
/// gate, as curation's (0x0504) is CURATION_CREATE's.
pub const SPACES: [&str; 10] = [
    "opType",
    "scheduleKey",
    "error",
    "family",
    "familyGroup",
    "keyType",
    "holderKind",
    "schemaId",
    "systemItem",
    "objectKind",
];

/// One listed number: its space, the number, and its gate, the listed
/// operation or schedule key (space and number) the code that uses it runs
/// behind. An operation or a key is its own gate.
pub type Entry = (&'static str, u32, (&'static str, u32));

/// Conditional AMM simulation pairs all twenty numbers, no unpaired usages.
pub const IN_USE: &[Entry] = &[];
