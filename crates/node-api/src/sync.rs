//! The sync protocols' requests and answers (P53 §8.3), typed.
//!
//! The node's [`SyncServer`](crate::ports::SyncServer) answers these; the
//! network adapter (node-net) carries them as CE records (P28 §2.6) on the
//! protocols below. Objects inside answers are the CE bytes of protocol
//! objects exactly as held, so nothing is re-encoded on the way.
//!
//! | Protocol | Request (schemaId) | Answer (schemaId) |
//! | --- | --- | --- |
//! | `/6529/validator/1/sync/votes` | 0x5310 `VotesRequest { uint32 cycleDay; bool hasCursor; bytes32 afterKeyId }` | 0x5311 `VotesPage { uint32 cycleDay; list<bytes> votes (<= 4,096); bool more; bytes32 nextAfter }` |
//! | `/6529/validator/1/sync/grants` | 0x5312 `GrantsRequest { uint8 by (1 hashes, 2 account); list<bytes32> hashes (<= 256); address account; uint64 minAuthVersion }` | 0x5313 `GrantsAnswer { list<bytes> grants (<= 256) }` |
//! | `/6529/validator/1/sync/objects` | 0x5314 `ObjectsRequest { uint8 what (1 certificates, 2 roster, 3 cycle reports, 4 compare reports, 5 evidence, 6 peer keys); uint32 cycleDay; bytes32 rosterRoot }` | 0x5315 `ObjectsAnswer { list<bytes> objects }` |
//! | `/6529/validator/1/sync/proofs` | the protocol crate's `proofs` request | its answer (empty in 0.1) |
//! | `/6529/validator/1/sync/history` (new, D130) | 0x5318 `HistoryRequest { bytes32 historyRoot; uint64 historyCount; uint64 fromLeaf; uint32 maxLeaves }` | 0x5319 `HistoryPage { bytes32 historyRoot; uint64 fromLeaf; bytes entries; bool more }` |
//! | any | | 0x531f `Refused { uint8 reason (1 busy, 2 not held, 3 invalid) }` |
//!
//! Every answer fits the 4 MiB response limit; a page that would not stops
//! early with `more` set.

use crate::{PortError, B32};
use keys::Address;

/// Votes a page holds at most (P53 §8.3).
pub const VOTES_PAGE_MAX: usize = 4096;
/// Pages of one peer's votes of a cycle asked at most: a full roster's
/// keys (P53 §7.6's largest roster) twice over, for equivocating keys.
pub const VOTE_PAGES_MAX: usize = 2 * protocol::schema::ROSTER_ENTRIES_MAX / VOTES_PAGE_MAX + 2;
/// Grants one request names or one answer holds at most.
pub const GRANTS_MAX: usize = 256;
/// History leaves one page holds at most.
pub const HISTORY_PAGE_LEAVES_MAX: u32 = 8192;
/// The response limit of every sync protocol (the p2p crate's codec).
pub const ANSWER_MAX_BYTES: usize = 4 * 1024 * 1024;
/// Entry bytes left after schema, version, root, fromLeaf, length and more.
pub const HISTORY_ENTRIES_MAX: usize = ANSWER_MAX_BYTES - (4 + 32 + 8 + 4 + 1);
/// Maximum downloaded history, including the header and trailing hash.
pub const HISTORY_BUNDLE_MAX_BYTES: usize = 1 << 30;
/// Fixed fields before the first leaf in an encoded history bundle.
pub const HISTORY_HEADER_LEN: usize = 8 + 8 + 32 + 8 + 32 + 8 + 8;
/// Size of the trailing history bundle hash.
pub const HISTORY_HASH_LEN: usize = 32;

/// Check the agreed count before downloading pages or allocating an index.
///
/// # Errors
///
/// Even the shortest encoded logs would exceed the bundle limit.
pub fn check_history_count(count: u64) -> Result<(), PortError> {
    // Length prefix and a log without topics or data, as in eth's MIN_LOG_BYTES.
    const MIN_LOG_BYTES: usize = 4 + 8 + 32 + 8 + 8 + 32 + 8 + 20 + 1 + 4;
    const ROOM: usize = HISTORY_BUNDLE_MAX_BYTES - HISTORY_HEADER_LEN - HISTORY_HASH_LEN;
    if count > (ROOM / MIN_LOG_BYTES) as u64 {
        return Err(PortError::Invalid("too many leaves for a history bundle".into()));
    }
    Ok(())
}

fn history_size(held: usize, page: usize, trailer: usize) -> Result<usize, PortError> {
    if page > HISTORY_ENTRIES_MAX {
        return Err(PortError::Invalid("history page exceeds the answer limit".into()));
    }
    held.checked_add(page)
        .and_then(|n| n.checked_add(trailer))
        .filter(|&n| n <= HISTORY_BUNDLE_MAX_BYTES)
        .ok_or_else(|| PortError::Invalid("the bundle is larger than any history".into()))
}

/// Appends a checked page while leaving room for any locally computed trailer.
/// Clients that receive the trailer in the last page pass zero.
///
/// # Errors
///
/// The page or complete bundle exceeds its byte limit, or allocation failed.
/// An error leaves the accumulated bytes unchanged.
pub fn append_history_page(out: &mut Vec<u8>, entries: &[u8], trailer: usize) -> Result<(), PortError> {
    let needed = history_size(out.len(), entries.len(), trailer)?;
    if needed > out.capacity() {
        // Keep amortized growth without asking Vec to double past the limit.
        let capacity = out.capacity().saturating_mul(2).clamp(needed, HISTORY_BUNDLE_MAX_BYTES);
        out.try_reserve_exact(capacity - out.len())
            .map_err(|_| PortError::Unavailable("could not allocate the history bundle".into()))?;
    }
    out.extend_from_slice(entries);
    Ok(())
}

/// Wire schema IDs of the sync records (P53 §7.1's range 0x5310-0x531f).
pub mod schema {
    /// `VotesRequest`.
    pub const VOTES_REQUEST: u16 = 0x5310;
    /// `VotesPage`.
    pub const VOTES_PAGE: u16 = 0x5311;
    /// `GrantsRequest`.
    pub const GRANTS_REQUEST: u16 = 0x5312;
    /// `GrantsAnswer`.
    pub const GRANTS_ANSWER: u16 = 0x5313;
    /// `ObjectsRequest`.
    pub const OBJECTS_REQUEST: u16 = 0x5314;
    /// `ObjectsAnswer`.
    pub const OBJECTS_ANSWER: u16 = 0x5315;
    /// `HistoryRequest` (`/6529/validator/1/sync/history`).
    pub const HISTORY_REQUEST: u16 = 0x5318;
    /// `HistoryPage`.
    pub const HISTORY_PAGE: u16 = 0x5319;
    /// `Refused`.
    pub const REFUSED: u16 = 0x531f;
}

/// Which grants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantQuery {
    /// By `grantHash`: a vote named an unknown grant.
    ByHash(Vec<B32>),
    /// An account's grants with `authVersion` at least the floor.
    ByAccount {
        /// The signing wallet.
        account: Address,
        /// The lowest `authVersion` wanted.
        min_auth_version: u64,
    },
    /// rc.8 catch-up: every grant held, ascending `grantHash`, after the
    /// cursor (none: from the first). A page; an empty page ends it. A
    /// release that does not know the question refuses it.
    After(Option<B32>),
}

/// Which objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectQuery {
    /// The latest certificates held for a cycle, one per root and roster.
    Certificates(u32),
    /// The Roster object with this root.
    Roster(B32),
    /// The CycleReports held for a cycle (D130 needs them).
    CycleReports(u32),
    /// The CompareReports held for a cycle (their Arweave ids and hashes).
    CompareReports(u32),
    /// Evidence naming this cycle or later.
    Evidence(u32),
    /// The answering machine's statements that its keys run on it (D156,
    /// `protocol::peerkeys`): one per key of its own that stands
    /// authorized, none from a machine with no such key. A release that
    /// does not know the question refuses it: its account is not known.
    PeerKeys,
}

/// A request a peer sent, or this node sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncRequest {
    /// Votes of a cycle, ascending keyId, after a cursor.
    Votes {
        /// The cycle.
        cycle_day: u32,
        /// The last keyId of the previous page.
        after: Option<B32>,
    },
    /// Grants.
    Grants(GrantQuery),
    /// Certificates, a roster, reports or evidence.
    Objects(ObjectQuery),
    /// T proofs of a range of cycles (served empty in 0.1).
    Proofs {
        /// First cycle.
        from: u32,
        /// Last cycle, at most 63 after `from`.
        to: u32,
    },
    /// A page of the history bundle whose leaves hash to `history_root`
    /// over `history_count` leaves (D130).
    History {
        /// The agreed `historyRoot`.
        history_root: B32,
        /// The agreed `historyCount`.
        history_count: u64,
        /// The first leaf wanted.
        from_leaf: u64,
        /// At most this many leaves.
        max_leaves: u32,
    },
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusedReason {
    /// Over a limit; ask later or elsewhere.
    Busy = 1,
    /// Not held here.
    NotHeld = 2,
    /// Malformed or out of bounds.
    Invalid = 3,
}

/// An answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncAnswer {
    /// A page of votes (CE `Vote` each).
    Votes {
        /// The cycle.
        cycle_day: u32,
        /// The votes.
        votes: Vec<Vec<u8>>,
        /// Whether more follow after `next_after`.
        more: bool,
        /// The cursor of the next page.
        next_after: Option<B32>,
    },
    /// Grants (CE `Grant` each).
    Grants(Vec<Vec<u8>>),
    /// Objects (CE each).
    Objects(Vec<Vec<u8>>),
    /// T proofs (CE `TProof` each).
    Proofs(Vec<Vec<u8>>),
    /// A page of the history bundle: entries in `eth::HistoryBundle`'s
    /// encoding of leaves `from_leaf..`.
    History {
        /// The first leaf in `entries`.
        from_leaf: u64,
        /// The encoded entries.
        entries: Vec<u8>,
        /// Whether more follow.
        more: bool,
    },
    /// Refused.
    Refused(RefusedReason),
}

impl SyncRequest {
    /// Whether the request is within the protocol's bounds.
    pub fn in_bounds(&self) -> bool {
        match self {
            SyncRequest::Votes { .. } | SyncRequest::Objects(_) => true,
            SyncRequest::Grants(GrantQuery::ByHash(h)) => !h.is_empty() && h.len() <= GRANTS_MAX,
            SyncRequest::Grants(GrantQuery::ByAccount { .. } | GrantQuery::After(_)) => true,
            SyncRequest::Proofs { from, to } => to >= from && to - from < protocol::schema::SYNC_PROOFS_CYCLES_MAX,
            SyncRequest::History { max_leaves, from_leaf, history_count, .. } => {
                *max_leaves > 0 && *max_leaves <= HISTORY_PAGE_LEAVES_MAX && from_leaf < history_count
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_limits_include_the_last_page_and_any_local_hash() {
        let max_count = ((HISTORY_BUNDLE_MAX_BYTES - 104 - 32) / 125) as u64;
        assert!(check_history_count(max_count).is_ok());
        assert!(check_history_count(max_count + 1).is_err());
        for trailer in [0, 32] {
            let held = HISTORY_BUNDLE_MAX_BYTES - HISTORY_ENTRIES_MAX - trailer;
            assert_eq!(history_size(held, HISTORY_ENTRIES_MAX, trailer).unwrap(), HISTORY_BUNDLE_MAX_BYTES);
            assert!(history_size(held + 1, HISTORY_ENTRIES_MAX, trailer).is_err());
        }
        assert!(history_size(0, HISTORY_ENTRIES_MAX + 1, 0).is_err());
        assert!(history_size(usize::MAX, 1, 0).is_err());
        assert!(history_size(usize::MAX - 1, 1, 32).is_err());
    }

    #[test]
    fn history_append_reserves_the_trailer_and_keeps_the_previous_page_on_error() {
        let mut out = Vec::new();
        append_history_page(&mut out, &[1, 2], 32).unwrap();
        assert!(out.capacity() >= out.len() + 32);
        assert!(append_history_page(&mut out, &[3], HISTORY_BUNDLE_MAX_BYTES).is_err());
        assert_eq!(out, [1, 2]);
        append_history_page(&mut out, &[3], 0).unwrap();
        assert_eq!(out, [1, 2, 3]);
    }

    #[test]
    fn bounds() {
        assert!(SyncRequest::Votes { cycle_day: 1, after: None }.in_bounds());
        assert!(!SyncRequest::Grants(GrantQuery::ByHash(vec![])).in_bounds());
        assert!(!SyncRequest::Grants(GrantQuery::ByHash(vec![[0; 32]; GRANTS_MAX + 1])).in_bounds());
        assert!(SyncRequest::Proofs { from: 10, to: 73 }.in_bounds());
        assert!(!SyncRequest::Proofs { from: 10, to: 74 }.in_bounds());
        assert!(!SyncRequest::Proofs { from: 10, to: 9 }.in_bounds());
        let h = |from_leaf, max_leaves| SyncRequest::History {
            history_root: [0; 32],
            history_count: 100,
            from_leaf,
            max_leaves,
        };
        assert!(h(0, 100).in_bounds());
        assert!(!h(100, 1).in_bounds());
        assert!(!h(0, 0).in_bounds());
        assert!(!h(0, HISTORY_PAGE_LEAVES_MAX + 1).in_bounds());
    }

    #[test]
    fn schema_ids_are_in_p53s_sync_range() {
        use schema::*;
        for id in [
            VOTES_REQUEST,
            VOTES_PAGE,
            GRANTS_REQUEST,
            GRANTS_ANSWER,
            OBJECTS_REQUEST,
            OBJECTS_ANSWER,
            HISTORY_REQUEST,
            HISTORY_PAGE,
            REFUSED,
        ] {
            assert!((0x5310..=0x531f).contains(&id));
        }
    }
}
