//! Daily profile credits for API readers. A row belongs to the exact
//! finalized post-state that applied its day. The previous row belongs to
//! the previous day's own post-state, even if wallets have moved since.

use super::details::Details;
use chain_exec::tdh::{DayLists, HeldLists};
use chain_tx::hash::B32;
use std::sync::Arc;

/// The applied lists, block and both trees of its post-state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub network_id: B32,
    pub root: B32,
    pub app_state_root: B32,
    pub registration_root: B32,
    pub day: u32,
    pub height: u64,
    pub slot: u64,
    pub time_ms: u64,
    pub roots: DayLists,
    pub token_root: B32,
}

/// One Principal, including those with no bindings or no qualifying holdings.
/// Missing history and a known previous credit of zero are distinct.
#[derive(Debug, PartialEq, Eq)]
pub struct Profile {
    pub id: B32,
    pub handle: String,
    pub kind: u8,
    pub status: u8,
    pub wallets: Vec<[u8; 20]>,
    pub tdh: u128,
    pub previous_tdh: Option<u128>,
    pub change: Option<i128>,
}

/// One immutable, ID-ordered day. Its lists and any available intermediate
/// figures stay with the index, independent of head and read-view eviction.
pub struct Snapshot {
    pub source: Source,
    pub previous: Option<Source>,
    pub lists: Arc<HeldLists>,
    pub details: Option<Arc<Details>>,
    pub rows: Vec<Profile>,
}

impl Snapshot {
    pub fn checked_details(&self) -> Option<&Details> {
        self.details.as_deref().filter(|d| d.matches(&self.source.roots.wallet_root, &self.source.token_root))
    }

    /// One principal in logarithmic time.
    pub fn get(&self, id: &B32) -> Option<&Profile> {
        self.rows.binary_search_by_key(id, |r| r.id).ok().map(|i| &self.rows[i])
    }

    /// Exclusive principal cursor. The returned cursor is the last ID
    /// served, and only present if there are further rows.
    pub fn page(&self, after: Option<&B32>, limit: usize) -> (&[Profile], Option<B32>) {
        let start = after.map_or(0, |id| self.rows.partition_point(|r| r.id <= *id));
        let end = start.saturating_add(limit).min(self.rows.len());
        let rows = &self.rows[start..end];
        (rows, rows.last().filter(|_| end < self.rows.len()).map(|r| r.id))
    }
}
