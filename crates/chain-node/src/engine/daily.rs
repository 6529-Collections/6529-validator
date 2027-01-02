//! This node's own TDH days, as the engine reads them for 2.8's step 7.
//!
//! Under rule versions 1 to 4, a block's TDH_DAILY_APPLY item must equal
//! this node's own computation of that day, its change, pair and actor
//! lists included, and the block waits until the node has computed it.
//! Under rule version 5 a day applies by attestation and nothing here holds
//! or judges a block ([`super::agree`]): this node's own day is what it
//! signs and serves. The daily path computes the days;
//! the engine reads them through [`Daily`], so a test gives them directly.
//! A day a block applies brings its lists with it: the engine keeps them
//! beside the state ([`crate::store::Store::put_tdh`], under
//! [`lists_key`]) for the blocks that read them later.
//!
//! Old days, at or below a finalized checkpoint the node trusts, need no
//! computation: the node takes the item as carried and fetches the lists
//! from peers. That comes with sync, which knows the release checkpoint's
//! chain. Once a block that applied an old day is finalized, the engine
//! gives the day to the daily path as the chain's ([`Daily::chain_day`]):
//! the next day's change list reads its wallet list, and a node that never
//! computed the day has no other.
//!
//! [`derive`] builds an [`OwnDay`] from what the daily path computed, and
//! [`days`] keeps those days on disk and gives them to the engine
//! ([`days::OwnDays`], this node's [`Daily`]). [`chunks`] is
//! `chain-tdh-lists`, the chunks of an applied day's lists that a node
//! serves and a node executing an old day fetches.

pub mod cards;
pub mod chunks;
pub mod days;
pub mod derive;
pub mod details;
pub mod profiles;

use std::collections::BTreeMap;
use std::sync::Arc;

use chain_exec::daily::TdhDailyApply;
use chain_exec::tdh::Lists;
use chain_exec::ExecError;
use chain_state::state::StateView;
use chain_tx::hash::{keccak256, B32};

/// A TDH day as this node's daily path computed it: the TDH_DAILY_APPLY
/// item a block carries for it, and the day's four lists, whose roots and
/// counts the item names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnDay {
    pub item: TdhDailyApply,
    pub lists: Lists,
}

/// What the daily path knew of a day beside its item and lists, for the
/// signer under rule version 5 (design 2.3): the Ethereum history root and
/// count through the day's cutoff block, and the class of the source it
/// read (1 its own node, 2 verified; D118).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DayFacts {
    pub history_root: B32,
    pub history_count: u64,
    pub source_class: u8,
}

/// The daily path, as the engine reads it.
pub trait Daily {
    /// Optional API-only index. A validator doing ordinary daily work has
    /// no index thread and takes no extra snapshots.
    fn profile_history(&self) -> Option<&profiles::History> {
        None
    }

    fn profile_details(&self, _item: &TdhDailyApply) -> Option<Arc<details::Details>> {
        None
    }

    /// TDH day `day` as this node computed it; `None` until it has. A
    /// block that applies the day waits until it is `Some`.
    fn day(&self, day: u32) -> Option<Arc<OwnDay>>;

    /// Whether day `day` was worked out again from this computer's stored
    /// Ethereum data, for a day the chain lacked (the backfill), not handed
    /// over by the daily path when it computed the day. A block whose item
    /// differs from such a day is held, never marked invalid: the day was
    /// checked against what this node signed, but its change, pair and
    /// actor lists only against the same code. False by default.
    fn again(&self, day: u32) -> bool {
        let _ = day;
        false
    }

    /// Step 7 compared the item of a block by key `proposer` with day `day`,
    /// worked out again: `matched`, or not with the same twelve header
    /// fields (the same `cycleRoot`), its change, pair or actor lists alone
    /// differing. A block whose header fields differ is no fair
    /// disagreement (the day's `cycleRoot` was checked against what this
    /// node signed) and isn't told. Nothing by default.
    fn compared(&self, day: u32, matched: bool, proposer: &B32) {
        let _ = (day, matched, proposer);
    }

    /// Whether `key` is one of this computer's own: its blocks match its
    /// own days by construction, which proves nothing. False by default.
    fn is_own(&self, key: &B32) -> bool {
        let _ = key;
        false
    }

    /// Whether this node's own blocks may carry day `day`: always, but for a
    /// day worked out again that the blocks of at least two other
    /// validators' keys differed from in their lists alone, while no other
    /// validator's block has matched it. True by default.
    fn proposable(&self, day: u32) -> bool {
        let _ = day;
        true
    }

    /// A finalized block applied day `item.cycle_day` as an old day (2.8
    /// step 7, on the walked release chain): `lists` are the lists the
    /// store keeps under the item's key, checked against its roots when the
    /// block was judged. This node's days take them as the chain's, so the
    /// next day's change list can be made; a day of this node's own that
    /// differs gives way. Called on the engine's thread, at finalization,
    /// and maybe more than once for a day. Nothing by default.
    fn chain_day(&self, item: &TdhDailyApply, lists: &Lists) {
        let _ = (item, lists);
    }

    /// The last TDH day that comes from the chain as an old day: the release
    /// checkpoint's TDH day once the engine trusts the checkpoint, which the
    /// daily path is told ([`Daily::trusted_release`]). None by default.
    fn old_through(&self) -> Option<u32> {
        None
    }

    /// Whether this node's own day `day` was set aside, or waits to be, for
    /// carrying a superseded TDH rule (`days::OwnDays::set_rule_from`): a day
    /// an older release computed and may have signed, computed again since.
    /// False by default.
    fn set_aside_for_rule(&self, day: u32) -> bool {
        let _ = day;
        false
    }

    /// Whether day `day` is held as the chain's, given before
    /// ([`Daily::chain_day`]). False by default.
    fn holds_chain_day(&self, day: u32) -> bool {
        let _ = day;
        false
    }

    /// The engine now takes the blocks of release checkpoint `(epoch,
    /// root)` and its chain as old days (2.8 step 7): the days they apply
    /// come with their lists from peers, not from this node's computation.
    /// Said each time trust is applied ([`super::Engine::trusted_release`]),
    /// never for a release refused. Nothing by default.
    fn trusted_release(&self, epoch: u64, root: &B32) {
        let _ = (epoch, root);
    }

    /// Rule version 5 (design 2.1, step 1): the chain applied day
    /// `before.cycle_day` as `before`, whose wallet list is `leaves`, and
    /// this node's own next day was made on another day before. The daily
    /// path makes that next day again on the chain's, so the node signs a
    /// day the chain can take. Called on the engine's thread when the
    /// signer asks for the day ([`super::Engine::own_result`]), maybe more
    /// than once. Nothing by default.
    fn follow_applied(&self, before: &TdhDailyApply, leaves: &[chain_exec::tdh::TdhLeaf]) {
        let _ = (before, leaves);
    }

    /// Day `day`'s facts beside its lists ([`DayFacts`]), as the daily path
    /// handed them over with the day. None by default.
    fn facts(&self, day: u32) -> Option<DayFacts> {
        let _ = day;
        None
    }
}

/// The key a day's lists are kept under beside the state: the keccak256 of
/// its item's body, which binds the four lists' roots and counts. The
/// cycle root leaves the change, pair and actor lists out.
pub fn lists_key(item: &TdhDailyApply) -> B32 {
    keccak256(&item.encode())
}

/// The TDH_DAILY_APPLY item that applied day `day` in `state`, rebuilt from
/// its `TdhDay` record, which holds every field but the day; `None` when
/// the state keeps no record of the day.
///
/// # Errors
///
/// A record that doesn't read.
pub fn applied_item<V: StateView + ?Sized>(state: &V, day: u32) -> Result<Option<TdhDailyApply>, ExecError> {
    let k = chain_state::keys::tdh_day(day);
    if !chain_state::records::exists(state, &k).map_err(ExecError::from)? {
        return Ok(None);
    }
    let d = chain_exec::typed::get::<chain_exec::typed::TdhDay, _>(state, &k)?;
    Ok(Some(TdhDailyApply {
        cycle_day: day,
        boundary: d.boundary,
        tdh_rule_id: d.tdh_rule_id,
        cutoff_number: d.cutoff_number,
        cutoff_hash: d.cutoff_hash,
        cutoff_timestamp: d.cutoff_timestamp,
        wallet_root: d.wallet_root,
        wallet_count: d.wallet_count,
        identity_count: d.identity_count,
        total_tdh: d.total_tdh,
        token_root: d.token_root,
        token_count: d.token_count,
        changes_root: d.changes_root,
        changes_count: d.changes_count,
        pairs_root: d.pairs_root,
        pairs_count: d.pairs_count,
        actors_root: d.actors_root,
        actors_count: d.actors_count,
    }))
}

/// Days given directly, for tests and for a driver that holds its days in
/// memory.
#[derive(Clone, Debug, Default)]
pub struct GivenDays(BTreeMap<u32, Arc<OwnDay>>);

impl GivenDays {
    pub fn new() -> GivenDays {
        GivenDays::default()
    }

    /// Gives day `day`.
    pub fn give(&mut self, day: u32, own: OwnDay) {
        self.0.insert(day, Arc::new(own));
    }
}

impl Daily for GivenDays {
    fn day(&self, day: u32) -> Option<Arc<OwnDay>> {
        self.0.get(&day).cloned()
    }
}
