//! Day N's TDH_DAILY_APPLY and its four lists, from what the daily path
//! computed for day N (P61 5.3, 2.8 step 7).
//!
//! The daily path computes a day once: tdh-core over the day's canonical
//! input, the export (`commit::tdh::build_export`) and the cycle header
//! (P53 4.2) the daily vote signs. This module turns that into the
//! [`OwnDay`] a block's item must equal, and reads nothing else:
//! - **The header:** the cycle header's twelve fields as they are, then the
//!   roots and counts of the change, pair and actor lists.
//! - **The wallet list:** the export's wallet leaves, ascending by address.
//!   Their root and count must be the header's, or there is no day.
//! - **The pair list:** every pair that 6.2's pair state (TDH v1.4) holds
//!   confirmed after the kept events up to the day's cutoff block B_N,
//!   each (lo, hi) with lo the lower address, ascending. A confirmed pair
//!   is listed even when 6.3's cluster limit keeps it out of a cluster.
//! - **The actor list:** one entry per wallet that is `w1` of a kept event
//!   in a block above B_(N-1), day N - 1's cutoff block, and at or below
//!   B_N. `w1` is the registering or revoking wallet, the delegator in the
//!   sub-delegation variants; being `w2` makes no wallet an actor. Each
//!   actor's `registeredTo` holds the distinct `w2` of its Register events
//!   that day, a pair already confirmed included, and `revokedFrom` the
//!   distinct `w2` of its Revoke events, a revoke of no pair included.
//!   `registrations` counts the first set; each list keeps its lowest 16,
//!   ascending (chain-exec's `Actor::new`). Ascending by wallet.
//! - **The change list:** chain-exec's `tdh::changes` over day N - 1's
//!   wallet list, day N's, and the actors' wallets. On the first day the
//!   chain applies it is empty, while that day's actor list is computed as
//!   usual.
//!
//! **A devnet's wallet list** ([`DevnetTdh`], devnets only): the daily
//! side weighs each test identity as the replayed identity of its rank
//! (node's `devnet::proxy_weights`, by [`ranked_tdh`]), while the export's
//! wallets are the replay's own. The chain's wallet list then holds the
//! test wallets instead, each identity's wallets with that rank's identity
//! TDH, beside the export's burn addresses, and the item's wallet root,
//! wallet count, identity count and total TDH are its own. The pair, actor
//! and token lists stay the replay's: they name wallets the list doesn't,
//! and nothing reads them for weight. Every node of the devnet derives the
//! same list from the same genesis, so a block's item still equals each
//! node's own day; without it a test wallet weighs 0 on the chain from
//! its first TDH day, and no authorization or rejoin passes 8.1's check 9.
//! So every node of a devnet's chain runs a release with this list: one
//! without it finds the others' TDH days invalid from the first, and a
//! devnet made before it relaunches its chain after the update
//! (`validator devnet chain --dir DIR`, a new launch with a fresh days
//! folder), since days already derived keep the replay's list.
//!
//! "Kept" is TDH v1.4 6.1 under day N's registry, the same filter the
//! day's clusters come from (`tdh_core::consolidation::kept_events`). An
//! input that filter refuses, two events at one position or an event
//! stamped after the cutoff, gives no day, as it gives no daily root. So
//! does an event without a timestamp: the daily path's decode stamps each
//! with its block's header time, and P61 5.7 refuses one without.

use std::collections::BTreeMap;

use chain_exec::daily::TdhDailyApply;
use chain_exec::tdh::{self, Actor, Lists, TdhLeaf};
use chain_tx::hash::B32;
use commit::tdh::{CycleHeader, Export};
use tdh_core::consolidation::{kept_events, pair_state, DelegationEvent, EventKind};
use tdh_core::registry::Registry;
use tdh_core::types::Address;

use super::OwnDay;

/// What the daily path computed for day N, as the derivation reads it.
#[derive(Clone, Copy, Debug)]
pub struct Computed<'a> {
    /// Day N's cycle header, the one its daily root is made from.
    pub header: &'a CycleHeader,
    /// Day N's export, from the same computation.
    pub export: &'a Export,
    /// Every delegation event of day N's canonical input (TDH v1.4 6.1),
    /// kept or not, in blocks up to B_N.
    pub events: &'a [DelegationEvent],
    /// Day N's registry.
    pub registry: &'a Registry,
    /// B_(N-1): day N - 1's cutoff block number.
    pub prev_cutoff: u64,
}

/// Day N - 1's side of the change list.
#[derive(Clone, Copy, Debug)]
pub enum Prev<'a> {
    /// Day N is the first day the chain applies: its change list is empty.
    FirstDay,
    /// Day N - 1's wallet list, ascending by address.
    Day(&'a [TdhLeaf]),
}

/// Why a computed day gives no [`OwnDay`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeriveError {
    /// The export doesn't match the header it came with.
    Export(&'static str),
    /// TDH v1.4 6.1 refuses the day's delegation events.
    Input(String),
    /// B_(N-1) is not below B_N.
    Boundary { prev_cutoff: u64, cutoff: u64 },
    /// A list given in is not strictly ascending by address.
    Order(&'static str),
    /// A count doesn't fit the item's uint32.
    Count(&'static str),
}

impl std::fmt::Display for DeriveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeriveError::Export(what) => write!(f, "the export's {what} differs from the cycle header's"),
            DeriveError::Input(why) => write!(f, "the day's delegation events are refused: {why}"),
            DeriveError::Boundary { prev_cutoff, cutoff } => {
                write!(f, "day N - 1's cutoff block {prev_cutoff} is not below day N's {cutoff}")
            }
            DeriveError::Order(what) => write!(f, "{what} is not strictly ascending by address"),
            DeriveError::Count(what) => write!(f, "{what} has more than 2^32 - 1 entries"),
        }
    }
}

impl std::error::Error for DeriveError {}

/// The identity TDH of each rank of a day, most first: rank 1 is the
/// identity with the most TDH, ties to the lower cid; identities with none
/// are left out. A devnet's daily side ranks the replayed day so
/// (node's `devnet::proxy_weights`), and its chain's wallet list too
/// ([`DevnetTdh`]): one function, so the two can't drift apart.
pub fn ranked_tdh(identity_tdh: &BTreeMap<B32, u64>) -> Vec<u64> {
    let mut ranked: Vec<(&B32, &u64)> = identity_tdh.iter().filter(|(_, t)| **t > 0).collect();
    ranked.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    ranked.into_iter().map(|(_, t)| *t).collect()
}

/// The TDH of `rank` among `ranked` ([`ranked_tdh`]); 0 for rank 0 and a
/// rank past them.
pub fn tdh_of_rank(ranked: &[u64], rank: u32) -> u64 {
    rank.checked_sub(1).and_then(|r| ranked.get(r as usize)).copied().unwrap_or(0)
}

/// The most wallets a devnet's test identity has (P26 §6, as
/// `DevnetGenesis::validate` allows).
pub const DEVNET_MAX_WALLETS: usize = 4;

/// A devnet's test identities, as the chain's wallet list weighs them
/// (the module doc): each one's wallets ascending, its cid, and its rank
/// in the replayed day, 1 the identity with the most TDH.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevnetTdh {
    identities: Vec<(Vec<[u8; 20]>, B32, u32)>,
}

impl DevnetTdh {
    /// The test identities `(wallets, rank)` of a devnet's genesis. Two
    /// identities may share a rank. An identity with no wallet or more
    /// than four, or a wallet in two identities, is refused, as the
    /// genesis's own check refuses them.
    pub fn new(identities: Vec<(Vec<[u8; 20]>, u32)>) -> Result<DevnetTdh, String> {
        let mut seen: BTreeMap<[u8; 20], usize> = BTreeMap::new();
        let mut out = Vec::with_capacity(identities.len());
        for (i, (mut wallets, rank)) in identities.into_iter().enumerate() {
            wallets.sort_unstable();
            wallets.dedup();
            if wallets.is_empty() || wallets.len() > DEVNET_MAX_WALLETS {
                return Err(format!("identity {i}: one to {DEVNET_MAX_WALLETS} wallets"));
            }
            for w in &wallets {
                if let Some(j) = seen.insert(*w, i) {
                    return Err(format!("identity {i}: wallet 0x{} is identity {j}'s too", hex20(w)));
                }
            }
            let addrs: Vec<Address> = wallets.iter().map(|w| Address(*w)).collect();
            let cid = commit::tdh::cid(&addrs).map_err(|e| format!("identity {i}: {e}"))?;
            out.push((wallets, cid, rank));
        }
        Ok(DevnetTdh { identities: out })
    }

    /// The chain's wallet list for a day whose export is `export`:
    /// - each test identity at the identity TDH of its rank in the export
    ///   ([`ranked_tdh`]; 0 for a rank past them, which still lists it, so
    ///   its cluster stays whole); one leaf per wallet of the identity, its
    ///   cid and that TDH as `identityTDH`, the lowest wallet's
    ///   `walletTDH` the whole TDH and each other wallet's 0. An address
    ///   account weighs its cluster's identity TDH (chain-exec's
    ///   `address_weight`), so each wallet weighs the identity's; a
    ///   principal bound to some wallets of a test identity would weigh
    ///   their wallet TDH alone, which no `devnet init` makes;
    /// - the export's leaves of identities outside its `identity_tdh`, the
    ///   burn addresses under `Sinks::Kept`, as they are: TDH counts burn
    ///   addresses everywhere. A test wallet that is a burn address keeps
    ///   its test leaf, so its identity stays whole (only a hand-written
    ///   genesis names one).
    ///
    /// Ascending by wallet.
    pub fn leaves(&self, export: &Export) -> Vec<TdhLeaf> {
        let ranked = ranked_tdh(&export.identity_tdh);
        let mut leaves: Vec<TdhLeaf> = Vec::new();
        for (wallets, cid, rank) in &self.identities {
            let tdh = tdh_of_rank(&ranked, *rank);
            // At most four wallets (`new`).
            let n = wallets.len() as u8;
            for (j, w) in wallets.iter().enumerate() {
                let wallet_tdh = if j == 0 { tdh } else { 0 };
                leaves.push(TdhLeaf { wallet: *w, cid: *cid, identity_tdh: tdh, wallet_tdh, wallet_count: n });
            }
        }
        // The burn addresses after the test leaves: a stable sort keeps the
        // test leaf first, and the dedup keeps it.
        leaves.extend(export.wallet_leaves.iter().filter(|l| !export.identity_tdh.contains_key(&l.cid)).map(|l| {
            TdhLeaf {
                wallet: l.wallet.0,
                cid: l.cid,
                identity_tdh: l.identity_tdh,
                wallet_tdh: l.wallet_tdh,
                wallet_count: l.wallet_count,
            }
        }));
        leaves.sort_by_key(|l| l.wallet);
        leaves.dedup_by_key(|l| l.wallet);
        leaves
    }
}

/// An address as hex, no prefix.
fn hex20(w: &[u8; 20]) -> String {
    w.iter().map(|b| format!("{b:02x}")).collect()
}

/// Day N's [`OwnDay`] from its computation and day N - 1's wallet list.
pub fn own_day(c: &Computed<'_>, prev: Prev<'_>) -> Result<OwnDay, DeriveError> {
    own_day_on(c, prev, None)
}

/// [`own_day`], on a devnet with `devnet`'s wallet list in place of the
/// export's (the module doc). The export is checked against the header
/// first, as on any network.
pub fn own_day_on(c: &Computed<'_>, prev: Prev<'_>, devnet: Option<&DevnetTdh>) -> Result<OwnDay, DeriveError> {
    let h = c.header;
    let leaves = wallet_list(c.export)?;
    if tdh::wallet_root(&leaves) != h.wallet_root {
        return Err(DeriveError::Export("wallet root"));
    }
    if count(leaves.len(), "the wallet list")? != h.wallet_count {
        return Err(DeriveError::Export("wallet count"));
    }
    if c.export.token_root != h.token_root {
        return Err(DeriveError::Export("token root"));
    }
    if count(c.export.token_leaves.len(), "the token list")? != h.token_count {
        return Err(DeriveError::Export("token count"));
    }
    if c.export.identity_count != h.identity_count {
        return Err(DeriveError::Export("identity count"));
    }
    if c.export.total_tdh != h.total_tdh {
        return Err(DeriveError::Export("total TDH"));
    }
    // The daily path stamps every event with its block's header time, so
    // a missing one is no input of the daily path's: refused (P61 5.7).
    if let Some(e) = c.events.iter().find(|e| e.position.0 <= h.cutoff_number && e.timestamp.is_none()) {
        return Err(DeriveError::Input(format!("the delegation event at block {} has no timestamp", e.position.0)));
    }
    // A devnet's own wallet list, its totals the item's.
    let (leaves, wallet_root, wallet_count, identity_count, total_tdh) = match devnet {
        None => (leaves, h.wallet_root, h.wallet_count, h.identity_count, h.total_tdh),
        Some(d) => {
            let own = d.leaves(c.export);
            let identities = own.iter().map(|l| l.cid).collect::<std::collections::BTreeSet<B32>>().len();
            let total = own
                .iter()
                .try_fold(0u64, |t, l| t.checked_add(l.wallet_tdh))
                .ok_or(DeriveError::Count("the devnet's total TDH"))?;
            let (root, n) = (tdh::wallet_root(&own), count(own.len(), "the devnet's wallet list")?);
            (own, root, n, count(identities, "the devnet's identities")?, total)
        }
    };
    let kept = kept_events(c.events, c.registry, h.cutoff_number, h.cutoff_timestamp).map_err(DeriveError::Input)?;
    let pairs = pair_list(&kept);
    let actors = actor_list(&kept, c.prev_cutoff, h.cutoff_number)?;
    let changes = match prev {
        Prev::FirstDay => Vec::new(),
        Prev::Day(before) => {
            ascending(before.iter().map(|l| &l.wallet), "day N - 1's wallet list")?;
            let acted: Vec<[u8; 20]> = actors.iter().map(|a| a.wallet).collect();
            tdh::changes(before, &leaves, &acted)
        }
    };
    let item = TdhDailyApply {
        cycle_day: h.cycle_day,
        boundary: h.boundary,
        tdh_rule_id: h.tdh_rule_id,
        cutoff_number: h.cutoff_number,
        cutoff_hash: h.cutoff_hash,
        cutoff_timestamp: h.cutoff_timestamp,
        wallet_root,
        wallet_count,
        identity_count,
        total_tdh,
        token_root: h.token_root,
        token_count: h.token_count,
        changes_root: tdh::changes_root(&changes),
        changes_count: count(changes.len(), "the change list")?,
        pairs_root: tdh::pairs_root(&pairs),
        pairs_count: count(pairs.len(), "the pair list")?,
        actors_root: tdh::actors_root(&actors),
        actors_count: count(actors.len(), "the actor list")?,
    };
    Ok(OwnDay { item, lists: Lists { leaves, changes, pairs, actors } })
}

/// Day N as [`own_day_on`] gives it with `Prev::Day(before)`, from `day`,
/// the same day derived with [`Prev::FirstDay`] (its change list empty)
/// before day N - 1's wallet list `before` was at hand: the change list and
/// the item's `changes_root` and `changes_count` made from `before`, the
/// rest kept. A day derived before the chain here had applied the day
/// before it ([`super::days::OwnDays::finish_pending`]).
pub fn with_changes(day: &OwnDay, before: &[TdhLeaf]) -> Result<OwnDay, DeriveError> {
    ascending(before.iter().map(|l| &l.wallet), "day N - 1's wallet list")?;
    let acted: Vec<[u8; 20]> = day.lists.actors.iter().map(|a| a.wallet).collect();
    let changes = tdh::changes(before, &day.lists.leaves, &acted);
    let mut item = day.item;
    item.changes_root = tdh::changes_root(&changes);
    item.changes_count = count(changes.len(), "the change list")?;
    Ok(OwnDay { item, lists: Lists { changes, ..day.lists.clone() } })
}

/// The export's wallet leaves as the chain's, checked ascending.
fn wallet_list(export: &Export) -> Result<Vec<TdhLeaf>, DeriveError> {
    let leaves: Vec<TdhLeaf> = export
        .wallet_leaves
        .iter()
        .map(|l| TdhLeaf {
            wallet: l.wallet.0,
            cid: l.cid,
            identity_tdh: l.identity_tdh,
            wallet_tdh: l.wallet_tdh,
            wallet_count: l.wallet_count,
        })
        .collect();
    ascending(leaves.iter().map(|l| &l.wallet), "the export's wallet list")?;
    Ok(leaves)
}

/// The confirmed pairs of 6.2's pair state after `kept`, ascending by
/// (lo, hi). The state's rows are keyed by the unordered pair, so none
/// repeats.
pub fn pair_list(kept: &[DelegationEvent]) -> Vec<([u8; 20], [u8; 20])> {
    let mut pairs: Vec<([u8; 20], [u8; 20])> =
        pair_state(kept).values().filter(|r| r.confirmed).map(|r| tdh::pair(&r.w1.0, &r.w2.0)).collect();
    pairs.sort_unstable();
    pairs
}

/// The actors of the kept events in blocks above `prev_cutoff` and at or
/// below `cutoff`, ascending by wallet.
pub fn actor_list(kept: &[DelegationEvent], prev_cutoff: u64, cutoff: u64) -> Result<Vec<Actor>, DeriveError> {
    if prev_cutoff >= cutoff {
        return Err(DeriveError::Boundary { prev_cutoff, cutoff });
    }
    let mut acted: BTreeMap<[u8; 20], Acted> = BTreeMap::new();
    for e in kept.iter().filter(|e| e.position.0 > prev_cutoff && e.position.0 <= cutoff) {
        let (to, from) = acted.entry(e.w1.0).or_default();
        match e.kind {
            EventKind::Register => to.push(e.w2.0),
            EventKind::Revoke => from.push(e.w2.0),
        }
    }
    Ok(acted.into_iter().map(|(w, (to, from))| Actor::new(w, &to, &from)).collect())
}

/// What one wallet registered toward and revoked from on the day, in event
/// order, repeats kept: `Actor::new` sorts, dedupes and cuts them.
type Acted = (Vec<[u8; 20]>, Vec<[u8; 20]>);

fn ascending<'a>(mut addrs: impl Iterator<Item = &'a [u8; 20]>, what: &'static str) -> Result<(), DeriveError> {
    let Some(mut last) = addrs.next() else { return Ok(()) };
    for a in addrs {
        if a <= last {
            return Err(DeriveError::Order(what));
        }
        last = a;
    }
    Ok(())
}

fn count(n: usize, what: &'static str) -> Result<u32, DeriveError> {
    u32::try_from(n).map_err(|_| DeriveError::Count(what))
}
