//! Committed inputs (CHAIN-SPEC §5.2, hook 7): the TDH day lists.
//!
//! Execution reads nothing a node holds only for itself. Its one outside
//! input is each applied day's lists, and it reads them only under the
//! roots `TdhDay[N]` holds:
//!
//! ```text
//! wallet list   = LT under walletRoot, "6529.TdhWalletRoot.v1": P28 §4.3's leaves
//!                 (wallet, cid, identityTDH, walletTDH, walletCount), ascending by address
//! change list   = LT under changesRoot, "6529.TdhChanges.v1":
//!                 H("6529.TdhChange.v1", bytes32 address word), ascending by address
//! pair list     = LT under pairsRoot, "6529.TdhPairs.v1":
//!                 H("6529.TdhPair.v1", bytes32 lo word, bytes32 hi word), ascending by (lo, hi)
//! actor list    = LT under actorsRoot, "6529.TdhActors.v1":
//!                 H("6529.TdhActor.v1", bytes32 address word, uint32 registrations,
//!                   keccak256(CE(registeredTo)), keccak256(CE(revokedFrom))), ascending
//! tdhLeaf(N, a)    = the leaf of address a in day N's wallet list, or none
//! tdhCluster(N, c) = every leaf of day N whose cid is c; walletCount of them
//! ```
//!
//! - Execution reads the day `Meta.tdhCycleCurrent` names at the moment
//!   of the read. Before the first day is applied every address has no
//!   leaf, and so no TDH.
//! - `TdhInputs` is what execution asks. A full node answers from the
//!   lists it holds (`HeldLists`); a witness answers from leaves with LT
//!   proofs. Either answers only under the root and length state commits
//!   for the list it reads, and an answer it can't give stops the block
//!   (`ExecError::Input`).
//! - `changes` and `changes_root` build a day's change list from two
//!   wallet lists and the day's actors, as the node does when it makes
//!   TDH_DAILY_APPLY (CHAIN-SPEC 5.3).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chain_state::keys;
use chain_state::records::{self, AccessError};
use chain_state::state::{StateScan, StateView};
use chain_tx::hash::{address_word, keccak256, list_root, Abi, B32};

use crate::decisions::polls::poll_status;
use crate::error::ExecError;
use crate::typed::{self, BindingScan, Meta, Poll, Proposal, TdhDay};

/// P28 §4.3-§4.4's wallet leaf and root, and §5.3's change list.
pub const WALLET_LEAF: &str = "6529.TdhWalletLeaf.v1";
pub const WALLET_ROOT: &str = "6529.TdhWalletRoot.v1";
pub const CHANGE_LEAF: &str = "6529.TdhChange.v1";
pub const CHANGES_ROOT: &str = "6529.TdhChanges.v1";
/// CHAIN-SPEC 5.3's pair and actor lists.
pub const PAIR_LEAF: &str = "6529.TdhPair.v1";
pub const PAIRS_ROOT: &str = "6529.TdhPairs.v1";
pub const ACTOR_LEAF: &str = "6529.TdhActor.v1";
pub const ACTORS_ROOT: &str = "6529.TdhActors.v1";
/// An actor's `registeredTo` and `revokedFrom` hold at most this many
/// addresses, the lowest.
pub const MAX_ACTOR_LIST: usize = 16;

/// One wallet's leaf of a day's list (P28 §4.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TdhLeaf {
    pub wallet: [u8; 20],
    /// The consolidation the wallet is in.
    pub cid: B32,
    /// The consolidation's TDH.
    pub identity_tdh: u64,
    /// The wallet's own TDH.
    pub wallet_tdh: u64,
    /// The wallets in the consolidation: 1 to 4 under tdh-v1.4.
    pub wallet_count: u8,
}

impl TdhLeaf {
    /// `H("6529.TdhWalletLeaf.v1", wallet, cid, identityTDH, walletTDH,
    /// walletCount)`.
    pub fn hash(&self) -> B32 {
        Abi::tagged(WALLET_LEAF)
            .address(&self.wallet)
            .bytes32(&self.cid)
            .uint(self.identity_tdh.into())
            .uint(self.wallet_tdh.into())
            .uint(self.wallet_count.into())
            .hash()
    }
}

/// A wallet list's root.
pub fn wallet_root(leaves: &[TdhLeaf]) -> B32 {
    list_root(WALLET_ROOT, &leaves.iter().map(TdhLeaf::hash).collect::<Vec<_>>())
}

/// A change list's leaf: `H("6529.TdhChange.v1", bytes32 address word)`.
pub fn change_leaf(a: &[u8; 20]) -> B32 {
    Abi::tagged(CHANGE_LEAF).bytes32(&address_word(a)).hash()
}

/// A change list's root; for the first day applied, of the empty list.
pub fn changes_root(addrs: &[[u8; 20]]) -> B32 {
    list_root(CHANGES_ROOT, &addrs.iter().map(change_leaf).collect::<Vec<_>>())
}

/// Day N's change list from day N - 1's wallet list, day N's and day N's
/// actors: the addresses whose leaf differs in cid or walletCount, that
/// are in one list only, or that acted on day N with a leaf on day N - 1
/// or N (draft A: fresh wallets that act add nothing), ascending. Each
/// list ascending by address.
pub fn changes(prev: &[TdhLeaf], cur: &[TdhLeaf], actors: &[[u8; 20]]) -> Vec<[u8; 20]> {
    let before: BTreeMap<[u8; 20], &TdhLeaf> = prev.iter().map(|l| (l.wallet, l)).collect();
    let after: BTreeMap<[u8; 20], &TdhLeaf> = cur.iter().map(|l| (l.wallet, l)).collect();
    let mut all: Vec<[u8; 20]> = before.keys().chain(after.keys()).chain(actors).copied().collect();
    all.sort_unstable();
    all.dedup();
    all.into_iter()
        .filter(|a| match (before.get(a), after.get(a)) {
            (None, None) => false,
            (Some(p), Some(c)) => actors.contains(a) || (p.cid, p.wallet_count) != (c.cid, c.wallet_count),
            _ => true,
        })
        .collect()
}

/// A pair list's leaf: `H("6529.TdhPair.v1", bytes32 lo word, bytes32 hi
/// word)`, lo below hi.
pub fn pair_leaf(lo: &[u8; 20], hi: &[u8; 20]) -> B32 {
    Abi::tagged(PAIR_LEAF).bytes32(&address_word(lo)).bytes32(&address_word(hi)).hash()
}

/// A pair list's root: the confirmed consolidation pairs at the day's
/// cutoff, each (lo, hi) with lo below hi, ascending.
pub fn pairs_root(pairs: &[([u8; 20], [u8; 20])]) -> B32 {
    list_root(PAIRS_ROOT, &pairs.iter().map(|(lo, hi)| pair_leaf(lo, hi)).collect::<Vec<_>>())
}

/// A pair in the list's order: the lower address first.
pub fn pair(x: &[u8; 20], y: &[u8; 20]) -> ([u8; 20], [u8; 20]) {
    if x <= y {
        (*x, *y)
    } else {
        (*y, *x)
    }
}

/// A wallet that acted on the day (CHAIN-SPEC 5.3, 5.7): how many wallets
/// it registered toward, and the lowest 16 of those and of the wallets it
/// revoked from, ascending.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Actor {
    pub wallet: [u8; 20],
    pub registrations: u32,
    pub registered_to: Vec<[u8; 20]>,
    pub revoked_from: Vec<[u8; 20]>,
}

/// CE of a `list<address>`: its length as uint32, then each address.
pub fn address_list_ce(addrs: &[[u8; 20]]) -> Vec<u8> {
    let mut out = (addrs.len() as u32).to_be_bytes().to_vec();
    for a in addrs {
        out.extend_from_slice(a);
    }
    out
}

impl Actor {
    /// The actor from the full, possibly repeating, lists of what it
    /// registered toward and revoked from.
    pub fn new(wallet: [u8; 20], registered_to: &[[u8; 20]], revoked_from: &[[u8; 20]]) -> Actor {
        let lowest = |l: &[[u8; 20]]| {
            let mut v = l.to_vec();
            v.sort_unstable();
            v.dedup();
            v
        };
        let mut to = lowest(registered_to);
        let registrations = to.len() as u32;
        to.truncate(MAX_ACTOR_LIST);
        let mut from = lowest(revoked_from);
        from.truncate(MAX_ACTOR_LIST);
        Actor { wallet, registrations, registered_to: to, revoked_from: from }
    }

    /// `H("6529.TdhActor.v1", address word, registrations,
    /// keccak256(CE(registeredTo)), keccak256(CE(revokedFrom)))`.
    pub fn hash(&self) -> B32 {
        Abi::tagged(ACTOR_LEAF)
            .bytes32(&address_word(&self.wallet))
            .uint(self.registrations.into())
            .bytes32(&keccak256(&address_list_ce(&self.registered_to)))
            .bytes32(&keccak256(&address_list_ce(&self.revoked_from)))
            .hash()
    }
}

/// An actor list's root.
pub fn actors_root(actors: &[Actor]) -> B32 {
    list_root(ACTORS_ROOT, &actors.iter().map(Actor::hash).collect::<Vec<_>>())
}

/// What state commits for one applied day's lists: every read is checked
/// against the root and length of the list it reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DayLists {
    pub day: u32,
    pub wallet_root: B32,
    pub wallet_count: u32,
    pub changes_root: B32,
    pub changes_count: u32,
    pub pairs_root: B32,
    pub pairs_count: u32,
    pub actors_root: B32,
    pub actors_count: u32,
}

impl DayLists {
    /// The roots and counts `TdhDay[day]` holds.
    pub fn of(day: u32, d: &TdhDay) -> DayLists {
        DayLists {
            day,
            wallet_root: d.wallet_root,
            wallet_count: d.wallet_count,
            changes_root: d.changes_root,
            changes_count: d.changes_count,
            pairs_root: d.pairs_root,
            pairs_count: d.pairs_count,
            actors_root: d.actors_root,
            actors_count: d.actors_count,
        }
    }

    /// The `TdhDay` fields these roots fill; the rest are zero.
    pub fn tdh_day(&self) -> TdhDay {
        TdhDay {
            wallet_root: self.wallet_root,
            wallet_count: self.wallet_count,
            changes_root: self.changes_root,
            changes_count: self.changes_count,
            pairs_root: self.pairs_root,
            pairs_count: self.pairs_count,
            actors_root: self.actors_root,
            actors_count: self.actors_count,
            ..TdhDay::default()
        }
    }
}

/// One day's four lists, as a full node holds them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lists {
    /// Ascending by address.
    pub leaves: Vec<TdhLeaf>,
    /// Ascending.
    pub changes: Vec<[u8; 20]>,
    /// Each (lo, hi) with lo below hi, ascending.
    pub pairs: Vec<([u8; 20], [u8; 20])>,
    /// Ascending by wallet.
    pub actors: Vec<Actor>,
}

/// The committed lists execution reads. Each answer is for the lists whose
/// roots and lengths `day` names, or an error.
pub trait TdhInputs {
    /// `tdhLeaf(N, a)`.
    fn leaf(&self, day: &DayLists, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError>;
    /// `tdhCluster(N, cid)`, ascending by address.
    fn cluster(&self, day: &DayLists, cid: &B32) -> Result<Vec<TdhLeaf>, ExecError>;
    /// Entry `i` of day N's change list.
    fn change(&self, day: &DayLists, i: u32) -> Result<[u8; 20], ExecError>;
    /// Whether day N's pair list joins x and y, in either order.
    fn paired(&self, day: &DayLists, x: &[u8; 20], y: &[u8; 20]) -> Result<bool, ExecError>;
    /// w's entry of day N's actor list, if it acted.
    fn actor(&self, day: &DayLists, w: &[u8; 20]) -> Result<Option<Actor>, ExecError>;
    /// `tdhLeaf(N, a)` read under a wallet root a proposal keeps, after
    /// `TdhDay[N]` may be gone (CHAIN-SPEC 1.12).
    fn leaf_under(&self, day: u32, wallet_root: &B32, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError>;
}

/// The roots `TdhDay[day]` holds, if that day is in state.
pub fn day_lists<V: StateView + ?Sized>(view: &V, day: u32) -> Result<Option<DayLists>, ExecError> {
    let k = keys::tdh_day(day);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(DayLists::of(day, &typed::get::<TdhDay, _>(view, &k)?)))
}

/// The day execution reads now: `Meta.tdhCycleCurrent`'s, or `None` before
/// the first day is applied.
pub fn current_day<V: StateView + ?Sized>(view: &V) -> Result<Option<DayLists>, ExecError> {
    let n = typed::get::<Meta, _>(view, &keys::meta())?.tdh_cycle_current;
    if n == 0 {
        return Ok(None);
    }
    Ok(Some(day_lists(view, n)?.ok_or(ExecError::Invariant("Meta names a TDH day state doesn't hold"))?))
}

/// `tdhLeaf` at the current day: none before the first day.
pub fn leaf_now<V: StateView + ?Sized>(
    view: &V,
    inputs: &dyn TdhInputs,
    a: &[u8; 20],
) -> Result<Option<TdhLeaf>, ExecError> {
    match current_day(view)? {
        None => Ok(None),
        Some(d) => inputs.leaf(&d, a),
    }
}

/// 5.2's ceiling on a cluster execution reads whole: `maxWalletsPerIdentity`'s
/// ceiling in rule version 1 (3.2).
pub const CLUSTER_MAX: u8 = 16;

/// Whether `leaf`'s cluster is too large to read whole (5.2, draft B): a
/// leaf whose cluster has more than 16 wallets reads as a cluster of its
/// own, `{w}`, wherever execution reads it, and no other leaf of it is
/// read.
pub fn reads_alone(leaf: &TdhLeaf) -> bool {
    leaf.wallet_count > CLUSTER_MAX
}

/// `leaf` as execution reads it (5.2): unchanged, or, for a cluster above
/// 16 wallets, the cluster of its own wallet, `{w}`, whose cid is
/// `H("6529.TdhIdentity.v1", [w])` and whose identityTDH is the leaf's own
/// walletTDH.
pub fn as_read(leaf: TdhLeaf) -> TdhLeaf {
    if !reads_alone(&leaf) {
        return leaf;
    }
    TdhLeaf { cid: lone_cid(&leaf.wallet), identity_tdh: leaf.wallet_tdh, wallet_count: 1, ..leaf }
}

/// `H("6529.TdhIdentity.v1", [w])`, P28 §2.4's cid of a cluster of one
/// wallet: an `address[]` argument, encoded as `abi.encode` does.
pub fn lone_cid(w: &[u8; 20]) -> B32 {
    use chain_tx::hash::{address_word, keccak256_parts, tag, uint_word};
    keccak256_parts(&[&tag("6529.TdhIdentity.v1"), &uint_word(64), &uint_word(1), &address_word(w)])
}

/// The cluster of `leaf` on `day`: exactly its `walletCount` leaves, each
/// with its cid, ascending and holding `leaf` itself.
pub fn cluster_of(inputs: &dyn TdhInputs, day: &DayLists, leaf: &TdhLeaf) -> Result<Vec<TdhLeaf>, ExecError> {
    let c = inputs.cluster(day, &leaf.cid)?;
    let whole = c.len() == usize::from(leaf.wallet_count)
        && c.iter().all(|l| l.cid == leaf.cid)
        && c.windows(2).all(|w| w[0].wallet < w[1].wallet)
        && c.contains(leaf);
    if !whole {
        return Err(ExecError::Input("a cluster that is not its walletCount leaves"));
    }
    Ok(c)
}

/// The lists a full node holds, each day's checked against the roots state
/// commits before it answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldLists {
    days: BTreeMap<u32, Arc<Held>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Held {
    lists: Lists,
    roots: DayLists,
    /// The wallet list by cid, each cluster ascending by address, so a
    /// cluster read doesn't scan the whole list.
    clusters: BTreeMap<B32, Vec<TdhLeaf>>,
}

#[cfg(test)]
thread_local! {
    /// The days this thread's HeldLists hashed into roots, at
    /// `insert_lists`: what shows `retain` and `remove` hash nothing.
    static HASHED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Which of a day's lists a read is of.
#[derive(Clone, Copy)]
enum Which {
    Wallets,
    Changes,
    Pairs,
    Actors,
}

impl HeldLists {
    pub const fn new() -> HeldLists {
        HeldLists { days: BTreeMap::new() }
    }

    /// Holds day `day`'s four lists, each strictly ascending; returns
    /// their roots and counts.
    pub fn insert_lists(&mut self, day: u32, lists: Lists) -> Result<DayLists, ExecError> {
        #[cfg(test)]
        HASHED.with(|h| h.set(h.get() + 1));
        let ascending = lists.leaves.windows(2).all(|w| w[0].wallet < w[1].wallet)
            && lists.changes.windows(2).all(|w| w[0] < w[1])
            && lists.pairs.iter().all(|(lo, hi)| lo < hi)
            && lists.pairs.windows(2).all(|w| w[0] < w[1])
            && lists.actors.windows(2).all(|w| w[0].wallet < w[1].wallet);
        if !ascending {
            return Err(ExecError::Input("a list not strictly ascending"));
        }
        let count = |n: usize| u32::try_from(n).map_err(|_| ExecError::Input("a list past 2^32 entries"));
        let roots = DayLists {
            day,
            wallet_root: wallet_root(&lists.leaves),
            wallet_count: count(lists.leaves.len())?,
            changes_root: changes_root(&lists.changes),
            changes_count: count(lists.changes.len())?,
            pairs_root: pairs_root(&lists.pairs),
            pairs_count: count(lists.pairs.len())?,
            actors_root: actors_root(&lists.actors),
            actors_count: count(lists.actors.len())?,
        };
        let mut clusters: BTreeMap<B32, Vec<TdhLeaf>> = BTreeMap::new();
        for l in &lists.leaves {
            clusters.entry(l.cid).or_default().push(*l);
        }
        self.days.insert(day, Arc::new(Held { lists, roots, clusters }));
        Ok(roots)
    }

    /// Holds day `day`'s wallet list and change list, with no pairs and
    /// no actors; returns the first two roots.
    pub fn insert(&mut self, day: u32, leaves: Vec<TdhLeaf>, changes: Vec<[u8; 20]>) -> Result<(B32, B32), ExecError> {
        let d = self.insert_lists(day, Lists { leaves, changes, ..Lists::default() })?;
        Ok((d.wallet_root, d.changes_root))
    }

    /// The roots and counts of the lists held for `day`.
    pub fn roots(&self, day: u32) -> Option<DayLists> {
        self.days.get(&day).map(|h| h.roots)
    }

    /// Share only the requested immutable day with a long-lived reader.
    /// Replacing or retiring a day in either set leaves the other intact.
    pub fn one_day(&self, day: u32) -> Option<Self> {
        Some(Self { days: BTreeMap::from([(day, self.days.get(&day)?.clone())]) })
    }

    /// Keeps only the days `keep(day, walletRoot)` is true for, as a node
    /// drops the days `days_read` no longer names: a dropped day's lists
    /// go, and every other day's lists, roots and clusters stay as they
    /// are, nothing hashed or built again. The predicate covers every
    /// state the node can still run on, not the finalized one alone
    /// (`days_read`'s doc, "Which state").
    pub fn retain(&mut self, mut keep: impl FnMut(u32, &B32) -> bool) {
        self.days.retain(|day, h| keep(*day, &h.roots.wallet_root));
    }

    /// Drops day `day`'s lists, as `retain` does; false when none are held.
    pub fn remove(&mut self, day: u32) -> bool {
        self.days.remove(&day).is_some()
    }

    /// The wallet list held for `day`.
    pub fn leaves(&self, day: u32) -> Option<&[TdhLeaf]> {
        self.days.get(&day).map(|h| h.lists.leaves.as_slice())
    }

    /// The lists held for `d.day`, once the list a read is of has the root
    /// and count `d` names.
    fn held(&self, d: &DayLists, which: Which) -> Result<&Lists, ExecError> {
        let h = self.days.get(&d.day).ok_or(ExecError::Input("a TDH day this node doesn't hold"))?;
        let r = &h.roots;
        let same = match which {
            Which::Wallets => (r.wallet_root, r.wallet_count) == (d.wallet_root, d.wallet_count),
            Which::Changes => (r.changes_root, r.changes_count) == (d.changes_root, d.changes_count),
            Which::Pairs => (r.pairs_root, r.pairs_count) == (d.pairs_root, d.pairs_count),
            Which::Actors => (r.actors_root, r.actors_count) == (d.actors_root, d.actors_count),
        };
        if !same {
            return Err(ExecError::Input("lists held under other roots than state commits"));
        }
        Ok(&h.lists)
    }
}

impl TdhInputs for HeldLists {
    fn leaf(&self, day: &DayLists, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        let l = &self.held(day, Which::Wallets)?.leaves;
        Ok(l.binary_search_by(|x| x.wallet.cmp(a)).ok().map(|i| l[i]))
    }

    fn cluster(&self, day: &DayLists, cid: &B32) -> Result<Vec<TdhLeaf>, ExecError> {
        self.held(day, Which::Wallets)?;
        let h = self.days.get(&day.day).ok_or(ExecError::Input("no lists held for the day"))?;
        Ok(h.clusters.get(cid).cloned().unwrap_or_default())
    }

    fn change(&self, day: &DayLists, i: u32) -> Result<[u8; 20], ExecError> {
        self.held(day, Which::Changes)?
            .changes
            .get(i as usize)
            .copied()
            .ok_or(ExecError::Input("a change index past the list"))
    }

    fn paired(&self, day: &DayLists, x: &[u8; 20], y: &[u8; 20]) -> Result<bool, ExecError> {
        Ok(self.held(day, Which::Pairs)?.pairs.binary_search(&pair(x, y)).is_ok())
    }

    fn actor(&self, day: &DayLists, w: &[u8; 20]) -> Result<Option<Actor>, ExecError> {
        let a = &self.held(day, Which::Actors)?.actors;
        Ok(a.binary_search_by(|x| x.wallet.cmp(w)).ok().map(|i| a[i].clone()))
    }

    fn leaf_under(&self, day: u32, wallet_root: &B32, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        let h = self.days.get(&day).ok_or(ExecError::Input("a TDH day this node doesn't hold"))?;
        if h.roots.wallet_root != *wallet_root {
            return Err(ExecError::Input("lists held under another root than the proposal keeps"));
        }
        let l = &h.lists.leaves;
        Ok(l.binary_search_by(|x| x.wallet.cmp(a)).ok().map(|i| l[i]))
    }
}

/// Every day whose TDH lists the state can still read, as (day, the wallet
/// root it reads them under): a node keeps these days' lists, and may drop
/// a day's once its pair leaves the set. Execution reads a day's lists
/// only through `TdhInputs`, under one of three holders of its roots:
///
/// - `TdhDay[N]`, for each such record in state. The current day,
///   `Meta.tdhCycleCurrent` (`current_day`, tdh.rs:285; `leaf_now`,
///   tdh.rs:294), whose readers are an account's weight
///   (`consensus::weight::account_weight`, consensus/weight.rs:62, which
///   AUTH, the roster scan and an unbinding's `reweigh` call), the roster
///   fix's parties and day's min (`consensus::roster::leaf_place`,
///   consensus/roster.rs:459, for the fix by entries and by records), the
///   rating cap (`ratings::cap`, ratings/cap.rs:54, for RATING_SET and the
///   rating scan), IDENTITY_CREATE (handlers/identity.rs:82), PROPOSAL_CREATE
///   (handlers/proposal.rs:210, 217) and KEEP_DUE (bindings/held.rs:267).
///   A day the binding step has not reached keeps its record until its
///   pass starts and copies the roots (bindings/step.rs:105).
/// - `BindingScan`, while a binding pass runs (`scanDay` not 0): the pass
///   reads its day's lists under the roots it copied
///   (`bindings::step::pass_lists`, bindings/step.rs:86, 190, 228), after
///   `TdhDay[scanDay]` may be gone (bindings/step.rs:123).
/// - A live proposal's snapshot, (`snapshotDay`, `walletRoot`), while it is
///   OPEN: PROPOSAL_APPROVE reads each approver's leaf under it
///   (`TdhInputs::leaf_under`, handlers/proposal.rs:311), after
///   `TdhDay[snapshotDay]` may be gone (daily.rs:284, bindings/step.rs:123).
///   An executed, cancelled or ended proposal takes no approval and reads
///   nothing; one OPEN past its `expiresMs` takes none either, and counts
///   until its PROPOSAL_END runs. A NETWORK proposal (rule version 19)
///   reads no TDH list: its snapshot is a roster list's top
///   (`handlers::network::lists_named`), and it is left out.
///
/// - A wave's poll's snapshot, (`snapshotDay`, `walletRoot`), while it is
///   OPEN (P61 1.16; 5.1's `external` names open Poll records):
///   POLL_BALLOT_SET reads the ballot's wallet's leaf under it
///   (`TdhInputs::leaf_under`, handlers/polls.rs), after
///   `TdhDay[snapshotDay]` may be gone. One OPEN past its `closeTime` takes
///   no ballot, and counts until its close item runs. An imported poll is
///   CLOSED from its import.
///
/// A new reader of a day's lists belongs in this list, and its holder in
/// the set. Rule version 1 has no proposals ([L]): its set is the TdhDay
/// records' days and the binding pass's.
///
/// **Which state.** The set is one state's. A node that retains against
/// its finalized state's set alone drops two kinds of day it still needs:
/// a day applied after that state, on a head not yet finalized, and a day
/// whose lists it holds for a TDH_DAILY_APPLY that no block carries yet.
/// Every state the node can still run on descends from the finalized one,
/// and adds TdhDay records only for days above its `Meta.tdhCycleCurrent`;
/// a later state's other holders copy their roots from a TdhDay record
/// (the binding pass) or snapshot the current day (a proposal). So a node
/// keeps the days `days_read` names in its finalized state and every held
/// day above that state's `tdhCycleCurrent`. The union of `days_read` over
/// its heads covers the first kind but not the second, so a node that
/// retains by it also keeps the days it holds for an apply to come.
///
/// It reads full state (`StateScan`), scanning the TdhDay, Proposal and
/// Poll families by prefix. Assumption: no bound holds on the live proposals
/// across accounts (`maxOpenProposals` bounds one account's under one
/// policy hash), so the scan is linear in the Proposal records held, the
/// ENDED ones waiting for their PROPOSAL_PURGE among them.
pub fn days_read<V: StateScan + ?Sized>(view: &V) -> Result<BTreeSet<(u32, B32)>, ExecError> {
    let mut out = BTreeSet::new();
    for k in family_keys(view, keys::family::TDH_DAY)? {
        let day = k
            .get(2..)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_be_bytes)
            .ok_or(ExecError::Invariant("a TdhDay key that names no day"))?;
        out.insert((day, typed::get::<TdhDay, _>(view, &k)?.wallet_root));
    }
    let b = typed::get::<BindingScan, _>(view, &keys::binding_scan())?;
    if b.scan_day != 0 {
        out.insert((b.scan_day, b.wallet_root));
    }
    // A Proposal at either schemaVersion (rule version 15, proposed, writes
    // the catalogue's N3.9 records), each holding its snapshot while OPEN;
    // but a NETWORK proposal's (rule version 19), whose snapshot is a
    // roster list's top, which `handlers::network::lists_named` holds.
    for k in family_keys(view, keys::family::PROPOSAL)? {
        let Some(p) = crate::handlers::proposal_actions::read_key(view, &k)? else { continue };
        if p.status() == Proposal::OPEN && !crate::handlers::network::is_network(&p) {
            out.insert(p.snapshot());
        }
    }
    for k in family_keys(view, keys::family::POLL)? {
        let p = typed::get::<Poll, _>(view, &k)?;
        if p.status == poll_status::OPEN {
            out.insert((p.snapshot_day, p.wallet_root));
        }
    }
    Ok(out)
}

/// Every key of a family, ascending, a page at a time.
pub(crate) fn family_keys<V: StateScan + ?Sized>(view: &V, id: u16) -> Result<Vec<Vec<u8>>, ExecError> {
    const PAGE: usize = 4_096;
    let prefix = id.to_be_bytes();
    let mut out = Vec::new();
    loop {
        let page = view.range(&prefix, out.last().map(|k: &Vec<u8>| k.as_slice()), PAGE).map_err(AccessError::from)?;
        let n = page.len();
        out.extend(page.into_iter().map(|(k, _)| k));
        if n < PAGE {
            return Ok(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_leaf_above_16_wallets_reads_as_a_cluster_of_its_own() {
        // 5.2: {w}, cid H("6529.TdhIdentity.v1", [w]), its
        // identityTDH its own walletTDH; 16 wallets read as they are.
        let w = [0xa1; 20];
        let leaf = |n| TdhLeaf { wallet: w, cid: [0xc1; 32], identity_tdh: 900, wallet_tdh: 50, wallet_count: n };
        assert_eq!(as_read(leaf(16)), leaf(16));
        let alone = as_read(leaf(17));
        assert_eq!(alone, TdhLeaf { cid: lone_cid(&w), identity_tdh: 50, wallet_count: 1, ..leaf(17) });
        assert!(reads_alone(&leaf(17)) && !reads_alone(&leaf(16)));
    }
    use chain_state::State;
    use chain_tx::hash::{keccak256, unhex32};

    fn h(s: &str) -> B32 {
        unhex32(s).unwrap()
    }

    /// P28 §4.11's five wallets on day 20,737.
    fn p28_leaves() -> Vec<TdhLeaf> {
        let x = h("0xcdee55c0e111c2a4cc7cad2d3f9f65f752f4a6c36082f45e258638ba5dd0afcb");
        let leaf = |b: u8, cid: B32, id: u64, own: u64, n: u8| TdhLeaf {
            wallet: [b; 20],
            cid,
            identity_tdh: id,
            wallet_tdh: own,
            wallet_count: n,
        };
        vec![
            leaf(0x11, x, 1_500, 1_000, 2),
            leaf(0x22, h("0x8fc6d9e3416c326a713c42349054a4e77b0273481ed91688b4cc78ff9c55fdbe"), 250, 250, 1),
            leaf(0x33, x, 1_500, 400, 2),
            leaf(0x44, h("0x8fd288634907f377c5948d76373b1ce54dd86e532f6c75132f9bea1eb9af0788"), 0, 0, 1),
            leaf(0x55, h("0xd2efc0371dd92f5829ffe60ac44ad0bece2bf56b3eb1c5f660fa07949eaec6e1"), 77, 77, 1),
        ]
    }

    #[test]
    fn p28_4_11_leaves_and_roots() {
        let l = p28_leaves();
        assert_eq!(l[0].hash(), h("0x005264c8752c7274f89dd66a99cd739157773a98d3efcd2cb25fddb56f00f2b3"));
        assert_eq!(l[4].hash(), h("0xf81ac8ff2dcc842a7eb5dcce1d7666c5baed3041baba55a2822f23bdccb0c94f"));
        assert_eq!(wallet_root(&l), h("0x0e83847e3e2988382cfeea799feb510e088af122c8978ade3b19da2a287b9ac9"));
        assert_eq!(wallet_root(&l[..1]), h("0x8c1f0c3a6b7375da3fec06336de8e8c7b0be10596675696940e1ed25ee88d9df"));
        assert_eq!(wallet_root(&[]), h("0x050255c7eaea8b83a08b806d8e0bb60f8f05789acfa7a6f30d67be6721376899"));
    }

    #[test]
    fn changes_are_cid_or_count_moves_and_arrivals_and_departures() {
        let l = p28_leaves();
        let mut next = l.clone();
        next[1].identity_tdh = 999; // TDH alone: no change
        next[2].wallet_count = 3; // count: a change
        next[3].cid = [9; 32]; // cid: a change
        next.remove(4); // departed
        next.push(TdhLeaf { wallet: [0x66; 20], ..l[4] }); // arrived
        assert_eq!(changes(&l, &next, &[]), vec![[0x33; 20], [0x44; 20], [0x55; 20], [0x66; 20]]);
        assert!(changes(&l, &l, &[]).is_empty());
        // CHAIN-SPEC 5.3: an actor is a change even when its leaf stays;
        // one with no leaf on either day is not.
        assert_eq!(changes(&l, &l, &[[0x22; 20], [0x01; 20]]), vec![[0x22; 20]]);
        assert_eq!(
            changes(&l, &next, &[[0x33; 20], [0x11; 20]]),
            vec![[0x11; 20], [0x33; 20], [0x44; 20], [0x55; 20], [0x66; 20]]
        );
        // An actor with a leaf on day N - 1 only, or day N only.
        assert_eq!(
            changes(&l, &next, &[[0x55; 20], [0x66; 20], [0x77; 20]]),
            vec![[0x33; 20], [0x44; 20], [0x55; 20], [0x66; 20]]
        );
        assert_eq!(changes_root(&[]), list_root(CHANGES_ROOT, &[]));
        assert_eq!(change_leaf(&[1; 20]), Abi::tagged(CHANGE_LEAF).bytes32(&address_word(&[1; 20])).hash());
    }

    fn day(lists: &HeldLists, n: u32) -> DayLists {
        lists.roots(n).unwrap()
    }

    #[test]
    fn held_lists_answer_only_under_their_roots() {
        let mut lists = HeldLists::new();
        let l = p28_leaves();
        lists.insert(20_737, l.clone(), vec![[0x11; 20]]).unwrap();
        let d = day(&lists, 20_737);
        assert_eq!(lists.leaf(&d, &[0x33; 20]), Ok(Some(l[2])));
        assert_eq!(lists.leaf(&d, &[0x34; 20]), Ok(None));
        assert_eq!(lists.cluster(&d, &l[0].cid), Ok(vec![l[0], l[2]]));
        assert_eq!(cluster_of(&lists, &d, &l[2]), Ok(vec![l[0], l[2]]));
        assert_eq!(lists.change(&d, 0), Ok([0x11; 20]));
        assert!(matches!(lists.change(&d, 1), Err(ExecError::Input(_))));
        // Another root, another length, another day: refused.
        for bad in [
            DayLists { wallet_root: keccak256(b"other"), ..d },
            DayLists { wallet_count: 4, ..d },
            DayLists { day: 20_738, ..d },
        ] {
            assert!(matches!(lists.leaf(&bad, &[0x11; 20]), Err(ExecError::Input(_))), "{bad:?}");
        }
        // A read checks the list it reads: the change list's count is not
        // the wallet list's.
        assert!(matches!(lists.change(&DayLists { changes_count: 0, ..d }, 0), Err(ExecError::Input(_))));
        assert_eq!(lists.leaf(&DayLists { changes_count: 0, ..d }, &[0x33; 20]), Ok(Some(l[2])));
        // A leaf whose walletCount the cluster doesn't match.
        let wrong = TdhLeaf { wallet_count: 3, ..l[0] };
        assert!(matches!(cluster_of(&lists, &d, &wrong), Err(ExecError::Input(_))));
        // Lists out of order are not held.
        let mut rev = l.clone();
        rev.reverse();
        assert!(lists.insert(1, rev, vec![]).is_err());
        assert!(lists.insert(1, vec![], vec![[2; 20], [1; 20]]).is_err());
    }

    #[test]
    fn the_current_day_is_metas() {
        let mut s = State::new();
        assert_eq!(current_day(&s), Ok(None), "no day applied");
        let lists = HeldLists::new();
        assert_eq!(leaf_now(&s, &lists, &[1; 20]), Ok(None), "no leaf before the first day");
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 5 }).unwrap();
        assert!(matches!(current_day(&s), Err(ExecError::Invariant(_))), "Meta names a missing day");
        let d = TdhDay {
            wallet_root: [1; 32],
            wallet_count: 2,
            changes_root: [3; 32],
            changes_count: 4,
            pairs_root: [5; 32],
            pairs_count: 6,
            actors_root: [7; 32],
            actors_count: 8,
            ..TdhDay::default()
        };
        typed::put(&mut s, &keys::tdh_day(5), &d).unwrap();
        assert_eq!(
            current_day(&s),
            Ok(Some(DayLists {
                day: 5,
                wallet_root: [1; 32],
                wallet_count: 2,
                changes_root: [3; 32],
                changes_count: 4,
                pairs_root: [5; 32],
                pairs_count: 6,
                actors_root: [7; 32],
                actors_count: 8,
            }))
        );
    }

    #[test]
    fn the_days_read_are_the_tdh_days_the_binding_pass_and_the_open_proposals() {
        // days_read's three holders, each alone, and each letting go: a
        // TdhDay record (the current day's readers, and a day whose pass
        // is yet to start), the binding pass's copy, and an OPEN
        // proposal's snapshot, which holds its day after TdhDay goes and
        // until PROPOSAL_END. A day with no holder leaves.
        use crate::handlers::proposal::{self, PROPOSAL_END, PROPOSAL_PURGE};
        use crate::typed::{ApprovalAt, ProposalCount};
        use chain_state::queue::Item;
        let root = |d: u32| keccak256(&d.to_be_bytes());
        let set = |pairs: &[u32]| -> Result<BTreeSet<(u32, B32)>, ExecError> {
            Ok(pairs.iter().map(|&d| (d, root(d))).collect())
        };
        let mut s = State::new();
        assert_eq!(days_read(&s), set(&[]), "nothing applied");
        for d in [6u32, 8, 9] {
            typed::put(
                &mut s,
                &keys::tdh_day(d),
                &TdhDay { wallet_root: root(d), wallet_count: 1, ..TdhDay::default() },
            )
            .unwrap();
        }
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        assert_eq!(days_read(&s), set(&[6, 8, 9]));
        records::remove(&mut s, &keys::tdh_day(8)).unwrap();
        assert_eq!(days_read(&s), set(&[6, 9]), "a day with no holder leaves");
        // Every reader of the current day reads it through current_day.
        let now = current_day(&s).unwrap().unwrap();
        assert!(days_read(&s).unwrap().contains(&(now.day, now.wallet_root)));
        // The binding pass of day 7, whose TdhDay is gone: held by the
        // pass's copy until the pass ends.
        let pass = BindingScan {
            scan_day: 7,
            phase: 1,
            finished_day: 6,
            wallet_root: root(7),
            wallet_count: 1,
            ..BindingScan::default()
        };
        typed::put(&mut s, &keys::binding_scan(), &pass).unwrap();
        assert_eq!(days_read(&s), set(&[6, 7, 9]));
        typed::put(&mut s, &keys::binding_scan(), &BindingScan { finished_day: 7, ..BindingScan::default() }).unwrap();
        assert_eq!(days_read(&s), set(&[6, 9]), "the pass ended");
        // Proposals of one account under one policy hash, member-made:
        // OPEN with two approvers on day 6's snapshot, OPEN with none on
        // day 5's, and a cancelled and an executed one, which take no
        // approval, on days 4 and 3.
        let (account, ph) = ([0xA1; 32], [0xB2; 32]);
        typed::put(&mut s, &keys::proposal_count(&account, &ph, &[0; 32]), &ProposalCount { open: 2 }).unwrap();
        let ids: [B32; 4] = [[1; 32], [2; 32], [3; 32], [4; 32]];
        for (id, day, status, approvals) in [
            (ids[0], 6, Proposal::OPEN, 2),
            (ids[1], 5, Proposal::OPEN, 0),
            (ids[2], 4, Proposal::CANCELLED, 0),
            (ids[3], 3, Proposal::EXECUTED, 0),
        ] {
            let p = Proposal {
                account,
                policy_hash: ph,
                snapshot_day: day,
                wallet_root: root(day),
                status,
                approvals,
                expires_ms: 1_000,
                ..Proposal::default()
            };
            typed::put(&mut s, &keys::proposal(&id), &p).unwrap();
        }
        for i in 0..2 {
            let at = ApprovalAt { principal_id: [0x10 + i as u8; 32], cluster: [0x20 + i as u8; 32] };
            typed::put(&mut s, &keys::approval_at(&ids[0], i), &at).unwrap();
        }
        assert_eq!(days_read(&s), set(&[5, 6, 9]));
        // TdhDay[6] goes: the OPEN proposal still holds day 6.
        records::remove(&mut s, &keys::tdh_day(6)).unwrap();
        assert_eq!(days_read(&s), set(&[5, 6, 9]), "a live proposal holds its snapshot's day");
        // PROPOSAL_END: the first is ENDED, kept for its purge, and lets
        // day 6 go; the second, with no approver, is deleted.
        let item = |kind: u16, id: B32, data: Vec<u8>| Item { kind, due_time: 1_000, object_ref: id, data };
        proposal::end(&mut s, &item(PROPOSAL_END, ids[0], vec![]), 1_000).unwrap();
        let ended = typed::get::<Proposal, _>(&s, &keys::proposal(&ids[0])).unwrap();
        assert_eq!((ended.status, ended.approvals), (Proposal::ENDED, 2), "ended, its purge to come");
        assert_eq!(days_read(&s), set(&[5, 9]), "an ended proposal reads nothing");
        proposal::end(&mut s, &item(PROPOSAL_END, ids[1], vec![]), 1_000).unwrap();
        assert!(!records::exists(&s, &keys::proposal(&ids[1])).unwrap());
        assert_eq!(days_read(&s), set(&[9]));
        proposal::purge(&mut s, &item(PROPOSAL_PURGE, ids[0], vec![2]), 1_000).unwrap();
        assert!(!records::exists(&s, &keys::proposal(&ids[0])).unwrap(), "purged");
        assert_eq!(days_read(&s), set(&[9]));
    }

    /// `days_read` reads every page of both families (`family_keys`, 4,096
    /// keys a page): 4,097 TdhDay records, one past a page, and 5,000 OPEN
    /// proposals, each on a snapshot day no TdhDay names, so a scan that
    /// stops after a page loses the days past it. Mutant: `family_keys`
    /// returning after its first page.
    #[test]
    fn days_read_reads_every_page() {
        let root = |d: u32| keccak256(&d.to_be_bytes());
        let mut s = State::new();
        for d in 1..=4_097u32 {
            let t = TdhDay { wallet_root: root(d), wallet_count: 1, ..TdhDay::default() };
            typed::put(&mut s, &keys::tdh_day(d), &t).unwrap();
        }
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 4_097 }).unwrap();
        let snapshot = |i: u32| 100_000 + i;
        for i in 0..5_000u32 {
            let mut id = [0u8; 32];
            id[28..].copy_from_slice(&i.to_be_bytes());
            let p = Proposal {
                account: [0xA1; 32],
                snapshot_day: snapshot(i),
                wallet_root: root(snapshot(i)),
                status: Proposal::OPEN,
                expires_ms: 1_000,
                ..Proposal::default()
            };
            typed::put(&mut s, &keys::proposal(&id), &p).unwrap();
        }
        let got = days_read(&s).unwrap();
        assert_eq!(got.len(), 4_097 + 5_000);
        assert!(got.contains(&(4_097, root(4_097))), "the TdhDay past the first page");
        for i in [4_095, 4_096, 4_999] {
            assert!(got.contains(&(snapshot(i), root(snapshot(i)))), "proposal {i}, by key order");
        }
    }

    #[test]
    fn retain_drops_a_days_lists_and_leaves_the_others_as_they_were() {
        // A node's finalization (`days_read`): retain keeps the days it
        // names, each with the lists, roots and clusters a HeldLists built
        // from those days alone has, and hashes nothing again; a kept day
        // answers `leaf_under`, a dropped one doesn't. `remove` drops one
        // day the same way.
        let leaves = |d: u32| -> Vec<TdhLeaf> {
            (0..3u8)
                .map(|i| TdhLeaf {
                    wallet: [0x10 * (i + 1); 20],
                    cid: [d as u8 + i; 32],
                    identity_tdh: u64::from(d) * 10 + u64::from(i),
                    wallet_tdh: u64::from(i),
                    wallet_count: 1,
                })
                .collect()
        };
        let lists = |d: u32| Lists { leaves: leaves(d), changes: vec![[d as u8; 20]], ..Lists::default() };
        let held_of = |days: &[u32]| {
            let mut h = HeldLists::new();
            for &d in days {
                h.insert_lists(d, lists(d)).unwrap();
            }
            h
        };
        let mut held = held_of(&[7, 8, 9]);
        let snapshot = held.one_day(8).unwrap();
        assert!(Arc::ptr_eq(&snapshot.days[&8], &held.days[&8]));
        assert_eq!(snapshot.days.len(), 1);
        assert!(held.one_day(6).is_none());
        let root = |d: u32| held_of(&[d]).roots(d).unwrap().wallet_root;
        // What days_read names: days 7 and 9, under their roots.
        let named: BTreeSet<(u32, B32)> = [(7, root(7)), (9, root(9))].into_iter().collect();
        let hashed = HASHED.with(|h| h.get());
        held.retain(|d, r| named.contains(&(d, *r)));
        assert_eq!(HASHED.with(|h| h.get()), hashed, "retain hashes nothing");
        assert_eq!(held, held_of(&[7, 9]), "the kept days as a HeldLists of them alone");
        let a = [0x10; 20];
        assert_eq!(held.leaf_under(7, &root(7), &a), Ok(Some(leaves(7)[0])));
        assert_eq!(held.leaf_under(9, &root(9), &a), Ok(Some(leaves(9)[0])));
        assert!(matches!(held.leaf_under(8, &root(8), &a), Err(ExecError::Input(_))), "day 8 dropped");
        assert_eq!(snapshot.leaf_under(8, &root(8), &a), Ok(Some(leaves(8)[0])));
        let hashed = HASHED.with(|h| h.get());
        assert!(held.remove(9) && !held.remove(9) && !held.remove(8));
        held.retain(|_, _| true);
        assert_eq!(HASHED.with(|h| h.get()), hashed, "remove hashes nothing, nor a retain that keeps all");
        assert_eq!(held.roots(9), None);
        assert!(matches!(held.leaf_under(9, &root(9), &a), Err(ExecError::Input(_))), "day 9 removed");
        assert_eq!(held, held_of(&[7]));
    }
}
