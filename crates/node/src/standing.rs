//! When this node's keys count, worked out in one place: the first cycle
//! each grant of this node's accounts counts in, kept in the settings book
//! once known, and each key's standing with its authorization. The API's
//! grant views and keys, the answer to a grant's submission, and the
//! driver's reasons all read these, so the page, the CLI and the record
//! name one day.
//!
//! P53 §5.3 counts a grant in cycle N when its reference block is at or
//! below B_N, N's cutoff block. A grant drafted during day D refers to a
//! block finalized that day, after `t_D`, so it counts from D + 1; one
//! drafted just before midnight counts from D itself.

use crate::books::GrantDay;
use crate::core::{day_of, Core};
use node_api::hex::h32;
use node_api::status::{
    STANDING_AUTHORIZED, STANDING_ENDED, STANDING_LATER, STANDING_NONE, STANDING_NOT_COUNTED, STANDING_REMOVED,
};
use node_api::types::{Address, IdentityWeights, Reason};
use node_api::B32;
use protocol::messages::NotSignedReason;
use std::collections::{BTreeMap, BTreeSet};

/// The first cycle a grant with reference block `ref_block` counts in,
/// from the cutoff blocks this node knows (`cutoffs`: cycle to B_N).
/// `Some((day, true))` when they settle it; `Some((day, false))` when
/// `day` is only the latest it can be (the cycle before it is not known
/// here); `None` when nothing known settles it yet.
pub fn first_cycle(cutoffs: &BTreeMap<u32, u64>, today: u32, ref_block: u64) -> Option<(u32, bool)> {
    if let Some((&d, _)) = cutoffs.iter().find(|(_, b)| **b >= ref_block) {
        let settled = d.checked_sub(1).is_some_and(|p| cutoffs.contains_key(&p));
        return Some((d, settled));
    }
    // Every known cutoff block is below it. When today's is, the grant
    // counts from tomorrow: tomorrow's cutoff block comes after every block
    // final now, and a held grant's reference block is one of those.
    match cutoffs.keys().next_back() {
        Some(&last) if last >= today => Some((today + 1, true)),
        _ => None,
    }
}

/// The cutoff blocks of the cycles in memory.
pub fn cutoffs(core: &Core) -> BTreeMap<u32, u64> {
    core.cycles.iter().filter_map(|(d, c)| c.b_n.map(|b| (*d, b))).collect()
}

/// The next value of a grant's [`GrantDay`]: settled once the cutoffs
/// settle it; until then the earliest bound seen, never before the day
/// after the last cutoff known to be below its reference block, and, with
/// nothing known, the day after the one it was first seen on. It never
/// moves later, so a node that cannot compute does not push it a day on
/// every day.
fn next_day(old: Option<GrantDay>, cutoffs: &BTreeMap<u32, u64>, today: u32, ref_block: u64) -> GrantDay {
    if let Some(o) = old.filter(|o| o.certain) {
        return o;
    }
    let floor = cutoffs.iter().filter(|(_, b)| **b < ref_block).map(|(d, _)| d + 1).max();
    match first_cycle(cutoffs, today, ref_block) {
        Some((day, true)) => GrantDay { day, certain: true },
        Some((day, false)) => {
            let day = old.map_or(day, |o| o.day.min(day));
            GrantDay { day: floor.map_or(day, |f| day.max(f)), certain: false }
        }
        None => {
            let day = old.map_or(today + 1, |o| o.day);
            GrantDay { day: floor.map_or(day, |f| day.max(f)), certain: false }
        }
    }
}

/// Works out the first cycle of every grant of this node's accounts that
/// is not settled yet, and keeps it in the settings book. Every tick (a
/// handful of grants), and before a grant's submission is answered.
pub fn refresh(core: &mut Core, today: u32) {
    let accounts = crate::core::own_accounts(&core.grants.book, &core.key_ids);
    if accounts.is_empty() {
        return;
    }
    let cutoffs = cutoffs(core);
    let grants: Vec<(B32, u64)> = core
        .grants
        .held
        .iter()
        .filter(|(_, g)| accounts.contains(&g.grant.account))
        .map(|(h, g)| (*h, g.grant.ref_block_number))
        .collect();
    let mut changed = false;
    for (hash, ref_block) in grants {
        let id = h32(&hash);
        let old = core.settings.grant_days.get(&id).copied();
        let new = next_day(old, &cutoffs, today, ref_block);
        if old != Some(new) {
            core.settings.grant_days.insert(id, new);
            changed = true;
        }
    }
    if changed {
        core.dirty.settings = true;
        core.changed = true;
    }
}

/// The first cycle the held grant `hash` counts in: the kept day, else
/// what the cutoffs known now say; never before the network's first
/// signing cycle when the node knows it (a devnet's genesis).
pub fn grant_day(core: &Core, hash: &B32) -> Option<u32> {
    let day = match core.settings.grant_days.get(&h32(hash)) {
        Some(d) => d.day,
        None => {
            let g = core.grants.held.get(hash)?;
            next_day(None, &cutoffs(core), day_of(core.now), g.grant.ref_block_number).day
        }
    };
    Some(core.network_first_day.map_or(day, |f| day.max(f)))
}

/// Whether [`grant_day`] is settled: the cutoff blocks this node knows fix
/// it (`GrantDay::certain`), or it is the network's first signing cycle,
/// which it can't come before. The page says "or earlier" only until then.
/// `None` for a grant this node doesn't hold.
pub fn grant_day_settled(core: &Core, hash: &B32) -> Option<bool> {
    let d = match core.settings.grant_days.get(&h32(hash)) {
        Some(d) => *d,
        None => {
            let g = core.grants.held.get(hash)?;
            next_day(None, &cutoffs(core), day_of(core.now), g.grant.ref_block_number)
        }
    };
    Some(d.certain || core.network_first_day.is_some_and(|f| d.day <= f))
}

/// The authorization behind a key's standing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Authz {
    /// The grant.
    pub hash: B32,
    /// The wallet that signed it.
    pub wallet: Address,
    /// Its `authVersion`.
    pub auth_version: u64,
    /// The first cycle it counts in.
    pub first_day: u32,
}

/// A key and its wallets' grants on one cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    /// The wallet's grant in force on the cycle lists the key.
    Yes(Authz),
    /// A grant that lists it counts from a later cycle.
    Later(Authz),
    /// The wallet's newest grant no longer lists it.
    Removed(Authz),
    /// No held grant lists it.
    No,
}

impl Auth {
    fn rank(&self) -> u8 {
        match self {
            Auth::Yes(_) => 3,
            Auth::Later(_) => 2,
            Auth::Removed(_) => 1,
            Auth::No => 0,
        }
    }
}

/// Where `key` stands on cycle `day` by the grants this node holds: per
/// wallet that ever listed it, the wallet's grant in force on the cycle
/// (its greatest `authVersion` counting by then) and its newest one. The
/// account-level resolution (which wallet's grant wins, whether the
/// account holds TDH) is the roster's; this is the key's side of it.
pub fn authorized_on(core: &Core, key: &B32, day: u32) -> Auth {
    let wallets: BTreeSet<Address> = core.grants.book.grants_listing(key).map(|g| g.wallet()).collect();
    let mut best = Auth::No;
    for w in wallets {
        let mut gs: Vec<(Authz, bool)> = core
            .grants
            .held
            .iter()
            .filter(|(_, g)| g.grant.account == w)
            .map(|(h, g)| {
                let a = Authz {
                    hash: *h,
                    wallet: w,
                    auth_version: g.grant.auth_version,
                    first_day: grant_day(core, h).unwrap_or(u32::MAX),
                };
                (a, g.grant.keys.iter().any(|k| k.pubkey.key_id() == *key))
            })
            .collect();
        gs.sort_by_key(|(a, _)| (a.auth_version, a.hash));
        let Some(&(newest, newest_lists)) = gs.last() else { continue };
        let current = gs.iter().filter(|(a, _)| a.first_day <= day).max_by_key(|(a, _)| (a.auth_version, a.hash));
        let here = match current {
            Some(&(a, true)) => Auth::Yes(a),
            _ if newest_lists => Auth::Later(newest),
            _ => Auth::Removed(newest),
        };
        if here.rank() > best.rank() {
            best = here;
        }
    }
    best
}

/// The first cycle of an authorization this node holds that lists `key`
/// and counts after cycle `day`: its wallet's newest grant, from a wallet
/// that holds TDH (or any wallet before this node has the weights). `None`
/// when there is none. A `NOT_GRANTED` note about `day` no longer needs
/// the holder once every key it was about has one.
pub fn authorized_after(core: &Core, key: &B32, day: u32) -> Option<u32> {
    core.grants
        .held
        .iter()
        .filter(|(_, g)| g.grant.keys.iter().any(|k| k.pubkey.key_id() == *key))
        .filter(|(_, g)| {
            !core
                .grants
                .held
                .values()
                .any(|o| o.grant.account == g.grant.account && o.grant.auth_version > g.grant.auth_version)
        })
        .filter(|(_, g)| core.latest_weights.is_none() || core.has_positive_tdh(&g.grant.account))
        .filter_map(|(h, _)| grant_day(core, h))
        .filter(|first| *first > day)
        .min()
}

/// Why `key` has no vote in cycle `day`, whose window closed at `closes`
/// before it signed:
/// - `BEFORE_START`: the window closed before this data directory first
///   ran (in an older data directory, a cycle at or before its first one);
/// - `BEFORE_HISTORY`: it closed before this node held its history;
/// - `BEFORE_GRANT`: the key's grant counts from a later cycle;
/// - `NOT_GRANTED`: no grant lists it for the cycle;
/// - `BEHIND`: this process ran when the window closed, still catching up;
/// - `WINDOW_CLOSED`: it was off or asleep.
pub fn missed_reason(core: &Core, key: &B32, day: u32, closes: u64) -> Reason {
    if before_start(core, day, closes) {
        return Reason::BeforeStart;
    }
    if core.settings.history_from_unix.is_some_and(|t| closes <= t) {
        return Reason::BeforeHistory;
    }
    match authorized_on(core, key, day) {
        Auth::Later(_) => Reason::BeforeGrant,
        Auth::No | Auth::Removed(_) => Reason::P53(NotSignedReason::NotGranted),
        Auth::Yes(_) if core.process_started < closes => Reason::Behind,
        Auth::Yes(_) => Reason::WindowClosed,
    }
}

/// Whether cycle `day`'s window, closing at `closes`, closed before this
/// data directory first ran (in an older data directory, without the time
/// of its first run: a cycle at or before its first one).
pub fn before_start(core: &Core, day: u32, closes: u64) -> bool {
    match core.settings.started_unix {
        Some(t) => closes < t,
        None => core.settings.first_day.is_some_and(|f| day <= f),
    }
}

/// Whether `wallet` is in an account that holds TDH in `w`.
pub fn holds_tdh(w: &IdentityWeights, wallet: &Address) -> bool {
    w.identity_wallets
        .iter()
        .find(|(_, ws)| ws.contains(wallet))
        .and_then(|(cid, _)| w.identity_tdh.get(cid))
        .is_some_and(|t| *t > 0)
}

/// The first cycle a grant from `wallet` counts in, when the list of
/// signers of `today` left it out only because the wallet joined its
/// account, or its account got TDH, after the cutoff that list is weighed
/// from: no TDH for the wallet in `roster` (the weights of `today`'s list,
/// this node's TDH of the day before), TDH in `newest` (the newest weights
/// this node holds). The next list weighed with `newest` counts it. `None`
/// otherwise: the wallet holds no TDH on the newest day this node has
/// (then another wallet must sign), or it held TDH for `today`'s list too
/// and was left out for another reason.
///
/// Three testers on rc.8 were told to sign again: a wallet that joined its
/// consolidation on 5 Nov, after 20762's cutoff, so 20763's list (weighed
/// with 20762's TDH) left it out, while the account page said "TDH 202,066
/// as of Fri 6 Nov" from 20763's. Signing again changed nothing.
pub fn joined_after_cutoff(
    roster: &IdentityWeights,
    newest: &IdentityWeights,
    wallet: &Address,
    today: u32,
) -> Option<u32> {
    if newest.cycle_day <= roster.cycle_day || holds_tdh(roster, wallet) || !holds_tdh(newest, wallet) {
        return None;
    }
    Some(newest.cycle_day.saturating_add(1).max(today.saturating_add(1)))
}

/// [`joined_after_cutoff`] for `key`'s authorization `a`, in force on
/// `day` and left off `day`'s list: the authorization in force on the day
/// it counts from, with that day as its first, or `None`.
pub fn counts_later(core: &Core, day: u32, key: &B32, a: &Authz) -> Option<Authz> {
    let roster = core.cycles.get(&day)?.weights.clone()?;
    let newest = core.newest_weights()?;
    let from = joined_after_cutoff(&roster, &newest, &a.wallet, day)?;
    match authorized_on(core, key, from) {
        Auth::Yes(b) => Some(Authz { first_day: b.first_day.max(from), ..b }),
        _ => None,
    }
}

/// The most wallets an account (a consolidation) holds on a day TDH groups
/// wallets by NFTDelegation's events (tdh-v1.4): TDH v1.4's
/// `consolidation_max_wallets` (tdh-core's registry, D136).
pub const ACCOUNT_MAX_WALLETS: usize = 4;

/// The days TDH groups wallets by the 6529 chain's identities (P26 6.0,
/// tdh-v1.5, no consolidation_max_wallets bound): from the identity
/// switch's first such day on, an account is an identity, which holds up
/// to the chain's maxWalletsPerIdentity (0x0613) in the rule set in force.
/// `validator run` gives it from the chain's schedule
/// ([`crate::Node::set_identity_days`], from `ChainRun::identity_days`).
#[derive(Clone)]
pub struct IdentityDays {
    /// The first TDH day grouped by the chain's identities, asked each
    /// time: a node that starts without the identities file sees it move
    /// from day C to C + 1 once the chain's switch is kept
    /// (`chain_node::membership::Days::v15_from`). `None`: no switch.
    pub from: std::sync::Arc<dyn Fn() -> Option<u32> + Send + Sync>,
    /// maxWalletsPerIdentity in force at a day's start; `None` where the
    /// schedule doesn't say ([`identity_max_wallets_default`] then).
    pub max_wallets: std::sync::Arc<dyn Fn(u32) -> Option<usize> + Send + Sync>,
}

impl std::fmt::Debug for IdentityDays {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityDays").field("from", &(self.from)()).finish_non_exhaustive()
    }
}

/// How a TDH day groups wallets into accounts, and the most one holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Grouping {
    /// By the 6529 chain's identities (tdh-v1.5); else by 6529.io's
    /// consolidations (tdh-v1.4).
    pub by_identity: bool,
    /// The most wallets an account holds that day.
    pub max_wallets: usize,
}

/// TDH day `day`'s grouping: by the chain's identities from `ids.from` on,
/// each holding its day's maxWalletsPerIdentity; before, or with no
/// identity switch on this node, by consolidations of
/// [`ACCOUNT_MAX_WALLETS`].
pub fn grouping(ids: Option<&IdentityDays>, day: u32) -> Grouping {
    match ids {
        Some(d) if (d.from)().is_some_and(|from| day >= from) => Grouping {
            by_identity: true,
            max_wallets: (d.max_wallets)(day).unwrap_or_else(identity_max_wallets_default),
        },
        _ => Grouping { by_identity: false, max_wallets: ACCOUNT_MAX_WALLETS },
    }
}

/// maxWalletsPerIdentity as rule version 6's entry sets it in chain-tx
/// (`membership::ENTRY`, 0x0613), for a day whose schedule this node can't
/// read: the chain's own figure, never one written here.
pub fn identity_max_wallets_default() -> usize {
    chain_tx::membership::ENTRY
        .iter()
        .find(|(k, _)| *k == chain_tx::params::MAX_WALLETS_PER_IDENTITY)
        .and_then(|(_, v)| usize::try_from(*v).ok())
        .unwrap_or(usize::MAX)
}

/// Why an authorization in force on a day isn't on that day's list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotCounted {
    /// Its wallet joined its account after the cutoff the day's list is
    /// weighed from ([`counts_later`]): it counts from `from`.
    JoinedAfterCutoff {
        /// The first day it counts.
        from: u32,
        /// The day whose TDH the day's list is weighed with.
        cutoff: Option<u32>,
    },
    /// Its wallet holds no TDH on the newest day this node has.
    NotInAccount {
        /// The day whose TDH the day's list is weighed with.
        cutoff: Option<u32>,
        /// How the newest day groups wallets.
        grouping: Grouping,
    },
    /// As [`NotCounted::NotInAccount`], and the account this node's other
    /// authorizations sign for has the most wallets the newest day's
    /// grouping allows already.
    AccountFull {
        /// The day whose TDH the day's list is weighed with.
        cutoff: Option<u32>,
        /// The wallets it has.
        wallets: usize,
        /// How the newest day groups wallets, and the most it allows.
        grouping: Grouping,
    },
    /// Its wallet's account held TDH for the day's list: a newer
    /// authorization of the account doesn't list the key, or another
    /// account lists it too.
    Replaced,
}

/// The number of wallets of the account `wallet` is in, by `w`.
fn account_size(w: &IdentityWeights, wallet: &Address) -> Option<usize> {
    w.identity_wallets.values().find(|ws| ws.contains(wallet)).map(Vec::len)
}

/// Why `key`, whose authorization `a` is in force on `day`, isn't on
/// `day`'s list ([`NotCounted`]). Whether the wallet holds TDH, and how
/// many wallets an account has, are read on the newest TDH day this node
/// has, so its grouping ([`grouping`], `ids`) gives the limit and words.
pub fn not_counted(core: &Core, day: u32, key: &B32, a: &Authz, ids: Option<&IdentityDays>) -> NotCounted {
    let cutoff = core.cycles.get(&day).and_then(|c| c.weights.as_ref()).map(|w| w.cycle_day);
    if let Some(b) = counts_later(core, day, key, a) {
        return NotCounted::JoinedAfterCutoff { from: b.first_day, cutoff };
    }
    let Some(newest) = core.newest_weights() else { return NotCounted::Replaced };
    if holds_tdh(&newest, &a.wallet) {
        return NotCounted::Replaced;
    }
    // The account the other authorizations of this node's keys sign for.
    let others: BTreeSet<Address> = core
        .key_ids
        .iter()
        .flat_map(|k| core.grants.book.grants_listing(k).map(|g| g.wallet()).collect::<Vec<_>>())
        .filter(|w| *w != a.wallet)
        .collect();
    let largest = others.iter().filter_map(|w| account_size(&newest, w)).max();
    not_in_account(largest, cutoff, grouping(ids, newest.cycle_day))
}

/// A wallet with no TDH, whose node's other authorizations sign for an
/// account of `largest` wallets: [`NotCounted::AccountFull`] once that is
/// the most the day's `grouping` allows, else [`NotCounted::NotInAccount`].
fn not_in_account(largest: Option<usize>, cutoff: Option<u32>, grouping: Grouping) -> NotCounted {
    match largest {
        Some(n) if n >= grouping.max_wallets => NotCounted::AccountFull { cutoff, wallets: n, grouping },
        _ => NotCounted::NotInAccount { cutoff, grouping },
    }
}

/// [`node_api::status::KeyView::authorization_note`] of `key` today: why
/// its authorization in force isn't on today's list, once that list is
/// known; `None` when it is on it or no authorization in force lists it.
pub fn authorization_note(
    core: &Core,
    today: u32,
    key: &B32,
    ids: Option<&IdentityDays>,
) -> Option<node_api::status::AuthorizationNote> {
    use node_api::status::{
        AuthorizationNote, NOTE_ACCOUNT_FULL, NOTE_JOINED_AFTER_CUTOFF, NOTE_NOT_IN_ACCOUNT, NOTE_REPLACED,
    };
    let resolved = core.cycles.get(&today)?.resolved.as_ref()?;
    if resolved.key(key).is_some() {
        return None;
    }
    let Auth::Yes(a) = authorized_on(core, key, today) else { return None };
    // Every note says how the newest TDH day groups wallets, so its words
    // say "identity" or "account" as that day does.
    let by_identity = core.newest_weights().is_some_and(|w| grouping(ids, w.cycle_day).by_identity);
    let note = |why: &str| AuthorizationNote {
        why: why.into(),
        wallet: a.wallet.to_string(),
        counts_from_day: None,
        cutoff_day: None,
        account_wallets: None,
        by_identity,
        max_wallets: None,
    };
    Some(match not_counted(core, today, key, &a, ids) {
        NotCounted::JoinedAfterCutoff { from, cutoff } => {
            AuthorizationNote { counts_from_day: Some(from), cutoff_day: cutoff, ..note(NOTE_JOINED_AFTER_CUTOFF) }
        }
        NotCounted::NotInAccount { cutoff, grouping } => AuthorizationNote {
            cutoff_day: cutoff,
            by_identity: grouping.by_identity,
            max_wallets: u32::try_from(grouping.max_wallets).ok(),
            ..note(NOTE_NOT_IN_ACCOUNT)
        },
        NotCounted::AccountFull { cutoff, wallets, grouping } => AuthorizationNote {
            cutoff_day: cutoff,
            account_wallets: u32::try_from(wallets).ok(),
            by_identity: grouping.by_identity,
            max_wallets: u32::try_from(grouping.max_wallets).ok(),
            ..note(NOTE_ACCOUNT_FULL)
        },
        NotCounted::Replaced => note(NOTE_REPLACED),
    })
}

/// A key's standing today, for [`node_api::status::KeyView`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    /// One of the `STANDING_*` names.
    pub standing: &'static str,
    /// The authorization behind it, if any.
    pub authz: Option<Authz>,
}

/// `key`'s standing today: today's roster when this node resolved it,
/// else its grants alone.
pub fn standing(core: &Core, today: u32, key: &B32) -> Standing {
    let resolved = core.cycles.get(&today).and_then(|c| c.resolved.as_ref());
    if let Some((acct, _)) = resolved.and_then(|r| r.key(key)) {
        let authz = core.grants.held.get(&acct.grant_hash).map(|g| Authz {
            hash: acct.grant_hash,
            wallet: acct.wallet,
            auth_version: g.grant.auth_version,
            first_day: grant_day(core, &acct.grant_hash).unwrap_or(today),
        });
        return Standing { standing: STANDING_AUTHORIZED, authz };
    }
    match authorized_on(core, key, today) {
        // Left off today's list: from a wallet that joined its account
        // after the cutoff today's list is weighed from, it counts from the
        // next list (never "sign again" for a wallet whose account holds
        // TDH on the newest day this node has); otherwise not counted.
        Auth::Yes(a) if resolved.is_some() => match counts_later(core, today, key, &a) {
            Some(b) => Standing { standing: STANDING_LATER, authz: Some(b) },
            None => Standing { standing: STANDING_NOT_COUNTED, authz: Some(a) },
        },
        Auth::Yes(a) => Standing { standing: STANDING_AUTHORIZED, authz: Some(a) },
        Auth::Later(a) => Standing { standing: STANDING_LATER, authz: Some(a) },
        // A revocation (a grant with no keys) in force: the holder left.
        Auth::Removed(a)
            if core.grants.held.get(&a.hash).is_some_and(|g| g.grant.keys.is_empty()) && a.first_day <= today =>
        {
            Standing { standing: STANDING_ENDED, authz: Some(a) }
        }
        Auth::Removed(a) => Standing { standing: STANDING_REMOVED, authz: Some(a) },
        Auth::No => Standing { standing: STANDING_NONE, authz: None },
    }
}

/// One held authorization of a wallet, as [`listed_since_in`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listing {
    /// Its `authVersion`.
    pub auth_version: u64,
    /// It lists the key.
    pub lists: bool,
    /// The first cycle it counts in ([`grant_day`]).
    pub day: u32,
    /// Whether that day is settled ([`grant_day_settled`]).
    pub settled: bool,
}

/// The authorization of one wallet that a key's run of listings is walked
/// back from: `behind`, the one behind the key's standing when it is this
/// wallet's; else the one in force on `today` when it lists the key; else
/// the newest.
pub fn run_start(grants: &[Listing], today: u32, behind: Option<u64>) -> Option<u64> {
    if behind.is_some() {
        return behind;
    }
    match grants.iter().filter(|g| g.day <= today).max_by_key(|g| g.auth_version) {
        Some(c) if c.lists => Some(c.auth_version),
        _ => grants.iter().map(|g| g.auth_version).max(),
    }
}

/// B90: the first cycle of the earliest of one wallet's held authorizations
/// that list a key without a break, walking back by `authVersion` from
/// `from`, and whether that day is settled. It is settled when that
/// authorization's day is, and it is the wallet's first or the one before
/// it is held and doesn't list the key. When the one before it isn't held
/// here, an earlier one may list the key too: the day is then the latest
/// it can be. `None` when `from` is not held or doesn't list the key.
pub fn listed_since_in(grants: &[Listing], from: u64) -> Option<(u32, bool)> {
    let listing = |v: u64| grants.iter().find(|g| g.auth_version == v && g.lists);
    let mut at = listing(from)?;
    loop {
        if at.auth_version <= 1 {
            return Some((at.day, at.settled));
        }
        let before = at.auth_version - 1;
        match listing(before) {
            Some(p) => at = p,
            None if grants.iter().any(|g| g.auth_version == before) => return Some((at.day, at.settled)),
            None => return Some((at.day, false)),
        }
    }
}

/// The earliest of a key's runs of listings, one per wallet (`(day,
/// settled)`): settled only when every run is, since an unsettled run may
/// begin earlier than the day it gives. An unsettled day after a day the
/// key signed (`first_signed`) becomes that day, still unsettled. A settled
/// day stays: a key that signed before it did so under an earlier listing,
/// with a break in between (dropped in #2, back in #3).
pub fn earliest_run(runs: impl IntoIterator<Item = (u32, bool)>, first_signed: Option<u32>) -> Option<(u32, bool)> {
    let mut out: Option<(u32, bool)> = None;
    for (d, s) in runs {
        out = Some(out.map_or((d, s), |(od, os)| (od.min(d), os && s)));
    }
    match (out, first_signed) {
        (Some((d, false)), Some(f)) if f < d => Some((f, false)),
        _ => out,
    }
}

/// `KeyView::listed_since_day` and `listed_since_settled` of `key` (B90).
/// For each wallet whose held grants list it, the run walked back from the
/// authorization behind the key's standing `st` when it is that wallet's,
/// else from the one in force today or the newest ([`run_start`]); then
/// the earliest of the runs ([`earliest_run`]). `st` names the
/// authorization in force today: once #3 counts, an old key's
/// `counts_from_day` is #3's day, and this stays #2's. `first_signed` is
/// the first cycle the key signed, where known. `None` when no held grant
/// lists it now.
pub fn listed_since(
    core: &Core,
    today: u32,
    key: &B32,
    st: &Standing,
    first_signed: Option<u32>,
) -> Option<(u32, bool)> {
    let wallets: BTreeSet<Address> = core.grants.book.grants_listing(key).map(|g| g.wallet()).collect();
    let mut runs = Vec::new();
    for w in wallets {
        let grants: Vec<Listing> = core
            .grants
            .held
            .iter()
            .filter(|(_, g)| g.grant.account == w)
            .map(|(h, g)| Listing {
                auth_version: g.grant.auth_version,
                lists: g.grant.keys.iter().any(|k| k.pubkey.key_id() == *key),
                day: grant_day(core, h).unwrap_or(u32::MAX),
                settled: grant_day_settled(core, h).unwrap_or(false),
            })
            .collect();
        let behind = st.authz.filter(|a| a.wallet == w).map(|a| a.auth_version);
        if let Some(run) = run_start(&grants, today, behind).and_then(|v| listed_since_in(&grants, v)) {
            runs.push(run);
        }
    }
    let run = earliest_run(runs, first_signed);
    // A key that waits for a later list has not counted before the day its
    // authorization counts from, whatever its listings say: one whose
    // wallet joined its account after the cutoff of today's list
    // ([`counts_later`]) has listings in force today. Unless it signed
    // before, under an earlier listing.
    match (run, st.authz) {
        (Some((d, _)), Some(a))
            if st.standing == STANDING_LATER && d < a.first_day && first_signed.is_none_or(|f| f >= a.first_day) =>
        {
            Some((a.first_day, true))
        }
        _ => run,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cuts(v: &[(u32, u64)]) -> BTreeMap<u32, u64> {
        v.iter().copied().collect()
    }

    fn weights(day: u32, accounts: &[(&[Address], u64)]) -> IdentityWeights {
        let mut w = IdentityWeights {
            cycle_day: day,
            weight_basis: [0; 32],
            network_tdh: accounts.iter().map(|(_, t)| *t).sum(),
            identity_tdh: BTreeMap::new(),
            identity_wallets: BTreeMap::new(),
        };
        for (i, (wallets, tdh)) in accounts.iter().enumerate() {
            let cid = [u8::try_from(i + 1).unwrap(); 32];
            w.identity_tdh.insert(cid, *tdh);
            w.identity_wallets.insert(cid, wallets.to_vec());
        }
        w
    }

    /// On days grouped by 6529.io's consolidations (tdh-v1.4) an account
    /// holds four wallets at most, as TDH v1.4's registry says: before the
    /// identity switch's first day, and on a node with no switch.
    #[test]
    fn an_account_holds_four_wallets_at_most() {
        let max = tdh_core::registry::Registry::v1_0().consolidation_max_wallets;
        assert_eq!(usize::try_from(max).unwrap(), ACCOUNT_MAX_WALLETS);
        let four = Grouping { by_identity: false, max_wallets: 4 };
        assert_eq!((grouping(None, 20_787), grouping(None, 20_800)), (four, four));
        assert_eq!(grouping(Some(&identity_days(20_788, Some(16))), 20_787), four);
        let w = weights(20_763, &[(&[Address([1; 20]), Address([2; 20])], 5)]);
        assert_eq!(account_size(&w, &Address([2; 20])), Some(2));
        assert_eq!(account_size(&w, &Address([3; 20])), None);
    }

    /// From the identity switch's first tdh-v1.5 day: `from`, each day's
    /// maxWalletsPerIdentity `max` (`None`: the schedule doesn't say).
    fn identity_days(from: u32, max: Option<usize>) -> IdentityDays {
        IdentityDays { from: std::sync::Arc::new(move || Some(from)), max_wallets: std::sync::Arc::new(move |_| max) }
    }

    /// On days grouped by the 6529 chain's identities (tdh-v1.5, from the
    /// identity switch's first such day) an account is an identity, which
    /// holds the chain's maxWalletsPerIdentity in force that day: an
    /// identity of 4 to 15 wallets isn't full, one of 16 is. With no
    /// schedule to read, the chain's own figure, chain-tx's rule version 6
    /// entry (0x0613), never 4.
    #[test]
    fn an_identity_holds_the_chains_most_wallets() {
        let ids = identity_days(20_788, Some(16));
        let sixteen = Grouping { by_identity: true, max_wallets: 16 };
        assert_eq!((grouping(Some(&ids), 20_788), grouping(Some(&ids), 20_900)), (sixteen, sixteen));
        for n in 4..16 {
            assert_eq!(
                not_in_account(Some(n), Some(20_787), sixteen),
                NotCounted::NotInAccount { cutoff: Some(20_787), grouping: sixteen },
                "{n} wallets"
            );
        }
        for n in [16, 17] {
            assert_eq!(
                not_in_account(Some(n), Some(20_787), sixteen),
                NotCounted::AccountFull { cutoff: Some(20_787), wallets: n, grouping: sixteen }
            );
        }
        // The same four wallets on a day grouped by consolidations: full.
        let four = grouping(Some(&ids), 20_787);
        assert_eq!(
            not_in_account(Some(4), None, four),
            NotCounted::AccountFull { cutoff: None, wallets: 4, grouping: four }
        );
        assert_eq!(not_in_account(None, None, sixteen), NotCounted::NotInAccount { cutoff: None, grouping: sixteen });
        // A day the schedule doesn't say: chain-tx's own figure, 16.
        let unread = identity_days(20_788, None);
        assert_eq!(grouping(Some(&unread), 20_790).max_wallets, identity_max_wallets_default());
        let entry = chain_tx::membership::ENTRY.iter().find(|(k, _)| *k == 0x0613).unwrap().1;
        assert_eq!((identity_max_wallets_default(), entry), (16, 16));
        // A later rule set's figure, as the schedule gives it.
        let raised = IdentityDays {
            from: std::sync::Arc::new(|| Some(20_788)),
            max_wallets: std::sync::Arc::new(|d| Some(if d >= 20_900 { 20 } else { 16 })),
        };
        assert_eq!(grouping(Some(&raised), 20_899).max_wallets, 16);
        assert_eq!(grouping(Some(&raised), 20_900).max_wallets, 20);
        // The first day asked each time: it moves from C to C + 1 once the
        // switch is kept on a node without the identities file; no switch
        // at all groups by consolidations.
        let first = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(20_788));
        let seen = first.clone();
        let moving = IdentityDays {
            from: std::sync::Arc::new(move || Some(seen.load(std::sync::atomic::Ordering::Relaxed))),
            max_wallets: std::sync::Arc::new(|_| Some(16)),
        };
        assert!(grouping(Some(&moving), 20_788).by_identity);
        first.store(20_789, std::sync::atomic::Ordering::Relaxed);
        assert!(!grouping(Some(&moving), 20_788).by_identity && grouping(Some(&moving), 20_789).by_identity);
        let none = IdentityDays { from: std::sync::Arc::new(|| None), max_wallets: std::sync::Arc::new(|_| Some(16)) };
        assert_eq!(grouping(Some(&none), 20_900), Grouping { by_identity: false, max_wallets: 4 });
    }

    /// The three testers' case and its two neighbours. The account holds
    /// 202,066 TDH on 20763; the signing wallet joined it on 5 Nov, after
    /// 20762's cutoff; 20763's list is weighed with 20762's TDH.
    #[test]
    fn a_wallet_that_joined_its_account_after_the_cutoff_counts_from_the_next_list() {
        const TODAY: u32 = 20_763;
        let [a, b, c, joined] = [1u8, 2, 3, 4].map(|n| Address([n; 20]));
        let before = weights(TODAY - 1, &[(&[a, b, c], 202_000), (&[joined], 0)]);
        let after = weights(TODAY, &[(&[a, b, c, joined], 202_066)]);
        // 1. It joined after the cutoff: it counts from Sat 7 Nov, the list
        // weighed with 20763's TDH. Not "sign again".
        assert_eq!(joined_after_cutoff(&before, &after, &joined, TODAY), Some(TODAY + 1));
        // In no account at all before: the same.
        let nowhere = weights(TODAY - 1, &[(&[a, b, c], 202_000)]);
        assert_eq!(joined_after_cutoff(&nowhere, &after, &joined, TODAY), Some(TODAY + 1));
        // 2. No TDH on the newest day either: another wallet must sign.
        let stranger = Address([9; 20]);
        assert_eq!(joined_after_cutoff(&before, &after, &stranger, TODAY), None);
        let still_zero = weights(TODAY, &[(&[a, b, c], 202_066), (&[joined], 0)]);
        assert_eq!(joined_after_cutoff(&before, &still_zero, &joined, TODAY), None);
        // 3. It held TDH for today's list too: left out for another reason
        // (another wallet's newer authorization, another account's key).
        assert_eq!(joined_after_cutoff(&before, &after, &a, TODAY), None);
        // Nothing newer than today's list's weights: nothing to say yet.
        assert_eq!(joined_after_cutoff(&before, &before, &joined, TODAY), None);
        // Never today or earlier, whatever the weights' day.
        let old = weights(TODAY - 3, &[(&[joined], 0)]);
        let newer = weights(TODAY - 2, &[(&[joined], 5)]);
        assert_eq!(joined_after_cutoff(&old, &newer, &joined, TODAY), Some(TODAY + 1));
        assert!(holds_tdh(&after, &joined) && !holds_tdh(&before, &joined) && !holds_tdh(&after, &stranger));
    }

    #[test]
    fn a_grant_counts_from_the_first_cycle_whose_cutoff_is_at_or_after_its_reference_block() {
        let c = cuts(&[(10, 100), (11, 200), (12, 300)]);
        assert_eq!(first_cycle(&c, 12, 150), Some((11, true)));
        assert_eq!(first_cycle(&c, 12, 200), Some((11, true)), "at B_N counts in N");
        assert_eq!(first_cycle(&c, 12, 201), Some((12, true)));
        // Below every known cutoff: day 10 at the latest; day 9 is not known.
        assert_eq!(first_cycle(&c, 12, 50), Some((10, false)));
        // Above today's cutoff: tomorrow, settled.
        assert_eq!(first_cycle(&c, 12, 301), Some((13, true)));
        // Today's cutoff not known yet (just after midnight): not settled.
        assert_eq!(first_cycle(&c, 13, 301), None);
        assert_eq!(first_cycle(&BTreeMap::new(), 13, 301), None);
    }

    #[test]
    fn the_day_kept_never_slides_with_the_calendar() {
        // A node that cannot compute (no cutoffs) sees a grant on day 20:
        // it counts from 21, and on day 25 still from 21.
        let none = BTreeMap::new();
        let d = next_day(None, &none, 20, 500);
        assert_eq!(d, GrantDay { day: 21, certain: false });
        assert_eq!(next_day(Some(d), &none, 25, 500), d);
        // Once the cutoffs are known they settle it, earlier or later.
        let c = cuts(&[(19, 400), (20, 600)]);
        assert_eq!(next_day(Some(d), &c, 25, 500), GrantDay { day: 20, certain: true });
        let c = cuts(&[(20, 450), (21, 700)]);
        assert_eq!(next_day(Some(d), &c, 25, 500), GrantDay { day: 21, certain: true });
        // Settled stays settled.
        let s = GrantDay { day: 21, certain: true };
        assert_eq!(next_day(Some(s), &BTreeMap::new(), 30, 500), s);
        // An unsettled guess is never before the day after a cutoff known
        // to be below the reference block.
        let c = cuts(&[(22, 450)]);
        assert_eq!(next_day(Some(d), &c, 25, 500), GrantDay { day: 23, certain: false });
        // An upper bound replaces a later guess, never an earlier one.
        let c = cuts(&[(30, 900)]);
        assert_eq!(next_day(Some(d), &c, 31, 500), GrantDay { day: 21, certain: false });
        assert_eq!(next_day(None, &c, 31, 500), GrantDay { day: 30, certain: false });
    }

    fn auth(auth_version: u64, lists: bool, day: u32) -> Listing {
        Listing { auth_version, lists, day, settled: true }
    }

    /// B90: an account's three cloud computers, listed in #2 (from Tue 3
    /// Nov) and in #3 (which added a PC's key, from Thu 5 Nov), have signed
    /// since Tue 3 Nov, before #3 counts and after. The PC's own key counts
    /// from Thu 5 Nov.
    #[test]
    fn a_key_is_listed_since_the_first_of_its_unbroken_run_of_authorizations() {
        const TUE: u32 = 20_760;
        const THU: u32 = 20_762;
        let since = |g: &[Listing], today: u32, behind: Option<u64>| {
            run_start(g, today, behind).and_then(|v| listed_since_in(g, v))
        };
        // #1 listed another key only.
        let cloud = [auth(1, false, TUE - 5), auth(2, true, TUE), auth(3, true, THU)];
        assert_eq!(since(&cloud, TUE + 1, None), Some((TUE, true)), "before #3 counts");
        assert_eq!(since(&cloud, TUE + 1, Some(2)), Some((TUE, true)));
        assert_eq!(since(&cloud, THU, Some(3)), Some((TUE, true)), "after #3 counts: still #2's day");
        assert_eq!(since(&cloud, THU + 3, None), Some((TUE, true)));
        // A key added in #3: #3's day, settled.
        let pc = [auth(1, false, TUE - 5), auth(2, false, TUE), auth(3, true, THU)];
        assert_eq!(since(&pc, TUE + 1, None), Some((THU, true)), "authorized for a later day");
        assert_eq!(since(&pc, THU, Some(3)), Some((THU, true)));
        // Dropped in #2 and back in #3: #3's day.
        let back = [auth(1, true, TUE - 5), auth(2, false, TUE), auth(3, true, THU)];
        assert_eq!(since(&back, THU, Some(3)), Some((THU, true)));
        assert_eq!(since(&back[..2], TUE + 1, None), None, "the newest, #2, dropped it");
        // #2 isn't held here: #3's day is the latest it can be.
        let gap = [auth(1, true, TUE - 5), auth(3, true, THU)];
        assert_eq!(since(&gap, THU, Some(3)), Some((THU, false)));
        // The first authorization ends the run; its day unsettled leaves the
        // run unsettled.
        assert_eq!(since(&[auth(1, true, TUE)], TUE, None), Some((TUE, true)));
        let unsure = [auth(1, false, TUE - 5), Listing { settled: false, ..auth(2, true, TUE) }, auth(3, true, THU)];
        assert_eq!(since(&unsure, THU, Some(3)), Some((TUE, false)));
    }

    /// The runs of a key's wallets: the earliest, settled only when each is,
    /// and a day the key signed before an unsettled day.
    #[test]
    fn the_earliest_run_of_a_keys_wallets_and_its_first_signature() {
        assert_eq!(earliest_run([], None), None);
        assert_eq!(earliest_run([(10, true), (8, true)], None), Some((8, true)));
        assert_eq!(earliest_run([(10, true), (12, false)], None), Some((10, false)), "the other may start earlier");
        assert_eq!(earliest_run([(12, false)], Some(9)), Some((9, false)), "it signed on day 9");
        assert_eq!(earliest_run([(12, false)], Some(14)), Some((12, false)));
        // Settled: a signature before it came under an earlier listing.
        assert_eq!(earliest_run([(12, true)], Some(9)), Some((12, true)));
    }
}
