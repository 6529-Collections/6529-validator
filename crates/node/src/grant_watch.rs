//! GRANT_CHANGED: the authorization that counts for an account of this node
//! changed to one this computer didn't submit.
//!
//! Any wallet of a consolidated account may sign the account's
//! authorization, and the latest one counts (P53 §5.3). So a thief with one
//! wallet of the account can sign a new one: with keys of his own, or with
//! this computer's keys copied in beside his, since their possession proofs
//! are public in the old authorization. A key of his that signs twice gets
//! the account excluded; the alert can't stop a first one, which can come
//! the day his authorization counts. What it does is end his control: the
//! holder removes the wallet from the consolidation, which counts two days
//! later, so the holder must hear of the change within days.
//!
//! The node watches the authorization of each of its accounts on each day
//! it can still sign. A change to one this computer didn't submit
//! (`Settings::own_grants`) raises GRANT_CHANGED, whichever wallet signed it
//! and whether or not this computer's keys are still in it. So does an
//! account left with no authorization that counts, unless the latest of
//! them (a revoke, a tie's, a version signed twice) was submitted here; an
//! account whose authorization's wallet left it, so that none counts; and
//! an account whose authorization went back to one that ranks below it
//! (the newer one voided, its wallet gone, or outranked in its own wallet
//! by a newer number with an older block), even one submitted here. A
//! change where neither the one before nor the one now lists a key of
//! this computer says nothing: that account isn't this computer's to sign
//! for any more. Unless none counted before (its keys aren't known), or
//! this computer submitted a grant for the account lately (its keys are on
//! their way).
//!
//! - **Which accounts:** each watch continues as the account holding its
//!   wallets. When they split into several accounts, it is said, naming each
//!   by its wallets, which one this computer's keys count for, and which have
//!   no authorization that counts. A part whose wallets from before all
//!   signed a change named by an alert still open is left (after the holder
//!   removes a stolen wallet within days of the alert, the stolen wallet's
//!   own account); every other part is watched, as the node can't tell the
//!   holder's part from a thief's (a thief's one-link or anchor attack looks
//!   like the holder's own change). When every part is like that, every part
//!   is watched. Each change in a part names it by its wallets, as does each
//!   change while the node watches more than one account. A part another
//!   watch goes on as (linked back to it) is that watch's, which takes in
//!   what the other knew. A wallet leaving the account for none is said too.
//!   An account listing a key of this node, or holding the wallet of a grant
//!   this computer submitted lately, is a new one only if it holds no wallet
//!   a watch holds, held, or alerted about: a wallet split off a watched
//!   account, the stolen one with this computer's key still in its
//!   authorization, never is. Parts are never more than the wallets of the
//!   account before; a thief who adds fresh wallets to his part to split it
//!   again pays a consolidation for each.
//! - **The first look** at an account takes its authorization as known and
//!   says nothing: an upgrade or a new install starts from the one in force.
//!   Unless this computer submitted one for the account in the last three
//!   days and another that outranks it counts, or none does: then that one
//!   is what it is compared with (a thief who copies a new key's
//!   authorization before it first counts). One that hasn't counted yet,
//!   beneath an older one that still does, is not a change; with none
//!   counting, an account whose own grant names a block after the day's
//!   cutoff isn't looked at until a day it can count.
//! - **A change made on another of the holder's computers** raises it too.
//!   The holder dismisses it there ("That was me", `validator alert
//!   dismiss`).
//!
//! What it doesn't say: a change that counts only for a day before the one
//! last looked at (a late day passed by the next day's look); a change that
//! counted and was undone while this computer was off; a change from one
//! "none counts" to another; a copy that counted first while this computer
//! was off for more than three days after submitting its own; a later change
//! in a part left at a split (its wallets all named by alerts still open: the
//! holder who removes a wallet while an alert of their own change is still
//! open, not dismissed, leaves that part); and a wallet that leaves for no
//! account the day its account splits (the parts are named, it isn't). What
//! it says that the holder may not need: a wallet the holder removed (sold,
//! or lost) stays watched as its own account, so a buyer's authorization
//! there is said, naming that account; the holder dismisses it.
//!
//! [`assign`], [`latest_of`], [`step`] and [`words`] are pure; the driver
//! reads the books and raises the alert.

use node_api::hex::h32;
use node_api::types::{Address, IdentityWeights};
use node_api::B32;
use protocol::grants::Resolved;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// An account's authorization as last watched ([`crate::books::Settings`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Watch {
    /// The day it was seen on.
    pub day: u32,
    /// The account's wallets that day (`0x` hex).
    pub wallets: BTreeSet<String>,
    /// The authorization that counted, by `grantHash` (`0x` hex); `None`
    /// when none did.
    #[serde(default)]
    pub grant: Option<String>,
    /// The wallet that signed it (`0x` hex).
    #[serde(default)]
    pub signer: Option<String>,
    /// Its keys (`0x` keyId hex).
    #[serde(default)]
    pub keys: BTreeSet<String>,
    /// The wallets that signed a change alerted here (`0x` hex): when the
    /// account splits, a part whose wallets from before are all among them
    /// is left ([`assign`]).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub suspects: BTreeSet<String>,
    /// The wallets that left the account (`0x` hex): an account holding one
    /// is never a new account of this node.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub gone: BTreeSet<String>,
    /// The authorizations that counted for it before, by `grantHash`: one
    /// counting again is a step back, said even if submitted here.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub counted: BTreeSet<String>,
    /// The suspect wallets each day's alert named, by day, until that
    /// alert is settled ([`settle`]): one the holder dismissed ("That was
    /// me") takes its wallets off the suspects.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub alerted: BTreeMap<u32, BTreeSet<String>>,
    /// The suspect wallets of alerts that ran out undismissed: a later
    /// dismissal naming them too doesn't clear them.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub undismissed: BTreeSet<String>,
    /// The rank of the one that counted, `(refBlockNumber, authVersion)`,
    /// as resolution ranks a member wallet's grants against another's: one
    /// counting now that ranks below it is a step back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank: Option<(u64, u64)>,
}

impl Watch {
    fn wallet_set(&self) -> BTreeSet<Address> {
        self.wallets.iter().filter_map(|a| Address::parse(a).ok()).collect()
    }

    /// Every wallet it holds, held, or alerted about.
    fn known_wallets(&self) -> BTreeSet<Address> {
        self.wallets.iter().chain(&self.gone).chain(&self.suspects).filter_map(|a| Address::parse(a).ok()).collect()
    }
}

/// How many earlier authorizations a watch keeps ([`Watch::counted`]).
pub const COUNTED_KEPT: usize = 32;

/// What counts for an account on a day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Counted {
    /// This authorization.
    Grant {
        /// Its `grantHash`.
        hash: B32,
        /// The wallet that signed it.
        wallet: Address,
        /// Its keys.
        keys: BTreeSet<B32>,
        /// `(refBlockNumber, authVersion)`.
        rank: (u64, u64),
    },
    /// None. `latest`: the account's latest authorizations that don't count
    /// ([`latest_of`]), with their wallets; empty when its wallets have none.
    Nothing {
        /// `(grantHash, wallet)` of each.
        latest: Vec<(B32, Address)>,
    },
}

/// An account on a day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    /// The day.
    pub day: u32,
    /// Its wallets.
    pub wallets: BTreeSet<Address>,
    /// What counts for it.
    pub counted: Counted,
    /// This computer submitted a grant from one of its wallets lately
    /// ([`OWN_RECENT_SECS`]): its keys are on their way, so a change is
    /// never taken for an account no longer this computer's.
    pub own_lately: bool,
}

/// What a day's look found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Nothing to say: the first look, the same authorization, or one this
    /// computer submitted.
    Quiet,
    /// Another authorization counts, and this computer didn't submit it.
    Changed {
        /// The wallet that signed it.
        wallet: Address,
        /// Keys it lists that the one before didn't.
        added: BTreeSet<B32>,
        /// Keys the one before listed that it doesn't.
        removed: BTreeSet<B32>,
        /// Keys both list.
        kept: BTreeSet<B32>,
    },
    /// An authorization that counted before counts again: the one after
    /// it was voided, or its wallet left the account.
    Back {
        /// The wallet that signed the one counting again.
        wallet: Address,
        /// The wallet that signed the one that stopped counting.
        from: Option<Address>,
        /// Keys it lists that the one before didn't.
        added: BTreeSet<B32>,
        /// Keys the one before listed that it doesn't.
        removed: BTreeSet<B32>,
        /// Keys both list.
        kept: BTreeSet<B32>,
    },
    /// The same authorization counts, and wallets left the account for no
    /// account at all (a split says the parts instead).
    Left {
        /// The wallets that left.
        left: BTreeSet<Address>,
        /// The account's wallets now.
        now: BTreeSet<Address>,
    },
    /// None counts now, and this computer didn't submit what made it so.
    Gone {
        /// The wallet of the latest that doesn't count, when there is one.
        wallet: Option<Address>,
        /// The wallet that signed the one that counted before, when it is
        /// no longer in the account.
        left: Option<Address>,
    },
}

/// One wallet's latest authorizations as resolution saw them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletLatest {
    /// Its effective grant: `(refBlockNumber, authVersion, grantHash)`.
    Grant(u64, u64, B32),
    /// Its greatest version was signed twice or more: each of them.
    Voided(Vec<B32>),
}

/// The latest authorizations of an account that has none counting, by
/// wallet: the greatest effective grant by `(refBlockNumber, authVersion)`,
/// as resolution ranks them (a tie's, or one with no keys), and every grant
/// of a version signed twice, whatever its reference block.
pub fn latest_of(per_wallet: &[(Address, WalletLatest)]) -> Vec<(B32, Address)> {
    let top = per_wallet
        .iter()
        .filter_map(|(_, l)| match l {
            WalletLatest::Grant(r, v, _) => Some((*r, *v)),
            WalletLatest::Voided(_) => None,
        })
        .max();
    let mut out = Vec::new();
    for (w, l) in per_wallet {
        match l {
            WalletLatest::Grant(r, v, h) if Some((*r, *v)) == top => out.push((*h, *w)),
            WalletLatest::Grant(..) => {}
            WalletLatest::Voided(hs) => out.extend(hs.iter().map(|h| (*h, *w))),
        }
    }
    out
}

/// Where a watch goes on a day ([`assign`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    /// It continues as this account.
    At(B32),
    /// No account shares a wallet with it: kept as it is.
    Keep,
    /// Another watch continues as the same account (this index): dropped,
    /// what it knows taken in by that one ([`absorb`]).
    Merged(usize),
    /// Its wallets split into several accounts (`parts`, each sharing a
    /// wallet with it). It goes on as `follow`: every part but those whose
    /// wallets from before are all suspects of alerts still open, or every
    /// part when all are; less a part another watch goes on as (`taken`,
    /// those watches' indexes, which take in what it knows).
    Split {
        /// Every part, by cid.
        parts: Vec<B32>,
        /// The parts it goes on as.
        follow: Vec<B32>,
        /// The watches going on as a part it would have followed.
        taken: Vec<usize>,
    },
}

/// A day's accounts, as [`assign`] reads them.
pub struct Accounts<'a> {
    /// Each account's wallets, by cid.
    pub identities: &'a BTreeMap<B32, Vec<Address>>,
    /// The accounts whose authorization lists a key of this node.
    pub listing_own: &'a BTreeSet<B32>,
}

/// Where each of `watches` goes, and the accounts of this node no watch
/// covers (new: an account listing a key of this node that shares no
/// wallet with any watch).
pub fn assign(watches: &[Watch], a: &Accounts) -> (Vec<Place>, Vec<B32>) {
    let mut cid_of: BTreeMap<Address, B32> = BTreeMap::new();
    for (cid, ws) in a.identities {
        for w in ws {
            cid_of.insert(*w, *cid);
        }
    }
    let mut touched: BTreeSet<B32> = BTreeSet::new();
    // Each watch's accounts to go on as, with the wallets each shares:
    // one, several for a split, none for no account.
    let mut picks: Vec<Vec<(B32, usize)>> = Vec::new();
    let mut parts_of: BTreeMap<usize, Vec<B32>> = BTreeMap::new();
    for (i, w) in watches.iter().enumerate() {
        let mut shared: BTreeMap<B32, usize> = BTreeMap::new();
        for wallet in w.wallet_set() {
            if let Some(cid) = cid_of.get(&wallet) {
                *shared.entry(*cid).or_default() += 1;
            }
        }
        touched.extend(shared.keys().copied());
        if shared.len() > 1 {
            // A split. Whose part is whose can't be told from the wallets'
            // counts (a thief who relinks one wallet to another of the
            // holder's takes the larger part), nor from one suspect among
            // them, nor from suspects of alerts no longer open (an alert of
            // the holder's own change, never dismissed, suspects the
            // holder's wallet for good): a part is left only when its
            // wallets from before are all suspects of alerts still open
            // (the holder removing a stolen wallet, within days of the
            // alert), and every part is watched when all are.
            let parts: Vec<B32> = shared.keys().copied().collect();
            let open = |x: &String| w.suspects.contains(x) && w.alerted.values().any(|s| s.contains(x));
            let all_suspect = |cid: &B32| {
                a.identities.get(cid).is_some_and(|ws| {
                    ws.iter().map(ToString::to_string).filter(|x| w.wallets.contains(x)).all(|x| open(&x))
                })
            };
            let kept: Vec<B32> = parts.iter().copied().filter(|c| !all_suspect(c)).collect();
            let follow = if kept.is_empty() { parts.clone() } else { kept };
            picks.push(follow.iter().map(|c| (*c, shared[c])).collect());
            parts_of.insert(i, parts);
            continue;
        }
        picks.push(shared.into_iter().collect());
    }
    // Two watches going on as one account (the holder joined two, or
    // linked a part of a split back to another): the one sharing the most
    // wallets goes on, on a tie the one not split (its account's own
    // authorization is what it compares with), then the first; it takes in
    // what the other knows.
    let mut winner: BTreeMap<B32, (usize, bool, usize)> = BTreeMap::new();
    for (i, p) in picks.iter().enumerate() {
        let whole = !parts_of.contains_key(&i);
        for (cid, n) in p {
            let e = winner.entry(*cid).or_insert((*n, whole, i));
            if (*n, whole) > (e.0, e.1) {
                *e = (*n, whole, i);
            }
        }
    }
    let goes_on = |cid: &B32| winner.get(cid).map_or(usize::MAX, |(_, _, j)| *j);
    let places = picks
        .iter()
        .enumerate()
        .map(|(i, p)| match (parts_of.get(&i), p.as_slice()) {
            (Some(parts), _) => {
                let follow: Vec<B32> = p.iter().map(|(c, _)| *c).filter(|c| goes_on(c) == i).collect();
                let taken: BTreeSet<usize> = p.iter().map(|(c, _)| goes_on(c)).filter(|j| *j != i).collect();
                Place::Split { parts: parts.clone(), follow, taken: taken.into_iter().collect() }
            }
            (None, []) => Place::Keep,
            (None, [(cid, _), ..]) if goes_on(cid) == i => Place::At(*cid),
            (None, [(cid, _), ..]) => Place::Merged(goes_on(cid)),
        })
        .collect();
    let known: BTreeSet<Address> = watches.iter().flat_map(Watch::known_wallets).collect();
    let new = a
        .listing_own
        .iter()
        .filter(|cid| !touched.contains(*cid))
        .filter(|cid| a.identities.get(*cid).is_none_or(|ws| !ws.iter().any(|w| known.contains(w))))
        .copied()
        .collect();
    (places, new)
}

/// The watch after `seen`, and what to say. `made_here`: whether this
/// computer submitted the grant with this hash; `own`: this computer's
/// keys. A day before the one watched changes nothing (`None`).
pub fn step(
    watch: Option<&Watch>,
    seen: &Seen,
    made_here: &dyn Fn(&B32) -> bool,
    own: &BTreeSet<B32>,
) -> (Option<Watch>, Verdict) {
    if watch.is_some_and(|w| seen.day < w.day) {
        return (None, Verdict::Quiet);
    }
    let (grant, signer, keys, rank) = match &seen.counted {
        Counted::Grant { hash, wallet, keys, rank } => {
            (Some(h32(hash)), Some(wallet.to_string()), keys.iter().map(h32).collect(), Some(*rank))
        }
        Counted::Nothing { .. } => (None, None, BTreeSet::new(), None),
    };
    let wallets: BTreeSet<String> = seen.wallets.iter().map(ToString::to_string).collect();
    let mut next = Watch {
        day: seen.day,
        wallets: wallets.clone(),
        grant,
        signer,
        keys,
        suspects: watch.map(|w| w.suspects.clone()).unwrap_or_default(),
        gone: watch
            .map(|w| w.gone.iter().chain(&w.wallets).filter(|a| !wallets.contains(*a)).cloned().collect())
            .unwrap_or_default(),
        counted: watch.map(|w| w.counted.clone()).unwrap_or_default(),
        alerted: watch.map(|w| w.alerted.clone()).unwrap_or_default(),
        undismissed: watch.map(|w| w.undismissed.clone()).unwrap_or_default(),
        rank,
    };
    if let Some(g) = next.grant.clone() {
        next.counted.insert(g.clone());
        // Bounded: an account rarely changes 32 times. The one counting and
        // the one before it always stay (a step back to it is the one that
        // matters most); others go by hash order.
        let keep: BTreeSet<String> = [Some(g), watch.and_then(|w| w.grant.clone())].into_iter().flatten().collect();
        while next.counted.len() > COUNTED_KEPT {
            match next.counted.iter().find(|h| !keep.contains(*h)).cloned() {
                Some(h) => next.counted.remove(&h),
                None => break,
            };
        }
    }
    let Some(before) = watch else { return (Some(next), Verdict::Quiet) };
    if before.grant == next.grant {
        // The same authorization, but wallets left the account: said.
        let left: BTreeSet<Address> = before.wallet_set().into_iter().filter(|a| !seen.wallets.contains(a)).collect();
        let lists = |ks: &BTreeSet<String>| ks.iter().any(|k| own.iter().any(|o| h32(o) == *k));
        if left.is_empty() || (before.grant.is_some() && !lists(&before.keys)) {
            return (Some(next), Verdict::Quiet);
        }
        return (Some(next), Verdict::Left { left, now: seen.wallets.clone() });
    }
    // Wallets suspected beside the one the words name.
    let mut extra: Vec<Address> = Vec::new();
    let verdict = match &seen.counted {
        // Ranked below the one before, or one that counted before: a step
        // back, whatever this computer knew of it.
        Counted::Grant { hash, wallet, rank, keys }
            if before.counted.contains(&h32(hash))
                || before
                    .rank
                    .zip(before.signer.as_deref().and_then(|s| Address::parse(s).ok()))
                    .is_some_and(|(r, s)| outranks((&s, r), (wallet, *rank))) =>
        {
            let old: BTreeSet<B32> = before.keys.iter().filter_map(|k| node_api::hex::parse32(k).ok()).collect();
            let added: BTreeSet<B32> = keys.difference(&old).copied().collect();
            // One that never counted, submitted elsewhere, that brings keys
            // of its own: planted beneath, its wallet a suspect too.
            if !added.is_empty() && !before.counted.contains(&h32(hash)) && !made_here(hash) {
                extra.push(*wallet);
            }
            Verdict::Back {
                wallet: *wallet,
                from: before.signer.as_deref().and_then(|s| Address::parse(s).ok()),
                added,
                removed: old.difference(keys).copied().collect(),
                kept: keys.intersection(&old).copied().collect(),
            }
        }
        Counted::Grant { hash, .. } if made_here(hash) => Verdict::Quiet,
        Counted::Grant { wallet, keys, .. } => {
            let old: BTreeSet<B32> = before.keys.iter().filter_map(|k| node_api::hex::parse32(k).ok()).collect();
            Verdict::Changed {
                wallet: *wallet,
                added: keys.difference(&old).copied().collect(),
                removed: old.difference(keys).copied().collect(),
                kept: keys.intersection(&old).copied().collect(),
            }
        }
        // The account's wallets have none at all: the one that counted is
        // gone with its wallet (the holder's removal of a stolen one, or
        // the thief's own removal of it).
        Counted::Nothing { latest } if latest.is_empty() => {
            let left =
                before.signer.as_deref().and_then(|s| Address::parse(s).ok()).filter(|s| !seen.wallets.contains(s));
            Verdict::Gone { wallet: None, left }
        }
        // The holder's own: a revoke submitted here. The one that counted
        // before is never the cause (a tie with it names the other side).
        Counted::Nothing { latest } => {
            let causes: Vec<Address> = latest
                .iter()
                .filter(|(h, _)| !made_here(h) && before.grant.as_deref() != Some(h32(h).as_str()))
                .map(|(_, w)| *w)
                .collect();
            // The wallet of the one that counted gone from the account is
            // said whatever else is among the latest (an old revoke of the
            // holder's, say, is not why).
            let left =
                before.signer.as_deref().and_then(|s| Address::parse(s).ok()).filter(|s| !seen.wallets.contains(s));
            // Each is suspected; the words name the first.
            extra.extend(causes.iter().skip(1).copied());
            match (causes.first(), left) {
                (None, None) => Verdict::Quiet,
                (wallet, left) => Verdict::Gone { wallet: if left.is_some() { None } else { wallet.copied() }, left },
            }
        }
    };
    // Neither the one before nor the one now lists a key of this computer:
    // not this computer's account to sign for any more (its keys were
    // replaced, and that was said then). Watched, never said.
    // A watch with none counting before forgot its keys: never silent then
    // (a thief's grant after a removal or a tie must be said).
    let lists = |ks: &BTreeSet<String>| ks.iter().any(|k| own.iter().any(|o| h32(o) == *k));
    let quiet = before.grant.is_some() && !seen.own_lately && !lists(&before.keys) && !lists(&next.keys);
    if verdict == Verdict::Quiet || quiet {
        return (Some(next), Verdict::Quiet);
    }
    let named = match &verdict {
        Verdict::Changed { wallet, .. }
        | Verdict::Gone { wallet: Some(wallet), .. }
        | Verdict::Back { from: Some(wallet), .. } => Some(*wallet),
        _ => None,
    };
    for wallet in named.into_iter().chain(extra) {
        next.suspects.insert(wallet.to_string());
        next.alerted.entry(seen.day).or_default().insert(wallet.to_string());
    }
    (Some(next), verdict)
}

/// Where a day's GRANT_CHANGED alert stands ([`settle`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settled {
    /// It still needs the holder.
    Open,
    /// The holder dismissed it: the change was theirs.
    Dismissed,
    /// It no longer needs the holder, or is gone, undismissed.
    Over,
}

/// Takes the wallets of each dismissed alert off `watch`'s suspects,
/// unless an alert still open, or one that ran out undismissed (now or
/// before), named them too, and forgets the alerts that are settled. An
/// alert gone from the book before it was looked at counts as undismissed:
/// a suspect stays one.
pub fn settle(watch: &mut Watch, state: &dyn Fn(u32) -> Settled) {
    let mut cleared: BTreeSet<String> = BTreeSet::new();
    let mut held: BTreeSet<String> = BTreeSet::new();
    let mut over: BTreeSet<String> = BTreeSet::new();
    watch.alerted.retain(|day, wallets| match state(*day) {
        Settled::Open => {
            held.extend(wallets.iter().cloned());
            true
        }
        Settled::Dismissed => {
            cleared.extend(wallets.iter().cloned());
            false
        }
        Settled::Over => {
            over.extend(wallets.iter().cloned());
            false
        }
    });
    watch.undismissed.extend(over);
    for w in cleared {
        if !held.contains(&w) && !watch.undismissed.contains(&w) {
            watch.suspects.remove(&w);
        }
    }
}

/// Takes into `into` what `from` knows of its wallets, when `into` goes on
/// as an account `from` would have ([`Place::Merged`], a split's `taken`):
/// the wallets it held, that left it, and that it suspects, and its alerts
/// not yet settled. A wallet split off either is never a new account, and
/// a suspect stays one.
pub fn absorb(into: &mut Watch, from: &Watch) {
    into.gone.extend(from.gone.iter().chain(&from.wallets).filter(|x| !into.wallets.contains(*x)).cloned());
    into.suspects.extend(from.suspects.iter().cloned());
    into.undismissed.extend(from.undismissed.iter().cloned());
    for (day, ws) in &from.alerted {
        into.alerted.entry(*day).or_default().extend(ws.iter().cloned());
    }
}

/// Each watch [`assign`] dropped for another, merged or split, handed on
/// to the one going on as its account ([`absorb`]).
pub fn absorb_all(watches: &mut [Watch], places: &[Place]) {
    let pairs: Vec<(usize, usize)> = places
        .iter()
        .enumerate()
        .flat_map(|(i, p)| match p {
            Place::Merged(j) => vec![(i, *j)],
            Place::Split { taken, .. } => taken.iter().map(|j| (i, *j)).collect(),
            _ => vec![],
        })
        .collect();
    for (from, into) in pairs {
        let Some(from) = watches.get(from).cloned() else { continue };
        if let Some(into) = watches.get_mut(into) {
            absorb(into, &from);
        }
    }
}

/// Whether grant `a` wins over grant `b` of the same account as resolution
/// ranks them, each given by its signing wallet and `(refBlockNumber,
/// authVersion)`: within one wallet the greater number, whatever the block
/// (`GrantBook::grant_for_wallet`); across wallets the greater pair
/// (`resolve_identity`).
pub fn outranks(a: (&Address, (u64, u64)), b: (&Address, (u64, u64))) -> bool {
    if a.0 == b.0 {
        a.1 .1 > b.1 .1
    } else {
        a.1 > b.1
    }
}

/// How long a grant submitted here stands for the account on a first look
/// ([`first_base`]): from its submission to the first day it counts, with
/// room for a day's delay.
pub const OWN_RECENT_SECS: u64 = 3 * 86_400;

/// The watch a first look at an account compares with: this computer's own
/// authorization for it, submitted in the last [`OWN_RECENT_SECS`], when
/// there is one (`own`: each such grant's submission time, signing wallet
/// and keys, by hash). Without one, the first look takes what counts as
/// known. A thief who signs a copy of a new key's authorization before it
/// first counts is said, never taken as known.
pub fn first_base(seen: &Seen, own: &[Own], now: u64) -> Option<Watch> {
    let mine = own
        .iter()
        .filter(|o| o.held_unix.saturating_add(OWN_RECENT_SECS) >= now && seen.wallets.contains(&o.wallet))
        .max_by_key(|o| (o.held_unix, o.hash))?;
    // One that doesn't outrank its own counts: it hasn't counted yet (a
    // new authorization over an older one), nothing to compare.
    if let Counted::Grant { wallet, rank, .. } = &seen.counted {
        if !outranks((wallet, *rank), (&mine.wallet, mine.rank)) {
            return None;
        }
    }
    Some(Watch {
        day: seen.day,
        wallets: seen.wallets.iter().map(ToString::to_string).collect(),
        grant: Some(h32(&mine.hash)),
        signer: Some(mine.wallet.to_string()),
        keys: mine.keys.iter().map(h32).collect(),
        rank: Some(mine.rank),
        ..Watch::default()
    })
}

/// A grant this computer submitted ([`first_base`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Own {
    /// When this computer first held it.
    pub held_unix: u64,
    /// Its `grantHash`.
    pub hash: B32,
    /// The wallet that signed it.
    pub wallet: Address,
    /// Its keys.
    pub keys: BTreeSet<B32>,
    /// `(refBlockNumber, authVersion)`.
    pub rank: (u64, u64),
}

/// An alert's words still open (not dismissed) with a later change of the
/// same day added: the holder hasn't read the first, so it stays. Bounded:
/// past [`WORDS_KEPT`] characters, the first change and the latest.
pub fn added_to(open: &str, later: &str) -> String {
    // The same change again (a crash after the alert was saved, before the
    // watch was): said once.
    if open.ends_with(later) {
        return open.to_string();
    }
    let both = format!("{open} {later}");
    if both.chars().count() <= WORDS_KEPT {
        return both;
    }
    let first = match open.match_indices(". ").map(|(i, _)| i).find(|i| change_starts(&open[i + 2..])) {
        Some(i) => &open[..=i],
        None => open,
    };
    format!("{first} {later}")
}

/// Whether a change's words start here ([`words`], [`split_words`]): "Your
/// account ..." or "Wallet(s) ... left your account on ...".
fn change_starts(s: &str) -> bool {
    let first = s.split_once(". ").map_or(s, |(f, _)| f);
    s.starts_with("Your account")
        || ((s.starts_with("Wallet ") || s.starts_with("Wallets ")) && first.contains(" left your account on "))
}

/// [`added_to`]'s bound, in characters.
pub const WORDS_KEPT: usize = 1_200;

/// `0x2b90…41d7`.
pub fn short_wallet(a: &Address) -> String {
    let s = a.to_string();
    format!("{}…{}", &s[..6], &s[s.len() - 4..])
}

/// The alert's words for `verdict` about `day`: what happened, never what
/// to do (the page and the CLI add the step). `own`: this computer's keys;
/// `code`: a key's code.
pub fn words(verdict: &Verdict, day: u32, own: &BTreeSet<B32>, code: &dyn Fn(&B32) -> String) -> Option<String> {
    match verdict {
        Verdict::Quiet => None,
        Verdict::Back { wallet, from, added, removed, kept } => {
            let mut s = format!(
                "Your account's authorization changed back to an earlier one, which wallet {} signed.",
                short_wallet(wallet)
            );
            match from.filter(|f| f != wallet) {
                Some(f) => s.push_str(&format!(
                    " The one after it, which wallet {} signed, no longer counts.",
                    short_wallet(&f)
                )),
                None => s.push_str(" The one after it no longer counts."),
            }
            // Its keys only when they differ: a step back to the holder's
            // own keys reads as it is.
            if let Some(what) = key_words(added, removed, kept, own, code) {
                s.push(' ');
                s.push_str(&what);
            }
            Some(s)
        }
        Verdict::Left { left, now } => {
            let who = if left.len() == 1 { "Wallet" } else { "Wallets" };
            Some(format!(
                "{who} {} left your account on {}. It is now {}.",
                wallet_list(left),
                node_api::updates::date_words(day),
                wallets_named(now)
            ))
        }
        Verdict::Gone { wallet, left } => {
            let mut s = format!(
                "Your account has no authorization that counts from {}, so its keys don't sign.",
                node_api::updates::date_words(day)
            );
            if let Some(w) = wallet {
                s.push_str(&format!(" Wallet {} signed one this computer didn't make.", short_wallet(w)));
            }
            if let Some(w) = left {
                s.push_str(&format!(" Wallet {}, which signed the one before, is no longer in it.", short_wallet(w)));
            }
            Some(s)
        }
        Verdict::Changed { wallet, added, removed, kept } => {
            let what =
                key_words(added, removed, kept, own, code).unwrap_or_else(|| "It lists the same keys.".to_string());
            Some(format!(
                "Your account's authorization changed, and it wasn't made on this computer. Wallet {} signed it. \
                 {what}",
                short_wallet(wallet)
            ))
        }
    }
}

/// How many wallets an alert names one by one ([`wallet_list`]); the rest
/// are counted.
pub const WALLETS_NAMED: usize = 4;

/// `0x2b90…41d7`, `0x2b90…41d7 and 0x77aa…0012`, `0x…, 0x… and 0x…`; past
/// [`WALLETS_NAMED`], `0x…, 0x…, 0x…, 0x… and 3 more`.
fn wallet_list(ws: &BTreeSet<Address>) -> String {
    let mut named: Vec<String> = ws.iter().take(WALLETS_NAMED).map(short_wallet).collect();
    if ws.len() > WALLETS_NAMED {
        named.push(format!("{} more", ws.len() - WALLETS_NAMED));
    }
    match named.as_slice() {
        [] => String::new(),
        [a] => a.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// "wallet 0x2b90…41d7" or "wallets 0x2b90…41d7 and 0x77aa…0012".
fn wallets_named(ws: &BTreeSet<Address>) -> String {
    format!("{} {}", if ws.len() == 1 { "wallet" } else { "wallets" }, wallet_list(ws))
}

/// "two", "three": a count of parts in words.
fn count_words(n: usize) -> String {
    const WORDS: [&str; 9] = ["two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"];
    n.checked_sub(2).and_then(|i| WORDS.get(i)).map_or_else(|| n.to_string(), |w| (*w).to_string())
}

/// A change's words, with the account it is about named by its wallets:
/// while the node watches more than one account (the parts of a split it
/// can't tell apart), "Your account" alone doesn't say which.
pub fn in_account(words: String, wallets: &BTreeSet<Address>) -> String {
    format!("{words} This is the account of {}.", wallets_named(wallets))
}

/// A part of a split account ([`split_words`], [`split_is_said`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// Its wallets.
    pub wallets: BTreeSet<Address>,
    /// The keys of this computer its authorization lists.
    pub own: BTreeSet<B32>,
    /// Whether an authorization counts for it.
    pub counts: bool,
}

/// "a", "a or b", "a, b or c".
fn or_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} or {last}", rest.join(", ")),
    }
}

/// The words of a split of an account into `parts`: each part named by its
/// wallets, never as the holder's or a thief's, which the node can't tell;
/// which one this computer's keys count for (a key two parts list counts
/// for neither: no pools, P53); and which have no authorization that
/// counts.
pub fn split_words(parts: &[Part], day: u32) -> String {
    let named: Vec<String> = parts.iter().map(|p| format!("one of {}", wallets_named(&p.wallets))).collect();
    let listing: Vec<&Part> = parts.iter().filter(|p| !p.own.is_empty()).collect();
    // This computer's keys each part alone lists: they count for it. A key
    // two parts list is pooled and counts for neither.
    let alone = |p: &Part| -> usize {
        p.own.iter().filter(|k| listing.iter().filter(|q| q.own.contains(*k)).count() == 1).count()
    };
    let counts_for: Vec<(&Part, usize)> = listing.iter().map(|p| (*p, alone(p))).filter(|(_, n)| *n > 0).collect();
    let none: Vec<String> =
        parts.iter().filter(|p| !p.counts).map(|p| format!("the one of {}", wallets_named(&p.wallets))).collect();
    let key = match (listing.as_slice(), parts.len()) {
        _ if none.len() == parts.len() && parts.len() == 2 => "No authorization counts for either.".to_string(),
        _ if none.len() == parts.len() => "No authorization counts for any of them.".to_string(),
        ([], 2) => "Neither lists this computer's key.".to_string(),
        ([], _) => "None lists this computer's key.".to_string(),
        _ if !counts_for.is_empty() => match counts_for.as_slice() {
            [(p, 1)] => format!("This computer's key counts for the one of {}.", wallets_named(&p.wallets)),
            [(p, _)] => format!("This computer's keys count for the one of {}.", wallets_named(&p.wallets)),
            // This computer's keys apart (a new key authorized in one part,
            // the old one still listed in another).
            many => {
                let each: Vec<String> =
                    many.iter().map(|(p, _)| format!("the one of {}", wallets_named(&p.wallets))).collect();
                let each = match each.as_slice() {
                    [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
                    [] => String::new(),
                };
                format!("This computer's keys count for {each}.")
            }
        },
        ([_, _], 2) => "Both list this computer's key, so it counts for neither.".to_string(),
        ([_, _], _) => "Two of them list this computer's key, so it counts for neither.".to_string(),
        (l, p) if l.len() == p => "Each lists this computer's key, so it counts for none of them.".to_string(),
        (l, _) => {
            let n = count_words(l.len());
            let mut c = n.chars();
            let n = c.next().map_or(String::new(), |f| f.to_uppercase().chain(c).collect());
            format!("{n} of them list this computer's key, so it counts for none of them.")
        }
    };
    // Which have none counting, unless none counts for any (said above):
    // said here, not as a part's own look, so a holder's own removal of a
    // wallet is one change to dismiss.
    let key = if none.is_empty() || none.len() == parts.len() {
        key
    } else {
        format!("{key} No authorization counts for {}.", or_list(&none))
    };
    let accounts = match named.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    };
    format!(
        "Your account split on {} into {} accounts: {accounts}. {key}",
        node_api::updates::date_words(day),
        count_words(parts.len())
    )
}

/// Whether a split of the account `before` watched is said (`parts`: each
/// part; `lately`: this computer submitted a grant for one of them
/// lately; `verdicts`: each watched part's own look). Said for an account
/// of this computer's: its authorization before or a part's now lists a key
/// of it, or this computer's own is on its way. Said too when none counted
/// before (its keys aren't known), and whenever a part's own look has
/// something to say: a change in it is never said without the split.
pub fn split_is_said(before: &Watch, own: &BTreeSet<B32>, parts: &[Part], lately: bool, verdicts: &[Verdict]) -> bool {
    let mine_before = before.keys.iter().any(|k| own.iter().any(|o| h32(o) == *k));
    before.grant.is_none()
        || mine_before
        || lately
        || parts.iter().any(|p| !p.own.is_empty())
        || verdicts.iter().any(|v| *v != Verdict::Quiet)
}

/// "It adds key 9f3a2c71 and keeps this computer's key.": what a change
/// does to the keys, or `None` when they are the same.
fn key_words(
    added: &BTreeSet<B32>,
    removed: &BTreeSet<B32>,
    kept: &BTreeSet<B32>,
    own: &BTreeSet<B32>,
    code: &dyn Fn(&B32) -> String,
) -> Option<String> {
    let these = |n: usize| if n == 1 { "this computer's key" } else { "this computer's keys" };
    let others = |ks: Vec<&B32>| -> String {
        match ks.as_slice() {
            [k] => format!("key {}", code(k)),
            [a, b] => format!("keys {} and {}", code(a), code(b)),
            many => format!("{} keys", many.len()),
        }
    };
    let mut parts: Vec<String> = Vec::new();
    let added_others: Vec<&B32> = added.iter().filter(|k| !own.contains(*k)).collect();
    let added_own = added.iter().filter(|k| own.contains(*k)).count();
    if added_own > 0 {
        parts.push(format!("adds {}", these(added_own)));
    }
    if !added_others.is_empty() {
        parts.push(format!("adds {}", others(added_others)));
    }
    let kept_own = kept.iter().filter(|k| own.contains(*k)).count();
    if kept_own > 0 && !(added.is_empty() && removed.is_empty()) {
        parts.push(format!("keeps {}", these(kept_own)));
    }
    let removed_own = removed.iter().filter(|k| own.contains(*k)).count();
    if removed_own > 0 {
        parts.push(format!("removes {}", these(removed_own)));
    }
    let removed_others: Vec<&B32> = removed.iter().filter(|k| !own.contains(*k)).collect();
    if !removed_others.is_empty() {
        parts.push(format!("removes {}", others(removed_others)));
    }
    match parts.as_slice() {
        [] => None,
        [a] => Some(format!("It {a}.")),
        [rest @ .., last] => Some(format!("It {} and {last}.", rest.join(", "))),
    }
}

/// What a day's last look was taken on (`Core::grant_looked`). A pass with
/// the same resolution, weights and keys has nothing new to look at, so
/// the look runs once each time one of them changes, not every pass. The
/// `Arc`s are held, so their pointers can't be reused by other values.
#[derive(Clone, Debug)]
pub struct Looked {
    /// The day's resolution.
    pub resolved: Arc<Resolved>,
    /// Its weights.
    pub weights: Arc<IdentityWeights>,
    /// This node's keys.
    pub keys: Vec<B32>,
}

impl Looked {
    /// Whether these are the inputs of the last look.
    pub fn same(&self, resolved: &Arc<Resolved>, weights: &Arc<IdentityWeights>, keys: &[B32]) -> bool {
        Arc::ptr_eq(&self.resolved, resolved) && Arc::ptr_eq(&self.weights, weights) && self.keys == keys
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(n: u8) -> Address {
        Address([n; 20])
    }

    fn k(n: u8) -> B32 {
        [n; 32]
    }

    fn keys(ns: &[u8]) -> BTreeSet<B32> {
        ns.iter().map(|n| k(*n)).collect()
    }

    fn seen(day: u32, wallets: &[u8], counted: Counted) -> Seen {
        Seen { day, wallets: wallets.iter().map(|n| w(*n)).collect(), counted, own_lately: false }
    }

    fn grant(h: u8, wallet: u8, ks: &[u8]) -> Counted {
        Counted::Grant { hash: [h; 32], wallet: w(wallet), keys: keys(ks), rank: (u64::from(h), 1) }
    }

    /// This computer's keys in the tests: key 1.
    fn me() -> BTreeSet<B32> {
        keys(&[1])
    }

    fn code(key: &B32) -> String {
        format!("{:02x}{:02x}{:02x}{:02x}", key[0], key[0], key[0], key[0])
    }

    const NOT_HERE: &dyn Fn(&B32) -> bool = &|_| false;

    /// The first look takes the authorization in force as known.
    #[test]
    fn first_look_is_quiet() {
        let (next, v) = step(None, &seen(10, &[1, 2], grant(7, 1, &[1])), NOT_HERE, &me());
        assert_eq!(v, Verdict::Quiet);
        let next = next.expect("watched");
        assert_eq!(next.day, 10);
        assert_eq!(next.grant, Some(h32(&[7; 32])));
        assert_eq!(next.signer, Some(w(1).to_string()));
        assert_eq!(next.keys, [h32(&k(1))].into_iter().collect());
    }

    /// The thief's likeliest move: the same wallet signs a new authorization
    /// with this computer's key copied in beside his own. It alerts, the
    /// words keep the added key in view, and the wallet is a suspect.
    #[test]
    fn copied_keys_from_the_same_wallet_alert() {
        let (w0, _) = step(None, &seen(10, &[1, 2], grant(7, 1, &[1])), NOT_HERE, &me());
        let (w1, v) = step(w0.as_ref(), &seen(11, &[1, 2], grant(8, 1, &[1, 9])), NOT_HERE, &me());
        assert_eq!(v, Verdict::Changed { wallet: w(1), added: keys(&[9]), removed: keys(&[]), kept: keys(&[1]) });
        let w1 = w1.expect("watched");
        assert_eq!(w1.grant, Some(h32(&[8; 32])));
        assert_eq!(w1.suspects, [w(1).to_string()].into_iter().collect());
        let text = words(&v, 11, &keys(&[1]), &code).expect("words");
        assert_eq!(
            text,
            "Your account's authorization changed, and it wasn't made on this computer. Wallet 0x0101…0101 signed \
             it. It adds key 09090909 and keeps this computer's key."
        );
    }

    /// The thief's own keys only: this computer's key removed.
    #[test]
    fn replaced_keys_alert() {
        let (w0, _) = step(None, &seen(10, &[1, 2], grant(7, 1, &[1])), NOT_HERE, &me());
        let (_, v) = step(w0.as_ref(), &seen(11, &[1, 2], grant(8, 2, &[5, 6, 9])), NOT_HERE, &me());
        let text = words(&v, 11, &keys(&[1]), &code).expect("words");
        assert!(
            text.ends_with("Wallet 0x0202…0202 signed it. It adds 3 keys and removes this computer's key."),
            "{text}"
        );
    }

    /// One the holder submitted here says nothing, and is watched from then.
    #[test]
    fn made_here_is_quiet() {
        let (w0, _) = step(None, &seen(10, &[1], grant(7, 1, &[1])), NOT_HERE, &me());
        let here: &dyn Fn(&B32) -> bool = &|h| *h == [8; 32];
        let (w1, v) = step(w0.as_ref(), &seen(11, &[1], grant(8, 1, &[1, 2])), here, &me());
        assert_eq!(v, Verdict::Quiet);
        let w1 = w1.expect("watched");
        assert_eq!(w1.grant, Some(h32(&[8; 32])));
        assert!(w1.suspects.is_empty());
    }

    /// The same authorization the next day, and a day before the one
    /// watched (a late look at an earlier day): quiet, and the earlier day
    /// leaves the watch as it was.
    #[test]
    fn same_and_earlier_days_are_quiet() {
        let (w0, _) = step(None, &seen(10, &[1], grant(7, 1, &[1])), NOT_HERE, &me());
        let (w1, v) = step(w0.as_ref(), &seen(11, &[1], grant(7, 1, &[1])), NOT_HERE, &me());
        assert_eq!(v, Verdict::Quiet);
        assert_eq!(w1.as_ref().map(|w| w.day), Some(11));
        let (w2, v) = step(w1.as_ref(), &seen(10, &[1], grant(8, 2, &[9])), NOT_HERE, &me());
        assert_eq!((w2, v), (None, Verdict::Quiet));
    }

    /// A day seen twice (a grant arrived after the first look) compares
    /// again.
    #[test]
    fn same_day_again_compares() {
        let (w0, _) = step(None, &seen(10, &[1], grant(7, 1, &[1])), NOT_HERE, &me());
        let (_, v) = step(w0.as_ref(), &seen(10, &[1], grant(8, 1, &[1, 9])), NOT_HERE, &me());
        assert!(matches!(v, Verdict::Changed { .. }));
    }

    /// No authorization counts: a tie with one this computer didn't make
    /// alerts and names its wallet; the holder's own revoke doesn't.
    #[test]
    fn nothing_counts() {
        let (w0, _) = step(None, &seen(10, &[1, 2], grant(7, 1, &[1])), NOT_HERE, &me());
        let tie = Counted::Nothing { latest: vec![([7; 32], w(1)), ([8; 32], w(2))] };
        let here: &dyn Fn(&B32) -> bool = &|h| *h == [7; 32];
        let (w1, v) = step(w0.as_ref(), &seen(11, &[1, 2], tie), here, &me());
        assert_eq!(v, Verdict::Gone { wallet: Some(w(2)), left: None });
        assert_eq!(w1.as_ref().and_then(|w| w.grant.clone()), None);
        assert_eq!(
            words(&v, 20_771, &keys(&[1]), &code).as_deref(),
            Some(
                "Your account has no authorization that counts from Sat 14 Nov 2026, so its keys don't sign. Wallet \
                 0x0202…0202 signed one this computer didn't make."
            )
        );
        let revoke = Counted::Nothing { latest: vec![([9; 32], w(1))] };
        let mine: &dyn Fn(&B32) -> bool = &|h| *h == [9; 32];
        assert_eq!(step(w0.as_ref(), &seen(11, &[1, 2], revoke), mine, &me()).1, Verdict::Quiet);
    }

    /// The wallet that signed the account's authorization left it, so none
    /// counts: the holder's removal of a stolen wallet, or the thief's
    /// removal of the wallet he holds, which moves this computer's keys out
    /// of the holder's account. Said either way, naming the wallet.
    #[test]
    fn the_signing_wallet_leaving_is_said() {
        let (w0, _) = step(None, &seen(10, &[1, 2, 3], grant(7, 1, &[1])), NOT_HERE, &me());
        let (w1, v) = step(w0.as_ref(), &seen(11, &[2, 3], Counted::Nothing { latest: vec![] }), NOT_HERE, &me());
        assert_eq!(v, Verdict::Gone { wallet: None, left: Some(w(1)) });
        assert_eq!(
            words(&v, 20_771, &keys(&[1]), &code).as_deref(),
            Some(
                "Your account has no authorization that counts from Sat 14 Nov 2026, so its keys don't sign. Wallet \
                 0x0101…0101, which signed the one before, is no longer in it."
            )
        );
        // Still none the next day: said once.
        let (_, v) = step(w1.as_ref(), &seen(12, &[2, 3], Counted::Nothing { latest: vec![] }), NOT_HERE, &me());
        assert_eq!(v, Verdict::Quiet);
    }

    /// A version signed twice voids it whatever the two reference blocks:
    /// both are latest, so the owner's own grant beside the thief's second
    /// one doesn't hide it.
    #[test]
    fn a_voided_version_names_both_grants() {
        let per = [
            (w(1), WalletLatest::Voided(vec![[5; 32], [6; 32]])),
            (w(2), WalletLatest::Grant(100, 1, [7; 32])),
            (w(3), WalletLatest::Grant(90, 4, [8; 32])),
        ];
        assert_eq!(latest_of(&per), vec![([5; 32], w(1)), ([6; 32], w(1)), ([7; 32], w(2))]);
        let tie = [(w(1), WalletLatest::Grant(100, 2, [5; 32])), (w(2), WalletLatest::Grant(100, 2, [6; 32]))];
        assert_eq!(latest_of(&tie).len(), 2);
    }

    /// Two accounts of one node are watched apart; an account split off a
    /// watched one is not new; the part whose wallets are all suspects is
    /// left, else both parts are watched; two watches of one account become
    /// one.
    #[test]
    fn assigns_each_watch_its_account() {
        // Suspects of an alert still open.
        let watch = |ws: &[u8], suspects: &[u8]| Watch {
            wallets: ws.iter().map(|n| w(*n).to_string()).collect(),
            suspects: suspects.iter().map(|n| w(*n).to_string()).collect(),
            alerted: [(1, suspects.iter().map(|n| w(*n).to_string()).collect())].into_iter().collect(),
            ..Watch::default()
        };
        // The first start: both accounts listing a key of this node.
        let ids: BTreeMap<B32, Vec<Address>> = [(k(1), vec![w(1), w(2)]), (k(2), vec![w(5)])].into_iter().collect();
        let own: BTreeSet<B32> = [k(1), k(2)].into_iter().collect();
        let a = Accounts { identities: &ids, listing_own: &own };
        assert_eq!(assign(&[], &a), (vec![], vec![k(1), k(2)]));
        assert_eq!(assign(&[watch(&[1, 2], &[])], &a), (vec![Place::At(k(1))], vec![k(2)]));
        // The holder removed stolen wallet 1: {1} and {2} share one wallet
        // each. {1} still lists this node's key (the thief's copy) but is
        // split off, never new. Without a suspect the node can't tell the
        // parts apart and watches both; with wallet 1 suspected, the other
        // part goes on.
        let ids: BTreeMap<B32, Vec<Address>> = [(k(3), vec![w(1)]), (k(4), vec![w(2)])].into_iter().collect();
        let own: BTreeSet<B32> = [k(3)].into_iter().collect();
        let a = Accounts { identities: &ids, listing_own: &own };
        let both = Place::Split { parts: vec![k(3), k(4)], follow: vec![k(3), k(4)], taken: vec![] };
        assert_eq!(assign(&[watch(&[1, 2], &[])], &a), (vec![both], vec![]));
        let one = Place::Split { parts: vec![k(3), k(4)], follow: vec![k(4)], taken: vec![] };
        assert_eq!(assign(&[watch(&[1, 2], &[1])], &a), (vec![one], vec![]), "the suspect's part is left");
        // No wallet left in any account: kept as it is.
        assert_eq!(assign(&[watch(&[9], &[])], &a).0, vec![Place::Keep]);
        // The holder joined two watched accounts: one watch goes on.
        let ids: BTreeMap<B32, Vec<Address>> = [(k(5), vec![w(1), w(2), w(5)])].into_iter().collect();
        let a = Accounts { identities: &ids, listing_own: &own };
        assert_eq!(assign(&[watch(&[5], &[]), watch(&[1, 2], &[])], &a).0, vec![Place::Merged(1), Place::At(k(5))]);
    }

    /// After a one-link attack ({1, 3} and {2}, both watched), the holder
    /// links wallet 3 to 2 again: {1} and {2, 3}. The watch of {2} goes on
    /// as {2, 3}, and the split watch of {1, 3} goes on as {1} only, its
    /// suspects and wallets taken in (the second review: both went on as
    /// {2, 3}, which was looked at twice, and the next day one was dropped
    /// with all it knew).
    #[test]
    fn a_part_linked_back_to_another_is_one_watch() {
        let ids: BTreeMap<B32, Vec<Address>> = [(k(1), vec![w(1)]), (k(2), vec![w(2), w(3)])].into_iter().collect();
        let own = BTreeSet::new();
        let a = Accounts { identities: &ids, listing_own: &own };
        let watch = |ws: &[u8]| Watch { wallets: ws.iter().map(|n| w(*n).to_string()).collect(), ..Watch::default() };
        let places = assign(&[watch(&[2]), watch(&[1, 3])], &a).0;
        assert_eq!(
            places,
            vec![Place::At(k(2)), Place::Split { parts: vec![k(1), k(2)], follow: vec![k(1)], taken: vec![0] }]
        );
        // The split watch first: a tie still goes to the watch not split,
        // whose account's own authorization it compares with (the third
        // review: the first on a tie compared the holder's move with the
        // other account's authorization, and said a step back).
        let (k1, k2) = (k(1), k(2));
        let places = assign(&[watch(&[1, 3]), watch(&[2])], &a).0;
        assert_eq!(places, vec![Place::Split { parts: vec![k1, k2], follow: vec![k1], taken: vec![1] }, Place::At(k2)]);
        // What the dropped one knew goes on.
        let from = Watch {
            suspects: [w(1).to_string()].into_iter().collect(),
            gone: [w(7).to_string()].into_iter().collect(),
            undismissed: [w(1).to_string()].into_iter().collect(),
            alerted: [(5, [w(1).to_string()].into_iter().collect())].into_iter().collect(),
            ..watch(&[1, 3])
        };
        let mut both = vec![from, watch(&[2])];
        absorb_all(&mut both, &places);
        let into = &both[1];
        let set = |ns: &[u8]| ns.iter().map(|n| w(*n).to_string()).collect::<BTreeSet<String>>();
        assert_eq!(into.gone, set(&[1, 3, 7]));
        assert_eq!(into.suspects, set(&[1]));
        assert_eq!(into.undismissed, set(&[1]));
        assert_eq!(into.alerted.get(&5), Some(&set(&[1])));
        // A merged watch's too.
        let mut two = vec![watch(&[5]), watch(&[1, 2])];
        two[0].suspects = set(&[5]);
        absorb_all(&mut two, &[Place::Merged(1), Place::At(k(9))]);
        assert_eq!(two[1].suspects, set(&[5]));
    }

    /// The thief voids the newest authorization (a second one of its
    /// version), so an earlier one, submitted here, counts again: a step
    /// back, said, naming both wallets; the voided one's wallet is a
    /// suspect.
    #[test]
    fn a_step_back_to_an_earlier_one_is_said_even_if_made_here() {
        let here: &dyn Fn(&B32) -> bool = &|h| *h == [7; 32];
        let (w0, _) = step(None, &seen(10, &[1, 2], grant(7, 2, &[1])), here, &me());
        let (w1, v) = step(w0.as_ref(), &seen(11, &[1, 2], grant(8, 1, &[1])), here, &me());
        assert!(matches!(v, Verdict::Changed { .. }));
        let (w2, v) = step(w1.as_ref(), &seen(12, &[1, 2], grant(7, 2, &[1])), here, &me());
        assert_eq!(
            v,
            Verdict::Back { wallet: w(2), from: Some(w(1)), added: keys(&[]), removed: keys(&[]), kept: keys(&[1]) }
        );
        assert!(w2.expect("watched").suspects.contains(&w(1).to_string()));
        assert_eq!(
            words(&v, 12, &keys(&[1]), &code).as_deref(),
            Some(
                "Your account's authorization changed back to an earlier one, which wallet 0x0202…0202 signed. The \
                 one after it, which wallet 0x0101…0101 signed, no longer counts."
            )
        );
    }

    /// The wallets that left are kept, so the stolen wallet's own account,
    /// whose authorization still lists this computer's key, is never taken
    /// for a new account of this node, on the day of the split or after.
    #[test]
    fn a_wallet_split_off_never_becomes_a_new_account() {
        let (w0, _) = step(None, &seen(10, &[1, 2], grant(7, 1, &[1])), NOT_HERE, &me());
        let (w1, _) = step(w0.as_ref(), &seen(11, &[2], Counted::Nothing { latest: vec![] }), NOT_HERE, &me());
        let w1 = w1.expect("watched");
        assert_eq!(w1.gone, [w(1).to_string()].into_iter().collect());
        let ids: BTreeMap<B32, Vec<Address>> = [(k(3), vec![w(1)]), (k(4), vec![w(2)])].into_iter().collect();
        let own: BTreeSet<B32> = [k(3)].into_iter().collect();
        let a = Accounts { identities: &ids, listing_own: &own };
        assert_eq!(assign(std::slice::from_ref(&w1), &a), (vec![Place::At(k(4))], vec![]));
        // Back in the account later: no longer gone.
        let (w2, _) = step(Some(&w1), &seen(12, &[1, 2], Counted::Nothing { latest: vec![] }), NOT_HERE, &me());
        assert!(w2.expect("watched").gone.is_empty());
    }

    /// The earlier authorizations kept are bounded, the one counting kept.
    #[test]
    fn earlier_ones_kept_are_bounded() {
        let mut watch = step(None, &seen(1, &[1], grant(0, 1, &[1])), NOT_HERE, &me()).0;
        for i in 1..=40u8 {
            watch = step(watch.as_ref(), &seen(1 + u32::from(i), &[1], grant(i, 1, &[1])), NOT_HERE, &me()).0;
        }
        let watch = watch.expect("watched");
        assert_eq!(watch.counted.len(), COUNTED_KEPT);
        assert!(watch.counted.contains(&h32(&[40; 32])));
    }

    /// A tie between the one that counted and the thief's: the thief's
    /// wallet is named and suspected, never the holder's, whatever the
    /// address order.
    #[test]
    fn a_tie_names_the_other_side() {
        let (w0, _) = step(None, &seen(10, &[1, 2], grant(7, 2, &[1])), NOT_HERE, &me());
        let tie = Counted::Nothing { latest: vec![([8; 32], w(1)), ([7; 32], w(2))] };
        let (w1, v) = step(w0.as_ref(), &seen(11, &[1, 2], tie), NOT_HERE, &me());
        assert_eq!(v, Verdict::Gone { wallet: Some(w(1)), left: None });
        assert_eq!(w1.expect("watched").suspects, [w(1).to_string()].into_iter().collect());
        // Only the one before among the latest: not the cause, quiet.
        let alone = Counted::Nothing { latest: vec![([7; 32], w(2))] };
        assert_eq!(step(w0.as_ref(), &seen(11, &[1, 2], alone), NOT_HERE, &me()).1, Verdict::Quiet);
    }

    /// "That was me" takes the wallet off the suspects; an alert left
    /// undismissed keeps it; one still open waits.
    #[test]
    fn a_dismissed_alert_clears_its_suspect() {
        let (w0, _) = step(None, &seen(10, &[1, 2], grant(7, 2, &[1])), NOT_HERE, &me());
        let (w1, _) = step(w0.as_ref(), &seen(11, &[1, 2], grant(8, 1, &[1])), NOT_HERE, &me());
        let (w2, _) = step(w1.as_ref(), &seen(12, &[1, 2], grant(9, 2, &[1])), NOT_HERE, &me());
        let mut w2 = w2.expect("watched");
        assert_eq!(w2.suspects.len(), 2);
        let mut open = w2.clone();
        settle(&mut open, &|_| Settled::Open);
        assert_eq!(open, w2, "open alerts wait");
        settle(&mut w2, &|d| if d == 11 { Settled::Dismissed } else { Settled::Over });
        assert_eq!(w2.suspects, [w(2).to_string()].into_iter().collect());
        assert!(w2.alerted.is_empty());
    }

    /// A first look at an account whose authorization this computer just
    /// submitted, while another counts (the thief copied it before it first
    /// counted): compared with this computer's own, so said.
    #[test]
    fn a_first_look_compares_with_one_submitted_here_lately() {
        let now = 100 * 86_400;
        let own = |held: u64, wallet: u8| Own {
            held_unix: held,
            hash: [7; 32],
            wallet: w(wallet),
            keys: keys(&[1]),
            rank: (7, 1),
        };
        let mine = [own(now - 86_400, 1)];
        // The thief's copy: the same wallet, a greater number.
        let copy =
            seen(100, &[1, 2], Counted::Grant { hash: [8; 32], wallet: w(1), keys: keys(&[1, 9]), rank: (8, 2) });
        let base = first_base(&copy, &mine, now).expect("submitted here lately");
        let here: &dyn Fn(&B32) -> bool = &|h| *h == [7; 32];
        let (_, v) = step(Some(&base), &copy, here, &me());
        assert_eq!(v, Verdict::Changed { wallet: w(1), added: keys(&[9]), removed: keys(&[]), kept: keys(&[1]) });
        // Its own counting: quiet.
        assert_eq!(step(Some(&base), &seen(100, &[1, 2], grant(7, 1, &[1])), here, &me()).1, Verdict::Quiet);
        // Submitted a week ago, or from a wallet of another account: none.
        assert!(first_base(&copy, &[own(now - 7 * 86_400, 1)], now).is_none());
        assert!(first_base(&copy, &[own(now, 5)], now).is_none());
        // An older one still counts, its own not yet (the review: an
        // upgrade between the two said "changed"): nothing to compare.
        assert!(first_base(&seen(100, &[1, 2], grant(6, 1, &[1])), &mine, now).is_none());
    }

    /// An earlier authorization this watch never saw counting comes back
    /// (an upgraded node's watch began with the newer one): a step back by
    /// its rank, naming the wallet whose one stopped counting, never the
    /// earlier one's wallet as a change's.
    #[test]
    fn a_lower_rank_is_a_step_back_whatever_the_watch_saw() {
        let (w0, _) = step(None, &seen(10, &[1, 2], grant(8, 1, &[1])), NOT_HERE, &me());
        let (_, v) = step(w0.as_ref(), &seen(11, &[1, 2], grant(5, 2, &[1])), NOT_HERE, &me());
        assert_eq!(
            v,
            Verdict::Back { wallet: w(2), from: Some(w(1)), added: keys(&[]), removed: keys(&[]), kept: keys(&[1]) }
        );
        // Even submitted here.
        let here: &dyn Fn(&B32) -> bool = &|h| *h == [5; 32];
        assert_eq!(step(w0.as_ref(), &seen(11, &[1, 2], grant(5, 2, &[1])), here, &me()).1, v);
    }

    /// Resolution's order: within one wallet the greater number, whatever
    /// the block; across wallets the greater pair. A thief's newer number
    /// with an older block wins in its wallet: a change, never a step back.
    #[test]
    fn ranks_follow_resolution() {
        assert!(outranks((&w(1), (10, 3)), (&w(1), (50, 2))));
        assert!(!outranks((&w(1), (50, 2)), (&w(1), (10, 3))));
        assert!(outranks((&w(2), (50, 2)), (&w(1), (10, 3))));
        let (w0, _) = step(None, &seen(10, &[1], grant(50, 1, &[1])), NOT_HERE, &me());
        let newer = Counted::Grant { hash: [9; 32], wallet: w(1), keys: keys(&[1, 9]), rank: (10, 3) };
        assert!(matches!(step(w0.as_ref(), &seen(11, &[1], newer), NOT_HERE, &me()).1, Verdict::Changed { .. }));
    }

    /// A thief's grant planted beneath with an old block, his keys only,
    /// counts once the top one stops: a step back that says the keys, and
    /// suspects the planted grant's wallet too.
    #[test]
    fn a_planted_step_back_says_its_keys() {
        let (w0, _) = step(None, &seen(10, &[1, 3], grant(8, 1, &[1])), NOT_HERE, &me());
        let (w1, v) = step(w0.as_ref(), &seen(11, &[3], grant(5, 3, &[9])), NOT_HERE, &me());
        assert_eq!(
            v,
            Verdict::Back { wallet: w(3), from: Some(w(1)), added: keys(&[9]), removed: keys(&[1]), kept: keys(&[]) }
        );
        let w1 = w1.expect("watched");
        assert!(w1.suspects.contains(&w(3).to_string()) && w1.suspects.contains(&w(1).to_string()), "{w1:?}");
        let text = words(&v, 11, &me(), &code).expect("words");
        assert!(text.ends_with("no longer counts. It adds key 09090909 and removes this computer's key."), "{text}");
    }

    /// After none counted (the holder removed the signing wallet), a grant
    /// listing only another's keys is said: the watch forgot no keys to
    /// judge it by.
    #[test]
    fn after_none_counts_a_grant_without_this_computers_key_is_said() {
        let (w0, _) = step(None, &seen(10, &[1, 2, 3], grant(7, 1, &[1])), NOT_HERE, &me());
        let (w1, _) = step(w0.as_ref(), &seen(11, &[2, 3], Counted::Nothing { latest: vec![] }), NOT_HERE, &me());
        let (_, v) = step(w1.as_ref(), &seen(12, &[2, 3], grant(9, 3, &[9])), NOT_HERE, &me());
        assert!(matches!(v, Verdict::Changed { .. }), "{v:?}");
    }

    /// This computer is moving to an account whose grant lists only other
    /// keys, its own grant submitted, not counting yet; the thief's grant
    /// with his keys alone is said (the seventh review).
    #[test]
    fn a_change_while_this_computers_own_is_on_its_way_is_said() {
        let (w0, _) = step(None, &seen(10, &[1], grant(7, 1, &[5])), NOT_HERE, &me());
        let mut thief = seen(11, &[1], grant(8, 1, &[9]));
        assert_eq!(step(w0.as_ref(), &thief, NOT_HERE, &me()).1, Verdict::Quiet, "not this computer's");
        thief.own_lately = true;
        assert!(matches!(step(w0.as_ref(), &thief, NOT_HERE, &me()).1, Verdict::Changed { .. }));
    }

    /// The signing wallet left and the holder's own old revoke is among the
    /// latest: the wallet that left is said, never quiet, never another
    /// wallet named.
    #[test]
    fn the_wallet_that_left_is_said_beside_old_grants() {
        let (w0, _) = step(None, &seen(10, &[1, 2], grant(7, 1, &[1])), NOT_HERE, &me());
        let old = Counted::Nothing { latest: vec![([3; 32], w(2))] };
        let mine: &dyn Fn(&B32) -> bool = &|h| *h == [3; 32];
        assert_eq!(
            step(w0.as_ref(), &seen(11, &[2], old.clone()), mine, &me()).1,
            Verdict::Gone { wallet: None, left: Some(w(1)) }
        );
        assert_eq!(
            step(w0.as_ref(), &seen(11, &[2], old), NOT_HERE, &me()).1,
            Verdict::Gone { wallet: None, left: Some(w(1)) }
        );
    }

    /// Neither the one before nor the one now lists this computer's key:
    /// watched, never said.
    #[test]
    fn an_account_no_longer_this_computers_says_nothing() {
        let (w0, _) = step(None, &seen(10, &[1], grant(7, 1, &[1])), NOT_HERE, &me());
        let (w1, v) = step(w0.as_ref(), &seen(11, &[1], grant(8, 1, &[9])), NOT_HERE, &me());
        assert!(matches!(v, Verdict::Changed { .. }), "this computer's key removed: said");
        let (w2, v) = step(w1.as_ref(), &seen(12, &[1], grant(9, 1, &[8])), NOT_HERE, &me());
        assert_eq!(v, Verdict::Quiet);
        assert_eq!(w2.expect("watched").grant, Some(h32(&[9; 32])));
    }

    /// An alert that ran out undismissed keeps its wallet a suspect, even
    /// when a later one naming it is dismissed.
    #[test]
    fn an_undismissed_alert_keeps_its_suspect() {
        let (w0, _) = step(None, &seen(10, &[1, 2], grant(7, 2, &[1])), NOT_HERE, &me());
        let (w1, _) = step(w0.as_ref(), &seen(11, &[1, 2], grant(8, 1, &[1])), NOT_HERE, &me());
        let mut w1 = w1.expect("watched");
        settle(&mut w1, &|_| Settled::Over);
        let (w2, _) = step(Some(&w1), &seen(12, &[1, 2], grant(9, 1, &[1])), NOT_HERE, &me());
        let mut w2 = w2.expect("watched");
        settle(&mut w2, &|_| Settled::Dismissed);
        assert!(w2.suspects.contains(&w(1).to_string()), "{w2:?}");
    }

    /// A later change of the same day keeps the first's words while open.
    #[test]
    fn a_later_change_is_added_to_open_words() {
        let first = "Your account's authorization changed. Wallet 0x0101…0101 signed it. It adds key 09090909.";
        let later = "Your account's authorization changed. Wallet 0x0101…0101 signed it. It lists the same keys.";
        assert_eq!(added_to(first, later), format!("{first} {later}"));
        // The same change again (a crash between the alert and the watch):
        // said once.
        assert_eq!(added_to(&format!("{first} {later}"), later), format!("{first} {later}"));
        let long = format!("{first} {}", "Your account's authorization changed. It lists the same keys. ".repeat(40));
        let kept = added_to(long.trim_end(), later);
        assert_eq!(kept, format!("{first} {later}"));
        // A wallet that left starts a change too (the second review: only
        // "Your account" was looked for).
        let left = "Wallet 0x0202…0202 left your account on Sat 14 Nov 2026. It is now wallet 0x0101…0101.";
        let long = format!("{left} {}", format!("{left} ").repeat(40));
        assert_eq!(added_to(long.trim_end(), later), format!("{left} {later}"));
    }

    /// A one-link attack: {1, 2, 3} becomes {1, 3} and {2}, no wallet
    /// suspected. The node can't tell the parts apart, so it watches both.
    /// One suspect in a part leaves it watched (the review: an alert of the
    /// holder's own change, never dismissed, dropped the holder's part for
    /// good); a part whose wallets are all suspects is left; when every
    /// part is like that, both are watched.
    #[test]
    fn a_split_with_no_suspect_watches_every_part() {
        let ids: BTreeMap<B32, Vec<Address>> = [(k(1), vec![w(1), w(3)]), (k(2), vec![w(2)])].into_iter().collect();
        let own = BTreeSet::new();
        let a = Accounts { identities: &ids, listing_own: &own };
        // Suspects of an alert still open.
        let watch = |suspects: &[u8]| Watch {
            wallets: [w(1), w(2), w(3)].iter().map(ToString::to_string).collect(),
            suspects: suspects.iter().map(|n| w(*n).to_string()).collect(),
            alerted: [(1, suspects.iter().map(|n| w(*n).to_string()).collect())].into_iter().collect(),
            ..Watch::default()
        };
        let both = Place::Split { parts: vec![k(1), k(2)], follow: vec![k(1), k(2)], taken: vec![] };
        assert_eq!(assign(&[watch(&[])], &a).0, vec![both.clone()]);
        assert_eq!(assign(&[watch(&[1])], &a).0, vec![both.clone()], "one suspect of two");
        let one = Place::Split { parts: vec![k(1), k(2)], follow: vec![k(2)], taken: vec![] };
        assert_eq!(assign(&[watch(&[1, 3])], &a).0, vec![one], "the part of suspects only");
        assert_eq!(assign(&[watch(&[1, 2, 3])], &a).0, vec![both.clone()], "every part of suspects only");
        // Suspects of alerts no longer open (an alert of the holder's own
        // change that ran out undismissed): the part is watched (the second
        // review: a holder's one-wallet part was left for good).
        let old = Watch {
            alerted: BTreeMap::new(),
            undismissed: [w(1).to_string(), w(3).to_string()].into(),
            ..watch(&[1, 3])
        };
        assert_eq!(assign(&[old], &a).0, vec![both], "suspects of alerts run out");
    }

    /// The split's words name each part by its wallets, never as the
    /// holder's.
    #[test]
    fn a_split_is_said_part_by_part() {
        let a: BTreeSet<Address> = [w(1), w(3)].into_iter().collect();
        let b: BTreeSet<Address> = [w(2)].into_iter().collect();
        let on = |l: bool| if l { keys(&[1]) } else { BTreeSet::new() };
        let part = |ws: &BTreeSet<Address>, own: BTreeSet<B32>| Part { wallets: ws.clone(), own, counts: true };
        assert_eq!(
            split_words(&[part(&a, on(true)), part(&b, on(false))], 20_771),
            "Your account split on Sat 14 Nov 2026 into two accounts: one of wallets 0x0101…0101 and 0x0303…0303 \
             and one of wallet 0x0202…0202. This computer's key counts for the one of wallets 0x0101…0101 and \
             0x0303…0303."
        );
        assert!(
            split_words(&[part(&a, on(false)), part(&b, on(false))], 1).ends_with("Neither lists this computer's key.")
        );
        assert!(split_words(&[part(&a, on(true)), part(&b, on(true))], 1)
            .ends_with("Both list this computer's key, so it counts for neither."));
        // This computer's two keys, one in each part (a new key authorized
        // in one, the old one still listed in the other): each counts.
        assert!(split_words(&[part(&a, keys(&[1])), part(&b, keys(&[2]))], 1).ends_with(
            "This computer's keys count for the one of wallets 0x0101…0101 and 0x0303…0303 and the one of wallet \
             0x0202…0202."
        ));
        // A key both list and another only the first lists: the other
        // counts for the first (the fourth review: "Both list" was said).
        assert!(split_words(&[part(&a, keys(&[1, 2])), part(&b, keys(&[2]))], 1)
            .ends_with("This computer's key counts for the one of wallets 0x0101…0101 and 0x0303…0303."));
        // A part with none counting is said in the split's words (the third
        // review: as a look of its own, a holder's removal of a sold wallet
        // took two changes to dismiss).
        let bare = |ws: &BTreeSet<Address>| Part { wallets: ws.clone(), own: BTreeSet::new(), counts: false };
        assert!(split_words(&[part(&a, on(true)), bare(&b)], 1).ends_with(
            "This computer's key counts for the one of wallets 0x0101…0101 and 0x0303…0303. No authorization counts \
             for the one of wallet 0x0202…0202."
        ));
        assert!(split_words(&[bare(&a), bare(&b)], 1).ends_with("No authorization counts for either."));
        // Three parts (the review: "Neither" and "Each" were said of three).
        let c: BTreeSet<Address> = [w(4)].into_iter().collect();
        let three = |l: [bool; 3]| split_words(&[part(&a, on(l[0])), part(&b, on(l[1])), part(&c, on(l[2]))], 20_771);
        assert!(three([false; 3]).starts_with("Your account split on Sat 14 Nov 2026 into three accounts: one of"));
        assert!(three([false; 3]).contains("0x0202…0202 and one of wallet 0x0404…0404."), "{}", three([false; 3]));
        assert!(three([false; 3]).ends_with("None lists this computer's key."));
        assert!(three([false, false, true]).ends_with("This computer's key counts for the one of wallet 0x0404…0404."));
        assert!(three([true, false, true]).ends_with("Two of them list this computer's key, so it counts for neither."));
        assert!(three([true; 3]).ends_with("Each lists this computer's key, so it counts for none of them."));
        // Many wallets: four named, the rest counted.
        let many: BTreeSet<Address> = (1..=7).map(w).collect();
        assert!(split_words(&[part(&many, on(false)), part(&c, on(false))], 1).contains(
            "one of wallets 0x0101…0101, 0x0202…0202, 0x0303…0303, 0x0404…0404 and 3 more and one of wallet"
        ));
    }

    /// While several accounts are watched, a change names its account.
    #[test]
    fn a_change_names_its_account() {
        let ws: BTreeSet<Address> = [w(1), w(3)].into_iter().collect();
        assert_eq!(
            in_account("Your account's authorization changed.".into(), &ws),
            "Your account's authorization changed. This is the account of wallets 0x0101…0101 and 0x0303…0303."
        );
    }

    /// A split is said for an account of this computer's, when none counted
    /// before, and whenever a part's own look has something to say (the
    /// review: with none counting before, the thief's grant of his keys
    /// alone in his part, the day of the split, said nothing, though it
    /// suspected his wallet).
    #[test]
    fn a_split_is_said_when_its_parts_say_something() {
        let on = |l: bool| if l { keys(&[1]) } else { BTreeSet::new() };
        let part = |n: u8, own: BTreeSet<B32>| Part { wallets: [w(n)].into_iter().collect(), own, counts: true };
        let parts = |l: bool| vec![part(1, on(l)), part(2, on(false))];
        let before = |ks: &[u8]| Watch {
            grant: Some(h32(&[7; 32])),
            keys: ks.iter().map(|n| h32(&[*n; 32])).collect(),
            ..Watch::default()
        };
        let quiet = [Verdict::Quiet, Verdict::Quiet];
        assert!(!split_is_said(&before(&[9]), &me(), &parts(false), false, &quiet), "not this computer's");
        assert!(split_is_said(&before(&[1]), &me(), &parts(false), false, &quiet), "its key before");
        assert!(split_is_said(&before(&[9]), &me(), &parts(true), false, &quiet), "its key now");
        assert!(split_is_said(&before(&[9]), &me(), &parts(false), true, &quiet), "its own on its way");
        let none = Watch { grant: None, ..before(&[]) };
        assert!(split_is_said(&none, &me(), &parts(false), false, &quiet), "none counted before");
        let thief = Verdict::Changed { wallet: w(1), added: keys(&[9]), removed: keys(&[]), kept: keys(&[]) };
        assert!(split_is_said(&before(&[9]), &me(), &parts(false), false, &[thief, Verdict::Quiet]), "a change");
    }

    /// A wallet leaving for no other account, the same authorization still
    /// counting: said.
    #[test]
    fn a_wallet_leaving_is_said() {
        let (w0, _) = step(None, &seen(10, &[1, 2, 3], grant(7, 1, &[1])), NOT_HERE, &me());
        let (w1, v) = step(w0.as_ref(), &seen(11, &[1, 3], grant(7, 1, &[1])), NOT_HERE, &me());
        assert_eq!(v, Verdict::Left { left: [w(2)].into_iter().collect(), now: [w(1), w(3)].into_iter().collect() });
        assert_eq!(
            words(&v, 20_771, &me(), &code).as_deref(),
            Some("Wallet 0x0202…0202 left your account on Sat 14 Nov 2026. It is now wallets 0x0101…0101 and 0x0303…0303.")
        );
        // Said once.
        assert_eq!(step(w1.as_ref(), &seen(12, &[1, 3], grant(7, 1, &[1])), NOT_HERE, &me()).1, Verdict::Quiet);
    }

    /// Two of this computer's keys removed and two others added: named.
    #[test]
    fn words_name_two_and_count_more() {
        let v = Verdict::Changed { wallet: w(1), added: keys(&[8, 9]), removed: keys(&[1, 2]), kept: keys(&[]) };
        let text = words(&v, 1, &keys(&[1, 2]), &code).expect("words");
        assert!(text.ends_with("It adds keys 08080808 and 09090909 and removes this computer's keys."), "{text}");
        let same = Verdict::Changed { wallet: w(1), added: keys(&[]), removed: keys(&[]), kept: keys(&[1]) };
        assert!(words(&same, 1, &keys(&[1]), &code).expect("words").ends_with("It lists the same keys."));
    }
}
