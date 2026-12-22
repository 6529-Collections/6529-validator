//! This computer's account (rc.26): the wallets in it, its authorization,
//! the wallets that left it, and the wallets whose authorizations were
//! submitted here.
//!
//! Any wallet of an account may sign the account's authorization: each
//! wallet's newest (its greatest authVersion, none when two grants share
//! it), then the greatest by (refBlockNumber, authVersion) among the
//! account's current wallets counts (P53 §5.3,
//! [`protocol::grants::resolve_identity`]). A wallet that left the account
//! keeps its old authorizations, and they may still list this computer's
//! keys: they say nothing about the account any more. Keys, Today and the
//! status read the account from here, so a departed wallet's grants never
//! stand for it.
//!
//! This computer's account is the one the protocol counts its key for
//! (today's list, else the newest resolved one); only while its keys count
//! nowhere, the account as last kept ([`remember`]). A wallet has left the
//! account only when the account's grant watch saw it go
//! (`crate::grant_watch`), and never one another current watch holds: the
//! other part of a split is an account of its own. Nothing else, a split,
//! TDH or a key two accounts list, makes a wallet a departed one.

use crate::books::HeldGrant;
use crate::core::Core;
use node_api::types::Address;
use node_api::B32;
use protocol::grants::WalletGrant;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// An account and its wallets ([`account_of`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    /// The account's id (`cid`).
    pub cid: B32,
    /// Its wallets, ascending.
    pub wallets: Vec<Address>,
}

/// The account `wallet` is in, with every wallet in it (`wallet` among
/// them): where this module, and through it the status, Keys, the alerts
/// about keys and the account page, read which wallets make an account.
/// `None` before this node holds any weights ([`membership_known`]), and
/// for a wallet in no account. The resolution of each day and the account's
/// watch (`crate::grant_watch`) read the day's own weights instead.
///
/// The source is the identity wallets of the newest weights this node holds
/// ([`Core::newest_weights`]): the TDH consolidation, and the 6529 chain's
/// membership once the TDH day groups by it, through both TDH programs. No
/// second source is needed; were one ever to be, it goes here.
pub fn account_of(core: &Core, wallet: &Address) -> Option<Membership> {
    let w = core.newest_weights()?;
    let indexed = core.latest_weights.as_ref().is_some_and(|l| std::sync::Arc::ptr_eq(l, &w));
    let cid = if indexed {
        *core.wallet_cid.get(wallet)?
    } else {
        *w.identity_wallets.iter().find(|(_, ws)| ws.contains(wallet))?.0
    };
    Some(Membership { cid, wallets: w.identity_wallets.get(&cid)?.clone() })
}

/// Whether [`account_of`] can answer: this node holds weights. Before,
/// every wallet stands alone, and none is known to have left.
pub fn membership_known(core: &Core) -> bool {
    core.newest_weights().is_some()
}

/// The wallets of `wallet`'s account; `wallet` alone when it is in none,
/// or before [`membership_known`].
pub fn wallets_with(core: &Core, wallet: &Address) -> Vec<Address> {
    account_of(core, wallet).map_or_else(|| vec![*wallet], |m| m.wallets)
}

/// The TDH of the account of `wallets` on the newest weights; 0 when it
/// holds none, or before [`membership_known`].
fn account_tdh(core: &Core, wallets: &[Address]) -> u64 {
    let Some(w) = core.newest_weights() else { return 0 };
    wallets.iter().find_map(|x| account_of(core, x)).and_then(|m| w.identity_tdh.get(&m.cid).copied()).unwrap_or(0)
}

/// The authorization of the account of `wallets`, as resolution picks it
/// (P53 §5.3, [`protocol::grants::resolve_identity`] with no cutoff): each
/// wallet's newest held grant (its greatest authVersion; none when two
/// grants share it), then the greatest by (refBlockNumber, authVersion).
/// Two wallets' grants alike in both, which resolution counts for neither,
/// give the greater grantHash here. `None` when none of them has one.
pub fn account_grant<'a>(core: &'a Core, wallets: &[Address]) -> Option<(&'a B32, &'a HeldGrant)> {
    wallets
        .iter()
        .filter_map(|w| match core.grants.book.grant_for_wallet(w, u64::MAX) {
            WalletGrant::Grant(v) => core.grants.held.get_key_value(&v.grant_hash()),
            WalletGrant::None | WalletGrant::Voided(_) => None,
        })
        .max_by_key(|(h, g)| (g.grant.ref_block_number, g.grant.auth_version, **h))
}

/// [`account_grant`] among the held grants `keep` admits (those in force on
/// a day, for one): each wallet's newest of them, none when two of them
/// share its number, then the greatest by (refBlockNumber, authVersion).
pub fn account_grant_where<'a>(
    core: &'a Core,
    wallets: &[Address],
    keep: impl Fn(&B32, &HeldGrant) -> bool,
) -> Option<(&'a B32, &'a HeldGrant)> {
    wallets
        .iter()
        .filter_map(|w| {
            let mine: Vec<(&B32, &HeldGrant)> =
                core.grants.held.iter().filter(|(h, g)| g.grant.account == *w && keep(h, g)).collect();
            let top = mine.iter().map(|(_, g)| g.grant.auth_version).max()?;
            match mine.iter().filter(|(_, g)| g.grant.auth_version == top).collect::<Vec<_>>()[..] {
                [one] => Some(*one),
                _ => None,
            }
        })
        .max_by_key(|(h, g)| (g.grant.ref_block_number, g.grant.auth_version, **h))
}

/// One account a key of this computer may sign for, as [`choose`] weighs it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Candidate {
    /// Its wallets, ascending.
    pub wallets: Vec<Address>,
    /// Its TDH on the newest weights.
    pub tdh: u64,
    /// A key of this computer counts for it on today's list.
    pub counts_today: bool,
    /// 0.31.7, the family pack: it holds a wallet of the account as kept
    /// (`Settings::own_wallets`), the account this computer was set up
    /// for. Among accounts that count it goes before the newest submitted
    /// here, so adding another account doesn't make that one the first.
    pub kept: bool,
    /// The newest submission here of a grant from one of its wallets
    /// (protocol time); 0 when none.
    pub submitted: u64,
    /// Its authorization lists a key of this computer.
    pub lists_local: bool,
    /// Its authorization's (refBlockNumber, authVersion).
    pub rank: Option<(u64, u64)>,
}

/// [`own_account`]'s pick among `cands`, an index. Pure, so each rule is
/// tested by itself.
///
/// 1. The part of the account as kept (`before`) that holds most of its
///    wallets, then the one with the most TDH (the fallback while no key
///    of this computer counts anywhere). Parts alike in both go to rule 2.
/// 2. Otherwise (no account kept, or the accounts this computer's keys
///    count for): a key of this computer counting for it; the account as
///    kept (0.31.7: another account added beside it doesn't come first;
///    both parts of a split hold it, so a split goes on by the next rule);
///    the newest grant submitted here from its wallets; its authorization
///    listing a key of this computer; TDH; its authorization's
///    (refBlockNumber, authVersion).
///
/// It says nothing of wallets that left: only a grant watch does
/// ([`own_account`]).
pub fn choose(cands: &[Candidate], before: &BTreeSet<Address>) -> Option<usize> {
    let held = |c: &Candidate| c.wallets.iter().filter(|w| before.contains(w)).count();
    let best = cands.iter().map(held).max()?;
    let mut pool: Vec<usize> = (0..cands.len()).collect();
    if best > 0 {
        let top: Vec<usize> = pool.iter().copied().filter(|&i| held(&cands[i]) == best).collect();
        let most = top.iter().map(|&i| cands[i].tdh).max().unwrap_or(0);
        let rich: Vec<usize> = top.into_iter().filter(|&i| cands[i].tdh == most).collect();
        if let [one] = rich[..] {
            return Some(one);
        }
        pool = rich;
    }
    pool.into_iter().max_by_key(|&i| {
        let c = &cands[i];
        (c.counts_today, c.kept, c.submitted, c.lists_local, c.tdh > 0, c.rank, Reverse(c.wallets.clone()))
    })
}

/// This computer's account ([`own_account`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnAccount {
    /// Its wallets ([`wallets_with`]).
    pub wallets: Vec<Address>,
    /// The wallet the status names it by: the one that signed its
    /// authorization, else its first wallet whose grants list a key of
    /// this computer, else its first wallet.
    pub address: Address,
    /// Its authorization ([`account_grant`]), by `grantHash`.
    pub grant: Option<B32>,
    /// The wallets a grant watch of this account saw leave, unless another
    /// current watch holds them (the other part of a split, an account of
    /// its own). Empty before [`membership_known`].
    pub departed: BTreeSet<Address>,
    /// The other accounts a key of this computer counts for or is
    /// authorized for (a computer may sign for more than one, and the
    /// other part of a split is one), each by its wallets; none holding a
    /// wallet of [`Self::departed`].
    pub others: Vec<Vec<Address>>,
}

impl OwnAccount {
    /// Whether `wallet` is one of its wallets.
    pub fn holds(&self, wallet: &Address) -> bool {
        self.wallets.contains(wallet)
    }
}

/// When each wallet's grants were last submitted here (protocol time):
/// every grant submitted through this computer's page or CLI
/// (`Settings::own_grants`, its wallet from the grant book), and the
/// wallets recorded when a grant was submitted or a join code made
/// (`Settings::authorizing`).
pub fn submitted_here(core: &Core) -> BTreeMap<Address, u64> {
    let mut out: BTreeMap<Address, u64> = BTreeMap::new();
    let mut note = |w: Address, at: u64| {
        let e = out.entry(w).or_insert(0);
        *e = (*e).max(at);
    };
    for (hash, own) in &core.settings.own_grants {
        let Ok(h) = node_api::hex::parse32(hash) else { continue };
        if let Some(g) = core.grants.held.get(&h) {
            note(g.grant.account, own.held_unix);
        }
    }
    for (w, at) in &core.settings.authorizing {
        if let Ok(a) = Address::parse(w) {
            note(a, *at);
        }
    }
    out
}

/// This computer's account (rc.26, the coordinator's rule after five
/// rounds): the account the protocol counts this computer's key for, on
/// today's list or, before that is resolved, the newest resolved one's
/// (several: the rules of [`choose`] among them, the account as kept first,
/// 0.31.7, then the newest submitted here). Only while no key of this
/// computer counts anywhere, the account
/// as kept ([`remember`]) and the accounts of the wallets whose grants list
/// a key here, by [`choose`]. Departed: only wallets the account's grant
/// watch saw leave (`crate::grant_watch`'s `gone`), never by a split, TDH
/// or a count of wallets. `None` while no grant lists a key of this
/// computer.
pub fn own_account(core: &Core, today: u32) -> Option<OwnAccount> {
    let ever = crate::core::own_accounts(&core.grants.book, &core.key_ids);
    if ever.is_empty() {
        return None;
    }
    let local: BTreeSet<B32> = core.key_ids.iter().copied().collect();
    // The wallets whose newest grant lists a key of this computer (all that
    // ever did, while none does: the holder stopped every key). A key moved
    // to another of the holder's accounts leaves the first one's wallets
    // out.
    let newest_lists = |w: &Address| {
        let mine: Vec<&HeldGrant> = core.grants.held.values().filter(|g| g.grant.account == *w).collect();
        let top = mine.iter().map(|g| g.grant.auth_version).max();
        mine.iter()
            .filter(|g| Some(g.grant.auth_version) == top)
            .any(|g| g.grant.keys.iter().any(|k| local.contains(&k.pubkey.key_id())))
    };
    let now: BTreeSet<Address> = ever.iter().copied().filter(newest_lists).collect();
    let listing = if now.is_empty() { ever.clone() } else { now };
    let known = membership_known(core);
    let parse = |s: &String| Address::parse(s).ok();
    // The account as kept: the fallback while no key here counts.
    let kept: BTreeSet<Address> =
        if known { core.settings.own_wallets.iter().filter_map(parse).collect() } else { BTreeSet::new() };
    // Today's list, else (before it is resolved: the first minutes of a
    // day, a source held, a restart) the newest resolved before it.
    let resolved = core.cycles.range(..=today).rev().find_map(|(_, c)| c.resolved.as_ref());
    // The accounts this computer's keys count for there, as their wallets
    // are now.
    let mut counting: Vec<Vec<Address>> = Vec::new();
    for k in &core.key_ids {
        if let Some((a, _)) = resolved.and_then(|r| r.key(k)) {
            let ws = wallets_with(core, &a.wallet);
            if !counting.contains(&ws) {
                counting.push(ws);
            }
        }
    }
    let mut groups: Vec<Vec<Address>> = counting.clone();
    for w in listing.iter().chain(&kept) {
        let ws = wallets_with(core, w);
        if !groups.contains(&ws) {
            groups.push(ws);
        }
    }
    let submitted = submitted_here(core);
    let cands: Vec<Candidate> = groups
        .iter()
        .map(|ws| {
            let grant = account_grant(core, ws);
            Candidate {
                wallets: ws.clone(),
                tdh: account_tdh(core, ws),
                counts_today: counting.contains(ws),
                kept: ws.iter().any(|w| kept.contains(w)),
                submitted: ws.iter().filter_map(|w| submitted.get(w)).copied().max().unwrap_or(0),
                lists_local: grant
                    .is_some_and(|(_, g)| g.grant.keys.iter().any(|k| local.contains(&k.pubkey.key_id()))),
                rank: grant.map(|(_, g)| (g.grant.ref_block_number, g.grant.auth_version)),
            }
        })
        .collect();
    // An account a key counts for, by choose's rules (the account as kept,
    // then the newest submitted here); only while none counts, the account
    // as kept.
    let own = if counting.is_empty() {
        choose(&cands, &kept)?
    } else {
        let sub: Vec<Candidate> = cands.iter().filter(|c| c.counts_today).cloned().collect();
        let pick = choose(&sub, &BTreeSet::new())?;
        cands.iter().position(|c| *c == sub[pick])?
    };
    let wallets = cands[own].wallets.clone();
    let grant = account_grant(core, &wallets);
    let address = grant
        .map(|(_, g)| g.grant.account)
        .or_else(|| wallets.iter().find(|w| listing.contains(w)).copied())
        .or_else(|| wallets.first().copied())?;
    // Departed: the wallets a grant watch of this account saw leave, but
    // never one another current watch holds: in a split where neither part
    // is suspect each part's watch has the other as gone, and that part is
    // an account of its own (one of `others`), not a wallet that left.
    let mine: BTreeSet<String> = wallets.iter().map(ToString::to_string).collect();
    let ours = |w: &&crate::grant_watch::Watch| w.wallets.iter().any(|x| mine.contains(x));
    let elsewhere: BTreeSet<&String> =
        core.settings.grant_watches.iter().filter(|w| !ours(w)).flat_map(|w| w.wallets.iter()).collect();
    let departed: BTreeSet<Address> = if known {
        core.settings
            .grant_watches
            .iter()
            .filter(ours)
            .flat_map(|w| w.gone.iter())
            .filter(|x| !mine.contains(*x) && !elsewhere.contains(x))
            .filter_map(parse)
            .collect()
    } else {
        BTreeSet::new()
    };
    // Another of this computer's accounts: one a key here counts for, or
    // whose wallets' grants list a key here, holding no wallet that left
    // this one.
    let others = groups
        .into_iter()
        .filter(|ws| {
            *ws != wallets
                && (counting.contains(ws) || ws.iter().any(|w| listing.contains(w)))
                && !ws.iter().any(|w| departed.contains(w))
        })
        .collect();
    Some(OwnAccount { address, grant: grant.map(|(h, _)| *h), wallets, departed, others })
}

/// 0.31.7, the family pack: the account each local key serves, by its
/// wallets, the one place that decides it. The first rule that applies:
///
/// 1. the account today's resolved list counts it for, else the newest
///    resolved day's ([`own_account`]'s list);
/// 2. the account of the wallet whose newest grant lists it (of several,
///    the one resolution would pick: the greatest refBlockNumber, then
///    authVersion);
/// 3. the account its possession proof was made for (`KeyInfo::account`,
///    `validator keygen --account`, a join code).
///
/// A key none applies to (a fresh key, no proof yet) is in no account.
pub fn key_accounts(core: &Core, today: u32) -> BTreeMap<B32, Vec<Address>> {
    key_accounts_by(core, today, false)
}

/// [`key_accounts`], with rule 3 taking the proofs made since this start
/// (`Core::proofs`) first when `proofs`, as the keys' records will read
/// after a restart: [`past_the_most`]'s count only.
fn key_accounts_by(core: &Core, today: u32, proofs: bool) -> BTreeMap<B32, Vec<Address>> {
    let resolved = core.cycles.range(..=today).rev().find_map(|(_, c)| c.resolved.as_ref());
    let mut out = BTreeMap::new();
    for info in &core.keys {
        let Ok(k) = node_api::hex::parse32(&info.key_id) else { continue };
        let counted = resolved.and_then(|r| r.key(&k)).map(|(a, _)| a.wallet);
        let listed = || {
            core.grants
                .held
                .values()
                .filter(|g| g.grant.keys.iter().any(|x| x.pubkey.key_id() == k))
                .filter(|g| {
                    let top = core.grants.held.values().filter(|o| o.grant.account == g.grant.account);
                    top.map(|o| o.grant.auth_version).max() == Some(g.grant.auth_version)
                })
                .max_by_key(|g| (g.grant.ref_block_number, g.grant.auth_version))
                .map(|g| g.grant.account)
        };
        let made = || core.proofs.get(&k).copied().filter(|_| proofs);
        let proof = || made().or_else(|| info.account.as_deref().and_then(|a| Address::parse(a).ok()));
        if let Some(w) = counted.or_else(listed).or_else(proof) {
            out.insert(k, wallets_with(core, &w));
        }
    }
    out
}

/// One account this computer's keys serve ([`accounts_here`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountHere {
    /// The address the status names it by: [`own_account`]'s for that
    /// account, else its authorization's wallet, else the wallet a key's
    /// possession proof was made for, else its first wallet.
    pub address: Address,
    /// Its wallets ([`wallets_with`]).
    pub wallets: Vec<Address>,
    /// This computer's keys that serve it ([`key_accounts`]).
    pub keys: Vec<B32>,
}

/// 0.31.7, the family pack: the accounts this computer's keys serve, where
/// they serve two or more; the account as kept first (the one this
/// computer was set up for, `Settings::own_wallets`, even on a day it
/// doesn't count), else [`own_account`]'s, then the others by address.
/// Empty with one, so a one-account install's status doesn't change.
pub fn accounts_here(core: &Core, today: u32) -> Vec<AccountHere> {
    // Before the node knows which wallets make an account, `wallets_with`
    // is each wallet alone, so two wallets of one consolidated account
    // would read as two accounts: one account until
    // then.
    if !membership_known(core) {
        return Vec::new();
    }
    let mut groups: BTreeMap<Vec<Address>, Vec<B32>> = BTreeMap::new();
    for (k, ws) in key_accounts(core, today) {
        groups.entry(ws).or_default().push(k);
    }
    if groups.len() < 2 {
        return Vec::new();
    }
    let own = own_account(core, today);
    let mut out: Vec<AccountHere> = groups
        .into_iter()
        .filter_map(|(wallets, keys)| {
            // A key's possession proof: the wallet the account was added by.
            let proof = || {
                let ours = |i: &&node_api::types::KeyInfo| {
                    node_api::hex::parse32(&i.key_id).is_ok_and(|id| keys.contains(&id))
                };
                let made_for = core.keys.iter().filter(ours).filter_map(|i| i.account.as_deref());
                made_for.filter_map(|a| Address::parse(a).ok()).find(|a| wallets.contains(a))
            };
            let address = match &own {
                Some(o) if o.wallets == wallets => Some(o.address),
                _ => account_grant(core, &wallets)
                    .map(|(_, g)| g.grant.account)
                    .or_else(proof)
                    .or_else(|| wallets.first().copied()),
            }?;
            Some(AccountHere { address, wallets, keys })
        })
        .collect();
    // The account as kept stays first on a day it
    // doesn't count while another does, when own_account names that one.
    let kept = kept_wallets(core);
    let first = out
        .iter()
        .find(|a| a.wallets.iter().any(|w| kept.contains(w)))
        .or_else(|| out.iter().find(|a| own.as_ref().is_some_and(|o| o.wallets == a.wallets)))
        .map(|a| a.wallets.clone());
    out.sort_by_key(|a| (first.as_ref() != Some(&a.wallets), a.address));
    out
}

/// 0.31.7, the family pack: the refusal when making this computer's keys
/// `moving` serve `account` (with none, a new key made for it) would bring
/// one more account than [`MAX_ACCOUNTS`] here; `None` when it wouldn't:
/// the account is here already, there is room, or the keys only move from
/// an account they leave. Every way a key gets an account checks it: a
/// key made for one, its join code, an authorization drafted for it. It
/// counts the accounts as the keys' records say them, the proofs made
/// since this start included (`Core::proofs`), which the key list shows
/// only after a restart.
pub fn past_the_most(core: &Core, account: &Address, moving: &[B32]) -> Option<String> {
    let today = crate::core::day_of(core.now);
    let mut keys = key_accounts_by(core, today, true);
    let before: BTreeSet<Vec<Address>> = keys.values().cloned().collect();
    let theirs = wallets_with(core, account);
    for k in moving {
        keys.insert(*k, theirs.clone());
    }
    let mut after: BTreeSet<Vec<Address>> = keys.values().cloned().collect();
    after.insert(theirs);
    (after.len() > MAX_ACCOUNTS && after.len() > before.len()).then(|| {
        format!(
            "This computer signs for {} identities, the most for one computer. Remove one in Keys first.",
            before.len()
        )
    })
}

/// 0.31.7, the family pack: whether the key list shows this computer
/// signing for two or more accounts with `key` (just made) serving
/// `account`. Only then does the list show a new key's account at once
/// (`GenerateKey`: another account added); a one-account install's list
/// stays as rc.26's until a restart. The proofs made since the start
/// (`Core::proofs`) don't count here: only [`past_the_most`] reads them.
pub fn several_with(core: &Core, account: &Address, key: &B32) -> bool {
    // Before the node knows which wallets make an account, a second wallet
    // of the one account would read as another account (as in
    // [`accounts_here`]).
    if !membership_known(core) {
        return false;
    }
    let today = crate::core::day_of(core.now);
    let mut keys = key_accounts(core, today);
    keys.insert(*key, wallets_with(core, account));
    keys.into_values().collect::<BTreeSet<_>>().len() >= 2
}

/// The address each local key's account goes by ([`accounts_here`]),
/// served as `KeyView::account`: empty with one account.
pub fn key_account_names(core: &Core, today: u32) -> BTreeMap<B32, Address> {
    accounts_here(core, today).into_iter().flat_map(|a| a.keys.into_iter().map(move |k| (k, a.address))).collect()
}

/// The most accounts the page and the CLI add to one computer, each its
/// own key here. A computer set up with more before keeps
/// signing for all of them; it is a product rule, not the protocol's.
pub const MAX_ACCOUNTS: usize = node_api::status::MAX_ACCOUNTS;

/// The keys of this computer's account on its other computers, by keyId,
/// each with its 48-byte public key: every key that the account's
/// authorization lists, as resolution picks it now or among those in force
/// today ([`account_grant`], [`account_grant_where`]), and that this
/// computer doesn't hold. One list for Keys' account keys (`api.rs`) and
/// OTHER_KEY_STOPPED (`crate::other_keys`, rc.27).
pub fn other_keys(core: &Core, today: u32) -> BTreeMap<B32, [u8; 48]> {
    let own: BTreeSet<B32> = core.key_ids.iter().copied().collect();
    let mut keys: BTreeMap<B32, [u8; 48]> = BTreeMap::new();
    let accounts: Vec<Vec<Address>> =
        own_account(core, today).map(|o| std::iter::once(o.wallets).chain(o.others).collect()).unwrap_or_default();
    for wallets in &accounts {
        let newest = account_grant(core, wallets);
        let in_force = account_grant_where(core, wallets, |hash, _| {
            crate::standing::grant_day(core, hash).is_some_and(|d| d <= today)
        });
        for (_, g) in newest.into_iter().chain(in_force) {
            for k in &g.grant.keys {
                let id = k.pubkey.key_id();
                if !own.contains(&id) {
                    keys.entry(id).or_insert_with(|| k.pubkey.to_bytes());
                }
            }
        }
    }
    keys
}

/// Keeps this computer's account's wallets in the settings book (the
/// account as last kept, [`own_account`]'s fallback while no key here
/// counts), once the node knows which wallets make an account. Each pass.
///
/// The first time it keeps an account (rc.26, an upgrade from rc.25, whose
/// join codes and grants submitted elsewhere left no trace here), the
/// wallets of every account this computer's keys count for or are
/// authorized for count as ones this computer authorizes for
/// ([`crate::books::Settings::authorizing`]), so no unknown-account
/// warning follows the upgrade.
pub fn remember(core: &mut Core, today: u32) {
    if !membership_known(core) {
        return;
    }
    let Some(own) = own_account(core, today) else { return };
    let mut wallets: BTreeSet<String> = own.wallets.iter().map(ToString::to_string).collect();
    if core.settings.own_wallets.is_empty() && !wallets.is_empty() {
        // Every account this computer's keys count for or are authorized
        // for, not only the one shown.
        let now = core.now;
        for w in own.wallets.iter().chain(own.others.iter().flatten()) {
            core.settings.authorizing.entry(w.to_string()).or_insert(now);
        }
    }
    // 0.31.7, the family pack: while the account as kept still has a key
    // here, it stays the account as kept, whichever account another key
    // brought in (a key made for it, a key copied in, a grant submitted
    // here); only its own wallets move with it. Once none of its keys is
    // left here (Remove, a move), the account most recently authorized
    // here among those with a key here takes its place.
    let kept = kept_wallets(core);
    let groups: Vec<Vec<Address>> = key_accounts(core, today).into_values().collect();
    let has_key = |ws: &BTreeSet<Address>| groups.iter().any(|g| g.iter().any(|w| ws.contains(w)));
    if !kept.is_empty() && !groups.is_empty() {
        if !has_key(&kept) {
            let sub = submitted_here(core);
            let newest = |g: &&Vec<Address>| g.iter().filter_map(|w| sub.get(w)).copied().max().unwrap_or(0);
            if let Some(g) = groups.iter().max_by_key(newest) {
                wallets = g.iter().map(ToString::to_string).collect();
            }
        } else if groups.len() >= 2 && !own.wallets.iter().any(|w| kept.contains(w)) {
            return;
        }
    }
    if wallets != core.settings.own_wallets {
        core.settings.own_wallets = wallets;
        core.dirty.settings = true;
        core.changed = true;
    }
}

/// The account as kept (`Settings::own_wallets`), parsed.
fn kept_wallets(core: &Core) -> BTreeSet<Address> {
    core.settings.own_wallets.iter().filter_map(|s| Address::parse(s).ok()).collect()
}

/// Records `wallet` as one whose authorization was submitted here, or a
/// join code made for, at `now` ([`crate::books::Settings::authorizing`]).
/// Its account (once the node knows the wallets that make one) is the
/// account as kept from now on: [`own_account`]'s fallback while no key
/// of this computer counts.
pub fn record_authorizing(core: &mut Core, wallet: &Address, now: u64) {
    let at = core.settings.authorizing.entry(wallet.to_string()).or_insert(0);
    if *at < now {
        *at = now;
    }
    // 0.31.7, the family pack: another account beside the account as kept,
    // while that one still has a key here, leaves it the account as kept
    // (a key made for another account, its grant submitted here); a move
    // retires the old key, and [`remember`] then takes this one.
    let kept = kept_wallets(core);
    let theirs = wallets_with(core, wallet);
    let today = crate::core::day_of(core.now);
    let beside = !kept.is_empty()
        && !theirs.iter().any(|w| kept.contains(w))
        && key_accounts(core, today).values().any(|g| g.iter().any(|w| kept.contains(w)));
    if membership_known(core) && !beside {
        core.settings.own_wallets = theirs.iter().map(ToString::to_string).collect();
    }
    core.dirty.settings = true;
    core.changed = true;
}

/// The wallets that left this computer's account and whose held grants
/// list `key`, the one with the newest such grant first.
pub fn departed_listing(core: &Core, own: &OwnAccount, key: &B32) -> Vec<Address> {
    let mut gs: Vec<(u64, u64, Address)> = core
        .grants
        .book
        .grants_listing(key)
        .filter(|g| own.departed.contains(&g.wallet()))
        .map(|g| (g.grant().ref_block_number, g.grant().auth_version, g.wallet()))
        .collect();
    gs.sort_by(|a, b| b.cmp(a));
    let mut out: Vec<Address> = Vec::new();
    for (_, _, w) in gs {
        if !out.contains(&w) {
            out.push(w);
        }
    }
    out
}

/// Whether `key` was listed by a grant held here, and the authorization of
/// none of this computer's accounts lists it now: its own account's
/// ([`OwnAccount::grant`]) and another's ([`OwnAccount::others`]). Replaced
/// by a newer authorization, or listed only by a wallet that left: it can't
/// count for the account again without a new authorization, and the page
/// offers to retire it. A void authorization of the account's (two
/// different grants of a wallet's newest number) that lists the key keeps
/// it listed: signing again is the step, not a new key.
pub fn unlisted(core: &Core, own: &OwnAccount, key: &B32) -> bool {
    if core.grants.book.grants_listing(key).next().is_none() {
        return false;
    }
    let lists = |g: &HeldGrant| g.grant.keys.iter().any(|k| k.pubkey.key_id() == *key);
    let in_grant = own.grant.and_then(|h| core.grants.held.get(&h)).is_some_and(lists)
        || own.others.iter().any(|ws| account_grant(core, ws).is_some_and(|(_, g)| lists(g)));
    let in_void = std::iter::once(&own.wallets).chain(&own.others).any(|ws| void_lists(core, ws, key));
    !in_grant && !in_void
}

/// Whether a wallet of `wallets` has two different grants of its newest
/// number (void, P53 §5.2) and one of them lists `key`.
fn void_lists(core: &Core, wallets: &[Address], key: &B32) -> bool {
    wallets.iter().any(|w| {
        let mine: Vec<&HeldGrant> = core.grants.held.values().filter(|g| g.grant.account == *w).collect();
        let Some(top) = mine.iter().map(|g| g.grant.auth_version).max() else { return false };
        let at: Vec<&&HeldGrant> = mine.iter().filter(|g| g.grant.auth_version == top).collect();
        at.len() > 1 && at.iter().any(|g| g.grant.keys.iter().any(|k| k.pubkey.key_id() == *key))
    })
}

/// Whether only wallets that left this computer's account list `key`: it
/// is [`unlisted`] and one of them does ([`departed_listing`]).
pub fn departed_only(core: &Core, own: &OwnAccount, key: &B32) -> bool {
    unlisted(core, own, key) && !departed_listing(core, own, key).is_empty()
}

/// The wallets of an account a key counts for on today's list: those the
/// list weighed it with, and those in it now ([`wallets_with`]).
fn counted_wallets(core: &Core, acct: &protocol::grants::ResolvedAccount) -> Vec<Address> {
    let mut ws = wallets_with(core, &acct.wallet);
    for w in acct.wallets.iter().chain([&acct.wallet]) {
        if !ws.contains(w) {
            ws.push(*w);
        }
    }
    ws
}

/// rc.26: the wallet whose authorization counts `key` on today's list for
/// an account this computer doesn't know: not its own account, and holding
/// none of the wallets whose grants were submitted here or join codes made
/// for ([`submitted_here`]; a wallet that left the account excepted).
/// `None` when it counts for a known one, doesn't count, or before any was:
/// then the account it counts for is the one this computer knows. A warning
/// only: signing goes on as before.
pub fn unknown_account(core: &Core, own: Option<&OwnAccount>, key: &B32, today: u32) -> Option<Address> {
    let submitted = submitted_here(core);
    if submitted.is_empty() {
        return None;
    }
    let (acct, _) = core.cycles.get(&today)?.resolved.as_ref()?.key(key)?;
    let wallets = counted_wallets(core, acct);
    if own.is_some_and(|o| wallets.iter().any(|w| o.holds(w))) {
        return None;
    }
    let known = |w: &Address| submitted.contains_key(w) && !own.is_some_and(|o| o.departed.contains(w));
    if wallets.iter().any(known) {
        return None;
    }
    Some(acct.wallet)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(i: u8) -> Address {
        Address([i; 20])
    }

    fn set(ws: &[u8]) -> BTreeSet<Address> {
        ws.iter().map(|i| w(*i)).collect()
    }

    fn cand(ws: &[u8], tdh: u64) -> Candidate {
        Candidate { wallets: ws.iter().map(|i| w(*i)).collect(), tdh, ..Candidate::default() }
    }

    /// While no key of this computer counts: the part of the account as kept
    /// holding most of its wallets, then the richer of parts holding as
    /// many.
    #[test]
    fn the_account_as_kept_goes_on_by_its_wallets_then_tdh() {
        assert_eq!(choose(&[cand(&[1], 1_000), cand(&[2], 100)], &set(&[1, 2])), Some(0));
        assert_eq!(choose(&[cand(&[3], 5_000), cand(&[1, 2], 100)], &set(&[1, 2])), Some(1), "two of its wallets");
        assert_eq!(choose(&[cand(&[1, 7], 100)], &set(&[1, 2])), Some(0), "a wallet that just joined");
    }

    /// Parts alike in wallets kept and TDH, or nothing kept: a key counting
    /// for it, then the newest grant submitted here, then its authorization
    /// listing a key here, TDH and its authorization's rank.
    #[test]
    fn otherwise_the_rules_choose() {
        let a = Candidate { counts_today: true, ..cand(&[1], 500) };
        assert_eq!(choose(&[cand(&[2], 500), a], &set(&[1, 2])), Some(1), "an even split");
        let b = Candidate { counts_today: true, submitted: 20, ..cand(&[3], 100) };
        let c = Candidate { counts_today: true, submitted: 10, ..cand(&[4], 9_000) };
        assert_eq!(choose(&[c, b], &set(&[])), Some(1), "the newest submitted here");
        let listed = Candidate { lists_local: true, ..cand(&[5], 100) };
        assert_eq!(choose(&[cand(&[6], 9_000), listed], &set(&[])), Some(1));
        let newer = Candidate { rank: Some((90, 2)), ..cand(&[7], 100) };
        let older = Candidate { rank: Some((80, 3)), ..cand(&[8], 100) };
        assert_eq!(choose(&[older, newer], &set(&[])), Some(1), "by block, then number");
        assert_eq!(choose(&[], &set(&[1])), None);
    }

    /// 0.31.7, the family pack: among accounts whose keys here count, the
    /// account as kept goes before the one submitted here last, so another
    /// account added beside it doesn't become the first; a split, whose
    /// parts both hold it, goes on by the newest submitted.
    #[test]
    fn among_counting_accounts_the_kept_one_comes_before_the_newest_submitted() {
        let kept = Candidate { counts_today: true, kept: true, submitted: 10, ..cand(&[1], 100) };
        let added = Candidate { counts_today: true, submitted: 20, ..cand(&[2], 9_000) };
        assert_eq!(choose(&[added.clone(), kept.clone()], &set(&[])), Some(1));
        let part = Candidate { counts_today: true, kept: true, submitted: 30, ..cand(&[3], 100) };
        assert_eq!(choose(&[kept, part, added], &set(&[])), Some(1), "a split: the newest submitted");
    }
}
