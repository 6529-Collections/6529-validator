//! Slices (P53 §6.4) and the roster (P53 §6.2, §6.5).
//!
//! ```text
//! rosterLeaf = H("6529.TdhRosterLeaf.v1", uint8 4, bytes32 keyId,
//!                uint64 weight, bytes32 cid, bytes32 grantHash)
//! rosterRoot = H("6529.TdhRosterRoot.v1", uint64 n, bytes32 topHash,
//!                uint64 W)                       # LT-sum, P28 §3.4
//! ```
//!
//! Roster_N is every key of every live account with positive weight that is
//! not excluded, each weighing its slice of the account's capped weight.
//!
//! - **Live** (P53 §6.2). An account is live for N when its grant resolved
//!   for N keeps at least one key valid after the no-pool rule (§5.3; a
//!   [`Resolved`] account lists only those), and one of its keys voted in
//!   the lease window ([`LeaseBook::is_live`]). An account whose keys are all
//!   pooled has nothing to carry its weight to W, so it enters neither the
//!   water-fill nor W: counted, it could put another party above 19.99% of
//!   W (the example in `cap`'s documentation).
//! - **Slices** (P53 §6.4). An account's counted weight `a` is divided over
//!   its valid keys pro rata to their shares by largest remainder
//!   ([`slices`]), ties to the lower keyId, so the slices add up to `a` and
//!   W is exactly the counted total: the cap's 19.99% bound then holds on W
//!   (see `cap`). Keys dropped by the no-pool rule are not in the divisor.
//!   A key whose slice is zero is left out.
//! - **Admission** ([`admit`]). A Roster object holds at most
//!   `ROSTER_ENTRIES_MAX` keys. If the live accounts have more valid keys
//!   than that, accounts are admitted by descending TDH(N-1), ties by
//!   ascending cid, until the next would not fit; the rest are not
//!   registered this cycle. This runs before the cap, so the cap and W see
//!   only admitted accounts, and every built roster encodes.
//! - **Excluded accounts** ([`listed_exclusions`]). A certificate lists at
//!   most `CERT_EXCLUDED_MAX` excluded cids: if more are excluded, those
//!   with the most TDH(N-1), ties by ascending cid, so every built
//!   certificate encodes.

use crate::cap::{apportion, cap_accounts, GroupSet};
use crate::exclusion::ExclusionBook;
use crate::grants::Resolved;
use crate::lease::LeaseBook;
use crate::messages::{Roster, RosterEntry};
use crate::schema::{CERT_EXCLUDED_MAX, ROSTER_ENTRIES_MAX};
use commit::abi::Abi;
use commit::tree::sum_root;
use keys::tags::{KEY_TYPE_BLS12_381, TDH_ROSTER_LEAF, TDH_ROSTER_ROOT};
use keys::{Address, B32};
use std::collections::{BTreeMap, BTreeSet};

/// `rosterLeaf` (P53 §6.5).
pub fn roster_leaf(key_id: &B32, weight: u64, cid: &B32, grant_hash: &B32) -> B32 {
    Abi::tagged(TDH_ROSTER_LEAF)
        .uint(KEY_TYPE_BLS12_381 as u64)
        .bytes32(key_id)
        .uint(weight)
        .bytes32(cid)
        .bytes32(grant_hash)
        .hash()
}

/// `(rosterRoot, W)` over entries in roster order (P53 §6.5). Fails on a zero
/// weight or a total above `uint64`, which no valid roster has.
pub fn roster_root(entries: &[RosterEntry]) -> Result<(B32, u64), String> {
    let leaves: Vec<(B32, u64)> = entries.iter().map(|e| (e.leaf(), e.weight)).collect();
    sum_root(TDH_ROSTER_ROOT, &leaves)
}

/// The slices of an account's counted weight `a` over its keys' shares, in
/// the order given (callers pass ascending keyId): `floor(a * share_k / sum
/// of shares)` each, and the remainder, fewer units than keys, one each to
/// the largest fractions (P53 §6.4, by largest remainder; see the module
/// documentation). They add up to `a`.
pub fn slices(a: u64, shares: &[u16]) -> Vec<u64> {
    apportion(a, &shares.iter().map(|&s| s as u64).collect::<Vec<_>>())
}

/// The accounts admitted to a roster of at most `max_keys` keys, from
/// `(cid, TDH(N-1), valid keys)`: all of them if their keys fit, otherwise
/// by descending TDH, ties by ascending cid, up to the first that would not
/// fit.
pub fn admit(accounts: &[(B32, u64, usize)], max_keys: usize) -> BTreeSet<B32> {
    let mut order: Vec<&(B32, u64, usize)> = accounts.iter().collect();
    order.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut used = 0usize;
    let mut out = BTreeSet::new();
    for (cid, _, keys) in order {
        if used + keys > max_keys {
            break;
        }
        used += keys;
        out.insert(*cid);
    }
    out
}

/// The excluded cids a certificate lists, ascending: all of them if at
/// most `max`, otherwise the `max` with the most TDH(N-1), ties by
/// ascending cid.
pub fn listed_exclusions(excluded: &[B32], tdh: &BTreeMap<B32, u64>, max: usize) -> Vec<B32> {
    let mut v: Vec<B32> = excluded.to_vec();
    v.sort();
    v.dedup();
    if v.len() > max {
        v.sort_by(|a, b| {
            let (ta, tb) = (tdh.get(a).copied().unwrap_or(0), tdh.get(b).copied().unwrap_or(0));
            tb.cmp(&ta).then(a.cmp(b))
        });
        v.truncate(max);
        v.sort();
    }
    v
}

/// What a node knows when it builds Roster_N.
#[derive(Clone, Copy, Debug)]
pub struct RosterInputs<'a> {
    pub cycle_day: u32,
    /// The cycle root of N-1 the weights come from.
    pub weight_basis: B32,
    /// `final_(N-1)(c)` for every non-sink identity (P53 §6.1).
    pub identity_tdh: &'a BTreeMap<B32, u64>,
    /// The wallets of each identity in cycle N-1, for group membership.
    pub identity_wallets: &'a BTreeMap<B32, Vec<Address>>,
    /// The grants resolved for cycle N.
    pub resolved: &'a Resolved,
    pub lease: &'a LeaseBook,
    pub exclusions: &'a ExclusionBook,
    pub groups: &'a GroupSet,
}

/// Roster_N with what certificates need beyond the Roster object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterBuild {
    pub roster: Roster,
    pub root: B32,
    /// W: the sum of the slices.
    pub w: u64,
    pub cap_inactive: bool,
    /// Parties of the water-fill.
    pub parties: usize,
    /// Uncapped TDH(N-1) of the live accounts on the roster.
    pub raw_registered_tdh: u64,
    /// Each key's slice of its account's uncapped TDH.
    pub raw_slices: BTreeMap<B32, u64>,
    /// Each live account's counted (capped) weight.
    pub counted: BTreeMap<B32, u64>,
    /// Cids excluded in this cycle (P53 §13.1), and the identities that carry
    /// an exclusion through a member wallet (I5), ascending, at most
    /// `CERT_EXCLUDED_MAX` ([`listed_exclusions`]).
    pub excluded: Vec<B32>,
}

impl RosterBuild {
    pub fn cycle_day(&self) -> u32 {
        self.roster.cycle_day
    }
}

/// Build Roster_N (P53 §6.2-§6.5).
pub fn build_roster(inp: &RosterInputs<'_>) -> Result<RosterBuild, String> {
    build_roster_within(inp, ROSTER_ENTRIES_MAX)
}

/// [`build_roster`] with a key budget other than `ROSTER_ENTRIES_MAX`.
pub fn build_roster_within(inp: &RosterInputs<'_>, max_keys: usize) -> Result<RosterBuild, String> {
    let n = inp.cycle_day;
    let no_wallets = Vec::new();
    let wallets_of = |cid: &B32| inp.identity_wallets.get(cid).unwrap_or(&no_wallets);
    // VA8: keys barred for their account stay out, like pooled keys (a
    // resolution made with the book has none left; this keeps one made
    // before the latest bar from counting them).
    let valid_keys = |cid: &B32, acct: &crate::grants::ResolvedAccount| -> Vec<crate::grants::ResolvedKey> {
        acct.keys.iter().filter(|k| !inp.exclusions.is_barred(cid, wallets_of(cid), &k.key_id, n)).cloned().collect()
    };
    let mut candidates = Vec::new();
    for (cid, acct) in &inp.resolved.accounts {
        let w = inp.identity_tdh.get(cid).copied().unwrap_or(0);
        // P53 §6.2: live for N needs a key still valid after the no-pool
        // rule and the bars (the resolved keys are those) and a vote in the
        // lease window. Without a valid key the account is neither a party
        // of the water-fill nor in W (§6.3).
        let keys = valid_keys(cid, acct);
        let live = !keys.is_empty() && inp.lease.is_live(cid, n);
        // Excluded by its own incident or one its wallets carry (I5).
        if w == 0 || !live || inp.exclusions.excludes(cid, wallets_of(cid), n) {
            continue;
        }
        candidates.push((*cid, w, keys.len()));
    }
    let admitted = admit(&candidates, max_keys);
    let mut live = Vec::new();
    let mut raw_registered: u64 = 0;
    for (cid, w, _) in candidates.iter().filter(|c| admitted.contains(&c.0)) {
        let wallets = inp.identity_wallets.get(cid).cloned().unwrap_or_default();
        raw_registered = raw_registered.checked_add(*w).ok_or("raw registered TDH overflows uint64")?;
        live.push((*cid, *w, wallets));
    }
    let cap = cap_accounts(&live, inp.groups);
    let mut entries = Vec::new();
    let mut raw_slices = BTreeMap::new();
    for (cid, raw, _) in &live {
        let acct = &inp.resolved.accounts[cid];
        let a = cap.counted.get(cid).copied().unwrap_or(0);
        let mut keys = valid_keys(cid, acct);
        keys.sort_by_key(|k| k.key_id);
        let shares: Vec<u16> = keys.iter().map(|k| k.share).collect();
        let (counted, raw) = (slices(a, &shares), slices(*raw, &shares));
        for ((k, s), r) in keys.iter().zip(counted).zip(raw) {
            if s == 0 {
                continue;
            }
            raw_slices.insert(k.key_id, r);
            entries.push(RosterEntry {
                key_id: k.key_id,
                pubkey: k.pubkey,
                cid: *cid,
                weight: s,
                grant_hash: acct.grant_hash,
            });
        }
    }
    entries.sort_by_key(|e| e.key_id);
    let (root, w) = roster_root(&entries)?;
    // The excluded accounts, and the identities that carry an exclusion
    // through a member wallet (I5).
    let mut excluded = inp.exclusions.excluded_at(n);
    excluded.extend(inp.exclusions.carried_exclusions(inp.identity_wallets, n));
    Ok(RosterBuild {
        roster: Roster { cycle_day: n, weight_basis: inp.weight_basis, entries },
        root,
        w,
        cap_inactive: cap.cap_inactive,
        parties: cap.parties,
        raw_registered_tdh: raw_registered,
        raw_slices,
        counted: cap.counted,
        excluded: listed_exclusions(&excluded, inp.identity_tdh, CERT_EXCLUDED_MAX),
    })
}

/// The build of `roster`, a Roster object this node built before for a
/// cycle whose books have changed since, made again for the certificates it
/// made on it (AGREE-02, rc.8: a restart builds the roster of a certified
/// cycle again from the books, which a late grant or lease can have
/// changed, while its FINAL certificate stays on the roster it was made
/// on). Superseding such a certificate, or checking a vote fetched to
/// subtract from it, needs the build it was made on, not the one built
/// since.
///
/// The entries, `rosterRoot` and `W` are the Roster object's. What a
/// certificate needs beyond it is `cert`'s, a certificate this node made on
/// that roster, whose fields its build gave: `CAP_INACTIVE`,
/// `rawRegisteredTDH` and the excluded accounts. Each account's counted
/// weight is the sum of its slices. Each key's raw slice is its account's
/// uncapped TDH (`identity_tdh`, the weights of N-1 the roster was built
/// with) split over the account's keys on the roster as [`build_roster`]
/// splits it: by largest remainder over their shares (`share`, from the
/// grant each entry names), or over their slices for an account a share is
/// not known for. That is the original split unless the account had a
/// valid key whose slice was zero, which the roster leaves out; then only
/// `rawSignedTDH` can differ, by the raw slice of that key. `parties` is not
/// kept on the roster, and is 0 here; no certificate reads it.
///
/// # Errors
///
/// A roster whose root cannot be computed, or that is not `cert`'s.
pub fn build_from_roster(
    roster: Roster,
    cert: &crate::messages::Certificate,
    identity_tdh: &BTreeMap<B32, u64>,
    share: impl Fn(&RosterEntry) -> Option<u16>,
) -> Result<RosterBuild, String> {
    let (root, w) = roster_root(&roster.entries)?;
    if root != cert.roster_root || roster.cycle_day != cert.cycle_day {
        return Err("the certificate is not on this roster".into());
    }
    let mut by_account: BTreeMap<B32, Vec<&RosterEntry>> = BTreeMap::new();
    for e in &roster.entries {
        by_account.entry(e.cid).or_default().push(e);
    }
    let mut counted = BTreeMap::new();
    let mut raw_slices = BTreeMap::new();
    for (cid, keys) in &by_account {
        counted.insert(*cid, keys.iter().fold(0u64, |a, e| a.saturating_add(e.weight)));
        let raw = identity_tdh.get(cid).copied().unwrap_or(0);
        let shares: Option<Vec<u64>> = keys.iter().map(|e| share(e).map(u64::from)).collect();
        let parts = shares.unwrap_or_else(|| keys.iter().map(|e| e.weight).collect());
        for (e, r) in keys.iter().zip(apportion(raw, &parts)) {
            raw_slices.insert(e.key_id, r);
        }
    }
    Ok(RosterBuild {
        roster,
        root,
        w,
        cap_inactive: cert.has(crate::messages::flags::CAP_INACTIVE),
        parties: 0,
        raw_registered_tdh: cert.raw_registered_tdh,
        raw_slices,
        counted,
        excluded: cert.excluded_accounts.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slices_add_up_to_the_counted_weight() {
        // 1000 over shares 1, 1, 1: 333 each and the remainder unit to the
        // first key (ascending keyId breaks the tie).
        assert_eq!(slices(1000, &[1, 1, 1]), vec![334, 333, 333]);
        // Shares 7000 / 3000 of 10.
        assert_eq!(slices(10, &[7_000, 3_000]), vec![7, 3]);
        // A zero slice is possible and leaves the key off the roster.
        assert_eq!(slices(1, &[1; 16]).iter().filter(|&&s| s == 0).count(), 15);
        assert_eq!(slices(u64::MAX, &[10_000]), vec![u64::MAX]);
        // Fifteen units would have been dropped by flooring.
        assert_eq!(slices(31, &[1; 16]).iter().sum::<u64>(), 31);
    }

    #[test]
    fn admission_by_descending_tdh_within_the_key_budget() {
        let a = |i: u8, w: u64, k: usize| ([i; 32], w, k);
        let accts = [a(1, 100, 4), a(2, 300, 8), a(3, 200, 4), a(4, 200, 2), a(5, 50, 1)];
        // Everything fits.
        assert_eq!(admit(&accts, 19).len(), 5);
        // 2 (8 keys), then 3 and 4 tie at 200 (cid 3 first): 8 + 4 + 2 = 14;
        // 1 needs 4 more and stops the admission, so 5 is out too.
        let got: Vec<u8> = admit(&accts, 16).iter().map(|c| c[0]).collect();
        assert_eq!(got, vec![2, 3, 4]);
        assert!(admit(&accts, 7).is_empty());
    }

    #[test]
    fn listed_exclusions_keep_the_heaviest() {
        let tdh: BTreeMap<B32, u64> = (1u8..=5).map(|i| ([i; 32], 10 * i as u64)).collect();
        let ex: Vec<B32> = (1u8..=6).map(|i| [i; 32]).collect();
        assert_eq!(listed_exclusions(&ex, &tdh, 6), ex);
        // [6; 32] has no TDH entry: zero.
        let got: Vec<u8> = listed_exclusions(&ex, &tdh, 3).iter().map(|c| c[0]).collect();
        assert_eq!(got, vec![3, 4, 5]);
    }

    #[test]
    fn leaf_matches_hand_built_words() {
        use commit::abi::{tag, word_u128};
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag("6529.TdhRosterLeaf.v1"));
        buf.extend_from_slice(&word_u128(4));
        buf.extend_from_slice(&[1; 32]);
        buf.extend_from_slice(&word_u128(500));
        buf.extend_from_slice(&[2; 32]);
        buf.extend_from_slice(&[3; 32]);
        assert_eq!(roster_leaf(&[1; 32], 500, &[2; 32], &[3; 32]), keys::keccak256(&buf));
    }
}
