//! VA8 (D144) and I5 (G11) over real grants: an account returns from
//! exclusion only with a new grant of keys never in the excluded grant, and
//! an exclusion follows the account's wallets across a consolidation change.
//!
//! The rule (the network's G13 text): from an incident's start `e`, every key
//! of the grant that the named cycle's roster lists for the account is
//! barred for that account for good, invalid like a pooled key (P53 §5.3);
//! an account whose resolved grant keeps no valid key is not live.

mod common;

use commit::tdh::cid;
use common::{bls, grant, vote_sig, wallet};
use keys::bls::SecretKey;
use keys::digests::SourceClass;
use keys::{keccak256, Address, B32};
use protocol::cap::GroupSet;
use protocol::exclusion::{grant_keys_of, ExclusionBook, FaultAccount, Recorded};
use protocol::grants::{resolve_cycle, resolve_cycle_with, validate_grant, GrantBook, Resolved};
use protocol::lease::LeaseBook;
use protocol::messages::Vote;
use protocol::roster::{build_roster, RosterBuild, RosterInputs};
use protocol::votes::{validate_vote, VoteError};
use protocol::window::Window;
use std::collections::BTreeMap;

const N: u32 = 20_800;

struct World {
    rd: B32,
    nid: B32,
    book: GrantBook,
    tdh: BTreeMap<B32, u64>,
    wallets: BTreeMap<B32, Vec<Address>>,
    lease: LeaseBook,
}

impl World {
    fn new() -> Self {
        let mut w = World {
            rd: keys::provisional::registry_domain(),
            nid: keys::provisional::network_id(),
            book: GrantBook::new(),
            tdh: BTreeMap::new(),
            wallets: BTreeMap::new(),
            lease: LeaseBook::new(),
        };
        // Six other accounts, live throughout, so the cap is active.
        for i in 0..6 {
            let (s, a) = wallet(&format!("bars other {i}"));
            let k = bls(&format!("bars other key {i}"));
            let c = w.identity(&[a], 1_000);
            w.grant(&s, 1, 10, &[(&k, 1)]);
            for d in N - 1..N + 900 {
                w.lease.record(c, d);
            }
        }
        w
    }

    /// An identity of `wallets` (sorted here) with TDH `tdh`.
    fn identity(&mut self, wallets: &[Address], tdh: u64) -> B32 {
        let mut ws = wallets.to_vec();
        ws.sort();
        let c = cid(&ws).unwrap();
        self.tdh.insert(c, tdh);
        self.wallets.insert(c, ws);
        c
    }

    /// Drops an identity (its wallets consolidated elsewhere).
    fn forget(&mut self, c: &B32) {
        self.tdh.remove(c);
        self.wallets.remove(c);
    }

    fn grant(&mut self, secret: &[u8; 32], version: u64, ref_block: u64, keys: &[(&SecretKey, u16)]) -> B32 {
        let g = grant(secret, version, ref_block, keys, &self.rd);
        let v = validate_grant(&g, &self.rd, true).unwrap();
        let h = v.grant_hash();
        self.book.insert(v);
        h
    }

    fn resolve(&self, day: u32, ex: &ExclusionBook) -> Resolved {
        resolve_cycle_with(&self.book, day, &self.wallets, 1_000, ex)
    }

    fn roster(&self, day: u32, resolved: &Resolved, ex: &ExclusionBook) -> RosterBuild {
        build_roster(&RosterInputs {
            cycle_day: day,
            weight_basis: [5; 32],
            identity_tdh: &self.tdh,
            identity_wallets: &self.wallets,
            resolved,
            lease: &self.lease,
            exclusions: ex,
            groups: &GroupSet::none(),
        })
        .unwrap()
    }

    /// `sk`'s vote for `day`, received in its window.
    fn vote(&self, sk: &SecretKey, day: u32, resolved: &Resolved, ex: &ExclusionBook) -> Result<B32, VoteError> {
        let root = keccak256(format!("bars root {day}").as_bytes());
        let key_id = sk.public_key().key_id();
        let grant_hash = resolved
            .by_key
            .get(&key_id)
            .or(resolved.barred.get(&key_id))
            .map(|c| resolved.accounts[c].grant_hash)
            .unwrap_or_default();
        let v = Vote {
            cycle_day: day,
            cycle_root: root,
            source_class: SourceClass::Verified,
            key_id,
            grant_hash,
            signature: vote_sig(sk, &self.nid, day, &root, SourceClass::Verified),
        };
        let window = Window::normal(day);
        validate_vote(&v, &self.nid, &window, resolved, ex, window.opens + 600).map(|a| a.cid())
    }
}

fn kid(sk: &SecretKey) -> B32 {
    sk.public_key().key_id()
}

/// A double vote by `k1` proven in N: incident at N, excluded N+1 to N+30.
/// The bar covers both keys of the grant N's roster lists for the account.
fn excluded_account() -> (World, ExclusionBook, [u8; 32], Vec<Address>, B32, [SecretKey; 2]) {
    let mut w = World::new();
    let (secret, wa) = wallet("bars thief");
    let (_, wa2) = wallet("bars thief second");
    let members = vec![wa, wa2];
    let a = w.identity(&members, 5_000);
    let (k1, k2) = (bls("bars k1"), bls("bars k2"));
    w.grant(&secret, 1, 10, &[(&k1, 6_000), (&k2, 4_000)]);
    for d in N - 1..=N {
        w.lease.record(a, d);
    }
    let mut ex = ExclusionBook::new();
    let rn = w.resolve(N, &ex);
    let roster_n = w.roster(N, &rn, &ex);
    assert_eq!(roster_n.roster.entries.iter().filter(|e| e.cid == a).count(), 2);
    let mut barred = vec![kid(&k1), kid(&k2)];
    barred.sort();
    assert_eq!(grant_keys_of(&roster_n.roster, &a, &w.book), barred);
    let fa = FaultAccount { grant_keys: barred, wallets: w.wallets[&a].clone() };
    let r = ex.record_with(a, kid(&k1), N, N, &fa);
    assert!(matches!(r, Recorded::Opened(i) if i.starts == N + 1 && i.length == 30));
    (w, ex, secret, members, a, [k1, k2])
}

#[test]
fn the_excluded_grant_s_keys_are_barred_from_the_start_of_the_exclusion_for_good() {
    let (mut w, mut ex, secret, _, a, [k1, k2]) = excluded_account();
    // Before e the keys count; from e they are barred.
    assert!(!ex.is_barred(&a, &w.wallets[&a], &kid(&k2), N));
    assert!(ex.is_barred(&a, &w.wallets[&a], &kid(&k2), N + 1));
    assert_eq!(w.vote(&k2, N, &w.resolve(N, &ex), &ex), Ok(a));
    // During the exclusion the account is out, whatever its keys.
    let r = w.resolve(N + 5, &ex);
    assert_eq!(w.vote(&k2, N + 5, &resolve_cycle(&w.book, N + 5, &w.wallets, 1_000), &ex), Err(VoteError::Excluded));
    assert!(r.accounts[&a].keys.is_empty());
    // After the exclusion, with the old grant only: both keys stay barred,
    // like pooled keys. The account keeps no valid key, so it is not live
    // and not on the roster, even with a vote in its lease window.
    let after = N + 31;
    w.lease.record(a, after);
    let r = w.resolve(after, &ex);
    assert!(r.accounts[&a].keys.is_empty());
    assert_eq!(r.barred.get(&kid(&k1)), Some(&a));
    assert_eq!(r.barred.get(&kid(&k2)), Some(&a));
    assert!(!r.by_key.contains_key(&kid(&k2)));
    assert_eq!(w.vote(&k2, after, &r, &ex), Err(VoteError::NotGranted));
    let b = w.roster(after, &r, &ex);
    assert!(!b.roster.entries.iter().any(|e| e.cid == a));
    assert!(!b.counted.contains_key(&a), "not a party of the water-fill");
    // A resolution made without the book still keeps the barred keys out
    // of the roster and the votes (the book is checked again there).
    let stale = resolve_cycle(&w.book, after, &w.wallets, 1_000);
    assert_eq!(stale.accounts[&a].keys.len(), 2);
    assert_eq!(w.vote(&k2, after, &stale, &ex), Err(VoteError::NotGranted));
    assert!(!w.roster(after, &stale, &ex).roster.entries.iter().any(|e| e.cid == a));
    // A new grant of a fresh key brings the account back.
    let k3 = bls("bars k3");
    w.grant(&secret, 2, 20, &[(&k3, 1)]);
    let r = w.resolve(after, &ex);
    assert_eq!(r.accounts[&a].keys.iter().map(|k| k.key_id).collect::<Vec<_>>(), vec![kid(&k3)]);
    assert_eq!(w.vote(&k3, after, &r, &ex), Ok(a));
    let b = w.roster(after, &r, &ex);
    let on: Vec<B32> = b.roster.entries.iter().filter(|e| e.cid == a).map(|e| e.key_id).collect();
    assert_eq!(on, vec![kid(&k3)]);
    assert!(b.counted[&a] > 0);
    // A mixed grant: the old key stays barred, the fresh one counts and
    // carries the account's whole weight.
    let k4 = bls("bars k4");
    w.grant(&secret, 3, 30, &[(&k1, 5_000), (&k4, 5_000)]);
    let r = w.resolve(after, &ex);
    let acct = &r.accounts[&a];
    assert_eq!(acct.keys.iter().map(|k| k.key_id).collect::<Vec<_>>(), vec![kid(&k4)]);
    assert_eq!(acct.share_sum, 5_000);
    assert_eq!(w.vote(&k1, after, &r, &ex), Err(VoteError::NotGranted));
    assert_eq!(w.vote(&k4, after, &r, &ex), Ok(a));
    let b = w.roster(after, &r, &ex);
    let slices: u64 = b.roster.entries.iter().filter(|e| e.cid == a).map(|e| e.weight).sum();
    assert_eq!(slices, b.counted[&a]);
    // For good: the bars outlive the incident's record. A prune at its
    // last kept cycle drops the incident and the fault, not the bars.
    let kept = ex.incidents(&a)[0].kept_until();
    let count = ex.bar_count();
    ex.prune(kept);
    assert!(ex.incidents(&a).is_empty());
    assert!(!ex.is_void(N, &kid(&k1)));
    assert_eq!(ex.bar_count(), count);
    assert!(!ex.is_barred(&a, &w.wallets[&a], &kid(&k1), N));
    assert!(ex.is_barred(&a, &w.wallets[&a], &kid(&k1), kept + 1_000));
    assert!(ex.is_barred(&a, &w.wallets[&a], &kid(&k2), kept + 1_000));
    assert!(!ex.is_barred(&a, &w.wallets[&a], &kid(&k4), kept + 1_000));
}

#[test]
fn a_fault_the_book_ignores_bars_nothing() {
    let (w, mut ex, _, _, a, [k1, _]) = excluded_account();
    let other = bls("bars other key 0");
    let c = *w.tdh.keys().find(|c| **c != a).unwrap();
    let fa = FaultAccount { grant_keys: vec![kid(&other)], wallets: w.wallets[&c].clone() };
    // Names a cycle after its arrival: ignored, no bar.
    assert_eq!(ex.record_with(c, kid(&other), N + 3, N + 2, &fa), Recorded::AfterCurrent);
    assert!(!ex.is_barred(&c, &w.wallets[&c], &kid(&other), N + 900));
    // The account's other fault joins its incident; its bars start with it.
    let fa2 = FaultAccount { grant_keys: vec![kid(&k1), kid(&other)], wallets: w.wallets[&a].clone() };
    assert!(matches!(ex.record_with(a, kid(&k1), N + 2, N + 3, &fa2), Recorded::Joined(_)));
    assert!(ex.is_barred(&a, &w.wallets[&a], &kid(&other), N + 1));
}

/// I5 (G11): the excluded account re-consolidates (one wallet leaves, a new
/// one joins). Each identity holding a member wallet carries the exclusion
/// and the bars; an unrelated identity carries nothing.
#[test]
fn an_exclusion_follows_the_account_s_wallets() {
    let (mut w, ex, _, members, a, [k1, _]) = excluded_account();
    let (secret_new, wnew) = wallet("bars new member");
    // The thief's first wallet with a new one; the second wallet alone.
    w.forget(&a);
    let c1 = w.identity(&[members[0], wnew], 5_000);
    let c2 = w.identity(&[members[1]], 100);
    assert_ne!(c1, a);
    let k5 = bls("bars k5");
    w.grant(&secret_new, 1, 40, &[(&k5, 1), (&k1, 1)]);
    for d in N..N + 60 {
        w.lease.record(c1, d);
        w.lease.record(c2, d);
    }
    let during = N + 5;
    assert!(ex.excludes(&c1, &w.wallets[&c1], during));
    assert!(ex.excludes(&c2, &w.wallets[&c2], during));
    assert!(!ex.is_excluded(&c1, during), "not by its own cid");
    let r = w.resolve(during, &ex);
    assert_eq!(w.vote(&k5, during, &r, &ex), Err(VoteError::Excluded));
    let b = w.roster(during, &r, &ex);
    assert!(!b.roster.entries.iter().any(|e| e.cid == c1));
    // The certificate lists the old account and the identity carrying it
    // that is in this cycle's TDH (c2 has no grant, but it is excluded too).
    let mut listed = vec![a, c1, c2];
    listed.sort();
    assert_eq!(b.excluded, listed);
    // After the exclusion: back with the fresh key, never the barred one.
    let after = N + 31;
    let r = w.resolve(after, &ex);
    assert_eq!(r.accounts[&c1].keys.iter().map(|k| k.key_id).collect::<Vec<_>>(), vec![kid(&k5)]);
    assert_eq!(r.barred.get(&kid(&k1)), Some(&c1));
    assert_eq!(w.vote(&k5, after, &r, &ex), Ok(c1));
    let b = w.roster(after, &r, &ex);
    assert!(b.roster.entries.iter().any(|e| e.cid == c1 && e.key_id == kid(&k5)));
    assert!(b.excluded.is_empty());
    // An identity with none of the account's wallets carries nothing.
    let stranger = w.tdh.keys().copied().find(|c| ![a, c1, c2].contains(c)).unwrap();
    assert!(!ex.excludes(&stranger, &w.wallets[&stranger], during));
    assert!(!ex.is_barred(&stranger, &w.wallets[&stranger], &kid(&k1), after));
}
