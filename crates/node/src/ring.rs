//! A day's roster by account, for the certificate ring's popups
//! ([`node_api::ring`], `CycleDetail::accounts`).
//!
//! The list is built from what the day's record was built from, copied in
//! the same hold of the core lock as the record the detail serves, so the
//! page's checks against `record.certificate` hold at any moment and after
//! a restart:
//! - the roster the record's certificate is on (this node's roster for the
//!   day, one it built before the roster grew, a peer's, or one stored
//!   before a restart), else this node's own roster for the day;
//! - each of the record's certificates on that roster: its signers as the
//!   last certificate pass published them (`CycleMem::published`), else
//!   (after a restart) those of the certificates, held or stored, that
//!   give the record's own weights: signed weight, keys and each account's
//!   signed weight. The store keeps peers' FINAL certificates too; if two
//!   that fit name different signers, there is no list. A certificate on another roster (one of
//!   `record.other_roots`) gives no signers: the page checks only those
//!   on the record certificate's roster;
//! - for a result with no certificate in the record, the votes held;
//! - this node's own accounts as `CertificateView` counts them: the
//!   accounts its keys are on, on that roster.
//!
//! The store is read without the core lock (B110).

use crate::core::{signers_in, Core, CycleMem};
use crate::node::Shared;
use node_api::hex::{h32, parse32};
use node_api::ports::ObjectKind;
use node_api::ring::{order, RingAccount, RingLimit, RingSigned};
use node_api::types::IdentityWeights;
use node_api::B32;
use protocol::cap::GroupSet;
use protocol::ce::TopLevel;
use protocol::messages::{Certificate, Roster};
use protocol::roster::RosterBuild;
use protocol::Address;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The accounts for `day` from `snap`, a [`snapshot`] taken in the same
/// hold of the core lock as the record served beside them. Empty when this
/// node holds no roster for the day.
pub(crate) fn accounts(s: &Shared, day: u32, snap: Snap) -> Vec<RingAccount> {
    let nid = s.network.network_id;
    // The roster, read from the store when only stored.
    let fetched: Option<Arc<Roster>>;
    let (roster, list_root): (&Roster, B32) = match &snap.roster {
        Ok((h, r)) => (h.roster(), *r),
        Err(r) => {
            fetched = s.store.roster(r).ok().flatten().and_then(|b| Roster::decode(&b).ok()).map(Arc::new);
            match fetched.as_deref() {
                Some(x) => (x, *r),
                None => return vec![],
            }
        }
    };
    // Each record certificate's signers on this roster: published, else
    // the certificate, held or stored, that gives the record's counts.
    let mut signers = snap.votes;
    for want in &snap.record {
        if want.roster_root != list_root {
            signers.insert(want.root, BTreeSet::new());
            continue;
        }
        if let Some(set) = snap.published.get(&want.root) {
            signers.insert(want.root, set.clone());
            continue;
        }
        // Only after a restart, before the day's next certificate pass:
        // the certificate, held or stored, that gives the record's own
        // weights. Each that does is read, and if two of them name
        // different signers there is no list at all: the popups never name
        // the wrong account. More stored certificates than STORED_MAX: no
        // list either, rather than read without bound (B110).
        let stored = s.store.newest_objects(day, ObjectKind::Certificate, STORED_MAX + 1).unwrap_or_default();
        if stored.len() > STORED_MAX {
            return vec![];
        }
        let cands = snap
            .live
            .get(&want.root)
            .into_iter()
            .cloned()
            .chain(stored.iter().filter_map(|b| Certificate::decode(b).ok()))
            .filter(|x| x.root(&nid) == want.root)
            .map(|x| (x.roster_root, x.signed_weight, signers_in(&x, roster)));
        match choose(cands, want, roster, &snap.own_keys) {
            Choice::One(set) => {
                signers.insert(want.root, set);
            }
            Choice::None => {
                signers.insert(want.root, BTreeSet::new());
            }
            Choice::Ambiguous => return vec![],
        }
    }
    // The wallets the roster's grants name.
    let grants: BTreeSet<B32> = roster.entries.iter().map(|e| e.grant_hash).collect();
    let wallets: BTreeMap<B32, String> = {
        let core = s.lock();
        grants.iter().filter_map(|h| core.grants.book.get(h).map(|g| (*h, g.wallet().to_string()))).collect()
    };
    // The weights are known only for the roster they were built on.
    let weights = snap.weights.as_deref().filter(|w| w.weight_basis == roster.weight_basis);
    let inputs = Inputs {
        roster,
        signers: &signers,
        own_keys: &snap.own_keys,
        groups: &snap.groups,
        weights_known: weights.is_some(),
        wallet: &|e| wallets.get(&e.grant_hash).cloned().unwrap_or_default(),
        tdh: &|cid| weights.and_then(|w| w.identity_tdh.get(cid).copied()),
        wallets: &|cid| weights.and_then(|w| w.identity_wallets.get(cid)),
        seen: &|k| snap.own_signed.get(k).or_else(|| snap.vote_seen.get(k)).copied(),
    };
    tally(&inputs)
}

/// The most stored certificates of a day the list reads after a restart.
const STORED_MAX: usize = 256;

/// One of the record's certificates, as its view states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Want {
    root: B32,
    roster_root: B32,
    signed_weight: u64,
    signed_keys: u32,
    /// Its other accounts' signed weights, heaviest first, and this node's.
    signer_weights: Vec<u64>,
    own_signed: u64,
}

/// What the stored certificates say of a record's signers.
#[derive(Debug, PartialEq, Eq)]
enum Choice {
    /// No certificate gives the record's weights.
    None,
    /// Every one that does names these signers.
    One(BTreeSet<B32>),
    /// Two that do name different signers: nobody can tell which.
    Ambiguous,
}

/// Of `cands` (roster root, signed weight, signers on `roster`), those on
/// the record's roster that give its signed weight, its keys and each
/// account's signed weight as the record's view counts them: one signer
/// set, none, or more than one.
fn choose(
    cands: impl Iterator<Item = (B32, u64, BTreeSet<B32>)>,
    want: &Want,
    roster: &Roster,
    own_keys: &BTreeSet<B32>,
) -> Choice {
    let own_cids: BTreeSet<B32> =
        own_keys.iter().filter_map(|k| roster.index_of(k)).map(|x| roster.entries[x].cid).collect();
    let mut found: Option<BTreeSet<B32>> = None;
    for (r, w, set) in cands {
        if r != want.roster_root || w != want.signed_weight || set.len() != want.signed_keys as usize {
            continue;
        }
        // Each account's signed weight, this node's apart, as the
        // certificate view counts them.
        let mut by: BTreeMap<B32, u64> = BTreeMap::new();
        for k in &set {
            if let Some(x) = roster.index_of(k) {
                let e = &roster.entries[x];
                *by.entry(e.cid).or_default() += e.weight;
            }
        }
        let own: u64 = by.iter().filter(|(c, _)| own_cids.contains(*c)).map(|(_, w)| *w).sum();
        let mut others: Vec<u64> = by.iter().filter(|(c, _)| !own_cids.contains(*c)).map(|(_, w)| *w).collect();
        others.sort_unstable_by(|a, b| b.cmp(a));
        if own != want.own_signed || others != want.signer_weights {
            continue;
        }
        match &found {
            None => found = Some(set),
            Some(f) if *f == set => {}
            Some(_) => return Choice::Ambiguous,
        }
    }
    found.map_or(Choice::None, Choice::One)
}

/// A roster held in memory: in a build, or a peer's.
enum Held {
    Build(Arc<RosterBuild>),
    Roster(Arc<Roster>),
}

impl Held {
    fn roster(&self) -> &Roster {
        match self {
            Held::Build(b) => &b.roster,
            Held::Roster(r) => r,
        }
    }
}

/// What the list needs from the core, copied under its lock.
pub(crate) struct Snap {
    /// The roster held with its root, or the root of one to read from the
    /// store.
    roster: Result<(Held, B32), B32>,
    /// The record's certificates, the main one first.
    record: Vec<Want>,
    published: BTreeMap<B32, BTreeSet<B32>>,
    /// The record's certificates held, for those not published since the
    /// node started.
    live: BTreeMap<B32, Certificate>,
    /// The voters of each result with no certificate in the record.
    votes: BTreeMap<B32, BTreeSet<B32>>,
    own_keys: BTreeSet<B32>,
    own_signed: BTreeMap<B32, u64>,
    vote_seen: BTreeMap<B32, u64>,
    weights: Option<Arc<IdentityWeights>>,
    groups: GroupSet,
}

/// What [`accounts`] needs for `day`, copied under the core lock: take it
/// in the same hold as the record served beside the list.
pub(crate) fn snapshot(core: &Core, day: u32) -> Option<Snap> {
    let c = core.cycles.get(&day)?;
    // A day kept from before a restart may have no build: its record's
    // certificate names the roster, read from the store.
    let build = c.build.as_ref();
    let on = c.record.certificate.as_ref().and_then(|v| parse32(&v.roster_root).ok());
    let record: Vec<Want> = c
        .record
        .certificate
        .iter()
        .chain(c.record.other_roots.iter())
        .filter_map(|v| {
            Some(Want {
                root: parse32(&v.cycle_root).ok()?,
                roster_root: parse32(&v.roster_root).ok()?,
                signed_weight: v.signed_weight,
                signed_keys: v.signed_keys,
                signer_weights: v.signer_weights.clone(),
                own_signed: v.own_signed,
            })
        })
        .collect();
    let mut votes: BTreeMap<B32, BTreeSet<B32>> = BTreeMap::new();
    for v in c.votes.votes() {
        let root = v.vote().cycle_root;
        if !record.iter().any(|w| w.root == root) {
            votes.entry(root).or_default().insert(v.vote().key_id);
        }
    }
    let own_keys: BTreeSet<B32> = core.key_ids.iter().copied().collect();
    Some(Snap {
        roster: pick(on, build, c)?,
        published: record.iter().filter_map(|w| c.published.get(&w.root).map(|s| (w.root, s.clone()))).collect(),
        live: record
            .iter()
            .filter(|w| !c.published.contains_key(&w.root))
            .filter_map(|w| c.certs.get(&w.root).map(|x| (w.root, x.clone())))
            .collect(),
        record,
        votes,
        own_signed: own_keys.iter().filter_map(|k| c.outcome(k).and_then(|o| o.signed_unix).map(|t| (*k, t))).collect(),
        own_keys,
        vote_seen: c.vote_seen.clone(),
        weights: c.weights.clone(),
        groups: core.groups.clone(),
    })
}

/// The roster `on` names, held in memory with its root, or its root to read
/// from the store; this node's own roster for the day when the record
/// names none.
fn pick(on: Option<B32>, build: Option<&Arc<RosterBuild>>, c: &CycleMem) -> Option<Result<(Held, B32), B32>> {
    Some(match (on, build) {
        (None, Some(b)) => Ok((Held::Build(b.clone()), b.root)),
        (None, None) => return None,
        (Some(r), Some(b)) if r == b.root => Ok((Held::Build(b.clone()), r)),
        (Some(r), _) => c
            .cert_builds
            .get(&r)
            .map(|b| (Held::Build(b.clone()), r))
            .or_else(|| c.peer_rosters.get(&r).map(|x| (Held::Roster(x.clone()), r)))
            .ok_or(r),
    })
}

/// What [`tally`] reads: a roster and what is known of its accounts.
pub(crate) struct Inputs<'a> {
    pub roster: &'a Roster,
    /// Each result's signing keys (keys not on the roster count for none).
    pub signers: &'a BTreeMap<B32, BTreeSet<B32>>,
    pub own_keys: &'a BTreeSet<B32>,
    pub groups: &'a GroupSet,
    /// The weights the roster was built on are held: else the limit is
    /// not known.
    pub weights_known: bool,
    /// The wallet an entry's grant names.
    pub wallet: &'a dyn Fn(&protocol::messages::RosterEntry) -> String,
    /// An account's TDH before the limit, when held.
    pub tdh: &'a dyn Fn(&B32) -> Option<u64>,
    /// An account's wallets, when held.
    pub wallets: &'a dyn Fn(&B32) -> Option<&'a Vec<Address>>,
    /// When a key's vote first reached this node.
    pub seen: &'a dyn Fn(&B32) -> Option<u64>,
}

/// The accounts of `i.roster`: one pass over the roster and one over each
/// result's signers, each key found by binary search, so the work is
/// bounded by the roster and the signers held, never their product.
pub(crate) fn tally(i: &Inputs<'_>) -> Vec<RingAccount> {
    let entries = &i.roster.entries;
    let own_cids: BTreeSet<B32> =
        i.own_keys.iter().filter_map(|k| i.roster.index_of(k)).map(|x| entries[x].cid).collect();
    let mut by: BTreeMap<B32, RingAccount> = BTreeMap::new();
    for e in entries {
        let a = by.entry(e.cid).or_insert_with(|| RingAccount {
            wallet: (i.wallet)(e),
            own: own_cids.contains(&e.cid),
            ..Default::default()
        });
        a.weight = a.weight.saturating_add(e.weight);
        a.keys += 1;
    }
    let mut signed: BTreeMap<(B32, B32), RingSigned> = BTreeMap::new();
    for (root, keys) in i.signers {
        for k in keys {
            let Some(x) = i.roster.index_of(k) else { continue };
            let e = &entries[x];
            let s =
                signed.entry((e.cid, *root)).or_insert_with(|| RingSigned { root: h32(root), ..Default::default() });
            s.keys += 1;
            s.weight = s.weight.saturating_add(e.weight);
            s.first_unix = match (s.first_unix, (i.seen)(k)) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
    }
    for ((cid, _), s) in signed {
        if let Some(a) = by.get_mut(&cid) {
            a.signed.push(s);
        }
    }
    let mut out: Vec<RingAccount> = by
        .into_iter()
        .map(|(cid, mut a)| {
            // As MemberAccount: an account whose TDH isn't held weighs its
            // counted weight.
            a.tdh = (i.tdh)(&cid).filter(|t| *t > 0).unwrap_or(a.weight);
            a.limit =
                if i.weights_known { limit(i.groups, (i.wallets)(&cid), a.tdh, a.weight) } else { RingLimit::Unknown };
            a
        })
        .collect();
    order(&mut out);
    out
}

/// What the one-account limit did, from the account's TDH, its counted
/// weight and the designated group its wallets are in (P53 §6.3).
fn limit(groups: &GroupSet, wallets: Option<&Vec<Address>>, tdh: u64, weight: u64) -> RingLimit {
    let group = wallets.and_then(|w| groups.group_of(w)).map(|(g, _)| &groups.groups[g]);
    match group {
        Some(g) if g.is_exempt() => RingLimit::Exempt,
        Some(_) if weight < tdh => RingLimit::Group,
        None if weight < tdh => RingLimit::Cut,
        _ => RingLimit::NotLimited,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::messages::RosterEntry;

    fn key(n: u8) -> keys::bls::PublicKey {
        keys::bls::SecretKey::from_ikm(&[n; 32]).unwrap().public_key()
    }
    /// A roster of (key seed, cid byte, weight) keys, one key each, keyIds
    /// ascending.
    fn roster(of: &[(u8, u8, u64)]) -> (Roster, Vec<B32>) {
        let mut entries: Vec<RosterEntry> = of
            .iter()
            .map(|(k, cid, w)| {
                let pk = key(*k);
                RosterEntry { key_id: pk.key_id(), pubkey: pk, cid: [*cid; 32], weight: *w, grant_hash: [*cid; 32] }
            })
            .collect();
        entries.sort_by_key(|e| e.key_id);
        let ids = of.iter().map(|(k, _, _)| key(*k).key_id()).collect();
        (Roster { cycle_day: 5, weight_basis: [0; 32], entries }, ids)
    }
    fn run(
        r: &Roster,
        signers: &BTreeMap<B32, BTreeSet<B32>>,
        own: &[B32],
        tdh: &BTreeMap<B32, u64>,
        weights_known: bool,
    ) -> Vec<RingAccount> {
        let own: BTreeSet<B32> = own.iter().copied().collect();
        let groups = GroupSet::none();
        let i = Inputs {
            roster: r,
            signers,
            own_keys: &own,
            groups: &groups,
            weights_known,
            wallet: &|e| format!("0x{:02x}", e.cid[0]),
            tdh: &|cid| tdh.get(cid).copied(),
            wallets: &|_| None,
            seen: &|k| Some(u64::from(k[0])),
        };
        tally(&i)
    }
    fn build(r: &Roster) -> Arc<RosterBuild> {
        let (root, w) = r.root().unwrap();
        Arc::new(RosterBuild {
            roster: r.clone(),
            root,
            w,
            cap_inactive: true,
            parties: 1,
            raw_registered_tdh: w,
            raw_slices: BTreeMap::new(),
            counted: BTreeMap::new(),
            excluded: vec![],
        })
    }

    /// Two results (SPLIT) on one roster, an account with two keys, and
    /// this node's key: each result's signers per account, the own account
    /// as the certificate view counts it, every weight part of W.
    #[test]
    fn each_result_is_tallied_per_account_on_the_roster() {
        let (r, k) = roster(&[(1, 0xa, 40), (2, 0xa, 10), (3, 0xb, 30), (4, 0xc, 20)]);
        let (x, y) = ([0x11; 32], [0x22; 32]);
        let signers = BTreeMap::from([(x, BTreeSet::from([k[0], k[2]])), (y, BTreeSet::from([k[1], k[3]]))]);
        let a = run(&r, &signers, &[k[3]], &BTreeMap::new(), true);
        assert_eq!(a.iter().map(|a| a.weight).sum::<u64>(), 100);
        let of = |w: &str| a.iter().find(|a| a.wallet == w).unwrap();
        assert_eq!((of("0x0a").weight, of("0x0a").keys), (50, 2));
        let s = |w: &str, root: &B32| {
            of(w).signed.iter().find(|s| s.root == h32(root)).map(|s| (s.keys, s.weight)).unwrap_or((0, 0))
        };
        assert_eq!((s("0x0a", &x), s("0x0a", &y)), ((1, 40), (1, 10)), "one key on each result");
        assert_eq!(s("0x0b", &x), (1, 30));
        assert!(of("0x0c").own && !of("0x0a").own && !of("0x0b").own, "the account this node's key is on");
        assert_eq!(s("0x0c", &y), (1, 20));
        // Heaviest result first within an account; heaviest account first.
        assert_eq!(of("0x0a").signed[0].root, h32(&x));
        assert_eq!(a[0].wallet, "0x0a");
    }

    /// A signer not on the roster counts for nobody; this node's key off
    /// the roster makes no account its own (the certificate view's rule).
    #[test]
    fn keys_off_the_roster_count_for_none() {
        let (r, k) = roster(&[(1, 0xa, 40), (3, 0xb, 30)]);
        let stray = key(9).key_id();
        let root = [0x11; 32];
        let signers = BTreeMap::from([(root, BTreeSet::from([k[0], stray]))]);
        let a = run(&r, &signers, &[stray], &BTreeMap::new(), true);
        assert!(a.iter().all(|a| !a.own));
        assert_eq!(a.iter().flat_map(|a| &a.signed).map(|s| s.weight).sum::<u64>(), 40);
        assert_eq!(a.iter().flat_map(|a| &a.signed).map(|s| s.keys).sum::<u32>(), 1);
    }

    /// The first time is the earliest of the account's signing keys'.
    #[test]
    fn the_first_vote_time_is_the_earliest_of_its_keys() {
        let (r, k) = roster(&[(1, 0xa, 40), (2, 0xa, 10)]);
        let root = [0x11; 32];
        let a = run(&r, &BTreeMap::from([(root, BTreeSet::from([k[0], k[1]]))]), &[], &BTreeMap::new(), true);
        assert_eq!(a[0].signed[0].first_unix, Some(u64::from(k[0][0].min(k[1][0]))));
    }

    /// The limit, read as cap.rs decides it: cut alone, cut in a group,
    /// exempt, and counted whole.
    #[test]
    fn the_limit_follows_the_cap_and_its_groups() {
        let g = GroupSet::d115();
        let exempt = g.groups.iter().find(|x| x.is_exempt()).unwrap().wallets[0].0;
        let grouped = g.groups.iter().find(|x| !x.is_exempt()).unwrap().wallets[0].0;
        assert_eq!(limit(&g, None, 100, 60), RingLimit::Cut);
        assert_eq!(limit(&g, None, 100, 100), RingLimit::NotLimited);
        assert_eq!(limit(&g, Some(&vec![grouped]), 100, 60), RingLimit::Group);
        assert_eq!(limit(&g, Some(&vec![grouped]), 100, 100), RingLimit::NotLimited);
        assert_eq!(limit(&g, Some(&vec![exempt]), 100, 100), RingLimit::Exempt);
        assert_eq!(limit(&GroupSet::none(), Some(&vec![grouped]), 100, 60), RingLimit::Cut);
    }

    /// TDH not held: the counted weight, as MemberAccount; weights of
    /// another basis: the limit isn't known.
    #[test]
    fn tdh_falls_back_and_another_basis_says_nothing_of_the_limit() {
        let (r, _) = roster(&[(1, 0xa, 40)]);
        let a = run(&r, &BTreeMap::new(), &[], &BTreeMap::from([([0xa; 32], 0)]), true);
        assert_eq!((a[0].tdh, a[0].limit), (40, RingLimit::NotLimited));
        let a = run(&r, &BTreeMap::new(), &[], &BTreeMap::new(), false);
        assert_eq!(a[0].limit, RingLimit::Unknown);
    }

    /// After a restart the record's signers come from the certificates
    /// that give its own weights; two that name different signers give no
    /// list, so the popups never name the wrong account.
    #[test]
    fn the_certificate_read_is_the_one_the_record_shows_or_none() {
        // Four accounts: a 40, two of 30 (the same weight), this node's 20.
        let (r, k) = roster(&[(1, 0xa, 40), (2, 0xb, 30), (3, 0xc, 30), (4, 0xd, 20)]);
        let (rr, _) = r.root().unwrap();
        let own = BTreeSet::from([k[3]]);
        // The record: 40 and one 30 signed, and this node's 20.
        let want = Want {
            root: [9; 32],
            roster_root: rr,
            signed_weight: 90,
            signed_keys: 3,
            signer_weights: vec![40, 30],
            own_signed: 20,
        };
        let set = |i: &[usize]| i.iter().map(|x| k[*x]).collect::<BTreeSet<B32>>();
        let pick = |c: Vec<(B32, u64, BTreeSet<B32>)>| choose(c.into_iter(), &want, &r, &own);
        // the record's own, among a peer's with another weight and one on
        // another roster
        assert_eq!(
            pick(vec![(rr, 100, set(&[0, 1, 2])), ([3; 32], 90, set(&[0, 1, 3])), (rr, 90, set(&[0, 1, 3]))]),
            Choice::One(set(&[0, 1, 3]))
        );
        // the same certificate twice (held and stored): still one
        assert_eq!(pick(vec![(rr, 90, set(&[0, 1, 3])), (rr, 90, set(&[0, 1, 3]))]), Choice::One(set(&[0, 1, 3])));
        // the same weights from the other 30: nobody can tell which signed
        assert_eq!(pick(vec![(rr, 90, set(&[0, 1, 3])), (rr, 90, set(&[0, 2, 3]))]), Choice::Ambiguous);
        // the same weight and keys but other accounts' weights: not the
        // record's (30 + 30 + 20 + ... is not 40 + 30 + 20)
        assert_eq!(pick(vec![(rr, 90, set(&[1, 2, 3]))]), Choice::None);
        assert_eq!(pick(vec![]), Choice::None);
    }

    /// The roster the record's certificate names: this node's for the day,
    /// one it built before the roster grew, a peer's, else one to read
    /// from the store.
    #[test]
    fn the_roster_is_the_one_the_record_names() {
        let (today, _) = roster(&[(1, 0xa, 40), (3, 0xb, 30)]);
        let (older, _) = roster(&[(1, 0xa, 40)]);
        let (peer, _) = roster(&[(3, 0xb, 30)]);
        let (b, o) = (build(&today), build(&older));
        let p = Arc::new(peer);
        let (proot, _) = p.root().unwrap();
        let mut c = CycleMem::new_closed(5, 0);
        c.cert_builds.insert(o.root, o.clone());
        c.peer_rosters.insert(proot, p.clone());
        let entries =
            |h: Option<Result<(Held, B32), B32>>| h.and_then(|h| h.ok()).map(|(x, _)| x.roster().entries.len());
        assert_eq!(entries(pick(None, Some(&b), &c)), Some(2), "no certificate: today's");
        assert_eq!(entries(pick(Some(b.root), Some(&b), &c)), Some(2));
        assert_eq!(entries(pick(Some(o.root), Some(&b), &c)), Some(1), "an older build of this node's");
        assert_eq!(entries(pick(Some(proot), Some(&b), &c)), Some(1), "a peer's");
        assert_eq!(pick(Some([9; 32]), Some(&b), &c).and_then(|h| h.err()), Some([9; 32]), "else read from the store");
        // A day kept from before a restart, with no build: the record's
        // roster from the store, or none without a certificate.
        assert_eq!(pick(Some([9; 32]), None, &c).and_then(|h| h.err()), Some([9; 32]));
        assert!(pick(None, None, &c).is_none());
    }
}
