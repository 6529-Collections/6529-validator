//! Regression tests for the security review of validator 0.1.0
//! (2026-10-31): each of its proofs of concept against this crate, turned
//! around to show the fix holds.
//!
//! - **H3**: keys that cancel each other (`pk` and `-pk`, or three keys
//!   whose secrets sum to zero) never stop a certificate: assembly, the
//!   other roots, supersession and merges all carry on without them.
//! - **M3**: an equivocating key keeps at most `VOTES_PER_KEY` votes.
//! - **M4**: evidence is kept and forwarded only for a key the named cycle
//!   lists, as the node holds that cycle, and never for a cycle more than
//!   730 before the current one.
//! - **M5**: a certificate against another roster costs no roster hash, and
//!   a peer roster is hashed only after every cheap check.
//! - The proof pool holds no state for cycles a peer makes up, and a
//!   hostile Roster's form is checked before any point is decoded.

mod common;

use commit::tdh::{cid, CycleHeader};
use common::{bls, grant, header, vote_sig, wallet};
use keys::bls::SecretKey;
use keys::digests::SourceClass;
use keys::{Address, B32};
use protocol::cap::GroupSet;
use protocol::certificate::{
    assemble, assemble_cycle, held_roots, merge, supersede, verify_with_local_roster, verify_with_peer_roster,
    CertContext, CertError, FetchedVotes, Level, MergeOutcome, Supersession,
};
use protocol::exclusion::{named_key, EvidenceError, EvidencePool, ExclusionBook, REPEAT_WINDOW_CYCLES};
use protocol::grants::{negated_key_bytes, resolve_cycle, validate_grant, GrantBook, GrantError, Resolved};
use protocol::lease::LeaseBook;
use protocol::messages::{cycle_root, flags, Certificate, Evidence, Roster, RosterEntry, SignerGroup, Vote};
use protocol::roster::{build_roster, RosterBuild, RosterInputs};
use protocol::votes::{validate_vote, Inserted, VoteSet, VOTES_PER_KEY};
use protocol::window::Window;
use std::collections::{BTreeMap, BTreeSet};

const DAY: u32 = 20_800;

/// BLS12-381's group order r, big-endian.
const R: [u8; 32] = [
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05, 0x53, 0xbd, 0xa4,
    0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
];

/// `a - b` over 32-byte big-endian numbers, `a >= b`.
fn sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = a[i] as i16 - b[i] as i16 - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = d as u8;
    }
    assert_eq!(borrow, 0);
    out
}

/// `(a + b) mod r` for scalars below r (whose sum fits in 256 bits).
fn add_mod_r(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let s = a[i] as u16 + b[i] as u16 + carry;
        out[i] = s as u8;
        carry = s >> 8;
    }
    assert_eq!(carry, 0);
    if out >= R {
        sub(&out, &R)
    } else {
        out
    }
}

fn scalar(sk: &SecretKey) -> [u8; 32] {
    *keys::test_utils::secret_bytes(sk)
}

/// The key whose scalar is `r - sk`: its public key is `-pk`, and its
/// signatures are the negations of `sk`'s.
fn negated(sk: &SecretKey) -> SecretKey {
    SecretKey::from_bytes(&sub(&R, &scalar(sk))).unwrap()
}

/// The key whose scalar is `-(a + b) mod r`: the three keys' secrets sum to
/// zero, and so do their signatures of any one message.
fn cancelling(a: &SecretKey, b: &SecretKey) -> SecretKey {
    SecretKey::from_bytes(&sub(&R, &add_mod_r(&scalar(a), &scalar(b)))).unwrap()
}

fn hdr() -> CycleHeader {
    header(DAY, "R", 1_000_000)
}

/// One cycle's network: honest accounts and others, their grants, TDH,
/// lease and votes, and the roster built from them.
struct Net {
    nid: B32,
    rd: B32,
    book: GrantBook,
    ids: BTreeMap<B32, Vec<Address>>,
    tdh: BTreeMap<B32, u64>,
    lease: LeaseBook,
    /// keyId to the hash of the grant that lists it.
    grant_of: BTreeMap<B32, B32>,
    /// keyId to its account.
    cid_of: BTreeMap<B32, B32>,
    honest: Vec<SecretKey>,
}

impl Net {
    fn new(honest: usize) -> Self {
        let mut n = Net {
            nid: keys::provisional::network_id(),
            rd: keys::provisional::registry_domain(),
            book: GrantBook::new(),
            ids: BTreeMap::new(),
            tdh: BTreeMap::new(),
            lease: LeaseBook::new(),
            grant_of: BTreeMap::new(),
            cid_of: BTreeMap::new(),
            honest: Vec::new(),
        };
        for i in 0..honest {
            let k = bls(&format!("secrev honest {}", i));
            n.account(&format!("secrev honest {}", i), &[&k], 100_000);
            n.honest.push(k);
        }
        n
    }

    /// An account with one grant listing `keys`, all live in the cycle.
    fn account(&mut self, label: &str, keys: &[&SecretKey], tdh: u64) -> B32 {
        let (ws, w) = wallet(label);
        let shares: Vec<(&SecretKey, u16)> = keys.iter().map(|k| (*k, 1)).collect();
        let g = validate_grant(&grant(&ws, 1, 1, &shares, &self.rd), &self.rd, true).unwrap();
        let c = cid(&[w]).unwrap();
        for k in keys {
            self.grant_of.insert(k.public_key().key_id(), g.grant_hash());
            self.cid_of.insert(k.public_key().key_id(), c);
        }
        self.book.insert(g);
        self.ids.insert(c, vec![w]);
        self.tdh.insert(c, tdh);
        self.lease.record(c, DAY);
        c
    }

    fn resolved(&self) -> Resolved {
        resolve_cycle(&self.book, DAY, &self.ids, hdr().cutoff_number)
    }

    fn build(&self, ex: &ExclusionBook) -> RosterBuild {
        let resolved = self.resolved();
        build_roster(&RosterInputs {
            cycle_day: DAY,
            weight_basis: [5; 32],
            identity_tdh: &self.tdh,
            identity_wallets: &self.ids,
            resolved: &resolved,
            lease: &self.lease,
            exclusions: ex,
            groups: &GroupSet::none(),
        })
        .unwrap()
    }

    fn vote(&self, sk: &SecretKey, root: &B32, class: SourceClass) -> Vote {
        let key_id = sk.public_key().key_id();
        Vote {
            cycle_day: DAY,
            cycle_root: *root,
            source_class: class,
            key_id,
            grant_hash: self.grant_of[&key_id],
            signature: vote_sig(sk, &self.nid, DAY, root, class),
        }
    }

    /// Validate and hold `sk`'s vote for `root` under `class`.
    fn cast(&self, votes: &mut VoteSet, sk: &SecretKey, root: &B32, class: SourceClass) -> Inserted {
        let win = Window::normal(DAY);
        let v = self.vote(sk, root, class);
        let av =
            validate_vote(&v, &self.nid, &win, &self.resolved(), &ExclusionBook::new(), win.opens + 60).expect("valid");
        votes.insert(av).unwrap()
    }

    fn root(&self) -> B32 {
        cycle_root(&hdr(), &self.nid)
    }
}

fn ctx<'a>(net: &Net, build: &'a RosterBuild, ex: &'a ExclusionBook, roots: &'a BTreeSet<B32>) -> CertContext<'a> {
    let win = Window::normal(DAY);
    CertContext {
        network_id: net.nid,
        build,
        network_tdh: 10_000_000,
        window: win,
        now: win.opens + 3_600,
        exclusions: ex,
        held_roots: roots,
    }
}

fn classes(c: &Certificate) -> Vec<SourceClass> {
    c.groups.iter().map(|g| g.source_class).collect()
}

/// H3, the proof of concept: one account's grant lists `a` and `-a`. Both
/// possession proofs verify, but the grant is now refused.
#[test]
fn h3_a_grant_listing_a_key_and_its_negation_is_refused() {
    let rd = keys::provisional::registry_domain();
    let (ws, _) = wallet("attacker");
    let a = bls("attacker key");
    let a_neg = negated(&a);
    assert_ne!(a.public_key(), a_neg.public_key());
    assert_eq!(negated_key_bytes(&a.public_key()), a_neg.public_key().to_bytes());
    let other = bls("attacker other");
    let g = grant(&ws, 1, 1, &[(&a, 1), (&other, 1), (&a_neg, 1)], &rd);
    assert_eq!(validate_grant(&g, &rd, true), Err(GrantError::NegatedKey(2)));
    let g = grant(&ws, 1, 1, &[(&a_neg, 1), (&a, 1)], &rd);
    assert_eq!(validate_grant(&g, &rd, true), Err(GrantError::NegatedKey(1)));
    // Each alone, or with an unrelated key, is fine.
    assert!(validate_grant(&grant(&ws, 1, 1, &[(&a, 1), (&other, 1)], &rd), &rd, true).is_ok());
    assert!(validate_grant(&grant(&ws, 2, 1, &[(&a_neg, 1)], &rd), &rd, true).is_ok());
}

/// H3: `a` and `-a` in two accounts' grants (which no grant check sees),
/// both on the roster with positive slices, vote the honest root under
/// VERIFIED while every honest key votes it under OWN_NODE. The VERIFIED
/// aggregate is the point at infinity. Before the fix, `assemble` and
/// `assemble_cycle` failed for every root; now the class is left out and
/// the honest root is certified, STRONG.
#[test]
fn h3_keys_that_cancel_never_stop_a_certificate() {
    let mut net = Net::new(10);
    let a = bls("h3 attacker");
    let a_neg = negated(&a);
    net.account("h3 attacker one", &[&a], 10);
    net.account("h3 attacker two", &[&a_neg], 10);
    let root = net.root();
    let mut votes = VoteSet::new(DAY);
    for k in &net.honest {
        net.cast(&mut votes, k, &root, SourceClass::OwnNode);
    }
    net.cast(&mut votes, &a, &root, SourceClass::Verified);
    net.cast(&mut votes, &a_neg, &root, SourceClass::Verified);
    let ex = ExclusionBook::new();
    let build = net.build(&ex);
    assert!(build.roster.index_of(&a.public_key().key_id()).is_some());
    assert!(build.roster.index_of(&a_neg.public_key().key_id()).is_some());
    let roots = held_roots(&build, &ex, &votes, &[]);
    let c = ctx(&net, &build, &ex, &roots);
    let cert = assemble(&c, &hdr(), &votes).unwrap().expect("the honest root is certified");
    assert_eq!(classes(&cert), vec![SourceClass::OwnNode]);
    let v = verify_with_local_roster(&cert, &build, &net.nid).unwrap();
    assert_eq!(v.level, Level::Strong);
    assert!(!cert.has(flags::SPLIT));
    let mut headers = BTreeMap::new();
    headers.insert(root, hdr());
    assert_eq!(assemble_cycle(&c, &headers, &votes).unwrap(), vec![cert]);
}

/// H3: three keys whose secrets sum to zero, all in one grant (no pair is a
/// negation, so the grant is valid), cancel too. And when the cancelling
/// keys vote a made-up root as well, that root has no certificate, the
/// honest root still has its own (with SPLIT: a roster key voted another
/// root), and `assemble_cycle` returns it rather than failing every root.
#[test]
fn h3_three_keys_summing_to_zero_and_a_second_root() {
    let mut net = Net::new(10);
    let (x, y) = (bls("h3 x"), bls("h3 y"));
    let z = cancelling(&x, &y);
    net.account("h3 triple", &[&x, &y, &z], 10);
    let root = net.root();
    let other_hdr = header(DAY, "made up", 1_000_000);
    let other = cycle_root(&other_hdr, &net.nid);
    let mut votes = VoteSet::new(DAY);
    for k in &net.honest {
        net.cast(&mut votes, k, &root, SourceClass::OwnNode);
    }
    // Two of the three under VERIFIED for the honest root: they do not
    // cancel, and count.
    net.cast(&mut votes, &x, &root, SourceClass::Verified);
    net.cast(&mut votes, &y, &root, SourceClass::Verified);
    let ex = ExclusionBook::new();
    let build = net.build(&ex);
    let roots = held_roots(&build, &ex, &votes, &[]);
    let c = ctx(&net, &build, &ex, &roots);
    let cert = assemble(&c, &hdr(), &votes).unwrap().unwrap();
    assert_eq!(classes(&cert), vec![SourceClass::OwnNode, SourceClass::Verified]);
    verify_with_local_roster(&cert, &build, &net.nid).unwrap();

    // A fresh set in which all three vote the made-up root: their votes
    // cancel, so that root has no certificate, yet it is held (SPLIT).
    let mut votes = VoteSet::new(DAY);
    for k in &net.honest {
        net.cast(&mut votes, k, &root, SourceClass::OwnNode);
    }
    for k in [&x, &y, &z] {
        net.cast(&mut votes, k, &other, SourceClass::OwnNode);
    }
    let roots = held_roots(&build, &ex, &votes, &[]);
    assert_eq!(roots.len(), 2);
    let c = ctx(&net, &build, &ex, &roots);
    assert_eq!(assemble(&c, &other_hdr, &votes), Ok(None));
    let mut headers = BTreeMap::new();
    headers.insert(root, hdr());
    headers.insert(other, other_hdr);
    let certs = assemble_cycle(&c, &headers, &votes).unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].root(&net.nid), root);
    assert!(certs[0].has(flags::SPLIT));
    assert_eq!(verify_with_local_roster(&certs[0], &build, &net.nid).unwrap().level, Level::Strong);
}

/// H3 at certificate.rs:778: a group of `v`, `a` and `-a` aggregates to
/// `v`'s signature. Once `v` is void, subtracting its vote leaves the point
/// at infinity. Before the fix supersession failed (`CertError::Aggregate`)
/// and the void vote stayed in the certificate; now the group, whose
/// remaining signers cancel, is dropped and the rest stands.
#[test]
fn h3_a_void_signer_leaving_keys_that_cancel_drops_their_group() {
    let mut net = Net::new(6);
    let a = bls("h3 void a");
    let a_neg = negated(&a);
    let v = bls("h3 void v");
    net.account("h3 void one", &[&a], 10);
    net.account("h3 void two", &[&a_neg], 10);
    let cv = net.account("h3 void three", &[&v], 10);
    let root = net.root();
    let mut votes = VoteSet::new(DAY);
    for k in &net.honest {
        net.cast(&mut votes, k, &root, SourceClass::OwnNode);
    }
    for k in [&a, &a_neg, &v] {
        net.cast(&mut votes, k, &root, SourceClass::Verified);
    }
    let none = ExclusionBook::new();
    let build = net.build(&none);
    let roots = held_roots(&build, &none, &votes, &[]);
    let cert = assemble(&ctx(&net, &build, &none, &roots), &hdr(), &votes).unwrap().unwrap();
    assert_eq!(classes(&cert), vec![SourceClass::OwnNode, SourceClass::Verified]);
    verify_with_local_roster(&cert, &build, &net.nid).unwrap();
    // v signs another root too: its votes for the cycle are void.
    let other = cycle_root(&header(DAY, "v's other", 1), &net.nid);
    assert!(matches!(net.cast(&mut votes, &v, &other, SourceClass::OwnNode), Inserted::Equivocation(_)));
    let mut ex = ExclusionBook::new();
    ex.record(cv, v.public_key().key_id(), DAY, DAY);
    assert!(ex.is_void(DAY, &v.public_key().key_id()));
    let c = ctx(&net, &build, &ex, &roots);
    let out = supersede(&c, &cert, &votes, &FetchedVotes::new(DAY)).unwrap();
    let Supersession::Superseded(s) = out else { panic!("{:?}", out) };
    assert_eq!(classes(&s), vec![SourceClass::OwnNode]);
    let checked = verify_with_local_roster(&s, &build, &net.nid).unwrap();
    assert_eq!(checked.signers.len(), net.honest.len());
}

/// H3 at certificate.rs:888: a disjoint merge whose VERIFIED groups are
/// `{a}` and `{-a}` would sum to the point at infinity. Before the fix the
/// merge asked for votes (`NeedVotes`) instead of combining; now the class
/// keeps the local group, the other class is combined, and a merge that
/// would add only the cancelling class keeps the local certificate.
#[test]
fn h3_a_merge_whose_union_cancels_keeps_the_local_group() {
    let mut net = Net::new(10);
    let a = bls("h3 merge a");
    let a_neg = negated(&a);
    net.account("h3 merge one", &[&a], 10);
    net.account("h3 merge two", &[&a_neg], 10);
    let root = net.root();
    let ex = ExclusionBook::new();
    let build = net.build(&ex);
    let (mut mine, mut theirs) = (VoteSet::new(DAY), VoteSet::new(DAY));
    for (i, k) in net.honest.iter().enumerate() {
        net.cast(if i < 5 { &mut mine } else { &mut theirs }, k, &root, SourceClass::OwnNode);
    }
    net.cast(&mut mine, &a, &root, SourceClass::Verified);
    net.cast(&mut theirs, &a_neg, &root, SourceClass::Verified);
    let roots: BTreeSet<B32> = [root].into_iter().collect();
    let c = ctx(&net, &build, &ex, &roots);
    let local = assemble(&c, &hdr(), &mine).unwrap().unwrap();
    let received = assemble(&c, &hdr(), &theirs).unwrap().unwrap();
    let fetched = FetchedVotes::new(DAY);
    let MergeOutcome::Combined(m) = merge(&c, &local, &received, &mine, &fetched) else { panic!("not combined") };
    let v = verify_with_local_roster(&m, &build, &net.nid).unwrap();
    assert_eq!(v.signers.len(), 11);
    assert!(v.signers.contains(&a.public_key().key_id()) && !v.signers.contains(&a_neg.public_key().key_id()));
    assert_eq!(v.level, Level::Strong);
    // A received certificate that adds only -a, against a local one with a.
    let mut only = VoteSet::new(DAY);
    net.cast(&mut only, &a_neg, &root, SourceClass::Verified);
    let lone = assemble(&c, &hdr(), &only).unwrap().unwrap();
    assert_eq!(merge(&c, &m, &lone, &mine, &fetched), MergeOutcome::KeepLocal);
}

/// M3, the proof of concept: one key on the roster signs ever more roots
/// during the window, every vote valid. Before the fix the set kept all
/// 3,000 and reported 2,999 double votes, each also written to disk. Now it
/// keeps four, reports three, and takes nothing more: a further vote, or a
/// held one again, is a duplicate.
#[test]
fn m3_an_equivocating_key_keeps_at_most_four_votes() {
    let mut net = Net::new(0);
    let k = bls("eq key");
    net.account("eq", &[&k], 100);
    let mut votes = VoteSet::new(DAY);
    let root = |i: u32| keys::keccak256(&i.to_be_bytes());
    let mut equiv = 0;
    for i in 0..40 {
        match net.cast(&mut votes, &k, &root(i), SourceClass::OwnNode) {
            Inserted::New => assert_eq!(i, 0),
            Inserted::Equivocation(_) => equiv += 1,
            Inserted::Duplicate => assert!(i as usize >= VOTES_PER_KEY),
        }
    }
    let kid = k.public_key().key_id();
    assert_eq!(VOTES_PER_KEY, 4);
    assert_eq!(votes.len(), VOTES_PER_KEY);
    assert_eq!(votes.of_key(&kid).len(), VOTES_PER_KEY);
    assert_eq!(equiv, VOTES_PER_KEY - 1);
    assert!(votes.equivocators().contains(&kid));
    // The first four are the ones kept, in order.
    let kept: Vec<B32> = votes.of_key(&kid).iter().map(|v| v.vote().cycle_root).collect();
    assert_eq!(kept, (0..4).map(root).collect::<Vec<_>>());
    // A held vote again, or the same root under the other class once the
    // set is full: duplicates, not new double votes.
    assert_eq!(net.cast(&mut votes, &k, &root(1), SourceClass::OwnNode), Inserted::Duplicate);
    assert_eq!(net.cast(&mut votes, &k, &root(1), SourceClass::Verified), Inserted::Duplicate);
    assert_eq!(votes.len(), VOTES_PER_KEY);
    // Under the bound, a key's second message under the other class is
    // still a double vote, and every other key keeps its own budget.
    let mut fresh = VoteSet::new(DAY);
    assert_eq!(net.cast(&mut fresh, &k, &root(0), SourceClass::OwnNode), Inserted::New);
    assert!(matches!(net.cast(&mut fresh, &k, &root(0), SourceClass::Verified), Inserted::Equivocation(_)));
    assert_eq!(net.cast(&mut fresh, &k, &root(0), SourceClass::OwnNode), Inserted::Duplicate);
}

/// M4, the proof of concept: a key some held grant lists, but that no
/// roster or resolution the node holds lists (its account has no TDH and
/// was never resolved), double-votes in every 20th cycle since cycle 0.
/// Before the fix the pool kept and forwarded all 1,040 pieces, cycle 0
/// included, 20,800 cycles old. Now it keeps none; a key the named cycle's
/// roster lists is kept, but not for a cycle more than 730 old.
#[test]
fn m4_evidence_only_for_keys_the_named_cycle_lists() {
    let nid = keys::provisional::network_id();
    let rd = keys::provisional::registry_domain();
    let mut book = GrantBook::new();
    let (ws, w) = wallet("spam");
    let k = bls("spam key");
    book.insert(validate_grant(&grant(&ws, 1, 1, &[(&k, 1)], &rd), &rd, true).unwrap());
    let kid = k.public_key().key_id();
    let double = |c: u32| {
        let vote = |tag: &str| {
            let r = keys::keccak256(format!("{} {}", tag, c).as_bytes());
            Vote {
                cycle_day: c,
                cycle_root: r,
                source_class: SourceClass::OwnNode,
                key_id: kid,
                grant_hash: [0; 32],
                signature: vote_sig(&k, &nid, c, &r, SourceClass::OwnNode),
            }
        };
        Evidence::new(vote("x"), vote("y")).unwrap()
    };
    let current = DAY;
    let mut pool = EvidencePool::new(nid);
    let mut refused = BTreeMap::new();
    for c in (0..current).step_by(20) {
        // The node holds no roster or resolution listing the key.
        let named = named_key(None, None, &kid);
        let r = pool.insert(double(c), named.as_ref(), current).unwrap_err();
        *refused.entry(format!("{:?}", r)).or_insert(0) += 1;
    }
    assert!(pool.is_empty());
    assert_eq!(refused["TooOld"] + refused["UnknownKey"], current.div_ceil(20));
    assert!(!pool.contains(&kid, 0));
    // A roster the node holds for cycle c that lists the key: kept, unless
    // c is more than 730 cycles old.
    let roster = |c: u32| Roster {
        cycle_day: c,
        weight_basis: [5; 32],
        entries: vec![RosterEntry {
            key_id: kid,
            pubkey: k.public_key(),
            cid: cid(&[w]).unwrap(),
            weight: 1,
            grant_hash: [2; 32],
        }],
    };
    let recent = current - 5;
    let named = named_key(Some(&roster(recent)), None, &kid);
    assert_eq!(pool.insert(double(recent), named.as_ref(), current), Ok(true));
    let old = current - REPEAT_WINDOW_CYCLES - 1;
    let named = named_key(Some(&roster(old)), None, &kid);
    assert_eq!(pool.insert(double(old), named.as_ref(), current), Err(EvidenceError::TooOld));
    assert_eq!(pool.len(), 1);
}

/// M5, the proof of concept: a certificate naming another rosterRoot was
/// refused only after the whole roster was hashed again. Now the local
/// check compares the build's own root and W first and never rehashes:
/// a build whose entries were changed after it was built (which no node
/// does) still verifies by its recorded root. A peer roster is hashed only
/// after every cheap check: a broken one (which cannot be hashed) is
/// refused for a cheap reason first.
#[test]
fn m5_cheap_checks_come_before_any_roster_hash() {
    let mut net = Net::new(8);
    let extra = bls("m5 idle");
    net.account("m5 idle", &[&extra], 100);
    let root = net.root();
    let mut votes = VoteSet::new(DAY);
    for k in &net.honest {
        net.cast(&mut votes, k, &root, SourceClass::OwnNode);
    }
    let ex = ExclusionBook::new();
    let build = net.build(&ex);
    let roots = held_roots(&build, &ex, &votes, &[]);
    let cert = assemble(&ctx(&net, &build, &ex, &roots), &hdr(), &votes).unwrap().unwrap();
    verify_with_local_roster(&cert, &build, &net.nid).unwrap();
    let mut wrong = cert.clone();
    wrong.roster_root = [0xee; 32];
    assert_eq!(verify_with_local_roster(&wrong, &build, &net.nid), Err(CertError::RosterMismatch("rosterRoot")));
    // Change the idle key's entry after the build: hashing would notice;
    // the local check, which trusts the build's own root and W, does not.
    let mut changed = build.clone();
    let i = changed.roster.index_of(&extra.public_key().key_id()).unwrap();
    changed.roster.entries[i].grant_hash = [0x99; 32];
    assert_ne!(changed.roster.root().unwrap().0, build.root);
    assert!(verify_with_local_roster(&cert, &changed, &net.nid).is_ok());
    // A peer roster with a zero weight cannot be hashed; a certificate
    // with a wrong rosterCount, or an empty group, is refused for that
    // before any hash is tried.
    let mut broken = build.roster.clone();
    broken.entries[i].weight = 0;
    assert!(broken.root().is_err());
    let mut c2 = cert.clone();
    c2.roster_count += 1;
    assert_eq!(
        verify_with_peer_roster(&c2, &broken, &net.book, &net.nid),
        Err(CertError::RosterMismatch("rosterCount"))
    );
    let mut c3 = cert.clone();
    c3.groups.push(SignerGroup {
        source_class: SourceClass::Verified,
        bitfield: vec![0; cert.groups[0].bitfield.len()],
        weight: 0,
        aggregate: cert.groups[0].aggregate,
    });
    assert_eq!(verify_with_peer_roster(&c3, &broken, &net.book, &net.nid), Err(CertError::Bitfield("empty group")));
    // With every cheap check passing, the broken roster is refused by its
    // hash, before any aggregate.
    assert_eq!(
        verify_with_peer_roster(&cert, &broken, &net.book, &net.nid),
        Err(CertError::RosterMismatch("roster entries"))
    );
    assert!(verify_with_peer_roster(&cert, &build.roster, &net.book, &net.nid).is_ok());
}

/// The proof pool's proof of concept: a peer relaying TProofs that name
/// 50,000 made-up future cycles had each checked and counted. Now a cycle
/// after the receiver's is ignored before any check or count (5,000 here,
/// to keep the test quick).
#[test]
fn proof_pool_holds_no_state_for_made_up_cycles() {
    use protocol::messages::{Program, TProof};
    use protocol::proofs::{Admission, ProofError, ProofPool};
    let nid = keys::provisional::network_id();
    let mut pool: ProofPool<u64> = ProofPool::new();
    let mut checked = 0u32;
    for day in 1_000_000u32..1_005_000 {
        let h = header(day, "A", 1);
        let p = TProof {
            cycle_day: day,
            program: Program::A,
            program_vkey: [1; 32],
            statement: common::statement(&h, &nid, 1),
            proof: vec![1],
        };
        let a = pool.admit(&7, p, DAY, None, |_| {
            checked += 1;
            Err(ProofError::OtherRule)
        });
        assert_eq!(a, Admission::OutOfRange);
    }
    assert_eq!(checked, 0);
}

/// The decode-cost proof of concept: a full-size hostile Roster whose last
/// entry was broken decoded every one of its 13,796 points (over a second)
/// before the form check failed. Now the form is checked on the bytes
/// first: a Roster whose points are not even on the curve, with a zero
/// weight at the end, is refused for the weight, not for the first point.
#[test]
fn a_hostile_roster_fails_its_form_before_any_point_is_decoded() {
    use protocol::ce::{CeError, TopLevel};
    use protocol::schema::ROSTER_ENTRIES_MAX;
    // A valid one-entry roster gives the header bytes; the entries follow.
    const ENTRY: usize = 32 + 48 + 32 + 8 + 32;
    let pk = bls("hostile").public_key();
    let one = Roster {
        cycle_day: DAY,
        weight_basis: [5; 32],
        entries: vec![RosterEntry { key_id: pk.key_id(), pubkey: pk, cid: [1; 32], weight: 1, grant_hash: [2; 32] }],
    };
    let enc = one.encode().unwrap();
    let head = &enc[..enc.len() - ENTRY];
    // The entry count is the last field before the entries.
    let n = ROSTER_ENTRIES_MAX;
    let count_at = head.len() - 4;
    assert_eq!(&head[count_at..], &1u32.to_be_bytes());
    let mut junk: Vec<([u8; 48], B32)> = (0..n)
        .map(|i| {
            let mut p = [0x9f; 48];
            p[1..9].copy_from_slice(&(i as u64).to_be_bytes());
            (p, keys::digests::key_id(&p))
        })
        .collect();
    junk.sort_by_key(|j| j.1);
    let mut bytes = head.to_vec();
    bytes[count_at..].copy_from_slice(&(n as u32).to_be_bytes());
    for (i, (p, kid)) in junk.iter().enumerate() {
        bytes.extend_from_slice(kid);
        bytes.extend_from_slice(p);
        bytes.extend_from_slice(&[1; 32]);
        bytes.extend_from_slice(&(if i + 1 == n { 0u64 } else { 1 }).to_be_bytes());
        bytes.extend_from_slice(&[2; 32]);
    }
    let t = std::time::Instant::now();
    assert_eq!(Roster::decode(&bytes), Err(CeError::Invalid("roster weight zero")));
    println!("hostile full-size roster refused after {:?}", t.elapsed());
    // With the form right, the first bad point is what fails.
    let l = bytes.len();
    bytes[l - 32 - 8..l - 32].copy_from_slice(&1u64.to_be_bytes());
    assert_eq!(Roster::decode(&bytes), Err(CeError::Invalid("BLS public key")));
}
