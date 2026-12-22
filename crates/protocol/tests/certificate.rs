//! Certificate verification with real BLS aggregation (P53 §9.4), what it
//! rejects, and the rules of P53 §7.4, §7.6, §9.2 and §9.3 that the protocol
//! review sharpened: no trusted peer roster, no copied flags, no new signers
//! after final.

mod common;

use commit::tdh::{cid, CycleHeader};
use common::{bls, grant, header, raw_sign, vote_sig, wallet};
use keys::bls::{fast_aggregate_verify, PublicKey, SecretKey};
use keys::digests::{vote_digest, SourceClass};
use keys::{keccak256, Address, B32};
use protocol::cap::GroupSet;
use protocol::ce::TopLevel;
use protocol::certificate::{
    adopt, assemble, assemble_cycle, finalize, held_roots, merge, supersede, verify_with_local_roster,
    verify_with_peer_roster, CertContext, CertError, FetchError, FetchedVotes, Level, MergeOutcome, Supersession,
    Verified,
};
use protocol::exclusion::ExclusionBook;
use protocol::grants::{resolve_cycle, validate_grant, GrantBook, Resolved};
use protocol::lease::LeaseBook;
use protocol::messages::{cycle_root, flags, Certificate, Roster, RosterEntry, SignerGroup, Vote};
use protocol::roster::{build_roster, RosterBuild, RosterInputs};
use protocol::votes::{validate_vote, AcceptedVote, Inserted, VoteError, VoteSet};
use protocol::window::Window;
use std::collections::{BTreeMap, BTreeSet};

const DAY: u32 = 20_800;

struct Net {
    nid: B32,
    keys: Vec<SecretKey>,
    gh: Vec<B32>,
    book: GrantBook,
    resolved: Resolved,
    build: RosterBuild,
    votes: VoteSet,
    ex: ExclusionBook,
}

fn hdr() -> CycleHeader {
    header(DAY, "R", 1_000_000)
}

/// `n` accounts of equal weight, one key each; the first `signers` vote the
/// root, alternating classes.
fn net(n: usize, signers: usize) -> Net {
    let nid = keys::provisional::network_id();
    let rd = keys::provisional::registry_domain();
    let root = cycle_root(&hdr(), &nid);
    let mut book = GrantBook::new();
    let mut ids: BTreeMap<B32, Vec<Address>> = BTreeMap::new();
    let mut tdh = BTreeMap::new();
    let mut keys = Vec::new();
    let mut gh = Vec::new();
    for i in 0..n {
        let (ws, w) = wallet(&format!("cert {}", i));
        let k = bls(&format!("cert key {}", i));
        let g = validate_grant(&grant(&ws, 1, 1, &[(&k, 1)], &rd), &rd, true).unwrap();
        gh.push(g.grant_hash());
        book.insert(g);
        let c = cid(&[w]).unwrap();
        ids.insert(c, vec![w]);
        tdh.insert(c, 10_000 + i as u64);
        keys.push(k);
    }
    let resolved = resolve_cycle(&book, DAY, &ids, hdr().cutoff_number);
    let ex = ExclusionBook::new();
    let mut lease = LeaseBook::new();
    let mut votes = VoteSet::new(DAY);
    let win = Window::normal(DAY);
    for (i, k) in keys.iter().enumerate() {
        let class = if i % 2 == 0 { SourceClass::OwnNode } else { SourceClass::Verified };
        let v = Vote {
            cycle_day: DAY,
            cycle_root: root,
            source_class: class,
            key_id: k.public_key().key_id(),
            grant_hash: gh[i],
            signature: vote_sig(k, &nid, DAY, &root, class),
        };
        let av = validate_vote(&v, &nid, &win, &resolved, &ex, win.opens + 10).unwrap();
        // Everyone is live (they voted in the last week); only `signers`
        // sign this root.
        lease.record(av.cid(), DAY - 1);
        if i < signers {
            votes.insert(av).unwrap();
        }
    }
    let build = build_roster(&RosterInputs {
        cycle_day: DAY,
        weight_basis: [5; 32],
        identity_tdh: &tdh,
        identity_wallets: &ids,
        resolved: &resolved,
        lease: &lease,
        exclusions: &ex,
        groups: &GroupSet::none(),
    })
    .unwrap();
    Net { nid, keys, gh, book, resolved, build, votes, ex }
}

/// A context at `now`, holding the roots of `votes`.
fn ctx<'a>(n: &'a Net, roots: &'a BTreeSet<B32>, window: Window, now: u64) -> CertContext<'a> {
    CertContext {
        network_id: n.nid,
        build: &n.build,
        network_tdh: 1_000_000,
        window,
        now,
        exclusions: &n.ex,
        held_roots: roots,
    }
}

fn roots_of(n: &Net, votes: &VoteSet) -> BTreeSet<B32> {
    held_roots(&n.build, &n.ex, votes, &[])
}

fn cert(n: &Net, late: bool) -> Certificate {
    let window = if late { Window::late(DAY, DAY + 1).unwrap() } else { Window::normal(DAY) };
    let roots = roots_of(n, &n.votes);
    assemble(&ctx(n, &roots, window, window.opens + 3_600), &hdr(), &n.votes).unwrap().unwrap()
}

/// A valid vote of key `i` for `root`, accepted by the window.
fn accepted(n: &Net, i: usize, root: B32) -> AcceptedVote {
    let win = Window::normal(DAY);
    let v = Vote {
        cycle_day: DAY,
        cycle_root: root,
        source_class: SourceClass::OwnNode,
        key_id: n.keys[i].public_key().key_id(),
        grant_hash: n.gh[i],
        signature: vote_sig(&n.keys[i], &n.nid, DAY, &root, SourceClass::OwnNode),
    };
    validate_vote(&v, &n.nid, &win, &n.resolved, &n.ex, win.opens + 60).unwrap()
}

/// A vote set holds one cycle's votes. A valid vote for another cycle is
/// refused and changes nothing. Before, key 0's vote for the next cycle,
/// offered to the set holding its vote for this one, was taken as a
/// duplicate but kept, which made honest key 0 an equivocator, and offered
/// to an empty set it counted there.
#[test]
fn a_vote_set_refuses_a_vote_for_another_cycle() {
    let n = net(10, 0);
    let root = cycle_root(&hdr(), &n.nid);
    let next = Window::normal(DAY + 1);
    let resolved = Resolved { cycle_day: DAY + 1, ..n.resolved.clone() };
    let tomorrow = {
        let r = cycle_root(&header(DAY + 1, "R", 1_000_000), &n.nid);
        let v = Vote {
            cycle_day: DAY + 1,
            cycle_root: r,
            source_class: SourceClass::OwnNode,
            key_id: n.keys[0].public_key().key_id(),
            grant_hash: n.gh[0],
            signature: vote_sig(&n.keys[0], &n.nid, DAY + 1, &r, SourceClass::OwnNode),
        };
        validate_vote(&v, &n.nid, &next, &resolved, &n.ex, next.opens + 60).unwrap()
    };
    let mut set = VoteSet::new(DAY);
    assert_eq!(set.insert(accepted(&n, 0, root)), Ok(Inserted::New));
    assert_eq!(set.insert(accepted(&n, 0, root)), Ok(Inserted::Duplicate));
    assert_eq!(set.insert(tomorrow.clone()), Err(VoteError::WrongCycle));
    assert!(set.equivocators().is_empty());
    assert_eq!(set.len(), 1);
    let mut empty = VoteSet::new(DAY);
    assert_eq!(empty.insert(tomorrow), Err(VoteError::WrongCycle));
    assert!(empty.is_empty());
}

#[test]
fn verifies_and_levels_follow_the_signed_share() {
    // Ten equal parties: 7 of 10 sign → STRONG; 6 → MAJORITY; 5 → WEAK.
    for (signers, want) in [(10, Level::Strong), (7, Level::Strong), (6, Level::Majority), (5, Level::Weak)] {
        let n = net(10, signers);
        let c = cert(&n, false);
        let v = verify_with_local_roster(&c, &n.build, &n.nid).unwrap();
        assert_eq!(v.level, want, "{} signers", signers);
        assert_eq!(v.signing_accounts as usize, signers);
        assert!(!c.has(flags::CAP_INACTIVE));
        // The weight per class adds up to the signed weight.
        assert_eq!(v.class_weights.iter().map(|(_, w)| w).sum::<u64>(), c.signed_weight);
        // Against the peer's Roster object, with the grants that prove its
        // keys: the same answer.
        let roster = Roster::decode(&n.build.roster.encode().unwrap()).unwrap();
        assert_eq!(verify_with_peer_roster(&c, &roster, &n.book, &n.nid).unwrap(), v);
    }
}

#[test]
fn below_six_parties_carries_cap_inactive_and_late() {
    let n = net(5, 5);
    let c = cert(&n, true);
    assert!(c.has(flags::CAP_INACTIVE) && c.has(flags::LATE));
    // Raw weights count.
    assert_eq!(c.w, (0..5).map(|i| 10_000 + i).sum::<u64>());
    verify_with_local_roster(&c, &n.build, &n.nid).unwrap();
}

#[test]
fn tampering_is_caught() {
    let n = net(8, 6);
    let c = cert(&n, false);
    let r = &n.build;
    let check = |f: &dyn Fn(&mut Certificate)| {
        let mut x = c.clone();
        f(&mut x);
        verify_with_local_roster(&x, r, &n.nid)
    };
    assert!(check(&|_| {}).is_ok());
    assert_eq!(check(&|x| x.signed_weight += 1), Err(CertError::Totals("signedWeight")));
    assert_eq!(check(&|x| x.signing_accounts += 1), Err(CertError::Totals("signingAccounts")));
    assert_eq!(check(&|x| x.groups[0].weight += 1), Err(CertError::Totals("group weight")));
    assert_eq!(check(&|x| x.w += 1), Err(CertError::RosterMismatch("W")));
    assert_eq!(check(&|x| x.weight_basis = [6; 32]), Err(CertError::WeightBasis));
    assert_eq!(check(&|x| x.roster_root = [6; 32]), Err(CertError::RosterMismatch("rosterRoot")));
    // A non-signer's bit set: the group's weight no longer matches, which
    // is found before any pairing (the security review's M5); with every
    // total made to match, the aggregate no longer verifies.
    let signer_bits: Vec<usize> = c.groups.iter().flat_map(|g| protocol::messages::set_bits(&g.bitfield)).collect();
    let idle = (0..r.roster.entries.len()).find(|i| !signer_bits.contains(i)).unwrap();
    assert_eq!(
        check(&|x| protocol::messages::set_bit(&mut x.groups[0].bitfield, idle)),
        Err(CertError::Totals("group weight"))
    );
    let idle_entry = &r.roster.entries[idle];
    let new_account =
        !r.roster.entries.iter().enumerate().any(|(i, e)| signer_bits.contains(&i) && e.cid == idle_entry.cid);
    assert_eq!(
        check(&|x| {
            protocol::messages::set_bit(&mut x.groups[0].bitfield, idle);
            x.groups[0].weight += idle_entry.weight;
            x.signed_weight += idle_entry.weight;
            x.signing_accounts += new_account as u32;
        }),
        Err(CertError::Aggregate(c.groups[0].source_class))
    );
    // Dropping a group changes the totals.
    assert!(matches!(check(&|x| x.groups.truncate(1)), Err(CertError::Totals(_))));
    // Claiming the other source class: another digest.
    assert!(check(&|x| {
        x.groups.truncate(1);
        x.groups[0].source_class = SourceClass::Verified;
    })
    .is_err());
    // Another header is another root.
    assert!(matches!(check(&|x| x.header.token_count += 1), Err(CertError::Aggregate(_))));
    // An excluded account with keys on the roster.
    let c0 = r.roster.entries[0].cid;
    assert_eq!(check(&|x| x.excluded_accounts = vec![c0]), Err(CertError::ExcludedOnRoster));
}

/// `rosterRoot` hashes the roster's entries alone: a node whose day N-1
/// differs from the network's, with the same weights, builds Roster_N with
/// the network's root and another `weightBasis`. A certificate on the
/// network's basis fails on that roster with an error of its own, on both
/// paths, and verifies on a roster of its own basis.
#[test]
fn another_weight_basis_on_the_same_roster_root_is_its_own_error() {
    let n = net(8, 6);
    let c = cert(&n, false);
    let mut theirs = n.build.roster.clone();
    theirs.weight_basis = [6; 32];
    assert_eq!(theirs.root().unwrap(), (n.build.root, n.build.w), "the same root and W");
    let mut on_theirs = c.clone();
    on_theirs.weight_basis = theirs.weight_basis;
    assert_eq!(verify_with_local_roster(&on_theirs, &n.build, &n.nid), Err(CertError::WeightBasis));
    assert_eq!(verify_with_peer_roster(&on_theirs, &n.build.roster, &n.book, &n.nid), Err(CertError::WeightBasis));
    assert_eq!(verify_with_peer_roster(&c, &theirs, &n.book, &n.nid), Err(CertError::WeightBasis));
    assert!(verify_with_peer_roster(&on_theirs, &theirs, &n.book, &n.nid).is_ok());
}

/// The reviewer's rogue-key probe (P53 §7.6). An attacker serves a Roster
/// object with the three victims' real keys and one forged entry whose
/// "public key" is its own key minus the victims' sum. The attacker's lone
/// signature then passes FastAggregateVerify over all four keys, so a
/// verifier that trusts the Roster accepts a certificate none of the
/// victims signed. `verify_with_peer_roster` refuses it: no held grant
/// proves possession of the rogue key.
#[test]
fn rogue_key_forgery_is_refused() {
    let nid = keys::provisional::network_id();
    let rd = keys::provisional::registry_domain();
    let victims: Vec<SecretKey> = (0..3).map(|i| bls(&format!("victim {}", i))).collect();
    let attacker = bls("attacker");
    let vpks: Vec<blst::min_pk::PublicKey> =
        victims.iter().map(|k| blst::min_pk::PublicKey::uncompress(&k.public_key().to_bytes()).unwrap()).collect();
    let refs: Vec<&blst::min_pk::PublicKey> = vpks.iter().collect();
    let sum = blst::min_pk::AggregatePublicKey::aggregate(&refs, false).unwrap().to_public_key();
    let mut neg = sum.compress();
    neg[0] ^= 0x20; // -sum: flip the sign of y
    let neg = blst::min_pk::PublicKey::uncompress(&neg).unwrap();
    let px = blst::min_pk::PublicKey::uncompress(&attacker.public_key().to_bytes()).unwrap();
    let rogue = blst::min_pk::AggregatePublicKey::aggregate(&[&px, &neg], false).unwrap().to_public_key().compress();
    let rogue_pk = PublicKey::from_bytes(&rogue).expect("the rogue key decodes as a valid key");

    // The victims' grants are real and held; so is the attacker's own grant
    // for its own key. Nobody can make a PoP for the rogue key.
    let mut book = GrantBook::new();
    let mut entries = Vec::new();
    for (i, k) in victims.iter().enumerate() {
        let (ws, _) = wallet(&format!("victim wallet {}", i));
        let g = validate_grant(&grant(&ws, 1, 1, &[(k, 1)], &rd), &rd, true).unwrap();
        entries.push(RosterEntry {
            key_id: k.public_key().key_id(),
            pubkey: k.public_key(),
            cid: keccak256(format!("victim cid {}", i).as_bytes()),
            weight: 1_000_000,
            grant_hash: g.grant_hash(),
        });
        book.insert(g);
    }
    let (aws, _) = wallet("attacker wallet");
    let ag = validate_grant(&grant(&aws, 1, 1, &[(&attacker, 1)], &rd), &rd, true).unwrap();
    entries.push(RosterEntry {
        key_id: rogue_pk.key_id(),
        pubkey: rogue_pk,
        cid: keccak256(b"attacker cid"),
        weight: 1,
        grant_hash: ag.grant_hash(),
    });
    book.insert(ag);
    entries.sort_by_key(|e| e.key_id);
    let roster = Roster::decode(&Roster { cycle_day: DAY, weight_basis: [9; 32], entries }.encode().unwrap())
        .expect("the forged roster decodes");
    let (rroot, w) = roster.root().unwrap();
    let h = header(DAY, "forged root", 1_000_000);
    let root = cycle_root(&h, &nid);
    let digest = vote_digest(&nid, DAY, &root, SourceClass::OwnNode);
    let sig = raw_sign(&attacker, &digest);
    let cert = Certificate {
        cycle_day: DAY,
        header: h,
        weight_basis: [9; 32],
        roster_root: rroot,
        roster_count: 4,
        w,
        groups: vec![SignerGroup {
            source_class: SourceClass::OwnNode,
            bitfield: vec![0b1111],
            weight: w,
            aggregate: sig,
        }],
        signed_weight: w,
        raw_signed_tdh: 0,
        raw_registered_tdh: 0,
        network_tdh: 0,
        signing_accounts: 4,
        flags: flags::FINAL,
        excluded_accounts: vec![],
    };
    let cert = Certificate::decode(&cert.encode().unwrap()).unwrap();
    // The forgery is cryptographically sound against the roster's keys...
    let pks: Vec<&PublicKey> = roster.entries.iter().map(|e| &e.pubkey).collect();
    assert!(fast_aggregate_verify(&pks, &digest, &cert.groups[0].aggregate));
    // ... and refused, because nothing proves possession of the rogue key.
    assert_eq!(verify_with_peer_roster(&cert, &roster, &book, &nid), Err(CertError::UnprovenKey(rogue_pk.key_id())));
    // Not even with no grants at all for anyone.
    assert!(matches!(verify_with_peer_roster(&cert, &roster, &GrantBook::new(), &nid), Err(CertError::UnprovenKey(_))));
}

/// A peer roster whose keys are proven, but by grants this node lacks, is
/// refused too: proof of possession is the verifier's own.
#[test]
fn peer_roster_needs_the_grants() {
    let n = net(8, 6);
    let c = cert(&n, false);
    let roster = Roster::decode(&n.build.roster.encode().unwrap()).unwrap();
    assert!(verify_with_peer_roster(&c, &roster, &n.book, &n.nid).is_ok());
    assert!(matches!(verify_with_peer_roster(&c, &roster, &GrantBook::new(), &n.nid), Err(CertError::UnprovenKey(_))));
}

/// The reviewer's probe P5: a relayer sets SPLIT on a certificate (they
/// are not signed). A merge takes signers from it, never its flags.
#[test]
fn merge_never_copies_split() {
    let n = net(10, 0);
    let root = cycle_root(&hdr(), &n.nid);
    let mut mine = VoteSet::new(DAY);
    let mut theirs = VoteSet::new(DAY);
    for i in 0..5 {
        mine.insert(accepted(&n, i, root)).unwrap();
    }
    for i in 5..7 {
        theirs.insert(accepted(&n, i, root)).unwrap();
    }
    let roots = roots_of(&n, &mine);
    let window = Window::normal(DAY);
    let c = ctx(&n, &roots, window, window.opens + 3_600);
    let local = assemble(&c, &hdr(), &mine).unwrap().unwrap();
    let mut received = assemble(&c, &hdr(), &theirs).unwrap().unwrap();
    received.flags |= flags::SPLIT | flags::FINAL | flags::LATE;
    let received = Certificate::decode(&received.encode().unwrap()).unwrap();
    let MergeOutcome::Combined(m) = merge(&c, &local, &received, &mine, &no_fetch()) else {
        panic!("expected a combined certificate")
    };
    assert_eq!(m.flags, 0, "only one root is held; no flag is copied");
    assert_eq!(m.signing_accounts, 7);
    // A superset is taken over without its flags too.
    let mut all = mine.clone();
    for v in theirs.votes() {
        all.insert(v.clone()).unwrap();
    }
    let mut sup = assemble(&c, &hdr(), &all).unwrap().unwrap();
    sup.flags |= flags::SPLIT;
    let MergeOutcome::Replace(m) = merge(&c, &local, &sup, &all, &no_fetch()) else { panic!("expected a replacement") };
    assert!(!m.has(flags::SPLIT));
}

/// SPLIT rests only on roots this node holds: valid votes from keys with
/// positive weight on its roster, or a certificate for another root that
/// verified against its roster (P53 §9.2 as amended).
#[test]
fn split_only_from_held_roots_of_roster_keys() {
    let n = net(10, 0);
    let root = cycle_root(&hdr(), &n.nid);
    let other_h = header(DAY, "other", 1_000_000);
    let other = cycle_root(&other_h, &n.nid);
    let window = Window::normal(DAY);
    let mut votes = VoteSet::new(DAY);
    for i in 0..6 {
        votes.insert(accepted(&n, i, root)).unwrap();
    }
    // A valid vote for another root by a key that is not on the roster: an
    // account with a grant but no lease. It counts toward nothing, and does
    // not split the cycle.
    let (ws, w) = wallet("off roster");
    let rd = keys::provisional::registry_domain();
    let k = bls("off roster key");
    let mut book = n.book.clone();
    let g = validate_grant(&grant(&ws, 1, 1, &[(&k, 1)], &rd), &rd, true).unwrap();
    let gh = g.grant_hash();
    book.insert(g);
    let c_off = cid(&[w]).unwrap();
    let mut ids: BTreeMap<B32, Vec<Address>> = n.resolved.accounts.iter().map(|(c, a)| (*c, vec![a.wallet])).collect();
    ids.insert(c_off, vec![w]);
    let resolved = resolve_cycle(&book, DAY, &ids, hdr().cutoff_number);
    let off = Vote {
        cycle_day: DAY,
        cycle_root: other,
        source_class: SourceClass::OwnNode,
        key_id: k.public_key().key_id(),
        grant_hash: gh,
        signature: vote_sig(&k, &n.nid, DAY, &other, SourceClass::OwnNode),
    };
    votes.insert(validate_vote(&off, &n.nid, &window, &resolved, &n.ex, window.opens + 60).unwrap()).unwrap();
    assert!(n.build.roster.index_of(&k.public_key().key_id()).is_none());
    let roots = roots_of(&n, &votes);
    assert_eq!(roots, [root].into_iter().collect());
    let headers: BTreeMap<B32, CycleHeader> = [(root, hdr()), (other, other_h.clone())].into_iter().collect();
    let c = ctx(&n, &roots, window, window.opens + 3_600);
    let certs = assemble_cycle(&c, &headers, &votes).unwrap();
    assert_eq!(certs.len(), 1);
    assert!(!certs[0].has(flags::SPLIT));

    // A roster key's vote for the other root splits the cycle.
    let mut votes2 = VoteSet::new(DAY);
    votes2.insert(accepted(&n, 9, other)).unwrap();
    let certs2 = assemble_cycle(&ctx(&n, &roots_of(&n, &votes2), window, window.opens), &headers, &votes2).unwrap();
    let other_cert = certs2[0].clone();
    let mut both = votes.clone();
    both.insert(accepted(&n, 9, other)).unwrap();
    let roots_both = roots_of(&n, &both);
    let certs = assemble_cycle(&ctx(&n, &roots_both, window, window.opens + 3_600), &headers, &both).unwrap();
    assert_eq!(certs.len(), 2);
    assert!(certs.iter().all(|c| c.has(flags::SPLIT)));

    // A certificate for the other root that verifies against this roster,
    // without its votes, splits it too.
    let v: Verified = verify_with_local_roster(&other_cert, &n.build, &n.nid).unwrap();
    let roots_v = held_roots(&n.build, &n.ex, &votes, &[v]);
    assert_eq!(roots_v.len(), 2);
    let c = assemble(&ctx(&n, &roots_v, window, window.opens + 3_600), &hdr(), &votes).unwrap().unwrap();
    assert!(c.has(flags::SPLIT));
}

/// The reviewer's probe P6: a vote received a day after close is refused
/// as a vote, and an aggregate cannot show when its votes were signed, so a
/// merge adds no signer at or after `close_N + 30 min` (P53 §9.3).
#[test]
fn no_new_signers_after_final() {
    let n = net(10, 0);
    let root = cycle_root(&hdr(), &n.nid);
    let window = Window::normal(DAY);
    let mut mine = VoteSet::new(DAY);
    for i in 0..5 {
        mine.insert(accepted(&n, i, root)).unwrap();
    }
    let roots = roots_of(&n, &mine);
    let late_vote = Vote {
        cycle_day: DAY,
        cycle_root: root,
        source_class: SourceClass::OwnNode,
        key_id: n.keys[9].public_key().key_id(),
        grant_hash: n.gh[9],
        signature: vote_sig(&n.keys[9], &n.nid, DAY, &root, SourceClass::OwnNode),
    };
    assert!(validate_vote(&late_vote, &n.nid, &window, &n.resolved, &n.ex, window.closes + 86_400).is_err());
    // Wrapped in a certificate by a node that claims it arrived in the
    // window: an aggregate cannot show when its votes were signed.
    let mut vs = VoteSet::new(DAY);
    vs.insert(validate_vote(&late_vote, &n.nid, &window, &n.resolved, &n.ex, window.opens + 60).unwrap()).unwrap();
    let before = ctx(&n, &roots, window, window.final_at() - 1);
    let after = ctx(&n, &roots, window, window.final_at());
    let local = assemble(&after, &hdr(), &mine).unwrap().unwrap();
    assert!(local.has(flags::FINAL));
    let wrapper = assemble(&before, &hdr(), &vs).unwrap().unwrap();
    assert_eq!(merge(&after, &local, &wrapper, &mine, &no_fetch()), MergeOutcome::SignersClosed);
    assert_eq!(
        merge(&ctx(&n, &roots, window, window.closes + 86_400), &local, &wrapper, &mine, &no_fetch()),
        MergeOutcome::SignersClosed
    );
    // Before final, merges still add signers.
    let local_early = assemble(&before, &hdr(), &mine).unwrap().unwrap();
    assert!(matches!(merge(&before, &local_early, &wrapper, &mine, &no_fetch()), MergeOutcome::Combined(_)));
    // After final a received subset still keeps the local certificate.
    let mut sub = VoteSet::new(DAY);
    sub.insert(accepted(&n, 0, root)).unwrap();
    let subset = assemble(&before, &hdr(), &sub).unwrap().unwrap();
    assert_eq!(merge(&after, &local, &subset, &mine, &no_fetch()), MergeOutcome::KeepLocal);
}

/// After final, evidence may only remove signers: the superseding
/// certificate drops the void vote and adds none of the votes held for
/// keys the local certificate lacks (P53 §9.3).
#[test]
fn supersede_only_drops() {
    let mut n = net(10, 0);
    let root = cycle_root(&hdr(), &n.nid);
    let window = Window::normal(DAY);
    let mut votes = VoteSet::new(DAY);
    for i in 0..5 {
        votes.insert(accepted(&n, i, root)).unwrap();
    }
    let local = {
        let roots = roots_of(&n, &votes);
        assemble(&ctx(&n, &roots, window, window.final_at()), &hdr(), &votes).unwrap().unwrap()
    };
    // Later: a vote of key 7 turns up, and evidence makes key 0's vote void.
    votes.insert(accepted(&n, 7, root)).unwrap();
    let k0 = n.keys[0].public_key().key_id();
    let c0 = n.resolved.key(&k0).unwrap().0.cid;
    n.ex.record(c0, k0, DAY, DAY + 1);
    let roots = roots_of(&n, &votes);
    let now = window.final_at() + 3_600;
    let Supersession::Superseded(s) = supersede(&ctx(&n, &roots, window, now), &local, &votes, &no_fetch()).unwrap()
    else {
        panic!("expected a superseding certificate")
    };
    assert_eq!(s.signing_accounts, local.signing_accounts - 1);
    let signers: BTreeSet<B32> = s
        .groups
        .iter()
        .flat_map(|g| protocol::messages::set_bits(&g.bitfield))
        .map(|i| n.build.roster.entries[i].key_id)
        .collect();
    assert!(!signers.contains(&k0));
    assert!(!signers.contains(&n.keys[7].public_key().key_id()));
    assert!(s.has(flags::FINAL));
    verify_with_local_roster(&s, &n.build, &n.nid).unwrap();
    // Frozen after t_N + 7 days.
    assert_eq!(
        supersede(&ctx(&n, &roots, window, window.frozen_at()), &local, &votes, &no_fetch()),
        Err(CertError::Frozen)
    );
}

/// The keyIds whose bits are set in a certificate.
fn signers_of(n: &Net, c: &Certificate) -> BTreeSet<B32> {
    c.groups
        .iter()
        .flat_map(|g| protocol::messages::set_bits(&g.bitfield))
        .map(|i| n.build.roster.entries[i].key_id)
        .collect()
}

fn key_ids(n: &Net, range: std::ops::Range<usize>) -> BTreeSet<B32> {
    range.map(|i| n.keys[i].public_key().key_id()).collect()
}

/// Key `i`'s vote for `root` under OWN_NODE, as a peer serves it by sync
/// after the window: late, so not valid under §7.2.
fn served(n: &Net, i: usize, root: B32) -> Vote {
    Vote {
        cycle_day: DAY,
        cycle_root: root,
        source_class: SourceClass::OwnNode,
        key_id: n.keys[i].public_key().key_id(),
        grant_hash: n.gh[i],
        signature: vote_sig(&n.keys[i], &n.nid, DAY, &root, SourceClass::OwnNode),
    }
}

/// No fetched votes.
fn no_fetch() -> FetchedVotes {
    FetchedVotes::new(DAY)
}

/// Make key `i`'s votes for DAY void: its double vote is proven the next
/// day.
fn void_key(n: &mut Net, i: usize) {
    let k = n.keys[i].public_key().key_id();
    let c = n.resolved.key(&k).unwrap().0.cid;
    n.ex.record(c, k, DAY, DAY + 1);
    assert!(n.ex.is_void(DAY, &k));
}

/// The verifier's probe N1 (P53 §9.3): after a merge combined its own votes
/// (keys 0-4) with a peer's certificate (keys 5-7), the node holds raw votes
/// only for 0-4. Evidence voids key 0. The superseding certificate drops
/// key 0 alone, by subtracting its vote, and keeps 5-7 although their votes
/// are not held: a signer that is not void is never dropped.
#[test]
fn supersede_keeps_signers_whose_votes_it_lacks() {
    let mut n = net(10, 0);
    let root = cycle_root(&hdr(), &n.nid);
    let window = Window::normal(DAY);
    let (mut mine, mut theirs) = (VoteSet::new(DAY), VoteSet::new(DAY));
    for i in 0..5 {
        mine.insert(accepted(&n, i, root)).unwrap();
    }
    for i in 5..8 {
        theirs.insert(accepted(&n, i, root)).unwrap();
    }
    let merged = {
        let roots = roots_of(&n, &mine);
        let c = ctx(&n, &roots, window, window.opens + 3_600);
        let local = assemble(&c, &hdr(), &mine).unwrap().unwrap();
        let received = assemble(&c, &hdr(), &theirs).unwrap().unwrap();
        let MergeOutcome::Combined(m) = merge(&c, &local, &received, &mine, &no_fetch()) else {
            panic!("expected a combination")
        };
        m
    };
    assert_eq!(signers_of(&n, &merged), key_ids(&n, 0..8));
    void_key(&mut n, 0);
    let roots = roots_of(&n, &mine);
    let now = window.final_at() + 60;
    let Supersession::Superseded(s) = supersede(&ctx(&n, &roots, window, now), &merged, &mine, &no_fetch()).unwrap()
    else {
        panic!("expected a superseding certificate")
    };
    assert_eq!(signers_of(&n, &s), key_ids(&n, 1..8));
    let w0 = n.build.roster.entries[n.build.roster.index_of(&n.keys[0].public_key().key_id()).unwrap()].weight;
    assert_eq!(s.signed_weight, merged.signed_weight - w0);
    assert!(s.has(flags::FINAL));
    verify_with_local_roster(&s, &n.build, &n.nid).unwrap();

    // Key 6 is void too, and the node lacks its vote: it fetches it and
    // keeps the certificate as it was until then.
    void_key(&mut n, 6);
    let c = ctx(&n, &roots, window, now);
    let k6 = n.keys[6].public_key().key_id();
    assert_eq!(supersede(&c, &merged, &mine, &no_fetch()), Ok(Supersession::NeedVotes(vec![k6])));
    // With the vote fetched by sync, both leave. A fetched vote is late and
    // void, so `validate_vote` refuses it; the node keeps it apart from the
    // valid votes, only to subtract, and the result is verified.
    let v6 = served(&n, 6, root);
    assert_eq!(validate_vote(&v6, &n.nid, &window, &n.resolved, &n.ex, now), Err(VoteError::OutsideWindow));
    let mut fetched = FetchedVotes::new(DAY);
    assert_eq!(fetched.insert(&c, &merged, v6), Ok(true));
    let Supersession::Superseded(s) = supersede(&c, &merged, &mine, &fetched).unwrap() else { panic!() };
    let want: BTreeSet<B32> = key_ids(&n, 1..8).into_iter().filter(|k| *k != k6).collect();
    assert_eq!(signers_of(&n, &s), want);
    verify_with_local_roster(&s, &n.build, &n.nid).unwrap();
    // Nothing void: the certificate stands.
    let mut only_7 = VoteSet::new(DAY);
    only_7.insert(accepted(&n, 7, root)).unwrap();
    let c7 = assemble(&c, &hdr(), &only_7).unwrap().unwrap();
    assert_eq!(supersede(&c, &c7, &only_7, &no_fetch()), Ok(Supersession::Unchanged));
}

/// A void signer leaves by subtraction of its own vote: the one it signed
/// for this root under its group's class, not another vote of its double
/// vote that the node also holds, whatever order they arrived in. If every
/// signer is void, nothing remains.
#[test]
fn supersede_subtracts_the_void_signers_own_vote() {
    let mut n = net(10, 0);
    let root = cycle_root(&hdr(), &n.nid);
    let other = cycle_root(&header(DAY, "other", 1_000_000), &n.nid);
    let window = Window::normal(DAY);
    let mut votes = VoteSet::new(DAY);
    for i in 0..5 {
        votes.insert(accepted(&n, i, root)).unwrap();
    }
    let local = {
        let roots = roots_of(&n, &votes);
        assemble(&ctx(&n, &roots, window, window.opens + 3_600), &hdr(), &votes).unwrap().unwrap()
    };
    // Later, key 0's other votes turn up, held ahead of the one in the
    // certificate: another root, and this root under the other class.
    let k0 = n.keys[0].public_key().key_id();
    let signed = |root: B32, class: SourceClass| {
        let v = Vote {
            cycle_day: DAY,
            cycle_root: root,
            source_class: class,
            key_id: k0,
            grant_hash: n.gh[0],
            signature: vote_sig(&n.keys[0], &n.nid, DAY, &root, class),
        };
        validate_vote(&v, &n.nid, &window, &n.resolved, &n.ex, window.opens + 60).unwrap()
    };
    let mut held = VoteSet::new(DAY);
    held.insert(signed(other, SourceClass::OwnNode)).unwrap();
    held.insert(signed(root, SourceClass::Verified)).unwrap();
    for v in votes.votes() {
        held.insert(v.clone()).unwrap();
    }
    assert_eq!(held.of_key(&k0).len(), 3);
    assert_eq!(held.of_key(&k0)[2].vote(), signed(root, SourceClass::OwnNode).vote());
    void_key(&mut n, 0);
    let roots = roots_of(&n, &held);
    let c = ctx(&n, &roots, window, window.final_at() + 60);
    let Supersession::Superseded(s) = supersede(&c, &local, &held, &no_fetch()).unwrap() else { panic!() };
    assert_eq!(signers_of(&n, &s), key_ids(&n, 1..5));
    verify_with_local_roster(&s, &n.build, &n.nid).unwrap();
    // Every signer void: no certificate remains.
    for i in 1..5 {
        void_key(&mut n, i);
    }
    let c = ctx(&n, &roots, window, window.final_at() + 60);
    assert_eq!(supersede(&c, &local, &held, &no_fetch()), Ok(Supersession::Empty));
}

/// P53 §9.3 as amended: void votes leave a received certificate by
/// subtraction, so a superset with a void vote is taken over without it,
/// and a disjoint one is combined without it. If the node lacks the void
/// signer's vote, it fetches it and keeps its own certificate.
#[test]
fn merge_takes_over_received_certificates_without_their_void_votes() {
    let mut n = net(10, 0);
    let root = cycle_root(&hdr(), &n.nid);
    let window = Window::normal(DAY);
    let set = |n: &Net, r: std::ops::Range<usize>| {
        let mut s = VoteSet::new(DAY);
        for i in r {
            s.insert(accepted(n, i, root)).unwrap();
        }
        s
    };
    let (low, all, high) = (set(&n, 0..3), set(&n, 0..7), set(&n, 3..7));
    let roots = roots_of(&n, &all);
    let (local, superset, disjoint) = {
        let before = ctx(&n, &roots, window, window.opens + 3_600);
        let a = |s: &VoteSet| assemble(&before, &hdr(), s).unwrap().unwrap();
        (a(&low), a(&all), a(&high))
    };
    // Key 5's vote becomes void after they were assembled.
    void_key(&mut n, 5);
    let k5 = n.keys[5].public_key().key_id();
    let c = ctx(&n, &roots, window, window.opens + 3_700);
    let want: BTreeSet<B32> = key_ids(&n, 0..7).into_iter().filter(|k| *k != k5).collect();
    let MergeOutcome::Replace(r) = merge(&c, &local, &superset, &all, &no_fetch()) else {
        panic!("expected a replacement")
    };
    assert_eq!(signers_of(&n, &r), want);
    verify_with_local_roster(&r, &n.build, &n.nid).unwrap();
    let MergeOutcome::Combined(m) = merge(&c, &local, &disjoint, &all, &no_fetch()) else {
        panic!("expected a combination")
    };
    assert_eq!(m, r);
    // Without key 5's vote: fetch it, keep the local certificate.
    assert_eq!(merge(&c, &local, &superset, &low, &no_fetch()), MergeOutcome::NeedVotes(vec![k5]));
}

/// The verifier's probe N2 (P53 §7.4): a certificate for another root that
/// verifies against this node's roster, but whose only signer is void,
/// does not split the cycle. The signers that verification returns let the
/// node see that.
#[test]
fn split_ignores_a_certificate_whose_signers_are_all_void() {
    let mut n = net(10, 0);
    let root = cycle_root(&hdr(), &n.nid);
    let other_h = header(DAY, "other", 1_000_000);
    let window = Window::normal(DAY);
    let mut votes = VoteSet::new(DAY);
    for i in 0..6 {
        votes.insert(accepted(&n, i, root)).unwrap();
    }
    // Key 9 signed the other root; the node holds that vote only inside a
    // certificate.
    let mut ov = VoteSet::new(DAY);
    ov.insert(accepted(&n, 9, cycle_root(&other_h, &n.nid))).unwrap();
    let other_cert = {
        let r = roots_of(&n, &ov);
        assemble(&ctx(&n, &r, window, window.opens + 60), &other_h, &ov).unwrap().unwrap()
    };
    let v = verify_with_local_roster(&other_cert, &n.build, &n.nid).unwrap();
    // While key 9 is not void, the certificate splits the cycle.
    assert_eq!(held_roots(&n.build, &n.ex, &votes, std::slice::from_ref(&v)).len(), 2);
    // Its double vote is proven: its votes are void, and the certificate
    // splits nothing.
    void_key(&mut n, 9);
    let roots = held_roots(&n.build, &n.ex, &votes, std::slice::from_ref(&v));
    assert_eq!(roots, [root].into_iter().collect());
    let c = assemble(&ctx(&n, &roots, window, window.opens + 3_600), &hdr(), &votes).unwrap().unwrap();
    assert!(!c.has(flags::SPLIT));
}

/// Verification returns the signers, ascending roster index, every group.
#[test]
fn verification_returns_the_signers() {
    let n = net(10, 7);
    let c = cert(&n, false);
    let v = verify_with_local_roster(&c, &n.build, &n.nid).unwrap();
    assert_eq!(v.cycle_day, DAY);
    let mut want: Vec<(usize, B32)> =
        key_ids(&n, 0..7).into_iter().map(|k| (n.build.roster.index_of(&k).unwrap(), k)).collect();
    want.sort();
    assert_eq!(v.signers, want.into_iter().map(|(_, k)| k).collect::<Vec<_>>());
    assert_eq!(c.groups.len(), 2);
}

/// The verifier's probe R2-1 (P53 §9.3 as amended). A peer answers the
/// fetch of void key 6's vote with a bogus one: the right fields, but key
/// 6's signature over another root. It is refused, so it neither breaks the
/// supersession nor holds the genuine vote out, which is kept when it
/// arrives. Fetched votes never enter the valid votes, and only void
/// signers' votes are fetched. A forged vote for an honest key is refused
/// both as a vote and as a fetched vote, and it cannot be wrapped as an
/// `AcceptedVote` by hand (the `compile_fail` doctest on `AcceptedVote`),
/// so it cannot make the key an equivocator.
#[test]
fn probe_r2_1_fetched_votes_are_checked_and_kept_apart() {
    let mut n = net(10, 0);
    let root = cycle_root(&hdr(), &n.nid);
    let elsewhere = keccak256(b"elsewhere");
    let window = Window::normal(DAY);
    let (mut mine, mut theirs) = (VoteSet::new(DAY), VoteSet::new(DAY));
    for i in 0..5 {
        mine.insert(accepted(&n, i, root)).unwrap();
    }
    for i in 5..8 {
        theirs.insert(accepted(&n, i, root)).unwrap();
    }
    let roots = roots_of(&n, &mine);
    let (local, received) = {
        let c = ctx(&n, &roots, window, window.opens + 3_600);
        (assemble(&c, &hdr(), &mine).unwrap().unwrap(), assemble(&c, &hdr(), &theirs).unwrap().unwrap())
    };
    let merged = {
        let c = ctx(&n, &roots, window, window.opens + 3_600);
        let MergeOutcome::Combined(m) = merge(&c, &local, &received, &mine, &no_fetch()) else { panic!() };
        m
    };
    void_key(&mut n, 6);
    let k6 = n.keys[6].public_key().key_id();
    let cx = ctx(&n, &roots, window, window.final_at() + 60);
    let mut fetched = FetchedVotes::new(DAY);
    assert_eq!(supersede(&cx, &merged, &mine, &fetched), Ok(Supersession::NeedVotes(vec![k6])));

    // The bogus vote is refused; the certificate stays as it was.
    let mut bogus = served(&n, 6, root);
    bogus.signature = served(&n, 6, elsewhere).signature;
    assert_eq!(fetched.insert(&cx, &merged, bogus), Err(FetchError::BadSignature));
    assert!(fetched.is_empty());
    assert_eq!(supersede(&cx, &merged, &mine, &fetched), Ok(Supersession::NeedVotes(vec![k6])));
    // The genuine vote, fetched afterwards, is kept, and key 6 leaves.
    assert_eq!(fetched.insert(&cx, &merged, served(&n, 6, root)), Ok(true));
    assert_eq!(fetched.insert(&cx, &merged, served(&n, 6, root)), Ok(false));
    let Supersession::Superseded(s) = supersede(&cx, &merged, &mine, &fetched).unwrap() else { panic!() };
    let want: BTreeSet<B32> = key_ids(&n, 0..8).into_iter().filter(|k| *k != k6).collect();
    assert_eq!(signers_of(&n, &s), want);
    verify_with_local_roster(&s, &n.build, &n.nid).unwrap();
    // A merge of the same received certificate drops key 6 with it.
    let c = ctx(&n, &roots, window, window.opens + 3_700);
    let MergeOutcome::Combined(m) = merge(&c, &local, &received, &mine, &fetched) else { panic!() };
    assert_eq!(signers_of(&n, &m), want);
    verify_with_local_roster(&m, &n.build, &n.nid).unwrap();

    // A forged vote for honest key 1 (key 2's signature) is refused as a
    // vote and as a fetched vote.
    let mut forged = served(&n, 1, elsewhere);
    forged.signature = served(&n, 2, elsewhere).signature;
    let in_window = window.opens + 60;
    assert_eq!(validate_vote(&forged, &n.nid, &window, &n.resolved, &n.ex, in_window), Err(VoteError::BadSignature));
    assert_eq!(fetched.insert(&cx, &merged, forged), Err(FetchError::NotVoid));
    // Key 1's genuine vote for another root is not kept either: key 1 is
    // not void, so it has nothing to leave. Key 1 is no equivocator and
    // still signs.
    assert_eq!(fetched.insert(&cx, &merged, served(&n, 1, elsewhere)), Err(FetchError::NotVoid));
    assert_eq!(fetched.len(), 1);
    assert!(mine.equivocators().is_empty());
    let a = assemble(&c, &hdr(), &mine).unwrap().unwrap();
    assert!(signers_of(&n, &a).contains(&n.keys[1].public_key().key_id()));
    assert_eq!(roots_of(&n, &mine), [root].into_iter().collect());
    // Nor is a fetched vote kept for a key off the roster or another cycle.
    let mut off = served(&n, 1, root);
    off.key_id = bls("off roster").public_key().key_id();
    assert_eq!(fetched.insert(&cx, &merged, off), Err(FetchError::NotOnRoster));
    let mut other_day = served(&n, 6, root);
    other_day.cycle_day = DAY + 1;
    assert_eq!(fetched.insert(&cx, &merged, other_day), Err(FetchError::WrongCycle));
}

/// Key `i`'s vote for `root` under `class`, as a peer serves it by sync.
fn served_as(n: &Net, i: usize, root: B32, class: SourceClass) -> Vote {
    Vote { source_class: class, signature: vote_sig(&n.keys[i], &n.nid, DAY, &root, class), ..served(n, i, root) }
}

/// P53 §9.3: a fetched vote is used only to drop a void signer, so only the
/// vote that leaves the certificate is kept: its root under its group's
/// class. At most four are kept per key, held by key, root and class. Here
/// void key 6 signed six roots, each wrapped with key 7, which is not void,
/// in a certificate of its own.
#[test]
fn fetched_votes_are_only_the_votes_void_signers_leave_with() {
    let mut n = net(10, 0);
    let window = Window::normal(DAY);
    let headers: Vec<CycleHeader> = (0..6).map(|j| header(DAY, &format!("root {}", j), 1_000_000)).collect();
    let roots: Vec<B32> = headers.iter().map(|h| cycle_root(h, &n.nid)).collect();
    let wrap = |n: &Net, keys: &[usize], j: usize| {
        let mut s = VoteSet::new(DAY);
        for &i in keys {
            s.insert(accepted(n, i, roots[j])).unwrap();
        }
        let held = roots_of(n, &s);
        assemble(&ctx(n, &held, window, window.opens + 60), &headers[j], &s).unwrap().unwrap()
    };
    let certs: Vec<Certificate> = (0..6).map(|j| wrap(&n, &[6, 7], j)).collect();
    let (c7, alone) = (wrap(&n, &[7], 0), wrap(&n, &[6], 0));
    void_key(&mut n, 6);
    let k6 = n.keys[6].public_key().key_id();
    let none = BTreeSet::new();
    let cx = ctx(&n, &none, window, window.final_at() + 60);
    let own = |j: usize| served_as(&n, 6, roots[j], SourceClass::OwnNode);
    let mut fetched = FetchedVotes::new(DAY);
    // Another root than the certificate's, or another class than the
    // group's: not the vote that leaves it.
    assert_eq!(fetched.insert(&cx, &certs[0], own(1)), Err(FetchError::NotInCertificate));
    let verified = served_as(&n, 6, roots[0], SourceClass::Verified);
    assert_eq!(fetched.insert(&cx, &certs[0], verified), Err(FetchError::NotInCertificate));
    // A certificate key 6 is not in.
    assert_eq!(fetched.insert(&cx, &c7, own(0)), Err(FetchError::NotInCertificate));
    // A certificate whose only signer is key 6: it leaves whole, without
    // the vote.
    assert_eq!(fetched.insert(&cx, &alone, own(0)), Err(FetchError::NotNeeded));
    // A certificate against another roster.
    let other = cert(&net(8, 8), false);
    assert_eq!(fetched.insert(&cx, &other, own(0)), Err(FetchError::WrongCycle));
    assert!(fetched.is_empty());
    // The vote that leaves each certificate, up to four for the key.
    for (j, c) in certs.iter().enumerate().take(4) {
        assert_eq!(fetched.insert(&cx, c, own(j)), Ok(true), "{}", j);
    }
    assert_eq!(fetched.insert(&cx, &certs[4], own(4)), Err(FetchError::Full));
    assert_eq!(fetched.insert(&cx, &certs[2], own(2)), Ok(false));
    assert_eq!(fetched.len(), 4);
    // Looked up by key, root and class.
    for (j, r) in roots.iter().enumerate().take(4) {
        assert_eq!(fetched.get(&k6, r, SourceClass::OwnNode), Some(&own(j)));
        assert_eq!(fetched.get(&k6, r, SourceClass::Verified), None);
    }
    assert_eq!(fetched.get(&k6, &roots[4], SourceClass::OwnNode), None);
    // Key 6 leaves each of the four certificates and key 7 stays; the
    // others wait for a vote the node does not keep.
    let empty = VoteSet::new(DAY);
    let k7: BTreeSet<B32> = key_ids(&n, 7..8);
    for (j, c) in certs.iter().enumerate().take(4) {
        let Ok(Supersession::Superseded(s)) = supersede(&cx, c, &empty, &fetched) else { panic!("{}", j) };
        assert_eq!(signers_of(&n, &s), k7, "{}", j);
    }
    assert_eq!(supersede(&cx, &certs[5], &empty, &fetched), Ok(Supersession::NeedVotes(vec![k6])));
}

/// The four-made-up-roots attack on the per-key cap (P53 §9.3). Key 6
/// signs the real root, and a peer's certificate carries that vote with
/// keys 0-5; the node holds the raw votes of 0-5 only. Key 6 then signs
/// four made-up roots, wraps each vote alone in a certificate, and its
/// double vote is proven. Each made-up certificate's only group is all
/// void: it leaves whole, with no vote fetched, and its vote is refused,
/// so the four take none of key 6's fetched votes. The real vote is kept
/// when it comes, and key 6 leaves the real certificate. Before the fix
/// each made-up certificate waited for key 6's vote, the four fetched
/// votes filled the cap, and the real one was refused as `Full`: the real
/// certificate kept the void signer for good.
#[test]
fn four_made_up_roots_do_not_fill_the_fetched_votes_cap() {
    let mut n = net(10, 0);
    let window = Window::normal(DAY);
    let root = cycle_root(&hdr(), &n.nid);
    let mine = own_node_votes(&n, root, 0..6);
    let real = {
        let all = own_node_votes(&n, root, 0..7);
        let held = roots_of(&n, &all);
        assemble(&ctx(&n, &held, window, window.opens + 3_600), &hdr(), &all).unwrap().unwrap()
    };
    let made_up: Vec<(B32, Certificate)> = (0..4)
        .map(|j| {
            let h = header(DAY, &format!("made up {}", j), 1_000_000);
            let r = cycle_root(&h, &n.nid);
            let mut s = VoteSet::new(DAY);
            s.insert(accepted(&n, 6, r)).unwrap();
            let held = roots_of(&n, &s);
            (r, assemble(&ctx(&n, &held, window, window.opens + 60), &h, &s).unwrap().unwrap())
        })
        .collect();
    void_key(&mut n, 6);
    let k6 = n.keys[6].public_key().key_id();
    let roots = roots_of(&n, &mine);
    let cx = ctx(&n, &roots, window, window.final_at() + 60);
    let mut fetched = FetchedVotes::new(DAY);
    for (r, c) in &made_up {
        assert_eq!(supersede(&cx, c, &mine, &fetched), Ok(Supersession::Empty));
        assert_eq!(fetched.insert(&cx, c, served(&n, 6, *r)), Err(FetchError::NotNeeded));
    }
    assert!(fetched.is_empty());
    assert_eq!(supersede(&cx, &real, &mine, &fetched), Ok(Supersession::NeedVotes(vec![k6])));
    assert_eq!(fetched.insert(&cx, &real, served(&n, 6, root)), Ok(true));
    let Ok(Supersession::Superseded(s)) = supersede(&cx, &real, &mine, &fetched) else { panic!() };
    assert_eq!(signers_of(&n, &s), key_ids(&n, 0..6));
    verify_with_local_roster(&s, &n.build, &n.nid).unwrap();
}

/// The verifier's round-5 note on `FetchedVotes::insert`: it read the bits
/// of the certificate it was given without verifying it. Void key 6 signs
/// four made-up roots and forges a certificate for each with honest key 7's
/// bit beside its own, an aggregate that does not verify. With those, the
/// all-void check passed, each made-up vote was kept, the four filled the
/// key's cap, and its vote in the real certificate was refused as `Full`:
/// key 6 never left it. Now a certificate that does not verify against the
/// roster takes nothing, and the real vote is kept.
#[test]
fn forged_certificates_do_not_fill_the_fetched_votes_cap() {
    let mut n = net(10, 0);
    let window = Window::normal(DAY);
    let root = cycle_root(&hdr(), &n.nid);
    let mine = own_node_votes(&n, root, 0..6);
    let real = {
        let all = own_node_votes(&n, root, 0..7);
        let held = roots_of(&n, &all);
        assemble(&ctx(&n, &held, window, window.opens + 3_600), &hdr(), &all).unwrap().unwrap()
    };
    let i7 = n.build.roster.index_of(&n.keys[7].public_key().key_id()).unwrap();
    let forged: Vec<(B32, Certificate)> = (0..4)
        .map(|j| {
            let h = header(DAY, &format!("forged {}", j), 1_000_000);
            let r = cycle_root(&h, &n.nid);
            let mut s = VoteSet::new(DAY);
            s.insert(accepted(&n, 6, r)).unwrap();
            let held = roots_of(&n, &s);
            let mut c = assemble(&ctx(&n, &held, window, window.opens + 60), &h, &s).unwrap().unwrap();
            protocol::messages::set_bit(&mut c.groups[0].bitfield, i7);
            (r, c)
        })
        .collect();
    void_key(&mut n, 6);
    let roots = roots_of(&n, &mine);
    let cx = ctx(&n, &roots, window, window.final_at() + 60);
    for (_, c) in &forged {
        // Refused on its group weight, before any pairing (the security
        // review's M5).
        assert!(matches!(verify_with_local_roster(c, &n.build, &n.nid), Err(CertError::Totals(_))));
    }
    let mut fetched = FetchedVotes::new(DAY);
    for (r, c) in &forged {
        assert_eq!(fetched.insert(&cx, c, served(&n, 6, *r)), Err(FetchError::UnverifiedCertificate));
    }
    assert!(fetched.is_empty());
    assert_eq!(
        supersede(&cx, &real, &mine, &fetched),
        Ok(Supersession::NeedVotes(vec![n.keys[6].public_key().key_id()]))
    );
    assert_eq!(fetched.insert(&cx, &real, served(&n, 6, root)), Ok(true));
    let Ok(Supersession::Superseded(s)) = supersede(&cx, &real, &mine, &fetched) else { panic!() };
    assert_eq!(signers_of(&n, &s), key_ids(&n, 0..6));
    // A certificate whose totals were altered does not verify either.
    let mut tampered = real.clone();
    tampered.signed_weight += 1;
    assert_eq!(fetched.insert(&cx, &tampered, served(&n, 6, root)), Err(FetchError::UnverifiedCertificate));
}

/// A group whose signers are all void leaves whole, with no vote needed,
/// while another group of the same certificate loses its void signers by
/// subtraction. Here key 6 signed under OWN_NODE alone and keys 1 and 3
/// under VERIFIED; keys 6 and 3 are void, and the node holds only key 3's
/// vote. Supersession and a merge both drop the OWN_NODE group and key 3.
#[test]
fn an_all_void_group_leaves_whole() {
    let mut n = net(10, 0);
    let window = Window::normal(DAY);
    let root = cycle_root(&hdr(), &n.nid);
    let verified = |n: &Net, i: usize| {
        let v = served_as(n, i, root, SourceClass::Verified);
        validate_vote(&v, &n.nid, &window, &n.resolved, &n.ex, window.opens + 60).unwrap()
    };
    let mut all = VoteSet::new(DAY);
    all.insert(accepted(&n, 6, root)).unwrap();
    all.insert(verified(&n, 1)).unwrap();
    all.insert(verified(&n, 3)).unwrap();
    let mut held = VoteSet::new(DAY);
    held.insert(verified(&n, 3)).unwrap();
    held.insert(verified(&n, 1)).unwrap();
    let (c, local) = {
        let r = roots_of(&n, &all);
        let cx = ctx(&n, &r, window, window.opens + 3_600);
        (assemble(&cx, &hdr(), &all).unwrap().unwrap(), assemble(&cx, &hdr(), &held).unwrap().unwrap())
    };
    assert_eq!(c.groups.len(), 2);
    void_key(&mut n, 6);
    void_key(&mut n, 3);
    let roots = roots_of(&n, &held);
    let cx = ctx(&n, &roots, window, window.final_at() + 60);
    let Ok(Supersession::Superseded(s)) = supersede(&cx, &c, &held, &no_fetch()) else { panic!() };
    assert_eq!(s.groups.len(), 1);
    assert_eq!(signers_of(&n, &s), key_ids(&n, 1..2));
    verify_with_local_roster(&s, &n.build, &n.nid).unwrap();
    // A merge takes the received certificate over without them: the local
    // one (keys 1 and 3) keeps key 1 alone, as does the received one.
    let cm = ctx(&n, &roots, window, window.opens + 3_700);
    assert_eq!(merge(&cm, &local, &c, &held, &no_fetch()), MergeOutcome::KeepLocal);
    // Without key 3's vote, only key 3's is needed: none for key 6.
    let only_1 = {
        let mut v = VoteSet::new(DAY);
        v.insert(verified(&n, 1)).unwrap();
        v
    };
    let k3 = n.keys[3].public_key().key_id();
    assert_eq!(supersede(&cx, &c, &only_1, &no_fetch()), Ok(Supersession::NeedVotes(vec![k3])));
}

/// Votes for `range`, accepted in the window, under OWN_NODE.
fn own_node_votes(n: &Net, root: B32, range: std::ops::Range<usize>) -> VoteSet {
    let mut s = VoteSet::new(DAY);
    for i in range {
        s.insert(accepted(n, i, root)).unwrap();
    }
    s
}

/// P53 §9.3: a superseding certificate is verified before it is returned,
/// so a subtraction from an aggregate that did not hold the vote fails
/// instead of yielding a certificate that does not verify. Here the local
/// certificate's aggregate lacks key 0's signature although its bit is
/// set. (The round-3 test also held for key 0 a vote whose signature is not
/// its own, an `AcceptedVote` built by hand. That no longer compiles:
/// `validate_vote` makes every `AcceptedVote`.)
#[test]
fn supersede_verifies_what_it_subtracted() {
    let mut n = net(10, 0);
    let root = cycle_root(&hdr(), &n.nid);
    let window = Window::normal(DAY);
    let votes = own_node_votes(&n, root, 0..5);
    let roots = roots_of(&n, &votes);
    let (local, without_0) = {
        let c = ctx(&n, &roots, window, window.opens + 3_600);
        let a = |s: &VoteSet| assemble(&c, &hdr(), s).unwrap().unwrap();
        (a(&votes), a(&own_node_votes(&n, root, 1..5)))
    };
    void_key(&mut n, 0);
    let c = ctx(&n, &roots, window, window.final_at() + 60);
    assert!(matches!(supersede(&c, &local, &votes, &no_fetch()), Ok(Supersession::Superseded(_))));
    let mut bad = local.clone();
    bad.groups[0].aggregate = without_0.groups[0].aggregate;
    assert_eq!(supersede(&c, &bad, &votes, &no_fetch()), Err(CertError::Aggregate(SourceClass::OwnNode)));
}

/// The same for a merge (P53 §9.1, §9.3): a result from which a vote was
/// subtracted is verified before it is returned when it combines the two
/// certificates and the local one's aggregate lacks void key 0's
/// signature. Taking over a received certificate subtracts from an
/// aggregate the merge verified first, with a vote whose signature was
/// checked (`validate_vote` or `FetchedVotes`), so there the check guards
/// against nothing an input can still bring: the round-3 test reached it
/// with an `AcceptedVote` built by hand, which no longer compiles.
#[test]
fn merge_verifies_what_it_subtracted() {
    let mut n = net(10, 0);
    let root = cycle_root(&hdr(), &n.nid);
    let window = Window::normal(DAY);
    let all = own_node_votes(&n, root, 0..6);
    let roots = roots_of(&n, &all);
    let (local, without_0, disjoint, superset, low) = {
        let c = ctx(&n, &roots, window, window.opens + 3_600);
        let a = |r: std::ops::Range<usize>| assemble(&c, &hdr(), &own_node_votes(&n, root, r)).unwrap().unwrap();
        (a(0..3), a(1..3), a(3..6), a(0..6), a(0..2))
    };
    void_key(&mut n, 0);
    let c = ctx(&n, &roots, window, window.opens + 3_700);
    assert!(matches!(merge(&c, &local, &disjoint, &all, &no_fetch()), MergeOutcome::Combined(_)));
    let mut bad = local.clone();
    bad.groups[0].aggregate = without_0.groups[0].aggregate;
    assert!(matches!(merge(&c, &bad, &disjoint, &all, &no_fetch()), MergeOutcome::Incompatible(_)));

    void_key(&mut n, 4);
    let c = ctx(&n, &roots, window, window.opens + 3_700);
    let MergeOutcome::Replace(r) = merge(&c, &low, &superset, &all, &no_fetch()) else { panic!() };
    verify_with_local_roster(&r, &n.build, &n.nid).unwrap();
    let want: BTreeSet<B32> = [1, 2, 3, 5].into_iter().map(|i| n.keys[i].public_key().key_id()).collect();
    assert_eq!(signers_of(&n, &r), want);
}

#[test]
fn adopt_takes_a_verified_certificate_with_this_nodes_own_flags() {
    // A peer's certificate of 5 signers; this node holds none of their votes.
    let n = net(8, 5);
    let window = Window::normal(DAY);
    let roots = roots_of(&n, &n.votes);
    let theirs = assemble(&ctx(&n, &roots, window, window.opens + 60), &hdr(), &n.votes).unwrap().unwrap();
    let empty = VoteSet::new(DAY);
    let none = BTreeSet::new();
    let mine = ctx(&n, &none, window, window.opens + 120);
    let MergeOutcome::Replace(c) = adopt(&mine, &theirs, &empty, &no_fetch()) else { panic!("not adopted") };
    assert_eq!(signers_of(&n, &c), key_ids(&n, 0..5));
    verify_with_local_roster(&c, &n.build, &n.nid).unwrap();
    // A forged flag is not copied.
    let mut forged = theirs.clone();
    forged.flags |= flags::SPLIT;
    let MergeOutcome::Replace(c) = adopt(&mine, &forged, &empty, &no_fetch()) else { panic!() };
    assert!(!c.has(flags::SPLIT));
    // From the final time on, adopting would add signers: refused.
    let late = ctx(&n, &none, window, window.final_at());
    assert_eq!(adopt(&late, &theirs, &empty, &no_fetch()), MergeOutcome::SignersClosed);
    // A tampered aggregate does not verify.
    let mut bad = theirs.clone();
    bad.groups[0].aggregate = theirs.groups[1].aggregate;
    assert!(matches!(adopt(&mine, &bad, &empty, &no_fetch()), MergeOutcome::Incompatible(_)));
    // Another roster is not this node's to adopt.
    let mut other = theirs;
    other.roster_root = [9; 32];
    assert!(matches!(adopt(&mine, &other, &empty, &no_fetch()), MergeOutcome::Incompatible(_)));
}

#[test]
fn adopt_drops_void_signers_or_asks_for_their_votes() {
    let mut n = net(8, 5);
    let window = Window::normal(DAY);
    let roots = roots_of(&n, &n.votes);
    let theirs = assemble(&ctx(&n, &roots, window, window.opens + 60), &hdr(), &n.votes).unwrap().unwrap();
    void_key(&mut n, 1);
    let none = BTreeSet::new();
    let mine = ctx(&n, &none, window, window.opens + 120);
    // Without key 1's vote it cannot subtract it: fetch it first.
    assert_eq!(
        adopt(&mine, &theirs, &VoteSet::new(DAY), &no_fetch()),
        MergeOutcome::NeedVotes(vec![n.keys[1].public_key().key_id()])
    );
    // With it, the certificate is taken without the void signer.
    let MergeOutcome::Replace(c) = adopt(&mine, &theirs, &n.votes, &no_fetch()) else { panic!() };
    let mut want = key_ids(&n, 0..5);
    want.remove(&n.keys[1].public_key().key_id());
    assert_eq!(signers_of(&n, &c), want);
}

#[test]
fn finalize_sets_final_and_keeps_the_signers() {
    let n = net(8, 6);
    let window = Window::normal(DAY);
    let roots = roots_of(&n, &n.votes);
    let partial = assemble(&ctx(&n, &roots, window, window.opens + 60), &hdr(), &n.votes).unwrap().unwrap();
    assert!(!partial.has(flags::FINAL));
    let at_final = ctx(&n, &roots, window, window.final_at());
    let f = finalize(&at_final, &partial, &n.votes).unwrap();
    assert!(f.has(flags::FINAL));
    assert_eq!(signers_of(&n, &f), signers_of(&n, &partial));
    assert_eq!(f.signed_weight, partial.signed_weight);
    // A certificate that does not verify is refused.
    let mut bad = partial;
    bad.signed_weight += 1;
    assert!(finalize(&at_final, &bad, &n.votes).is_err());
}
