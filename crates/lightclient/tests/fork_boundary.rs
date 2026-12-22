//! Updates that span a fork boundary. No real fixture has one: for a past
//! period the light-client API serves only the period's best update, whose
//! attested, finalized and signature slots lie in one period, and every
//! mainnet fork from Altair on starts on a period boundary. So these chains
//! are built here, at the real mainnet fork epochs and versions: sparse
//! Merkle trees stand in for the beacon states and block bodies, and sync
//! committees of blst keys really sign.
//!
//! Around each boundary, with P the first period of the new fork:
//!
//! - a bootstrap in P - 1 with committee A, and an update in P - 1 that
//!   teaches the store committee B of period P;
//! - the spanning update: attested in P (the new fork's header, state
//!   layout and signing domain), finalized in P - 1 (the old fork's header),
//!   signed by B;
//! - an update of P that rotates the committees;
//! - a signature on the boundary: attested in the last slot of P - 1 and
//!   signed in the first slot of P, under the old fork's version, since the
//!   domain is that of `signature_slot - 1`.

use std::collections::BTreeMap;

use blst::min_pk::{AggregatePublicKey, AggregateSignature, PublicKey, SecretKey, Signature};
use lightclient::bls::ETH_BLS_DST;
use lightclient::config::{
    compute_domain, compute_signing_root, compute_sync_committee_period_at_slot, ForkSchedule, DOMAIN_SYNC_COMMITTEE,
    EPOCHS_PER_SYNC_COMMITTEE_PERIOD, MAINNET_UNKNOWN_FORK_EPOCH, SLOTS_PER_EPOCH,
};
use lightclient::ssz::{hash_pair, ZERO};
use lightclient::{
    bootstrap_with_schedule, finalized_execution, process_update, BeaconBlockHeader, Error, Fork, LightClientBootstrap,
    LightClientHeader, LightClientUpdate, Root, Slot, Store, SyncAggregate, SyncCommittee, UpdateEffect,
    MAINNET_GENESIS_VALIDATORS_ROOT,
};

const GVR: &Root = &MAINNET_GENESIS_VALIDATORS_ROOT;
const SLOTS_PER_PERIOD: Slot = SLOTS_PER_EPOCH * EPOCHS_PER_SYNC_COMMITTEE_PERIOD;
/// Signers of every aggregate here: above 342 of 512.
const PARTICIPANTS: usize = 400;

fn depth(gindex: u64) -> u32 {
    63 - gindex.leading_zeros()
}

/// A distinct non-zero node for `n`.
fn filler(n: u64) -> Root {
    let mut r = [0xa5; 32];
    r[..8].copy_from_slice(&n.to_le_bytes());
    r
}

/// A sparse Merkle tree: leaves at chosen generalized indices, a distinct
/// filler node for every subtree that holds none.
struct Tree(BTreeMap<u64, Root>);

impl Tree {
    fn new(leaves: &[(u64, Root)]) -> Self {
        Tree(leaves.iter().copied().collect())
    }

    fn node(&self, g: u64) -> Root {
        if let Some(leaf) = self.0.get(&g) {
            return *leaf;
        }
        if self.0.keys().any(|&k| k > g && k >> (depth(k) - depth(g)) == g) {
            hash_pair(&self.node(2 * g), &self.node(2 * g + 1))
        } else {
            filler(g)
        }
    }

    fn root(&self) -> Root {
        self.node(1)
    }

    /// The siblings from `g` up to the root.
    fn branch(&self, g: u64) -> Vec<Root> {
        let mut out = Vec::new();
        let mut x = g;
        while x > 1 {
            out.push(self.node(x ^ 1));
            x >>= 1;
        }
        out
    }
}

/// `BeaconState` generalized indices, written out rather than taken from
/// the library: (finalized root, current committee, next committee).
fn gindices(fork: Fork) -> (u64, u64, u64) {
    if fork >= Fork::Electra {
        (169, 86, 87)
    } else {
        (105, 54, 55)
    }
}

/// Mainnet fork versions: the fork's index in the first byte.
fn version(fork: Fork) -> [u8; 4] {
    [fork as u8, 0, 0, 0]
}

/// A sync committee of 512 members drawn from eight keys (on mainnet too a
/// validator can sit in a committee more than once).
struct Committee {
    keys: Vec<SecretKey>,
    committee: SyncCommittee,
}

fn committee(seed: u8) -> Committee {
    let keys: Vec<SecretKey> = (0..8u8)
        .map(|i| {
            let mut ikm = [seed; 32];
            ikm[0] = i;
            SecretKey::key_gen(&ikm, &[]).unwrap()
        })
        .collect();
    let pks: Vec<PublicKey> = keys.iter().map(SecretKey::sk_to_pk).collect();
    let members: Vec<&PublicKey> = (0..512).map(|i| &pks[i % 8]).collect();
    let aggregate = AggregatePublicKey::aggregate(&members, false).unwrap().to_public_key().to_bytes();
    let committee = SyncCommittee::new(members.iter().map(|k| k.to_bytes()).collect(), aggregate).unwrap();
    Committee { keys, committee }
}

/// The first `PARTICIPANTS` members sign `attested` under `fork`'s version.
fn sign(signer: &Committee, attested: &BeaconBlockHeader, fork: Fork) -> SyncAggregate {
    let domain = compute_domain(DOMAIN_SYNC_COMMITTEE, version(fork), GVR);
    let message = compute_signing_root(&attested.hash_tree_root(), &domain);
    let signatures: Vec<Signature> = signer.keys.iter().map(|k| k.sign(&message, ETH_BLS_DST, &[])).collect();
    let parts: Vec<&Signature> = (0..PARTICIPANTS).map(|i| &signatures[i % 8]).collect();
    let mut bits = [0u8; 64];
    for i in 0..PARTICIPANTS {
        bits[i / 8] |= 1 << (i % 8);
    }
    SyncAggregate {
        sync_committee_bits: bits,
        sync_committee_signature: AggregateSignature::aggregate(&parts, false).unwrap().to_signature().to_bytes(),
    }
}

/// A header at `slot` in `fork`'s shape: no execution part before Capella,
/// the 15-field payload header in Capella, 17 fields from Deneb, proven
/// against the body root at generalized index 25.
fn header(fork: Fork, slot: Slot, state_root: Root) -> LightClientHeader {
    let mut h = LightClientHeader::empty();
    h.beacon = BeaconBlockHeader {
        slot,
        proposer_index: slot % 1_000,
        parent_root: filler(slot),
        state_root,
        body_root: filler(slot + 1),
    };
    if fork >= Fork::Capella {
        let x = &mut h.execution;
        x.block_number = slot / 2;
        x.block_hash = filler(slot ^ 0xffff);
        x.timestamp = 1_606_824_023 + 12 * slot;
        x.gas_limit = 36_000_000;
        if fork >= Fork::Deneb {
            x.blob_gas_used = 393_216;
            x.excess_blob_gas = 1;
        }
        let root = if fork >= Fork::Deneb { x.hash_tree_root_deneb() } else { x.hash_tree_root_capella() };
        let body = Tree::new(&[(25, root)]);
        h.beacon.body_root = body.root();
        h.execution_branch = body.branch(25).try_into().unwrap();
    }
    h
}

fn bootstrap(fork: Fork, slot: Slot, committee: &SyncCommittee) -> (Root, LightClientBootstrap) {
    let (_, current, _) = gindices(fork);
    let state = Tree::new(&[(current, committee.hash_tree_root())]);
    let header = header(fork, slot, state.root());
    let root = header.beacon.hash_tree_root();
    (
        root,
        LightClientBootstrap {
            header,
            current_sync_committee: committee.clone(),
            current_sync_committee_branch: state.branch(current),
        },
    )
}

/// What an update is built from.
#[derive(Clone, Copy)]
struct Plan<'a> {
    attested: (Fork, Slot),
    finalized: (Fork, Slot),
    next: Option<&'a SyncCommittee>,
    /// The fork whose `BeaconState` layout the attested state has: the
    /// attested header's, unless a test says otherwise.
    layout: Fork,
    signer: &'a Committee,
    /// The fork whose version the signers use.
    domain: Fork,
    signature_slot: Slot,
}

fn build(p: Plan) -> LightClientUpdate {
    let finalized = header(p.finalized.0, p.finalized.1, filler(p.finalized.1 ^ 0x5555));
    let (finalized_gindex, _, next_gindex) = gindices(p.layout);
    let mut leaves = vec![(finalized_gindex, finalized.beacon.hash_tree_root())];
    if let Some(next) = p.next {
        leaves.push((next_gindex, next.hash_tree_root()));
    }
    let state = Tree::new(&leaves);
    let attested = header(p.attested.0, p.attested.1, state.root());
    let (next_sync_committee, next_sync_committee_branch) = match p.next {
        Some(c) => (c.clone(), state.branch(next_gindex)),
        None => (SyncCommittee::empty(), vec![ZERO; depth(next_gindex) as usize]),
    };
    LightClientUpdate {
        sync_aggregate: sign(p.signer, &attested.beacon, p.domain),
        attested_header: attested,
        next_sync_committee,
        next_sync_committee_branch,
        finality_branch: state.branch(finalized_gindex),
        finalized_header: finalized,
        signature_slot: p.signature_slot,
    }
}

/// The chain up to a boundary: a store in the last period before `after`
/// that knows the next period's committee.
struct Boundary {
    before: Fork,
    after: Fork,
    /// The first slot of `after`, and of its first period.
    first: Slot,
    a: Committee,
    b: Committee,
    c: Committee,
    store: Store,
    /// A wall clock past every slot used here.
    now: Slot,
}

fn boundary(after: Fork, schedule: ForkSchedule) -> Boundary {
    let epoch = ForkSchedule::mainnet().fork_epoch(after);
    assert_eq!(epoch % EPOCHS_PER_SYNC_COMMITTEE_PERIOD, 0, "{after:?} starts a period");
    let first = epoch * SLOTS_PER_EPOCH;
    let before = Fork::ALL[after as usize - 1];
    let p0 = first - SLOTS_PER_PERIOD;
    let (a, b, c) = (committee(1), committee(2), committee(3));
    let (root, bs) = bootstrap(before, p0 + 64, &a.committee);
    let mut store = bootstrap_with_schedule(schedule, &root, &bs).unwrap();
    let u = build(Plan {
        attested: (before, p0 + 200),
        finalized: (before, p0 + 128),
        next: Some(&b.committee),
        layout: before,
        signer: &a,
        domain: before,
        signature_slot: p0 + 201,
    });
    let e = process_update(&mut store, &u, p0 + 202, GVR).unwrap();
    assert!(e.next_sync_committee_learned && e.finalized_advanced && !e.period_advanced, "{e:?}");
    Boundary { before, after, first, a, b, c, store, now: first + SLOTS_PER_PERIOD - 1 }
}

impl Boundary {
    /// Processes `u` on a copy of the store, which must stay unchanged on
    /// error.
    fn process(&self, u: &LightClientUpdate) -> (Result<UpdateEffect, Error>, Store) {
        let mut s = self.store.clone();
        let r = process_update(&mut s, u, self.now, GVR);
        if r.is_err() {
            assert_eq!(s, self.store, "a rejected update must leave the store unchanged");
        }
        (r, s)
    }

    /// Attested just after the boundary, finalized just before it.
    fn spanning(&self) -> Plan<'_> {
        Plan {
            attested: (self.after, self.first + 20),
            finalized: (self.before, self.first - 32),
            next: Some(&self.c.committee),
            layout: self.after,
            signer: &self.b,
            domain: self.after,
            signature_slot: self.first + 21,
        }
    }

    /// Attested in the last slot before the boundary, signed in the first
    /// slot after it.
    fn signed_on_the_boundary(&self) -> Plan<'_> {
        Plan {
            attested: (self.before, self.first - 1),
            finalized: (self.before, self.first - 96),
            next: None,
            layout: self.before,
            signer: &self.b,
            domain: self.before,
            signature_slot: self.first,
        }
    }
}

/// The checks every boundary shares; returns the boundary for its own.
fn spanning_update_crosses(after: Fork) -> Boundary {
    let bd = boundary(after, ForkSchedule::mainnet());
    let span = bd.spanning();
    let u = build(span);
    let (r, mut store) = bd.process(&u);

    // Finalized moves to the old fork's header; the committee of P stays
    // next, since the finalized header is still in P - 1; the committee in
    // the attested state (C) is not learned yet.
    let effect = UpdateEffect { finalized_advanced: true, next_sync_committee_learned: false, period_advanced: false };
    assert_eq!(r, Ok(effect), "{after:?}");
    assert_eq!(store.finalized_header(), &u.finalized_header);
    assert_eq!(store.schedule().fork_at_slot(store.finalized_header().beacon.slot).unwrap(), bd.before);
    assert_eq!(store.finalized_period(), bd.first / SLOTS_PER_PERIOD - 1);
    assert_eq!(store.next_sync_committee(), Some(&bd.b.committee));

    // An update of P finalized in P rotates the committees.
    let rotate = build(Plan {
        attested: (after, bd.first + 300),
        finalized: (after, bd.first + 200),
        signature_slot: bd.first + 301,
        ..span
    });
    let e = process_update(&mut store, &rotate, bd.now, GVR).unwrap();
    assert!(e.finalized_advanced && e.period_advanced && e.next_sync_committee_learned, "{after:?}: {e:?}");
    assert_eq!(store.current_sync_committee(), &bd.b.committee);
    assert_eq!(store.next_sync_committee(), Some(&bd.c.committee));
    assert_eq!(store.schedule().fork_at_slot(store.finalized_header().beacon.slot).unwrap(), after);
    let x = &rotate.finalized_header.execution;
    assert_eq!(finalized_execution(&store), Ok((x.block_number, x.block_hash)));

    // Signed under the old fork's version: signature_slot - 1 is in the
    // new fork, so the domain is the new fork's.
    assert_eq!(bd.process(&build(Plan { domain: bd.before, ..span })).0, Err(Error::InvalidSignature));
    // Signed by the store's current committee instead of period P's.
    assert_eq!(bd.process(&build(Plan { signer: &bd.a, ..span })).0, Err(Error::InvalidSignature));
    // A tampered finality branch.
    let mut t = u.clone();
    t.finality_branch[2][0] ^= 1;
    assert_eq!(bd.process(&t).0, Err(Error::InvalidFinalityBranch));
    bd
}

#[test]
fn mainnet_versions_are_the_fork_index() {
    for entry in ForkSchedule::mainnet().forks() {
        assert_eq!(entry.version, version(entry.fork));
    }
}

#[test]
fn bellatrix_to_capella_update_spans_the_boundary() {
    let bd = spanning_update_crosses(Fork::Capella);
    let span = bd.spanning();
    // The finalized header is Bellatrix: it carries no execution block.
    let (_, store) = bd.process(&build(span));
    assert_eq!(finalized_execution(&store), Err(Error::NoExecutionPayload));
    // In the Capella update it is the upgraded empty header; execution data
    // there is refused.
    let mut u = build(span);
    assert_eq!(u.finalized_header.execution, lightclient::ExecutionPayloadHeader::empty());
    u.finalized_header.execution.block_number = 1;
    assert_eq!(bd.process(&u).0, Err(Error::UnexpectedExecutionPayload));
    // A Capella-shaped finalized header at a Bellatrix slot too.
    let u = build(Plan { finalized: (Fork::Capella, bd.first - 32), ..span });
    assert_eq!(bd.process(&u).0, Err(Error::UnexpectedExecutionPayload));
}

#[test]
fn capella_to_deneb_update_spans_the_boundary() {
    let bd = spanning_update_crosses(Fork::Deneb);
    let span = bd.spanning();
    // The Capella finalized header is proven in the 15-field shape, inside a
    // Deneb update.
    let (_, store) = bd.process(&build(span));
    let x = &store.finalized_header().execution;
    assert_eq!((x.blob_gas_used, x.excess_blob_gas), (0, 0));
    assert!(finalized_execution(&store).is_ok());
    // Blob gas on the Capella header is refused, and without it the Deneb
    // shape's root does not prove.
    let mut u = build(Plan { finalized: (Fork::Deneb, bd.first - 32), ..span });
    assert_eq!(bd.process(&u).0, Err(Error::UnexpectedBlobGas));
    u.finalized_header.execution.blob_gas_used = 0;
    u.finalized_header.execution.excess_blob_gas = 0;
    assert_eq!(bd.process(&u).0, Err(Error::InvalidExecutionBranch));
}

#[test]
fn deneb_to_electra_update_spans_the_boundary() {
    let bd = spanning_update_crosses(Fork::Electra);
    let span = bd.spanning();
    // The attested state has Electra's layout: 7-node finality branch,
    // 6-node committee branch; the finalized header is Deneb's.
    let u = build(span);
    assert_eq!((u.finality_branch.len(), u.next_sync_committee_branch.len()), (7, 6));
    // Deneb's generalized indices for an Electra attested state fail.
    let deneb_layout = build(Plan { layout: Fork::Deneb, ..span });
    assert_eq!(bd.process(&deneb_layout).0, Err(Error::InvalidFinalityBranch));
    // Electra's for a Deneb attested state fail as well.
    let on_boundary = bd.signed_on_the_boundary();
    let electra_layout = build(Plan { layout: Fork::Electra, ..on_boundary });
    assert_eq!(bd.process(&electra_layout).0, Err(Error::InvalidFinalityBranch));
    // Signed in Electra's first slot, the next committee too is proven at
    // the attested slot's index, Deneb's 55 (5 nodes); an extra non-zero
    // node, as an Electra-length branch would have, fails.
    let mut u = build(Plan { next: Some(&bd.b.committee), ..on_boundary });
    assert_eq!(u.next_sync_committee_branch.len(), 5);
    assert_eq!(bd.process(&u).0, Ok(UpdateEffect { finalized_advanced: true, ..UpdateEffect::default() }));
    u.next_sync_committee_branch.insert(0, [1; 32]);
    assert_eq!(bd.process(&u).0, Err(Error::InvalidNextSyncCommitteeBranch));
}

#[test]
fn electra_to_fulu_update_spans_the_boundary() {
    // Fulu changes only the fork version.
    spanning_update_crosses(Fork::Fulu);
}

#[test]
fn signature_slot_on_the_boundary_uses_the_previous_slots_fork() {
    for after in [Fork::Capella, Fork::Deneb, Fork::Electra, Fork::Fulu] {
        let bd = boundary(after, ForkSchedule::mainnet());
        let plan = bd.signed_on_the_boundary();
        let u = build(plan);
        // Signed by period P's committee under the old fork's version.
        let (r, store) = bd.process(&u);
        assert_eq!(r, Ok(UpdateEffect { finalized_advanced: true, ..UpdateEffect::default() }), "{after:?}");
        assert_eq!(store.finalized_header(), &u.finalized_header);
        // Under the new fork's version, or by the committee of P - 1: refused.
        assert_eq!(bd.process(&build(Plan { domain: after, ..plan })).0, Err(Error::InvalidSignature), "{after:?}");
        assert_eq!(bd.process(&build(Plan { signer: &bd.a, ..plan })).0, Err(Error::InvalidSignature), "{after:?}");

        // A build that does not know the new fork stops at its first slot,
        // even for a header attested before it.
        let epoch = ForkSchedule::mainnet().fork_epoch(after);
        let unknown = ForkSchedule::mainnet().with_unknown_fork_epoch(epoch);
        let bd = boundary(after, unknown);
        assert_eq!(bd.process(&u).0, Err(Error::UnknownFork { epoch }), "{after:?}");
        assert_eq!(bd.process(&build(bd.spanning())).0, Err(Error::UnknownFork { epoch }), "{after:?}");
    }
}

#[test]
fn mainnet_default_horizon_refuses_the_next_forks_earliest_slot() {
    // ForkSchedule::mainnet() stops at the first epoch of the earliest
    // reported Glamsterdam date, though these headers keep Fulu's shape.
    let h = MAINNET_UNKNOWN_FORK_EPOCH;
    let first = h * SLOTS_PER_EPOCH;
    let period_start = first / SLOTS_PER_PERIOD * SLOTS_PER_PERIOD;
    let a = committee(1);
    let (root, bs) = bootstrap(Fork::Fulu, period_start + 64, &a.committee);
    let run = |schedule: ForkSchedule, attested: Slot, signature_slot: Slot| {
        let mut store = bootstrap_with_schedule(schedule, &root, &bs).unwrap();
        let u = build(Plan {
            attested: (Fork::Fulu, attested),
            finalized: (Fork::Fulu, first - 96),
            next: None,
            layout: Fork::Fulu,
            signer: &a,
            domain: Fork::Fulu,
            signature_slot,
        });
        process_update(&mut store, &u, signature_slot + 10, GVR)
    };
    let mainnet = ForkSchedule::mainnet();
    assert!(run(mainnet, first - 2, first - 1).unwrap().finalized_advanced);
    assert_eq!(run(mainnet, first - 1, first), Err(Error::UnknownFork { epoch: h }));
    assert_eq!(run(mainnet, first, first + 1), Err(Error::UnknownFork { epoch: h }));
    // Configured later (say the date is set a week on), the same data passes.
    let later = mainnet.with_unknown_fork_epoch(h + 7 * 225);
    assert!(run(later, first - 1, first).unwrap().finalized_advanced);
    assert!(run(later, first, first + 1).unwrap().finalized_advanced);
}

#[test]
fn phase0_headers_are_an_unknown_fork() {
    let s = ForkSchedule::mainnet();
    let first = s.fork_epoch(Fork::Altair) * SLOTS_PER_EPOCH;
    assert_eq!(first % SLOTS_PER_PERIOD, 0);
    let a = committee(1);

    // A phase 0 bootstrap whose committee branch proves (the state is built
    // here): there is no light-client protocol before Altair.
    let slot = first - SLOTS_PER_PERIOD + 64;
    let (root, bs) = bootstrap(Fork::Phase0, slot, &a.committee);
    assert_eq!(bootstrap_with_schedule(s, &root, &bs), Err(Error::UnknownFork { epoch: slot / 32 }));

    // An Altair update whose finalized header lies in phase 0.
    let (root, bs) = bootstrap(Fork::Altair, first + 64, &a.committee);
    let store = bootstrap_with_schedule(s, &root, &bs).unwrap();
    let plan = Plan {
        attested: (Fork::Altair, first + 200),
        finalized: (Fork::Phase0, first - 32),
        next: None,
        layout: Fork::Altair,
        signer: &a,
        domain: Fork::Altair,
        signature_slot: first + 201,
    };
    let mut s1 = store.clone();
    let r = process_update(&mut s1, &build(plan), first + 300, GVR);
    assert_eq!(r, Err(Error::UnknownFork { epoch: (first - 32) / 32 }));
    assert_eq!(s1, store);
    // The same update finalized in Altair is accepted.
    let mut s2 = store.clone();
    let r = process_update(&mut s2, &build(Plan { finalized: (Fork::Altair, first + 128), ..plan }), first + 300, GVR);
    assert!(r.unwrap().finalized_advanced);
}

#[test]
fn a_store_past_weak_subjectivity_needs_a_new_bootstrap() {
    // P27 section 3.2 rule 5. The store knows period P's committee, but it
    // has been away for longer than the weak-subjectivity period.
    let bd = boundary(Fork::Fulu, ForkSchedule::mainnet());
    let ws = ForkSchedule::mainnet().weak_subjectivity_period();
    let finalized_epoch = bd.store.finalized_header().beacon.slot / SLOTS_PER_EPOCH;
    let late = (finalized_epoch + ws + 1) * SLOTS_PER_EPOCH;
    let u = build(bd.spanning());
    let mut s = bd.store.clone();
    let expired = Error::WeakSubjectivityExpired { finalized_epoch, current_epoch: finalized_epoch + ws + 1 };
    assert_eq!(process_update(&mut s, &u, late, GVR), Err(expired));
    assert_eq!(s, bd.store);
    // One slot earlier the same update is still accepted.
    assert!(process_update(&mut s, &u, late - 1, GVR).unwrap().finalized_advanced);

    // A new bootstrap from a trusted root inside the period continues.
    let (root, bs) = bootstrap(Fork::Fulu, late - 64, &bd.c.committee);
    let mut fresh = bootstrap_with_schedule(ForkSchedule::mainnet(), &root, &bs).unwrap();
    let u = build(Plan {
        attested: (Fork::Fulu, late - 32),
        finalized: (Fork::Fulu, late - 48),
        next: None,
        layout: Fork::Fulu,
        signer: &bd.c,
        domain: Fork::Fulu,
        signature_slot: late - 31,
    });
    assert_eq!(compute_sync_committee_period_at_slot(late - 64), compute_sync_committee_period_at_slot(late));
    assert!(process_update(&mut fresh, &u, late, GVR).unwrap().finalized_advanced);
}
