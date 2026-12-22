//! A devnet's `attest-twice` knob on the driver (`chain_node::devnet_knobs`,
//! rule version 5's activation devnet case A6), in a test binary of its
//! own: the knobs' folder is installed once for the whole process. The
//! rig is `driver_attest.rs`'s. On chain-block's rule version 5 test chain
//! (`testing::v5_sched`): rule versions 1 to 4 apply days N0 to N0 + 3 by
//! equality, and rule version 5 starts at slot 16, day V5_DAY.
//!
//! - the attester signs the next day with each own key of Roster(round)
//!   once the engine gives its result, and gossips each;
//! - the proposer carries the round's attestations, then the apply once
//!   its root passes after them, and the day applies;
//! - attestations from the network are checked and pooled, and a bad
//!   signature is rejected;
//! - a TDH part that fails leaves the block to be built without it;
//! - two nodes, each with half the keys, apply the day between them.

#![allow(dead_code, unused_imports)]

mod driver_common;

use std::sync::{Arc, Mutex};

use chain_block::codec::{Block, SEC_SYSTEM};
use chain_block::roots::proposal_digest;
use chain_block::testing::{genesis, sign, tdh_day_of, tdh_lists, v5_sched, Body, Chain as TestChain, Keyed, Owned};
use chain_block::testing::{N0, NID, V5_DAY, V5_SLOT};
use chain_block::votes::SigSum;
use chain_exec::attest;
use chain_exec::consensus::{randao, RosterEntry};
use chain_exec::daily::{SystemItem, TdhDailyApply};
use chain_node::driver::attest::{AttestMsg, AttestView, Attester, Claim};
use chain_node::driver::chain::Gossip;
use chain_node::driver::duties::{AttestSign, Duties, KeySigner, Shared, SignRefused, Signature, Signer};
use chain_node::driver::inbox::{AttestIn, Caps, Peer, Received, SyncAnswer};
use chain_node::driver::ports::{Cx, Follow, NetPort, SyncPort};
use chain_node::driver::proposer::{HeldPieces, Note, Proposer, Publish};
use chain_node::driver::run::{Pass, Passed};
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::{Daily, GivenDays, OwnDay};
use chain_node::engine::Engine;
use chain_node::sm::forkchoice::ChainVote;
use chain_node::sm::forkchoice::SlotClock;
use chain_tx::consensus::CommitteeAggregate;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use driver_common::{Logged, SetTime};

type Eng = Engine<Logged, Peer>;

/// The stand-in's group law (`testing::sign`): signatures over one digest
/// add their key sums.
struct KeyedSum;

impl SigSum for KeyedSum {
    fn sum(&self, sigs: &[&[u8; 96]]) -> Option<[u8; 96]> {
        let first = sigs.first()?;
        let mut total = 0u128;
        for s in sigs {
            if s[..32] != first[..32] || s[48..] != [0u8; 48] {
                return None;
            }
            total = total.wrapping_add(u128::from_be_bytes(s[32..48].try_into().unwrap()));
        }
        (total != 0).then(|| {
            let mut out = [0u8; 96];
            out[..32].copy_from_slice(&first[..32]);
            out[32..48].copy_from_slice(&total.to_be_bytes());
            out
        })
    }
}

/// A roster key's signer under the stand-in BLS, attestations included.
/// It keeps no record: the keys crate's tests hold the one root a (day,
/// round) rule.
struct TestKey(RosterEntry);

impl KeySigner for TestKey {
    fn key_id(&self) -> B32 {
        self.0.key_id
    }
    fn sign_randao(&self, epoch: u64) -> Result<Signature, SignRefused> {
        Ok(sign(&randao::digest(&NID, epoch), &[(&self.0.pubkey, 1)]))
    }
    fn sign_proposal(&self, slot: u64, root: &B32) -> Result<Signature, SignRefused> {
        Ok(sign(&proposal_digest(&NID, slot, root), &[(&self.0.pubkey, 1)]))
    }
    fn sign_vote(&self, vote: &ChainVote) -> Result<Signature, SignRefused> {
        Ok(sign(&vote.digest(&NID), &[(&self.0.pubkey, 1)]))
    }
    fn sign_attest(&self, a: &AttestSign) -> Result<Signature, SignRefused> {
        let d = attest::attest_digest(&NID, a.day, a.round, &a.agree_root, a.source_class);
        Ok(sign(&d, &[(&self.0.pubkey, 1)]))
    }
    // The devnet's second root: the stand-in signs it as any, the knob
    // decides it is asked (the ring's own check is keyring's test).
    fn sign_attest_second(&self, a: &AttestSign) -> Result<Signature, SignRefused> {
        self.sign_attest(a)
    }
}

/// Sync as a stub whose follow state the test sets.
struct Follows(Arc<Mutex<Follow>>);

impl SyncPort<Eng> for Follows {
    fn want(&mut self, _: B32, _: Option<Peer>) {}
    fn want_lists(&mut self, _: u32, _: TdhDailyApply, _: u64) {}
    fn answers(&mut self, cx: &mut Cx<'_, Eng>, _: Vec<(Peer, SyncAnswer)>) {
        cx.set_following(self.0.lock().unwrap().clone());
    }
}

struct NoPieces;

impl HeldPieces for NoPieces {
    fn pieces(&self) -> Vec<CommitteeAggregate> {
        Vec::new()
    }
}

#[derive(Clone, Default)]
struct Sent(Arc<Mutex<Vec<Vec<u8>>>>);

impl Publish for Sent {
    fn publish(&mut self, bytes: &[u8]) {
        self.0.lock().unwrap().push(bytes.to_vec());
    }
}

/// The network as the attester sees it: its own messages and the
/// verdicts it gave.
#[derive(Clone, Default)]
struct Net {
    attests: Arc<Mutex<Vec<Vec<u8>>>>,
    verdicts: Arc<Mutex<Vec<(u64, Gossip)>>>,
}

impl NetPort for Net {
    fn verdict(&mut self, ticket: u64, g: Gossip) {
        self.verdicts.lock().unwrap().push((ticket, g));
    }
    fn penalize(&mut self, _: &Peer, _: &str) {}
    fn refetch(&mut self, _: (B32, B32), _: Vec<B32>) {}
    fn publish_pool(&mut self, _: Vec<Vec<u8>>) {}
    fn publish_attest(&mut self, bytes: Vec<u8>) {
        self.attests.lock().unwrap().push(bytes);
    }
}

/// A daily path that panics: the proposer's TDH part must not take the
/// block with it.
struct Panics;

impl Daily for Panics {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        panic!("this test's daily path panics")
    }
}

/// [`TestChain::v5`]'s chain with its blocks, and the items of days N0 to
/// N0 + 3 it applied.
fn v5_blocks() -> (TestChain, Vec<Owned>, Vec<TdhDailyApply>) {
    let mut c = TestChain::new(v5_sched());
    let mut blocks = Vec::new();
    let mut items = Vec::new();
    let put = |c: &mut TestChain, b: Owned, blocks: &mut Vec<Owned>| {
        c.apply(&b);
        blocks.push(b);
    };
    for d in 0..3u32 {
        let item = tdh_day_of(&mut c, N0 + d);
        items.push(item);
        let b = c.build(4 * u64::from(d) + 1, Body { system: vec![item.system_item()], ..Body::default() });
        put(&mut c, b, &mut blocks);
    }
    let votes = vec![c.vote_all(10, c.root)];
    let b = c.build(11, Body { votes, ..Body::default() });
    put(&mut c, b, &mut blocks);
    let item = tdh_day_of(&mut c, N0 + 3);
    items.push(item);
    let votes = vec![c.vote_all(12, c.root)];
    let b = c.build(13, Body { system: vec![item.system_item()], votes, ..Body::default() });
    put(&mut c, b, &mut blocks);
    for slot in [15, V5_SLOT] {
        let b = c.build(slot, Body::default());
        put(&mut c, b, &mut blocks);
    }
    assert_eq!(c.sched.rules_at(c.slot).unwrap().version, 5);
    (c, blocks, items)
}

struct Rig {
    core: Core<Eng>,
    time: Arc<SetTime>,
    follow: Arc<Mutex<Follow>>,
    notes: Arc<Mutex<Vec<Note>>>,
    sent: Sent,
    net: Net,
    view: Arc<Mutex<AttestView>>,
}

fn clock(s: &Schedule) -> ScheduleClock {
    ScheduleClock::new(Arc::new(s.clone())).expect("the test chain's schedule checks")
}

/// A driver on the engine over `s`, the proposer and the attester signing
/// with `keys`, the engine's days `days` and the proposer's `own`, its
/// clock at `now_ms`, trusted.
fn rig(
    s: &Schedule,
    keys: &[RosterEntry],
    days: Arc<GivenDays>,
    own: Arc<dyn Daily + Send + Sync>,
    now_ms: u64,
) -> Rig {
    let engine = Engine::from_anchor(Logged::new(), &genesis(s), s.clone(), Arc::new(Keyed), days).unwrap();
    let notes = Arc::new(Mutex::new(Vec::new()));
    let sent = Sent::default();
    let net = Net::default();
    let view = Arc::new(Mutex::new(AttestView::default()));
    let proposer = Proposer::new(
        Arc::new(s.clone()),
        own,
        Arc::new(KeyedSum),
        Arc::new(NoPieces),
        Box::new(sent.clone()),
        notes.clone(),
    );
    let signer = Signer::new(keys.iter().map(|k| Box::new(TestKey(*k)) as Box<dyn KeySigner>).collect::<Vec<_>>());
    let mut duties = Duties::new(Shared { signer, ..Shared::default() });
    duties.proposer = Some(Box::new(proposer));
    duties.attester = Some(Box::new(Attester::new(Arc::new(s.clone()), view.clone())));
    let follow = Arc::new(Mutex::new(Follow::CatchingUp));
    let ports = Ports {
        duties: Some(Box::new(duties)),
        sync: Some(Box::new(Follows(follow.clone()))),
        net: Some(Box::new(net.clone())),
        ..Ports::default()
    };
    let time = SetTime::at(now_ms, true);
    let core = Core::new(engine, genesis(s).root, Open::default(), clock(s), time.clone(), ports, Caps::default());
    core.inboxes().floor_loaded();
    Rig { core, time, follow, notes, sent, net, view }
}

fn given(items: &[TdhDailyApply]) -> Arc<GivenDays> {
    let mut d = GivenDays::new();
    for i in items {
        d.give(i.cycle_day, OwnDay { item: *i, lists: tdh_lists() });
    }
    Arc::new(d)
}

fn push(r: &Rig, s: &Schedule, b: &Owned) {
    let at = clock(s).slot_start(b.block.header.slot);
    r.core
        .inboxes()
        .blocks
        .push(Peer::Net("peer".into()), Received { bytes: b.block.encode(), received_ms: at, ticket: None });
}

/// Passes at `ms`, then every 100 ms for `secs` seconds, as the driver
/// runs them: the attester's step runs once a second at most, and reads
/// what its last ask of the engine gave across the passes between.
fn passes(r: &mut Rig, ms: u64, secs: u64) -> Passed {
    let mut last = None;
    for i in 0..=secs * 10 {
        r.time.set(ms + i * 100);
        last = Some(r.core.pass());
    }
    last.unwrap()
}

/// The SYSTEM items of an own published block at `slot`.
fn system_of(r: &Rig, slot: u64) -> Option<Vec<SystemItem>> {
    let rules = v5_sched().rules_at(slot).unwrap().clone();
    let sent = r.sent.0.lock().unwrap().clone();
    let block = sent.iter().map(|b| Block::decode(b).unwrap()).find(|b| b.header.slot == slot)?;
    Some(
        block
            .body
            .section(SEC_SYSTEM)
            .map(|s| s.items.iter().map(|i| SystemItem::decode(i, &rules).unwrap()).collect())
            .unwrap_or_default(),
    )
}

/// The v5 chain on a node that holds `keys`, its own days N0 to V5_DAY
/// equal to the chain's, at slot 16 with the clock a minute in, following.
fn at_v5(pick: impl Fn(&[RosterEntry]) -> Vec<RosterEntry>) -> (Rig, TestChain, TdhDailyApply) {
    let (mut c, blocks, mut items) = v5_blocks();
    let s = v5_sched();
    let item = c.v5_day(V5_DAY);
    items.push(item);
    let keys = pick(c.list(V5_DAY));
    let days = given(&items);
    let mut r = rig(&s, &keys, days.clone(), days, clock(&s).slot_start(V5_SLOT) + 60_000);
    r.core.pass();
    for b in &blocks {
        push(&r, &s, b);
    }
    r.core.pass();
    *r.follow.lock().unwrap() = Follow::Following;
    (r, c, item)
}

/// Case A6 (design 2.3 "Double attestation"): with `attest-twice` naming
/// day V5_DAY, once the node's root for the day is on its head it signs a
/// second root for the same (day, round) with each key and gossips it. The
/// gossip check, this node's own, holds the first root for each key and
/// ignores the second; the pool takes none of it, and the next block
/// carries no attestation of it. The day stays applied with the first
/// root. Must fail: no second root sent, a second root taken into the pool
/// or a block, or the day's root changed.
#[test]
fn a_devnets_second_root_is_sent_and_never_taken() {
    let knobs = std::env::temp_dir().join(format!("attest-twice-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&knobs);
    std::fs::create_dir_all(&knobs).unwrap();
    std::fs::write(
        knobs.join(chain_node::devnet_knobs::ATTEST_TWICE),
        format!(
            "{V5_DAY}
"
        ),
    )
    .unwrap();
    chain_node::devnet_knobs::install(knobs.clone());
    assert_eq!(chain_node::devnet_knobs::attest(V5_DAY), chain_node::devnet_knobs::AttestKnob::Twice);

    let (mut r, c, item) = at_v5(|l| l.to_vec());
    let s = v5_sched();
    let keys = c.list(V5_DAY).len();
    let root = attest::day_root(&item);
    let second = chain_node::devnet_knobs::second_root(&root);
    passes(&mut r, clock(&s).slot_start(V5_SLOT) + 60_000, 3);
    let firsts =
        r.net.attests.lock().unwrap().iter().filter(|b| AttestMsg::decode(b).unwrap().claim.day == V5_DAY).count();
    assert_eq!(firsts, keys, "the first roots");
    // Slot 17: the node's block carries them and the apply.
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 1, 0);
    let applied = system_of(&r, V5_SLOT + 1).and_then(|s| s.last().cloned());
    assert!(matches!(applied, Some(SystemItem::Apply(_))), "{applied:?}");
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 2_000, 3);
    let view = r.view.lock().unwrap().clone();
    assert_eq!(view.applied, V5_DAY, "{view:?}");
    let sent: Vec<AttestMsg> = r.net.attests.lock().unwrap().iter().map(|b| AttestMsg::decode(b).unwrap()).collect();
    let seconds: Vec<&AttestMsg> = sent.iter().filter(|m| m.claim.day_root == second).collect();
    assert_eq!(seconds.len(), keys, "one second root a key");
    for m in &seconds {
        assert_eq!((m.claim.day, m.claim.round, m.item), (V5_DAY, V5_DAY, None));
        let digest = m.claim.digest(&NID);
        let pk = c.list(V5_DAY).iter().find(|e| e.key_id == m.key_id).unwrap().pubkey;
        assert_eq!(m.signature, sign(&digest, &[(&pk, 1)]), "signed by its key over the second root");
    }
    // Once a key: later steps send no more.
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 6_000, 3);
    let again =
        r.net.attests.lock().unwrap().iter().filter(|b| AttestMsg::decode(b).unwrap().claim.day_root == second).count();
    assert_eq!(again, keys, "sent once");
    // The network's copies come back: each is ignored, none taken.
    let pool_before = r.view.lock().unwrap().pool;
    for (t, m) in seconds.iter().enumerate() {
        r.core
            .inboxes()
            .attests
            .push(Peer::Net("p".into()), AttestIn { bytes: m.encode(), ticket: Some(500 + t as u64) });
    }
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 10_000, 2);
    let verdicts = r.net.verdicts.lock().unwrap().clone();
    for t in 0..seconds.len() as u64 {
        let v = verdicts.iter().find(|(x, _)| *x == 500 + t).map(|(_, g)| *g);
        assert_eq!(v, Some(Gossip::Ignore), "{verdicts:?}");
    }
    let view = r.view.lock().unwrap().clone();
    assert_eq!(view.pool, pool_before, "no second root pooled");
    assert_eq!(view.accepted, 0);
    // Slot 18: no attestation of the second root, and the day's root stays.
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 2) + 1, 2);
    if let Some(system) = system_of(&r, V5_SLOT + 2) {
        for i in system {
            if let SystemItem::Attest(a) = i {
                assert_ne!(a.day_root, second, "a second root in a block");
            }
        }
    }
    let d = r.view.lock().unwrap().days.iter().find(|d| d.day == V5_DAY).cloned().unwrap();
    assert_eq!(d.applied_root, Some(root), "the first root stays applied");
    let _ = std::fs::remove_dir_all(&knobs);
}
