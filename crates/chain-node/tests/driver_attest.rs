//! TDH attestations on the driver (rule version 5, `driver::attest` and the
//! proposer's SYSTEM part), on chain-block's rule version 5 test chain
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

mod driver_common;

use std::sync::atomic::{AtomicBool, Ordering};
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
use chain_node::driver::duties::{Duty, Records};
use chain_node::driver::inbox::{AttestIn, Caps, Peer, Received, SyncAnswer};
use chain_node::driver::ports::{Cx, Follow, NetPort, SyncPort};
use chain_node::driver::proposer::{HeldPieces, Note, Proposer, Publish};
use chain_node::driver::run::{Pass, Passed};
use chain_node::driver::start_floor::{decide, AttestWhy, Decided, EngineWitness, Evidence, Witness};
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::{lists_key, Daily, DayFacts, GivenDays, OwnDay};
use chain_node::engine::Engine;
use chain_node::sm::forkchoice::ChainVote;
use chain_node::sm::forkchoice::SlotClock;
use chain_tx::consensus::CommitteeAggregate;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use driver_common::{Logged, SetTime};
use keys::chain_signer::{decide_attest, AttestRecord, ChainRecord, ProposalRecord, TdhAttestation, VoteRecord};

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
}

/// A roster key whose chain signer keeps its attest record as the keys
/// crate's `ChainSigner` does (`decide_attest`: one root per key per (day,
/// round), a resend of the same), the record kept across the node's
/// restarts.
struct Recording(RosterEntry, Arc<Mutex<AttestRecord>>);

impl KeySigner for Recording {
    fn key_id(&self) -> B32 {
        self.0.key_id
    }
    fn sign_randao(&self, epoch: u64) -> Result<Signature, SignRefused> {
        TestKey(self.0).sign_randao(epoch)
    }
    fn sign_proposal(&self, slot: u64, root: &B32) -> Result<Signature, SignRefused> {
        TestKey(self.0).sign_proposal(slot, root)
    }
    fn sign_vote(&self, vote: &ChainVote) -> Result<Signature, SignRefused> {
        TestKey(self.0).sign_vote(vote)
    }
    fn sign_attest(&self, a: &AttestSign) -> Result<Signature, SignRefused> {
        let t = TdhAttestation { day: a.day, round: a.round, agree_root: a.agree_root, source_class: a.source_class };
        let mut rec = self.1.lock().unwrap();
        let decision = decide_attest(&rec, &t).map_err(|e| SignRefused(e.to_string()))?;
        *rec = rec.signed(&t, decision);
        TestKey(self.0).sign_attest(a)
    }
}

/// Days as the daily path hands them over, day `.1` among them one this
/// node set aside for a superseded TDH rule and computed again
/// (`Daily::set_aside_for_rule`).
struct SetAside(Arc<Handed>, u32);

impl Daily for SetAside {
    fn day(&self, day: u32) -> Option<Arc<OwnDay>> {
        self.0.day(day)
    }
    fn facts(&self, day: u32) -> Option<DayFacts> {
        self.0.facts(day)
    }
    fn set_aside_for_rule(&self, day: u32) -> bool {
        day == self.1
    }
}

/// A key whose attestations are signed over the wrong digest: its
/// signature fails on its own and in any sum.
struct BadAttest(RosterEntry);

impl KeySigner for BadAttest {
    fn key_id(&self) -> B32 {
        self.0.key_id
    }
    fn sign_randao(&self, epoch: u64) -> Result<Signature, SignRefused> {
        TestKey(self.0).sign_randao(epoch)
    }
    fn sign_proposal(&self, slot: u64, root: &B32) -> Result<Signature, SignRefused> {
        TestKey(self.0).sign_proposal(slot, root)
    }
    fn sign_vote(&self, vote: &ChainVote) -> Result<Signature, SignRefused> {
        TestKey(self.0).sign_vote(vote)
    }
    fn sign_attest(&self, a: &AttestSign) -> Result<Signature, SignRefused> {
        let d = attest::attest_digest(&NID, a.day.wrapping_add(1), a.round, &a.agree_root, a.source_class);
        Ok(sign(&d, &[(&self.0.pubkey, 1)]))
    }
}

/// `sig` with `x` added to the stand-in's key sum: two signatures moved by
/// `x` and `-x` still add up to the honest sum.
fn shifted(sig: [u8; 96], x: i128) -> [u8; 96] {
    let mut out = sig;
    let v = u128::from_be_bytes(sig[32..48].try_into().unwrap()).wrapping_add(x as u128);
    out[32..48].copy_from_slice(&v.to_be_bytes());
    out
}

/// Sync as a stub whose follow state the test sets. Once the test gives
/// it the network's days (`peers`), it fetches the lists the engine asks
/// for from them: a day applied before this node computed it.
struct Follows {
    follow: Arc<Mutex<Follow>>,
    /// Where set, a stop from a slot, as sync gives it for a rules' start
    /// this release can't run (`Cx::stop_from`): following before the slot
    /// with the stop given, stopped from it.
    stop_from: Arc<Mutex<Option<(u64, Follow)>>>,
    peers: Arc<Mutex<Option<Arc<Handed>>>>,
    asked: Vec<(u32, TdhDailyApply)>,
}

impl SyncPort<Eng> for Follows {
    fn want(&mut self, _: B32, _: Option<Peer>) {}
    fn want_lists(&mut self, day: u32, apply: TdhDailyApply, _: u64) {
        self.asked.push((day, apply));
    }
    fn answers(&mut self, cx: &mut Cx<'_, Eng>, _: Vec<(Peer, SyncAnswer)>) {
        match self.stop_from.lock().unwrap().clone() {
            Some((slot, gate)) if cx.now.slot >= slot => cx.set_following(gate),
            Some((slot, gate)) => {
                cx.set_following(self.follow.lock().unwrap().clone());
                cx.stop_from(slot, gate);
            }
            None => cx.set_following(self.follow.lock().unwrap().clone()),
        }
        let Some(peers) = self.peers.lock().unwrap().clone() else { return };
        for (day, apply) in std::mem::take(&mut self.asked) {
            if let Some(o) = peers.0.day(day).filter(|o| o.item == apply) {
                cx.store_lists(day, lists_key(&apply), o.lists.clone());
            }
        }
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
    v5_blocks_with(|_| Body::default())
}

/// [`v5_blocks`] whose block at slot 16 has the body `last` gives on the
/// chain at slot 15.
fn v5_blocks_with(last: impl FnOnce(&mut TestChain) -> Body) -> (TestChain, Vec<Owned>, Vec<TdhDailyApply>) {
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
    let b = c.build(15, Body::default());
    put(&mut c, b, &mut blocks);
    let body = last(&mut c);
    let b = c.build(V5_SLOT, body);
    put(&mut c, b, &mut blocks);
    assert_eq!(c.sched.rules_at(c.slot).unwrap().version, 5);
    (c, blocks, items)
}

struct Rig {
    core: Core<Eng>,
    time: Arc<SetTime>,
    follow: Arc<Mutex<Follow>>,
    stop_from: Arc<Mutex<Option<(u64, Follow)>>>,
    /// The network's days, whose lists sync fetches as the engine asks.
    peers: Arc<Mutex<Option<Arc<Handed>>>>,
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
    days: Arc<dyn Daily + Send + Sync>,
    own: Arc<dyn Daily + Send + Sync>,
    now_ms: u64,
) -> Rig {
    let signers = keys.iter().map(|k| Box::new(TestKey(*k)) as Box<dyn KeySigner>).collect::<Vec<_>>();
    rig_signers(s, signers, days, own, now_ms)
}

/// [`rig`] with these signers.
fn rig_signers(
    s: &Schedule,
    signers: Vec<Box<dyn KeySigner>>,
    days: Arc<dyn Daily + Send + Sync>,
    own: Arc<dyn Daily + Send + Sync>,
    now_ms: u64,
) -> Rig {
    rig_with(s, signers, days, own, now_ms, None)
}

/// [`rig_signers`] with `extra` in the joiner's place: a test's own duty,
/// run each pass after the proposer and the voter.
fn rig_with(
    s: &Schedule,
    signers: Vec<Box<dyn KeySigner>>,
    days: Arc<dyn Daily + Send + Sync>,
    own: Arc<dyn Daily + Send + Sync>,
    now_ms: u64,
    extra: Option<Box<dyn Duty<Eng>>>,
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
    let signer = Signer::new(signers);
    let mut duties = Duties::new(Shared { signer, ..Shared::default() });
    duties.proposer = Some(Box::new(proposer));
    duties.attester = Some(Box::new(Attester::new(Arc::new(s.clone()), view.clone())));
    duties.joiner = extra;
    let follow = Arc::new(Mutex::new(Follow::CatchingUp));
    let stop_from = Arc::new(Mutex::new(None));
    let peers = Arc::new(Mutex::new(None));
    let sync =
        Follows { follow: follow.clone(), stop_from: stop_from.clone(), peers: peers.clone(), asked: Vec::new() };
    let ports = Ports {
        duties: Some(Box::new(duties)),
        sync: Some(Box::new(sync)),
        net: Some(Box::new(net.clone())),
        ..Ports::default()
    };
    let time = SetTime::at(now_ms, true);
    let core = Core::new(engine, genesis(s).root, Open::default(), clock(s), time.clone(), ports, Caps::default());
    core.inboxes().floor_loaded();
    Rig { core, time, follow, stop_from, peers, notes, sent, net, view }
}

/// Days as the daily path hands them over: each with its facts
/// (`Daily::facts`), as a day this node computed carries them.
struct Handed(GivenDays);

/// The facts of a handed day: no history pair, this node's own class.
const FACTS: DayFacts = DayFacts { history_root: [0; 32], history_count: 0, source_class: attest::CLASS_OWN_NODE };

impl Daily for Handed {
    fn day(&self, day: u32) -> Option<Arc<OwnDay>> {
        self.0.day(day)
    }
    fn facts(&self, day: u32) -> Option<DayFacts> {
        self.0.day(day).map(|_| FACTS)
    }
}

fn given(items: &[TdhDailyApply]) -> Arc<Handed> {
    let mut d = GivenDays::new();
    for i in items {
        d.give(i.cycle_day, OwnDay { item: *i, lists: tdh_lists() });
    }
    Arc::new(Handed(d))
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
    at_v5_with(pick, None)
}

/// [`at_v5`] with a test's own duty as well ([`rig_with`]).
fn at_v5_with(
    pick: impl Fn(&[RosterEntry]) -> Vec<RosterEntry>,
    extra: Option<Box<dyn Duty<Eng>>>,
) -> (Rig, TestChain, TdhDailyApply) {
    let (mut c, blocks, mut items) = v5_blocks();
    let s = v5_sched();
    let item = c.v5_day(V5_DAY);
    items.push(item);
    let keys = pick(c.list(V5_DAY));
    let days = given(&items);
    let signers = keys.iter().map(|k| Box::new(TestKey(*k)) as Box<dyn KeySigner>).collect::<Vec<_>>();
    let mut r = rig_with(&s, signers, days.clone(), days, clock(&s).slot_start(V5_SLOT) + 60_000, extra);
    r.core.pass();
    for b in &blocks {
        push(&r, &s, b);
    }
    r.core.pass();
    *r.follow.lock().unwrap() = Follow::Following;
    (r, c, item)
}

/// Design 2.1 steps 2 to 4 on one node: the attester signs day V5_DAY in
/// round V5_DAY with each own key once the engine gives its own result,
/// gossips each with the item beside it, and the proposer's next block
/// carries the aggregate, then the apply, and the day applies on the head.
/// Must fail: no attestation signed, an item missing, the apply before the
/// attestations, or a block refused.
#[test]
fn the_round_attestations_then_the_apply_in_one_block() {
    let (mut r, c, item) = at_v5(|l| l.to_vec());
    let s = v5_sched();
    let start16 = clock(&s).slot_start(V5_SLOT);
    passes(&mut r, start16 + 60_000, 3);
    let view = r.view.lock().unwrap().clone();
    assert!(view.in_force && view.signs, "{view:?}");
    assert_eq!(view.next, V5_DAY);
    // Day N0 + 3, applied before rule version 5, is the day applied last:
    // its late credit goes out too. Day V5_DAY's: one message a key.
    let sent: Vec<Vec<u8>> = r
        .net
        .attests
        .lock()
        .unwrap()
        .iter()
        .filter(|b| AttestMsg::decode(b).unwrap().claim.day == V5_DAY)
        .cloned()
        .collect();
    assert_eq!(sent.len(), c.list(V5_DAY).len(), "one message a key");
    let root = attest::day_root(&item);
    for b in &sent {
        let m = AttestMsg::decode(b).unwrap();
        assert_eq!((m.claim.day, m.claim.round, m.claim.day_root), (V5_DAY, V5_DAY, root));
        assert_eq!(m.item, Some(item));
    }
    let d = view.days.iter().find(|d| d.day == V5_DAY).unwrap();
    assert_eq!((d.own_root, d.keys, d.included), (Some(root), sent.len() as u32, false));
    // Slot 17: the node's own block.
    let p = passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 1, 0);
    let system =
        system_of(&r, V5_SLOT + 1).unwrap_or_else(|| panic!("no block at slot 17: {:?}", r.notes.lock().unwrap()));
    // The next day's attestation first, then day N0 + 3's late credit (the
    // day applied last, its result handed over with its facts), then the
    // apply.
    assert_eq!(system.len(), 3, "{system:?}");
    let SystemItem::Attest(a) = &system[0] else { panic!("attestations first: {system:?}") };
    assert_eq!((a.day, a.round, a.day_root), (V5_DAY, V5_DAY, root));
    let SystemItem::Attest(late) = &system[1] else { panic!("the late credit second: {system:?}") };
    assert!(late.day == N0 + 3 && late.round == V5_DAY && late.day_root != [0; 32], "{late:?}");
    assert_eq!(system[2], SystemItem::Apply(item));
    let head = p.snapshot.head;
    let p = passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 2_000, 2);
    assert_eq!(p.snapshot.head, head);
    let view = r.view.lock().unwrap().clone();
    assert_eq!(view.applied, V5_DAY, "the day applied on the head: {view:?}");
    assert!(view.days.iter().find(|d| d.day == V5_DAY).is_some_and(|d| d.included && d.applied_root == Some(root)));
}

/// What the start floor's read of the chain gives for `key` each pass
/// (`start_floor::EngineWitness`), in the current round: a test's duty.
struct Witnessed {
    key: B32,
    seen: Arc<Mutex<Vec<Evidence>>>,
}

impl Duty<Eng> for Witnessed {
    fn due(&self, _: u64) -> bool {
        false
    }
    fn run(&mut self, cx: &mut Cx<'_, Eng>, _: &mut Shared) {
        let round = attest::round_of(cx.now.ms);
        if let Ok(e) = EngineWitness.read(cx, &self.key, (round, round)) {
            self.seen.lock().unwrap().push(e);
        }
    }
}

/// The judge's S6, the attest part end to end: on a rule version 5 head,
/// the start floor's read of the chain (`EngineWitness`: the head window's
/// days, `window_at`, and the key's TdhKeyRoot records, `key_root`) shows
/// a key's attestation once a block carries it. An attest record that
/// lacks it is older (case D: the round closed); one that holds it is not.
/// Must fail: a read of the wrong window or rounds, so nothing is seen.
#[test]
fn the_start_floors_read_of_a_v5_head_shows_a_keys_attestation() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (mut c0, _, _) = v5_blocks();
    let _ = c0.v5_day(V5_DAY);
    let key = c0.list(V5_DAY)[0].key_id;
    let probe = Witnessed { key, seen: seen.clone() };
    let (mut r, _c, _item) = at_v5_with(|l| l.to_vec(), Some(Box::new(probe)));
    let s = v5_sched();
    let start16 = clock(&s).slot_start(V5_SLOT);
    passes(&mut r, start16 + 60_000, 3);
    assert!(seen.lock().unwrap().iter().all(|e| e.attests.is_empty()), "nothing on the head before the block");
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 1, 0);
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 2_000, 2);
    let last = seen.lock().unwrap().last().cloned().expect("the read ran");
    let mine = last.attests.iter().find(|t| t.day == V5_DAY).copied().unwrap_or_else(|| panic!("{last:?}"));
    let sent = r
        .net
        .attests
        .lock()
        .unwrap()
        .iter()
        .map(|b| AttestMsg::decode(b).unwrap())
        .find(|m| m.claim.day == V5_DAY && m.key_id == key);
    let sent = sent.expect("the key's attestation went out").claim;
    assert_eq!((mine.round, mine.agree_root, mine.source_class), (V5_DAY, sent.agree_root(), sent.source_class));
    // The start floor's rule on it: no attest record, a chain record level
    // with the chain, is older; holding it is not.
    let level = ChainRecord {
        key_id: key,
        network_id: NID,
        proposal: last.proposal_slot.map(|slot| ProposalRecord { slot, digest: None }),
        vote: last.vote_target.map(|target| VoteRecord { source: 0, target, digest: None }),
    };
    let none = Records { chain: Ok(Some(level)), attest: Ok(None) };
    assert_eq!(decide(&none, Some(&last)).attest, Some(AttestWhy::Older { day: V5_DAY, round: V5_DAY }));
    let held = AttestRecord { key_id: key, network_id: NID, floor: None, attestations: vec![mine] };
    let holds = Records { chain: Ok(Some(level)), attest: Ok(Some(held)) };
    assert_eq!(decide(&holds, Some(&last)), Decided::default());
}

/// Gossip from the network: a peer's attestations are checked against the
/// head and pooled (Accept), a second copy is ignored, and a bad signature
/// is rejected; the proposer then carries the peers' keys too. This node
/// holds no key: nothing of its own is signed.
#[test]
fn the_networks_attestations_are_checked_and_carried() {
    let (mut r, c, item) = at_v5(|l| vec![l[0]]);
    let s = v5_sched();
    let list = c.list(V5_DAY).to_vec();
    let root = attest::day_root(&item);
    let claim =
        Claim { day: V5_DAY, round: V5_DAY, day_root: root, history_root: [0; 32], history_count: 0, source_class: 1 };
    let digest = claim.digest(&NID);
    let mut ticket = 100;
    for e in &list[1..] {
        let m = AttestMsg { claim, key_id: e.key_id, signature: sign(&digest, &[(&e.pubkey, 1)]), item: Some(item) };
        r.core.inboxes().attests.push(Peer::Net("p".into()), AttestIn { bytes: m.encode(), ticket: Some(ticket) });
        ticket += 1;
    }
    // A copy, and a signature by the wrong key.
    let e = list[1];
    let copy = AttestMsg { claim, key_id: e.key_id, signature: sign(&digest, &[(&e.pubkey, 1)]), item: None };
    r.core.inboxes().attests.push(Peer::Net("p".into()), AttestIn { bytes: copy.encode(), ticket: Some(1) });
    let other = list[0];
    let bad = AttestMsg { claim, key_id: e.key_id, signature: sign(&digest, &[(&other.pubkey, 1)]), item: None };
    r.core.inboxes().attests.push(Peer::Net("q".into()), AttestIn { bytes: bad.encode(), ticket: Some(2) });
    r.core.inboxes().attests.push(Peer::Net("q".into()), AttestIn { bytes: vec![1, 2, 3], ticket: Some(3) });
    passes(&mut r, clock(&s).slot_start(V5_SLOT) + 60_000, 2);
    let verdicts = r.net.verdicts.lock().unwrap().clone();
    let of = |t: u64| verdicts.iter().find(|(x, _)| *x == t).map(|(_, g)| *g);
    for t in 100..ticket {
        assert_eq!(of(t), Some(Gossip::Accept), "{verdicts:?}");
    }
    assert_eq!(of(1), Some(Gossip::Ignore), "a copy");
    assert_eq!(of(3), Some(Gossip::Reject), "not an attestation");
    assert_ne!(of(2), Some(Gossip::Accept), "a signature by another key");
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 1, 0);
    if let Some(system) = system_of(&r, V5_SLOT + 1) {
        let SystemItem::Attest(a) = &system[0] else { panic!("attestations first: {system:?}") };
        let set = (0..list.len() as u32).filter(|&i| chain_tx::consensus::participates(&a.signers, i)).count();
        assert_eq!(set, list.len(), "the peers' keys and this node's own");
    }
}

/// The owner's liveness rule: a TDH part that fails (here the daily path
/// panics inside the proposer's apply) is left out with a note, and the
/// block is built and becomes the head anyway.
#[test]
fn a_failing_tdh_part_still_builds_the_block() {
    let (mut c, blocks, mut items) = v5_blocks();
    let s = v5_sched();
    items.push(c.v5_day(V5_DAY));
    let keys = c.list(V5_DAY).to_vec();
    let mut r = rig(&s, &keys, given(&items), Arc::new(Panics), clock(&s).slot_start(V5_SLOT) + 60_000);
    r.core.pass();
    for b in &blocks {
        push(&r, &s, b);
    }
    r.core.pass();
    *r.follow.lock().unwrap() = Follow::Following;
    passes(&mut r, clock(&s).slot_start(V5_SLOT) + 60_000, 3);
    let p = passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 1, 0);
    let notes = r.notes.lock().unwrap().clone();
    assert!(notes.iter().any(|n| matches!(n, Note::TdhLeftOut { slot: 17, .. })), "{notes:?}");
    assert!(notes.iter().any(|n| matches!(n, Note::Proposed { slot: 17, .. })), "{notes:?}");
    assert!(system_of(&r, V5_SLOT + 1).is_some_and(|s| s.is_empty()), "the block without its TDH part");
    assert!(p.snapshot.head.is_some());
}

/// Before rule version 5 nothing changes: at slot 13 (rule version 4) the
/// attester's view is out of force, it signs nothing, and a message from
/// the network is ignored, never taken.
#[test]
fn before_rule_version_5_the_attester_does_nothing() {
    let (c, blocks, items) = v5_blocks();
    let s = v5_sched();
    let keys = c.list(N0 + 3).to_vec();
    let at = clock(&s).slot_start(14) + 60_000;
    let mut r = rig(&s, &keys, given(&items), given(&items), at);
    r.core.pass();
    for b in blocks.iter().filter(|b| b.block.header.slot <= 13) {
        push(&r, &s, b);
    }
    r.core.pass();
    *r.follow.lock().unwrap() = Follow::Following;
    let m = AttestMsg {
        claim: Claim {
            day: N0 + 3,
            round: N0 + 3,
            day_root: [1; 32],
            history_root: [0; 32],
            history_count: 0,
            source_class: 1,
        },
        key_id: keys[0].key_id,
        signature: [0; 96],
        item: None,
    };
    r.core.inboxes().attests.push(Peer::Net("p".into()), AttestIn { bytes: m.encode(), ticket: Some(9) });
    passes(&mut r, at, 3);
    assert!(!r.view.lock().unwrap().in_force);
    assert!(r.net.attests.lock().unwrap().is_empty(), "nothing signed");
    assert_eq!(r.net.verdicts.lock().unwrap().clone(), vec![(9, Gossip::Ignore)]);
}

/// Two nodes, each with half of Roster(V5_DAY)'s keys: neither half passes
/// the bar alone, the attestations cross between them, and the day
/// applies in the next block either makes. A smoke of 2.1's steps 2 to 4
/// between nodes, the network a hand that carries messages and blocks.
#[test]
fn two_nodes_apply_the_day_between_them() {
    let (mut c, blocks, mut items) = v5_blocks();
    let s = v5_sched();
    let item = c.v5_day(V5_DAY);
    items.push(item);
    let list = c.list(V5_DAY).to_vec();
    let half = list.len() / 2;
    let at = clock(&s).slot_start(V5_SLOT) + 60_000;
    let mut a = rig(&s, &list[..half], given(&items), given(&items), at);
    let mut b = rig(&s, &list[half..], given(&items), given(&items), at);
    for r in [&mut a, &mut b] {
        r.core.pass();
        for blk in &blocks {
            push(r, &s, blk);
        }
        r.core.pass();
        *r.follow.lock().unwrap() = Follow::Following;
    }
    passes(&mut a, at, 3);
    passes(&mut b, at, 3);
    // The hand carries each node's attestations to the other.
    let carry = |from: &Rig, to: &Rig| {
        for m in from.net.attests.lock().unwrap().drain(..) {
            to.core.inboxes().attests.push(Peer::Net("other".into()), AttestIn { bytes: m, ticket: None });
        }
    };
    carry(&a, &b);
    carry(&b, &a);
    passes(&mut a, at + 4_000, 2);
    passes(&mut b, at + 4_000, 2);
    // Slots 17 and 18: whoever makes a block, the other takes it.
    for slot in [V5_SLOT + 1, V5_SLOT + 2] {
        let t = clock(&s).slot_start(slot) + 1;
        passes(&mut a, t, 0);
        passes(&mut b, t, 0);
        for (from, to) in [(&a, &b), (&b, &a)] {
            let sent: Vec<Vec<u8>> = from.sent.0.lock().unwrap().clone();
            for bytes in sent {
                let blk = Block::decode(&bytes).unwrap();
                if blk.header.slot == slot {
                    let r = Received { bytes, received_ms: t, ticket: None };
                    to.core.inboxes().blocks.push(Peer::Net("other".into()), r);
                }
            }
        }
        passes(&mut a, t + 1_000, 2);
        passes(&mut b, t + 1_000, 2);
    }
    for r in [&a, &b] {
        let v = r.view.lock().unwrap().clone();
        assert_eq!(v.applied, V5_DAY, "both heads applied the day: {v:?}");
    }
}

/// The 30 Nov harm: 0.27.1, unable to run rule version 6, signed day
/// 20,788's attestations on its own fork. Here sync gives the driver the
/// stop from slot 17 (a rules' start this release can't run,
/// `chain_node::sync::rules`) while the node follows in slot 16. The
/// attester's day is ready by slot 17's first pass, which runs the duties
/// before sync's call: it signs nothing there or after, and its view says
/// it doesn't sign. The control, the stop from slot 18, signs in slot 17.
/// Must fail: an attester that doesn't read the stop (the 30 Nov harm), or
/// a stop that comes a slot late. The attester asks the engine for its
/// day only while following and signs a step later, so a stop taken from
/// sync's call alone, a pass late, still holds it here; the proposer's and
/// the voter's tests catch that one (driver_core,
/// cut_gate_rule_starts).
#[test]
fn a_rules_stop_from_a_slot_stops_the_attester_from_its_first_pass() {
    let s = v5_sched();
    let a = V5_SLOT + 1;
    let start = clock(&s).slot_start(a);
    for (from, signs) in [(a, false), (a + 1, true)] {
        let (mut r, _c, _item) = at_v5(|l| l.to_vec());
        *r.stop_from.lock().unwrap() = Some((from, Follow::Stopped("the rules' start".into())));
        // Slot 16: following, the stop given; the duties of this pass still
        // read the gate the last pass left (catching up).
        passes(&mut r, start - 1_500, 0);
        assert!(r.net.attests.lock().unwrap().is_empty(), "nothing signed in slot 16");
        // Slot 17's first pass, then three seconds of them.
        r.time.set(start);
        r.core.pass();
        let in_first = r.net.attests.lock().unwrap().len();
        passes(&mut r, start, 3);
        let sent = r.net.attests.lock().unwrap().len();
        if signs {
            assert!(sent > 0, "the control: the stop from slot 18 signs in slot 17");
        } else {
            assert_eq!((in_first, sent), (0, 0), "stopped from slot 17's first pass: nothing signed");
            assert!(!r.view.lock().unwrap().signs, "{:?}", r.view.lock().unwrap());
        }
    }
}

/// Who attests (design 2.3): a node that doesn't follow the chain, or whose
/// clock isn't trusted, signs nothing; once it follows it signs.
#[test]
fn a_node_that_doesnt_follow_signs_nothing() {
    let (mut r, _c, _item) = at_v5(|l| l.to_vec());
    let s = v5_sched();
    let at = clock(&s).slot_start(V5_SLOT) + 60_000;
    *r.follow.lock().unwrap() = Follow::CatchingUp;
    passes(&mut r, at, 3);
    assert!(r.net.attests.lock().unwrap().is_empty(), "catching up: nothing signed");
    assert!(!r.view.lock().unwrap().signs);
    *r.follow.lock().unwrap() = Follow::Following;
    r.time.trust(false);
    passes(&mut r, at + 4_000, 3);
    assert!(r.net.attests.lock().unwrap().is_empty(), "an untrusted clock: nothing signed");
    r.time.trust(true);
    passes(&mut r, at + 8_000, 3);
    assert!(!r.net.attests.lock().unwrap().is_empty(), "following, trusted: it signs");
}

/// The judges' M1, the gossip half: a key's signature moved by X and
/// another's by -X add up to the honest sum, so a check of the sum alone
/// would take both. Each is checked on its own: both are rejected, nothing
/// is pooled, and the honest copies are then taken. Must fail: either
/// shifted copy accepted.
#[test]
fn a_cancelling_pair_of_signatures_is_rejected() {
    let (mut r, c, item) = at_v5(|_| Vec::new());
    let s = v5_sched();
    let list = c.list(V5_DAY).to_vec();
    let root = attest::day_root(&item);
    let claim =
        Claim { day: V5_DAY, round: V5_DAY, day_root: root, history_root: [0; 32], history_count: 0, source_class: 1 };
    let digest = claim.digest(&NID);
    let (k, a) = (list[0], list[1]);
    let honest = |e: &RosterEntry| sign(&digest, &[(&e.pubkey, 1)]);
    let msg = |e: &RosterEntry, sig| AttestMsg { claim, key_id: e.key_id, signature: sig, item: Some(item) }.encode();
    r.core
        .inboxes()
        .attests
        .push(Peer::Net("x".into()), AttestIn { bytes: msg(&k, shifted(honest(&k), 77)), ticket: Some(1) });
    r.core
        .inboxes()
        .attests
        .push(Peer::Net("x".into()), AttestIn { bytes: msg(&a, shifted(honest(&a), -77)), ticket: Some(2) });
    passes(&mut r, clock(&s).slot_start(V5_SLOT) + 60_000, 1);
    let verdicts = r.net.verdicts.lock().unwrap().clone();
    assert!(verdicts.contains(&(1, Gossip::Reject)) && verdicts.contains(&(2, Gossip::Reject)), "{verdicts:?}");
    assert_eq!(r.view.lock().unwrap().pool, 0, "nothing pooled");
    r.core.inboxes().attests.push(Peer::Net("y".into()), AttestIn { bytes: msg(&k, honest(&k)), ticket: Some(3) });
    r.core.inboxes().attests.push(Peer::Net("y".into()), AttestIn { bytes: msg(&a, honest(&a)), ticket: Some(4) });
    passes(&mut r, clock(&s).slot_start(V5_SLOT) + 63_000, 1);
    let verdicts = r.net.verdicts.lock().unwrap().clone();
    assert!(verdicts.contains(&(3, Gossip::Accept)) && verdicts.contains(&(4, Gossip::Accept)), "{verdicts:?}");
}

/// The judges' M1, the block half: a bad signature in the pool (here one
/// of this node's own keys signs over the wrong digest) costs that key
/// alone. The pick checks the aggregate, then each signature, lets go of
/// the bad one and carries the rest; the day applies in the same block.
/// Must fail: a block with no attestation, or the bad key carried.
#[test]
fn a_bad_signature_in_the_pool_costs_its_key_alone() {
    let (mut c, blocks, mut items) = v5_blocks();
    let s = v5_sched();
    let item = c.v5_day(V5_DAY);
    items.push(item);
    let list = c.list(V5_DAY).to_vec();
    let mut signers: Vec<Box<dyn KeySigner>> = vec![Box::new(BadAttest(list[0]))];
    signers.extend(list[1..].iter().map(|k| Box::new(TestKey(*k)) as Box<dyn KeySigner>));
    let days = given(&items);
    let mut r = rig_signers(&s, signers, days.clone(), days, clock(&s).slot_start(V5_SLOT) + 60_000);
    r.core.pass();
    for b in &blocks {
        push(&r, &s, b);
    }
    r.core.pass();
    *r.follow.lock().unwrap() = Follow::Following;
    passes(&mut r, clock(&s).slot_start(V5_SLOT) + 60_000, 3);
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 1, 0);
    let system = system_of(&r, V5_SLOT + 1).unwrap_or_else(|| panic!("no block: {:?}", r.notes.lock().unwrap()));
    let SystemItem::Attest(a) = &system[0] else { panic!("an attestation item first: {system:?}") };
    assert!(!chain_tx::consensus::participates(&a.signers, 0), "the bad key is left out");
    let set = (1..list.len() as u32).filter(|&i| chain_tx::consensus::participates(&a.signers, i)).count();
    assert_eq!(set, list.len() - 1, "every other key carried");
    assert_eq!(system.last(), Some(&SystemItem::Apply(item)), "{system:?}");
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 2_000, 2);
    assert_eq!(r.view.lock().unwrap().applied, V5_DAY);
}

/// 0.28.0's redo of a day an older release computed under tdh-v1.4 (the
/// node's `stale_rule`, `OwnDays::set_rule_from`): the old release signed
/// its root for the day in the day's round, then the node restarts with the
/// day computed again under the rule in force, another root, in the same
/// round. Nothing new goes out: each key's chain signer refuses a second
/// root for a (day, round) it signed, and the attester never works around
/// it; the view says why, and its own root is the new one (no
/// TDH_DISAGREE once the chain applies that). The old root again in that
/// round is a resend at most, and each record still holds the old root
/// alone. A guard of what already holds (the keys crate's one root per key
/// per (day, round), the attester's handling of a refusal), not of code
/// the redo adds: the redo must never need it to change.
#[test]
fn after_a_redo_a_restart_signs_no_second_root_in_a_round_it_signed() {
    let (mut c, blocks, items) = v5_blocks();
    let s = v5_sched();
    let old = c.v5_day(V5_DAY);
    let new = TdhDailyApply { tdh_rule_id: [0x15; 32], ..old };
    assert_ne!(attest::day_root(&new), attest::day_root(&old));
    let keys = c.list(V5_DAY).to_vec();
    let records: Vec<Arc<Mutex<AttestRecord>>> =
        keys.iter().map(|k| Arc::new(Mutex::new(AttestRecord::empty(k.key_id, NID)))).collect();
    let start16 = clock(&s).slot_start(V5_SLOT);
    // A start of the node with day V5_DAY as `day`, signing for 3 s at `at`.
    let run = |day: TdhDailyApply, at: u64| -> (Vec<AttestMsg>, AttestView) {
        let mut all = items.clone();
        all.push(day);
        let days = Arc::new(SetAside(given(&all), V5_DAY));
        let signers =
            keys.iter().zip(&records).map(|(k, r)| Box::new(Recording(*k, r.clone())) as Box<dyn KeySigner>).collect();
        let mut r = rig_signers(&s, signers, days.clone(), days, at);
        r.core.pass();
        for b in &blocks {
            push(&r, &s, b);
        }
        r.core.pass();
        *r.follow.lock().unwrap() = Follow::Following;
        passes(&mut r, at, 3);
        // V5_DAY's own: the node signs the day applied last too (0.27.1).
        let sent = sent_of(&r, V5_DAY);
        let view = r.view.lock().unwrap().clone();
        (sent, view)
    };

    // The old release signs its root in the day's round.
    let (sent, _) = run(old, start16 + 60_000);
    assert_eq!(sent.len(), keys.len());
    assert!(sent
        .iter()
        .all(|m| (m.claim.day, m.claim.round, m.claim.day_root) == (V5_DAY, V5_DAY, attest::day_root(&old))));
    let first: Vec<Option<TdhAttestation>> =
        records.iter().map(|r| r.lock().unwrap().get(V5_DAY, V5_DAY).copied()).collect();
    assert!(first.iter().all(Option::is_some));

    // The redo, then a restart in the same round: nothing new goes out.
    let (sent, view) = run(new, start16 + 120_000);
    assert!(sent.is_empty(), "no second root for the day in its round: {sent:?}");
    let d = view.days.iter().find(|d| d.day == V5_DAY).expect("the day in the view");
    assert_eq!(d.own_root, Some(attest::day_root(&new)));
    let why = d.refused.clone().unwrap_or_default();
    assert!(why.contains("another attestation"), "the view says why: {why:?}");

    // The old root again, in that round: a resend at most.
    let (sent, _) = run(old, start16 + 180_000);
    assert!(sent.iter().all(|m| (m.claim.round, m.claim.day_root) == (V5_DAY, attest::day_root(&old))));
    let now: Vec<Option<TdhAttestation>> =
        records.iter().map(|r| r.lock().unwrap().get(V5_DAY, V5_DAY).copied()).collect();
    assert_eq!(now, first, "each record holds the old root alone for the day and round");
}

/// Day V5_DAY applied at 00:00 in the block at slot 16, by the attestation
/// of every key of Roster(V5_DAY) but the first, before any node could sign
/// it: the chain at slot 16, its blocks, the items of N0 to N0 + 3, and
/// V5_DAY's. The first key is the node's under test.
fn applied_at_once() -> (TestChain, Vec<Owned>, Vec<TdhDailyApply>, TdhDailyApply) {
    let mut day = None;
    let (c, blocks, items) = v5_blocks_with(|c| {
        let item = c.v5_day(V5_DAY);
        let others: Vec<usize> = (1..c.list(V5_DAY).len()).collect();
        let att = chain_block::testing::attest_by(c, &item, V5_DAY, &others);
        day = Some(item);
        Body { system: vec![att.system_item(), item.system_item()], ..Body::default() }
    });
    (c, blocks, items, day.unwrap())
}

/// A daily path whose day `held` this node hasn't computed until `ready`
/// is set: a slow machine, whose result comes after the others applied
/// the day.
struct Late {
    days: Arc<Handed>,
    held: u32,
    ready: Arc<AtomicBool>,
    /// Whether the held day, once there, carries the daily path's facts:
    /// not for the chain's day handed over at a release checkpoint.
    facts: bool,
    /// Whether the held day is one this node set aside for a superseded
    /// TDH rule and computed again (`Daily::set_aside_for_rule`).
    aside: bool,
}

impl Late {
    /// `days`, `held` among them there once `ready` is set, with its facts.
    fn new(days: &[TdhDailyApply], held: u32, ready: Arc<AtomicBool>) -> Late {
        Late { days: given(days), held, ready, facts: true, aside: false }
    }
}

impl Daily for Late {
    fn day(&self, day: u32) -> Option<Arc<OwnDay>> {
        if day == self.held && !self.ready.load(Ordering::SeqCst) {
            return None;
        }
        self.days.day(day)
    }
    fn facts(&self, day: u32) -> Option<DayFacts> {
        if day == self.held && (!self.facts || !self.ready.load(Ordering::SeqCst)) {
            return None;
        }
        self.days.facts(day)
    }
    fn set_aside_for_rule(&self, day: u32) -> bool {
        self.aside && day == self.held
    }
}

const HOUR_MS: u64 = 3_600_000;

/// The start of TDH day V5_DAY, 00:00 UTC.
fn day_ms() -> u64 {
    u64::from(V5_DAY) * chain_tx::rules::DAY_MS
}

/// A node on [`applied_at_once`]'s chain with `keys`, its result for
/// V5_DAY there once `ready` is set, its clock at `now_ms`, following.
fn late_node(
    blocks: &[Owned],
    items: &[TdhDailyApply],
    item: TdhDailyApply,
    keys: &[RosterEntry],
    ready: Arc<AtomicBool>,
    now_ms: u64,
) -> Rig {
    let mut days = items.to_vec();
    days.push(item);
    let signers = keys.iter().map(|k| Box::new(TestKey(*k)) as Box<dyn KeySigner>).collect();
    node_with(blocks, Late::new(&days, V5_DAY, ready), signers, now_ms)
}

/// A node on the chain of `blocks` signing with `signers`, its daily path
/// `late`, its clock at `now_ms`, following, its peers holding every day's
/// lists.
fn node_with(blocks: &[Owned], late: Late, signers: Vec<Box<dyn KeySigner>>, now_ms: u64) -> Rig {
    let s = v5_sched();
    let network = late.days.clone();
    let late: Arc<dyn Daily + Send + Sync> = Arc::new(late);
    let mut r = rig_signers(&s, signers, late.clone(), late, now_ms);
    // The network holds every day, the held one too: a day applied before
    // this node computed it comes with its lists from peers.
    *r.peers.lock().unwrap() = Some(network);
    r.core.pass();
    for b in blocks {
        push(&r, &s, b);
    }
    r.core.pass();
    *r.follow.lock().unwrap() = Follow::Following;
    r
}

/// The node's own messages of TDH day `day`, in the order sent.
fn sent_of(r: &Rig, day: u32) -> Vec<AttestMsg> {
    r.net.attests.lock().unwrap().iter().map(|b| AttestMsg::decode(b).unwrap()).filter(|m| m.claim.day == day).collect()
}

/// Whether the node's head marks `key` for award day `day` (7.2's
/// `KeyAttest`).
fn marked(r: &Rig, day: u32, key: &B32) -> bool {
    chain_exec::awards::attested(r.core.chain().tree().head_state(), day, key).unwrap()
}

/// Whether the node's own block at `slot` carries an attestation of
/// V5_DAY in round V5_DAY.
fn carries_the_day(r: &Rig, slot: u64) -> bool {
    let system = system_of(r, slot).unwrap_or_else(|| panic!("no block at slot {slot}: {:?}", r.notes.lock().unwrap()));
    system.iter().any(|i| matches!(i, SystemItem::Attest(a) if a.day == V5_DAY && a.round == V5_DAY))
}

/// 0.27.1's case: the others apply day V5_DAY at 00:00, before this node
/// has its result for it; the result comes at 02:00. The node signs the
/// day, now the day applied last, once with its own root; its block at
/// 06:00 carries it while V5_DAY + 1 hasn't applied, and the head marks
/// the key for V5_DAY's awards. Must fail: no root (0.27.0 signed only
/// the next day, and the day applied last only from what it had signed
/// before), a second message, or no mark.
#[test]
fn a_result_ready_after_the_apply_still_signs_the_day_applied_last() {
    let s = v5_sched();
    let (c, blocks, items, item) = applied_at_once();
    let keys = c.list(V5_DAY).to_vec();
    let key = keys[0].key_id;
    let ready = Arc::new(AtomicBool::new(false));
    let start = clock(&s).slot_start(V5_SLOT) + 60_000;
    let mut r = late_node(&blocks, &items, item, &keys, ready.clone(), start);
    passes(&mut r, start, 3);
    assert_eq!(r.view.lock().unwrap().applied, V5_DAY, "the others applied the day at 00:00");
    assert!(!marked(&r, V5_DAY, &key) && marked(&r, V5_DAY, &keys[1].key_id), "the others' keys are marked");
    passes(&mut r, day_ms() + 2 * HOUR_MS - 5_000, 3);
    assert!(sent_of(&r, V5_DAY).is_empty(), "no result yet: nothing");
    // 02:00: the result comes.
    ready.store(true, Ordering::SeqCst);
    passes(&mut r, day_ms() + 2 * HOUR_MS, 3);
    passes(&mut r, day_ms() + 2 * HOUR_MS + 600_000, 3);
    let sent = sent_of(&r, V5_DAY);
    assert_eq!(sent.len(), 1, "one root, for the one key not on the chain: {sent:?}");
    let m = &sent[0];
    assert_eq!((m.key_id, m.claim.day, m.claim.round), (key, V5_DAY, V5_DAY));
    assert_eq!((m.claim.day_root, m.item), (attest::day_root(&item), Some(item)), "its own root");
    // 06:00, slot 17: the node's block carries it.
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 1, 0);
    assert!(carries_the_day(&r, V5_SLOT + 1));
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 2_000, 2);
    let view = r.view.lock().unwrap().clone();
    assert_eq!(view.applied, V5_DAY, "V5_DAY + 1 hasn't applied: {view:?}");
    assert!(marked(&r, V5_DAY, &key), "the key is marked for V5_DAY's awards");
    assert!(view.days.iter().any(|d| d.day == V5_DAY && d.included), "{view:?}");
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 600_000, 3);
    assert_eq!(sent_of(&r, V5_DAY).len(), 1, "nothing more");
}

/// The ABSTAIN rule for the day applied last: a node with no result for it
/// signs no ABSTAIN while its root could still count (before V5_DAY + 1
/// applies), an hour in, past [`ABSTAIN_AFTER_MS`] or at 23:00; when its
/// result comes, at 23:00 here, it signs its root. The next day keeps its
/// ABSTAIN after [`ABSTAIN_AFTER_MS`] (unchanged, not this test's). Must
/// fail: any ABSTAIN, or no root once the result is there.
///
/// [`ABSTAIN_AFTER_MS`]: chain_node::driver::attest::ABSTAIN_AFTER_MS
#[test]
fn no_abstain_for_the_day_applied_last_while_its_root_can_count() {
    let s = v5_sched();
    let (c, blocks, items, item) = applied_at_once();
    let key = c.list(V5_DAY)[0];
    let ready = Arc::new(AtomicBool::new(false));
    let start = clock(&s).slot_start(V5_SLOT) + 60_000;
    let mut r = late_node(&blocks, &items, item, &[key], ready.clone(), start);
    passes(&mut r, start, 3);
    assert_eq!(r.view.lock().unwrap().applied, V5_DAY);
    let after = chain_node::driver::attest::ABSTAIN_AFTER_MS;
    for at in [HOUR_MS + 1_000, after + 1_000, 23 * HOUR_MS] {
        passes(&mut r, day_ms() + at, 3);
        let sent: Vec<AttestMsg> =
            r.net.attests.lock().unwrap().iter().map(|b| AttestMsg::decode(b).unwrap()).collect();
        assert!(sent.is_empty(), "nothing at {at} ms into the day: {sent:?}");
        let view = r.view.lock().unwrap().clone();
        assert!(view.signs && view.keys == 1, "the node could sign: {view:?}");
        assert!(view.days.iter().any(|d| d.day == V5_DAY && !d.abstained && d.keys == 0), "{view:?}");
    }
    ready.store(true, Ordering::SeqCst);
    passes(&mut r, day_ms() + 23 * HOUR_MS + 5_000, 3);
    let sent = sent_of(&r, V5_DAY);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!((sent[0].key_id, sent[0].claim.day_root), (key.key_id, attest::day_root(&item)), "its root");
}

/// Node A: [`late_node`] with every key of Roster(V5_DAY) and its result
/// for V5_DAY there, which signs the day at 02:00 and makes the blocks of
/// slots 17 to 19, the first carrying its root.
fn signed_and_carried(blocks: &[Owned], items: &[TdhDailyApply], item: TdhDailyApply, keys: &[RosterEntry]) -> Rig {
    let mut a = late_node(blocks, items, item, keys, Arc::new(AtomicBool::new(true)), day_ms() + 2 * HOUR_MS);
    signs_and_carries(&mut a);
    a
}

/// Node `a`, its result for V5_DAY there, signs the day at 02:00 and makes
/// the blocks of slots 17 to 19, the first carrying its root.
fn signs_and_carries(a: &mut Rig) {
    let s = v5_sched();
    passes(a, day_ms() + 2 * HOUR_MS, 3);
    for slot in V5_SLOT + 1..=V5_SLOT + 3 {
        passes(a, clock(&s).slot_start(slot) + 1, 0);
        assert_eq!(carries_the_day(a, slot), slot == V5_SLOT + 1, "slot {slot}");
        passes(a, clock(&s).slot_start(slot) + 2_000, 2);
    }
}

/// A restart after the day applied (a fresh attester: what it signed is
/// gone) signs the day applied last from the engine's result: the same
/// root and message as before the restart, one per key and (day, round).
/// Once the head marks the key for the day, neither a restarted node nor
/// the one that signed signs it again, in that round or the next, while
/// V5_DAY + 1 hasn't applied. Must fail: no root after the restart,
/// another root, or a marked key's day signed again. One root per key and
/// (day, round) across a restart rests on the chain signer's record
/// (`keys::chain_signer::decide_attest`, chain_signer.rs:453-467) and the
/// keys crate's tests: `TestKey` keeps no record, so this test shows the
/// attester asks again for the same root, which that record takes as a
/// resend.
#[test]
fn a_restart_signs_the_day_applied_last_from_the_engine_once() {
    let s = v5_sched();
    let (c, blocks, items, item) = applied_at_once();
    let keys = c.list(V5_DAY).to_vec();
    let key = keys[0].key_id;
    let ready = || Arc::new(AtomicBool::new(true));
    let mut a = signed_and_carried(&blocks, &items, item, &keys);
    let first = sent_of(&a, V5_DAY);
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!((first[0].key_id, first[0].claim.day_root), (key, attest::day_root(&item)));
    assert!(marked(&a, V5_DAY, &key));
    // Restarted at 03:00, before a block carried the root: the same message.
    let mut b = late_node(&blocks, &items, item, &keys, ready(), day_ms() + 3 * HOUR_MS);
    passes(&mut b, day_ms() + 3 * HOUR_MS, 3);
    passes(&mut b, day_ms() + 3 * HOUR_MS + 600_000, 3);
    assert_eq!(sent_of(&b, V5_DAY), first, "the same root, once");
    // Restarted after them, at 20:00.
    let ours: Vec<Vec<u8>> = a.sent.0.lock().unwrap().clone();
    let mut d = late_node(&blocks, &items, item, &keys, ready(), day_ms() + 20 * HOUR_MS);
    for bytes in ours {
        let at = clock(&s).slot_start(Block::decode(&bytes).unwrap().header.slot);
        d.core.inboxes().blocks.push(Peer::Net("a".into()), Received { bytes, received_ms: at, ticket: None });
    }
    passes(&mut d, day_ms() + 20 * HOUR_MS, 3);
    assert!(marked(&d, V5_DAY, &key), "the restarted node's head holds the mark");
    assert!(sent_of(&d, V5_DAY).is_empty(), "the restarted node: nothing of V5_DAY in its round");
    // In round V5_DAY + 1, V5_DAY + 1 not applied: V5_DAY still takes
    // late attestations, but every own key is marked for it.
    let next = day_ms() + chain_tx::rules::DAY_MS + HOUR_MS / 2;
    for r in [&mut a, &mut d] {
        passes(r, next, 3);
        let view = r.view.lock().unwrap().clone();
        assert_eq!((view.round, view.applied), (V5_DAY + 1, V5_DAY), "{view:?}");
        assert!(view.signs && view.keys > 0, "the node signs in round V5_DAY + 1: {view:?}");
    }
    assert_eq!(sent_of(&a, V5_DAY), first, "node A: nothing more of V5_DAY");
    assert!(sent_of(&d, V5_DAY).is_empty(), "the restarted node: nothing of V5_DAY");
}

/// The next day's ABSTAIN is as before (0.27.0's, untouched): a node with
/// no result for the next day, V5_DAY + 1, signs nothing for it before
/// [`ABSTAIN_AFTER_MS`] into the day, and ABSTAIN with each own key of
/// Roster(V5_DAY + 1) after it. Must fail: an ABSTAIN before, or none
/// after.
///
/// [`ABSTAIN_AFTER_MS`]: chain_node::driver::attest::ABSTAIN_AFTER_MS
#[test]
fn the_next_day_abstains_after_abstain_after_ms_as_before() {
    let (c, blocks, items, item) = applied_at_once();
    let keys = c.list(V5_DAY).to_vec();
    let mut a = signed_and_carried(&blocks, &items, item, &keys);
    let next = day_ms() + chain_tx::rules::DAY_MS;
    let after = chain_node::driver::attest::ABSTAIN_AFTER_MS;
    assert_eq!(after, 3 * HOUR_MS);
    passes(&mut a, next + after - 5_000, 3);
    assert!(sent_of(&a, V5_DAY + 1).is_empty(), "nothing before ABSTAIN_AFTER_MS");
    let view = a.view.lock().unwrap().clone();
    assert_eq!((view.round, view.applied, view.next), (V5_DAY + 1, V5_DAY, V5_DAY + 1), "{view:?}");
    assert!(view.signs && view.keys > 0, "{view:?}");
    passes(&mut a, next + after + 1_000, 3);
    let sent = sent_of(&a, V5_DAY + 1);
    assert_eq!(sent.len(), view.keys as usize, "one ABSTAIN a key: {sent:?}");
    assert!(sent.iter().all(|m| m.claim.is_abstain() && m.claim.round == V5_DAY + 1 && m.item.is_none()), "{sent:?}");
}

/// A roster key's signer that keeps the chain signer's attest record and
/// decides each attestation by it (`keys::chain_signer::decide_attest`, as
/// the node's own signer does), keeping every refusal.
struct RecordedKey {
    key: TestKey,
    record: Mutex<AttestRecord>,
    refused: Arc<Mutex<Vec<String>>>,
}

impl KeySigner for RecordedKey {
    fn key_id(&self) -> B32 {
        self.key.key_id()
    }
    fn sign_randao(&self, epoch: u64) -> Result<Signature, SignRefused> {
        self.key.sign_randao(epoch)
    }
    fn sign_proposal(&self, slot: u64, root: &B32) -> Result<Signature, SignRefused> {
        self.key.sign_proposal(slot, root)
    }
    fn sign_vote(&self, vote: &ChainVote) -> Result<Signature, SignRefused> {
        self.key.sign_vote(vote)
    }
    fn sign_attest(&self, a: &AttestSign) -> Result<Signature, SignRefused> {
        let t = TdhAttestation { day: a.day, round: a.round, agree_root: a.agree_root, source_class: a.source_class };
        let mut record = self.record.lock().unwrap();
        match decide_attest(&record, &t) {
            Ok(d) => {
                *record = record.signed(&t, d);
                self.key.sign_attest(a)
            }
            Err(e) => {
                let why = format!("{t:?}: {e:?}");
                self.refused.lock().unwrap().push(why.clone());
                Err(SignRefused(why))
            }
        }
    }
}

/// The key's record for (day, round) on the node's head: its day root, 0
/// for ABSTAIN.
fn key_root_on(r: &Rig, day: u32, round: u32, key: &B32) -> Option<B32> {
    attest::key_root(r.core.chain().tree().head_state(), day, round, key).unwrap().map(|k| k.day_root)
}

/// Node `a` makes its block at `slot`; the block's SYSTEM items.
fn block_at(a: &mut Rig, slot: u64) -> Vec<SystemItem> {
    let s = v5_sched();
    passes(a, clock(&s).slot_start(slot) + 1, 0);
    let system = system_of(a, slot).unwrap_or_else(|| panic!("no block at slot {slot}: {:?}", a.notes.lock().unwrap()));
    passes(a, clock(&s).slot_start(slot) + 2_000, 2);
    system
}

/// The identity lead's case under the coordinator's ruling: the next day,
/// N = V5_DAY + 1, gets this node's ABSTAIN at [`ABSTAIN_AFTER_MS`] (03:00,
/// as before); its result comes later and its root goes over the ABSTAIN:
/// - at 04:00, in the same round, before a block carried the ABSTAIN;
/// - at 07:00, in the same round, after the block at 06:00 carried it;
/// - at 01:00 the next day, in round N + 1, the ABSTAIN on the chain in
///   round N, N not applied.
///
/// Each time the node's chain signer signs the root (its record allows a
/// root over an ABSTAIN, no refusal), the pool takes it, the node's next
/// block carries it and becomes the head (no 0x041D), the head records it
/// as the key's root for (N, round), and marks the key for N's awards
/// while N + 1 hasn't applied. Must fail: a refusal, no root, a block
/// without it, the ABSTAIN kept as the key's record, or no mark.
///
/// [`ABSTAIN_AFTER_MS`]: chain_node::driver::attest::ABSTAIN_AFTER_MS
#[test]
fn a_root_after_the_next_days_abstain_is_signed_carried_recorded_and_marked() {
    let s = v5_sched();
    let day = V5_DAY + 1;
    let start = day_ms() + chain_tx::rules::DAY_MS;
    let after = chain_node::driver::attest::ABSTAIN_AFTER_MS;
    // (when the result comes, the slot of the block that carries the root)
    for (root_at, carried_at) in [(4 * HOUR_MS, V5_SLOT + 5), (7 * HOUR_MS, V5_SLOT + 6), (25 * HOUR_MS, V5_SLOT + 9)] {
        let (mut c, blocks, items, item) = applied_at_once();
        let next = c.v5_day(day);
        let root = attest::day_root(&next);
        let keys = c.list(V5_DAY).to_vec();
        let refused = Arc::new(Mutex::new(Vec::new()));
        let signers: Vec<Box<dyn KeySigner>> = keys
            .iter()
            .map(|k| {
                let record = Mutex::new(AttestRecord::empty(k.key_id, NID));
                Box::new(RecordedKey { key: TestKey(*k), record, refused: refused.clone() }) as Box<dyn KeySigner>
            })
            .collect();
        let mut days = items.clone();
        days.extend([item, next]);
        let ready = Arc::new(AtomicBool::new(false));
        let mut a = node_with(&blocks, Late::new(&days, day, ready.clone()), signers, day_ms() + 2 * HOUR_MS);
        signs_and_carries(&mut a);
        // Day N's first block, at 00:00, before any ABSTAIN.
        block_at(&mut a, V5_SLOT + 4);
        // 03:00 on day N: ABSTAIN with each own key, as before.
        passes(&mut a, start + after + 1_000, 3);
        let abstains = sent_of(&a, day);
        let n = a.view.lock().unwrap().keys as usize;
        assert!(n > 0 && abstains.len() == n, "root at {root_at}: {abstains:?}");
        assert!(abstains.iter().all(|m| m.claim.is_abstain() && m.claim.round == day), "{abstains:?}");
        // The node's blocks before the result: the one at 06:00 carries
        // the ABSTAIN (checked then: a round's records go after it ends).
        for m in &abstains {
            assert_eq!(key_root_on(&a, day, day, &m.key_id), None, "no ABSTAIN on the chain before 06:00");
        }
        for slot in V5_SLOT + 5..carried_at {
            block_at(&mut a, slot);
            if slot == V5_SLOT + 5 {
                for m in &abstains {
                    assert_eq!(key_root_on(&a, day, day, &m.key_id), Some([0; 32]), "the ABSTAIN on the chain");
                }
            }
        }
        // The result comes: a root a key over its ABSTAIN.
        ready.store(true, Ordering::SeqCst);
        passes(&mut a, start + root_at, 3);
        let view = a.view.lock().unwrap().clone();
        let round = view.round;
        assert_eq!(round, day + u32::from(root_at >= chain_tx::rules::DAY_MS), "{view:?}");
        let roots: Vec<AttestMsg> =
            sent_of(&a, day).into_iter().filter(|m| !m.claim.is_abstain() && m.claim.round == round).collect();
        assert!(!roots.is_empty() && roots.len() == view.keys as usize, "root at {root_at}: {roots:?}");
        assert!(roots.iter().all(|m| m.claim.day_root == root && m.item == Some(next)), "{roots:?}");
        assert!(refused.lock().unwrap().is_empty(), "the signer refused: {:?}", refused.lock().unwrap());
        let d = view.days.iter().find(|d| d.day == day).unwrap_or_else(|| panic!("{view:?}"));
        assert!(!d.abstained && d.keys as usize == roots.len() && d.refused.is_none(), "the pool took them: {d:?}");
        // The next block carries them; the head records each key's root
        // and marks the key for N's awards; N + 1 hasn't applied.
        let system = block_at(&mut a, carried_at);
        assert!(
            system
                .iter()
                .any(|i| matches!(i, SystemItem::Attest(t) if t.day == day && t.round == round && t.day_root == root)),
            "root at {root_at}: {system:?}"
        );
        passes(&mut a, clock(&s).slot_start(carried_at) + 4_000, 1);
        // Recorded on the head: the block was taken, not refused.
        for m in &roots {
            assert_eq!(key_root_on(&a, day, round, &m.key_id), Some(root), "the key's root, root at {root_at}");
            assert!(marked(&a, day, &m.key_id), "marked for N's awards, root at {root_at}");
        }
        assert!(a.view.lock().unwrap().applied <= day, "N + 1 hasn't applied");
    }
}

/// The test chain's block at `slot` with `body`, applied there and given
/// to node `r`, which then passes ten minutes into the slot (past its own
/// send time: a node that holds the slot's key makes no block of its own).
fn on_chain(c: &mut TestChain, r: &mut Rig, slot: u64, body: Body) {
    let s = v5_sched();
    let b = c.build(slot, body);
    c.apply(&b);
    push(r, &s, &b);
    passes(r, clock(&s).slot_start(slot) + 600_000, 2);
}

/// The judges' M1, in the coordinator's order: day N = V5_DAY, not applied
/// by 03:00, gets this node's ABSTAIN as the next day; a block carries it;
/// the others' attestations then apply N; only then does the node's
/// result come. The node signs its root over its ABSTAIN once, a block
/// carries it (the node's own signature), and the head records it as the
/// key's root for (N, round) and marks the key for N's awards before
/// N + 1 applies. Must fail: the own ABSTAIN on the chain taken as an
/// included root (the root never signed), a second root, or no mark.
#[test]
fn a_root_after_an_own_abstain_on_the_chain_and_the_apply_is_signed_and_marked() {
    let s = v5_sched();
    let (mut c, blocks, items) = v5_blocks();
    let item = tdh_day_of(&mut c, V5_DAY);
    let root = attest::day_root(&item);
    let list = c.list(V5_DAY).to_vec();
    let key = list[0].key_id;
    let mut days = items.clone();
    days.push(item);
    let ready = Arc::new(AtomicBool::new(false));
    let signers = vec![Box::new(TestKey(list[0])) as Box<dyn KeySigner>];
    let start = clock(&s).slot_start(V5_SLOT) + 60_000;
    let mut r = node_with(&blocks, Late::new(&days, V5_DAY, ready.clone()), signers, start);
    // 03:00: N not applied, no result: the next day's ABSTAIN, as before.
    passes(&mut r, day_ms() + chain_node::driver::attest::ABSTAIN_AFTER_MS + 1_000, 3);
    let sent = sent_of(&r, V5_DAY);
    assert!(sent.len() == 1 && sent[0].claim.is_abstain() && sent[0].key_id == key, "{sent:?}");
    // 06:00: a block carries it.
    let class = sent[0].claim.source_class;
    let abstain = chain_block::testing::attest_signed(&list, V5_DAY, V5_DAY, [0; 32], [0; 32], 0, class, &[0]);
    assert_eq!(abstain.aggregate, sent[0].signature, "the node's own ABSTAIN");
    on_chain(&mut c, &mut r, V5_SLOT + 1, Body { system: vec![abstain.system_item()], ..Body::default() });
    assert_eq!(key_root_on(&r, V5_DAY, V5_DAY, &key), Some([0; 32]), "the ABSTAIN on the chain");
    assert_eq!(r.view.lock().unwrap().applied, N0 + 3);
    // 12:00: the others' attestations pass and N applies.
    let others: Vec<usize> = (1..list.len()).collect();
    let att = chain_block::testing::attest_by(&c, &item, V5_DAY, &others);
    on_chain(
        &mut c,
        &mut r,
        V5_SLOT + 2,
        Body { system: vec![att.system_item(), item.system_item()], ..Body::default() },
    );
    assert_eq!(r.view.lock().unwrap().applied, V5_DAY, "N applied");
    assert!(!marked(&r, V5_DAY, &key) && marked(&r, V5_DAY, &list[1].key_id));
    assert_eq!(sent_of(&r, V5_DAY).len(), 1, "no result yet: nothing more");
    // 13:00: the result comes; its root over the ABSTAIN, once.
    ready.store(true, Ordering::SeqCst);
    passes(&mut r, day_ms() + 13 * HOUR_MS, 3);
    passes(&mut r, day_ms() + 13 * HOUR_MS + 600_000, 3);
    let roots: Vec<AttestMsg> = sent_of(&r, V5_DAY).into_iter().filter(|m| !m.claim.is_abstain()).collect();
    assert_eq!(roots.len(), 1, "one root: {roots:?}");
    let m = &roots[0];
    assert_eq!((m.key_id, m.claim.round, m.claim.day_root, m.item), (key, V5_DAY, root, Some(item)));
    // 18:00: a block carries the node's root, its own signature.
    let t = chain_block::testing::attest_signed(
        &list,
        V5_DAY,
        V5_DAY,
        root,
        m.claim.history_root,
        m.claim.history_count,
        m.claim.source_class,
        &[0],
    );
    assert_eq!(t.aggregate, m.signature, "the node's own root");
    on_chain(&mut c, &mut r, V5_SLOT + 3, Body { system: vec![t.system_item()], ..Body::default() });
    assert_eq!(key_root_on(&r, V5_DAY, V5_DAY, &key), Some(root), "the key's root over its ABSTAIN");
    assert!(marked(&r, V5_DAY, &key), "marked for N's awards");
    assert_eq!(r.view.lock().unwrap().applied, V5_DAY, "N + 1 hasn't applied");
    passes(&mut r, day_ms() + 20 * HOUR_MS, 3);
    assert_eq!(sent_of(&r, V5_DAY).len(), 2, "the ABSTAIN and the one root");
}

/// The judges' S1: no root for a day this node didn't compute. The day
/// applied last, its result there but without the daily path's facts (the
/// chain's day, handed to the daily path at a release checkpoint), isn't
/// signed; with its facts it is, once. Must fail: a root from a result
/// without facts.
#[test]
fn no_root_for_a_day_applied_last_this_node_didnt_compute() {
    let s = v5_sched();
    let (c, blocks, items, item) = applied_at_once();
    let key = c.list(V5_DAY)[0];
    let mut days = items.clone();
    days.push(item);
    for facts in [false, true] {
        let late = Late { facts, ..Late::new(&days, V5_DAY, Arc::new(AtomicBool::new(true))) };
        let start = clock(&s).slot_start(V5_SLOT) + 60_000;
        let mut r = node_with(&blocks, late, vec![Box::new(TestKey(key)) as Box<dyn KeySigner>], start);
        passes(&mut r, start, 3);
        passes(&mut r, day_ms() + 2 * HOUR_MS, 3);
        let view = r.view.lock().unwrap().clone();
        assert!(view.applied == V5_DAY && view.signs && view.keys == 1, "{view:?}");
        let sent = sent_of(&r, V5_DAY);
        assert_eq!(sent.len(), usize::from(facts), "facts {facts}: {sent:?}");
        assert!(sent.iter().all(|m| m.claim.day_root == attest::day_root(&item)), "{sent:?}");
    }
}

/// The judges' S2: signing the day applied last stops once the next day
/// applies. Day V5_DAY applied at 00:00 without key 0's attestation; the
/// node's result for it is held; the test chain then applies V5_DAY + 1
/// in round V5_DAY + 1 (its accounts kept active by votes, the others'
/// roots passing); only then does the node's V5_DAY result come. Nothing
/// of V5_DAY goes out, and the key stays unmarked: V5_DAY + 1's block
/// closed V5_DAY's late credit. Must fail: a root of V5_DAY after V5_DAY + 1
/// applied.
#[test]
fn signing_the_day_applied_last_stops_once_the_next_day_applies() {
    let s = v5_sched();
    let (mut c, blocks, items, item) = applied_at_once();
    // The test chain holds the lists of the days it applies.
    assert_eq!(tdh_day_of(&mut c, V5_DAY), item);
    let next = tdh_day_of(&mut c, V5_DAY + 1);
    let key = c.list(V5_DAY)[0];
    let mut days = items.clone();
    days.extend([item, next]);
    let ready = Arc::new(AtomicBool::new(false));
    let signers = vec![Box::new(TestKey(key)) as Box<dyn KeySigner>];
    let start = clock(&s).slot_start(V5_SLOT) + 60_000;
    let mut r = node_with(&blocks, Late::new(&days, V5_DAY, ready.clone()), signers, start);
    // Day V5_DAY: the votes for slot 16 keep the accounts active at
    // Roster(V5_DAY + 1)'s fix.
    let votes = vec![c.vote_all(V5_SLOT, c.root)];
    on_chain(&mut c, &mut r, V5_SLOT + 1, Body { votes, ..Body::default() });
    on_chain(&mut c, &mut r, V5_SLOT + 2, Body::default());
    on_chain(&mut c, &mut r, V5_SLOT + 3, Body::default());
    assert!(sent_of(&r, V5_DAY).is_empty(), "no result yet: nothing");
    // 00:00 on V5_DAY + 1: the others' roots of it pass and it applies.
    let others: Vec<usize> = (1..c.list(V5_DAY + 1).len()).collect();
    let att = chain_block::testing::attest_by(&c, &next, V5_DAY + 1, &others);
    on_chain(
        &mut c,
        &mut r,
        V5_SLOT + 4,
        Body { system: vec![att.system_item(), next.system_item()], ..Body::default() },
    );
    assert_eq!(r.view.lock().unwrap().applied, V5_DAY + 1, "V5_DAY + 1 applied");
    // The node's V5_DAY result comes: V5_DAY's late credit is closed.
    ready.store(true, Ordering::SeqCst);
    let at = clock(&s).slot_start(V5_SLOT + 4) + HOUR_MS;
    passes(&mut r, at, 3);
    passes(&mut r, at + 600_000, 3);
    let view = r.view.lock().unwrap().clone();
    assert!(view.signs && view.keys == 1, "the node signs: {view:?}");
    assert!(sent_of(&r, V5_DAY).is_empty(), "nothing of V5_DAY once V5_DAY + 1 applied");
    assert!(!marked(&r, V5_DAY, &key.key_id));
}

/// An empty block at the first slot of day V5_DAY + 1, built on `c`: it
/// runs the roster fix of V5_DAY + 1, so the head holds Roster(V5_DAY + 1)
/// and a key may sign in round V5_DAY + 1. It applies no TDH day.
fn next_day_block(c: &mut TestChain) -> Owned {
    let s = v5_sched();
    let next_day = day_ms() + chain_tx::rules::DAY_MS;
    let slot = (V5_SLOT + 1..).find(|x| clock(&s).slot_start(*x) >= next_day).unwrap();
    let b = c.build(slot, Body::default());
    c.apply(&b);
    b
}

/// A key whose attest record holds root X for (V5_DAY, round V5_DAY): the
/// day an older release signed under the old rule, before the update.
fn signed_x(key: &RosterEntry) -> Arc<Mutex<AttestRecord>> {
    let x = TdhAttestation { day: V5_DAY, round: V5_DAY, agree_root: [0x14; 32], source_class: attest::CLASS_OWN_NODE };
    Arc::new(Mutex::new(AttestRecord { attestations: vec![x], ..AttestRecord::empty(key.key_id, NID) }))
}

/// 0.28.0, a day set aside for a superseded rule follows P61 8.10: this
/// node set V5_DAY aside (an older release computed it under tdh-v1.4) and
/// computed it again; the key's record holds root X for V5_DAY in round
/// V5_DAY, the others applied the day at 00:00, and the node's result is
/// Y, another root (the applied one). In round V5_DAY the chain signer
/// refuses Y, a second root for the round: nothing is sent or pooled. In
/// round V5_DAY + 1, before V5_DAY + 1 applies, the key signs Y once,
/// its corrected root: one message (key, V5_DAY + 1, Y), and its record
/// holds X in round V5_DAY and Y in V5_DAY + 1. Must fail: anything sent in
/// round V5_DAY, or no Y in round V5_DAY + 1, or two.
#[test]
fn a_key_that_signed_the_old_rules_root_for_a_day_set_aside_signs_the_recomputed_root_in_the_next_round() {
    let s = v5_sched();
    let (mut c, blocks, items, item) = applied_at_once();
    let key = c.list(V5_DAY)[0];
    // The test chain holds V5_DAY's lists again, as a node does once it
    // fetched them: the next day's block reads them.
    assert_eq!(tdh_day_of(&mut c, V5_DAY), item);
    let next_day = next_day_block(&mut c);
    let record = signed_x(&key);
    let mut days = items.clone();
    days.push(item);
    let late = Late { aside: true, ..Late::new(&days, V5_DAY, Arc::new(AtomicBool::new(true))) };
    let start = clock(&s).slot_start(V5_SLOT) + 60_000;
    let mut r = node_with(&blocks, late, vec![Box::new(Recording(key, record.clone())) as Box<dyn KeySigner>], start);
    passes(&mut r, start, 3);
    passes(&mut r, start + 600_000, 3);
    let view = r.view.lock().unwrap().clone();
    assert_eq!((view.round, view.applied), (V5_DAY, V5_DAY), "{view:?}");
    assert!(view.signs && view.keys == 1, "the node could sign: {view:?}");
    assert!(sent_of(&r, V5_DAY).is_empty(), "round V5_DAY: nothing of V5_DAY sent");
    let d = view.days.iter().find(|d| d.day == V5_DAY).expect("V5_DAY in the view");
    assert_eq!((d.keys, d.signed_ms, d.own_root), (0, None, Some(attest::day_root(&item))), "{d:?}");
    assert!(d.refused.as_deref().is_some_and(|w| w.contains("another attestation")), "the signer's: {d:?}");
    let x = record.lock().unwrap().get(V5_DAY, V5_DAY).copied().expect("X in round V5_DAY");

    let next = day_ms() + chain_tx::rules::DAY_MS + HOUR_MS / 2;
    push(&r, &s, &next_day);
    passes(&mut r, next, 3);
    passes(&mut r, next + 600_000, 3);
    let view = r.view.lock().unwrap().clone();
    assert_eq!((view.round, view.applied), (V5_DAY + 1, V5_DAY), "{view:?}");
    let sent = sent_of(&r, V5_DAY);
    assert_eq!(sent.len(), 1, "{sent:?}");
    let m = &sent[0];
    assert_eq!((m.key_id, m.claim.round, m.claim.day_root), (key.key_id, V5_DAY + 1, attest::day_root(&item)));
    let rec = record.lock().unwrap().clone();
    assert_eq!(rec.get(V5_DAY, V5_DAY), Some(&x), "X stays in round V5_DAY");
    let y = rec.get(V5_DAY, V5_DAY + 1).expect("Y in round V5_DAY + 1");
    assert_ne!(y.agree_root, x.agree_root);
}

/// One root per (day, round) holds after the correction: a key whose
/// record holds X for V5_DAY in round V5_DAY, V5_DAY set aside and not
/// applied, signs Y, the recomputed root, in round V5_DAY + 1. Restarted in
/// that round with another result Z for V5_DAY (a later computation), the
/// node offers Z and the chain signer refuses it: nothing is sent or
/// pooled, the view says why, and the record holds X in round V5_DAY and Y
/// in V5_DAY + 1, as it was. Must fail: Z signed or sent.
#[test]
fn a_key_that_signed_the_recomputed_root_in_the_next_round_signs_no_second_root_there() {
    let (mut c, mut blocks, items) = v5_blocks();
    let s = v5_sched();
    let y = c.v5_day(V5_DAY);
    let key = c.list(V5_DAY)[0];
    blocks.push(next_day_block(&mut c));
    let record = signed_x(&key);
    // A start of the node in round V5_DAY + 1 with `own` as its result for
    // V5_DAY, signing for 3 s at `at` and 10 minutes on.
    let run = |own: TdhDailyApply, at: u64| -> Rig {
        let mut all = items.clone();
        all.push(own);
        let days = Arc::new(SetAside(given(&all), V5_DAY));
        let signers = vec![Box::new(Recording(key, record.clone())) as Box<dyn KeySigner>];
        let mut r = rig_signers(&s, signers, days.clone(), days, at);
        r.core.pass();
        for b in &blocks {
            push(&r, &s, b);
        }
        r.core.pass();
        *r.follow.lock().unwrap() = Follow::Following;
        passes(&mut r, at, 3);
        passes(&mut r, at + 600_000, 3);
        r
    };
    let next = day_ms() + chain_tx::rules::DAY_MS + HOUR_MS / 2;
    let r = run(y, next);
    let sent = sent_of(&r, V5_DAY);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!((sent[0].claim.round, sent[0].claim.day_root), (V5_DAY + 1, attest::day_root(&y)));
    let before = record.lock().unwrap().clone();
    assert!(before.get(V5_DAY, V5_DAY).is_some() && before.get(V5_DAY, V5_DAY + 1).is_some());

    let z = TdhDailyApply { tdh_rule_id: [0x16; 32], ..y };
    assert_ne!(attest::day_root(&z), attest::day_root(&y));
    let r = run(z, next + HOUR_MS);
    let view = r.view.lock().unwrap().clone();
    assert_eq!((view.round, view.next), (V5_DAY + 1, V5_DAY), "{view:?}");
    assert!(sent_of(&r, V5_DAY).is_empty(), "no second root in round V5_DAY + 1");
    let d = view.days.iter().find(|d| d.day == V5_DAY).expect("V5_DAY in the view");
    assert_eq!((d.keys, d.signed_ms, d.own_root), (0, None, Some(attest::day_root(&z))), "Z offered: {d:?}");
    assert!(d.refused.as_deref().is_some_and(|w| w.contains("another attestation")), "the signer's: {d:?}");
    assert_eq!(*record.lock().unwrap(), before, "the record as it was");
}

/// A key with no root of V5_DAY in its record signs its late root once
/// its result comes, as 0.27.1 does.
#[test]
fn a_key_with_no_root_for_the_day_signs_its_late_root() {
    let s = v5_sched();
    let (c, blocks, items, item) = applied_at_once();
    let key = c.list(V5_DAY)[0];
    let record = Arc::new(Mutex::new(AttestRecord::empty(key.key_id, NID)));
    let mut days = items.clone();
    days.push(item);
    let late = Late::new(&days, V5_DAY, Arc::new(AtomicBool::new(true)));
    let start = clock(&s).slot_start(V5_SLOT) + 60_000;
    let mut r = node_with(&blocks, late, vec![Box::new(Recording(key, record.clone())) as Box<dyn KeySigner>], start);
    passes(&mut r, start, 3);
    passes(&mut r, start + 600_000, 3);
    let sent = sent_of(&r, V5_DAY);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!((sent[0].key_id, sent[0].claim.day_root), (key.key_id, attest::day_root(&item)));
    assert!(record.lock().unwrap().get(V5_DAY, V5_DAY).is_some(), "the record holds it");
}

/// Rule version 5's correction (P61 8.10) for a day not set aside, as for
/// one set aside (the tests above): a key signed root X for V5_DAY in round
/// V5_DAY, the day wasn't applied, and its own result since is Y (a day
/// remade on the chain's day before, say). In round V5_DAY + 1 it signs Y,
/// its corrected root, once; its record then holds both. Must fail: no Y
/// in round V5_DAY + 1, or Y in round V5_DAY.
#[test]
fn a_day_not_set_aside_still_signs_its_corrected_root_in_the_next_round() {
    let (mut c, mut blocks, mut items) = v5_blocks();
    let s = v5_sched();
    let y = c.v5_day(V5_DAY);
    items.push(y);
    let key = c.list(V5_DAY)[0];
    blocks.push(next_day_block(&mut c));
    let record = signed_x(&key);
    let days = given(&items);
    let at = day_ms() + chain_tx::rules::DAY_MS + HOUR_MS / 2;
    let signers = vec![Box::new(Recording(key, record.clone())) as Box<dyn KeySigner>];
    let mut r = rig_signers(&s, signers, days.clone(), days, at);
    r.core.pass();
    for b in &blocks {
        push(&r, &s, b);
    }
    r.core.pass();
    *r.follow.lock().unwrap() = Follow::Following;
    passes(&mut r, at, 3);
    passes(&mut r, at + 600_000, 3);
    let view = r.view.lock().unwrap().clone();
    assert_eq!((view.round, view.next), (V5_DAY + 1, V5_DAY), "{view:?}");
    let sent = sent_of(&r, V5_DAY);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(
        (sent[0].key_id, sent[0].claim.round, sent[0].claim.day_root),
        (key.key_id, V5_DAY + 1, attest::day_root(&y)),
        "its corrected root, in the next round"
    );
    let rec = record.lock().unwrap().clone();
    assert_eq!(rec.get(V5_DAY, V5_DAY).map(|a| a.agree_root), Some([0x14; 32]), "X stays in its round");
    assert!(rec.get(V5_DAY, V5_DAY + 1).is_some_and(|a| a.agree_root != [0x14; 32]));
}

/// P61 8.10's correction clears a day more than a third of the weight
/// signed under the old rule (the Friday fallback's mix): one node holds
/// every key of Roster(V5_DAY), V5_DAY not applied; keys of more than a
/// third of the weight hold root X for (V5_DAY, round V5_DAY) in their
/// records, an older release's, and the node's result, V5_DAY set aside
/// and computed again, is Y. In round V5_DAY the others sign Y and those
/// keys are refused (one root per round): the node's block at slot 17
/// carries Y below the bar, and V5_DAY doesn't apply. In round V5_DAY + 1
/// every key signs Y, those keys their corrected root, and the node's
/// blocks of day V5_DAY + 1 apply V5_DAY with Y. Must fail: V5_DAY applied
/// in round V5_DAY, or not in round V5_DAY + 1.
#[test]
fn a_day_more_than_a_third_signed_under_the_old_rule_clears_in_the_next_round() {
    let (mut c, blocks, mut items) = v5_blocks();
    let s = v5_sched();
    let y = c.v5_day(V5_DAY);
    items.push(y);
    let keys = c.list(V5_DAY).to_vec();
    let total: u64 = keys.iter().map(|k| k.weight).sum();
    // The first keys, by weight, past a third: the old rule's signers.
    let mut weight = 0;
    let old = keys
        .iter()
        .position(|k| {
            weight += k.weight;
            3 * weight > total
        })
        .unwrap()
        + 1;
    assert!(old < keys.len() && 3 * (total - weight) < 2 * total, "the rest hold less than two thirds");
    let records: Vec<Arc<Mutex<AttestRecord>>> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| if i < old { signed_x(k) } else { Arc::new(Mutex::new(AttestRecord::empty(k.key_id, NID))) })
        .collect();
    let signers =
        keys.iter().zip(&records).map(|(k, r)| Box::new(Recording(*k, r.clone())) as Box<dyn KeySigner>).collect();
    let days = Arc::new(SetAside(given(&items), V5_DAY));
    let start = clock(&s).slot_start(V5_SLOT) + 60_000;
    let mut r = rig_signers(&s, signers, days.clone(), days, start);
    r.core.pass();
    for b in &blocks {
        push(&r, &s, b);
    }
    r.core.pass();
    *r.follow.lock().unwrap() = Follow::Following;

    // Round V5_DAY: Y from the others alone.
    passes(&mut r, start, 3);
    let sent = sent_of(&r, V5_DAY);
    assert_eq!(sent.len(), keys.len() - old, "the old rule's signers are refused Y in round V5_DAY: {sent:?}");
    assert!(sent.iter().all(|m| m.claim.day_root == attest::day_root(&y)));
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 1, 0);
    passes(&mut r, clock(&s).slot_start(V5_SLOT + 1) + 2_000, 2);
    let system =
        system_of(&r, V5_SLOT + 1).unwrap_or_else(|| panic!("no block at slot 17: {:?}", r.notes.lock().unwrap()));
    assert!(system.iter().any(|i| matches!(i, SystemItem::Attest(_))), "Y's aggregate: {system:?}");
    assert!(!system.iter().any(|i| matches!(i, SystemItem::Apply(_))), "below the bar: {system:?}");
    assert_ne!(r.view.lock().unwrap().applied, V5_DAY);

    // Round V5_DAY + 1: every key signs Y, and the day applies.
    let first = (V5_SLOT + 1..).find(|x| clock(&s).slot_start(*x) >= day_ms() + chain_tx::rules::DAY_MS).unwrap();
    for slot in [first, first + 1] {
        passes(&mut r, clock(&s).slot_start(slot) + 1, 0);
        passes(&mut r, clock(&s).slot_start(slot) + 2_000, 3);
    }
    let view = r.view.lock().unwrap().clone();
    assert_eq!(view.applied, V5_DAY, "V5_DAY applies in round V5_DAY + 1: {view:?}");
    let applied = view.days.iter().find(|d| d.day == V5_DAY).and_then(|d| d.applied_root);
    assert_eq!(applied, Some(attest::day_root(&y)), "with Y");
    for (i, rec) in records.iter().enumerate().take(old) {
        let rec = rec.lock().unwrap();
        assert_eq!(rec.get(V5_DAY, V5_DAY).map(|a| a.agree_root), Some([0x14; 32]), "key {i}: X in round V5_DAY");
        assert!(rec.get(V5_DAY, V5_DAY + 1).is_some_and(|a| a.agree_root != [0x14; 32]), "key {i}: Y next");
    }
}
