//! A smoke of `GET /api/v1/chain/days` on two nodes of chain-block's rule
//! version 5 test chain (`testing::v5_sched`): each driver's read port is
//! wired as the node wires it (the attester's view, this computer's
//! accounts), and the route is chain-api's with the node's `DaysFn`
//! (`days::of_read`, node run.rs `routes`).
//!
//! Each node holds half of Roster(V5_DAY)'s keys. First each has signed and
//! sent, nothing on the chain. Slot 17's block carries its maker's half
//! alone: the day is pending on both, its leading root's weight short of
//! the bar, the other half's accounts not signed yet; the maker's
//! attestation is in that block, the other node's signed and waiting.
//! Once the attestations cross, a block applies the day: applied, in which
//! block, passed, everyone signed, each node's attestation in a block.
//!
//! The answers are kept in `node-ui/tools/chaindays-smoke.json`, so the
//! readers are tested on what a node answered: the pages
//! (`tools/dayline26.test.mjs`), `validator status` (`status::tdh_chain_line`)
//! and the tray (`state::with_chain_day`). This test checks the file is
//! what the route answers now; `DAYS_SMOKE_WRITE=1` writes it again.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chain_api::chain::ChainInfo;
use chain_api::days::of_read;
use chain_api::EngineChainApi;
use chain_block::codec::Block;
use chain_block::roots::proposal_digest;
use chain_block::testing::{genesis, sign, tdh_day_of, tdh_lists, v5_sched, Body, Chain as TestChain, Keyed, Owned};
use chain_block::testing::{N0, NID, V5_DAY, V5_SLOT};
use chain_block::votes::SigSum;
use chain_exec::attest;
use chain_exec::consensus::{randao, RosterEntry};
use chain_exec::daily::TdhDailyApply;
use chain_node::driver::attest::{AttestView, Attester};
use chain_node::driver::chain::Gossip;
use chain_node::driver::clock::Time;
use chain_node::driver::duties::{AttestSign, Duties, KeySigner, Shared, SignRefused, Signature, Signer};
use chain_node::driver::inbox::{AttestIn, Caps, Peer, Received, SyncAnswer};
use chain_node::driver::ports::{Cx, Follow, NetPort, SyncPort};
use chain_node::driver::proposer::{HeldPieces, Proposer, Publish};
use chain_node::driver::run::Pass;
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::{GivenDays, OwnDay};
use chain_node::engine::Engine;
use chain_node::read::ports::{ports, Reads};
use chain_node::read::{OwnAccount, OwnKey};
use chain_node::sm::forkchoice::{ChainVote, SlotClock};
use chain_node::store::index::Index;
use chain_node::store::mem::MemStore;
use chain_tx::consensus::CommitteeAggregate;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use node_api::chain::{AttestState, ChainApi, ChainDays, ChainState, ChainTdhDay, Currency, DayStep, OwnState};
use serde_json::{json, Value};

type Eng = Engine<MemStore, Peer>;

/// The stand-in's group law (`testing::sign`).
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

#[derive(Clone, Default)]
struct Net {
    attests: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl NetPort for Net {
    fn verdict(&mut self, _: u64, _: Gossip) {}
    fn penalize(&mut self, _: &Peer, _: &str) {}
    fn refetch(&mut self, _: (B32, B32), _: Vec<B32>) {}
    fn publish_pool(&mut self, _: Vec<Vec<u8>>) {}
    fn publish_attest(&mut self, bytes: Vec<u8>) {
        self.attests.lock().unwrap().push(bytes);
    }
}

/// A clock the test sets, trusted.
#[derive(Debug, Default)]
struct SetTime(AtomicU64, AtomicBool);

impl Time for SetTime {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn may_sign(&self) -> bool {
        self.1.load(Ordering::SeqCst)
    }
}

/// The test chain to rule version 5, with the items of days N0 to N0 + 3
/// it applied (chain-node's tests/driver_attest.rs).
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
    (c, blocks, items)
}

fn clock(s: &Schedule) -> ScheduleClock {
    ScheduleClock::new(Arc::new(s.clone())).expect("the test chain's schedule checks")
}

struct Rig {
    core: Core<Eng>,
    time: Arc<SetTime>,
    follow: Arc<Mutex<Follow>>,
    sent: Sent,
    net: Net,
    reads: Reads,
}

/// A node as the node binary wires it for the days: the proposer and the
/// attester signing with `keys`, and the read port with the attester's
/// view and this computer's accounts.
fn rig(s: &Schedule, keys: &[RosterEntry], days: Arc<GivenDays>, now_ms: u64) -> Rig {
    let engine = Engine::from_anchor(MemStore::new(), &genesis(s), s.clone(), Arc::new(Keyed), days.clone()).unwrap();
    let sent = Sent::default();
    let net = Net::default();
    let view = Arc::new(Mutex::new(AttestView::default()));
    let proposer = Proposer::new(
        Arc::new(s.clone()),
        days,
        Arc::new(KeyedSum),
        Arc::new(NoPieces),
        Box::new(sent.clone()),
        Arc::new(Mutex::new(Vec::new())),
    );
    let signers = keys.iter().map(|k| Box::new(TestKey(*k)) as Box<dyn KeySigner>).collect::<Vec<_>>();
    let mut duties = Duties::new(Shared { signer: Signer::new(signers), ..Shared::default() });
    duties.proposer = Some(Box::new(proposer));
    duties.attester = Some(Box::new(Attester::new(Arc::new(s.clone()), view.clone())));
    let own: Vec<OwnAccount> = keys
        .iter()
        .map(|k| OwnAccount { account: k.account, address: None, keys: vec![OwnKey { key_id: k.key_id, name: None }] })
        .collect();
    let (_ix, rd, reads) = ports(Index::in_memory(), Arc::new(s.clone()), own);
    let follow = Arc::new(Mutex::new(Follow::CatchingUp));
    let ports = Ports {
        duties: Some(Box::new(duties)),
        sync: Some(Box::new(Follows(follow.clone()))),
        net: Some(Box::new(net.clone())),
        read: Some(Box::new(rd.with_attest(view))),
        ..Ports::default()
    };
    let time = Arc::new(SetTime(AtomicU64::new(now_ms), AtomicBool::new(true)));
    let core = Core::new(engine, genesis(s).root, Open::default(), clock(s), time.clone(), ports, Caps::default());
    core.inboxes().floor_loaded();
    Rig { core, time, follow, sent, net, reads }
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

fn passes(r: &mut Rig, ms: u64, secs: u64) {
    for i in 0..=secs * 10 {
        r.time.0.store(ms + i * 100, Ordering::SeqCst);
        r.core.pass();
    }
}

/// The node's routes as node run.rs makes them: chain-api over its reads,
/// with the read's days (`of_read`), the chain live.
fn route(r: &Rig) -> EngineChainApi {
    let reads = r.reads.clone();
    let info = || ChainInfo {
        state: ChainState::Live,
        reason: None,
        off_detail: None,
        proposes: true,
        proposes_why: None,
        network_id: Some(NID),
        registry_domain: [0x77; 32],
        start_day: Some(N0),
        start_ms: None,
        currency: Currency { symbol: "$fake6529".into(), asset_id: "0x00".into(), decimals: 18, test: true },
        switch: None,
        catch_up: None,
        schedule: None,
        sync: None,
        own_turns: Vec::new(),
        own_turns_day: None,
        refetch: None,
        tdh_days: None,
    };
    EngineChainApi::new(Arc::new(move || reads.latest()), Arc::new(info)).with_days(Arc::new(of_read))
}

/// The kept answers name accounts by made-up addresses, 0x1111… for the
/// first account met, 0x2222… for the next, and so on: the test chain's
/// wallets (`testing::validator`, made from seeds) are replaced before the
/// answers are written or compared. No reader depends on the addresses.
fn made_up(v: &mut Value, seen: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                match x {
                    Value::String(s) if k == "account" && s.len() == 42 && s.starts_with("0x") => {
                        let i = seen.iter().position(|a| a == s).unwrap_or_else(|| {
                            seen.push(s.clone());
                            seen.len() - 1
                        });
                        let digit = char::from_digit(u32::try_from(i + 1).unwrap(), 16).expect("at most 15 accounts");
                        *s = format!("0x{}", digit.to_string().repeat(40));
                    }
                    _ => made_up(x, seen),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| made_up(x, seen)),
        _ => {}
    }
}

/// `GET /api/v1/chain/days` on a node.
fn get(r: &Rig) -> ChainDays {
    route(r).chain_days().expect("the route answers")
}

fn day(v: &ChainDays, d: u32) -> ChainTdhDay {
    v.day(d).cloned().unwrap_or_else(|| panic!("day {d} listed: {v:?}"))
}

/// Each node's blocks at `slot` to the other; the height of the one made.
fn exchange(a: &mut Rig, b: &mut Rig, s: &Schedule, slot: u64) -> Option<u64> {
    let t = clock(s).slot_start(slot) + 1;
    passes(a, t, 0);
    passes(b, t, 0);
    let mut height = None;
    for (from, to) in [(&*a, &*b), (&*b, &*a)] {
        let sent: Vec<Vec<u8>> = from.sent.0.lock().unwrap().clone();
        for bytes in sent {
            let blk = Block::decode(&bytes).unwrap();
            if blk.header.slot == slot {
                height = Some(blk.header.height);
                let got = Received { bytes, received_ms: t, ticket: None };
                to.core.inboxes().blocks.push(Peer::Net("other".into()), got);
            }
        }
    }
    passes(a, t + 1_000, 2);
    passes(b, t + 1_000, 2);
    height
}

#[test]
fn two_nodes_fill_the_days_route_their_readers_draw_from() {
    let (mut c, blocks, mut items) = v5_blocks();
    let s = v5_sched();
    let item = c.v5_day(V5_DAY);
    items.push(item);
    let root = node_api::hex::h32(&attest::day_root(&item));
    let list = c.list(V5_DAY).to_vec();
    let half = list.len() / 2;
    let whole: u128 = list.iter().filter(|e| e.active).map(|e| u128::from(e.weight)).sum();
    let at = clock(&s).slot_start(V5_SLOT) + 60_000;
    let mut a = rig(&s, &list[..half], given(&items), at);
    let mut b = rig(&s, &list[half..], given(&items), at);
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

    // Signed and sent, nothing on the chain yet.
    let signed = get(&a);
    assert!(signed.active && !signed.catching_up, "{signed:?}");
    assert!(signed.agree_from_day.is_some());
    assert_eq!(signed.next_day, Some(V5_DAY));
    let d = day(&signed, V5_DAY);
    assert_eq!((d.own.state, d.own.root.as_deref()), (OwnState::Computed, Some(root.as_str())));
    assert_eq!((d.attest.state, d.attest.keys, d.attest.block), (AttestState::Signed, half as u32, None));
    assert!(d.tally.is_none() && d.applied.is_none());
    assert_eq!(d.withholding_weight.0, whole, "every active key still to sign");
    assert_eq!(d.step(), DayStep::Computed);
    // The days before rule version 5 applied by equality, not by
    // attestation: the node finds their blocks, the route lists none.
    let listed: Vec<u32> = signed.days.iter().map(|x| x.day).collect();
    assert_eq!(listed, vec![V5_DAY]);
    assert_eq!(signed.agree_from_day, Some(V5_DAY));

    // Slot 17: its maker's half alone, short of the bar.
    let h17 = exchange(&mut a, &mut b, &s, V5_SLOT + 1).expect("a block at slot 17");
    let (ha, hb) = (get(&a), get(&b));
    for v in [&ha, &hb] {
        let d = day(v, V5_DAY);
        let t = d.tally.as_ref().expect("a tally");
        assert_eq!(t.root, root);
        assert!(!t.passed && t.weight.0 < t.needed.0 && t.weight.0 > 0, "{t:?}");
        assert_eq!(d.withholding_weight.0 + t.weight.0, whole);
        assert!(!d.withholding.is_empty() && d.applied.is_none());
        assert_eq!(d.step(), DayStep::Passing);
    }
    let (da, db) = (day(&ha, V5_DAY), day(&hb, V5_DAY));
    let (maker, other) = if da.attest.state == AttestState::Included { (&ha, &hb) } else { (&hb, &ha) };
    let (dm, dother) = (day(maker, V5_DAY), day(other, V5_DAY));
    assert_eq!((dm.attest.state, dm.attest.block), (AttestState::Included, Some(h17)), "{da:?} {db:?}");
    assert_eq!((dother.attest.state, dother.attest.block), (AttestState::Signed, None));

    // The attestations cross; the next block applies the day.
    let carry = |from: &Rig, to: &Rig| {
        for m in from.net.attests.lock().unwrap().drain(..) {
            to.core.inboxes().attests.push(Peer::Net("other".into()), AttestIn { bytes: m, ticket: None });
        }
    };
    carry(&a, &b);
    carry(&b, &a);
    let t = clock(&s).slot_start(V5_SLOT + 1) + 4_000;
    passes(&mut a, t, 2);
    passes(&mut b, t, 2);
    let mut applied_at = None;
    for slot in [V5_SLOT + 2, V5_SLOT + 3] {
        let h = exchange(&mut a, &mut b, &s, slot);
        if applied_at.is_none() && day(&get(&a), V5_DAY).applied.is_some() {
            applied_at = h;
        }
    }
    let (aa, ab) = (get(&a), get(&b));
    for v in [&aa, &ab] {
        assert_eq!(v.next_day, Some(V5_DAY + 1), "{v:?}");
        let d = day(v, V5_DAY);
        let ap = d.applied.expect("applied");
        assert_eq!(Some(ap.height), applied_at, "the block that applied it");
        assert_eq!(ap.time, clock(&s).slot_start(ap.slot));
        let t = d.tally.as_ref().expect("its tally");
        assert!(t.passed && t.weight.0 >= t.needed.0 && t.root == root, "{t:?}");
        assert_eq!((d.withholding_weight.0, d.withholding.len()), (0, 0), "everyone signed");
        assert_eq!(d.attest.state, AttestState::Included);
        assert!(d.attest.block.is_some_and(|h| h <= ap.height));
        assert_eq!(d.own_agrees(), Some(true));
        assert!(matches!(d.step(), DayStep::Applied | DayStep::Final));
        assert_eq!(v.days[0].day, V5_DAY, "the newest first");
    }

    // What the route answered, for the readers' tests.
    let rt = |v: &ChainDays| serde_json::to_value(v).unwrap();
    let mut all = json!({
        "day": V5_DAY,
        "signed": rt(&signed),
        "half": { "maker": rt(maker), "other": rt(other) },
        "applied": rt(&aa),
    });
    made_up(&mut all, &mut Vec::new());
    let text = serde_json::to_string_pretty(&all).unwrap() + "\n";
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../node-ui/tools/chaindays-smoke.json");
    if std::env::var_os("DAYS_SMOKE_WRITE").is_some() {
        std::fs::write(&file, &text).expect("writes chaindays-smoke.json");
        return;
    }
    let kept: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap_or_default()).unwrap_or(Value::Null);
    assert!(kept == all, "node-ui/tools/chaindays-smoke.json isn't what the route answers now; DAYS_SMOKE_WRITE=1");
}
