//! The joiner on the engine (driver::joiner): this node's own daily grant
//! joins the chain under rule version 2's join rules, through the duties'
//! step, the real pool's judging at the engine's head and its publishing,
//! until a block of the head's chain applies it. With chain-block's test
//! chain, the real import and the in-memory store.

mod driver_common;

use std::sync::{Arc, Mutex};

use chain_block::codec::{Section, SEC_AUTH};
use chain_block::testing::{
    genesis, grant, sched, tdh_day_with, tdh_lists_of, validator, validator_wallets, verdict, Body, Chain as TestChain,
    Keyed, Owned, N0, T0,
};
use chain_node::driver::chain::Gossip;
use chain_node::driver::duties::{Duties, Shared};
use chain_node::driver::inbox::{Caps, Peer, Received, SyncAnswer};
use chain_node::driver::joiner::{Joiner, Note, What};
use chain_node::driver::ports::{Cx, Follow, NetPort, Ports, SyncPort};
use chain_node::driver::run::Pass;
use chain_node::driver::{Core, Open, ScheduleClock};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::shell::items::{wrap, Kind};
use chain_node::shell::port::ShellPort;
use chain_node::shell::run::Shell;
use chain_node::sm::bundles::hold::Pair;
use chain_node::sm::forkchoice::SlotClock;
use chain_node::sm::mempool::{Cfg, Rules as MRules};
use chain_tx::consensus::{encode_grant_item, Authorization, GrantAuthorization};
use chain_tx::hash::B32;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::Schedule;
use driver_common::{Logged, SetTime};

type Eng = Engine<Logged, Peer>;

/// The same TDH day for every day asked.
struct OneDay(Arc<OwnDay>);

impl Daily for OneDay {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        Some(self.0.clone())
    }
}

/// The test chain's schedule with rule version 2's entry from slot 4, day
/// N0 + 1, on $fake6529: the join rules run from there.
fn join_rules() -> Schedule {
    use chain_tx::rules::JOIN_RULE_VERSION;
    sched(vec![chain_tx::schedule::Entry::new(JOIN_RULE_VERSION, vec![], 4, T0 + DAY_MS)])
}

/// What the network side saw: each list the shell published, as its
/// items.
#[derive(Clone, Default)]
struct Net(Arc<Mutex<Vec<Vec<Vec<u8>>>>>);

impl NetPort for Net {
    fn verdict(&mut self, _: u64, _: Gossip) {}
    fn penalize(&mut self, _: &Peer, _: &str) {}
    fn refetch(&mut self, _: Pair, _: Vec<B32>) {}
    fn publish_pool(&mut self, items: Vec<Vec<u8>>) {
        self.0.lock().unwrap().push(items);
    }
}

impl Net {
    fn items(&self) -> Vec<Vec<u8>> {
        self.0.lock().unwrap().iter().flatten().cloned().collect()
    }
}

/// Sync as a stub that says the node follows, or doesn't.
struct Follows(Arc<Mutex<Follow>>);

impl SyncPort<Eng> for Follows {
    fn want(&mut self, _: B32, _: Option<Peer>) {}
    fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}
    fn answers(&mut self, cx: &mut Cx<'_, Eng>, _: Vec<(Peer, SyncAnswer)>) {
        cx.set_following(self.0.lock().unwrap().clone());
    }
}

/// A wallet the genesis left out, with TDH on the chain's TDH day, and its
/// daily grant naming one key of this computer's.
fn joiner_wallet() -> chain_tx::testing::Wallet {
    validator(6)
}

fn its_grant() -> Authorization {
    grant(&joiner_wallet(), 1, &[[0x30; 48]])
}

/// The grant as a block's AUTH section carries it (kind 2).
fn grant_item() -> Vec<u8> {
    encode_grant_item(&GrantAuthorization::of(&its_grant()).unwrap()).unwrap()
}

/// `c`'s block at `slot` whose AUTH section holds `items` alone, its
/// proposer's run's fields in its header, signed.
fn with_auth_items(c: &TestChain, slot: u64, items: Vec<Vec<u8>>) -> Owned {
    let d = c.draft(slot, Body::default()).with(|b| b.block.body.sections.push(Section { id: SEC_AUTH, items }));
    let a = verdict(c.run_draft(&d));
    d.with(|b| {
        let h = b.header();
        h.state_commitment = a.commitment.hash();
        h.results_root = a.results_root;
        h.resources = a.field13.clone();
    })
}

fn push_block(c: &Core<Eng>, clock: &ScheduleClock, b: &Owned) {
    let r = Received { bytes: b.block.encode(), received_ms: clock.slot_start(b.block.header.slot), ticket: None };
    c.inboxes().blocks.push(Peer::Net("peer".into()), r);
}

/// The run: the test chain past rule version 2's first slot with a TDH day
/// that gives the six genesis wallets and the joiner's TDH, and the core
/// over the engine with the shell, the network stub and the joiner.
struct Run {
    tc: TestChain,
    core: Core<Eng>,
    clock: ScheduleClock,
    time: Arc<SetTime>,
    net: Net,
    notes: Arc<Mutex<Vec<Note>>>,
    follow: Arc<Mutex<Follow>>,
}

fn run(name: &str) -> Run {
    let s = join_rules();
    let mut tc = TestChain::anchored(s.clone(), genesis(&s));
    let mut wallets = validator_wallets();
    wallets.push(joiner_wallet().address());
    let lists = tdh_lists_of(&wallets, 100);
    let item = tdh_day_with(&mut tc, N0, lists.clone());
    let b1 = tc.build(1, Body { system: vec![item.system_item()], ..Body::default() });
    tc.apply(&b1);
    let b5 = tc.build(5, Body::default());
    tc.apply(&b5);
    let days = Arc::new(OneDay(Arc::new(OwnDay { item, lists })));
    let engine: Eng = Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), days).unwrap();
    let clock = ScheduleClock::new(Arc::new(s.clone())).unwrap();
    let dir = std::env::temp_dir().join(format!("joiner-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let rules = MRules { nonce_window: 16, hold_ms: 2_000, hold_random_wait_ms: 0 };
    let shell = Shell::open(&dir.join("mempool").join("own.log"), Cfg::new([3; 32]), rules, 1, 1).unwrap().0;
    let notes = Arc::new(Mutex::new(Vec::new()));
    let kept = notes.clone();
    let picks: chain_node::driver::joiner::Picks = Arc::new(|| vec![its_grant()]);
    let mut duties = Duties::new(Shared::default());
    duties.joiner = Some(Box::new(Joiner::new(picks, Box::new(move |n: &Note| kept.lock().unwrap().push(n.clone())))));
    let net = Net::default();
    // Catching up while the blocks come; following from the run's first
    // slot.
    let follow = Arc::new(Mutex::new(Follow::CatchingUp));
    let ports = Ports {
        duties: Some(Box::new(duties)),
        txs: Some(Box::new(ShellPort::new(shell))),
        net: Some(Box::new(net.clone())),
        sync: Some(Box::new(Follows(follow.clone()))),
        ..Ports::default()
    };
    let anchor = genesis(&s).root;
    let time = SetTime::at(clock.slot_start(6) + 1, true);
    let mut core = Core::new(engine, anchor, Open::default(), clock.clone(), time.clone(), ports, Caps::default());
    core.inboxes().floor_loaded();
    core.pass();
    for b in [&b1, &b5] {
        push_block(&core, &clock, b);
        core.pass();
    }
    core.pass();
    *follow.lock().unwrap() = Follow::Following;
    Run { tc, core, clock, time, net, notes, follow }
}

impl Run {
    fn notes(&self) -> Vec<Note> {
        std::mem::take(&mut *self.notes.lock().unwrap())
    }

    /// Passes at `slot`'s start.
    fn at(&mut self, slot: u64) {
        self.time.set(self.clock.slot_start(slot) + 1);
        for _ in 0..3 {
            self.core.pass();
        }
    }
}

#[test]
fn an_own_daily_grant_joins_the_chain_with_nothing_to_sign() {
    // B (the join senders): from rule version 2's first slot, the grant
    // this computer's key signs under on the daily roster, of a wallet the
    // genesis left out, goes into the pool, which judges it at the next
    // slot as a block's first AUTH item and publishes it. A block of the
    // head's chain applies it; the joiner says so once and sends nothing
    // more.
    let mut r = run("joins");
    r.at(6);
    let what = What::Grant { wallet: joiner_wallet().address(), auth_version: 1 };
    assert_eq!(r.notes(), vec![Note::Sent(what)]);
    // The shell publishes what its pool took at its next slot's tick, as
    // the node's own list; a slot later it waits, held: nothing said,
    // nothing published again.
    r.at(7);
    let wrapped = wrap(Kind::Auth, &grant_item());
    assert_eq!(r.net.items(), vec![wrapped], "published once, as the node's own list");
    assert!(r.notes().is_empty());
    r.at(8);
    assert_eq!(r.net.items().len(), 1);
    // A block at slot 9 applies it.
    let b9 = with_auth_items(&r.tc, 9, vec![grant_item()]);
    r.tc.apply(&b9);
    push_block(&r.core, &r.clock, &b9);
    r.at(9);
    assert_eq!(r.notes(), vec![Note::Applied(what)]);
    r.at(10);
    assert!(r.notes().is_empty());
    assert_eq!(r.net.items().len(), 1, "nothing published after");
}

#[test]
fn the_joiner_sends_nothing_while_the_node_catches_up_or_before_the_join_rules() {
    // Before rule version 2's first slot the join rules don't run, and
    // while the node catches up its head may be behind the chain: nothing
    // is offered or published either way.
    let mut r = run("waits");
    *r.follow.lock().unwrap() = Follow::CatchingUp;
    r.at(6);
    assert!(r.notes().is_empty());
    assert!(r.net.items().is_empty());
    *r.follow.lock().unwrap() = Follow::Following;
    r.at(7);
    assert_eq!(r.notes().len(), 1, "following again, it sends");
    // Under rule version 1 alone (no entry 1) the same grant is never sent.
    let s = sched(vec![]);
    let mut tc = TestChain::anchored(s.clone(), genesis(&s));
    let lists = tdh_lists_of(&[joiner_wallet().address()], 100);
    let item = tdh_day_with(&mut tc, N0, lists.clone());
    let b1 = tc.build(1, Body { system: vec![item.system_item()], ..Body::default() });
    let days = Arc::new(OneDay(Arc::new(OwnDay { item, lists })));
    let engine: Eng = Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), days).unwrap();
    let clock = ScheduleClock::new(Arc::new(s.clone())).unwrap();
    let notes = Arc::new(Mutex::new(Vec::new()));
    let kept = notes.clone();
    let mut duties = Duties::new(Shared::default());
    let picks: chain_node::driver::joiner::Picks = Arc::new(|| vec![its_grant()]);
    duties.joiner = Some(Box::new(Joiner::new(picks, Box::new(move |n: &Note| kept.lock().unwrap().push(n.clone())))));
    let net = Net::default();
    let dir = std::env::temp_dir().join(format!("joiner-v1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let rules = MRules { nonce_window: 16, hold_ms: 2_000, hold_random_wait_ms: 0 };
    let shell = Shell::open(&dir.join("mempool").join("own.log"), Cfg::new([3; 32]), rules, 1, 1).unwrap().0;
    let ports = Ports {
        duties: Some(Box::new(duties)),
        txs: Some(Box::new(ShellPort::new(shell))),
        net: Some(Box::new(net.clone())),
        sync: Some(Box::new(Follows(Arc::new(Mutex::new(Follow::Following))))),
        ..Ports::default()
    };
    let time = SetTime::at(clock.slot_start(6) + 1, true);
    let mut core = Core::new(engine, genesis(&s).root, Open::default(), clock.clone(), time, ports, Caps::default());
    core.inboxes().floor_loaded();
    push_block(&core, &clock, &b1);
    for _ in 0..4 {
        core.pass();
    }
    assert!(notes.lock().unwrap().is_empty());
    assert!(net.items().is_empty());
}

/// Validator 0's first key, as this computer's chain signer holds it: it
/// signs a rejoin as the test chain's BLS stand-in verifies it, and
/// nothing else.
struct RejoinKey;

const KEY0: [u8; 48] = [0x10; 48];

impl chain_node::driver::duties::KeySigner for RejoinKey {
    fn key_id(&self) -> B32 {
        chain_tx::consensus::validator_key_id(&KEY0)
    }
    fn sign_randao(&self, _: u64) -> Result<[u8; 96], chain_node::driver::duties::SignRefused> {
        Err(chain_node::driver::duties::SignRefused("not in this test".into()))
    }
    fn sign_proposal(&self, _: u64, _: &B32) -> Result<[u8; 96], chain_node::driver::duties::SignRefused> {
        Err(chain_node::driver::duties::SignRefused("not in this test".into()))
    }
    fn sign_vote(
        &self,
        _: &chain_node::sm::forkchoice::ChainVote,
    ) -> Result<[u8; 96], chain_node::driver::duties::SignRefused> {
        Err(chain_node::driver::duties::SignRefused("not in this test".into()))
    }
    fn sign_rejoin(&self, account: &B32, day: u32) -> Result<[u8; 96], chain_node::driver::duties::SignRefused> {
        Ok(chain_block::testing::sign(
            &chain_tx::consensus::rejoin_digest(&chain_block::testing::NID, account, day),
            &[(&KEY0, 1)],
        ))
    }
}

#[test]
fn an_own_lapsed_account_rejoins_by_its_own_key_through_the_pool_and_a_block() {
    // B (the join senders), kind 3 end to end: the test chain on a
    // 30-hour lease (lapse_world's), rule version 2 from slot 4. Every
    // genesis account votes for slot 2, in block 3, and no more; block
    // 10's fix (N0 + 2's) sweeps them all off the list, and the roster in
    // force stays. At slot 11, day N0 + 2, the joiner finds validator 0's
    // account off the list with a vote since its genesis authorization,
    // and its first key, this computer's, signs the day's rejoin: the
    // pool judges it at slot 11 as a block's first AUTH item, holds it and
    // publishes it. A block at slot 11 carrying it puts the account back
    // on the list; the joiner says so once.
    use chain_block::testing::rules;
    use chain_exec::consensus::committees;
    use chain_tx::consensus::{encode_rejoin_item, rejoin_digest, Rejoin};
    use chain_tx::rules::JOIN_RULE_VERSION;
    use chain_tx::schedule::Entry;
    let mut r0 = rules();
    r0.lease_ms = 30 * 3_600_000;
    let s = Schedule::new(
        vec![Entry::new(1, r0.params(), 0, T0), Entry::new(JOIN_RULE_VERSION, vec![], 4, T0 + DAY_MS)],
        chain_block::testing::NID,
    );
    assert!(s.check().is_empty(), "{:?}", s.check());
    let mut tc = TestChain::anchored(s.clone(), genesis(&s));
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let item = tdh_day_with(&mut tc, N0, lists.clone());
    let mut blocks = vec![tc.build(1, Body { system: vec![item.system_item()], ..Body::default() })];
    tc.apply(&blocks[0]);
    let b2 = tc.build(2, Body::default());
    tc.apply(&b2);
    blocks.push(b2);
    // Every committee of slot 2 votes for block 2, in block 3, the same
    // epoch, against its justified checkpoint: one item for the vote,
    // covering them all, each member counted once.
    let members = {
        let committed = tc.committed();
        let cx = tc.cx(tc.slot + 1, &committed);
        committees::of_slot(&tc.state, &cx, 2).unwrap().members
    };
    let mut vote = tc.vote(2, 0, blocks[1].root());
    let fin =
        chain_exec::typed::get::<chain_exec::consensus::ffg::Finality, _>(&tc.state, &chain_state::keys::finality())
            .unwrap();
    vote.vote.source = fin.curr_justified;
    let list = tc.list(N0);
    let counted: Vec<(&[u8; 48], u16)> = members.iter().flatten().map(|&i| (&list[i as usize].pubkey, 1u16)).collect();
    vote.committees = (0..members.len()).fold(0u16, |m, c| m | 1 << c);
    vote.counts = vec![1; counted.len()];
    vote.signature = chain_block::testing::sign(&vote.vote.digest(&chain_block::testing::NID), &counted);
    let b3 = tc.build(3, Body { votes: vec![vote], ..Body::default() });
    tc.apply(&b3);
    blocks.push(b3);
    for slot in 4..=10 {
        let b = tc.build(slot, Body::default());
        tc.apply(&b);
        blocks.push(b);
    }
    let account = chain_tx::hash::address_word(&validator(0).address());
    let va = chain_exec::typed::get::<chain_exec::typed::ValidatorAuth, _>(
        &tc.state,
        &chain_state::keys::validator_auth(&account),
    )
    .unwrap();
    assert!(va.candidate_at == 0 && va.last_vote_ms > va.authorized_ms, "swept, with a vote since: {va:?}");
    // The engine on the same chain, this computer's signer holding key 0.
    let days = Arc::new(OneDay(Arc::new(OwnDay { item, lists })));
    let engine: Eng = Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), days).unwrap();
    let clock = ScheduleClock::new(Arc::new(s.clone())).unwrap();
    let dir = std::env::temp_dir().join(format!("joiner-rejoin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let rules = MRules { nonce_window: 16, hold_ms: 2_000, hold_random_wait_ms: 0 };
    let shell = Shell::open(&dir.join("mempool").join("own.log"), Cfg::new([3; 32]), rules, 1, 1).unwrap().0;
    let notes = Arc::new(Mutex::new(Vec::new()));
    let kept = notes.clone();
    let signer = chain_node::driver::duties::Signer::new(vec![
        Box::new(RejoinKey) as Box<dyn chain_node::driver::duties::KeySigner>
    ]);
    let mut duties = Duties::new(Shared { signer, ..Shared::default() });
    let picks: chain_node::driver::joiner::Picks = Arc::new(Vec::new);
    duties.joiner = Some(Box::new(Joiner::new(picks, Box::new(move |n: &Note| kept.lock().unwrap().push(n.clone())))));
    let net = Net::default();
    let follow = Arc::new(Mutex::new(Follow::CatchingUp));
    let ports = Ports {
        duties: Some(Box::new(duties)),
        txs: Some(Box::new(ShellPort::new(shell))),
        net: Some(Box::new(net.clone())),
        sync: Some(Box::new(Follows(follow.clone()))),
        ..Ports::default()
    };
    let time = SetTime::at(clock.slot_start(11) + 1, true);
    let mut core = Core::new(engine, genesis(&s).root, Open::default(), clock.clone(), time, ports, Caps::default());
    core.inboxes().floor_loaded();
    for b in &blocks {
        push_block(&core, &clock, b);
        core.pass();
    }
    core.pass();
    assert!(notes.lock().unwrap().is_empty(), "nothing while catching up");
    // Sync says so in a pass's fourth step: the duties of the next see it.
    *follow.lock().unwrap() = Follow::Following;
    core.pass();
    core.pass();
    let day = N0 + 2;
    let key_id = chain_tx::consensus::validator_key_id(&KEY0);
    let what = What::Rejoin { account, key_id, day };
    assert_eq!(std::mem::take(&mut *notes.lock().unwrap()), vec![Note::Sent(what)]);
    let signature =
        chain_block::testing::sign(&rejoin_digest(&chain_block::testing::NID, &account, day), &[(&KEY0, 1)]);
    let rejoin = encode_rejoin_item(&Rejoin { account, key_id, day, signature });
    // The port publishes at a tick, a head move or a peer's list: here a
    // list (one 6.5 refuses, with no ticket) makes it publish in this slot,
    // since slot 12 begins another day. The shell reads an own list's items
    // when it publishes, and leaves out one no longer held: had the block
    // below come first, its head move would have taken the item out of the
    // pool, and nothing would need to go out (rc.20).
    let bad = chain_node::driver::inbox::TxList { chosen: true, ticket: None, bytes: vec![1] };
    core.inboxes().txs.push(Peer::Net("peer".into()), bad);
    core.pass();
    // A block at slot 11 carries it: the account is back on the list.
    let b11 = with_auth_items(&tc, 11, vec![rejoin.clone()]);
    tc.apply(&b11);
    push_block(&core, &clock, &b11);
    for _ in 0..3 {
        core.pass();
    }
    assert_eq!(std::mem::take(&mut *notes.lock().unwrap()), vec![Note::Applied(what)]);
    assert_eq!(net.items(), vec![wrap(Kind::Auth, &rejoin)], "published once, as the node's own list");
    let back = chain_exec::typed::get::<chain_exec::typed::ValidatorAuth, _>(
        &tc.state,
        &chain_state::keys::validator_auth(&account),
    )
    .unwrap();
    assert_ne!(back.candidate_at, 0, "back on the list");
}
