//! The mempool shell on the engine (shell::port): the pool judged at the
//! engine's head through chain-block's frame, and the port through the
//! driver, with chain-block's test chain, the real import and the
//! in-memory store.

mod driver_common;

use std::sync::{Arc, Mutex};

use chain_block::codec::SEC_AUTH;
use chain_block::testing::{
    authorization, genesis, sched, validator, Body, Chain as TestChain, Keyed, Owned, N0, NID, T0,
};
use chain_node::driver::chain::Gossip;
use chain_node::driver::inbox::{Caps, Peer, Received, TxList};
use chain_node::driver::ports::{NetPort, Now, Pool, Ports};
use chain_node::driver::run::Pass;
use chain_node::driver::{Core, Open, ScheduleClock};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::shell::items::{self, wrap, Kind};
use chain_node::shell::own_log::OwnLog;
use chain_node::shell::port::ShellPort;
use chain_node::shell::run::Shell;
use chain_node::shell::{Cap, OwnState, Room};
use chain_node::sm::bundles::hold::Pair;
use chain_node::sm::forkchoice::SlotClock;
use chain_node::sm::mempool::{Budget, Cfg, Dropped, Rules as MRules};
use chain_tx::codes::{Reject, AUTH_KIND, AUTH_VERSION};
use chain_tx::consensus::encode_auth_item;
use chain_tx::hash::{keccak256, B32};
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::Schedule;
use driver_common::{Logged, SetTime};

struct NoDays;

impl Daily for NoDays {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        None
    }
}

type Eng = Engine<Logged, Peer>;

fn schedule() -> Schedule {
    sched(vec![])
}

fn clock() -> ScheduleClock {
    ScheduleClock::new(Arc::new(schedule())).expect("the test chain's schedule checks")
}

fn engine() -> Eng {
    let s = schedule();
    Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap()
}

fn own_log(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("h15-port-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d.join("mempool").join("own.log")
}

fn port_on(own_log: &std::path::Path) -> ShellPort {
    let rules = MRules { nonce_window: 16, hold_ms: 2_000, hold_random_wait_ms: 0 };
    ShellPort::new(Shell::open(own_log, Cfg::new([3; 32]), rules, 1, 1).unwrap().0)
}

fn port(name: &str) -> ShellPort {
    port_on(&own_log(name))
}

fn now(slot: u64) -> Now {
    Now { ms: clock().slot_start(slot) + 1, may_sign: true, slot }
}

/// An authorization of validator `i` at `version` that names no key, as
/// its AuthPoolItem: valid on the anchor's day for version 2 and up.
fn auth_item(i: u8, version: u64) -> Vec<u8> {
    wrap(Kind::Auth, &encode_auth_item(&authorization(&validator(i), version, &[])).unwrap())
}

fn room() -> Room {
    Room {
        auth: Cap { items: 8, bytes: 6_144 },
        faults: Cap { items: 4, bytes: 4_096 },
        consensus_bytes: 1 << 20,
        txs: Budget { items: 1_024, bytes: 1 << 20, ru: u64::MAX },
    }
}

#[test]
fn the_pool_judges_at_the_engines_head_through_the_frame() {
    // 8.1 at the next slot on the engine's anchor: an authorization above
    // the account's version is taken; one at it is refused with check 7's
    // code, as a block at that slot refuses it.
    let e = engine();
    let mut p = port("judge");
    let ok = p.add_own(&e, now(1), auth_item(0, 2)).unwrap();
    assert_eq!(ok.tx_id, chain_tx::hash::keccak256(&auth_item(0, 2)));
    let bad = p.add_own(&e, now(1), auth_item(1, 1)).unwrap_err();
    assert_eq!(bad.reject, Reject::field(AUTH_VERSION, 3, 0));
    assert_eq!(p.shell().pools().len(), 1);
    // The pick carries the item as its section does, its wrapper off.
    let picked = p.pick(&e, now(1), 1, &room());
    assert_eq!(picked.auth, vec![auth_item(0, 2)[4..].to_vec()]);
    assert!(picked.faults.is_empty() && picked.txs.is_empty());
}

/// The test chain's schedule with rule version 2's entry from slot 4, day
/// N0 + 1, on $fake6529: the join rules run from there.
fn join_rules() -> Schedule {
    use chain_tx::rules::JOIN_RULE_VERSION;
    sched(vec![chain_tx::schedule::Entry::new(JOIN_RULE_VERSION, vec![], 4, T0 + DAY_MS)])
}

/// Validator 0's daily grant join (AUTH kind 2) at authVersion 2 of its own
/// two keys, in the test chain's registry domain, and its rejoin (kind 3)
/// on `day` by its first key.
fn join_items(day: u32) -> [Vec<u8>; 2] {
    use chain_block::testing::{grant, sign};
    use chain_tx::consensus::{
        encode_grant_item, encode_rejoin_item, rejoin_digest, validator_key_id, GrantAuthorization, Rejoin,
    };
    let w = validator(0);
    let (k0, k1) = ([0x10; 48], [0x11; 48]);
    let g = GrantAuthorization::of(&grant(&w, 2, &[k0, k1])).unwrap();
    let account = chain_tx::hash::address_word(&w.address());
    let signature = sign(&rejoin_digest(&NID, &account, day), &[(&k0, 1)]);
    let rejoin = Rejoin { account, key_id: validator_key_id(&k0), day, signature };
    [encode_grant_item(&g).unwrap(), encode_rejoin_item(&rejoin)]
}

#[test]
fn the_pool_reads_kinds_2_and_3_only_where_the_join_rules_run() {
    // 8.1: under rule version 1 a daily grant join (AUTH kind 2) and a
    // rejoin (kind 3) are 0x2C10 AUTH_KIND, as rc.16 refused them; from
    // rule version 2's first slot on $fake6529 the pool keys each by its
    // account, a kind 2 at its grant's authVersion and a kind 3 at 0, and
    // runs it as the block's AUTH does (`apply_items`). With no TDH day the
    // grant join passes its signature and proofs in the start check's
    // domain and fails check 9 (0x2C16), and the rejoin is not due, its
    // account still a candidate (0x2C1F).
    use chain_tx::codes::{AUTH_NO_TDH, REJOIN_NOT_DUE};
    use chain_tx::hash::address_word;
    let s = join_rules();
    let e: Eng =
        Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
    let account = address_word(&validator(0).address());
    let (v1, v2) = (s.rules_at(1).unwrap(), s.rules_at(5).unwrap());
    assert!(!v1.grant_join_open() && v2.grant_join_open());
    let mut p = port("join-kinds");
    for ((item, version), code) in join_items(N0 + 1).into_iter().zip([2, 0]).zip([AUTH_NO_TDH, REJOIN_NOT_DUE]) {
        assert_eq!(items::auth_key(&item, v1), Err(Reject::new(AUTH_KIND)));
        let key = chain_node::sm::mempool::pools::Key::Auth { account, auth_version: version };
        assert_eq!(items::auth_key(&item, v2), Ok(key));
        let wrapped = wrap(Kind::Auth, &item);
        let refused = p.add_own(&e, now(1), wrapped.clone()).unwrap_err();
        assert_eq!(refused.reject, Reject::new(AUTH_KIND));
        let refused = p.add_own(&e, now(5), wrapped).unwrap_err();
        assert_eq!(refused.reject.code, code, "{:?}", refused.reject);
    }
    assert_eq!(p.shell().pools().len(), 0);
}

#[test]
fn the_pool_checks_a_kind_1_in_the_chains_registry_domain() {
    // E and D: on a chain of another family than the main one, the pool
    // takes a kind 1 signed in that family's domain, the start check's,
    // and pins its wallet answer under that domain's digest; one signed in
    // the main family's is refused at check 4 (0x0201, field 9).
    use chain_block::testing::{authorization_in, genesis_in};
    use chain_tx::codes::BAD_SIGNATURE;
    let (s, other) = (schedule(), [0x5d; 32]);
    let e: Eng =
        Engine::from_anchor(Logged::new(), &genesis_in(&s, &other), s.clone(), Arc::new(Keyed), Arc::new(NoDays))
            .unwrap();
    let item = |domain: &B32, i: u8| {
        wrap(Kind::Auth, &encode_auth_item(&authorization_in(domain, &validator(i), 2, &[])).unwrap())
    };
    let mut p = port("other-domain");
    p.add_own(&e, now(1), item(&other, 0)).unwrap();
    assert_eq!(p.sigs().len().1, 1, "the wallet's answer pinned");
    let main = chain_tx::consensus::registry_domain();
    let refused = p.add_own(&e, now(1), item(&main, 1)).unwrap_err();
    assert_eq!((refused.reject.code, refused.reject.detail >> 16), (BAD_SIGNATURE, 9));
}

/// The same TDH day for every day asked.
struct OneDay(Arc<OwnDay>);

impl Daily for OneDay {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        Some(self.0.clone())
    }
}

#[test]
fn the_pool_holds_a_grant_join_and_the_pick_carries_it() {
    // B: on a head whose TDH day gives the genesis wallets TDH, from rule
    // version 2's first slot, validator 0's grant join passes the pool's
    // checks and is held, its two daily proofs' answers pinned under the
    // start check's registry domain, and the proposer's pick at the next
    // slot carries it, re-judged in order as its block would run it.
    use chain_block::testing::{tdh_day_with, tdh_lists_of, validator_wallets};
    let s = join_rules();
    let mut tc = TestChain::anchored(s.clone(), genesis(&s));
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let item = tdh_day_with(&mut tc, N0, lists.clone());
    let b1 = tc.build(1, Body { system: vec![item.system_item()], ..Body::default() });
    tc.apply(&b1);
    let b5 = tc.build(5, Body::default());
    tc.apply(&b5);
    let days = Arc::new(OneDay(Arc::new(OwnDay { item, lists })));
    let engine: Eng = Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), days).unwrap();
    let anchor = genesis(&s).root;
    let clock = ScheduleClock::new(Arc::new(s.clone())).unwrap();
    let at = SetTime::at(clock.slot_start(6) + 1, true);
    let mut c = Core::new(engine, anchor, Open::default(), clock, at, Ports::default(), Caps::default());
    c.pass();
    for b in [&b1, &b5] {
        push_block(&c, b);
        c.pass();
    }
    for _ in 0..3 {
        c.pass();
    }
    let e = c.into_chain();
    assert_eq!(e.tree().head(), b5.root(), "the head holds the TDH day");
    let grant = join_items(N0 + 1)[0].clone();
    let mut p = port("join-held");
    let added = p.add_own(&e, now(6), wrap(Kind::Auth, &grant)).unwrap();
    assert_eq!(added.tx_id, keccak256(&wrap(Kind::Auth, &grant)));
    assert_eq!(p.sigs().len().1, 2, "the grant's two daily proofs pinned");
    let picked = p.pick(&e, now(6), 6, &room());
    assert_eq!(picked.auth, vec![grant]);
}

/// What the network side saw: each list's verdict by its ticket, and each
/// list the shell published, as its items.
type Seen = (Vec<(u64, Gossip)>, Vec<Vec<Vec<u8>>>);

/// The network side: verdicts and published lists.
#[derive(Clone, Default)]
struct Net(Arc<Mutex<Seen>>);

impl NetPort for Net {
    fn verdict(&mut self, ticket: u64, verdict: Gossip) {
        self.0.lock().unwrap().0.push((ticket, verdict));
    }
    fn penalize(&mut self, _: &Peer, _: &str) {}
    fn refetch(&mut self, _: Pair, _: Vec<B32>) {}
    fn publish_pool(&mut self, items: Vec<Vec<u8>>) {
        self.0.lock().unwrap().1.push(items);
    }
}

fn core(net: Net, p: ShellPort, now_ms: u64) -> Core<Eng> {
    let anchor = genesis(&schedule()).root;
    let ports = Ports { txs: Some(Box::new(p)), net: Some(Box::new(net)), ..Ports::default() };
    Core::new(engine(), anchor, Open::default(), clock(), SetTime::at(now_ms, true), ports, Caps::default())
}

fn push_block(c: &Core<Eng>, b: &Owned) {
    let r = Received { bytes: b.block.encode(), received_ms: clock().slot_start(b.block.header.slot), ticket: None };
    c.inboxes().blocks.push(Peer::Net("peer".into()), r);
}

#[test]
fn a_list_through_the_driver_is_judged_published_and_dropped_once_a_block_holds_it() {
    let net = Net::default();
    let mut c = core(net.clone(), port("driver"), clock().slot_start(1) + 1);
    c.pass();
    // A list with a good authorization and a stale one: taken, Ignore, and
    // only the good one published, as the node's own list.
    let list = items::write(&[&auth_item(0, 2), &auth_item(1, 1)]);
    c.inboxes().txs.push(Peer::Net("p".into()), TxList { chosen: true, ticket: Some(7), bytes: list });
    c.pass();
    let (verdicts, published) = net.0.lock().unwrap().clone();
    assert_eq!(verdicts, vec![(7, Gossip::Ignore)]);
    let out: Vec<Vec<u8>> = published.iter().flatten().cloned().collect();
    assert_eq!(out, vec![auth_item(0, 2)]);
    // A list 6.5 refuses whole: Reject.
    let staged = wrap(Kind::Fault(3), &[0, 3, 0, 0]);
    c.inboxes()
        .txs
        .push(Peer::Net("q".into()), TxList { chosen: false, ticket: Some(8), bytes: items::write(&[&staged]) });
    c.pass();
    assert_eq!(net.0.lock().unwrap().0.last(), Some(&(8, Gossip::Reject)));
    // A block holding the authorization joins the head's chain. The same
    // authorization again is now at the applied version, and a later one
    // that names no key has none to drop: neither is taken, and nothing
    // goes out. Before the block, the later one would have superseded it.
    let s = schedule();
    let tc = TestChain::anchored(s.clone(), genesis(&s));
    let b = tc.build(1, Body { auth: vec![authorization(&validator(0), 2, &[])], ..Body::default() });
    push_block(&c, &b);
    for _ in 0..3 {
        c.pass();
    }
    let before = net.0.lock().unwrap().1.len();
    let again = items::write(&[&auth_item(0, 2), &auth_item(0, 3)]);
    c.inboxes().txs.push(Peer::Net("p".into()), TxList { chosen: true, ticket: Some(9), bytes: again });
    c.pass();
    let (verdicts, published) = net.0.lock().unwrap().clone();
    assert_eq!(verdicts.last(), Some(&(9, Gossip::Ignore)));
    assert_eq!(published.len(), before, "{published:?}");
}

/// A list that came past its verdict time has no ticket: the network can't
/// forward it, so the port judges it as not forwardable. It is never
/// Accept, no verdict goes back, and what it brought goes to the node's
/// own lists.
#[test]
fn a_list_with_no_ticket_leaves_its_items_to_the_own_lists() {
    let net = Net::default();
    let mut c = core(net.clone(), port("no-ticket"), clock().slot_start(1) + 1);
    c.pass();
    let list = items::write(&[&auth_item(0, 2)]);
    c.inboxes().txs.push(Peer::Net("p".into()), TxList { chosen: true, ticket: None, bytes: list });
    c.pass();
    let (verdicts, published) = net.0.lock().unwrap().clone();
    assert!(verdicts.is_empty(), "{verdicts:?}");
    let out: Vec<Vec<u8>> = published.iter().flatten().cloned().collect();
    assert_eq!(out, vec![auth_item(0, 2)]);
}

#[test]
fn before_the_block_a_later_authorization_supersedes_and_goes_out() {
    // The counterpart of the last step above, with no block: v3 is taken
    // in v2's place and published. Through the port, an AUTH list is Ignore
    // in rc.20, never forwarded: only transaction lists are.
    let net = Net::default();
    let mut c = core(net.clone(), port("supersede"), clock().slot_start(1) + 1);
    c.pass();
    c.inboxes().txs.push(
        Peer::Net("p".into()),
        TxList { chosen: true, ticket: Some(1), bytes: items::write(&[&auth_item(0, 2)]) },
    );
    c.pass();
    c.inboxes().txs.push(
        Peer::Net("p".into()),
        TxList { chosen: true, ticket: Some(2), bytes: items::write(&[&auth_item(0, 3)]) },
    );
    c.pass();
    let (verdicts, published) = net.0.lock().unwrap().clone();
    assert_eq!(verdicts, vec![(1, Gossip::Ignore), (2, Gossip::Ignore)]);
    let out: Vec<Vec<u8>> = published.iter().flatten().cloned().collect();
    assert_eq!(out, vec![auth_item(0, 2), auth_item(0, 3)]);
}

#[test]
fn after_a_restart_the_first_pass_offers_own_logs_held_transactions_again() {
    // own.log from the run before holds a transaction no head admits. The
    // first pass offers it again, the envelope refuses it, and own.log
    // says it was dropped. Without the resend it would stay held for good.
    let path = own_log("resend");
    let bytes = vec![0xEE; 40];
    let id = keccak256(&bytes);
    {
        let (mut log, _) = OwnLog::open(&path).unwrap();
        assert!(log.sent(id, &bytes, 5).unwrap());
    }
    let mut c = core(Net::default(), port_on(&path), clock().slot_start(1) + 1);
    c.pass();
    drop(c);
    let (log, _) = OwnLog::open(&path).unwrap();
    let state = &log.get(&id).unwrap().state;
    assert!(matches!(state, OwnState::Dropped { why: Dropped::Inadmissible(_), .. }), "{state:?}");
    assert!(log.held().is_empty());
}

#[test]
fn the_pool_gives_own_logs_transactions_through_own_all() {
    // The driver's Pool gives what the shell's own.log holds, oldest
    // first: what C2's send book reads after a restart.
    let path = own_log("own-all");
    {
        let (mut log, _) = OwnLog::open(&path).unwrap();
        log.sent([2; 32], &[0xBB; 40], 20).unwrap();
        log.sent([1; 32], &[0xAA; 40], 10).unwrap();
        log.state(&[1; 32], OwnState::Included { root: [4; 32], slot: 3 }).unwrap();
    }
    let p = port_on(&path);
    let all = Pool::<Eng>::own_all(&p);
    assert_eq!(
        all.iter().map(|t| (t.tx_id, t.state)).collect::<Vec<_>>(),
        vec![([1; 32], OwnState::Included { root: [4; 32], slot: 3 }), ([2; 32], OwnState::Held)]
    );
    assert_eq!(all, p.shell().own_all());
}

#[test]
fn a_keyed_item_failing_check_8_checks_none_of_its_pops() {
    // H9's M1 with the core's pool order: validator 0 was authorized on the
    // anchor's day, so another authorization naming keys that day fails
    // check 8 in checks 6 to 10, before its PoPs and its signature, as
    // often as it comes. (The PoP answers' keeping is shell_sigs'.)
    let e = engine();
    let mut p = port("sigs");
    let keys = [[0x51; 48], [0x52; 48]];
    let item = |version| wrap(Kind::Auth, &encode_auth_item(&authorization(&validator(0), version, &keys)).unwrap());
    for v in [2, 2, 3] {
        let r = p.add_own(&e, now(1), item(v)).unwrap_err();
        assert_eq!(r.reject.code, chain_tx::codes::AUTH_DAY, "{r:?}");
    }
    assert_eq!(p.sigs().counts(), (0, 0));
}

#[test]
fn a_stale_item_checks_no_signature_and_a_held_ones_answers_are_looked_up() {
    // The core's pool order on the engine. An item at the account's
    // applied authVersion fails check 7 in checks 6 to 10, before any
    // signature. A held item's wallet answer, computed once, is looked up
    // when it is judged again at the next slot.
    let e = engine();
    let mut p = port("core-order");
    let stale = p.add_own(&e, now(1), auth_item(1, 1)).unwrap_err();
    assert_eq!(stale.reject, Reject::field(AUTH_VERSION, 3, 0));
    assert_eq!(p.sigs().counts(), (0, 0), "no signature checked");
    p.add_own(&e, now(1), auth_item(0, 2)).unwrap();
    assert_eq!(p.sigs().counts(), (1, 0), "the wallet's signature, once");
    let _ = p.add_own(&e, now(2), auth_item(0, 2));
    assert_eq!(p.sigs().counts().0, 1, "a copy is looked up, not checked");
}

#[test]
fn a_block_refusal_holds_the_item_back_at_that_head_and_slot_only() {
    // H10's proposer hands back what its own block refused. The pool
    // passes over it on that head at that slot, counts it, and drops
    // nothing: at the next slot it is picked again, and the next head's
    // judging decides.
    let e = engine();
    let mut p = port("refused");
    p.add_own(&e, now(1), auth_item(0, 2)).unwrap();
    let item = auth_item(0, 2)[4..].to_vec();
    assert_eq!(p.pick(&e, now(1), 1, &room()).auth, vec![item.clone()]);
    Pool::<Eng>::refused(&mut p, &e, now(1), 1, SEC_AUTH, &item, Reject::new(AUTH_VERSION));
    assert!(p.pick(&e, now(1), 1, &room()).auth.is_empty(), "held back at this slot");
    assert_eq!(p.pick(&e, now(2), 2, &room()).auth, vec![item.clone()], "picked at the next");
    assert_eq!((p.shell().counts().block_refused, p.shell().pools().len()), (1, 1));
    // An item the pool doesn't hold is counted and changes nothing.
    Pool::<Eng>::refused(&mut p, &e, now(1), 1, SEC_AUTH, &auth_item(5, 9)[4..], Reject::new(AUTH_VERSION));
    assert_eq!(p.shell().counts().block_refused, 2);
    assert_eq!(p.pick(&e, now(1), 1, &room()).auth.len(), 0);
}
