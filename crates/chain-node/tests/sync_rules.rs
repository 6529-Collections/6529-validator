//! The sync machine's rules, one test each, on the test network of
//! `sync_util`. P61 has no vectors for sync; each case is written from the
//! text it names (CHAIN-SPEC 2.7, 2.8 and 3.5, ENGINE.md 7, the lane's
//! PLAN 1.6).

mod sync_util;

use chain_node::sm::sync::{Answer, Block, Cfg, Effect, Event, Illegal, Outcome, Release, Status};
use chain_tx::hash::B32;
use sync_util::{by_roots, chain, imports, penalized, ranges, root, Mode, Net, NetPeer, ANCHOR, SLOT_MS};

fn net(now_slot: u64) -> Net {
    Net::new(Cfg::default(), None, now_slot * SLOT_MS)
}

fn finalize(n: &mut Net, epoch: u64, slot: u64, tag: u8) {
    n.fin = (epoch, slot, root(tag, slot));
}

/// ENGINE.md 7: a node 50 blocks behind catches up by range from its
/// finalized block, hands the blocks over in slot order, and follows once
/// it lacks no block a peer has: level with the peer, the peer's finalized
/// block held, though its own finalized epoch is still earlier.
#[test]
fn catch_up_from_finalized_by_range() {
    let a = chain(1, 1..=50, None);
    let mut n = net(97);
    n.add_peer("o1", NetPeer::new(&a, (1, 32), true));
    let fx = n.run(10_000);
    assert!(fx.contains(&Effect::CatchingUp { on: true }));
    assert_eq!(ranges(&fx), vec![("o1".to_string(), 1, 50)], "from the finalized block up");
    assert_eq!(n.engine.taken, a.iter().map(|b| b.root).collect::<Vec<_>>(), "in slot order");
    assert!(fx.contains(&Effect::CatchingUp { on: false }) && !n.m.catching_up(), "level, its finalized block held");
    assert_eq!(n.local().finalized_epoch, 0, "finality is fork choice's, still behind the peer's");
}

/// Lane, 11 Nov: sync's behind is blocks this node lacks, not finality it
/// hasn't reached. A peer claims epoch 3 finalized at slot 96, a block this
/// node holds, its head level with this node's; this node's own finality
/// is at epoch 2, as when the network isn't finalizing. After the one
/// round of ranges that shows the block held, the node follows and signs
/// for 20 minutes, and no one is charged.
#[test]
fn a_later_finality_of_a_held_block_doesnt_keep_the_node_catching_up() {
    let a = chain(1, 1..=100, None);
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.add_peer("o1", NetPeer::new(&a, (3, 96), true));
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(10_000);
    assert!(!n.m.catching_up(), "following once the block is seen held");
    for _ in 0..40 {
        fx.extend(n.tick(30_000));
        assert!(!n.m.catching_up(), "following throughout");
    }
    assert!(penalized(&fx).is_empty());
    assert_eq!(n.local().finalized_epoch, 2);
}

/// The same claim with the peer's head truly ahead still pulls the node to
/// catch up: its blocks past this node's head come, then it follows.
#[test]
fn a_later_finality_with_a_head_ahead_catches_up() {
    let a = chain(1, 1..=110, None);
    let mut n = net(200);
    for b in &a[..100] {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.add_peer("o1", NetPeer::new(&a, (3, 96), true));
    n.queue.push_back(Event::Local(n.local()));
    let fx = n.run(10_000);
    assert!(fx.contains(&Effect::CatchingUp { on: true }));
    assert!(n.engine.known.contains_key(&root(1, 110)), "the blocks past this node's head came");
    assert!(!n.m.catching_up(), "then it follows");
    assert!(penalized(&fx).is_empty());
}

/// 3.5: a range asks at most 64 slots; one range request outstanding a
/// peer; at most `max_batches` ranges at once.
#[test]
fn ranges_of_64_one_a_peer() {
    let a = chain(1, 1..=300, None);
    let mut n = net(301);
    for p in ["o1", "o2"] {
        let mut peer = NetPeer::new(&a, (5, 160), true);
        peer.mode = Mode::Never;
        peer.status = NetPeer::new(&a, (5, 160), true).status;
        n.add_peer(p, peer);
    }
    // Statuses must come back for the ranges to start: answer them here.
    let fx = n.run(100);
    let statuses: Vec<(String, u64)> = fx
        .iter()
        .filter_map(|f| match f {
            Effect::Status { peer, id } => Some((peer.clone(), *id)),
            _ => None,
        })
        .collect();
    let status = NetPeer::new(&a, (5, 160), true).status;
    for (peer, id) in statuses {
        n.queue.push_back(Event::Answer { peer, id, answer: Answer::Status { status, held: false, head_held: false } });
    }
    let fx = n.run(100);
    let r = ranges(&fx);
    assert_eq!(r.len(), 2, "one range a peer: {r:?}");
    assert!(r.iter().all(|(_, _, c)| *c == 64));
    assert_ne!(r[0].0, r[1].0);
    assert_eq!(n.m.batches(), vec![1, 65, 129, 193], "four ranges at most");
}

/// ENGINE.md 7: among the peers that may serve a range, outbound ones
/// first. Both peers here may serve the range once the outbound one's
/// status makes the node catch up; the inbound one sorts first and still
/// isn't picked.
#[test]
fn outbound_peers_first() {
    let a = chain(1, 1..=100, None);
    let mut n = net(129);
    for b in &a[..70] {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.queue.push_back(Event::Local(n.local()));
    // The inbound peer's head is 2 slots past the node's: not behind yet.
    n.add_peer("i1", NetPeer::new(&a[..72], (2, 64), false));
    n.run(1_000);
    assert!(!n.m.catching_up());
    n.add_peer("o1", NetPeer::new(&a, (2, 64), true));
    let fx = n.run(10_000);
    let r = ranges(&fx);
    assert_eq!(r[0], ("o1".to_string(), 65, 36), "the outbound peer, though i1 sorts first");
    assert_eq!(n.engine.taken.len(), 100);
}

/// With no outbound peer, inbound peers serve.
#[test]
fn inbound_peers_when_no_outbound() {
    let a = chain(1, 1..=30, None);
    let mut n = net(97);
    n.add_peer("i1", NetPeer::new(&a, (1, 20), false));
    n.run(10_000);
    assert_eq!(n.engine.taken.len(), 30);
}

fn wrong_answer(mode: Mode, why: &str) {
    let a = chain(1, 1..=40, None);
    let mut n = net(97);
    let mut bad = NetPeer::new(&a, (1, 32), true);
    bad.mode = mode;
    n.add_peer("a-bad", bad);
    n.add_peer("b-good", NetPeer::new(&a, (1, 32), true));
    let fx = n.run(10_000);
    let p = penalized(&fx);
    assert_eq!(p, vec![("a-bad".to_string(), why_static(why))], "{mode:?}");
    assert_eq!(n.engine.taken.len(), 40, "the sync completes from the other peer");
    assert!(ranges(&fx).iter().any(|(q, _, _)| q == "b-good"));
}

fn why_static(why: &str) -> &'static str {
    Box::leak(why.to_string().into_boxed_str())
}

/// 3.5 and the brief: an answer with a block outside the range is wrong;
/// the peer is charged and the range moves to another.
#[test]
fn a_block_outside_the_range_is_wrong() {
    wrong_answer(Mode::Outside, "a block outside the range");
}

/// Blocks that don't link one to the next are wrong.
#[test]
fn blocks_that_dont_link_are_wrong() {
    wrong_answer(Mode::NoLink, "blocks that don't link");
}

/// More than 64 blocks is wrong (3.5).
#[test]
fn more_than_64_blocks_is_wrong() {
    wrong_answer(Mode::TooMany, "more than 64 blocks");
}

/// An answer that doesn't decode is wrong, the status first here.
#[test]
fn a_garbled_answer_is_wrong() {
    wrong_answer(Mode::Garbled, "an answer that doesn't decode");
}

/// More than 1 MiB of blocks is wrong (3.5), whatever their count.
#[test]
fn more_than_a_mib_is_wrong() {
    let cfg = Cfg { max_block_bytes: 32_768, ..Cfg::default() };
    let blocks: Vec<Block> = chain(1, 1..=40, None)
        .into_iter()
        .map(|mut b| {
            b.raw = vec![1; 30_000];
            b
        })
        .collect();
    assert_eq!(chain_node::sm::sync::check_range(&blocks, 1, 40, &cfg), Err("more than 1 MiB of blocks"));
    assert_eq!(chain_node::sm::sync::check_range(&blocks[..34], 1, 40, &cfg), Ok(()));
    let big = Block { raw: vec![0; 16_385], ..blocks[0].clone() };
    assert_eq!(chain_node::sm::sync::check_range(&[big], 1, 40, &Cfg::default()), Err("a block past the block cap"));
}

/// A block the engine finds invalid charges the peer that served it, and
/// the range goes on from that block's slot with another peer.
#[test]
fn an_invalid_block_moves_the_range() {
    let main = chain(1, 1..=40, None);
    let fork = chain(2, 10..=40, Some(&main[8]));
    let bad_chain: Vec<Block> = main[..9].iter().cloned().chain(fork.iter().cloned()).collect();
    let mut n = net(97);
    n.engine.invalid.insert(root(2, 10));
    n.add_peer("a-bad", NetPeer::new(&bad_chain, (1, 5), true));
    n.add_peer("b-good", NetPeer::new(&main, (1, 5), true));
    let fx = n.run(10_000);
    assert_eq!(penalized(&fx), vec![("a-bad".to_string(), "an invalid block")]);
    assert!(ranges(&fx).contains(&("b-good".to_string(), 10, 31)), "{:?}", ranges(&fx));
    assert!(n.engine.known.contains_key(&root(1, 40)));
}

/// A range whose first block's parent the engine doesn't hold steps back
/// by range, from the same peer, 8 slots, then 16, and so on up to a
/// range, toward the finalized block (the sync review High 1): this node's own
/// fork from 21, the peer's chain from the anchor to 120. The ranges link
/// at 13, nothing is asked by root, and no one is charged.
#[test]
fn a_range_that_doesnt_link_steps_back_by_range() {
    let main = chain(1, 1..=120, None);
    let own = chain(2, 21..=100, Some(&main[19]));
    let mut n = net(129);
    for b in main[..20].iter().chain(&own) {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&main, (0, 0), true));
    let mut fx = n.run(10_000);
    fx.extend(n.tick(30_000));
    let back: Vec<(String, u64, u16)> = ranges(&fx).into_iter().filter(|r| r.1 <= 37).collect();
    assert_eq!(back, [("o1".to_string(), 37, 64), ("o1".to_string(), 29, 8), ("o1".to_string(), 13, 16)]);
    assert!(by_roots(&fx).is_empty(), "{:?}", by_roots(&fx));
    assert!(penalized(&fx).is_empty(), "an honest fork costs no score");
    assert!(n.engine.known.contains_key(&root(1, 120)));
}

/// A peer whose range doesn't link, stepped back by range down to the
/// finalized block's next slot, still not linking, is charged: its chain
/// lacks block 65. The range moves to another peer.
#[test]
fn a_range_whose_parent_its_peer_doesnt_hold_is_wrong() {
    let main = chain(1, 1..=80, None);
    let mut n = net(129);
    let mut liar = NetPeer::new(&main, (2, 64), true);
    liar.chain.remove(&65);
    liar.held.remove(&root(1, 65));
    n.add_peer("a-liar", liar);
    let fx = n.run(10_000);
    assert_eq!(penalized(&fx), vec![("a-liar".to_string(), "a range that doesn't link to the finalized block")]);
    assert!(!n.engine.known.contains_key(&root(1, 80)));
    n.add_peer("b-good", NetPeer::new(&main, (2, 64), true));
    let fx = n.run(10_000);
    assert!(penalized(&fx).is_empty());
    assert!(n.engine.known.contains_key(&root(1, 80)), "the sync completes from the other peer");
}

/// 2.8: a block whose parent is unknown is held while the parent is asked
/// by root, from its sender first.
#[test]
fn a_missing_parent_is_fetched_from_the_sender_first() {
    let a = chain(1, 1..=12, None);
    let mut n = net(12);
    for b in &a[..10] {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("a1", NetPeer::new(&a, (0, 0), true));
    n.add_peer("b1", NetPeer::new(&a, (0, 0), true));
    n.run(1_000);
    n.queue.push_back(Event::Orphan { peer: "b1".into(), block: a[11].clone() });
    let fx = n.run(1_000);
    assert_eq!(by_roots(&fx)[0], ("b1".to_string(), vec![root(1, 11)]));
    assert_eq!(imports(&fx), vec![root(1, 11), root(1, 12)], "the parent, then the child");
    assert_eq!(n.m.orphans(), 0);
}

/// 2.8: a sender without the parent: another peer gives it.
#[test]
fn a_missing_parent_from_another_peer() {
    let a = chain(1, 1..=12, None);
    let mut n = net(12);
    for b in &a[..10] {
        n.engine.known.insert(b.root, b.slot);
    }
    let mut sender = NetPeer::new(&a, (0, 0), true);
    sender.held.remove(&root(1, 11));
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("a-other", NetPeer::new(&a, (0, 0), true));
    n.add_peer("b-sender", sender);
    n.run(1_000);
    n.queue.push_back(Event::Orphan { peer: "b-sender".into(), block: a[11].clone() });
    let fx = n.run(1_000);
    let asked: Vec<String> = by_roots(&fx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(asked, vec!["b-sender".to_string(), "a-other".to_string()]);
    assert!(n.engine.known.contains_key(&root(1, 12)));
}

/// A parent no peer gives: after `want_tries` peers, or `want_ms`, the
/// child is dropped and its sender charged once.
#[test]
fn giving_up_on_a_parent_charges_the_sender() {
    let a = chain(1, 1..=12, None);
    let mut n = net(12);
    for b in &a[..10] {
        n.engine.known.insert(b.root, b.slot);
    }
    let mut empty = NetPeer::new(&a, (0, 0), true);
    empty.held.clear();
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", empty);
    n.run(1_000);
    n.queue.push_back(Event::Orphan { peer: "o1".into(), block: a[11].clone() });
    n.run(1_000);
    assert_eq!(n.m.orphans(), 1);
    let fx = n.tick(Cfg::default().want_ms);
    assert_eq!(penalized(&fx), vec![("o1".to_string(), "a block whose parent no peer gave")]);
    assert!(fx.contains(&Effect::GaveUp { root: root(1, 12) }));
    assert_eq!((n.m.orphans(), n.m.wants()), (0, 0));
}

/// The bounds on held blocks: 8 from one peer (2.8's share), 64 in all,
/// the latest slot going first when full.
#[test]
fn held_blocks_are_bounded() {
    let mut n = net(200);
    n.add_peer("o1", NetPeer::new(&[], (0, 0), true));
    n.engine.known.insert(root(9, 100), 100);
    n.queue.push_back(Event::Local(chain_node::sm::sync::Local { head_slot: 100, now_slot: 200, ..n.local() }));
    n.run(100);
    let orphan = |tag: u8, slot: u64| Block { root: root(tag, slot), parent: root(tag, slot - 1), slot, raw: vec![1] };
    for s in 101..=110 {
        n.queue.push_back(Event::Orphan { peer: "o1".into(), block: orphan(3, s) });
    }
    n.run(1_000);
    assert_eq!(n.m.orphans(), 8, "8 a peer");
    for (i, s) in (101..=164).enumerate() {
        n.queue.push_back(Event::Orphan { peer: format!("p{i}"), block: orphan(4, s) });
    }
    n.run(10_000);
    assert_eq!(n.m.orphans(), 64, "64 in all");
    n.queue.push_back(Event::Orphan { peer: "q".into(), block: orphan(5, 101) });
    let fx = n.run(1_000);
    assert!(fx.contains(&Effect::GaveUp { root: root(4, 156) }), "the latest slot goes");
    assert_eq!(n.m.orphans(), 64);
}

/// A block more than `orphan_reach` slots past the head isn't held:
/// catch-up brings it, and its sender's status is asked again.
#[test]
fn a_block_far_ahead_is_left_to_catch_up() {
    let mut n = net(200);
    n.add_peer("o1", NetPeer::new(&[], (0, 0), true));
    n.run(100);
    let far = Block { root: root(1, 90), parent: root(1, 89), slot: 90, raw: vec![1] };
    n.queue.push_back(Event::Orphan { peer: "o1".into(), block: far });
    let fx = n.run(100);
    assert_eq!(n.m.orphans(), 0);
    assert!(fx.iter().any(|f| matches!(f, Effect::Status { peer, .. } if peer == "o1")));
}

/// A failed request costs no score; three in a row rest the peer.
#[test]
fn failures_rest_a_peer_without_a_charge() {
    let a = chain(1, 1..=40, None);
    let mut n = net(41);
    let mut silent = NetPeer::new(&a, (1, 32), true);
    silent.mode = Mode::Silent;
    n.add_peer("o1", silent);
    let fx = n.run(1_000);
    assert!(penalized(&fx).is_empty());
    for _ in 0..2 {
        n.tick(Cfg::default().status_idle_ms);
    }
    let fx = n.tick(Cfg::default().status_idle_ms);
    assert!(
        !fx.iter().any(|f| matches!(f, Effect::Status { .. })),
        "rested after three failures: no request for rest_ms"
    );
}

/// A request with no answer for `request_ms` has failed, and a late
/// answer is dropped.
#[test]
fn the_timeout_backstop_and_a_late_answer() {
    let a = chain(1, 1..=40, None);
    let mut n = net(41);
    let mut never = NetPeer::new(&a, (1, 32), true);
    never.mode = Mode::Never;
    n.add_peer("o1", never);
    n.run(100);
    let id = n.pending[0];
    assert_eq!(n.m.open(), 1);
    n.tick(Cfg::default().request_ms);
    assert!(!n.pending.is_empty());
    let late = Event::Answer {
        peer: "o1".into(),
        id,
        answer: Answer::Status { status: NetPeer::new(&a, (1, 32), true).status, held: false, head_held: false },
    };
    let before = n.m.clone();
    let fx = n.step(late);
    assert!(!fx.iter().any(|f| matches!(f, Effect::Illegal(_))));
    let _ = before;
}

/// A peer that claims a head a range it served didn't reach no longer
/// keeps the node catching up.
#[test]
fn an_unserved_claim_stops_counting() {
    let a = chain(1, 1..=20, None);
    let mut n = net(101);
    let mut boaster = NetPeer::new(&a, (0, 0), true);
    boaster.status.head_slot = 100;
    n.add_peer("o1", boaster);
    let fx = n.run(10_000);
    assert!(fx.contains(&Effect::CatchingUp { on: true }));
    assert!(fx.contains(&Effect::CatchingUp { on: false }), "the claim was never served");
    assert_eq!(n.engine.taken.len(), 20);
}

/// Statuses are asked again every `status_ms` while catching up and every
/// `status_idle_ms` while following.
#[test]
fn status_intervals() {
    let mut n = net(10);
    n.add_peer("o1", NetPeer::new(&[], (0, 0), true));
    n.run(100);
    let fx = n.tick(Cfg::default().status_ms);
    assert!(!fx.iter().any(|f| matches!(f, Effect::Status { .. })), "following: not yet");
    let fx = n.tick(Cfg::default().status_idle_ms - Cfg::default().status_ms);
    assert!(fx.iter().any(|f| matches!(f, Effect::Status { .. })));
}

/// A head that lags the clock asks every peer's status at once (follow's
/// `Lagging`), not after `status_idle_ms`.
#[test]
fn ask_statuses_asks_every_peer_now() {
    let mut n = net(10);
    n.add_peer("o1", NetPeer::new(&[], (0, 0), true));
    n.add_peer("o2", NetPeer::new(&[], (0, 0), true));
    n.run(100);
    let fx = n.tick(1);
    assert!(!fx.iter().any(|f| matches!(f, Effect::Status { .. })), "statuses are fresh");
    n.queue.push_back(Event::AskStatuses);
    let fx = n.run(100);
    let asked: Vec<&str> = fx
        .iter()
        .filter_map(|f| match f {
            Effect::Status { peer, .. } => Some(peer.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(asked, vec!["o1", "o2"]);
}

/// The brief: a restart resumes from finality.
#[test]
fn a_restart_resumes_from_finality() {
    let a = chain(1, 1..=80, None);
    let mut n = net(161);
    for b in &a[..30] {
        n.engine.known.insert(b.root, b.slot);
    }
    finalize(&mut n, 0, 30, 1);
    let local = n.local();
    n.m = chain_node::sm::sync::Sync::new(
        Cfg::default(),
        chain_node::sm::sync::Start { anchor: ANCHOR, release: None, local },
    );
    n.add_peer("o1", NetPeer::new(&a, (2, 64), true));
    let fx = n.run(10_000);
    assert_eq!(ranges(&fx)[0], ("o1".to_string(), 31, 50));
    assert!(n.engine.known.contains_key(&root(1, 80)));
}

fn release_net(now_slot: u64, a: &[Block], release_slot: u64) -> Net {
    let r = Release { epoch: 3, root: root(1, release_slot), known: None };
    let mut n = Net::new(Cfg::default(), Some(r), now_slot * SLOT_MS);
    n.add_peer("o1", NetPeer::new(a, (3, release_slot), true));
    n
}

/// 2.7 and 8.8 (hook 9): before any block, the release checkpoint's block
/// by root, then its ancestors back to the anchor; fork choice gets their
/// roots, and only then do blocks go to the engine.
#[test]
fn the_release_chain_comes_first() {
    let a = chain(1, 1..=200, None);
    let mut n = release_net(201, &a, 150);
    let fx = n.run(10_000);
    let first_import = fx.iter().position(|f| matches!(f, Effect::Import { .. })).unwrap();
    let release = fx.iter().position(|f| matches!(f, Effect::ReleaseChain { .. })).unwrap();
    assert!(release < first_import, "no block before the release chain");
    let Effect::ReleaseChain { slot, chain: up } = &fx[release] else { unreachable!() };
    assert_eq!(*slot, 150);
    assert_eq!(up, &a[..150].iter().map(|b| (b.root, b.slot)).collect::<Vec<_>>());
    assert_eq!(by_roots(&fx)[0], ("o1".to_string(), vec![root(1, 150)]), "the checkpoint block by root first");
    assert!(ranges(&fx).contains(&("o1".to_string(), 86, 64)), "then ranges down");
    assert!(n.engine.known.contains_key(&root(1, 200)));
}

/// 8.8 for a store behind the release's checkpoint: its own blocks to 30,
/// finalized there, the checkpoint at 150. It walks the release chain
/// before any block, down to its finalized block only (8.8 reads nothing
/// below it); fork choice gets that chain, and catch-up then brings the
/// rest.
#[test]
fn a_store_behind_the_release_walks_its_chain_first() {
    let a = chain(1, 1..=200, None);
    let mut n = net(201);
    for b in &a[..30] {
        n.engine.known.insert(b.root, b.slot);
    }
    finalize(&mut n, 0, 30, 1);
    let local = n.local();
    let r = Release { epoch: 3, root: root(1, 150), known: None };
    n.m = chain_node::sm::sync::Sync::new(
        Cfg::default(),
        chain_node::sm::sync::Start { anchor: ANCHOR, release: Some(r), local },
    );
    n.add_peer("o1", NetPeer::new(&a, (3, 150), true));
    let fx = n.run(10_000);
    let release = fx.iter().position(|f| matches!(f, Effect::ReleaseChain { .. })).expect("the release chain");
    let first_import = fx.iter().position(|f| matches!(f, Effect::Import { .. })).unwrap();
    assert!(release < first_import, "no block before the release chain");
    let Effect::ReleaseChain { slot, chain: up } = &fx[release] else { unreachable!() };
    assert_eq!(*slot, 150);
    assert_eq!(up, &a[29..150].iter().map(|b| (b.root, b.slot)).collect::<Vec<_>>(), "from its finalized block up");
    assert!(n.engine.known.contains_key(&root(1, 200)));
}

/// A walked block the engine gives no outcome for (one it dropped) goes
/// to it again at most WALK_AGAIN times, a request time apart; then
/// catch-up, which waits while the walk's blocks are out, fetches instead.
#[test]
fn a_walked_block_with_no_outcome_holds_catch_up_only_a_while() {
    let a = chain(1, 1..=200, None);
    let mut n = net(201);
    for b in &a[..30] {
        n.engine.known.insert(b.root, b.slot);
    }
    finalize(&mut n, 0, 30, 1);
    let local = n.local();
    let r = Release { epoch: 3, root: root(1, 150), known: None };
    n.m = chain_node::sm::sync::Sync::new(
        Cfg::default(),
        chain_node::sm::sync::Start { anchor: ANCHOR, release: Some(r), local },
    );
    let again = u32::from(chain_node::sm::sync::WALK_AGAIN);
    n.silence.insert(root(1, 31), again + 1);
    n.add_peer("o1", NetPeer::new(&a, (3, 150), true));
    n.run(10_000);
    assert!(n.m.release_chain().is_some());
    assert!(!n.engine.known.contains_key(&root(1, 200)), "the walk's blocks are out: catch-up waits");
    for _ in 0..=again {
        n.tick(Cfg::default().request_ms);
    }
    n.tick(30_000);
    assert!(n.engine.known.contains_key(&root(1, 200)), "then catch-up fetches past them");
}

/// Hook 9: only peers that finalized the release's epoch are asked for its
/// chain.
#[test]
fn the_release_chain_from_peers_that_finalized_it() {
    let a = chain(1, 1..=40, None);
    let r = Release { epoch: 3, root: root(1, 30), known: None };
    let mut n = Net::new(Cfg::default(), Some(r), 161 * SLOT_MS);
    n.add_peer("a-behind", NetPeer::new(&a, (2, 20), true));
    let fx = n.run(1_000);
    assert!(by_roots(&fx).is_empty() && ranges(&fx).is_empty());
    n.add_peer("b-final", NetPeer::new(&a, (3, 30), true));
    let fx = n.run(10_000);
    assert!(by_roots(&fx).iter().all(|(p, _)| p == "b-final"));
    assert!(n.m.release_chain().is_some());
}

/// A release-chain range whose top isn't the parent wanted is wrong.
#[test]
fn a_release_range_off_the_chain_is_wrong() {
    let a = chain(1, 1..=100, None);
    let b = chain(2, 1..=100, None);
    let r = Release { epoch: 3, root: root(1, 90), known: None };
    let mut n = Net::new(Cfg::default(), Some(r), 161 * SLOT_MS);
    let mut liar = NetPeer::new(&b, (3, 90), true);
    liar.held.insert(root(1, 90), a[89].clone());
    assert_eq!(n.m.release_walk(), Some((0, None)));
    n.add_peer("a-liar", liar);
    let fx = n.run(10_000);
    assert_eq!(penalized(&fx), vec![("a-liar".to_string(), "a range that doesn't reach the parent wanted")]);
    assert_eq!(n.m.release_walk(), Some((1, Some(90))));
    assert!(n.m.release_chain().is_none());
    n.add_peer("b-good", NetPeer::new(&a, (3, 90), true));
    n.run(10_000);
    assert!(n.m.release_chain().is_some());
    assert_eq!(n.m.release_walk(), None);
}

/// A range with no block falls back to the parent by root.
#[test]
fn an_empty_release_range_falls_back_to_root() {
    let mut a = chain(1, 1..=10, None);
    a.extend(chain(1, 100..=120, Some(&a[9])));
    let r = Release { epoch: 3, root: root(1, 120), known: None };
    let mut n = Net::new(Cfg::default(), Some(r), 161 * SLOT_MS);
    n.add_peer("o1", NetPeer::new(&a, (3, 120), true));
    let fx = n.run(10_000);
    assert!(by_roots(&fx).contains(&("o1".to_string(), vec![root(1, 10)])), "{:?}", by_roots(&fx));
    let (slot, up) = n.m.release_chain().unwrap();
    assert_eq!((slot, up.len()), (120, 31));
}

/// A release chain that reaches slot 1 with another parent than the
/// anchor isn't this anchor's: reported.
#[test]
fn a_release_off_the_anchor_is_reported() {
    let other = [0xBB; 32];
    let a: Vec<Block> = chain(1, 1..=10, None)
        .into_iter()
        .map(|mut b| {
            if b.slot == 1 {
                b.parent = other;
            }
            b
        })
        .collect();
    let r = Release { epoch: 3, root: root(1, 10), known: None };
    let mut n = Net::new(Cfg::default(), Some(r), 161 * SLOT_MS);
    n.add_peer("o1", NetPeer::new(&a, (3, 10), true));
    let fx = n.run(10_000);
    assert!(fx.contains(&Effect::Illegal(Illegal::ReleaseOffAnchor { root: root(1, 1) })));
    assert!(n.engine.taken.is_empty());
}

/// A catch-up block before the release block's slot that isn't on the
/// release chain is wrong (hook 9).
#[test]
fn a_catch_up_block_off_the_release_chain_is_wrong() {
    let a = chain(1, 1..=60, None);
    let b = chain(2, 1..=60, None);
    let r = Release { epoch: 3, root: root(1, 40), known: Some((40, a[..40].iter().map(|x| x.root).collect())) };
    let mut n = Net::new(Cfg::default(), Some(r), 161 * SLOT_MS);
    n.add_peer("a-fork", NetPeer::new(&b, (3, 40), true));
    n.add_peer("b-good", NetPeer::new(&a, (3, 40), true));
    // Both claim one finalized root so both are in the group.
    n.peers.get_mut("a-fork").unwrap().status.finalized_root = root(1, 40);
    let fx = n.run(10_000);
    assert!(penalized(&fx).contains(&("a-fork".to_string(), "a block off the release chain")));
    assert!(n.engine.known.contains_key(&root(1, 60)));
}

/// Roots verified votes name are fetched by root, at most
/// `max_vote_wants` of them.
#[test]
fn roots_votes_name() {
    let a = chain(1, 1..=5, None);
    let mut n = net(6);
    for b in &a[..4] {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a, (0, 0), true));
    n.run(100);
    n.queue.push_back(Event::Want { root: root(1, 5), from: None });
    let fx = n.run(100);
    assert_eq!(by_roots(&fx), vec![("o1".to_string(), vec![root(1, 5)])]);
    assert!(n.engine.known.contains_key(&root(1, 5)));
    let mut m = n.m.clone();
    for i in 0..40u64 {
        m.apply(n.now_ms, Event::Want { root: root(7, i), from: None });
    }
    assert_eq!(m.wants(), 32);
}

/// One sender's blocks' parents take at most `max_wants_per_sender` of
/// the wants: its junk can't fill the places another peer's block's
/// parent needs.
#[test]
fn one_senders_wants_stay_within_its_share() {
    let a = chain(1, 1..=5, None);
    let mut n = net(6);
    for b in &a[..4] {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a, (0, 0), true));
    n.run(100);
    let mut m = n.m.clone();
    for i in 0..40u64 {
        m.apply(n.now_ms, Event::Want { root: root(7, i), from: Some("j1".into()) });
    }
    assert_eq!(m.wants(), Cfg::default().max_wants_per_sender);
    m.apply(n.now_ms, Event::Want { root: root(8, 1), from: Some("o1".into()) });
    assert_eq!(m.wants(), Cfg::default().max_wants_per_sender + 1, "another sender's want goes in");
}

/// The share holds for wants a sender joins too: roots verified votes
/// name, asked with no sender, take a sender's block's sender only while
/// it is within its share.
#[test]
fn a_sender_joining_vote_wants_stays_within_its_share() {
    let a = chain(1, 1..=5, None);
    let mut n = net(6);
    for b in &a[..4] {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a, (0, 0), true));
    n.run(100);
    let mut m = n.m.clone();
    for i in 0..32u64 {
        m.apply(n.now_ms, Event::Want { root: root(7, i), from: None });
    }
    assert_eq!((m.wants(), m.wants_sent_by(&"j1".to_string())), (32, 0));
    for i in 0..32u64 {
        m.apply(n.now_ms, Event::Want { root: root(7, i), from: Some("j1".into()) });
    }
    assert_eq!(m.wants_sent_by(&"j1".to_string()), Cfg::default().max_wants_per_sender);
    assert_eq!(m.wants(), 32, "no new want");
}

/// Nor is a sender past its share put first: the peer a want is asked of
/// first is its block's sender only within the share, so one peer's junk
/// can't put itself ahead of the honest peers on every want votes made,
/// each costing a request's timeout.
#[test]
fn a_sender_joining_vote_wants_is_asked_first_only_within_its_share() {
    let a = chain(1, 1..=5, None);
    let mut n = net(6);
    for b in &a[..4] {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a, (0, 0), true));
    n.run(100);
    let mut m = n.m.clone();
    for i in 0..32u64 {
        m.apply(n.now_ms, Event::Want { root: root(7, i), from: None });
    }
    assert_eq!(m.wants_first_of(&"j1".to_string()), 0);
    for i in 0..32u64 {
        m.apply(n.now_ms, Event::Want { root: root(7, i), from: Some("j1".into()) });
    }
    assert_eq!(m.wants_first_of(&"j1".to_string()), Cfg::default().max_wants_per_sender);
}

/// A block past this node's head's next one that the engine had no room
/// for asks its sender's status at once (`Behind`), not after
/// `status_idle_ms`; again only once `behind_ms` passed.
#[test]
fn a_block_past_the_heads_next_asks_its_senders_status() {
    let mut n = net(10);
    n.add_peer("o1", NetPeer::new(&[], (0, 0), true));
    n.add_peer("o2", NetPeer::new(&[], (0, 0), true));
    n.run(100);
    let fx = n.tick(1);
    assert!(!fx.iter().any(|f| matches!(f, Effect::Status { .. })), "statuses are fresh");
    let asked = |fx: &[Effect<String>]| -> Vec<String> {
        fx.iter()
            .filter_map(|f| match f {
                Effect::Status { peer, .. } => Some(peer.clone()),
                _ => None,
            })
            .collect()
    };
    let fx = n.tick(Cfg::default().behind_ms);
    assert!(asked(&fx).is_empty());
    n.queue.push_back(Event::Behind { peer: "o2".into() });
    let fx = n.run(100);
    assert_eq!(asked(&fx), vec!["o2".to_string()], "only the sender, at once");
    n.queue.push_back(Event::Behind { peer: "o2".into() });
    let fx = n.run(100);
    assert!(asked(&fx).is_empty(), "not again within behind_ms");
    let fx = n.tick(Cfg::default().behind_ms);
    assert!(asked(&fx).is_empty(), "no status interval is due");
    n.queue.push_back(Event::Behind { peer: "o2".into() });
    let fx = n.run(100);
    assert_eq!(asked(&fx), vec!["o2".to_string()], "again once behind_ms passed");
}

/// A bad copy of a wanted root charges its peer and asks another.
#[test]
fn a_bad_copy_asks_another_peer() {
    let a = chain(1, 1..=5, None);
    let mut n = net(6);
    for b in &a[..4] {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("a1", NetPeer::new(&a, (0, 0), true));
    n.add_peer("b1", NetPeer::new(&a, (0, 0), true));
    n.run(100);
    n.engine.bad_copy.insert(root(1, 5));
    n.queue.push_back(Event::Want { root: root(1, 5), from: None });
    let fx = n.run(1_000);
    let first = by_roots(&fx)[0].0.clone();
    assert_eq!(penalized(&fx)[0], (first.clone(), "a bad copy"));
    assert_ne!(by_roots(&fx)[1].0, first, "another peer is asked");
}

/// A block the engine refuses drops what waits on it.
#[test]
fn an_invalid_parent_drops_its_children() {
    let a = chain(1, 1..=12, None);
    let mut n = net(12);
    for b in &a[..10] {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.engine.invalid.insert(root(1, 11));
    n.add_peer("o1", NetPeer::new(&a, (0, 0), true));
    n.run(100);
    n.queue.push_back(Event::Orphan { peer: "o1".into(), block: a[11].clone() });
    let fx = n.run(100);
    assert!(fx.contains(&Effect::GaveUp { root: root(1, 12) }));
    assert_eq!(penalized(&fx), vec![("o1".to_string(), "an invalid block")]);
}

/// Illegal moves are reported and change nothing.
#[test]
fn illegal_moves() {
    let mut n = net(10);
    let mut never = NetPeer::new(&[], (0, 0), true);
    never.mode = Mode::Never;
    n.add_peer("o1", never);
    n.run(100);
    let before = n.m.clone();
    let fx = n.m.apply(n.now_ms - 1, Event::Tick);
    assert!(matches!(fx.as_slice(), [Effect::Illegal(Illegal::ClockBack { .. })]));
    let fx = n.m.apply(n.now_ms, Event::Answer { peer: "x".into(), id: 1, answer: Answer::Failed });
    assert!(matches!(fx.as_slice(), [Effect::Illegal(Illegal::WrongPeer { id: 1 })]));
    assert_eq!(n.m, before);
    let mut l = n.local();
    l.finalized_epoch = 5;
    n.m.apply(n.now_ms, Event::Local(l));
    let back = n.m.clone();
    l.finalized_epoch = 4;
    let fx = n.m.apply(n.now_ms, Event::Local(l));
    assert!(matches!(fx.as_slice(), [Effect::Illegal(Illegal::FinalizedBack { epoch: 4, was: 5 })]));
    assert_eq!(n.m, back);
}

/// A status that doesn't hold together is wrong.
#[test]
fn a_bad_status_is_wrong() {
    let mut n = net(10);
    let mut p = NetPeer::new(&[], (0, 0), true);
    p.status = Status { head_slot: 50, ..p.status };
    n.add_peer("o1", p);
    let fx = n.run(100);
    assert_eq!(penalized(&fx), vec![("o1".to_string(), "a head from the future")]);
    let _ = Outcome::Held;
}

/// Review H1: one peer's false finalized claim can't keep the node catching
/// up, and so not signing. Its head is level with this node's, so the
/// claimed block is asked of it by root; it can't give it, is charged once,
/// and its claims stop counting.
#[test]
fn a_false_finalized_claim_stops_counting() {
    let a = chain(1, 1..=100, None);
    let mut n = net(161);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let mut liar = NetPeer::new(&a, (2, 64), true);
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = root(0x77, 96);
    liar.status.finalized_slot = 96;
    n.add_peer("o1", liar);
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(10_000);
    for _ in 0..40 {
        fx.extend(n.tick(30_000));
    }
    assert!(!n.m.catching_up(), "following again");
    let p = penalized(&fx);
    assert_eq!(p, vec![("o1".to_string(), "a finalized block it can't give")], "charged once");
}

/// A true finalized claim is proven when its root is held, and charges no
/// one.
#[test]
fn a_true_finalized_claim_is_proven() {
    let a = chain(1, 1..=100, None);
    let mut n = net(161);
    n.add_peer("o1", NetPeer::new(&a, (3, 96), true));
    let mut fx = n.run(10_000);
    finalize(&mut n, 3, 96, 1);
    fx.extend(n.tick(1));
    assert!(penalized(&fx).is_empty());
    assert!(!n.m.catching_up());
    assert_eq!(n.engine.taken.len(), 100);
}

/// Review M-H2: a majority claim held by inbound peers alone doesn't stall
/// catch-up: while an outbound peer is ahead, the group is the outbound
/// peers' claim; the inbound peers' false claim is charged once the chain
/// passes it.
#[test]
fn an_inbound_majority_doesnt_stall_catch_up() {
    for statuses_first in [false, true] {
        let a = chain(1, 1..=300, None);
        let mut n = net(301);
        let inbound = |n: &mut Net| {
            for p in ["i1", "i2"] {
                let mut peer = NetPeer::new(&a, (5, 160), false);
                peer.status.finalized_epoch = 6;
                peer.status.finalized_root = root(0x77, 192);
                peer.status.finalized_slot = 192;
                n.add_peer(p, peer);
            }
        };
        if statuses_first {
            inbound(&mut n);
            n.add_peer("o1", NetPeer::new(&a, (5, 160), true));
        } else {
            n.add_peer("o1", NetPeer::new(&a, (5, 160), true));
            inbound(&mut n);
        }
        let mut fx = n.run(10_000);
        for _ in 0..40 {
            fx.extend(n.tick(30_000));
        }
        assert_eq!(n.engine.taken.len(), 300, "statuses first: {statuses_first}");
        let charged: Vec<String> = penalized(&fx).into_iter().map(|(p, _)| p).collect();
        assert_eq!(charged, vec!["i1".to_string(), "i2".to_string()], "the false claims");
    }
}

/// Review M3: an outbound sender that lacks the parent leaves it to an
/// inbound peer that holds it, and charges no one.
#[test]
fn a_parent_from_an_inbound_peer() {
    let a = chain(1, 1..=10, None);
    let mut n = net(11);
    for b in &a[..8] {
        n.engine.import(b);
    }
    let mut o = NetPeer::new(&a[..8], (0, 0), true);
    o.held.insert(a[9].root, a[9].clone());
    n.add_peer("o1", o);
    n.add_peer("i1", NetPeer::new(&a, (0, 0), false));
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(10_000);
    n.queue.push_back(Event::Orphan { peer: "o1".into(), block: a[9].clone() });
    fx.extend(n.run(10_000));
    let asked: Vec<String> =
        by_roots(&fx).into_iter().filter(|(_, r)| r.contains(&a[8].root)).map(|(p, _)| p).collect();
    assert_eq!(asked, vec!["o1".to_string(), "i1".to_string()]);
    assert!(penalized(&fx).is_empty());
    assert!(n.engine.known.contains_key(&a[9].root));
}

/// Review M4 and the shell's contract: a range whose outcomes don't all
/// come is handed over again after `request_ms`, from its first block with
/// none, so one lost outcome stalls nothing.
#[test]
fn a_lost_outcome_is_handed_over_again() {
    let a = chain(1, 1..=200, None);
    let mut n = net(225);
    n.outcomes = false;
    n.add_peer("o1", NetPeer::new(&a, (5, 160), true));
    let mut fx = n.run(10_000);
    assert_eq!(imports(&fx).len(), 64, "the first range");
    n.outcomes = true;
    fx.extend(n.tick(Cfg::default().request_ms));
    for _ in 0..20 {
        fx.extend(n.tick(30_000));
    }
    assert!(n.engine.known.contains_key(&root(1, 200)), "the sync completes");
    assert!(penalized(&fx).is_empty(), "a lost outcome charges no one");
}

/// A want from the engine, with the sender of the block that waits on it:
/// asked of the sender first, and on give-up the sender is charged once.
#[test]
fn a_want_with_its_sender() {
    let a = chain(1, 1..=12, None);
    let mut n = net(12);
    for b in &a[..10] {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut empty = NetPeer::new(&a, (0, 0), true);
    empty.held.clear();
    n.add_peer("o1", empty);
    n.run(1_000);
    n.queue.push_back(Event::Want { root: root(1, 11), from: Some("o1".into()) });
    let fx = n.run(1_000);
    assert_eq!(by_roots(&fx)[0], ("o1".to_string(), vec![root(1, 11)]));
    let fx = n.tick(Cfg::default().want_ms);
    assert_eq!(penalized(&fx), vec![("o1".to_string(), "a block whose parent no peer gave")]);
}

/// Mutant S8: two blocks from one sender waiting on one parent charge that
/// sender once when the parent is given up.
#[test]
fn giving_up_charges_each_sender_once() {
    let a = chain(1, 1..=11, None);
    let mut n = net(12);
    for b in &a[..9] {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut empty = NetPeer::new(&a, (0, 0), true);
    empty.held.clear();
    n.add_peer("o1", empty);
    n.run(1_000);
    let sibling = Block { root: root(2, 11), parent: root(1, 10), slot: 11, raw: vec![2] };
    n.queue.push_back(Event::Orphan { peer: "o1".into(), block: a[10].clone() });
    n.queue.push_back(Event::Orphan { peer: "o1".into(), block: sibling });
    n.run(1_000);
    assert_eq!(n.m.orphans(), 2);
    let fx = n.tick(Cfg::default().want_ms);
    assert_eq!(penalized(&fx).len(), 1, "{:?}", penalized(&fx));
    assert_eq!(fx.iter().filter(|f| matches!(f, Effect::GaveUp { .. })).count(), 2);
}

/// Mutant S9: a want is given up once exactly `want_tries` peers didn't
/// give it, before `want_ms`.
#[test]
fn a_want_is_given_up_after_want_tries_peers() {
    let tries = Cfg::default().want_tries;
    let a = chain(1, 1..=12, None);
    let mut n = net(12);
    for b in &a[..10] {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    for i in 0..tries {
        let mut empty = NetPeer::new(&a, (0, 0), true);
        empty.held.clear();
        n.add_peer(&format!("p{i}"), empty);
    }
    n.run(1_000);
    n.queue.push_back(Event::Orphan { peer: "p0".into(), block: a[11].clone() });
    let fx = n.run(1_000);
    assert_eq!(by_roots(&fx).len(), tries, "each peer asked once");
    let fx = n.tick(1);
    assert!(fx.contains(&Effect::GaveUp { root: root(1, 12) }), "given up at want_tries, before want_ms");
}

/// The walk's blocks go to the engine once the release chain is whole, so
/// catch-up asks only past them.
#[test]
fn the_walks_blocks_are_reused() {
    let a = chain(1, 1..=200, None);
    let mut n = release_net(201, &a, 150);
    let fx = n.run(10_000);
    let at = fx.iter().position(|f| matches!(f, Effect::ReleaseChain { .. })).unwrap();
    let after = ranges(&fx[at..]);
    assert!(after.iter().all(|(_, from, _)| *from > 150), "{after:?}");
    assert_eq!(n.engine.taken.len(), 200);
}

/// The walk keeps at most `walk_keep_bytes` of its lowest blocks; catch-up
/// fetches past them.
#[test]
fn the_walk_keeps_its_lowest_blocks_within_its_bound() {
    let a = chain(1, 1..=200, None);
    let r = Release { epoch: 3, root: root(1, 150), known: None };
    let cfg = Cfg { walk_keep_bytes: 8 * 40, ..Cfg::default() };
    let mut n = Net::new(cfg, Some(r), 201 * SLOT_MS);
    n.add_peer("o1", NetPeer::new(&a, (3, 150), true));
    let fx = n.run(10_000);
    let at = fx.iter().position(|f| matches!(f, Effect::ReleaseChain { .. })).unwrap();
    let Some(Effect::Import { blocks }) = fx[at..].iter().find(|f| matches!(f, Effect::Import { .. })) else {
        panic!("the walk's blocks")
    };
    assert_eq!(blocks.len(), 40, "8 bytes a block, 320 bytes kept");
    assert_eq!(blocks[0].slot, 1);
    assert_eq!(ranges(&fx[at..])[0].1, 41, "catch-up from past the kept blocks");
    assert_eq!(n.engine.taken.len(), 200);
}

/// The outbound peers' claim decides which chain catch-up's ranges come
/// from: two inbound peers that claim and serve a fork are outvoted by one
/// outbound peer, and every range up to the head is its. Once level, the
/// inbound peers' heads are on another branch, and their blocks are
/// fetched for fork choice to weigh (the sync review High 1); no one is charged.
#[test]
fn the_outbound_claim_decides_the_ranges() {
    let a = chain(1, 1..=300, None);
    let b = chain(2, 1..=300, None);
    let mut n = net(301);
    n.add_peer("o1", NetPeer::new(&a, (5, 160), true));
    for p in ["i1", "i2"] {
        n.add_peer(p, NetPeer::new(&b, (6, 192), false));
    }
    let mut fx = n.run(10_000);
    for _ in 0..40 {
        fx.extend(n.tick(30_000));
    }
    assert!(n.engine.taken[..300].iter().all(|r| r[0] == 1), "the outbound chain first, whole");
    assert!(n.engine.known.contains_key(&root(1, 300)));
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
}

/// Review P4b: 100 blocks held, finalized (2, 64), the clock at slot 111,
/// in epoch 3. A peer claiming epoch 3 finalized at slot 102, off the
/// chain, claims what the clock can't have reached (8.8's realized
/// checkpoints come two epochs late at the soonest): its status is refused
/// and charged, and the node follows on for 20 minutes.
#[test]
fn a_finalized_epoch_the_clock_cant_have_reached_is_refused() {
    let a = chain(1, 1..=100, None);
    let mut n = net(111);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let mut liar = NetPeer::new(&a, (2, 64), true);
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = root(0x77, 102);
    liar.status.finalized_slot = 102;
    liar.status.head_slot = 102;
    n.add_peer("o1", liar);
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(10_000);
    let mut caught_up = !n.m.catching_up();
    for _ in 0..40 {
        fx.extend(n.tick(30_000));
        caught_up &= !n.m.catching_up();
    }
    assert!(caught_up, "following throughout");
    let p = penalized(&fx);
    assert!(
        !p.is_empty() && p.iter().all(|x| *x == ("o1".to_string(), "a finalized epoch the clock can't have reached")),
        "{p:?}"
    );
}

/// Review High: a false finalized claim in empty slots. The clock at slot
/// 200 (epoch 6), so epoch 3 can be finalized; the liar's range covers
/// slots 65 to 102, empty past 100, its own claimed block at 102 among
/// them. It is asked for that block by root, can't give it, and is charged
/// once; the node stops catching up and signs, for 20 minutes.
#[test]
fn a_false_finalized_claim_in_empty_slots_is_asked_of_its_peer() {
    let a = chain(1, 1..=100, None);
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let mut liar = NetPeer::new(&a, (2, 64), true);
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = root(0x77, 102);
    liar.status.finalized_slot = 102;
    liar.status.head_slot = 102;
    n.add_peer("o1", liar);
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(10_000);
    for _ in 0..40 {
        fx.extend(n.tick(30_000));
    }
    assert!(!n.m.catching_up(), "following again");
    assert!(by_roots(&fx).contains(&("o1".to_string(), vec![root(0x77, 102)])), "asked of its own peer");
    assert_eq!(penalized(&fx), vec![("o1".to_string(), "a finalized block it can't give")], "charged once");
}

/// One peer's empty range falsifies no other peer's claim. The outbound
/// liar, asked first, serves its range empty, hiding blocks 101 to 110: its
/// head claim is unproven, uncharged, since a head can move back. Once the
/// stalled ranges start again, from the finalized block after `retry_ms`,
/// the honest peer serves them and the chain comes. No one is charged, and
/// both finalized claims, which name the same block, end held.
#[test]
fn an_empty_range_falsifies_no_other_peers_claim() {
    let a = chain(1, 1..=100, None);
    let mut full = a.clone();
    full.extend(chain(1, 101..=110, Some(&a[99])));
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let mut liar = NetPeer::new(&full, (3, 102), true);
    liar.mode = Mode::Empty;
    n.add_peer("a-liar", liar);
    n.add_peer("h-honest", NetPeer::new(&full, (3, 102), false));
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(10_000);
    for _ in 0..40 {
        fx.extend(n.tick(30_000));
    }
    let r = ranges(&fx);
    assert_eq!(r.first().map(|x| x.0.as_str()), Some("a-liar"), "the liar was asked first");
    assert!(r.iter().any(|x| x.0 == "h-honest"), "then the honest peer: {r:?}");
    assert!(n.engine.known.contains_key(&root(1, 110)), "the chain came");
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
    assert!(!n.m.catching_up());
}

/// Review High, its probe: 100 blocks held, finalized (2, 64),
/// the clock at slot 200, one honest peer level with this node, and an
/// inbound peer that answers statuses alone, claiming epoch 3 finalized at
/// block 96, which this node holds, its head level. The shell says the
/// block is held with the status, so nothing is asked of that peer but
/// statuses: the node follows in every half-minute of an hour (the bound:
/// none catching up), and no one is charged.
#[test]
fn a_status_only_peer_claiming_a_held_block_keeps_no_one_catching_up() {
    let a = chain(1, 1..=100, None);
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.add_peer("h", NetPeer::new(&a, (2, 64), true));
    let mut talker = NetPeer::new(&a, (3, 96), false);
    talker.mode = Mode::Talker;
    n.add_peer("i1", talker);
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(10_000);
    assert!(!n.m.catching_up());
    for _ in 0..120 {
        fx.extend(n.tick(30_000));
        assert!(!n.m.catching_up(), "following in every half-minute");
    }
    assert!(ranges(&fx).is_empty() && by_roots(&fx).is_empty(), "nothing asked of anyone but statuses");
    assert!(penalized(&fx).is_empty());
}

/// The same peer claiming a block this node doesn't hold: it is asked for
/// the block by root, never answers, and keeps the node catching up in no
/// half-minute, since only a block it gave would show this node lacks one.
/// Its statuses don't wipe its failed requests, so it rests after
/// `fails_to_rest` of them.
#[test]
fn a_status_only_peer_claiming_an_unheld_block_keeps_no_one_catching_up() {
    let a = chain(1, 1..=100, None);
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let mut talker = NetPeer::new(&a, (2, 64), false);
    talker.status.finalized_epoch = 3;
    talker.status.finalized_root = root(0x77, 96);
    talker.status.finalized_slot = 96;
    talker.mode = Mode::Talker;
    n.add_peer("i1", talker);
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(10_000);
    assert!(!n.m.catching_up());
    for _ in 0..120 {
        fx.extend(n.tick(30_000));
        assert!(!n.m.catching_up(), "following in every half-minute");
    }
    let asked = by_roots(&fx).len();
    // Three failed asks rest it for ten minutes: at most about four
    // rounds of three in the hour.
    assert!((1..=12).contains(&asked), "asked {asked} times by root");
    assert!(ranges(&fx).is_empty());
}

/// A finalized block given by root whose parent this node lacks is held
/// while its parent is asked of the same peer, then held by the engine,
/// which proves the claim; no one is charged.
#[test]
fn a_finalized_block_given_by_root_brings_its_parent() {
    let a = chain(1, 1..=100, None);
    let mut full = a.clone();
    full.extend(chain(1, 101..=102, Some(&a[99])));
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.add_peer("h", NetPeer::new(&full, (3, 102), true));
    n.queue.push_back(Event::Local(n.local()));
    let fx = n.run(10_000);
    let asked: Vec<Vec<B32>> = by_roots(&fx).into_iter().map(|(_, r)| r).collect();
    assert_eq!(asked[..2], [vec![root(1, 102)], vec![root(1, 101)]]);
    assert!(n.engine.known.contains_key(&root(1, 102)));
    assert!(penalized(&fx).is_empty());
}

/// Review Medium: a proof this node's own bounds refuse is no false claim.
/// The block given by root waits on a parent this node lacks, and no block
/// may be held for its parent (`max_orphans_per_peer` 0). The peer shows it
/// has blocks this node lacks, so the node fetches by range from it, with
/// no pause: a finality claim pauses nothing (DESIGN-sync-claims 3). The
/// chain comes, and no one is charged.
#[test]
fn a_proof_the_bounds_refuse_is_no_false_claim() {
    let a = chain(1, 1..=100, None);
    let mut full = a.clone();
    full.extend(chain(1, 101..=102, Some(&a[99])));
    let cfg = Cfg { max_orphans_per_peer: 0, ..Cfg::default() };
    let mut n = Net::new(cfg, None, 200 * SLOT_MS);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.add_peer("h", NetPeer::new(&full, (3, 102), true));
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(10_000);
    for _ in 0..10 {
        fx.extend(n.tick(30_000));
    }
    assert!(!fx.contains(&Effect::CatchingUp { on: true }), "a finality claim pauses nothing");
    assert!(!ranges(&fx).is_empty() && ranges(&fx).iter().all(|x| x.0 == "h"), "{:?}", ranges(&fx));
    assert!(n.engine.known.contains_key(&root(1, 102)), "the chain came");
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
    assert!(!n.m.catching_up() && !n.m.fetching());
}

/// Review Low: the epoch bound has the head check's slot of slack. At slot
/// 127, the last of epoch 3, a peer's clock may be in slot 128, epoch 4,
/// where epoch 2 can be final: its status is taken. At slot 126 it isn't.
#[test]
fn the_epoch_bound_has_a_slot_of_slack() {
    for (now, taken) in [(127, true), (126, false)] {
        let a = chain(1, 1..=100, None);
        let mut n = net(now);
        for b in &a {
            n.engine.import(b);
        }
        finalize(&mut n, 1, 32, 1);
        n.add_peer("o1", NetPeer::new(&a, (2, 64), true));
        n.queue.push_back(Event::Local(n.local()));
        let fx = n.run(10_000);
        let refused = penalized(&fx).contains(&("o1".to_string(), "a finalized epoch the clock can't have reached"));
        assert_eq!(refused, !taken, "slot {now}");
    }
}

/// Review: a block given by root as a claim's proof that the engine finds
/// invalid makes the claim false, and charges its peer once.
#[test]
fn an_invalid_proof_voids_the_claim() {
    let a = chain(1, 1..=100, None);
    let bad = Block { root: root(0x66, 96), parent: a[94].root, slot: 96, raw: vec![6; 8] };
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.engine.invalid.insert(bad.root);
    let mut liar = NetPeer::new(&a, (2, 64), true);
    liar.held.insert(bad.root, bad.clone());
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = bad.root;
    liar.status.finalized_slot = 96;
    n.add_peer("o1", liar);
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(10_000);
    for _ in 0..10 {
        fx.extend(n.tick(30_000));
        assert!(!n.m.catching_up());
    }
    assert_eq!(by_roots(&fx), vec![("o1".to_string(), vec![bad.root])], "asked once");
    assert_eq!(penalized(&fx), vec![("o1".to_string(), "an invalid block")]);
}

/// Review Medium, its probe: an outbound liar claims (6, 160) and answers
/// every range empty, hiding blocks 101 to 250; the honest inbound peer
/// claims (6, 192); the clock at slot 300. The liar's head claim goes
/// unproven, the ranges start again, the honest peer serves them, and the
/// chain comes; the honest peer is never charged, and the node follows at
/// the chain's head.
#[test]
fn a_hidden_gap_wider_than_orphan_reach_still_comes() {
    let a = chain(1, 1..=250, None);
    let mut n = net(300);
    for b in &a[..100] {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let mut liar = NetPeer::new(&a, (6, 160), true);
    liar.mode = Mode::Empty;
    n.add_peer("a-liar", liar);
    n.add_peer("h-honest", NetPeer::new(&a, (6, 192), false));
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(100_000);
    for _ in 0..40 {
        fx.extend(n.tick(30_000));
    }
    assert!(n.engine.known.contains_key(&root(1, 250)), "the chain came");
    assert!(penalized(&fx).iter().all(|(p, _)| p != "h-honest"), "{:?}", penalized(&fx));
    assert!(!n.m.catching_up());
    assert_eq!(n.local().head_slot, 250);
}

/// Review Low, its case: this node's clock at slot 159, an honest peer's at
/// 160, the first slot of epoch 5, with epoch 3 finalized: taken.
#[test]
fn a_peer_one_slot_ahead_with_a_new_finality_is_taken() {
    let a = chain(1, 1..=100, None);
    let mut n = net(159);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.add_peer("o1", NetPeer::new(&a, (3, 96), true));
    n.queue.push_back(Event::Local(n.local()));
    let fx = n.run(10_000);
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
}

// ---- review draft B on draft C: claims that must not keep a node
// catching up. Each test states its bound. The ones marked RED fail at
// draft C and name the finding (REVIEW-H12-sync-draft C.md).

/// Half-minutes the stuck-case tests run: two hours.
const STUCK_TICKS: u64 = 240;
/// The most half-minutes a false claim may keep the node catching up over
/// those two hours: 8 minutes, about two request_ms rounds and slack.
const STUCK_BOUND: u64 = 16;

/// 100 blocks held, finalized (2, 64), the clock at slot 200 (epoch 6, so
/// epoch 3 can be final), one level honest peer, and an inbound liar
/// claiming epoch 3 at fork block 96 (a fork from 94). The liar holds 96,
/// not 95, so it gives the claimed block by root and withholds its parent.
fn fork_liar(mode: Mode) -> (Net, Vec<Block>) {
    let a = chain(1, 1..=100, None);
    let fork = chain(2, 95..=96, Some(&a[93]));
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.add_peer("h-honest", NetPeer::new(&a, (2, 64), true));
    let mut liar = NetPeer::new(&a, (2, 64), false);
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = fork[1].root;
    liar.status.finalized_slot = 96;
    liar.held.insert(fork[1].root, fork[1].clone());
    liar.mode = mode;
    n.add_peer("i-liar", liar);
    n.queue.push_back(Event::Local(n.local()));
    (n, fork)
}

/// Runs `ticks` ticks of 30 s, `each` before each: the half-minutes the
/// node was catching up after a tick, and every effect.
fn catching_up_for(n: &mut Net, ticks: u64, mut each: impl FnMut(&mut Net, u64)) -> (u64, Vec<Effect<String>>) {
    let mut fx = n.run(100_000);
    let mut catching = 0;
    for i in 0..ticks {
        each(n, i);
        fx.extend(n.tick(30_000));
        if n.m.catching_up() {
            catching += 1;
        }
    }
    (catching, fx)
}

fn stuck_report(catching: u64, fx: &[Effect<String>]) -> String {
    let mut ranged: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (p, _, _) in ranges(fx) {
        *ranged.entry(p).or_default() += 1;
    }
    format!("catching up {catching} half-minutes; penalized {:?}; ranges by peer {ranged:?}", penalized(fx))
}

/// RED (review High, W4): a liar that gives its claimed fork
/// block by root, withholds the parent and never answers a range keeps the
/// node catching up, so not signing, about 40% of the time. Bound: at most
/// STUCK_BOUND half-minutes catching up in two hours; the liar charged; the
/// honest peer not.
#[test]
fn w4_a_claim_whose_block_has_no_parent_given_doesnt_keep_the_node_catching_up() {
    let (mut n, _) = fork_liar(Mode::RootsOnly);
    let (catching, fx) = catching_up_for(&mut n, STUCK_TICKS, |_, _| {});
    let report = stuck_report(catching, &fx);
    assert!(catching <= STUCK_BOUND, "{report}");
    assert!(penalized(&fx).iter().any(|(p, _)| p == "i-liar"), "the liar charged: {report}");
    assert!(penalized(&fx).iter().all(|(p, _)| p != "h-honest"), "{report}");
}

/// RED (review High, W5): W4, with a want with no sender every
/// 90 s (a root that verified votes name and no peer has), as a live node
/// has. The liar's empty by-root answers reset its failed count, so it
/// never rests: catching up all the time. Bound as W4.
#[test]
fn w5_by_root_answers_dont_keep_a_range_failing_claimant_counting() {
    let (mut n, _) = fork_liar(Mode::RootsOnly);
    let (catching, fx) = catching_up_for(&mut n, STUCK_TICKS, |n, i| {
        if i % 3 == 0 {
            n.queue.push_back(Event::Want { root: root(0x55, 1_000 + i), from: None });
        }
    });
    let report = stuck_report(catching, &fx);
    assert!(catching <= STUCK_BOUND, "{report}");
    assert!(penalized(&fx).iter().all(|(p, _)| p != "h-honest"), "{report}");
}

/// RED (review High, W6): the liar alternates request kinds:
/// it fails each range at once and answers each by-root request (a want
/// with no sender every 30 s). Bound as W4.
#[test]
fn w6_a_claimant_alternating_request_kinds_doesnt_keep_the_node_catching_up() {
    let (mut n, _) = fork_liar(Mode::FailRanges);
    let (catching, fx) = catching_up_for(&mut n, STUCK_TICKS, |n, i| {
        n.queue.push_back(Event::Want { root: root(0x56, 1_000 + i), from: None });
    });
    let report = stuck_report(catching, &fx);
    assert!(catching <= STUCK_BOUND, "{report}");
    assert!(penalized(&fx).iter().all(|(p, _)| p != "h-honest"), "{report}");
}

/// RED (review High, W7): W4's liar reconnects every 8
/// minutes. Down forgets a peer's fails, rest, false claim and given block,
/// so a rule kept per peer is reset each time: the claimed root has to be
/// remembered. Bound as W4, over the whole two hours.
#[test]
fn w7_a_reconnecting_claimant_doesnt_keep_the_node_catching_up() {
    let (mut n, _) = fork_liar(Mode::RootsOnly);
    let (catching, fx) = catching_up_for(&mut n, STUCK_TICKS, |n, i| {
        if i > 0 && i % 16 == 0 {
            n.queue.push_back(Event::Down { peer: "i-liar".into() });
            n.queue.push_back(Event::Up { peer: "i-liar".into(), outbound: false });
        }
    });
    let report = stuck_report(catching, &fx);
    assert!(catching <= STUCK_BOUND, "{report}");
}

/// Kills M2b: a claim of this node's own head, at a later epoch, is held
/// whatever the shell says. Bound: no by-root request, and not catching up,
/// in 20 minutes.
#[test]
fn a_claim_of_our_head_is_held_whatever_the_shell_says() {
    let a = chain(1, 1..=100, None);
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let mut p = NetPeer::new(&a, (2, 64), true);
    p.status.finalized_epoch = 3;
    p.status.finalized_root = a[99].root;
    p.status.finalized_slot = 100;
    p.mode = Mode::Unheld;
    n.add_peer("o1", p);
    n.queue.push_back(Event::Local(n.local()));
    let (catching, fx) = catching_up_for(&mut n, 40, |_, _| {});
    assert_eq!(catching, 0);
    assert!(by_roots(&fx).is_empty(), "{:?}", by_roots(&fx));
}

/// Kills M2: the same with this node's own finalized block.
#[test]
fn a_claim_of_our_finalized_block_is_held_whatever_the_shell_says() {
    let a = chain(1, 1..=100, None);
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let mut p = NetPeer::new(&a, (2, 64), true);
    p.status.finalized_epoch = 3;
    p.mode = Mode::Unheld;
    n.add_peer("o1", p);
    n.queue.push_back(Event::Local(n.local()));
    let (catching, fx) = catching_up_for(&mut n, 40, |_, _| {});
    assert_eq!(catching, 0);
    assert!(by_roots(&fx).is_empty(), "{:?}", by_roots(&fx));
}

/// Kills M6: a bad copy of the claimed block proves nothing. The liar gives
/// a bad copy, is charged and rests, and from then on answers statuses
/// alone, so it can't prove the claim again. Bound: not catching up in an
/// hour, after its rest too; the liar charged for the bad copy.
#[test]
fn a_bad_copy_of_a_claimed_block_never_counts() {
    let (mut n, fork) = fork_liar(Mode::RootsOnly);
    n.engine.bad_copy.insert(fork[1].root);
    let (catching, fx) = catching_up_for(&mut n, 120, |n, i| {
        if i == 1 {
            n.peers.get_mut("i-liar").unwrap().mode = Mode::Talker;
        }
    });
    assert_eq!(catching, 0, "{}", stuck_report(catching, &fx));
    assert!(penalized(&fx).iter().any(|(p, w)| p == "i-liar" && *w == "a bad copy"), "{:?}", penalized(&fx));
}

/// Kills M7: once this node's own finality reaches the claimed block, the
/// claim holds and nothing is left to fetch. The peer claims epoch 4 at the
/// fork block 96 (epoch 4's checkpoint is 96 again when epoch 4 has no
/// block); the fork comes to the engine another way and this node
/// finalizes it as epoch 3's checkpoint. Bound: at that Local update the
/// fetch ends, before any new status; duties never paused.
#[test]
fn finality_reaching_a_claimed_block_ends_its_fetch() {
    let (mut n, fork) = fork_liar(Mode::RootsOnly);
    n.peers.get_mut("i-liar").unwrap().status.finalized_epoch = 4;
    // Two ticks, inside the parent's want: four would see it given up,
    // which ends the window the other way.
    let (catching, _) = catching_up_for(&mut n, 2, |_, _| {});
    assert!(catching == 0 && n.m.fetching(), "the given block is fetched toward, with no pause");
    n.engine.import(&fork[0]);
    n.engine.import(&fork[1]);
    finalize(&mut n, 3, 96, 2);
    n.queue.push_back(Event::Local(n.local()));
    n.run(100_000);
    assert!(!n.m.fetching(), "our finalized block is the claim");
}

/// The window's time alone: the given block can't be chased, this node's
/// bounds holding no block for its parent (`max_orphans_per_peer` 0), and
/// the liar serves no range. The claim is fetched toward for `claim_ms`
/// with no pause; the window then closes judging no one (a timeout is no
/// failure), and the root is asked again only four `claim_ms` after it
/// closed. Bound over two hours: at most one window each five `claim_ms`,
/// each at most `claim_ms` long.
#[test]
fn the_window_alone_ends_a_claim_the_bounds_cant_chase() {
    let cfg = Cfg { max_orphans_per_peer: 0, ..Cfg::default() };
    let mut n = Net::new(cfg, None, 200 * SLOT_MS);
    let a = chain(1, 1..=100, None);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let fork = chain(2, 95..=96, Some(&a[93]));
    let mut liar = NetPeer::new(&a, (2, 64), false);
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = fork[1].root;
    liar.status.finalized_slot = 96;
    liar.held.insert(fork[1].root, fork[1].clone());
    liar.mode = Mode::RootsOnly;
    n.add_peer("i-liar", liar);
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(100_000);
    let asked = |f: &[Effect<String>]| by_roots(f).iter().filter(|(_, r)| r.contains(&fork[1].root)).count();
    let mut asks = vec![0u64; asked(&fx)];
    let mut fetching = 0;
    for i in 1..=STUCK_TICKS {
        let f = n.tick(30_000);
        asks.extend(std::iter::repeat_n(i, asked(&f)));
        fetching += u64::from(n.m.fetching());
        assert!(!n.m.catching_up(), "a finality claim pauses nothing");
        fx.extend(f);
    }
    let window = cfg.claim_ms / 30_000;
    assert!(asks.windows(2).all(|w| w[1] - w[0] >= 5 * window), "asked at {asks:?}");
    let windows = asks.len() as u64;
    assert!((2..=STUCK_TICKS / (5 * window) + 1).contains(&windows), "asked at {asks:?}");
    assert!(fetching <= windows * window, "fetching {fetching} half-minutes for {windows} windows");
    assert!(penalized(&fx).iter().all(|(_, w)| *w != "a finalized block it can't give"), "{:?}", penalized(&fx));
}

/// A rest outlives a reconnect: a peer rested for a garbled answer that
/// goes and comes back is asked nothing until its rest ends.
#[test]
fn a_rest_outlives_a_reconnect() {
    let a = chain(1, 1..=50, None);
    let mut n = net(97);
    let mut bad = NetPeer::new(&a, (1, 32), true);
    bad.mode = Mode::Garbled;
    n.add_peer("o1", bad);
    let fx = n.run(10_000);
    assert_eq!(penalized(&fx).len(), 1, "{:?}", penalized(&fx));
    n.peers.get_mut("o1").unwrap().mode = Mode::Honest;
    n.queue.push_back(Event::Down { peer: "o1".into() });
    n.queue.push_back(Event::Up { peer: "o1".into(), outbound: true });
    let fx = n.run(10_000);
    assert!(
        fx.iter().all(|f| !matches!(f, Effect::Status { .. } | Effect::Range { .. })),
        "asked while resting: {fx:?}"
    );
    let fx = n.tick(Cfg::default().rest_ms);
    assert!(fx.iter().any(|f| matches!(f, Effect::Status { .. })), "asked once the rest ends");
}

/// Failures are counted per kind: a peer whose ranges fail rests after
/// `fails_to_rest` of them, though it answers every status and request by
/// root in between.
#[test]
fn failures_are_counted_per_kind() {
    let a = chain(1, 1..=50, None);
    let mut n = net(97);
    let mut p = NetPeer::new(&a, (1, 32), true);
    p.mode = Mode::FailRanges;
    n.add_peer("o1", p);
    let mut fx = n.run(10_000);
    for i in 0..20 {
        n.queue.push_back(Event::Want { root: root(0xAB, 60 + i), from: None });
        fx.extend(n.tick(Cfg::default().retry_ms));
    }
    let asked = ranges(&fx).len();
    assert_eq!(asked, Cfg::default().fails_to_rest as usize, "rested after {asked} failed ranges");
}

/// A given block dropped for want of its parent closes its window as soon
/// as the parent's want is given up, before `claim_ms`: with `want_ms`
/// 30 s, the claim is fetched toward for at most two half-minutes, with no
/// pause. The liar, whose own block's parent no peer gave, is charged,
/// rested and its claim marked: it isn't asked for that root again within
/// the mark's hour.
#[test]
fn a_dropped_proof_ends_its_claim_before_the_deadline() {
    let a = chain(1, 1..=100, None);
    let fork = chain(2, 95..=96, Some(&a[93]));
    let cfg = Cfg { want_ms: 30_000, ..Cfg::default() };
    let mut n = Net::new(cfg, None, 200 * SLOT_MS);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let mut liar = NetPeer::new(&a, (2, 64), false);
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = fork[1].root;
    liar.status.finalized_slot = 96;
    liar.held.insert(fork[1].root, fork[1].clone());
    liar.mode = Mode::RootsOnly;
    n.add_peer("i-liar", liar);
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(100_000);
    let mut fetching = 0;
    for _ in 0..40 {
        fx.extend(n.tick(30_000));
        fetching += u64::from(n.m.fetching());
        assert!(!n.m.catching_up(), "a finality claim pauses nothing");
    }
    assert!(fetching <= 2, "fetching {fetching} half-minutes");
    assert!(fx.contains(&Effect::GaveUp { root: fork[1].root }));
    assert!(
        penalized(&fx).contains(&("i-liar".to_string(), "a block whose parent no peer gave")),
        "{:?}",
        penalized(&fx)
    );
    let asks = by_roots(&fx).iter().filter(|(_, r)| r.contains(&fork[1].root)).count();
    assert_eq!(asks, 1, "asked once in the mark's hour");
}

/// H4's NoRoom (review draft D): an answer this node had no room for is
/// asked again of the same peer, with no failure: three at once, then one
/// each `retry_ms`. A flood of ten rests and charges no one, the re-asks
/// stay within that bound, and once the room is back the chain comes.
#[test]
fn answers_lost_for_room_are_asked_again_within_a_bound() {
    let a = chain(1, 1..=50, None);
    let mut n = net(97);
    let mut p = NetPeer::new(&a, (1, 32), true);
    p.mode = Mode::RootsOnly;
    n.add_peer("o1", p);
    let mut fx = n.run(10_000);
    let first = ranges(&fx).len();
    // Ten answers lost in a row: each re-ask is answered lost at once.
    let mut lost = 0;
    while lost < 10 {
        for id in std::mem::take(&mut n.pending) {
            n.queue.push_back(Event::Answer { peer: "o1".into(), id, answer: Answer::Lost });
            lost += 1;
        }
        fx.extend(n.run(10_000));
        if n.pending.is_empty() {
            fx.extend(n.tick(Cfg::default().retry_ms));
        }
    }
    let asked: Vec<(String, u64, u16)> = ranges(&fx);
    assert!(asked.iter().all(|r| r.0 == "o1"), "the same peer: {asked:?}");
    assert_eq!(asked.len(), first + 10, "one re-ask a lost answer");
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
    // The room is back: the range is served, and nothing rested the peer.
    n.peers.get_mut("o1").unwrap().mode = Mode::Honest;
    for id in std::mem::take(&mut n.pending) {
        let blocks = a.clone();
        n.queue.push_back(Event::Answer { peer: "o1".into(), id, answer: Answer::Blocks(blocks) });
    }
    fx.extend(n.run(10_000));
    for _ in 0..4 {
        fx.extend(n.tick(Cfg::default().retry_ms));
    }
    assert!(n.engine.known.contains_key(&root(1, 50)), "the chain came");
    assert!(penalized(&fx).is_empty());
}

/// The bound on re-asks: past three lost in a row, a re-ask waits
/// `retry_ms`, so within one instant only the three come.
#[test]
fn lost_answers_past_three_wait_retry_ms() {
    let a = chain(1, 1..=50, None);
    let mut n = net(97);
    let mut p = NetPeer::new(&a, (1, 32), true);
    p.mode = Mode::RootsOnly;
    n.add_peer("o1", p);
    let fx = n.run(10_000);
    let first = ranges(&fx).len();
    let mut now_fx = Vec::new();
    for _ in 0..6 {
        for id in std::mem::take(&mut n.pending) {
            n.queue.push_back(Event::Answer { peer: "o1".into(), id, answer: Answer::Lost });
        }
        now_fx.extend(n.run(10_000));
    }
    assert_eq!(ranges(&now_fx).len(), 3, "three at once, then the wait");
    let later = n.tick(Cfg::default().retry_ms);
    assert_eq!(ranges(&later).len(), 1, "one more after retry_ms");
    assert_eq!(first, 1);
}

// ---- DESIGN-sync-claims.md 5: the probes ------------------------------
//
// Each states its bound, from the invariants of section 2, and its
// must-fail: the rule that fails it, checked by mutation (H12's report).

use sync_util::{BLOCK_BYTES, BRIDGE_TIMEOUT_MS, RTT_MS};

/// The pause a process start may have: the L invariant's 180 s.
const START_PAUSE_MS: u64 = 180_000;
/// The probes' span: two hours, sampled every 5 s.
const PROBE_MS: u64 = 7_200_000;
const SAMPLE_MS: u64 = 5_000;

/// Runs `total` ms in samples of [`SAMPLE_MS`], `each` before each with
/// the ms since the start: the samples (ms since the start) when duties
/// were paused, and every effect.
fn paused_samples(n: &mut Net, total: u64, mut each: impl FnMut(&mut Net, u64)) -> (Vec<u64>, Vec<Effect<String>>) {
    let mut fx = n.run(100_000);
    n.feed_follow();
    let mut paused = Vec::new();
    let mut t = 0;
    while t < total {
        each(n, t);
        fx.extend(n.advance(SAMPLE_MS));
        t += SAMPLE_MS;
        if n.paused() {
            paused.push(t);
        }
    }
    (paused, fx)
}

/// L1: finality-only claims never pause duties, over two hours. W4: an
/// inbound liar claims epoch 3 at a fork block it gives by root,
/// withholding the parent, and serves no range. W5: the same, with a
/// vote-named want every 90 s. W8: the liar claims a new fork root every 5
/// minutes. W8b: W8, reconnecting every minute. Paused in no sample; the
/// honest peer never charged. Must-fail: finality claims on the gate.
#[test]
fn l1_finality_only_claims_never_pause_duties() {
    let a = chain(1, 1..=100, None);
    for case in ["w4", "w5", "w8", "w8b"] {
        let (mut n, _) = fork_liar(Mode::RootsOnly);
        n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
        let (paused, fx) = paused_samples(&mut n, PROBE_MS, |n, t| {
            if case == "w5" && t % 90_000 == 0 {
                n.queue.push_back(Event::Want { root: root(0x55, 1_000 + t / 1_000), from: None });
            }
            if (case == "w8" || case == "w8b") && t > 0 && t % 300_000 == 0 {
                let f = chain(10 + (t / 300_000) as u8, 95..=96, Some(&a[93]));
                let liar = n.peers.get_mut("i-liar").unwrap();
                liar.status.finalized_root = f[1].root;
                liar.held.insert(f[1].root, f[1].clone());
            }
            if case == "w8b" && t > 0 && t % 60_000 == 0 {
                n.queue.push_back(Event::Down { peer: "i-liar".into() });
                n.queue.push_back(Event::Up { peer: "i-liar".into(), outbound: false });
            }
        });
        assert!(paused.is_empty(), "{case}: paused at {paused:?}; {}", stuck_report(0, &fx));
        assert!(by_roots(&fx).iter().any(|(p, _)| p == "i-liar"), "{case}: the claim was fetched");
        assert!(penalized(&fx).iter().all(|(p, _)| p != "h-honest"), "{case}: {:?}", penalized(&fx));
    }
}

/// L2 and L3's network: k liars, inbound or outbound, each claiming a head
/// 500 slots ahead, at the clock, and answering every range empty, never
/// (the bridge's 65 s timeout) or after 50 s, reconnecting every minute.
/// The samples paused, and every effect.
fn head_liars(k: usize, outbound: bool, how: &str) -> (Vec<u64>, Vec<Effect<String>>) {
    let a = chain(1, 1..=100, None);
    let mut n = net(600);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let names: Vec<String> = (0..k).map(|i| format!("liar{i:02}")).collect();
    for name in &names {
        let mut p = NetPeer::new(&a, (0, 0), outbound);
        p.status.head_slot = 600;
        p.status.head_root = root(9, 600);
        p.mode = if how == "never" { Mode::RootsOnly } else { Mode::Empty };
        if how == "slow" {
            p.delay_ms = 50_000;
        }
        n.add_peer(name, p);
    }
    paused_samples(&mut n, PROBE_MS, |n, t| {
        if t > 0 && t % 60_000 == 0 {
            for name in &names {
                n.queue.push_back(Event::Down { peer: name.clone() });
                n.queue.push_back(Event::Up { peer: name.clone(), outbound });
            }
        }
    })
}

/// L2: 1, 4 and 32 inbound head liars, each way of answering. Duties pause
/// at most 180 s in two hours, none of it after the first 180 s.
/// Must-fail: draft E's head rule (a head claim pauses until the
/// claimant's ranges fail, and a reconnect forgets that).
#[test]
fn l2_inbound_head_liars_pause_duties_only_at_the_start() {
    for k in [1, 4, 32] {
        for how in ["empty", "never", "slow"] {
            let (paused, fx) = head_liars(k, false, how);
            let ms = paused.len() as u64 * SAMPLE_MS;
            assert!(ms <= START_PAUSE_MS, "k {k}, {how}: paused {ms} ms, at {paused:?}");
            assert!(paused.iter().all(|t| *t <= START_PAUSE_MS), "k {k}, {how}: paused at {paused:?}");
            assert!(!ranges(&fx).is_empty(), "k {k}, {how}: the claims were fetched");
        }
    }
}

/// L3: L2 from one outbound liar.
#[test]
fn l3_an_outbound_head_liar_pauses_duties_only_at_the_start() {
    for how in ["empty", "never", "slow"] {
        let (paused, _) = head_liars(1, true, how);
        let ms = paused.len() as u64 * SAMPLE_MS;
        assert!(ms <= START_PAUSE_MS, "{how}: paused {ms} ms, at {paused:?}");
        assert!(paused.iter().all(|t| *t <= START_PAUSE_MS), "{how}: paused at {paused:?}");
    }
}

/// L4: a lone peer whose statuses are refused (a head from the future) is
/// charged and rested, and counts as no peer: the node follows alone 60 s
/// after it starts. With a trusted peer that then goes, the node follows
/// on within 60 s of it going. Must-fail: refused peers counted for
/// `alone` (follow's `peers` from every peer up).
#[test]
fn l4_a_lone_refused_liar_keeps_no_node_from_following() {
    let a = chain(1, 1..=100, None);
    let future = || {
        let mut p = NetPeer::new(&a, (0, 0), false);
        p.status.head_slot = 10_000;
        p
    };
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("i-liar", future());
    let (paused, fx) = paused_samples(&mut n, 600_000, |_, _| {});
    assert!(paused.iter().all(|t| *t <= 60_000), "paused at {paused:?}");
    assert!(penalized(&fx).iter().any(|(p, _)| p == "i-liar"), "refused and charged");
    assert_eq!(n.m.trusted_peers(), 0);
    // A trusted peer beside it, which goes after five minutes.
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("h-honest", NetPeer::new(&a, (0, 0), true));
    n.add_peer("i-liar", future());
    let (paused, _) = paused_samples(&mut n, 900_000, |n, t| {
        if t == 300_000 {
            n.queue.push_back(Event::Down { peer: "h-honest".into() });
        }
    });
    assert!(paused.iter().all(|t| *t <= 60_000 || (300_000..=360_000).contains(t)), "paused at {paused:?}");
}

/// L5: a faulty proposer drip-feeds its own valid blocks past this node's
/// head, one each 10 minutes, claiming a head 500 slots ahead; a range with
/// no block it revealed it never answers, so its claim is never shown
/// false. Each block moves the head, and duties pause at most
/// `grace_slots` for each, beyond the start's 180 s. Must-fail: an import
/// that moved the head pausing with no time bound while its peer claims
/// more.
#[test]
fn l5_a_drip_fed_chain_pauses_at_most_grace_slots_a_block() {
    let a = chain(1, 1..=100, None);
    let mut full = a.clone();
    full.extend(chain(4, 101..=112, Some(&a[99])));
    let mut n = net(600);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&full, (0, 0), false);
    p.status.head_slot = 600;
    p.status.head_root = root(9, 600);
    p.reveal = Some(100);
    p.mode = Mode::Withhold;
    n.add_peer("i-proposer", p);
    let (paused, _) = paused_samples(&mut n, PROBE_MS, |n, t| {
        if t > 0 && t % 600_000 == 0 {
            n.peers.get_mut("i-proposer").unwrap().reveal = Some(100 + t / 600_000);
        }
    });
    let moved = n.local().head_slot - 100;
    let late = paused.iter().filter(|t| **t > START_PAUSE_MS).count() as u64 * SAMPLE_MS;
    let all = paused.len() as u64 * SAMPLE_MS;
    let grace = Cfg::default().grace_slots * SLOT_MS;
    assert!(moved >= 5, "the drip came: head {}", n.local().head_slot);
    assert!(late <= moved * grace, "paused {late} ms past the start for {moved} blocks, at {paused:?}");
    assert!(all <= START_PAUSE_MS + moved * grace, "paused {all} ms for {moved} blocks");
}

/// The time T of DESIGN-sync-claims 2 for `blocks` blocks from one peer at
/// `rate` B/s: their bytes at the rate, one request timeout, and a round
/// trip an answer (at most 64 blocks an answer).
fn t_bound(blocks: u64, rate: u64) -> u64 {
    blocks * BLOCK_BYTES * 1000 / rate + BRIDGE_TIMEOUT_MS + blocks.div_ceil(64) * RTT_MS
}

/// Advances `n` in samples until it holds `root` or `limit` ms pass: the
/// ms it took, and every effect.
fn until_held(
    n: &mut Net,
    target: B32,
    limit: u64,
    mut each: impl FnMut(&mut Net, u64),
) -> (Option<u64>, Vec<Effect<String>>) {
    let mut fx = n.run(100_000);
    let mut t = 0;
    while t < limit {
        each(n, t);
        fx.extend(n.advance(SAMPLE_MS));
        t += SAMPLE_MS;
        if n.engine.known.contains_key(&target) {
            return (Some(t), fx);
        }
    }
    (None, fx)
}

/// H1: one honest home a day ahead (2,880 blocks past this node's head),
/// serving at 6,250 or 20,000 B/s, 4 KB a block, answers cut at 45 s, and
/// k = 0, 1 or 8 liars that touched its finalized root first or claim it
/// too. This node's own fork, from block 40, is level with block 96 of
/// the honest chain, which the honest peer finalized. The liars connect
/// first. The first claims that checkpoint at a level head and can't give
/// block 96 (charged, rested and marked on its own answer); of the others,
/// half claim it so too, give block 96 by root and withhold its parent,
/// and half copy the honest status and answer every range empty. The node
/// holds
/// the honest head within T = B/r + 65 s + 100 ms an answer, plus 10%, and
/// the honest peer is never charged. Must-fail: the root-keyed unproven
/// set (a void of 96 counting against every peer that claims it).
#[test]
fn h1_an_honest_home_a_day_ahead_comes_within_t() {
    let honest = chain(1, 1..=2_980, None);
    let own = chain(2, 41..=100, Some(&honest[39]));
    for rate in [6_250, 20_000] {
        for k in [0usize, 1, 8] {
            let mut n = net(2_981);
            n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
            for b in honest[..40].iter().chain(&own) {
                n.engine.import(b);
            }
            finalize(&mut n, 1, 32, 1);
            n.queue.push_back(Event::Local(n.local()));
            let givers = k.div_ceil(2);
            for i in 0..k {
                let name = format!("i-liar{i}");
                if i < givers {
                    let mut p = NetPeer::new(&honest[..96], (3, 96), false);
                    p.status.head_slot = 100;
                    p.chain.clear();
                    p.held = [(honest[95].root, honest[95].clone())].into();
                    if i == 0 {
                        p.held.clear();
                    }
                    p.mode = Mode::RootsOnly;
                    n.add_peer(&name, p);
                } else {
                    let mut p = NetPeer::new(&honest, (3, 96), false);
                    p.mode = Mode::Empty;
                    n.add_peer(&name, p);
                }
            }
            let mut home = NetPeer::new(&honest, (3, 96), false);
            home.rate = Some(rate);
            n.add_peer("h-home", home);
            // From the catch-up's start, a range below the head, to the top.
            let blocks = 2_980 - 37 + 1;
            let bound = t_bound(blocks, rate) * 11 / 10;
            let (took, fx) = until_held(&mut n, honest[2_979].root, 2 * bound, |_, _| {});
            let took = took.unwrap_or_else(|| panic!("{rate} B/s, k {k}: not held in {} ms", 2 * bound));
            assert!(took <= bound, "{rate} B/s, k {k}: held in {took} ms, bound {bound}");
            assert!(penalized(&fx).iter().all(|(p, _)| p != "h-home"), "{rate} B/s, k {k}: {:?}", penalized(&fx));
            if k > 0 {
                let marked = ("i-liar0".to_string(), "a finalized block it can't give");
                assert!(penalized(&fx).contains(&marked), "{rate} B/s, k {k}: the first liar marked");
            }
        }
    }
}

/// H2: day 1. This node's fork (from block 40) has finalized nothing and is
/// level with the honest chain, whose peer finalized block 96, which this
/// node lacks. The outbound honest peer claims it, at 20,000 B/s, and the
/// honest votes come by gossip (a want with no sender for its head each
/// minute). Its first answer by root comes empty, as from a peer not yet
/// ready: charged, rested and marked. The mark ends after `mark_ms`, the
/// claim is fetched, and fork choice switches within the mark plus T, plus
/// 10%. Duties never pause. Must-fail: a mark not cleared on expiry.
#[test]
fn h2_a_level_fork_switches_once_the_mark_ends() {
    let honest = chain(1, 1..=101, None);
    let own = chain(2, 41..=100, Some(&honest[39]));
    let mut n = net(200);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in honest[..40].iter().chain(&own) {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&honest, (3, 96), true);
    p.rate = Some(20_000);
    p.mode = Mode::Empty;
    n.add_peer("o-honest", p);
    let mark = Cfg::default().mark_ms;
    let bound = (mark + t_bound(101 - 37 + 1, 20_000)) * 11 / 10;
    let mut paused = Vec::new();
    let (took, fx) = until_held(&mut n, honest[100].root, 2 * bound, |n, t| {
        if t == 0 {
            n.peers.get_mut("o-honest").unwrap().mode = Mode::Honest;
        }
        if t % 60_000 == 0 {
            n.queue.push_back(Event::Want { root: honest[100].root, from: None });
        }
        if n.paused() {
            paused.push(t);
        }
    });
    assert!(penalized(&fx).iter().any(|(p, w)| p == "o-honest" && *w == "a finalized block it can't give"));
    let took = took.unwrap_or_else(|| panic!("no switch in {} ms; {:?}", 2 * bound, penalized(&fx)));
    assert!(took <= bound, "switched in {took} ms, bound {bound}");
    assert_eq!(n.local().head_root, honest[100].root, "fork choice took the honest chain");
    assert!(paused.iter().all(|t| *t == 0), "paused at {paused:?}");
}

/// H3: a home's answer cut short of its claimed head: at 1,000 B/s an
/// answer holds what it writes in 45 s, 10 blocks. The node at 10, the
/// home at 60. Each short answer is progress: the home stays trusted, the
/// rest of the range is asked again, and the node holds block 60 within T
/// plus 10%, no one charged. Must-fail: draft E's batch_done.
#[test]
fn h3_a_short_answer_that_links_is_progress() {
    let a = chain(1, 1..=60, None);
    let mut n = net(61);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..10] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut home = NetPeer::new(&a, (0, 0), true);
    home.rate = Some(1_000);
    n.add_peer("o-home", home);
    let bound = t_bound(50, 1_000) * 11 / 10;
    let mut untrusted = Vec::new();
    let (took, fx) = until_held(&mut n, a[59].root, 2 * bound, |n, t| {
        if t > 0 && n.m.trusted_peers() != 1 {
            untrusted.push(t);
        }
    });
    let took = took.unwrap_or_else(|| panic!("not held in {} ms; ranges {:?}", 2 * bound, ranges(&fx)));
    assert!(took <= bound, "held in {took} ms, bound {bound}");
    assert!(untrusted.is_empty(), "the home untrusted at {untrusted:?}");
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
    assert!(ranges(&fx).len() >= 5, "short answers, the rest asked again: {:?}", ranges(&fx));
}

/// H4: 3 slots of lag on a non-finalizing chain: this node at 500 with
/// nothing finalized, a peer at 503. Catch-up asks no slot below 437, a
/// range below the head: 67 slots in all. Must-fail: starting at
/// finalized + 1.
#[test]
fn h4_catch_up_starts_a_range_below_the_head() {
    let a = chain(1, 1..=503, None);
    let mut n = net(504);
    for b in &a[..500] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a, (0, 0), true));
    let mut fx = n.run(100_000);
    for _ in 0..4 {
        fx.extend(n.tick(30_000));
    }
    assert!(n.engine.known.contains_key(&a[502].root), "the lag came");
    let asked = ranges(&fx);
    assert!(asked.iter().all(|(_, from, _)| *from >= 437), "{asked:?}");
    assert!(asked.iter().map(|(_, _, c)| u64::from(*c)).sum::<u64>() <= 67, "{asked:?}");
}

/// The window's progress clock: a level fork from block 30, from a slow
/// home (1,000 B/s, 10 blocks an answer, cut at 45 s), takes seven
/// answers, longer than `claim_ms`, after its claimed block 96 is given.
/// Each block held toward the claim starts the window's time again, so the
/// fetch never stops before 96 is held; the votes for the honest head
/// (a want each minute) bring the rest, and fork choice switches within T
/// plus 10%, T counting the blocks from the finalized block up: once block
/// 96 is given, its later finality backs a fetch from there, which brings
/// the 30 blocks held below the fork again. Must-fail: the window's time
/// kept from when the block was given.
#[test]
fn a_slow_level_fork_keeps_its_window_while_blocks_come() {
    let honest = chain(1, 1..=101, None);
    let own = chain(2, 31..=100, Some(&honest[29]));
    let mut n = net(200);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in honest[..30].iter().chain(&own) {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&honest, (3, 96), true);
    p.rate = Some(1_000);
    n.add_peer("o-home", p);
    let bound = t_bound(101 + 10, 1_000) * 11 / 10;
    let claimed = honest[95].root;
    let mut stopped = Vec::new();
    let (took, fx) = until_held(&mut n, honest[100].root, 3 * bound, |n, t| {
        if t % 60_000 == 0 {
            n.queue.push_back(Event::Want { root: honest[100].root, from: None });
        }
        if t > 0 && !n.m.fetching() && !n.engine.known.contains_key(&claimed) {
            stopped.push(t);
        }
    });
    let took = took.unwrap_or_else(|| panic!("no switch in {} ms; stopped at {stopped:?}", 3 * bound));
    assert!(took > Cfg::default().claim_ms, "the fork takes longer than claim_ms: {took} ms");
    assert!(took <= bound, "switched in {took} ms, bound {bound}");
    assert!(stopped.is_empty(), "the fetch stopped at {stopped:?}");
    assert_eq!(n.local().head_root, honest[100].root);
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
}

/// One finality-only root at a time: two inbound liars claim two fork
/// roots at a level head, each giving its block and withholding the
/// parent. Only one root is asked at first; the other only once the first
/// window closed and four `claim_ms` passed. Must-fail: one window per
/// root at once.
#[test]
fn finality_only_roots_are_fetched_one_at_a_time() {
    let a = chain(1, 1..=100, None);
    let mut n = net(200);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let mut roots = Vec::new();
    for (i, tag) in [(0, 2u8), (1, 3u8)] {
        let fork = chain(tag, 95..=96, Some(&a[93]));
        let mut liar = NetPeer::new(&a, (2, 64), false);
        liar.status.finalized_epoch = 3;
        liar.status.finalized_root = fork[1].root;
        liar.status.finalized_slot = 96;
        liar.held.insert(fork[1].root, fork[1].clone());
        liar.mode = Mode::RootsOnly;
        n.add_peer(&format!("i-liar{i}"), liar);
        roots.push(fork[1].root);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(100_000);
    let first: Vec<B32> = by_roots(&fx).into_iter().flat_map(|(_, r)| r).filter(|r| roots.contains(r)).collect();
    assert_eq!(first.len(), 1, "one root asked: {first:?}");
    let other = if first[0] == roots[0] { roots[1] } else { roots[0] };
    let claim = Cfg::default().claim_ms;
    let mut at = None;
    for i in 1..=80u64 {
        let f = n.tick(30_000);
        if at.is_none() && by_roots(&f).iter().any(|(_, r)| r.contains(&other)) {
            at = Some(i * 30_000);
        }
        fx.extend(f);
    }
    let at = at.expect("the other root asked in the end");
    assert!(at >= 4 * claim, "the other root asked at {at} ms, before the window and four claim_ms");
}

/// A status answer ends the status failures before it: two statuses fail
/// at the bridge's timeout, the third request is answered, and the next
/// two fail again. No rest (three in a row would): the peer is asked
/// again. Kills D11.
#[test]
fn a_status_answer_ends_the_status_failures_before_it() {
    let a = chain(1, 1..=50, None);
    let mut n = net(97);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a, (1, 32), true));
    n.run(10_000);
    let idle = Cfg::default().status_idle_ms;
    let status = n.peers["o1"].status;
    let asked = |fx: &[Effect<String>]| fx.iter().any(|f| matches!(f, Effect::Status { peer, .. } if peer == "o1"));
    n.peers.get_mut("o1").unwrap().mode = Mode::Never;
    assert!(asked(&n.advance(idle)), "asked after status_idle_ms");
    assert!(asked(&n.advance(BRIDGE_TIMEOUT_MS)), "the first failed, asked again");
    assert!(asked(&n.advance(BRIDGE_TIMEOUT_MS)), "the second failed, asked again");
    // The third request is answered.
    for (_, e) in n.later.iter_mut() {
        if let Event::Answer { answer, .. } = e {
            *answer = Answer::Status { status, held: true, head_held: true };
        }
    }
    assert!(!asked(&n.advance(BRIDGE_TIMEOUT_MS)), "answered: nothing asked until status_idle_ms");
    assert!(asked(&n.advance(idle)), "asked after status_idle_ms");
    let fx = n.advance(BRIDGE_TIMEOUT_MS);
    assert!(asked(&fx), "one failure after the answer: asked again, not rested");
}

/// An unproven head outlives a reconnect: a peer that served no block of a
/// range holding its claimed head, then went and came back, gets no range
/// until `rest_ms` passes. Kills the reconnect that forgot it (DESIGN 4).
#[test]
fn an_unproven_head_outlives_a_reconnect() {
    let a = chain(1, 1..=20, None);
    let mut n = net(101);
    let mut boaster = NetPeer::new(&a, (0, 0), true);
    boaster.status.head_slot = 40;
    boaster.mode = Mode::Empty;
    n.add_peer("o1", boaster);
    let fx = n.run(10_000);
    assert_eq!(ranges(&fx).len(), 1, "{:?}", ranges(&fx));
    assert_eq!(n.m.trusted_peers(), 0, "unproven");
    n.queue.push_back(Event::Down { peer: "o1".into() });
    n.queue.push_back(Event::Up { peer: "o1".into(), outbound: true });
    let mut fx = n.run(10_000);
    for _ in 0..4 {
        fx.extend(n.tick(Cfg::default().retry_ms));
    }
    assert!(ranges(&fx).is_empty(), "asked while unproven: {:?}", ranges(&fx));
    let fx = n.tick(Cfg::default().rest_ms);
    assert!(!ranges(&fx).is_empty(), "asked once the rest ends");
}

/// A window at or below the finalized slot closes at once, and starts no
/// wait: once this node finalizes past a claimed block it never held (its
/// bounds holding no block for a parent), another root is asked at once.
/// Kills D8 (windows below finality kept).
#[test]
fn a_window_finality_passed_closes_without_a_wait() {
    let a = chain(1, 1..=130, None);
    let cfg = Cfg { max_orphans_per_peer: 0, ..Cfg::default() };
    let mut n = Net::new(cfg, None, 300 * SLOT_MS);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..100] {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let fork = chain(2, 95..=96, Some(&a[93]));
    let mut liar = NetPeer::new(&a[..100], (2, 64), false);
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = fork[1].root;
    liar.status.finalized_slot = 96;
    liar.held.insert(fork[1].root, fork[1].clone());
    liar.mode = Mode::RootsOnly;
    n.add_peer("i-liar", liar);
    n.queue.push_back(Event::Local(n.local()));
    let fx = n.run(100_000);
    assert!(by_roots(&fx).iter().any(|(_, r)| r.contains(&fork[1].root)), "the fork root asked");
    // This node's chain finalizes past 96, and a second liar claims a
    // later root on another fork from 128.
    for b in &a[100..] {
        n.engine.import(b);
    }
    finalize(&mut n, 3, 128, 1);
    let late = chain(3, 129..=130, Some(&a[127]));
    let mut second = NetPeer::new(&a, (3, 128), false);
    second.status.finalized_epoch = 4;
    second.status.finalized_root = late[1].root;
    second.status.finalized_slot = 130;
    second.status.head_slot = 130;
    second.held.insert(late[1].root, late[1].clone());
    second.mode = Mode::RootsOnly;
    n.add_peer("i-second", second);
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(100_000);
    fx.extend(n.tick(30_000));
    assert!(by_roots(&fx).iter().any(|(_, r)| r.contains(&late[1].root)), "the later root asked at once");
}

/// Case 3 ends with the claim it rests on: a peer serves blocks 1 to 20,
/// which move the head, and claims a head at 100; its range holding 100
/// comes back with no block, so its head is unproven, and duties go on at
/// that step, not `grace_slots` later. Must-fail: an unproven peer's head
/// move pausing.
#[test]
fn an_unproven_claim_ends_the_catch_up_pause_at_once() {
    let a = chain(1, 1..=20, None);
    let mut n = net(101);
    let mut boaster = NetPeer::new(&a, (0, 0), true);
    boaster.status.head_slot = 100;
    n.add_peer("o1", boaster);
    let fx = n.run(10_000);
    assert!(fx.contains(&Effect::CatchingUp { on: true }), "the served blocks moved the head");
    assert_eq!(n.local().head_slot, 20);
    assert_eq!(n.m.trusted_peers(), 0, "its claimed head unproven");
    assert!(!n.m.catching_up(), "no pause on an unproven claim");
}

// ---- the sync review Medium 5 and the Lows: the rules no test held -----------

/// Gate (3) pauses duties while catch-up moves the head, past the start's
/// grace, and ends as soon as the head is level: a node 290 blocks behind
/// a home at 6,250 B/s. Paused at 100 s (the start's grace ended with the
/// first range, at about 42 s), and in no sample after the last block
/// came. Must-fail: gate (3) removed.
#[test]
fn real_catch_up_pauses_duties_while_the_head_moves() {
    let a = chain(1, 1..=300, None);
    let mut n = net(301);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..10] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut home = NetPeer::new(&a, (0, 0), true);
    home.rate = Some(6_250);
    n.add_peer("o-home", home);
    let mut at_level = None;
    let (paused, _) = paused_samples(&mut n, 600_000, |n, t| {
        if at_level.is_none() && n.engine.known.contains_key(&a[299].root) {
            at_level = Some(t);
        }
    });
    let level = at_level.expect("the chain came");
    assert!(paused.contains(&100_000), "paused at 100 s: {paused:?}");
    assert!(paused.iter().all(|t| *t <= level + SAMPLE_MS), "paused after the head was level at {level}: {paused:?}");
}

/// Gate (1): the release walk pauses duties until the release chain is
/// whole, from a home at 2,000 B/s whose range answers are cut at 45 s:
/// the walk's ranges are halved, uncharged, until they fit. Must-fail: the
/// walk off the gate.
#[test]
fn the_release_walk_pauses_duties() {
    let a = chain(1, 1..=100, None);
    let r = Release { epoch: 3, root: root(1, 95), known: None };
    let mut n = Net::new(Cfg::default(), Some(r), 161 * SLOT_MS);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    let mut p = NetPeer::new(&a, (3, 95), true);
    p.rate = Some(2_000);
    n.add_peer("o1", p);
    n.run(10_000);
    assert!(n.m.release_chain().is_none() && n.m.catching_up(), "walking: paused");
    for _ in 0..240 {
        n.advance(SAMPLE_MS);
    }
    assert!(n.m.release_chain().is_some(), "the walk ended");
    assert!(!n.m.catching_up());
}

/// §3: only an empty range holding the claimed head makes a head unproven.
/// A peer at 200 whose chain has no block in 65 to 128 answers that range
/// empty; it stays trusted and serves the rest. Must-fail: any empty range
/// below the claimed head unproven (F5).
#[test]
fn an_empty_range_below_the_claimed_head_leaves_it_proven() {
    let mut a = chain(1, 1..=64, None);
    a.extend(chain(1, 129..=200, Some(&a[63])));
    let mut n = net(201);
    for b in &a[..10] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a, (0, 0), true));
    let mut fx = n.run(10_000);
    assert!(ranges(&fx).iter().any(|r| r.1 == 65), "the empty range asked: {:?}", ranges(&fx));
    fx.extend(n.tick(30_000));
    assert_eq!(n.m.trusted_peers(), 1, "still trusted");
    assert!(n.engine.known.contains_key(&root(1, 200)), "the rest came: {:?}", ranges(&fx));
}

/// A peer that served blocks stays proven for an hour ([`SERVED_MS`]): it
/// is first in the fetch order until then, not after. An inbound peer
/// serves the catch-up; an outbound one connects; both then claim 50 more
/// blocks. At 59 minutes the inbound one is in the first tier and gets the
/// first range; at 61 it is back in the inbound tier, below the outbound
/// one. (Which peer's new status comes first decides the first range at 61
/// minutes: until its status says otherwise, a peer whose head this node
/// holds is asked no range.) Must-fail: proven for 10 minutes (K9).
#[test]
fn a_peer_that_served_stays_proven_for_an_hour() {
    for (minutes, first) in [(59u64, Some("i-served")), (61, None)] {
        let a = chain(1, 1..=150, None);
        let mut n = net(151);
        for b in &a[..50] {
            n.engine.import(b);
        }
        n.queue.push_back(Event::Local(n.local()));
        n.add_peer("i-served", NetPeer::new(&a[..100], (0, 0), false));
        n.run(10_000);
        assert!(n.engine.known.contains_key(&root(1, 100)));
        n.add_peer("o-new", NetPeer::new(&a[..100], (0, 0), true));
        n.run(10_000);
        n.tick(minutes * 60_000);
        for q in ["i-served", "o-new"] {
            let p = n.peers.get_mut(q).unwrap();
            *p = NetPeer { outbound: p.outbound, ..NetPeer::new(&a, (0, 0), p.outbound) };
        }
        let tiers = (n.m.fetch_tier(&"i-served".to_string()), n.m.fetch_tier(&"o-new".to_string()));
        n.queue.push_back(Event::AskStatuses);
        let fx = n.run(10_000);
        let asked = ranges(&fx);
        if let Some(first) = first {
            assert_eq!(tiers, (Some(0), Some(1)), "at {minutes} minutes");
            assert_eq!(asked.first().map(|r| r.0.as_str()), Some(first), "at {minutes} minutes: {asked:?}");
        } else {
            assert_eq!(tiers, (Some(2), Some(1)), "at {minutes} minutes");
        }
    }
}

/// Finality-only claims are asked in tier order: a proven peer's before an
/// outbound one's, whatever their ids. An inbound peer that served the
/// catch-up and an outbound one each claim a later finalized block at a
/// level head, on two forks, while a third peer's window and its wait keep
/// any new root from being asked; once the wait ends, the proven peer's
/// root is asked first. Must-fail: claims not ordered by tier (F6).
#[test]
fn finality_claims_are_asked_in_tier_order() {
    let a = chain(1, 1..=100, None);
    let cfg = Cfg { want_ms: 30_000, ..Cfg::default() };
    let mut n = Net::new(cfg, None, 200 * SLOT_MS);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..50] {
        n.engine.import(b);
    }
    finalize(&mut n, 1, 32, 1);
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("z-served", NetPeer::new(&a, (1, 32), false));
    n.run(10_000);
    assert!(n.engine.known.contains_key(&root(1, 100)));
    let claimant = |tag: u8, outbound: bool| {
        let fork = chain(tag, 95..=96, Some(&a[93]));
        let mut p = NetPeer::new(&a, (2, 64), outbound);
        p.status.finalized_epoch = 3;
        p.status.finalized_root = fork[1].root;
        p.status.finalized_slot = 96;
        p.held.insert(fork[1].root, fork[1].clone());
        p.mode = Mode::RootsOnly;
        (p, fork[1].root)
    };
    let (third, r0) = claimant(4, false);
    n.add_peer("m-third", third);
    let mut fx = n.run(10_000);
    assert!(by_roots(&fx).iter().any(|(_, r)| r.contains(&r0)), "the third root asked");
    let (served, r1) = claimant(2, false);
    let (outbound, r2) = claimant(3, true);
    n.peers.insert("z-served".into(), served);
    n.add_peer("a-outbound", outbound);
    n.queue.push_back(Event::AskStatuses);
    fx.extend(n.run(10_000));
    let mut first = None;
    for _ in 0..60 {
        let f = n.tick(30_000);
        if first.is_none() {
            first = by_roots(&f).into_iter().flat_map(|(_, r)| r).find(|r| *r == r1 || *r == r2);
        }
        fx.extend(f);
    }
    assert_eq!(first, Some(r1), "the proven peer's root first");
}

/// A resting peer isn't trusted: a lone peer whose status was taken, then
/// charged for a garbled answer, counts for neither `heard` nor `alone`.
/// Must-fail: a resting peer trusted (T1).
#[test]
fn a_resting_peer_is_not_trusted() {
    let a = chain(1, 1..=100, None);
    let mut n = net(101);
    for b in &a[..50] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a, (0, 0), true));
    n.run(10_000);
    assert_eq!(n.m.trusted_peers(), 1);
    n.peers.get_mut("o1").unwrap().mode = Mode::Garbled;
    n.queue.push_back(Event::AskStatuses);
    let fx = n.run(10_000);
    assert!(!penalized(&fx).is_empty(), "charged and rested");
    assert_eq!(n.m.trusted_peers(), 0, "a resting peer isn't trusted");
}

/// A giver judged on its own answer: an inbound liar gives its fork block
/// 96 by root and answers the request for its parent without it, as does
/// the honest peer, which is on this node's chain. The want is given up:
/// the liar, which answered without its own block's parent, is charged,
/// rested (asked nothing for `rest_ms`) and its claim marked (its head
/// claim, past this node's, gets no range within the mark's hour).
/// Must-fails: no rest (K1), no mark (K2).
#[test]
fn a_giver_that_refused_its_own_parent_is_rested_and_marked() {
    let a = chain(1, 1..=130, None);
    let fork = chain(2, 95..=96, Some(&a[93]));
    let cfg = Cfg { want_ms: 30_000, ..Cfg::default() };
    let mut n = Net::new(cfg, None, 200 * SLOT_MS);
    for b in &a[..100] {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    n.add_peer("h-honest", NetPeer::new(&a[..100], (2, 64), true));
    let mut liar = NetPeer::new(&a[..100], (2, 64), false);
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = fork[1].root;
    liar.status.finalized_slot = 96;
    liar.held.insert(fork[1].root, fork[1].clone());
    liar.mode = Mode::RootsOnly;
    n.add_peer("i-liar", liar);
    n.queue.push_back(Event::Local(n.local()));
    let mut fx = n.run(100_000);
    let mut voided = None;
    for i in 1..=4u64 {
        let f = n.tick(30_000);
        if voided.is_none() && penalized(&f).iter().any(|(p, _)| p == "i-liar") {
            voided = Some(i);
        }
        fx.extend(f);
    }
    assert!(voided.is_some(), "the liar judged: {:?}", penalized(&fx));
    // Its rest: nothing asked of it at all.
    // Ticks 5 to 18: within the rest, which ends 20 ticks after the
    // judgement, at tick 2 at the latest.
    let mut during = Vec::new();
    for _ in 0..14 {
        during.extend(n.tick(30_000));
    }
    for _ in 0..8 {
        n.tick(30_000);
    }
    let asked = |fx: &[Effect<String>]| {
        fx.iter().any(|f| match f {
            Effect::Status { peer, .. } | Effect::Range { peer, .. } | Effect::ByRoot { peer, .. } => peer == "i-liar",
            _ => false,
        })
    };
    assert!(!asked(&during), "asked while resting: {:?}; judged at {voided:?}: {:?}", during.iter().filter(|f| matches!(f, Effect::Status { peer, .. } | Effect::Range { peer, .. } | Effect::ByRoot { peer, .. } if peer == "i-liar")).collect::<Vec<_>>(), penalized(&fx));
    // After its rest, within the mark's hour, its head claim past this
    // node's gets no range.
    {
        let l = n.peers.get_mut("i-liar").unwrap();
        *l = NetPeer { status: l.status, held: l.held.clone(), ..NetPeer::new(&a, (2, 64), false) };
        l.status.head_slot = 130;
        l.status.head_root = a[129].root;
    }
    let mut after = Vec::new();
    for _ in 0..40 {
        after.extend(n.tick(30_000));
    }
    assert!(ranges(&after).iter().all(|r| r.0 != "i-liar"), "a marked claim fetched: {:?}", ranges(&after));
}

/// Low 1: a lone peer claiming a head at the clock's next slot, answering
/// every range empty: the claim is taken as at the clock's slot, so the
/// range holding it unproves it, and ranges stop for `rest_ms` at a time.
/// Bound: at most 150 ranges in two hours, about a dozen a rest
/// (unclamped, about 250).
#[test]
fn a_claim_at_the_clocks_next_slot_is_unproven_by_its_empty_range() {
    let a = chain(1, 1..=100, None);
    let mut n = net(600);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&a, (0, 0), false);
    p.mode = Mode::Empty;
    n.add_peer("i-liar", p);
    let (_, fx) = paused_samples(&mut n, PROBE_MS, |n, t| {
        let now_slot = (600 * SLOT_MS + t) / SLOT_MS;
        let l = n.peers.get_mut("i-liar").unwrap();
        l.status.head_slot = now_slot + 1;
        l.status.head_root = root(9, now_slot + 1);
    });
    assert!(ranges(&fx).len() <= 150, "{} ranges", ranges(&fx).len());
}

/// Low 2: an honest peer whose head moved back between its status and the
/// range: it claimed 130, its chain now ends at 100, and the range holding
/// 130 comes back empty, so it is unproven. Its next status claims 100,
/// below that range: trusted again at once.
#[test]
fn a_head_that_moved_back_is_trusted_again_at_its_next_status() {
    let a = chain(1, 1..=130, None);
    let mut n = net(140);
    for x in &a[..100] {
        n.engine.import(x);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&a, (0, 0), true);
    p.chain = a[..100].iter().map(|x| (x.slot, x.clone())).collect();
    n.add_peer("h-honest", p);
    n.run(100_000);
    assert_eq!(n.m.trusted_peers(), 0, "unproven by the empty range");
    let p = n.peers.get_mut("h-honest").unwrap();
    p.status.head_slot = 100;
    p.status.head_root = a[99].root;
    n.queue.push_back(Event::AskStatuses);
    n.run(100_000);
    assert_eq!(n.m.trusted_peers(), 1, "its new head below the empty range");
}

/// High 2's gate bound: a lone peer relays the real chain at 100 B/s, one
/// block an answer, while the chain grows a block a slot. This node can't
/// catch up from it: the lag grows, so gate (3) lets go after its first
/// `grace_slots`, and duties pause at most the start's 180 s and one more
/// `grace_slots` in two hours. Must-fail: gate (3) bounded by motion, not gain.
#[test]
fn a_peer_slower_than_the_chain_pauses_duties_once() {
    let a = chain(1, 1..=600, None);
    let mut n = net(301);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..100] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut d = NetPeer::new(&a[..300], (0, 0), true);
    d.rate = Some(100);
    n.add_peer("o-drip", d);
    let (paused, _) = paused_samples(&mut n, PROBE_MS, |n, t| {
        // The chain grows: the peer holds and claims each slot's block.
        let slot = (301 * SLOT_MS + t) / SLOT_MS;
        let p = n.peers.get_mut("o-drip").unwrap();
        if let Some(b) = a.get(slot as usize - 1) {
            if p.chain.insert(b.slot, b.clone()).is_none() {
                p.held.insert(b.root, b.clone());
                p.status.head_slot = b.slot;
                p.status.head_root = b.root;
            }
        }
    });
    let moved = n.local().head_slot.saturating_sub(100);
    assert!(moved > 10, "the drip moved the head: {moved}");
    let ms = paused.len() as u64 * SAMPLE_MS;
    assert!(ms <= START_PAUSE_MS + Cfg::default().grace_slots * SLOT_MS, "paused {ms} ms, at {paused:?}");
}

// ---- the range scheduler (the sync review's re-review of draft F) ---------

/// A node `lag` blocks behind, a slow honest peer that connects first and
/// a fast honest peer (20,000 B/s) that joins 60 s later; `slow` sets the
/// first peer up. The ms until the head was held, the ms paused, and every
/// effect.
fn slow_first(lag: u64, slow: impl FnOnce(&mut NetPeer)) -> (u64, u64, Vec<Effect<String>>) {
    let a = chain(1, 1..=100 + lag, None);
    let mut n = net(101 + lag);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..100] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut s = NetPeer::new(&a, (0, 0), true);
    slow(&mut s);
    n.add_peer("a-slow", s);
    let top = a[a.len() - 1].root;
    let mut fx = n.run(100_000);
    n.feed_follow();
    let (mut t, mut paused) = (0, 0);
    while t < PROBE_MS && !n.engine.known.contains_key(&top) {
        if t == 60_000 {
            let mut f = NetPeer::new(&a, (0, 0), false);
            f.rate = Some(20_000);
            n.add_peer("z-fast", f);
        }
        fx.extend(n.advance(SAMPLE_MS));
        t += SAMPLE_MS;
        if n.paused() {
            paused += SAMPLE_MS;
        }
    }
    (t, paused, fx)
}

/// the sync review's probe C: a peer at 455 B/s (about a ninth of a block a
/// second, honest content) connects first; a fast peer joins at 60 s. No
/// range waits on the slow peer: the fast one gets the next free range at
/// once, and the range that blocks import is asked of it too once it is
/// out twice the median answer time. The head comes within 60 s plus the
/// fast peer's T plus 10%, at 300 and at 2,880 blocks behind, and duties
/// pause no longer than that and the start's 180 s. Must-fail: draft F's
/// scheduler (ranges wait for a "fast" proven peer, the slow one passing
/// as fast at a tenth of a block a second).
#[test]
fn a_slow_first_peer_doesnt_hold_catch_up() {
    for lag in [300u64, 2_880] {
        let (took, paused, fx) = slow_first(lag, |s| s.rate = Some(455));
        let bound = (60_000 + t_bound(lag, 20_000)) * 11 / 10;
        assert!(took <= bound, "{lag} behind: head in {took} ms, bound {bound}");
        assert!(paused <= took + START_PAUSE_MS, "{lag} behind: paused {paused} ms in {took} ms");
        assert!(
            ranges(&fx).iter().filter(|r| r.0 == "z-fast").count() as u64 >= lag / 64 / 2,
            "the fast peer takes most ranges"
        );
        assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
    }
}

/// the sync review's probe D: a peer quick with blocks this node holds and 60 s
/// late with each new one connects first; a fast peer joins at 60 s. Its
/// rate counts only blocks added now, so it ranks slow: the head comes
/// within 60 s plus the fast peer's T plus 10%. Must-fail: the rate
/// counted on every block of an answer.
#[test]
fn a_peer_quick_with_held_blocks_and_slow_with_new_ones_ranks_slow() {
    let (took, paused, fx) = slow_first(300, |s| s.slow_from = Some(101));
    let bound = (60_000 + t_bound(300, 20_000)) * 11 / 10;
    assert!(took <= bound, "head in {took} ms, bound {bound}");
    assert!(paused <= took + START_PAUSE_MS, "paused {paused} ms in {took} ms");
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
}

/// the sync review's probe B, a must-pass: day 1, nothing finalized, this node on
/// its own fork from 41 to 1,300, level with the honest chain, one honest
/// outbound peer, the honest votes naming its head each minute. The fork
/// is deeper than MAX_STEPS steps back reach at once, so the steps go to
/// the honest peer again, uncharged, until they link. The honest head
/// comes within 30 minutes, and the honest peer is never charged.
#[test]
fn a_day_one_fork_1_260_deep_is_left() {
    let honest = chain(1, 1..=1_300, None);
    let own = chain(2, 41..=1_300, Some(&honest[39]));
    let mut n = net(1_330);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in honest[..40].iter().chain(&own) {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o-honest", NetPeer::new(&honest, (0, 0), true));
    let top = honest[1_299].root;
    let (took, fx) = until_held(&mut n, top, PROBE_MS, |n, t| {
        if t % 60_000 == 0 {
            n.queue.push_back(Event::Want { root: top, from: None });
        }
    });
    let took = took.unwrap_or_else(|| panic!("not left in 2 h: head {}", n.local().head_slot));
    eprintln!("B left in {took} ms; steps back {}", ranges(&fx).len());
    assert!(took <= 1_800_000, "left in {took} ms");
    assert!(penalized(&fx).iter().all(|(p, _)| p != "o-honest"), "{:?}", penalized(&fx));
}

/// the sync review's Medium: a fabricator serves a chain that never links, 60 s
/// late, and as an outbound peer is asked first; this node is at 1,000,
/// the honest chain at 1,200, nothing finalized. Its range steps back,
/// pinned to it, and the same range is asked of the honest peer, whose
/// answer links and replaces it with its steps back. The honest head comes
/// within 4 minutes (draft F: some 17 minutes, 16 steps back of 60 s),
/// and the honest peer isn't charged.
#[test]
fn a_fabricated_chain_doesnt_hold_the_lowest_range() {
    let a = chain(1, 1..=1_200, None);
    let nowhere = Block { root: root(7, 936), parent: root(7, 935), slot: 936, raw: vec![7; 8] };
    let fake = chain(7, 937..=1_200, Some(&nowhere));
    let mut n = net(1_201);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..1_000] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut f = NetPeer::new(&fake, (0, 0), true);
    f.delay_ms = 60_000;
    n.add_peer("a-fabricator", f);
    n.add_peer("i-honest", NetPeer::new(&a, (0, 0), false));
    let (took, fx) = until_held(&mut n, a[1_199].root, PROBE_MS, |_, _| {});
    let took = took.unwrap_or_else(|| panic!("not held in 2 h: head {}", n.local().head_slot));
    assert!(took <= 240_000, "held in {took} ms");
    assert!(penalized(&fx).iter().all(|(p, _)| p != "i-honest"), "{:?}", penalized(&fx));
}

// ---------------------------------------------------------------- H4's
// killing tests for the survivors of draft F (the lane, 12 Nov): each
// names its mutant.

/// A network of a busy giver and four peers without a root: the engine
/// holds slots 1 to 10, every peer's head is level with it, the giver
/// answers statuses but never a by-root request (its by-root slot, once
/// asked, stays busy), and `p0` to `p3` hold nothing but statuses.
fn busy_giver_net() -> Net {
    let a = chain(1, 1..=10, None);
    let mut n = net(12);
    for b in &a {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut giver = NetPeer::new(&a, (0, 0), true);
    giver.mode = Mode::Talker;
    n.add_peer("giver", giver);
    for i in 0..Cfg::default().want_tries {
        let mut fork_side = NetPeer::new(&a, (0, 0), true);
        fork_side.held.clear();
        n.add_peer(&format!("p{i}"), fork_side);
    }
    n.run(1_000);
    // The giver's by-root slot: a want from it, asked of it first, never
    // answered.
    n.queue.push_back(Event::Want { root: root(3, 7), from: Some("giver".into()) });
    let fx = n.run(1_000);
    assert_eq!(by_roots(&fx), vec![("giver".to_string(), vec![root(3, 7)])], "the giver's slot taken");
    n
}

/// 2.8's charge for a parent no peer gave, sender side: the engine's want
/// names the giver as sender, but its by-root slot is busy, so the want goes
/// to the four other peers, each without it. Given up, the sender is not
/// judged on the others' answers: no charge. Must-fail: N9 (the sender
/// charged whether or not it refused).
#[test]
fn n9_a_sender_never_asked_isnt_charged_for_others_answers() {
    let mut n = busy_giver_net();
    n.queue.push_back(Event::Want { root: root(2, 8), from: Some("giver".into()) });
    let mut fx = n.run(1_000);
    let asked: Vec<String> = by_roots(&fx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(asked.len(), Cfg::default().want_tries, "the four others asked, one at a time: {asked:?}");
    assert!(!asked.contains(&"giver".to_string()));
    fx.extend(n.tick(1));
    assert!(n.m.wants() <= 1, "root(2, 8) given up; root(3, 7) still asked of the giver");
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
}

/// The same for a block this machine holds for its parent (K1-K2): the giver
/// sends a block whose parent no one has, its own by-root slot busy, and
/// four fork-side peers each say they don't have the parent. Given up, the
/// giver is neither charged nor rested: it never answered without the
/// parent itself. Must-fail: N10 (`own` true for every held block).
#[test]
fn n10_a_giver_not_asked_is_neither_charged_nor_rested_on_others_answers() {
    let mut n = busy_giver_net();
    let held = Block { root: root(2, 9), parent: root(2, 8), slot: 9, raw: vec![2] };
    n.queue.push_back(Event::Orphan { peer: "giver".into(), block: held });
    let mut fx = n.run(1_000);
    assert_eq!(n.m.orphans(), 1);
    let asked: Vec<String> = by_roots(&fx).into_iter().map(|(p, _)| p).collect();
    assert_eq!(asked.len(), Cfg::default().want_tries, "{asked:?}");
    fx.extend(n.tick(1));
    assert!(fx.contains(&Effect::GaveUp { root: root(2, 9) }));
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
    // Not rested: its statuses are still asked for, and still counted.
    assert_eq!(n.m.trusted_peers(), 5, "the giver still counted with the four");
}

/// Low 1's clamp, its state: a lone peer claims a head at the clock's next
/// slot and answers every range empty. Its claim is taken as at the clock's
/// slot, so once the range holding that slot comes back empty the peer is
/// unproven: no peer is trusted. Must-fail: N17 (the claim unclamped, so
/// no range ever reaches past it and the peer stays trusted).
#[test]
fn n17_a_claim_at_the_clocks_next_slot_is_unproven_once_its_slot_comes_back_empty() {
    let a = chain(1, 1..=100, None);
    let mut n = net(600);
    for b in &a {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&a, (0, 0), false);
    p.mode = Mode::Empty;
    p.status.head_slot = 601;
    p.status.head_root = root(9, 601);
    n.add_peer("i-liar", p);
    let fx = n.run(10_000);
    let asked = ranges(&fx);
    assert!(asked.iter().any(|(_, from, count)| *from <= 600 && 600 < from + u64::from(*count)), "{asked:?}");
    assert_eq!(n.m.trusted_peers(), 0, "unproven by the empty range holding the clock's slot");
}

/// 2.8's false finalized claim, judged on the chain the claimant served:
/// a peer claims epoch 3 finalized at a root its own chain doesn't hold.
/// The range it serves past slot 96 shows the claim false: charged once,
/// and the claim marked, so for `mark_ms` it is never fetched by root, even
/// once the peer's rest is over and its head is level. Must-fail: N11
/// (check_claims marks nothing: the claim is fetched by root after the
/// rest).
#[test]
fn n11_a_claim_the_served_chain_passed_isnt_fetched_again_within_mark_ms() {
    let a = chain(1, 1..=200, None);
    let mut n = net(300);
    for b in &a[..50] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut liar = NetPeer::new(&a, (3, 96), true);
    liar.status.finalized_root = root(9, 96);
    n.add_peer("liar", liar);
    let mut fx = n.run(10_000);
    let why = "a finalized checkpoint the chain it served passed";
    assert_eq!(penalized(&fx), vec![("liar".to_string(), why)], "charged once, by its own range");
    n.add_peer("honest", NetPeer::new(&a, (0, 0), true));
    fx.extend(n.run(10_000));
    assert_eq!(n.local().head_slot, 200, "caught up from the honest peer");
    // Past the liar's rest, its head level: 50 minutes, well within mark_ms.
    let rest = Cfg::default().rest_ms;
    assert!(rest < 50 * 60_000 && 50 * 60_000 < Cfg::default().mark_ms);
    for _ in 0..100 {
        fx.extend(n.tick(30_000));
    }
    let asked: Vec<(String, Vec<B32>)> = by_roots(&fx).into_iter().filter(|(_, r)| r.contains(&root(9, 96))).collect();
    assert!(asked.is_empty(), "the marked claim fetched: {asked:?}");
    assert_eq!(penalized(&fx).len(), 1, "{:?}", penalized(&fx));
}

/// Gate (1), past the start's pause: the release walk alone keeps duties
/// paused. A home at 1,000 B/s serves the walk; at 150 s the start's
/// `grace_slots` (four, 120 s) is over, no block has gone to the engine, and the walk
/// is still under way: the gate holds, and the follow machine pauses.
/// Must-fail: the walk off the gate (paused only by the start's grace).
#[test]
fn walk_gate_the_release_walk_pauses_duties_past_the_start_grace() {
    let a = chain(1, 1..=100, None);
    let r = Release { epoch: 3, root: root(1, 95), known: None };
    let mut n = Net::new(Cfg::default(), Some(r), 161 * SLOT_MS);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    let mut p = NetPeer::new(&a, (3, 95), true);
    p.rate = Some(1_000);
    n.add_peer("o1", p);
    n.run(10_000);
    let grace = Cfg::default().grace_slots * SLOT_MS;
    assert!(grace < 150_000);
    for _ in 0..150_000 / SAMPLE_MS {
        n.advance(SAMPLE_MS);
    }
    assert!(n.m.release_chain().is_none(), "still walking at 150 s");
    assert!(n.engine.taken.is_empty(), "no block imported, so no head move pauses");
    assert!(n.m.catching_up(), "the walk pauses duties");
    assert!(n.paused());
    for _ in 0..400 {
        n.advance(SAMPLE_MS);
    }
    assert!(n.m.release_chain().is_some(), "the walk ended");
}

/// §3 with one range at a time: only an empty range holding the claimed
/// head makes a head unproven. A peer at 200 whose chain has no block in 65
/// to 128 answers that range empty; with `max_batches` 1 the next range
/// needs it still proven, and it serves the rest, every range from it
/// alone. The bound: the node reaches 200 in one tick. Must-fail: F5 (any
/// empty range below the claimed head unproven: no later range goes to it,
/// and the node stops below 129).
#[test]
fn f5_an_empty_range_below_the_claim_leaves_a_lone_peer_serving_one_range_at_a_time() {
    let mut a = chain(1, 1..=64, None);
    a.extend(chain(1, 129..=200, Some(&a[63])));
    let cfg = Cfg { max_batches: 1, ..Cfg::default() };
    let mut n = Net::new(cfg, None, 201 * SLOT_MS);
    for b in &a[..10] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a, (0, 0), true));
    let mut fx = n.run(10_000);
    fx.extend(n.tick(30_000));
    assert!(ranges(&fx).iter().any(|r| r.1 <= 65 && 65 < r.1 + u64::from(r.2)), "{:?}", ranges(&fx));
    assert_eq!(n.m.trusted_peers(), 1, "still trusted");
    assert!(n.engine.known.contains_key(&root(1, 200)), "the rest came: {:?}", ranges(&fx));
}

/// One finality-only root at a time, and after a window voids, the next
/// root is another peer's when another's claim is due, whatever the tiers.
/// An outbound liar (the better tier) claims a fork block it gives by root
/// without its parent: its window opens first and voids. It then claims a
/// new fork root. An inbound honest peer claims a block this node lacks on
/// its own chain. Four `claim_ms` after the void, the root asked is the
/// honest one's, not the liar's new one. Must-fail: N12 (the last window's
/// peer again: its better tier wins).
#[test]
fn n12_after_a_void_window_the_next_root_is_another_peers_whatever_the_tiers() {
    let a = chain(1, 1..=100, None);
    let fork = chain(2, 95..=96, Some(&a[93]));
    let fork2 = chain(4, 95..=96, Some(&a[93]));
    let h = chain(3, 101..=101, Some(&a[99]));
    let mut n = net(200);
    for b in &a {
        n.engine.import(b);
    }
    finalize(&mut n, 2, 64, 1);
    let mut liar = NetPeer::new(&a, (2, 64), true);
    liar.status.finalized_epoch = 3;
    liar.status.finalized_root = fork[1].root;
    liar.status.finalized_slot = 96;
    liar.held.insert(fork[1].root, fork[1].clone());
    liar.mode = Mode::RootsOnly;
    n.add_peer("o-liar", liar);
    let mut honest_chain = a.clone();
    honest_chain.push(h[0].clone());
    n.add_peer("i-honest", NetPeer::new(&honest_chain, (3, 101), false));
    n.queue.push_back(Event::Local(n.local()));
    let roots = [fork[1].root, fork2[1].root, h[0].root];
    let proves = |fx: &[Effect<String>]| -> Vec<(String, B32)> {
        by_roots(fx)
            .into_iter()
            .filter(|(_, r)| r.len() == 1 && roots.contains(&r[0]))
            .map(|(p, r)| (p, r[0]))
            .collect()
    };
    let mut fx = n.run(100_000);
    assert_eq!(proves(&fx), vec![("o-liar".to_string(), fork[1].root)], "the better tier's root first");
    // Its window voids; the liar then claims a new fork root.
    let claim_ms = Cfg::default().claim_ms;
    let mut t = 0;
    while t < 2 * claim_ms {
        fx.extend(n.tick(30_000));
        t += 30_000;
    }
    assert!(!n.engine.known.contains_key(&fork[1].root), "the liar's window voided without its root");
    let l = n.peers.get_mut("o-liar").unwrap();
    l.status.finalized_root = fork2[1].root;
    l.held.insert(fork2[1].root, fork2[1].clone());
    n.queue.push_back(Event::AskStatuses);
    let before = proves(&fx).len();
    while t < 7 * claim_ms {
        fx.extend(n.tick(30_000));
        t += 30_000;
    }
    let after = &proves(&fx)[before..];
    assert_eq!(after.first(), Some(&("i-honest".to_string(), h[0].root)), "{after:?}");
}

/// One root handed over twice, first fetched by a vote-named want before
/// its parent is held, then as the first block of a range once its parent
/// came (by gossip, and finalized): its outcomes come in the order of its
/// hand-overs, the want's (its parent unknown) and then the range's
/// (held). Each is credited to its own hand-over, so the range completes
/// at once: one range, no step back, the node level, no one charged.
/// Must-fail: N16 (the outcomes taken from the back: the want's unknown
/// parent credited to the range, whose first block then "doesn't link to
/// the finalized block", and the honest peer is charged).
#[test]
fn n16_a_root_handed_over_twice_has_its_outcomes_credited_in_order() {
    let a = chain(1, 1..=70, None);
    let mut n = net(80);
    for b in &a[..58] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&a[..58], (0, 0), true);
    for b in &a[58..] {
        p.held.insert(b.root, b.clone());
    }
    n.add_peer("o1", p);
    n.run(10_000);
    n.outcomes = false;
    // The vote-named want first: slot 60's block, its parent at 59 not held.
    let r = a[59].root;
    n.queue.push_back(Event::Want { root: r, from: None });
    let mut fx = n.run(10_000);
    assert_eq!(imports(&fx), vec![r], "the want's hand-over");
    assert!(!n.engine.known.contains_key(&r), "its parent unknown then");
    // The parent comes by gossip and is finalized; the peer's head moves
    // ahead, and catch-up's range from the finalized block brings 60 to 70.
    n.engine.import(&a[58]);
    finalize(&mut n, 1, 59, 1);
    n.queue.push_back(Event::Local(n.local()));
    *n.peers.get_mut("o1").unwrap() = NetPeer::new(&a, (0, 0), true);
    n.queue.push_back(Event::AskStatuses);
    fx.extend(n.run(10_000));
    let asked = ranges(&fx);
    assert_eq!(asked.iter().map(|r| r.1).collect::<Vec<_>>(), vec![60], "{asked:?}");
    assert!(n.engine.known.contains_key(&root(1, 70)));
    // The outcomes, in the order the engine made them.
    n.queue.push_back(Event::Outcome { root: r, outcome: Outcome::UnknownParent });
    for b in &a[59..] {
        n.queue.push_back(Event::Outcome { root: b.root, outcome: Outcome::Held });
    }
    n.outcomes = true;
    fx.extend(n.run(10_000));
    fx.extend(n.tick(30_000));
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
    assert_eq!(ranges(&fx), asked, "no step back, no range asked again");
    assert_eq!(n.local().head_slot, 70);
    assert!(!n.m.catching_up(), "level");
}

/// A level head on another branch is fetched with no vote naming it: this
/// node holds slots 1 to 200 of its chain; an honest peer's head, also at
/// 200, is on a fork 100 deep from slot 100. Its blocks come by range,
/// within two ticks, so fork choice can weigh them. Must-fail: N7 (no
/// level head on another branch fetched: the fork never comes).
#[test]
fn n7_a_level_fork_100_deep_is_fetched_with_no_vote_wants() {
    let a = chain(1, 1..=200, None);
    let mut b = a[..100].to_vec();
    b.extend(chain(2, 101..=200, Some(&a[99])));
    let mut n = net(201);
    for x in &a {
        n.engine.import(x);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o-fork", NetPeer::new(&b, (0, 0), true));
    let mut fx = n.run(10_000);
    for _ in 0..2 {
        fx.extend(n.tick(30_000));
    }
    assert!(n.engine.known.contains_key(&root(2, 200)), "the fork's head: {:?}", ranges(&fx));
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
}

/// A fork reached by votes only, deeper than the held-block bound: this
/// node's head is at 200; an honest peer's head at 195, five below (so not
/// a level head), is on a fork from slot 180, 15 deep. Verified votes name
/// its head each minute. The want chain walks back by root until the
/// bound on one peer's held blocks refuses the next: the peer that gave it
/// is then asked by range up to the top of it, and the fork's head comes
/// within three minutes. Must-fail: N8 (the want chain's branch hint
/// dropped: the wants walk back to the bound and stop, again each minute).
#[test]
fn n8_a_fork_reached_by_votes_past_the_held_bound_is_fetched_by_range() {
    let a = chain(1, 1..=200, None);
    let mut b = a[..180].to_vec();
    b.extend(chain(2, 181..=195, Some(&a[179])));
    let mut n = net(201);
    for x in &a {
        n.engine.import(x);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o-fork", NetPeer::new(&b, (0, 0), true));
    let mut fx = n.run(10_000);
    let head = root(2, 195);
    for minute in 0..3 {
        n.queue.push_back(Event::Want { root: head, from: None });
        fx.extend(n.run(10_000));
        fx.extend(n.tick(30_000));
        fx.extend(n.tick(30_000));
        if n.engine.known.contains_key(&head) {
            assert!(minute <= 2);
            break;
        }
    }
    assert!(n.engine.known.contains_key(&head), "the fork's head by range: {:?}", ranges(&fx));
    assert!(!ranges(&fx).is_empty(), "by range, past the bound");
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
}

// ---- the sync review on draft G: second asks taken only when they link -----

/// Day 1: this node at 1,000 of the honest 1,300, nothing finalized, one
/// honest home, set up by `home`, and `k` inbound fabricators serving at
/// once a chain that never links. The ms until the honest head is held.
fn home_and_fabricators(k: usize, home: impl Fn(&mut NetPeer)) -> (u64, Vec<Effect<String>>) {
    let (took, fx, _) = home_and_slow_fabricators(k, home, 0);
    (took, fx)
}

/// [`home_and_fabricators`], the fabricators' answers `late` ms late; and,
/// once the honest head is held, the blocks held from fabricators and the
/// catch-up ranges below this node's 1,000.
fn home_and_slow_fabricators(
    k: usize,
    home: impl Fn(&mut NetPeer),
    late: u64,
) -> (u64, Vec<Effect<String>>, (usize, Vec<u64>)) {
    let a = chain(1, 1..=1_300, None);
    let nowhere = Block { root: root(7, 936), parent: root(7, 935), slot: 936, raw: vec![7; 8] };
    let fake = chain(7, 937..=1_300, Some(&nowhere));
    let mut n = net(1_301);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..1_000] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut h = NetPeer::new(&a, (0, 0), true);
    home(&mut h);
    n.add_peer("o-home", h);
    for i in 0..k {
        let mut f = NetPeer::new(&fake, (0, 0), false);
        f.delay_ms = late;
        n.add_peer(&format!("i-fab{i}"), f);
    }
    let (took, fx) = until_held(&mut n, a[1_299].root, PROBE_MS, |_, _| {});
    let held = (0..k).map(|i| n.m.held_from(Some(&format!("i-fab{i}")))).sum();
    let below = n.m.batches().into_iter().filter(|s| *s <= 1_000).collect();
    (took.unwrap_or(u64::MAX), fx, (held, below))
}

/// the sync review High on draft G: a fabricator serving a fake chain at once
/// must not take the hedge from a slow honest home. A hedge's answer is
/// taken only when its first block is held (it links), and only peers
/// whose blocks were added, at an eighth of the best rate or more, are
/// asked a second time. With the home 45 s late, or at 6,250 B/s, and 1
/// or 3 fabricators, the honest head comes within the home's T plus 10%:
/// its 300 blocks' answers (five, each 45 s late; or their bytes at
/// 6,250 B/s), one request timeout and a round trip an answer. The home
/// is never charged. Must-fail: draft G (never in 2 h; 2,300 s and
/// 3,680 s against 240 s).
#[test]
fn a_fabricator_doesnt_take_the_hedge_from_a_slow_home() {
    type Home = (&'static str, fn(&mut NetPeer), u64);
    let homes: [Home; 2] = [
        ("45 s late", |h| h.delay_ms = 45_000, 300u64.div_ceil(64) * (45_000 + RTT_MS) + BRIDGE_TIMEOUT_MS),
        ("6,250 B/s", |h| h.rate = Some(6_250), t_bound(300, 6_250)),
    ];
    for (how, home, t) in homes {
        let (base, _) = home_and_fabricators(0, home);
        assert!(base <= t * 11 / 10, "{how}: baseline {base} ms, T {t}");
        for k in [1, 3] {
            let (took, fx) = home_and_fabricators(k, home);
            assert!(took <= t * 11 / 10, "{how}, {k} fabricators: held in {took} ms, T {t}, baseline {base}");
            assert!(penalized(&fx).iter().all(|(p, _)| p != "o-home"), "{how}, {k}: {:?}", penalized(&fx));
        }
    }
}

/// The lead's H1 with slow honest peers: this node's fork from 41 to 300,
/// level with the honest chain, honest peers claiming (7, 236), (1, 32)
/// finalized here, a vote for the honest head each minute; `peers` honest
/// peers whose answers come `delay` late. The ms until the honest head is
/// held.
fn deep_fork(peers: usize, delay: u64) -> u64 {
    let h = chain(1, 1..=300, None);
    let ours = chain(3, 41..=300, Some(&h[39]));
    let mut n = net(330);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in h[..40].iter().chain(ours.iter()) {
        n.engine.import(b);
    }
    finalize(&mut n, 1, 32, 1);
    for (i, name) in ["h-one", "h-two"].iter().take(peers).enumerate() {
        let mut p = NetPeer::new(&h, (7, 236), i == 0);
        p.delay_ms = delay;
        n.add_peer(name, p);
    }
    n.queue.push_back(Event::Local(n.local()));
    let top = h[299].root;
    let (took, _) = until_held(&mut n, top, PROBE_MS, |n, t| {
        if t % 60_000 == 0 {
            n.queue.push_back(Event::Want { root: top, from: None });
        }
    });
    took.unwrap_or(u64::MAX)
}

/// the sync review Medium on draft G: a second slow honest peer must not slow
/// a deep fork down. An alternate's blocks replace a range stepping back
/// only when they link; otherwise the steps back keep their progress. Two
/// peers 45 s and 60 s late leave the 260-deep fork within one peer's time
/// plus 10%. Must-fail: draft G (2,700 s and 3,600 s against 315 and
/// 420).
#[test]
fn a_second_slow_peer_doesnt_slow_a_deep_fork() {
    for delay in [45_000u64, 60_000] {
        let one = deep_fork(1, delay);
        assert!(one < PROBE_MS, "{delay} ms: one peer never left the fork");
        let two = deep_fork(2, delay);
        assert!(two <= one * 11 / 10, "{delay} ms late: two peers {two} ms, one {one} ms");
    }
}

// ---- push B: the scheduler-side survivors of draft F --------------------

/// Gate (3)'s time bound: a peer serves one real block, which moves the
/// head, then claims a head that falls a slot each half-minute, still far
/// ahead, and never answers a range with no block. The lag shrinks with no
/// head move: duties pause at most the start's 180 s and `grace_slots`
/// after the move. Must-fail: gate (3) held past `grace_slots` of the head's last
/// move (the time bound in update_gain off).
#[test]
fn a_falling_claim_after_a_head_move_pauses_at_most_grace_slots() {
    let a = chain(1, 1..=101, None);
    let mut n = net(600);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..100] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&a, (0, 0), true);
    p.status.head_slot = 500;
    p.status.head_root = root(9, 500);
    p.mode = Mode::Withhold;
    n.add_peer("o-proposer", p);
    let (paused, _) = paused_samples(&mut n, 1_800_000, |n, t| {
        if t > 0 && t % 30_000 == 0 {
            n.peers.get_mut("o-proposer").unwrap().status.head_slot -= 1;
        }
    });
    assert_eq!(n.local().head_slot, 101, "its block moved the head");
    let ms = paused.len() as u64 * SAMPLE_MS;
    assert!(ms <= START_PAUSE_MS + Cfg::default().grace_slots * SLOT_MS, "paused {ms} ms, at {paused:?}");
}

/// A window's clock runs on range answers that link (N13): this node on
/// its own fork from 31 to 120; a slow home (1,000 B/s, 10 blocks an
/// answer) on the honest chain to 110, below this node's head by more than
/// `follow_slots`, claims epoch 3 at its block 96. Only the window fetches
/// toward that claim, and the steps back down to the fork take longer than
/// `claim_ms` before any block toward it is held; each answer that links
/// keeps the window, and block 96 is held within 15 minutes. Must-fail:
/// range answers keep no window.
#[test]
fn range_answers_that_link_keep_a_window_open() {
    let honest = chain(1, 1..=110, None);
    let own = chain(2, 31..=120, Some(&honest[29]));
    let mut n = net(200);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in honest[..30].iter().chain(&own) {
        n.engine.import(b);
    }
    finalize(&mut n, 1, 16, 1);
    n.queue.push_back(Event::Local(n.local()));
    let mut home = NetPeer::new(&honest, (3, 96), true);
    home.rate = Some(1_000);
    n.add_peer("o-home", home);
    let (took, fx) = until_held(&mut n, honest[95].root, PROBE_MS, |_, _| {});
    let took = took.unwrap_or_else(|| panic!("96 not held in 2 h; ranges {:?}", ranges(&fx)));
    assert!(took > Cfg::default().claim_ms, "longer than claim_ms: {took} ms");
    assert!(took <= 900_000, "96 held in {took} ms");
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
}

/// Steps back are bounded ([`MAX_STEPS`]): a lone fabricator on day 1
/// (nothing finalized, this node at 2,000) serves a chain that never
/// links, with a block at every slot, a second after each ask, so each
/// step back is held waiting on the next. Over half an hour, looked at
/// every quarter second, this node never holds the blocks of more than
/// `max_batches` and MAX_STEPS ranges, and the fake chain is followed down
/// to the bottom and charged. Must-fail: no cap on the steps back; shelved
/// ranges asked again before they are the lowest.
#[test]
fn steps_back_never_hold_more_than_max_steps_ranges() {
    use chain_node::sm::sync::MAX_STEPS;
    let a = chain(1, 1..=2_000, None);
    let nowhere = Block { root: root(7, 0), parent: root(7, 99), slot: 0, raw: vec![7; 8] };
    let fake = chain(7, 1..=2_100, Some(&nowhere));
    let mut n = net(2_101);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut fab = NetPeer::new(&fake, (0, 0), false);
    fab.delay_ms = 1_000;
    n.add_peer("i-fab", fab);
    let cap = (Cfg::default().max_batches + MAX_STEPS) * 64;
    let mut fx = n.run(100_000);
    let mut most = n.m.held_blocks();
    for _ in 0..7_200 {
        fx.extend(n.advance(250));
        most = most.max(n.m.held_blocks());
    }
    assert!(most <= cap, "{most} blocks held, cap {cap}");
    assert!(ranges(&fx).len() > MAX_STEPS, "the steps back were taken");
    assert!(
        penalized(&fx).iter().any(|(_, w)| *w == "a range that doesn't link to the finalized block"),
        "charged at the bottom"
    );
}

/// A peer is proven only by blocks the engine added from it: one that
/// re-serves blocks this node holds isn't, and keeps its tier in the fetch
/// order. An outbound peer holds only this node's 100 blocks and claims a
/// head at 200, so catch-up's first range goes to it and comes back held
/// already; an inbound honest peer holds all 200. The node holds 200 in
/// the first pass; the honest peer is proven (tier 0), the outbound one
/// stays outbound (tier 1). Must-fail: proven by a known block.
#[test]
fn a_peer_re_serving_held_blocks_isnt_proven() {
    let a = chain(1, 1..=200, None);
    let mut n = net(201);
    for b in &a[..100] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut old = NetPeer::new(&a[..100], (0, 0), true);
    old.status.head_slot = 200;
    old.status.head_root = a[199].root;
    n.add_peer("o-old", old);
    n.add_peer("i-honest", NetPeer::new(&a, (0, 0), false));
    let fx = n.run(100_000);
    assert!(n.engine.known.contains_key(&a[199].root), "held in the first pass: {:?}", ranges(&fx));
    assert_eq!(ranges(&fx).first().map(|r| (r.0.as_str(), r.1)), Some(("o-old", 37)), "{:?}", ranges(&fx));
    assert_eq!(n.m.fetch_tier(&"i-honest".to_string()), Some(0));
    assert_eq!(n.m.fetch_tier(&"o-old".to_string()), Some(1));
}

/// A second ask's answer is taken only when it links: a slow honest home
/// answers 64 s late, past the hedge's wait (twice 30 s with no answer
/// measured yet), and a fabricator, idle and never measured, takes the
/// hedge and answers at once with a chain that doesn't link. Its first
/// block goes to the engine alone, isn't held, and the home's answer is
/// taken when it comes: the honest head comes within the home's T plus
/// 10%, and the home is never charged. Must-fail: a second ask taken
/// unprobed.
#[test]
fn a_hedge_that_doesnt_link_is_not_taken() {
    let (took, fx) = home_and_fabricators(1, |h| h.delay_ms = 64_000);
    let t = 300u64.div_ceil(64) * (64_000 + RTT_MS) + BRIDGE_TIMEOUT_MS;
    assert!(took <= t * 11 / 10, "held in {took} ms, T {t}");
    assert!(penalized(&fx).iter().all(|(p, _)| p != "o-home"), "{:?}", penalized(&fx));
}

/// A peer charged for a chain that doesn't link holds nothing past the
/// charge: its other ranges, answered and waiting to go in, are asked
/// again, and every step back of the charged chain goes, the range they
/// served starting again. Day 1, this node at 1,000 of the honest 1,300; a
/// home 45 s late takes the first range, and an inbound fabricator, at
/// once, the three above it with a chain that never links. When the home's
/// range is in, the fabricator's steps back go down to the finalized
/// block, where it is charged; at that moment no block of its is held and
/// no range starts below 1,001. Must-fail: a charged chain's other ranges
/// kept; the charged range alone started again.
#[test]
fn a_charged_peer_holds_nothing_past_the_charge() {
    let a = chain(1, 1..=1_300, None);
    let nowhere = Block { root: root(7, 936), parent: root(7, 935), slot: 936, raw: vec![7; 8] };
    let fake = chain(7, 937..=1_300, Some(&nowhere));
    let mut n = net(1_301);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..1_000] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut h = NetPeer::new(&a, (0, 0), true);
    h.delay_ms = 45_000;
    n.add_peer("o-home", h);
    n.add_peer("i-fab", NetPeer::new(&fake, (0, 0), false));
    let fab = "i-fab".to_string();
    let mut fx = n.run(100_000);
    let mut most = 0;
    for _ in 0..2_400 {
        fx.extend(n.advance(250));
        if penalized(&fx).iter().any(|(p, _)| *p == fab) {
            assert_eq!(n.m.held_from(Some(&fab)), 0, "held past the charge; ranges {:?}", n.m.batches());
            assert!(n.m.batches().iter().all(|s| *s >= 1_001), "ranges {:?}", n.m.batches());
            assert!(most > 64, "the fabricator held ranges above the home's: {most}");
            return;
        }
        most = most.max(n.m.held_from(Some(&fab)));
    }
    panic!("never charged: {:?}", penalized(&fx));
}

/// the sync review HIGH on draft H: slow fabricators beside a slow honest home.
/// The home's answers come 45 s late; `k` inbound fabricators, 30 or 60 s
/// late, take ranges above the home's at the start (never measured) and
/// serve a chain that never links. The range a fabricator served steps
/// back when it is the lowest; its alternate is asked of the best peer for
/// it, the home, waited for while busy, never of another fabricator, so
/// the home serves every range once, as alone; the home's answer, which
/// links, replaces the range and drops its steps back. With 1 or 3
/// fabricators at 30 or 60 s the honest head comes within the home's time
/// alone plus 10%, the home is never charged, and then no fabricator's
/// block is held and no step back is left. Must-fail: draft H (855 s to
/// 2,955 s against 270 s); the steps back kept under an alternate held
/// (S7).
#[test]
fn slow_fabricators_dont_slow_a_slow_home() {
    let home = |h: &mut NetPeer| h.delay_ms = 45_000;
    let (base, _) = home_and_fabricators(0, home);
    for k in [1, 3] {
        for late in [30_000, 60_000] {
            let (took, fx, (held, below)) = home_and_slow_fabricators(k, home, late);
            assert!(took <= base * 11 / 10, "{k} fabricators {late} ms late: {took} ms, alone {base}");
            assert!(penalized(&fx).iter().all(|(p, _)| p != "o-home"), "{:?}", penalized(&fx));
            assert_eq!((held, below), (0, vec![]), "{k} fabricators {late} ms late: blocks held, ranges below");
        }
    }
}

/// the sync review S4 on draft H: in one tier and at one rate, a peer that
/// answered a range with blocks is asked before one never asked. One range
/// at a time: an outbound peer answers this node's held blocks, a second
/// late, so its rate stays nothing; a second outbound peer comes while it
/// is out. The next range goes to the first. Must-fail: unmeasured peers
/// ranked first.
#[test]
fn a_peer_that_answered_is_asked_before_one_never_asked() {
    let a = chain(1, 1..=300, None);
    let cfg = Cfg { max_batches: 1, ..Cfg::default() };
    let mut n = Net::new(cfg, None, 301 * SLOT_MS);
    for b in &a[..100] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut x = NetPeer::new(&a, (0, 0), true);
    x.delay_ms = 1_000;
    n.add_peer("o-x", x);
    let first = n.run(100_000);
    assert_eq!(ranges(&first).iter().map(|r| (r.0.as_str(), r.1)).collect::<Vec<_>>(), vec![("o-x", 37)]);
    n.add_peer("o-w", NetPeer::new(&a, (0, 0), true));
    n.run(100_000);
    let fx = n.advance(1_000);
    assert_eq!(ranges(&fx).first().map(|r| (r.0.as_str(), r.1)), Some(("o-x", 101)), "{:?}", ranges(&fx));
}

/// the sync review S6 on draft H: a peer never measured gets ranges to be
/// measured only until one fails. An outbound peer, a second late, is
/// measured by its first answers whose blocks were added; then an inbound
/// peer comes whose every range fails at once. It is asked one range in
/// the next minute, while the rest of catch-up goes to the measured peer.
/// Must-fail: an unmeasured peer asked again after its range failed.
#[test]
fn a_new_peer_whose_range_failed_isnt_asked_again() {
    let a = chain(1, 1..=1_000, None);
    let mut n = net(1_001);
    for b in &a[..100] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut h = NetPeer::new(&a, (0, 0), true);
    h.delay_ms = 1_000;
    n.add_peer("o-honest", h);
    n.run(100_000);
    let mut fx = n.advance(5_000);
    assert!(n.local().head_slot > 100, "measured: blocks added");
    let mut f = NetPeer::new(&a, (0, 0), false);
    f.mode = Mode::FailRanges;
    n.add_peer("i-fails", f);
    fx.extend(n.run(100_000));
    for _ in 0..60 {
        fx.extend(n.advance(1_000));
    }
    let asked: Vec<u64> = ranges(&fx).iter().filter(|r| r.0 == "i-fails").map(|r| r.1).collect();
    assert_eq!(asked.len(), 1, "asked of the failing peer: {asked:?}");
    assert!(n.engine.known.contains_key(&a[999].root), "catch-up done by the measured peer");
}

/// the sync review Low on draft H: before any answer's blocks were added there
/// is no median, and the range that blocks import is hedged after
/// HEDGE_MIN_MS, not twice a guessed 30 s. A peer at 455 B/s (five blocks
/// an answer) connects first, 300 blocks behind; a fast honest peer a
/// minute later. The head is held within 15 s of the fast peer coming.
/// Must-fail: the first hedge waits 60 s (110 s).
#[test]
fn the_first_hedge_waits_the_floor() {
    let a = chain(1, 1..=400, None);
    let mut n = net(401);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..100] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut d = NetPeer::new(&a, (0, 0), true);
    d.rate = Some(455);
    n.add_peer("x-slowish", d);
    let (took, fx) = until_held(&mut n, a[399].root, PROBE_MS, |n, t| {
        if t == 60_000 {
            n.add_peer("h-fast", NetPeer::new(&a, (0, 0), true));
        }
    });
    let took = took.unwrap_or_else(|| panic!("never held: {:?}", ranges(&fx)));
    assert!(took <= 75_000, "held at {took} ms");
}

/// No range is asked of a peer whose head this node holds: its chain up to
/// that head is this node's own. Day 1, this node holds the honest 1 to
/// 1,300 (the clock at 1,301); an honest outbound peer at the same head,
/// answering at once or 45 s late; an inbound fabricator claims a level
/// head on another branch, a fake chain from slot 1 that never links. Over
/// 2 hours the honest peer is asked no range, and the fabricator is asked
/// and charged at the finalized block. Must-fail: draft I (241 and 93
/// ranges of this node's own blocks asked of the honest peer, the
/// fabricator never asked).
#[test]
fn a_level_head_on_another_branch_is_asked_of_its_claimant() {
    for late in [0, 45_000] {
        let a = chain(1, 1..=1_300, None);
        let ghost = Block { root: root(0x66 ^ 0x80, 0), parent: root(0x66 ^ 0x40, 0), slot: 0, raw: vec![0x66; 8] };
        let fake = chain(0x66, 1..=1_300, Some(&ghost));
        let mut n = net(1_301);
        n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
        for b in &a {
            n.engine.import(b);
        }
        n.queue.push_back(Event::Local(n.local()));
        let mut h = NetPeer::new(&a, (0, 0), true);
        h.delay_ms = late;
        n.add_peer("o-honest", h);
        n.add_peer("i-fab", NetPeer::new(&fake, (0, 0), false));
        let mut fx = n.run(100_000);
        for _ in 0..1_440 {
            fx.extend(n.advance(SAMPLE_MS));
        }
        let honest = ranges(&fx).iter().filter(|r| r.0 == "o-honest").count();
        assert_eq!(honest, 0, "{late} ms: ranges of the honest peer");
        let charged = penalized(&fx);
        assert!(
            charged.iter().any(|(p, w)| p == "i-fab" && *w == "a range that doesn't link to the finalized block"),
            "{late} ms: {charged:?}"
        );
        assert!(charged.iter().all(|(p, _)| p != "o-honest"), "{late} ms: {charged:?}");
    }
}

/// The held-head rule doesn't stop a catch-up to a better branch: this
/// node holds the honest chain to 300 and another branch, from 201, to
/// 250; one peer's head is the honest 300, the other's the branch's 250,
/// both held, so neither is asked a range. Then the second peer's branch
/// grows to 330 and its next status says so: its head isn't held, it is
/// asked, and the branch's 330 is held within a minute of that status.
#[test]
fn a_peer_whose_held_head_moves_on_is_asked_again() {
    let a = chain(1, 1..=300, None);
    let fork = chain(2, 201..=330, Some(&a[199]));
    let mut n = net(331);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in a.iter().chain(&fork[..50]) {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o-honest", NetPeer::new(&a, (0, 0), true));
    let mut p = NetPeer::new(&a[..200].iter().chain(&fork).cloned().collect::<Vec<_>>(), (0, 0), true);
    p.status.head_slot = 250;
    p.status.head_root = fork[49].root;
    n.add_peer("o-branch", p);
    let mut fx = n.run(100_000);
    fx.extend(n.advance(30_000));
    assert!(ranges(&fx).is_empty(), "no range while every head is held: {:?}", ranges(&fx));
    let q = n.peers.get_mut("o-branch").unwrap();
    q.status.head_slot = 330;
    q.status.head_root = fork[129].root;
    n.queue.push_back(Event::AskStatuses);
    let (took, fx) = until_held(&mut n, fork[129].root, 60_000, |_, _| {});
    assert!(took.is_some(), "the branch's 330 not held in a minute: {:?}", ranges(&fx));
    assert!(ranges(&fx).iter().all(|r| r.0 == "o-branch"), "{:?}", ranges(&fx));
}

/// A range cut short keeps its hedge's clock: the rest of a range a slow
/// peer cut at 45 s is asked again with the time the range was first
/// asked, so the range that blocks import is hedged twice the median
/// answer after that, not after each cut. This node at 100 of 1,000; an
/// outbound peer answering whole ranges 30 s late, and an outbound drip at
/// 800 or 1,200 B/s (a few blocks an answer, each cut at 45 s, fast enough
/// to be asked). The head comes within a quarter more than with the 30 s
/// peer alone. Must-fail: a cut range's rest on a fresh clock (805 and
/// 700 s against 480).
#[test]
fn a_cut_ranges_rest_keeps_the_hedges_clock() {
    let run = |drip: Option<u64>| {
        let a = chain(1, 1..=1_000, None);
        let mut n = net(1_001);
        n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
        for b in &a[..100] {
            n.engine.import(b);
        }
        n.queue.push_back(Event::Local(n.local()));
        let mut m = NetPeer::new(&a, (0, 0), true);
        m.delay_ms = 30_000;
        n.add_peer("o-med", m);
        if let Some(rate) = drip {
            let mut d = NetPeer::new(&a, (0, 0), true);
            d.rate = Some(rate);
            n.add_peer("o-drip", d);
        }
        let (took, fx) = until_held(&mut n, a[999].root, PROBE_MS, |_, _| {});
        (took.unwrap_or(u64::MAX), fx)
    };
    let (base, _) = run(None);
    for rate in [800, 1_200] {
        let (took, fx) = run(Some(rate));
        assert!(took <= base * 5 / 4, "drip at {rate} B/s: {took} ms, alone {base}");
        assert!(ranges(&fx).iter().any(|r| r.0 == "o-drip"), "the drip was asked");
        assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
    }
}

/// A node cut off from the others, whose own blocks then put its head more
/// than a range (64 slots) above where it left them, joins one honest peer
/// again (cut_gate's s3; the rule-change devnet of 14 Nov, whose node-3
/// never came back). The peer finalized meanwhile, a checkpoint this node
/// doesn't hold. The node fetches from its own finalized block's next
/// slot, where the two chains still agree: at once once the peer, level,
/// gave its finalized block by root, or by steps back from a peer ahead;
/// and it holds the honest head within a minute; no one is charged.
fn own_fork_left(own_every: u64) {
    let honest = chain(1, 1..=464, None);
    let own = chain(2, (20..=464).step_by(own_every as usize), Some(&honest[18]));
    let mut n = net(465);
    for b in honest[..19].iter().chain(&own) {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o-honest", NetPeer::new(&honest, (12, 384), true));
    let top = honest[463].root;
    let (took, fx) = until_held(&mut n, top, PROBE_MS, |_, _| {});
    let took = took.unwrap_or_else(|| panic!("not left in 2 h: head {}", n.local().head_slot));
    assert!(ranges(&fx).iter().any(|r| r.1 == 1), "from the finalized block up: {:?}", ranges(&fx));
    assert!(took <= 60_000, "left in {took} ms");
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
}

#[test]
fn an_own_fork_level_with_the_network_under_a_later_finality_is_fetched_from_the_finalized_block() {
    own_fork_left(4);
}

#[test]
fn an_own_fork_behind_the_network_under_a_later_finality_is_fetched_from_the_finalized_block() {
    own_fork_left(60);
}

/// The same fork with no later finality anywhere, as in a stall of the
/// whole network: catch-up keeps to a range below the head, and the
/// unfinalized chain isn't fetched again from the finalized block up.
#[test]
fn an_own_fork_under_the_same_finality_is_fetched_a_range_below_the_head() {
    let honest = chain(1, 1..=464, None);
    let own = chain(2, (20..=440).step_by(60), Some(&honest[18]));
    let mut n = net(465);
    for b in honest[..19].iter().chain(&own) {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let head = n.local().head_slot;
    n.add_peer("o-honest", NetPeer::new(&honest, (0, 0), true));
    let fx = n.run(100_000);
    assert_eq!(ranges(&fx).first().map(|r| r.1), Some(head - 63), "{:?}", ranges(&fx));
}

/// An honest outbound peer 100 slots ahead, its answers 20 s late, and
/// an inbound liar level with it that claims a later finalized checkpoint,
/// a root it doesn't have, and never answers a range in time. With `flap`
/// the liar drops the claim, and its head to this node's, and makes them
/// again at every status. The ranges
/// asked, with their peers, and this node's finalized epoch at the end.
fn lying_finality(flap: bool) -> (Vec<(String, u64, u16)>, u64) {
    let honest = chain(1, 1..=1_000, None);
    let mut n = net(1_001);
    for b in &honest[..900] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut good = NetPeer::new(&honest, (0, 0), true);
    good.delay_ms = 20_000;
    n.add_peer("o-honest", good);
    let mut liar = NetPeer::new(&honest, (0, 0), false);
    liar.delay_ms = 600_000;
    let lie = Status { finalized_epoch: 20, finalized_root: root(9, 640), finalized_slot: 640, ..liar.status };
    // Between its lies, level with this node: no range is asked of it.
    let truthful = Status { head_root: honest[899].root, head_slot: 900, ..liar.status };
    liar.status = lie;
    n.add_peer("i-liar", liar);
    let mut fx = n.run(100_000);
    // Statuses of a peer asked nothing come every `status_idle_ms`: the
    // claim changes at that pace, 6 times.
    let every = Cfg::default().status_idle_ms / Cfg::default().status_ms;
    for i in 0..6 * every {
        n.peers.get_mut("i-liar").unwrap().status = if flap && (i / every) % 2 == 0 { truthful } else { lie };
        fx.extend(n.tick(Cfg::default().status_ms));
    }
    (ranges(&fx), n.local().finalized_epoch)
}

/// A liar's claim of a later finalized checkpoint, steady or coming and
/// going, while this node catches up from an honest peer on a chain that
/// finalizes nothing: the claim isn't backed by its block (its peer, ahead,
/// is never asked for it by root), so the fetch never starts again from
/// the finalized block, and the liar makes the node drop no range. Nothing
/// moves this node's finality. Must-fail: a fetch from the finalized block
/// armed by a status alone (no `p.gave` in `behind`).
#[test]
fn an_unbacked_finality_claim_steady_or_flapping_starts_no_fetch_from_the_finalized_block() {
    let (steady, _) = lying_finality(false);
    let (flapping, fin) = lying_finality(true);
    let from_final = |r: &[(String, u64, u16)]| r.iter().filter(|x| x.1 == 1).count();
    assert_eq!(
        (from_final(&steady), from_final(&flapping)),
        (0, 0),
        "steady {steady:?}
flapping {flapping:?}"
    );
    assert_eq!(fin, 0, "a claim finalizes nothing here");
}

/// A liar level with this node, claiming a later finalized checkpoint, a
/// root it doesn't have: it starts no fetch from the finalized block (no
/// range at all), and is charged under the existing rule when asked for
/// that block by root and it can't give it.
#[test]
fn a_level_liar_claiming_a_later_finality_starts_no_fetch_and_is_charged() {
    let honest = chain(1, 1..=200, None);
    let mut n = net(201);
    for b in &honest {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut liar = NetPeer::new(&honest, (0, 0), true);
    liar.status = Status { finalized_epoch: 4, finalized_root: root(9, 128), finalized_slot: 128, ..liar.status };
    n.add_peer("o-liar", liar);
    let mut fx = n.run(100_000);
    for _ in 0..10 {
        fx.extend(n.tick(Cfg::default().status_ms));
    }
    assert!(ranges(&fx).is_empty(), "{:?}", ranges(&fx));
    assert_eq!(n.local().finalized_epoch, 0);
    let why = "a finalized block it can't give";
    assert!(penalized(&fx).iter().any(|(p, w)| p == "o-liar" && *w == why), "{:?} {:?}", penalized(&fx), ranges(&fx));
}

/// A backed claim of a later finalized checkpoint, from a slow honest peer
/// level with this node's own fork, whose status drops the claim and makes
/// it again at every status: the fetch starts from the finalized block once
/// for that epoch, not at each claim, and the node still leaves its fork.
/// Must-fail: a fetch that starts again at each claim (no `restarted_for`).
#[test]
fn a_backed_finality_claim_that_comes_and_goes_starts_the_fetch_from_the_finalized_block_once() {
    let honest = chain(1, 1..=464, None);
    let own = chain(2, (20..=464).step_by(4), Some(&honest[18]));
    let mut n = net(465);
    for b in honest[..19].iter().chain(&own) {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&honest, (12, 384), true);
    p.delay_ms = 20_000;
    let claim = p.status;
    let none = Status { finalized_epoch: 0, finalized_root: ANCHOR, finalized_slot: 0, ..claim };
    n.add_peer("o-honest", p);
    let top = honest[463].root;
    let mut i = 0u64;
    let (took, fx) = until_held(&mut n, top, PROBE_MS, |n, t| {
        if t % Cfg::default().status_ms == 0 {
            i += 1;
            n.peers.get_mut("o-honest").unwrap().status = if i.is_multiple_of(2) { none } else { claim };
        }
    });
    assert!(took.is_some(), "the fork is left: {:?}", ranges(&fx));
    assert_eq!(ranges(&fx).iter().filter(|r| r.1 == 1).count(), 1, "{:?}", ranges(&fx));
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
}

/// A minority liar backs a fake finalized claim with a block it made, given
/// by root at a level head, while this node catches up from an honest
/// outbound peer on a chain that finalizes nothing: the claim isn't the
/// checkpoint the ranges are fetched toward (the outbound peer's), so the
/// fetch never starts from the finalized block, and the liar makes the node
/// drop no range. Must-fail: a backed claim armed whatever the group (no
/// `group` in `behind`'s last step).
#[test]
fn a_minority_claim_backed_by_a_made_up_block_starts_no_fetch_from_the_finalized_block() {
    let honest = chain(1, 1..=1_000, None);
    let mut n = net(1_001);
    for b in &honest[..900] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut good = NetPeer::new(&honest, (0, 0), true);
    good.delay_ms = 20_000;
    n.add_peer("o-honest", good);
    let made = Block { root: root(9, 640), parent: root(8, 639), slot: 640, raw: vec![9; 8] };
    let mut liar = NetPeer::new(&honest[..900], (0, 0), false);
    liar.held.insert(made.root, made.clone());
    liar.status = Status { finalized_epoch: 20, finalized_root: made.root, finalized_slot: 640, ..liar.status };
    n.add_peer("i-liar", liar);
    let mut fx = n.run(100_000);
    for _ in 0..40 {
        fx.extend(n.tick(Cfg::default().status_ms));
    }
    assert!(by_roots(&fx).iter().any(|(p, r)| p == "i-liar" && r.contains(&made.root)), "the claim was asked");
    assert!(ranges(&fx).iter().all(|r| r.1 != 1), "{:?}", ranges(&fx));
    assert_eq!(n.local().finalized_epoch, 0);
}

/// A node whose own blocks, built while cut off, put its head on a fork
/// from slot 19, on a chain that finalizes nothing; its one peer's head,
/// level and on the other branch, its answers 20 s late, is named by votes
/// (a want each minute, from that peer). The want chain, asked down by root, reaches past this
/// node's orphan bounds without linking: a deep branch. The fetch starts
/// from the finalized block, once in the first ten minutes (`rest_ms`),
/// and the node holds the peer's head; no one is charged. Must-fail: a deep
/// branch starting the fetch again at every pass (no `branch_next_ms`).
#[test]
fn a_deep_branch_on_a_chain_that_finalizes_nothing_is_fetched_from_the_finalized_block_once_a_wait() {
    let other = chain(1, 1..=464, None);
    let own = chain(2, (20..=464).step_by(4), Some(&other[18]));
    let mut n = net(465);
    for b in other[..19].iter().chain(&own) {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&other, (0, 0), true);
    p.delay_ms = 20_000;
    n.add_peer("o-other", p);
    let top = other[463].root;
    let (took, fx) = until_held(&mut n, top, 1_800_000, |n, t| {
        if t % 60_000 == 0 {
            n.queue.push_back(Event::Want { root: top, from: Some("o-other".to_string()) });
        }
    });
    let from_final = ranges(&fx).iter().filter(|r| r.1 == 1).count();
    assert!(took.is_some(), "the other branch's head: {:?}", ranges(&fx));
    assert_eq!(from_final, 1, "from the finalized block once: {:?}", ranges(&fx));
    assert!(penalized(&fx).is_empty(), "{:?}", penalized(&fx));
}

/// A minority peer, inbound, gives by root a chain of its own that never
/// links, deeper than this node's orphan bounds, while this node catches
/// up from an honest outbound peer on a chain that finalizes nothing: its
/// branch isn't the one the ranges are fetched toward, so the fetch never
/// starts from the finalized block. Must-fail: a deep branch armed from
/// any peer (no `group` in `deep_branch`).
#[test]
fn a_minority_peers_deep_branch_starts_no_fetch_from_the_finalized_block() {
    let honest = chain(1, 1..=1_000, None);
    let mut n = net(1_001);
    for b in &honest[..900] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut good = NetPeer::new(&honest, (0, 0), true);
    good.delay_ms = 20_000;
    n.add_peer("o-honest", good);
    let nowhere = Block { root: root(8, 960), parent: root(8, 959), slot: 960, raw: vec![8; 8] };
    let made = chain(9, 961..=990, Some(&nowhere));
    let mut liar = NetPeer::new(&honest[..900], (0, 0), false);
    for b in &made {
        liar.held.insert(b.root, b.clone());
    }
    liar.status = Status { head_root: made[29].root, head_slot: 990, ..liar.status };
    n.add_peer("i-liar", liar);
    let mut fx = n.run(100_000);
    for i in 0..40 {
        if i % 2 == 0 {
            n.queue.push_back(Event::Want { root: made[29].root, from: Some("i-liar".to_string()) });
        }
        fx.extend(n.tick(Cfg::default().status_ms));
    }
    let asked = by_roots(&fx).iter().filter(|(p, _)| p == "i-liar").count();
    assert!(asked > Cfg::default().max_orphans_per_peer, "the liar's chain was walked past the bounds: {asked}");
    assert!(ranges(&fx).iter().all(|r| r.1 != 1), "{:?}", ranges(&fx));
}

/// One outbound peer among two gives by root a chain of its own that never
/// links, deeper than this node's orphan bounds, on a chain that finalizes
/// nothing. Blocks on a branch that doesn't link are judged by nothing yet,
/// so its branch may start the fetch from the finalized block, at most once
/// a wait; once the liar's own range over its branch's top brings no block
/// a second time (a first could be an honest home's cut answer), it is
/// charged and rested. Must-fail: a made-up deep branch never
/// charged (no `false_branch` in `batch_done`).
#[test]
fn an_outbound_peers_made_up_deep_branch_starts_one_fetch_and_is_charged() {
    let honest = chain(1, 1..=1_000, None);
    let mut n = net(1_001);
    for b in &honest[..900] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut good = NetPeer::new(&honest, (0, 0), true);
    good.delay_ms = 20_000;
    n.add_peer("o-honest", good);
    let nowhere = Block { root: root(8, 960), parent: root(8, 959), slot: 960, raw: vec![8; 8] };
    let made = chain(9, 961..=990, Some(&nowhere));
    let mut liar = NetPeer::new(&honest[..900], (0, 0), true);
    for b in &made {
        liar.held.insert(b.root, b.clone());
    }
    liar.status = Status { head_root: made[29].root, head_slot: 990, ..liar.status };
    n.add_peer("o-liar", liar);
    let mut fx = n.run(100_000);
    for i in 0..240 {
        if i % 2 == 0 {
            n.queue.push_back(Event::Want { root: made[29].root, from: Some("o-liar".to_string()) });
        }
        fx.extend(n.tick(Cfg::default().status_ms));
    }
    let why = ["a deep branch its own range didn't hold", "a deep branch no chain from the finalized block reached"];
    assert!(
        penalized(&fx).iter().any(|(p, w)| p == "o-liar" && why.contains(w)),
        "{:?} {:?}",
        penalized(&fx),
        ranges(&fx)
    );
    assert!(penalized(&fx).iter().all(|(p, _)| p != "o-honest"), "{:?}", penalized(&fx));
    let from_final = ranges(&fx).iter().filter(|r| r.1 == 1).count();
    // Two hours: at most once a wait (10, 20, 40, 80 minutes), the liar
    // charged on its second empty answer over its branch's top.
    assert!(from_final <= 4, "{from_final} fetches from the finalized block: {:?}", ranges(&fx));
}

/// A node far behind (its head at 23, an honest peer's at 2,700, the clock
/// past it), catching up from a peer whose answers come 10 s late, gate
/// (3) off (`grace_slots` 0, as a devnet's fast clock once made the chain's
/// 120 s under a real second, the join devnet of 14 Nov): duties stay
/// paused for the whole catch-up, between answers too, while it is more
/// than a range behind and its head moved in the last `FAR_STALL_SLOTS`.
/// Must-fail: no gate (4).
#[test]
fn far_behind_and_catching_up_keeps_duties_paused_between_slow_answers() {
    let honest = chain(1, 1..=2_700, None);
    let mut n = Net::new(Cfg { grace_slots: 0, ..Cfg::default() }, None, 2_701 * SLOT_MS);
    for b in &honest[..23] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&honest, (0, 0), true);
    p.delay_ms = 10_000;
    n.add_peer("o-honest", p);
    n.run(100_000);
    let mut open = Vec::new();
    for t in 0..360 {
        n.advance(5_000);
        let l = n.local();
        if l.head_slot > 23 && l.head_slot + 64 < l.now_slot && !n.m.catching_up() {
            open.push((t * 5, l.head_slot));
        }
    }
    assert!(n.local().head_slot > 23 + 64, "caught up some: head {}", n.local().head_slot);
    assert!(open.is_empty(), "duties open while far behind, (s, head): {:?}", &open[..open.len().min(8)]);
}

/// The same node, its only peer serving no more past slot 300: duties open
/// within `FAR_STALL_SLOTS` of the head stopping, and the node signs on its
/// head, behind a peer it can't catch up from. Here the peer's empty ranges
/// make its head unproven first; the stall bound is the backstop for a
/// peer still trusted.
#[test]
fn far_behind_with_no_progress_signs_after_far_stall_slots() {
    let honest = chain(1, 1..=2_700, None);
    let mut n = net(2_701);
    for b in &honest[..23] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&honest, (0, 0), true);
    p.reveal = Some(300);
    n.add_peer("o-slow", p);
    n.run(100_000);
    let mut opened = None;
    let mut stalled = None;
    for t in 0..480 {
        n.advance(5_000);
        if n.local().head_slot >= 300 && stalled.is_none() {
            stalled = Some(t * 5);
        }
        if stalled.is_some() && !n.m.catching_up() {
            opened = Some(t * 5);
            break;
        }
    }
    let (stalled, opened) = (stalled.expect("reached 300"), opened.expect("duties opened"));
    let bound = chain_node::sm::sync::FAR_STALL_SLOTS * SLOT_MS / 1_000 + 60;
    assert!(opened - stalled <= bound, "opened {} s after the head stopped, bound {bound} s", opened - stalled);
}

/// A node restarted on its own store a few blocks behind, as an update
/// leaves it, beside a liar claiming a head far past the clock: it isn't
/// far behind, so once its first range is in duties stay open; the liar's
/// claim pauses nothing.
#[test]
fn a_node_a_few_blocks_behind_pauses_nothing_beside_a_far_claim() {
    let honest = chain(1, 1..=2_700, None);
    let mut n = net(2_701);
    for b in &honest[..2_695] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o-honest", NetPeer::new(&honest, (0, 0), true));
    let mut liar = NetPeer::new(&honest, (0, 0), true);
    liar.status = Status { head_slot: 2_700 + 500, ..liar.status };
    n.add_peer("o-liar", liar);
    n.run(100_000);
    let mut paused = Vec::new();
    for t in 0..120 {
        n.advance(5_000);
        if t >= 6 && n.m.catching_up() {
            paused.push(t * 5);
        }
    }
    assert!(paused.is_empty(), "duties paused at (s) {:?}", &paused[..paused.len().min(8)]);
}

/// The same node, its only peer (answers 10 s late) still trusted when it
/// stops serving past slot 300: its requests time out (`fails_to_rest` set
/// past them, so it isn't rested), and its statuses still claim the chain.
/// Duties open within `FAR_STALL_SLOTS` of the head's last move, not a
/// window later. Must-fail: draft J's window judged only at its end,
/// which carried the ranges early in it into the next window (38 slots).
#[test]
fn far_behind_a_trusted_peer_that_stops_serving_signs_after_far_stall_slots() {
    let honest = chain(1, 1..=2_700, None);
    let mut n = Net::new(Cfg { fails_to_rest: 1_000, ..Cfg::default() }, None, 2_701 * SLOT_MS);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &honest[..23] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&honest, (0, 0), true);
    p.delay_ms = 10_000;
    n.add_peer("o-stops", p);
    n.run(100_000);
    let mut stopped = false;
    let (mut head, mut moved_ms, mut opened_ms) = (n.local().head_slot, n.now_ms, None);
    for _ in 0..720 {
        if !stopped && n.local().head_slot >= 300 {
            stopped = true;
            n.peers.get_mut("o-stops").unwrap().mode = Mode::Talker;
        }
        n.advance(SAMPLE_MS);
        if n.local().head_slot != head {
            (head, moved_ms) = (n.local().head_slot, n.now_ms);
        }
        if stopped && !n.paused() {
            opened_ms = Some(n.now_ms);
            break;
        }
    }
    assert!(stopped, "head reached 300");
    assert_eq!(n.m.trusted_peers(), 1, "the peer is still trusted");
    let opened = opened_ms.expect("duties opened") - moved_ms;
    let bound = chain_node::sm::sync::FAR_STALL_SLOTS * SLOT_MS + SLOT_MS;
    assert!(opened <= bound, "opened {opened} ms after the head's last move (head {head}), bound {bound}");
}

/// A lone honest peer at `rate` B/s, the chain growing a block a slot, a
/// node 300 behind, gate (3) off (`grace_slots` 0), so gate (4) is the one
/// that keeps duties paused; two ranges out at a time, which a link this slow carries
/// within the bridge's 65 s. The samples (ms, head, clock slot, paused) over
/// `total` ms.
fn far_catch_up(rate: u64, total: u64) -> Vec<(u64, u64, u64, bool)> {
    let a = chain(1, 1..=4_000, None);
    let now = 2_701;
    let mut n = Net::new(Cfg { grace_slots: 0, max_batches: 2, ..Cfg::default() }, None, now * SLOT_MS);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..2_400] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&a[..now as usize - 1], (0, 0), true);
    p.rate = Some(rate);
    n.add_peer("o-peer", p);
    let mut out = Vec::new();
    paused_samples(&mut n, total, |n, t| {
        let slot = (now * SLOT_MS + t) / SLOT_MS;
        let p = n.peers.get_mut("o-peer").unwrap();
        if let Some(b) = a.get(slot as usize - 1) {
            if p.chain.insert(b.slot, b.clone()).is_none() {
                p.held.insert(b.root, b.clone());
                p.status.head_slot = b.slot;
                p.status.head_root = b.root;
            }
        }
        let l = n.local();
        out.push((t, l.head_slot, l.now_slot, n.paused()));
    });
    out
}

/// A node 300 behind catching up at twice the clock's pace (a lone peer at
/// 273 B/s, two blocks an answer every 30 s, as a slow import on a
/// devnet's fast clock would make it) while the chain grows a block a
/// slot: once its gap has closed by `FAR_MIN_GAIN` (a crawl can't be told
/// from a drip sooner) duties stay paused while it is more than a range
/// behind, and open once it is within a range. Must-fail: draft J's rule
/// of three times the clock's pace.
#[test]
fn far_behind_catching_up_at_twice_the_clock_keeps_duties_paused() {
    let samples = far_catch_up(273, 4 * 3_600_000);
    let first = samples[0].1;
    let moved = samples.iter().find(|s| s.1 > first).expect("the head moved").0;
    let told = moved + (chain_node::sm::sync::FAR_MIN_GAIN + 2) * SLOT_MS;
    // Far behind as sync sees it: the peer's claimed head, asked each
    // `status_ms`, a slot or two short of the clock.
    let open: Vec<(u64, u64, u64)> = samples
        .iter()
        .filter(|(t, head, now, paused)| *t >= told && head + 64 + 2 < *now && !paused)
        .map(|(t, head, now, _)| (t / 1_000, *head, *now))
        .collect();
    assert!(open.is_empty(), "open while far behind, (s, head, slot): {:?}", &open[..open.len().min(8)]);
    let &(_, head, now, paused) = samples.last().unwrap();
    assert!(head + 64 >= now && !paused, "caught up within a range and signing: head {head}, slot {now}");
}

/// The same node catching up at 1.2 times the clock's pace (a lone peer
/// at 164 B/s, a block an answer every 25 s), gate (3) off as in
/// `far_catch_up`, so this is gate (4) on its own: its gap doesn't close by
/// `FAR_MIN_GAIN` within `FAR_STALL_SLOTS`, and gate (4) never holds it.
/// With gate (3) on, its answers moving the head toward the peer's within
/// `grace_slots` of each other hold it too. Must-fail: gate (4) with no
/// pace rule.
#[test]
fn far_behind_catching_up_little_faster_than_the_clock_signs() {
    let samples = far_catch_up(164, 2 * 3_600_000);
    let (first, last) = (samples[0].1, samples.last().unwrap().1);
    assert!(last > first + 200, "it gained: {first} to {last}");
    let held: Vec<u64> =
        samples.windows(2).filter(|w| w[0].0 >= START_PAUSE_MS && w[0].3 && w[1].3).map(|w| w[0].0 / 1_000).collect();
    assert!(held.is_empty(), "paused for more than a sample at (s) {:?}", &held[..held.len().min(12)]);
}

/// R4 (15 Nov): a node 50 blocks behind, within a range of the clock so
/// gate (4) is off, catching up from a peer whose answers each hold one
/// block and come 60 s late, two slots apart: from its first block in until
/// its head is within `follow_slots` of the head the serving peer claims,
/// duties stay paused, between answers too, and open once it is there.
/// Gate (3) counts the clock's slots: a devnet's fast clock once made its
/// 120 s under a real second, and a node joining from a checkpoint voted
/// between answers on a head 13 slots behind its peers'. Must-fail: gate
/// (3)'s window 1 s of the clock, as `grace_ms` was on a devnet.
#[test]
fn catching_up_signs_nothing_until_within_follow_slots_of_the_served_head() {
    let honest = chain(1, 1..=2_700, None);
    let mut n = net(2_701);
    for b in &honest[..2_650] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&honest, (0, 0), true);
    p.slow_from = Some(2_651);
    n.add_peer("o-honest", p);
    n.run(10_000);
    let follow = Cfg::default().follow_slots;
    let mut open = Vec::new();
    for t in 0..900 {
        n.advance(5_000);
        let l = n.local();
        if l.head_slot > 2_650 && l.head_slot + follow < 2_700 && !n.m.catching_up() {
            open.push((t * 5, l.head_slot));
        }
    }
    let l = n.local();
    assert!(l.head_slot + follow >= 2_700, "caught up: head {}", l.head_slot);
    assert!(open.is_empty(), "duties open behind the served head, (s, head): {:?}", &open[..open.len().min(8)]);
    assert!(!n.m.catching_up(), "duties open once within follow_slots of it");
}

/// A peer that serves nothing claims a head 299 slots past the honest
/// peer's, within the clock, beside the honest peer this node is level
/// with: it answers statuses and lets every block request time out, so it
/// stays trusted until it rests. Duties never
/// pause. Gate (3) needs blocks a peer served moving the head, and gate (4)
/// the gap closing; a bare claim moves nothing, so a liar can't stall
/// signing. Must-fail: gate (3) on a trusted peer's claim alone.
#[test]
fn a_liar_that_serves_nothing_pauses_no_duties() {
    let honest = chain(1, 1..=2_700, None);
    let mut n = net(3_000);
    for b in &honest {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o-honest", NetPeer::new(&honest, (0, 0), true));
    n.run(10_000);
    let mut liar = NetPeer::new(&honest, (0, 0), true);
    liar.status = Status { head_slot: 2_999, head_root: root(9, 2_999), ..liar.status };
    liar.mode = Mode::Talker;
    n.add_peer("o-liar", liar);
    let mut paused = Vec::new();
    let mut trusted = 0;
    for t in 0..240 {
        n.advance(5_000);
        if n.m.catching_up() {
            paused.push(t * 5);
        }
        if n.m.trusted_peers() == 2 {
            trusted += 1;
        }
    }
    assert!(trusted >= 12, "the liar is trusted for a minute or more: {trusted} samples");
    assert!(paused.is_empty(), "duties paused at (s) {:?}", &paused[..paused.len().min(8)]);
}

/// The same on a live chain (review A): the honest peer's head moves on a
/// block a slot with the clock, and a node 13 slots behind, as R4's was,
/// catches up by ranges a 400 B/s link cuts to a few blocks an answer, the
/// answers some 40 to 80 s apart. From its first block in until it is
/// first within `follow_slots` of the peer's head (a slot of slack for the
/// peer's last status), duties stay paused, and they open once it is
/// there. Past that the harness gossips nothing, so keeping up is the next
/// status's catch-up. Must-fail: the code before gate (3) counted slots,
/// with a 1 s `grace_ms` as on a devnet.
#[test]
fn catching_up_on_a_live_chain_signs_nothing_until_within_follow_slots() {
    let a = chain(1, 1..=4_000, None);
    let now = 2_701;
    let mut n = net(now);
    n.timeout_ms = Some(BRIDGE_TIMEOUT_MS);
    for b in &a[..2_687] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    let mut p = NetPeer::new(&a[..now as usize - 1], (0, 0), true);
    p.rate = Some(400);
    n.add_peer("o-peer", p);
    let follow = Cfg::default().follow_slots;
    let (mut open, mut level, mut opened) = (Vec::new(), None, false);
    paused_samples(&mut n, 1_800_000, |n, t| {
        let slot = (now * SLOT_MS + t) / SLOT_MS;
        let p = n.peers.get_mut("o-peer").unwrap();
        if let Some(b) = a.get(slot as usize - 1) {
            if p.chain.insert(b.slot, b.clone()).is_none() {
                p.held.insert(b.root, b.clone());
                p.status.head_slot = b.slot;
                p.status.head_root = b.root;
            }
        }
        let peer = p.status.head_slot;
        let l = n.local();
        if level.is_none() && l.head_slot > 2_687 && l.head_slot + follow + 1 < peer && !n.paused() {
            open.push((t / 1_000, l.head_slot, peer));
        }
        if level.is_none() && l.head_slot > 2_687 && l.head_slot + follow + 1 >= peer {
            level = Some(t / 1_000);
        }
        opened |= level.is_some() && !n.paused();
    });
    let level = level.expect("caught up");
    assert!(level > 600, "a catch-up of several answers: level at {level} s");
    assert!(open.is_empty(), "duties open behind the peer, (s, head, peer): {:?}", &open[..open.len().min(8)]);
    assert!(opened, "duties open once level");
}

/// rc.27: a peer's status names a head this node doesn't hold yet, its
/// block a slot ahead; the block then comes by another path than sync's
/// own imports (gossip), and the next slot's too, so the head moves past
/// the peer's. The shell says each is held (`Held`) before the head's
/// change: no range is asked of the peer, and its next status waits for
/// `status_idle_ms`. Without it (the shell before rc.27, which told the
/// machine only of its own imports), the held head reads as a level head
/// on another branch, and a range of blocks already held is fetched while
/// statuses go every `status_ms`.
#[test]
fn a_peers_head_held_by_another_path_is_no_other_branch() {
    let a = chain(1, 1..=102, None);
    let run = |told: bool| {
        let mut n = net(102);
        for b in &a[..100] {
            n.engine.import(b);
        }
        n.queue.push_back(Event::Local(n.local()));
        n.add_peer("o1", NetPeer::new(&a[..101], (0, 0), true));
        let mut fx = n.run(10_000);
        // Slot 101's block, then 102's, by gossip: the engine adds them, and
        // sync hears no outcome.
        for b in &a[100..] {
            n.engine.import(b);
            if told {
                n.queue.push_back(Event::Held { root: b.root });
            }
            fx.extend(n.tick(SLOT_MS));
        }
        for _ in 0..3 {
            fx.extend(n.tick(SLOT_MS));
        }
        assert_eq!(n.local().head_slot, 102);
        fx
    };
    let statuses = |fx: &[Effect<String>]| fx.iter().filter(|f| matches!(f, Effect::Status { .. })).count();
    let fx = run(true);
    assert!(ranges(&fx).is_empty(), "no range of held blocks: {:?}", ranges(&fx));
    assert!(by_roots(&fx).is_empty());
    assert_eq!(statuses(&fx), 1, "the first status only, the next at status_idle_ms");
    assert!(penalized(&fx).is_empty());
    let fx = run(false);
    assert!(!ranges(&fx).is_empty(), "untold, the held head is fetched as another branch's");
    // What one such false branch costs: the blocks of the head's chain
    // already held that came down (rc.27's estimate of the homes' MB an
    // hour: each block up to max_block_bytes).
    let held = imports(&fx).len();
    assert!(held > 0, "blocks already held came down");
    eprintln!(
        "untold: {:?} ranges, {held} blocks already held came down, at most {} bytes at max_block_bytes",
        ranges(&fx),
        held * Cfg::default().max_block_bytes
    );
}

/// `unheld_heads` lists the peers' status heads not held here, each once;
/// `Held` of a root no peer names asks and hands over nothing, and of a
/// peer's head takes it off the list.
#[test]
fn held_is_an_outcome_of_a_block_sync_didnt_hand_over() {
    let a = chain(1, 1..=40, None);
    let mut n = net(41);
    for b in &a[..30] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a[..31], (0, 0), true));
    n.add_peer("o2", NetPeer::new(&a[..31], (0, 0), true));
    n.run(10_000);
    assert_eq!(n.m.unheld_heads(), vec![root(1, 31)], "two peers, one root");
    let fx = n.step(Event::Held { root: root(9, 9) });
    assert!(ranges(&fx).is_empty() && by_roots(&fx).is_empty() && imports(&fx).is_empty(), "{fx:?}");
    assert_eq!(n.m.unheld_heads(), vec![root(1, 31)]);
    n.engine.import(&a[30]);
    n.step(Event::Held { root: root(1, 31) });
    assert!(n.m.unheld_heads().is_empty());
}

/// The shell's rule for `Held` (`chain_node::sync`): each peer's status
/// head the engine holds, before the head's change.
fn tell_held(n: &mut Net) {
    for r in n.m.unheld_heads() {
        if n.holds(&r) {
            n.queue.push_back(Event::Held { root: r });
        }
    }
}

/// `Held` of the parent a held block waits on hands that block over, as an
/// outcome `held` does: it leaves the orphans, its parent's want ends, and
/// no one is charged.
#[test]
fn held_of_an_orphans_parent_hands_the_orphan_over() {
    let a = chain(1, 1..=12, None);
    let mut n = net(12);
    for b in &a[..10] {
        n.engine.import(b);
    }
    let mut empty = NetPeer::new(&a, (0, 0), true);
    empty.held.clear();
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", empty);
    n.run(1_000);
    n.queue.push_back(Event::Orphan { peer: "o1".into(), block: a[11].clone() });
    n.run(1_000);
    assert_eq!(n.m.orphans(), 1, "slot 12's block waits on slot 11's");
    // Slot 11's block, the parent no peer gave, comes by gossip.
    n.engine.import(&a[10]);
    let fx = n.step(Event::Held { root: a[10].root });
    assert_eq!(imports(&fx), vec![a[11].root]);
    assert_eq!((n.m.orphans(), n.m.wants()), (0, 0));
    assert!(penalized(&fx).is_empty(), "{fx:?}");
}

/// `Held` of one peer's status head that is another peer's finalized
/// claim holds that claim too: once its ask by root fails, it isn't asked
/// again, as it is when untold (the store holds it, and the machine
/// doesn't know).
#[test]
fn held_of_a_root_another_peer_claims_finalized_holds_the_claim() {
    let a = chain(1, 1..=100, None);
    let fork = chain(2, 95..=96, Some(&a[93]));
    let f = fork[1].root;
    let run = |told: bool| {
        let mut n = net(200);
        for b in &a {
            n.engine.import(b);
        }
        finalize(&mut n, 2, 64, 1);
        n.queue.push_back(Event::Local(n.local()));
        // o1's head is the fork's top, 96, four slots below this node's:
        // no other branch to fetch, and a head the shell checks.
        let mut on_fork = a[..94].to_vec();
        on_fork.extend(fork.iter().cloned());
        let mut o1 = NetPeer::new(&on_fork, (2, 64), true);
        o1.mode = Mode::Talker;
        // o2's head is this node's; it claims epoch 3 finalized at 96.
        let mut o2 = NetPeer::new(&a, (2, 64), true);
        o2.status.finalized_epoch = 3;
        o2.status.finalized_root = f;
        o2.status.finalized_slot = 96;
        o2.mode = Mode::Talker;
        n.add_peer("o1", o1);
        n.add_peer("o2", o2);
        let first = n.run(10_000);
        assert_eq!(by_roots(&first), vec![("o2".to_string(), vec![f])], "o2's claim asked by root");
        // The fork's blocks by gossip.
        for b in &fork {
            n.engine.import(b);
        }
        if told {
            tell_held(&mut n);
        }
        // Past request_ms: o2's ask fails.
        let mut fx = Vec::new();
        for _ in 0..5 {
            fx.extend(n.tick(SLOT_MS));
        }
        assert!(penalized(&fx).is_empty(), "{fx:?}");
        fx
    };
    assert!(by_roots(&run(true)).is_empty(), "held: o2's claim isn't asked again");
    assert!(
        by_roots(&run(false)).iter().any(|(p, r)| p == "o2" && *r == vec![f]),
        "untold: o2's claim asked again once its ask fails"
    );
}

/// `Held` of one peer's head leaves another peer's head alone: a second
/// peer on a real other branch, its head at the same slot and not held
/// here, is fetched after the head's change, and its branch comes down.
#[test]
fn held_of_one_peers_head_leaves_another_branch_fetched() {
    let a = chain(1, 1..=102, None);
    let other = chain(3, 100..=101, Some(&a[98]));
    let mut n = net(102);
    for b in &a[..100] {
        n.engine.import(b);
    }
    n.queue.push_back(Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a[..101], (0, 0), true));
    let mut branch = a[..99].to_vec();
    branch.extend(other.iter().cloned());
    n.add_peer("o2", NetPeer::new(&branch, (0, 0), true));
    let mut fx = n.run(10_000);
    assert!(ranges(&fx).is_empty(), "both heads a slot ahead: {:?}", ranges(&fx));
    // Slot 101's block, then 102's, by gossip, the shell saying what it holds.
    for b in &a[100..] {
        n.engine.import(b);
        tell_held(&mut n);
        fx.extend(n.tick(SLOT_MS));
    }
    let asked = ranges(&fx);
    assert!(!asked.is_empty() && asked.iter().all(|r| r.0 == "o2"), "the other branch's peer alone: {asked:?}");
    assert!(by_roots(&fx).is_empty(), "{:?}", by_roots(&fx));
    assert!(n.engine.known.contains_key(&other[1].root), "its head came down");
    assert!(penalized(&fx).is_empty(), "{fx:?}");
}
