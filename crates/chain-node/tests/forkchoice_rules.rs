//! Fork choice's rules that CHAIN-SPEC 8.9's traces don't show: what the
//! store asks of its shell, the moves it refuses, its restart input, 2.7's
//! age at a restart at each edge, the marks a restart keeps, a tick far
//! ahead, a schedule that changes, sums past u64, and the two-thirds guard
//! (option (b) of 8.8's capture case). Each case is written from
//! CHAIN-SPEC 8.8's text, or from this machine's contract with its shell
//! where 8.8 leaves that to the node.

mod forkchoice_common;

use chain_node::sm::forkchoice::trace::TraceRoster;
use chain_node::sm::forkchoice::{
    restore, step, Alert, ChainCheckpoint, ChainVote, Disk, Effect, Event, FixedClock, Head, Invalid, Mark, NewBlock,
    Options, Refusal, Release, Restore, Roster, Saved, SlotClock, Store, TwoThirds, Values, Vote, VoteOutcome, Wait,
};
use forkchoice_common::{r, Case, Runner, B32};
use std::collections::BTreeMap;

const CLOCK: FixedClock = FixedClock {
    genesis_ms: 0,
    slot_ms: 30_000,
    slots_per_epoch: 2,
    values: Values {
        vote_deadline_ms: 17_000,
        proposer_boost_window_bps: 10_000,
        proposer_boost_pct: 40,
        restart_age_bound_ms: None,
        backup_delay_ms: 0,
        block_send_ms: 0,
    },
};

/// The traces' clock with 2.7's age bound for a restart at 300,000 ms, as
/// store/restart-too-old has it.
const AGED: FixedClock = FixedClock { values: Values { restart_age_bound_ms: Some(300_000), ..CLOCK.values }, ..CLOCK };

/// The traces' roster: keys 101 to 105 weigh 10 to 50, W 150.
fn std_roster() -> Roster {
    Roster {
        w: 150,
        slots_per_epoch: 2,
        slices: [(101, 10), (102, 20), (103, 30), (104, 40), (105, 50)].iter().map(|(k, s)| (r(*k), *s)).collect(),
    }
}

fn case() -> Case {
    Case {
        id: "rules".into(),
        about: String::new(),
        clock: CLOCK.into(),
        anchor: r(1),
        start_ms: 0,
        rosters: vec![TraceRoster::new(0, std_roster())],
        release: None,
        options: Options::default(),
        marks_stored: false,
        bundles_stored: false,
        steps: vec![],
    }
}

fn c(epoch: u64, root: u64) -> ChainCheckpoint {
    ChainCheckpoint { epoch, root: r(root) }
}

fn block(root: u64, slot: u64, parent: u64) -> NewBlock {
    NewBlock { root: r(root), slot, parent: r(parent), arrival_ms: slot * 30_000 + 500, ..NewBlock::default() }
}

fn ev(b: NewBlock) -> Event {
    Event::Block(Box::new(b))
}

fn tick(t: u64) -> Event {
    Event::Tick { time_ms: t }
}

fn vote(slot: u64, target: ChainCheckpoint, head: u64, keys: &[u64]) -> Vote {
    Vote {
        vote: ChainVote { slot, head: r(head), target, ..ChainVote::default() },
        keys: keys.iter().map(|k| r(*k)).collect(),
    }
}

fn head_of(s: &Store) -> u64 {
    match s.head() {
        Head::Block(b) => u64::from_be_bytes(b[24..].try_into().unwrap()),
        Head::NoWeights(c) => panic!("no weights for {c:?}"),
    }
}

/// A store on its own, with no shell answering.
fn bare() -> (Store, Vec<Effect>) {
    Store::new(r(1), 0, Options::default(), &CLOCK).expect("anchor")
}

fn run(s: Store, e: Event) -> (Store, Vec<Effect>) {
    step(s, e, &CLOCK)
}

#[test]
fn the_store_asks_for_the_justified_roster_and_never_guesses_a_head() {
    // 8.8 weights: a key weighs its slice in justified's checkpoint state's
    // roster. Until the shell sends it, the head says so.
    let (s, fx) = bare();
    let anchor = c(0, 1);
    let saved = Saved {
        justified: anchor,
        finalized: anchor,
        unrealized_justified: anchor,
        unrealized_finalized: anchor,
        time_ms: 0,
        marks: Some(vec![]),
    };
    assert_eq!(
        fx,
        vec![Effect::Persist(saved), Effect::NeedWeights { checkpoint: anchor }, Effect::Head(Head::NoWeights(anchor)),]
    );
    // A roster for another checkpoint is a stale answer: kept nowhere.
    let (s, fx) = run(s, Event::Weights { checkpoint: c(1, 1), roster: std_roster() });
    assert_eq!((fx, s.head()), (vec![], Head::NoWeights(anchor)));
    // The state's anchor stub (0, zero) names the anchor checkpoint.
    let (s, fx) = run(s, Event::Weights { checkpoint: ChainCheckpoint::default(), roster: std_roster() });
    assert_eq!(fx, vec![Effect::Head(Head::Block(r(1)))]);
    assert_eq!(s.weights(&CLOCK).unwrap()[&r(1)], 0);
}

#[test]
fn a_block_that_justifies_says_so_writes_the_checkpoints_and_asks_again() {
    // 8.8 a block, step 3, update(j, f); "Restart": the four checkpoints are
    // written whenever they change.
    let (s, _) = bare();
    let (s, _) = run(s, Event::Weights { checkpoint: c(0, 1), roster: std_roster() });
    let (s, _) = run(s, tick(90_500));
    let (s, fx) = run(s, ev(block(2, 1, 1)));
    assert_eq!(fx, vec![Effect::Added { root: r(2), votes: vec![] }, Effect::Head(Head::Block(r(2)))]);
    let (s, fx) = run(s, ev(NewBlock { justified: c(1, 2), ..block(3, 3, 2) }));
    let saved = Saved {
        justified: c(1, 2),
        finalized: c(0, 1),
        unrealized_justified: c(0, 1),
        unrealized_finalized: c(0, 1),
        time_ms: 90_500,
        marks: None,
    };
    assert_eq!(
        fx,
        vec![
            Effect::Added { root: r(3), votes: vec![] },
            Effect::Justified { from: c(0, 1), to: c(1, 2) },
            Effect::Persist(saved),
            Effect::NeedWeights { checkpoint: c(1, 2) },
            Effect::Head(Head::NoWeights(c(1, 2))),
        ]
    );
    let (s, fx) = run(s, Event::Weights { checkpoint: c(1, 2), roster: std_roster() });
    assert_eq!((fx, head_of(&s)), (vec![Effect::Head(Head::Block(r(3)))], 3));
}

#[test]
fn finality_prunes_and_a_network_mark_expires_with_effects() {
    // 8.8 the end of every event: the prune when finalized moved, and "a
    // mark from the network lasts until finalized.epoch is at least 4 more
    // than the epoch the node made it in".
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(30_100));
    run.event(ev(block(2, 1, 1)));
    run.event(ev(NewBlock { arrival_ms: 30_200, ..block(3, 1, 1) }));
    run.event(tick(60_100));
    // The mark is written with its source: the network, in epoch 1.
    let fx = run.event(Event::Evidence { keys: vec![r(101)] });
    assert!(matches!(&fx[..], [Effect::Persist(s)] if s.marks == Some(vec![(r(101), Mark::Network(1))])), "{fx:?}");
    run.event(tick(150_100));
    let fx = run.event(ev(NewBlock { justified: c(2, 2), finalized: c(1, 2), ..block(4, 5, 2) }));
    assert!(fx.contains(&Effect::Finalized { from: c(0, 1), to: c(1, 2) }), "{fx:?}");
    assert!(fx.contains(&Effect::Pruned { roots: vec![r(1), r(3)] }), "{fx:?}");
    assert!(!fx.iter().any(|e| matches!(e, Effect::MarkExpired { .. })), "made in epoch 1, finalized at 1");
    run.event(tick(330_100));
    // Finalized at epoch 4: the mark made in epoch 1 stays.
    let fx = run.event(ev(NewBlock { justified: c(4, 5), finalized: c(4, 5), ..block(5, 8, 4) }));
    assert!(fx.contains(&Effect::Finalized { from: c(1, 2), to: c(4, 5) }), "{fx:?}");
    assert_eq!(run.store().equivocators().collect::<Vec<_>>(), vec![r(101)]);
    // Finalized at epoch 5 = 1 + 4: it ends.
    let fx = run.event(ev(NewBlock { justified: c(5, 6), finalized: c(5, 6), ..block(6, 10, 5) }));
    assert!(fx.contains(&Effect::MarkExpired { key: r(101) }), "{fx:?}");
    assert_eq!(run.store().equivocators().count(), 0);
}

#[test]
fn a_network_vote_says_why_it_waits() {
    // 8.8 a vote, checks 2 and 5: a network vote whose head the store lacks,
    // or whose slot has not passed, waits; the store keeps no queue.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(30_500));
    let fx = run.event(Event::Vote(vote(1, c(0, 1), 2, &[101])));
    assert_eq!(fx, vec![Effect::Vote(VoteOutcome::Waits(Wait::UnknownRoot))]);
    run.event(ev(block(2, 1, 1)));
    let fx = run.event(Event::Vote(vote(1, c(0, 1), 2, &[101])));
    assert_eq!(fx, vec![Effect::Vote(VoteOutcome::Waits(Wait::OwnSlot))]);
    assert!(run.store().latest().is_empty());
}

#[test]
fn moves_the_store_has_no_rule_for_are_refused_and_change_nothing() {
    let (s, _) = bare();
    let (s, _) = run(s, tick(60_100));
    // A block root of zero: zero means "no boost" and the anchor stub.
    let (s, fx) = run(s, ev(block(0, 1, 1)));
    assert!(matches!(fx[..], [Effect::Illegal { .. }]), "{fx:?}");
    // A roster with no slots an epoch: the boost would divide by zero.
    let bad = Roster { slots_per_epoch: 0, ..std_roster() };
    let (s, fx) = run(s, Event::Weights { checkpoint: c(0, 1), roster: bad });
    assert!(matches!(fx[..], [Effect::Illegal { .. }]), "{fx:?}");
    assert_eq!(s.head(), Head::NoWeights(c(0, 1)));
    let (s, fx) = run(s, ev(block(2, 1, 1)));
    assert!(matches!(fx[0], Effect::Added { .. }));
    // The release checkpoint comes before any block (8.8: the node fetches
    // its header before it adds a block).
    let rel = Release { epoch: 1, root: r(2), slot: 1, chain: [(r(2), 1)].into_iter().collect() };
    let (s, fx) = run(s, Event::Release(rel));
    assert!(matches!(fx[..], [Effect::Illegal { .. }]), "{fx:?}");
    assert_eq!(s.release(), None);
    assert!(Store::new([0; 32], 0, Options::default(), &CLOCK).is_err());
}

#[test]
fn a_root_a_held_block_names_as_its_parent_cannot_come_back() {
    // Finalizing block 3 prunes its parent 2, which block 3 still names.
    // Block 2 itself coming again is refused as any block whose parent is
    // gone. A block hashes to its root, so another block under root 2 is
    // input no node can see; taking it would give block 3 a parent at a
    // later slot.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(150_100));
    run.event(ev(block(2, 1, 1)));
    run.event(ev(block(3, 2, 2)));
    run.event(ev(NewBlock { justified: c(2, 4), finalized: c(1, 3), ..block(4, 4, 3) }));
    assert_eq!(run.store().blocks().map(|(b, _)| b).collect::<Vec<_>>(), vec![r(3), r(4)]);
    let fx = run.event(ev(block(2, 1, 1)));
    assert_eq!(fx, vec![Effect::Refused { root: r(2), why: Refusal::UnknownParent }]);
    let fx = run.event(ev(block(2, 5, 4)));
    assert!(matches!(fx[..], [Effect::Illegal { .. }]), "{fx:?}");
    assert_eq!(head_of(run.store()), 4);
}

#[test]
fn restore_refuses_blocks_it_cannot_build_on() {
    // 8.8 restart: the blocks of the finalized chain and above. The store
    // can't start without finalized's block, and every walk needs parents
    // at lower slots.
    let a = c(0, 1);
    let saved =
        Saved { justified: a, finalized: a, unrealized_justified: a, unrealized_finalized: a, time_ms: 0, marks: None };
    let anchor = NewBlock { root: r(1), ..NewBlock::default() };
    let try_ = |blocks: Vec<NewBlock>| {
        restore(r(1), Disk::new(saved.clone(), blocks), 60_000, None, Options::default(), &CLOCK).map(|_| ())
    };
    let invalid = |why| Err(Restore::Invalid(Invalid(why)));
    assert_eq!(try_(vec![anchor.clone(), block(2, 1, 1)]), Ok(()));
    assert_eq!(try_(vec![block(2, 1, 1)]), invalid("the blocks lack finalized's block"));
    assert_eq!(try_(vec![anchor.clone(), block(2, 1, 1), block(2, 1, 1)]), invalid("a block given twice"));
    assert_eq!(
        try_(vec![anchor.clone(), block(2, 1, 3), block(3, 1, 1)]),
        invalid("a block at or before its parent's slot")
    );
    assert_eq!(try_(vec![anchor.clone(), block(0, 1, 1)]), invalid("a block root of zero"));
    assert!(restore([0; 32], Disk::new(saved, vec![anchor]), 0, None, Options::default(), &CLOCK).is_err());
}

#[test]
fn a_tick_far_ahead_pulls_up_as_every_epoch_start_would() {
    // 8.8 a tick: at each epoch start it crosses, update(unrealized pair).
    // The store stops once a pull-up changes nothing past the held blocks'
    // epochs; the result is the same as ticking slot by slot, and a tick to
    // the end of time ends.
    let build = || {
        let mut run = Runner::new(&case(), Options::default());
        run.event(tick(30_500));
        run.event(ev(block(2, 1, 1)));
        run.event(tick(150_100));
        run.event(ev(NewBlock { unrealized_justified: c(2, 2), unrealized_finalized: c(1, 2), ..block(3, 5, 2) }));
        run
    };
    let far = 30_000 * 2_000 + 7;
    let mut one = build();
    one.event(tick(far));
    let mut each = build();
    for t in (180_000..=far).step_by(30_000) {
        each.event(tick(t));
    }
    each.event(tick(far));
    assert_eq!(one.store().saved(), each.store().saved());
    assert_eq!(one.store().saved().justified, c(2, 2));
    assert_eq!((one.store().head(), one.store().boost_root()), (each.store().head(), each.store().boost_root()));
    let mut end = build();
    end.event(tick(u64::MAX));
    assert_eq!(end.store().time_ms(), u64::MAX);
    assert_eq!(Saved { time_ms: far, ..end.store().saved() }, one.store().saved());
}

#[test]
fn weights_sum_past_u64() {
    // 8.8 weight(r): two keys of slice u64::MAX and the boost add up past
    // u64; the store sums in u128 and never overflows.
    let big = Roster {
        w: u64::MAX,
        slots_per_epoch: 2,
        slices: [(101, u64::MAX), (102, u64::MAX)].iter().map(|(k, s)| (r(*k), *s)).collect(),
    };
    let (s, _) = bare();
    let (s, _) = run(s, Event::Weights { checkpoint: c(0, 1), roster: big });
    let (s, _) = run(s, tick(30_500));
    let (s, _) = run(s, ev(NewBlock { votes: vec![], ..block(2, 1, 1) }));
    let (s, _) = run(s, tick(60_100));
    let (s, fx) = run(s, Event::Vote(vote(1, c(0, 1), 2, &[101, 102])));
    assert_eq!(fx[0], Effect::Vote(VoteOutcome::Applied));
    let w = s.weights(&CLOCK).unwrap();
    assert_eq!(w[&r(2)], 2 * u128::from(u64::MAX));
    // A network vote for the last epoch there is: refused by the window.
    let (_, fx) = run(s, Event::Vote(vote(1, c(u64::MAX, 1), 2, &[101])));
    assert_eq!(fx[0], Effect::Vote(VoteOutcome::Refused(chain_node::sm::forkchoice::VoteRefusal::EpochWindow)));
}

/// The capture case of 8.8's last part, at its smallest. Block 2 at slot 1;
/// the public branch has block 3 at slot 2 and block 4 at slot 3, which
/// justifies (1, 3), pulled up the same; the fork has block 5 at slot 2, block 6 at slot 4 and
/// block 7 at slot 5, which justifies (2, 6). Then block 8 on the fork
/// finalizes (2, 6).
fn capture(options: Options, bits: TwoThirds) -> (Runner, Vec<Effect>, Vec<Effect>) {
    let mut run = Runner::new(&case(), options);
    run.event(tick(150_100));
    run.event(ev(block(2, 1, 1)));
    run.event(ev(block(3, 2, 2)));
    run.event(ev(block(5, 2, 2)));
    run.event(ev(NewBlock { justified: c(1, 3), unrealized_justified: c(1, 3), ..block(4, 3, 3) }));
    assert_eq!(run.store().justified(), c(1, 3));
    run.event(ev(block(6, 4, 5)));
    let seven = run.event(ev(NewBlock { justified: c(2, 6), two_thirds: bits, ..block(7, 5, 6) }));
    run.event(tick(210_100));
    let eight = run.event(ev(NewBlock { justified: c(3, 7), finalized: c(2, 6), two_thirds: bits, ..block(8, 7, 7) }));
    (run, seven, eight)
}

#[test]
fn option_a_moves_to_the_forks_justified_checkpoint_with_the_alert() {
    // 8.8: rule version 1 keeps Ethereum's rule, option (a), with the alert
    // on justified.
    let (run, seven, eight) = capture(Options::default(), TwoThirds::default());
    let alert = Effect::Alert(Alert::JustifiedBranch { from: c(1, 3), to: c(2, 6) });
    assert!(seven.contains(&alert), "{seven:?}");
    assert!(eight.contains(&Effect::Finalized { from: c(0, 1), to: c(2, 6) }), "{eight:?}");
    assert_eq!((run.store().finalized(), head_of(run.store())), (c(2, 6), 8));
}

#[test]
fn the_two_thirds_guard_keeps_its_branch_without_two_thirds() {
    // Option (b): a checkpoint that conflicts with the store's justified,
    // justified or finalized, is taken only with more than two thirds of W
    // behind it. Without the bit the store stays on its branch.
    let guard = Options { two_thirds_guard: true };
    let (run, seven, eight) = capture(guard, TwoThirds::default());
    assert!(!seven.iter().any(|e| matches!(e, Effect::Alert(_) | Effect::Justified { .. })), "{seven:?}");
    assert!(!eight.iter().any(|e| matches!(e, Effect::Finalized { .. })), "{eight:?}");
    assert_eq!((run.store().justified(), run.store().finalized()), (c(1, 3), c(0, 1)));
    assert_eq!(head_of(run.store()), 4);
}

#[test]
fn the_two_thirds_guard_moves_with_two_thirds() {
    let guard = Options { two_thirds_guard: true };
    let bits = TwoThirds { justified: true, unrealized_justified: false };
    let (run, seven, _) = capture(guard, bits);
    assert!(seven.contains(&Effect::Alert(Alert::JustifiedBranch { from: c(1, 3), to: c(2, 6) })), "{seven:?}");
    assert_eq!((run.store().justified(), run.store().finalized()), (c(3, 7), c(2, 6)));
    // With the guard off the bits change nothing: the same as option (a).
    let (off, _, _) = capture(Options::default(), bits);
    assert_eq!(off.store().saved(), run.store().saved());
}

#[test]
fn the_two_thirds_guard_takes_a_checkpoint_on_its_own_chain() {
    // The guard never holds back a checkpoint that descends from justified:
    // the public branch's own (2, 4) is taken with no bit.
    let guard = Options { two_thirds_guard: true };
    let mut run = Runner::new(&case(), guard);
    run.event(tick(150_100));
    run.event(ev(block(2, 1, 1)));
    run.event(ev(NewBlock { justified: c(1, 2), ..block(3, 3, 2) }));
    run.event(ev(block(4, 4, 3)));
    run.event(ev(NewBlock { justified: c(2, 4), finalized: c(1, 2), ..block(5, 5, 4) }));
    assert_eq!((run.store().justified(), run.store().finalized()), (c(2, 4), c(1, 2)));
}

#[test]
fn refused_blocks_report_the_first_reason() {
    // 8.8 a block: the first reason in order decides, and an off-finalized
    // block whose own finalized is another checkpoint at the store's epoch
    // or later raises "another chain finalized".
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(150_500));
    run.event(ev(block(2, 1, 1)));
    run.event(ev(block(6, 2, 2)));
    run.event(ev(NewBlock { justified: c(2, 2), finalized: c(1, 2), ..block(4, 5, 2) }));
    let fx = run.event(ev(NewBlock { finalized: c(1, 6), ..block(7, 5, 6) }));
    assert_eq!(
        fx,
        vec![
            Effect::Refused { root: r(7), why: Refusal::OffFinalized },
            Effect::Alert(Alert::AnotherChainFinalized { theirs: c(1, 6) }),
        ]
    );
    // Duplicate comes before every other reason.
    let fx = run.event(ev(block(4, 9, 77)));
    assert_eq!(fx, vec![Effect::Refused { root: r(4), why: Refusal::Duplicate }]);
}

#[test]
fn equal_stores_pick_the_same_head_whatever_the_vote_order() {
    // 8.8 the head: no arrival order enters it. The same votes in two
    // orders give the same store and head.
    let votes = [vote(1, c(0, 1), 2, &[101, 102]), vote(1, c(0, 1), 3, &[103]), vote(1, c(0, 1), 3, &[104])];
    let mut heads = BTreeMap::new();
    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let mut run = Runner::new(&case(), Options::default());
        run.event(tick(30_500));
        run.event(ev(block(2, 1, 1)));
        run.event(ev(NewBlock { arrival_ms: 30_600, ..block(3, 1, 1) }));
        run.event(tick(60_100));
        for i in order {
            run.event(Event::Vote(votes[i].clone()));
        }
        heads.insert(head_of(run.store()), run.store().weights(&CLOCK).unwrap());
    }
    assert_eq!(heads.len(), 1, "{heads:?}");
    assert_eq!(heads.keys().next(), Some(&3));
}

#[test]
fn the_two_thirds_guard_lets_a_newer_releases_checkpoint_through() {
    // Under the guard the release checkpoint needs no bit: it comes signed
    // with the release, and update(c, c) takes it. A restart under a newer
    // release reaches it: the rebuild keeps every held block above
    // finalized, and L7 filters only blocks being added, so the store can
    // still hold branch 3, off the new release's chain, with justified
    // (1, 3) on it and nothing finalized past the fork at block 2. The
    // release checkpoint (2, 5) conflicts with (1, 3) and has no bit.
    let guard = Options { two_thirds_guard: true };
    let mut run = Runner::new(&case(), guard);
    run.event(tick(120_500));
    run.event(ev(block(2, 1, 1)));
    run.event(ev(block(3, 2, 2)));
    run.event(ev(NewBlock { justified: c(1, 3), ..block(4, 3, 3) }));
    assert_eq!((run.store().justified(), run.store().finalized()), (c(1, 3), c(0, 1)));
    let newer = Release { epoch: 2, root: r(5), slot: 4, chain: [(r(2), 1), (r(5), 4)].into_iter().collect() };
    run.restart_under(120_600, &[], Some(newer)).expect("a restart");
    let held: Vec<B32> = run.store().blocks().map(|(b, _)| b).collect();
    assert_eq!(held, vec![r(1), r(2), r(3), r(4)], "branch 3 is still held");
    assert_eq!(run.store().justified(), c(1, 3));
    let fx = run.event(ev(block(5, 4, 2)));
    assert!(fx.contains(&Effect::Finalized { from: c(0, 1), to: c(2, 5) }), "{fx:?}");
    assert!(fx.contains(&Effect::Alert(Alert::JustifiedBranch { from: c(1, 3), to: c(2, 5) })), "{fx:?}");
    assert_eq!((run.store().justified(), run.store().finalized()), (c(2, 5), c(2, 5)));
}

#[test]
fn the_two_thirds_guard_finalizes_an_ancestor_of_justified() {
    // Ordinary finality under the guard: justified is (3, 6) when a block
    // finalizes (2, 4), whose root 6 descends from. That is no conflict, so
    // it needs no bit.
    let guard = Options { two_thirds_guard: true };
    let mut run = Runner::new(&case(), guard);
    run.event(tick(210_100));
    run.event(ev(block(2, 1, 1)));
    run.event(ev(block(4, 4, 2)));
    run.event(ev(NewBlock { justified: c(2, 4), ..block(5, 5, 4) }));
    run.event(ev(block(6, 6, 5)));
    run.event(ev(NewBlock { justified: c(3, 6), ..block(7, 7, 6) }));
    assert_eq!(run.store().justified(), c(3, 6));
    run.event(tick(240_100));
    run.event(ev(NewBlock { justified: c(3, 6), finalized: c(2, 4), ..block(8, 8, 7) }));
    assert_eq!((run.store().justified(), run.store().finalized()), (c(3, 6), c(2, 4)));
}

#[test]
fn a_key_whose_mark_expires_weighs_again() {
    // 8.8: "weight(r) is the sum of the weights of the keys k that meet all
    // three: k is not in equivocators ...". Key 101 votes for block 3, then
    // a network mark of epoch 6 takes its 10 away; when finalized reaches
    // epoch 10 the mark ends and block 3 weighs it again. Justified doesn't
    // move in that event, so the store keeps its roster.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(30_100));
    run.event(ev(block(2, 1, 1)));
    run.event(tick(330_100));
    run.event(ev(block(3, 11, 2)));
    run.event(tick(360_100));
    let fx = run.event(Event::Vote(vote(11, c(5, 2), 3, &[101])));
    assert_eq!(fx[0], Effect::Vote(VoteOutcome::Applied));
    let w = |run: &Runner| {
        let w = run.store().weights(&CLOCK).unwrap();
        w[&r(3)] - w.get(&r(4)).copied().unwrap_or(w[&r(3)])
    };
    run.event(Event::Evidence { keys: vec![r(101)] });
    run.event(tick(630_100));
    run.event(ev(NewBlock { justified: c(10, 3), ..block(4, 21, 3) }));
    assert_eq!(w(&run), 0, "marked: block 3 weighs what block 4 does");
    run.event(tick(660_100));
    let fx = run.event(ev(NewBlock { justified: c(10, 3), finalized: c(10, 3), ..block(5, 22, 4) }));
    assert!(fx.contains(&Effect::MarkExpired { key: r(101) }), "{fx:?}");
    assert!(!fx.iter().any(|e| matches!(e, Effect::NeedWeights { .. })), "{fx:?}");
    assert_eq!(w(&run), 10, "key 101's slice is back on block 3");
}

#[test]
fn a_roster_sent_again_replaces_the_first() {
    // The shell may send a checkpoint's roster again; the store weighs with
    // the one it holds last.
    let (s, _) = bare();
    let (s, _) = run(s, Event::Weights { checkpoint: c(0, 1), roster: std_roster() });
    let (s, _) = run(s, tick(30_500));
    let (s, _) = run(s, ev(block(2, 1, 1)));
    let (s, _) = run(s, tick(60_100));
    let (s, _) = run(s, Event::Vote(vote(1, c(0, 1), 2, &[105])));
    assert_eq!(s.weights(&CLOCK).unwrap()[&r(2)], 50);
    let heavier = Roster { slices: [(r(105), 70)].into_iter().collect(), ..std_roster() };
    let (s, _) = run(s, Event::Weights { checkpoint: c(0, 1), roster: heavier });
    assert_eq!(s.weights(&CLOCK).unwrap()[&r(2)], 70);
}

#[test]
fn a_mark_from_the_finalized_chain_never_expires() {
    // 8.8: "When a prune removes the block as an ancestor of finalized, on
    // the finalized chain, its mark stays for the life of the store." Block
    // 2's FAULTS item marks key 102; block 2 is pruned in epoch 1 as an
    // ancestor of finalized, and the mark is still there when finalized
    // reaches epoch 5, past the 4 epochs a network mark of epoch 1 lasts.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(60_100));
    run.event(ev(NewBlock { faults: vec![vec![r(102)]], ..block(2, 1, 1) }));
    run.event(ev(block(3, 2, 2)));
    run.event(tick(90_100));
    let fx = run.event(ev(NewBlock { justified: c(1, 3), finalized: c(1, 3), ..block(4, 3, 3) }));
    assert!(fx.contains(&Effect::Pruned { roots: vec![r(1), r(2)] }), "{fx:?}");
    run.event(tick(330_100));
    let fx = run.event(ev(NewBlock { justified: c(5, 5), finalized: c(5, 5), ..block(5, 10, 4) }));
    assert!(fx.contains(&Effect::Pruned { roots: vec![r(3), r(4)] }), "{fx:?}");
    assert_eq!(run.store().equivocators().collect::<Vec<_>>(), vec![r(102)]);
}

#[test]
fn best_justified_takes_only_checkpoints_on_finalizeds_chain() {
    // bestJustified's candidates must be on finalized's chain themselves
    // (the clause the spec lane adds to 8.8, as the Lean model has it).
    // Block 6, on branch 5, carries an unrealized (3, 3) of branch 3. When
    // block 7 finalizes (2, 5), the fallback takes (2, 5), not (3, 3), so
    // justified's block is never pruned.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(90_500));
    run.event(ev(block(2, 1, 1)));
    run.event(ev(block(3, 3, 2)));
    run.event(ev(NewBlock { arrival_ms: 90_600, ..block(5, 3, 2) }));
    run.event(tick(210_500));
    run.event(ev(NewBlock { justified: c(3, 3), finalized: c(1, 2), ..block(4, 7, 3) }));
    run.event(ev(NewBlock { unrealized_justified: c(3, 3), ..block(6, 5, 5) }));
    run.event(tick(240_500));
    let fx = run.event(ev(NewBlock { justified: c(2, 5), finalized: c(2, 5), ..block(7, 8, 6) }));
    assert!(fx.contains(&Effect::Alert(Alert::JustifiedBranch { from: c(3, 3), to: c(2, 5) })), "{fx:?}");
    assert_eq!((run.store().justified(), run.store().finalized()), (c(2, 5), c(2, 5)));
    assert!(run.store().blocks().any(|(b, _)| b == r(5)));
    assert_eq!(head_of(run.store()), 7);
}

#[test]
fn the_unrealized_pair_takes_only_checkpoints_on_finalizeds_chain() {
    // The store's unrealized pair takes a block's only where it is later and
    // on finalized's chain (the clause the spec lane adds to 8.8). Block 3's
    // unrealized checkpoints name block 9, which the store never held.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(150_100));
    run.event(ev(block(2, 1, 1)));
    let fx = run.event(ev(NewBlock { unrealized_justified: c(2, 9), unrealized_finalized: c(1, 9), ..block(3, 5, 2) }));
    assert!(!fx.iter().any(|e| matches!(e, Effect::Persist(_))), "{fx:?}");
    assert_eq!((run.store().unrealized_justified(), run.store().unrealized_finalized()), (c(0, 1), c(0, 1)));
    // The same pair on the chain is taken.
    let fx = run.event(ev(NewBlock { unrealized_justified: c(2, 2), unrealized_finalized: c(1, 2), ..block(4, 5, 2) }));
    assert!(fx.iter().any(|e| matches!(e, Effect::Persist(_))), "{fx:?}");
    assert_eq!((run.store().unrealized_justified(), run.store().unrealized_finalized()), (c(2, 2), c(1, 2)));
}

#[test]
fn a_new_finalized_is_a_block_at_or_before_its_epochs_first_slot() {
    // A new finalized is taken only when its block is held at or before its
    // epoch's first slot (the clause the spec lane adds to 8.8). Block 3 is
    // at slot 3, after epoch 1's first slot 2, so (1, 3) names no
    // checkpoint; (1, 2) does.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(150_100));
    run.event(ev(block(2, 1, 1)));
    run.event(ev(block(3, 3, 2)));
    let fx = run.event(ev(NewBlock { finalized: c(1, 3), ..block(4, 4, 3) }));
    assert!(!fx.iter().any(|e| matches!(e, Effect::Finalized { .. })), "{fx:?}");
    let fx = run.event(ev(NewBlock { justified: c(2, 4), finalized: c(1, 2), ..block(5, 5, 4) }));
    assert!(fx.contains(&Effect::Finalized { from: c(0, 1), to: c(1, 2) }), "{fx:?}");
}

#[test]
fn the_two_thirds_guard_holds_back_another_checkpoint_of_the_same_epoch() {
    // Under the guard, two checkpoints conflict when neither is on the
    // other's chain. Justified is (1, 2), epoch 1's checkpoint on the chain
    // of block 4 (slot 3); block 3, at slot 2 on 2, makes (1, 3) epoch 1's
    // checkpoint on its own chain. Root 3 descends from root 2, yet (1, 3)
    // conflicts with (1, 2), so the guard holds back a finalized (1, 3)
    // that has no bit.
    let guard = Options { two_thirds_guard: true };
    let mut run = Runner::new(&case(), guard);
    run.event(tick(150_100));
    run.event(ev(block(2, 1, 1)));
    run.event(ev(NewBlock { justified: c(1, 2), ..block(4, 3, 2) }));
    run.event(ev(block(3, 2, 2)));
    assert_eq!(run.store().justified(), c(1, 2));
    let fx = run.event(ev(NewBlock { justified: c(2, 5), finalized: c(1, 3), ..block(5, 4, 3) }));
    assert!(!fx.iter().any(|e| matches!(e, Effect::Finalized { .. })), "{fx:?}");
    assert_eq!((run.store().justified(), run.store().finalized()), (c(1, 2), c(0, 1)));
    // Without the guard, option (a), the store takes it.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(150_100));
    run.event(ev(block(2, 1, 1)));
    run.event(ev(NewBlock { justified: c(1, 2), ..block(4, 3, 2) }));
    run.event(ev(block(3, 2, 2)));
    run.event(ev(NewBlock { justified: c(2, 5), finalized: c(1, 3), ..block(5, 4, 3) }));
    assert_eq!((run.store().justified(), run.store().finalized()), (c(2, 5), c(1, 3)));
}

/// A clock with a schedule change at slot 4: two slots an epoch and the
/// launch values before it; four slots an epoch, a window of 5,000 basis
/// points (8,500 ms) and a boost of 20% from it. Epoch 2 is slots 4 to 7,
/// epoch 3 slots 8 to 11.
struct Changing;

impl Changing {
    const AT: u64 = 4;
}

impl SlotClock for Changing {
    fn slot_at(&self, t_ms: u64) -> u64 {
        t_ms / 30_000
    }
    fn slot_start(&self, slot: u64) -> u64 {
        slot * 30_000
    }
    fn epoch(&self, slot: u64) -> u64 {
        if slot < Self::AT {
            slot / 2
        } else {
            2 + (slot - Self::AT) / 4
        }
    }
    fn first_slot(&self, epoch: u64) -> u64 {
        if epoch < 2 {
            epoch * 2
        } else {
            Self::AT + (epoch - 2) * 4
        }
    }
    fn values(&self, slot: u64) -> Values {
        if slot < Self::AT {
            CLOCK.values
        } else {
            Values {
                vote_deadline_ms: 17_000,
                proposer_boost_window_bps: 5_000,
                proposer_boost_pct: 20,
                restart_age_bound_ms: None,
                backup_delay_ms: 0,
                block_send_ms: 0,
            }
        }
    }
}

#[test]
fn a_schedule_change_moves_the_window_the_boost_and_the_epochs() {
    // 8.8: the window is the values' at the block's slot, the boost the
    // current slot's proposerBoostPct over the roster's slotsPerEpoch (the
    // value in force at justified's epoch's first slot, which the shell
    // sends with the roster), and a tick pulls up at the schedule's epoch
    // starts.
    let k = &Changing;
    let step_k = |s: Store, e: Event| step(s, e, k);
    let (s, _) = Store::new(r(1), 0, Options::default(), k).unwrap();
    let (s, _) = step_k(s, Event::Weights { checkpoint: c(0, 1), roster: std_roster() });
    // Slot 3, before the change: a window of 17,000 ms and a boost of
    // floor(150 / 2) x 40 / 100 = 30.
    let (s, _) = step_k(s, tick(90_000 + 16_500));
    let (s, _) = step_k(s, ev(NewBlock { arrival_ms: 90_000 + 16_000, ..block(2, 3, 1) }));
    assert_eq!((s.boost_root(), s.weights(k).unwrap()[&r(2)]), (r(2), 30));
    // Slot 4, after it: 8,500 ms, so a block at 9,000 ms is late and one at
    // 8,000 ms is boosted, by floor(150 / 2) x 20 / 100 = 15, with the
    // roster's two slots an epoch, not the clock's four.
    let (s, _) = step_k(s, tick(120_000 + 9_500));
    let (s, _) = step_k(s, ev(NewBlock { arrival_ms: 120_000 + 9_000, ..block(3, 4, 2) }));
    assert_eq!(s.boost_root(), [0; 32]);
    let (s, _) = step_k(s, ev(NewBlock { arrival_ms: 120_000 + 8_000, ..block(4, 4, 2) }));
    assert_eq!((s.boost_root(), s.weights(k).unwrap()[&r(4)]), (r(4), 15));
    // Block 5 at slot 5, epoch 2, with an unrealized (2, 4). Slot 6 would
    // start epoch 3 on the old clock; here it doesn't, so no pull-up until
    // slot 8.
    let (s, _) = step_k(s, tick(150_100));
    let (s, _) = step_k(s, ev(NewBlock { unrealized_justified: c(2, 4), ..block(5, 5, 4) }));
    let (s, _) = step_k(s, tick(180_100));
    assert_eq!(s.justified(), c(0, 1));
    let (s, fx) = step_k(s, tick(240_100));
    assert_eq!(s.justified(), c(2, 4));
    assert!(fx.contains(&Effect::NeedWeights { checkpoint: c(2, 4) }), "{fx:?}");
}

#[test]
fn a_restart_falls_back_from_checkpoints_whose_blocks_are_gone() {
    // 8.8 restart: the checkpoints on disk can name a block the rebuilt
    // store doesn't hold. Justified (1, 3) and the unrealized pair (1, 3)
    // name block 3, which isn't given: justified becomes
    // bestJustified(finalized), block 2's (1, 2), the pair falls back as
    // at the end of an event, and the step asks for the four to be written
    // again. Checkpoints that are all held are kept and not written.
    let a = c(0, 1);
    let anchor = NewBlock { root: r(1), ..NewBlock::default() };
    let two = NewBlock { justified: c(1, 2), unrealized_justified: c(1, 2), ..block(2, 1, 1) };
    let gone = Saved {
        justified: c(1, 3),
        finalized: a,
        unrealized_justified: c(1, 3),
        unrealized_finalized: a,
        time_ms: 120_000,
        marks: None,
    };
    let (s, fx) =
        restore(r(1), Disk::new(gone, vec![anchor.clone(), two.clone()]), 120_000, None, Options::default(), &CLOCK)
            .unwrap();
    let back = Saved {
        justified: c(1, 2),
        finalized: a,
        unrealized_justified: c(1, 2),
        unrealized_finalized: a,
        time_ms: 120_000,
        marks: Some(vec![]),
    };
    assert_eq!(s.saved(), back);
    assert!(fx.contains(&Effect::Persist(Saved { marks: None, ..back.clone() })), "{fx:?}");
    assert!(!fx.iter().any(|e| matches!(e, Effect::Alert(_))), "a restart gives no alert: {fx:?}");
    let (s, fx) =
        restore(r(1), Disk::new(back.clone(), vec![anchor, two]), 120_000, None, Options::default(), &CLOCK).unwrap();
    assert_eq!(s.saved(), back);
    assert!(!fx.iter().any(|e| matches!(e, Effect::Persist(_))), "{fx:?}");
}

#[test]
fn a_restart_starts_the_clock_at_the_later_of_the_two() {
    // 8.8 restart: the rebuilt store's clock is at the later of the restart
    // time and the store's timeMs. A tick into another slot asks for the
    // clock to be written, so the store's last slot is on disk: here
    // 100,000 ms, slot 3. A restart at 50,000 ms, slot 1, starts at slot 3
    // still, and a block of slot 3 is added, not refused as from a future
    // slot.
    let a = c(0, 1);
    let anchor = NewBlock { root: r(1), ..NewBlock::default() };
    let (s, _) = bare();
    let (s, fx) = run(s, tick(100_000));
    let saved = s.saved();
    assert_eq!(saved.time_ms, 100_000);
    let no_marks = Saved { marks: None, ..saved.clone() };
    assert!(fx.contains(&Effect::Persist(no_marks.clone())), "a tick into slot 3 asks for the write: {fx:?}");
    let (s, fx) =
        restore(r(1), Disk::new(saved.clone(), vec![anchor.clone()]), 50_000, None, Options::default(), &CLOCK)
            .unwrap();
    assert_eq!(s.time_ms(), 100_000);
    assert!(!fx.iter().any(|e| matches!(e, Effect::Persist(_))), "nothing changed: {fx:?}");
    let (s, _) = run(s, Event::Weights { checkpoint: a, roster: std_roster() });
    let (_, fx) = run(s, ev(block(2, 3, 1)));
    assert!(matches!(fx[0], Effect::Added { .. }), "{fx:?}");
    // A later restart time is taken, and written.
    let (s, fx) =
        restore(r(1), Disk::new(saved.clone(), vec![anchor]), 130_000, None, Options::default(), &CLOCK).unwrap();
    assert_eq!(s.time_ms(), 130_000);
    assert!(fx.contains(&Effect::Persist(Saved { time_ms: 130_000, ..no_marks })), "{fx:?}");
}

fn writes(fx: &[Effect]) -> usize {
    fx.iter().filter(|e| matches!(e, Effect::Persist(_))).count()
}

/// The marks each write in `fx` carries.
fn written(fx: &[Effect]) -> Vec<Option<Vec<(B32, Mark)>>> {
    fx.iter()
        .filter_map(|e| match e {
            Effect::Persist(s) => Some(s.marks.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn a_tick_inside_its_slot_asks_for_no_write() {
    // The clock is written when its slot changes: fork choice reads it only
    // through its slot, and a shell that ticks before every message would
    // otherwise write on every message.
    let (s, _) = bare();
    let (s, fx) = run(s, tick(30_100));
    assert_eq!(writes(&fx), 1, "into slot 1: {fx:?}");
    let (s, fx) = run(s, tick(45_000));
    assert_eq!((writes(&fx), s.time_ms()), (0, 45_000), "inside slot 1: {fx:?}");
    let (s, fx) = run(s, tick(59_999));
    assert_eq!(writes(&fx), 0, "the slot's last millisecond: {fx:?}");
    let (_, fx) = run(s, tick(60_000));
    assert_eq!(writes(&fx), 1, "into slot 2: {fx:?}");
}

#[test]
fn a_tick_to_an_earlier_or_equal_time_asks_for_no_write() {
    // 8.8: a tick to a time at or before timeMs changes nothing.
    let (s, _) = bare();
    let (s, _) = run(s, tick(90_000));
    for t in [90_000, 60_000, 0] {
        let (s2, fx) = run(s.clone(), tick(t));
        assert_eq!((writes(&fx), s2.time_ms()), (0, 90_000), "a tick to {t}: {fx:?}");
    }
}

fn at(root: u64) -> Saved {
    let x = c(if root == 1 { 0 } else { 1 }, root);
    Saved { justified: x, finalized: x, unrealized_justified: x, unrealized_finalized: x, time_ms: 0, marks: None }
}

#[test]
fn a_restart_is_too_old_only_when_down_for_the_bound_on_a_start_that_old() {
    // 2.7's age at a restart, 8.8's restart: refused only when the node was
    // down for the bound or more, at slot precision, and its start block is
    // the bound or more before the clock it would start with. Finalized is
    // (1, 2), block 2 at slot 1, 30,000 ms. The clock on disk is 415,000
    // ms, mid slot 13, which starts at 390,000: the downtime counts from
    // there, at most a slot over the time the node was down, never under.
    let anchor = NewBlock { root: r(1), ..NewBlock::default() };
    let saved = Saved { time_ms: 415_000, ..at(2) };
    let go = |t: u64| {
        let blocks = vec![anchor.clone(), block(2, 1, 1)];
        restore(r(1), Disk::new(saved.clone(), blocks), t, None, Options::default(), &AGED).map(|(s, _)| s.time_ms())
    };
    assert_eq!(go(415_001), Ok(415_001), "down 25,001 ms, though its finalized block is 385,001 ms old");
    assert_eq!(go(689_999), Ok(689_999), "down a millisecond short of the bound from the slot's start");
    let refused = Restore::TooOld { down_ms: 300_000, start_ms: Some(30_000), clock_ms: 690_000, bound_ms: 300_000 };
    assert_eq!(go(690_000), Err(refused), "down for the bound from the slot's start, 275,000 ms from the clock");
    assert_eq!(go(50_000), Ok(415_000), "a clock behind the one on disk was down for no time");
    // Rules with no bound check no age.
    let blocks = vec![anchor, block(2, 1, 1)];
    assert!(restore(r(1), Disk::new(saved, blocks), 9_000_000, None, Options::default(), &CLOCK).is_ok());
}

#[test]
fn a_release_checkpoint_is_a_start_whether_or_not_its_block_is_held() {
    // Down 310,000 ms from the start of slot 3, where the clock on disk
    // fell, past the bound, with finalized the anchor's at slot 0. The
    // release's checkpoint is block 5 at slot 10, 300,000 ms, so the start
    // is 100,000 ms old and the node starts, before it holds block 5 and
    // after. With no release, it is refused on the anchor.
    let anchor = NewBlock { root: r(1), ..NewBlock::default() };
    let saved = Saved { time_ms: 90_500, ..at(1) };
    let rel = Release { epoch: 5, root: r(5), slot: 10, chain: [(r(2), 1), (r(5), 10)].into_iter().collect() };
    let go = |blocks: Vec<NewBlock>, rel: Option<Release>| {
        restore(r(1), Disk::new(saved.clone(), blocks), 400_000, rel, Options::default(), &AGED)
            .map(|(s, _)| s.time_ms())
    };
    assert_eq!(go(vec![anchor.clone(), block(2, 1, 1)], Some(rel.clone())), Ok(400_000), "block 5 not held");
    assert_eq!(go(vec![anchor.clone(), block(2, 1, 1), block(5, 10, 2)], Some(rel)), Ok(400_000), "held");
    let refused = Restore::TooOld { down_ms: 310_000, start_ms: Some(0), clock_ms: 400_000, bound_ms: 300_000 };
    assert_eq!(go(vec![anchor, block(2, 1, 1)], None), Err(refused));
}

#[test]
fn a_store_behind_the_release_restarts_on_the_chain_it_walked_down_to_finalized() {
    // 8.8, a store behind the release: it walked the release chain only
    // down to its finalized block, (1, 3) at slot 2, and kept it. At its
    // restart the release's checkpoint at epoch 1 is block 3, the lowest
    // walked root, as on the whole chain: the restore takes the release.
    // A walked chain whose block at slot 2 is another refuses it.
    let anchor = NewBlock { root: r(1), ..NewBlock::default() };
    let blocks = vec![anchor, block(2, 1, 1), block(3, 2, 2)];
    let rel = |chain: &[(u64, u64)]| Release {
        epoch: 5,
        root: r(9),
        slot: 10,
        chain: chain.iter().map(|(n, slot)| (r(*n), *slot)).collect(),
    };
    let go = |rel: Release| {
        restore(r(1), Disk::new(at(3), blocks.clone()), 400_000, Some(rel), Options::default(), &CLOCK).map(|_| ())
    };
    assert_eq!(go(rel(&[(3, 2), (4, 4), (9, 10)])), Ok(()), "down to finalized");
    assert_eq!(go(rel(&[(2, 1), (3, 2), (4, 4), (9, 10)])), Ok(()), "the whole chain, the same");
    let refused = Restore::OffRelease { finalized_epoch: 1, release_epoch: 5, release_slot: 10, at: r(3), held: true };
    assert_eq!(go(rel(&[(7, 2), (4, 4), (9, 10)])), Err(refused), "another block at finalized's slot");
}

#[test]
fn a_restart_with_no_start_block_is_too_old_once_down_for_the_bound() {
    // Neither finalized's block nor a release checkpoint: down for the
    // bound, the age refuses it first; down for less, the rebuild does,
    // since the store can't start without finalized's block.
    let saved = at(1);
    let go = |t: u64| {
        restore(r(1), Disk::new(saved.clone(), vec![block(2, 1, 1)]), t, None, Options::default(), &AGED).map(|_| ())
    };
    let refused = Restore::TooOld { down_ms: 300_000, start_ms: None, clock_ms: 300_000, bound_ms: 300_000 };
    assert_eq!(go(300_000), Err(refused));
    assert_eq!(go(299_999), Err(Restore::Invalid(Invalid("the blocks lack finalized's block"))));
}

/// The traces' clock with an age bound of 300,000 ms before slot 20 and
/// 900,000 ms from it, as a schedule entry would change leaseMs.
struct Lengthening;

impl SlotClock for Lengthening {
    fn slot_at(&self, t_ms: u64) -> u64 {
        CLOCK.slot_at(t_ms)
    }
    fn slot_start(&self, slot: u64) -> u64 {
        CLOCK.slot_start(slot)
    }
    fn epoch(&self, slot: u64) -> u64 {
        CLOCK.epoch(slot)
    }
    fn first_slot(&self, epoch: u64) -> u64 {
        CLOCK.first_slot(epoch)
    }
    fn values(&self, slot: u64) -> Values {
        Values { restart_age_bound_ms: Some(if slot < 20 { 300_000 } else { 900_000 }), ..CLOCK.values }
    }
}

#[test]
fn the_age_bound_is_the_one_the_rules_give_at_the_restarts_slot() {
    // Down from 0 on the anchor: at slot 19 the bound is 300,000 ms and the
    // restart is refused; at slot 20 it is 900,000 ms and the node starts.
    let anchor = NewBlock { root: r(1), ..NewBlock::default() };
    let go = |t: u64| {
        restore(r(1), Disk::new(at(1), vec![anchor.clone()]), t, None, Options::default(), &Lengthening).map(|_| ())
    };
    let refused = Restore::TooOld { down_ms: 599_999, start_ms: Some(0), clock_ms: 599_999, bound_ms: 300_000 };
    assert_eq!(go(599_999), Err(refused));
    assert_eq!(go(600_000), Ok(()));
}

#[test]
fn a_restart_keeps_the_marks_and_a_gone_blocks_mark_turns_network() {
    // 8.8: the equivocators are written with their sources whenever a mark
    // changes, and a restart keeps them, reading no FAULTS again. Block 2's
    // FAULTS item marks 102. The restart loses block 2: its mark becomes a
    // network mark of the restart's epoch, written again, and is in place
    // before block 3's VOTES are applied, so 102's vote there never counts.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(30_500));
    let fx = run.event(ev(NewBlock { faults: vec![vec![r(102)]], ..block(2, 1, 1) }));
    assert_eq!(written(&fx), vec![Some(vec![(r(102), Mark::Block(r(2)))])]);
    run.event(tick(60_100));
    run.event(ev(NewBlock { votes: vec![vote(1, c(0, 1), 1, &[102, 104])], ..block(3, 2, 1) }));
    let latest = |run: &Runner| run.store().latest().keys().copied().collect::<Vec<_>>();
    assert_eq!(latest(&run), vec![r(104)]);
    // In slot 2 still, so only the mark asks for the write.
    let fx = run.restart(60_200, &[r(2)]).expect("a restart");
    assert_eq!(written(&fx), vec![Some(vec![(r(102), Mark::Network(1))])]);
    assert_eq!((run.store().equivocators().collect::<Vec<_>>(), latest(&run)), (vec![r(102)], vec![r(104)]));
    let fx = run.restart(60_300, &[]).expect("a restart");
    assert!(written(&fx).is_empty(), "nothing changed: {fx:?}");
    assert_eq!(run.store().equivocators().collect::<Vec<_>>(), vec![r(102)]);
}

#[test]
fn the_marks_are_written_only_when_one_changes() {
    // A write for a new slot or a checkpoint carries no marks: the shell
    // keeps those it last wrote. A new mark is written with all of them.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(30_500));
    let fx = run.event(Event::Evidence { keys: vec![r(101)] });
    assert_eq!(written(&fx), vec![Some(vec![(r(101), Mark::Network(0))])]);
    let fx = run.event(tick(60_100));
    assert_eq!(written(&fx), vec![None], "a new slot with a mark held: {fx:?}");
    let fx = run.event(Event::Evidence { keys: vec![r(101)] });
    assert_eq!(written(&fx), vec![Some(vec![(r(101), Mark::Network(1))])], "a later network mark");
    let fx = run.event(Event::Evidence { keys: vec![r(101)] });
    assert!(written(&fx).is_empty(), "the same mark again: {fx:?}");
    let fx = run.event(ev(NewBlock { faults: vec![vec![r(102)]], ..block(2, 1, 1) }));
    assert_eq!(written(&fx), vec![Some(vec![(r(101), Mark::Network(1)), (r(102), Mark::Block(r(2)))])]);
    let fx = run.event(ev(NewBlock { justified: c(1, 2), ..block(3, 2, 2) }));
    assert_eq!(written(&fx), vec![None], "a checkpoint with marks held: {fx:?}");
}

#[test]
fn a_key_keeps_only_the_marks_that_decide_it() {
    // A chain mark never ends, so it stands alone; of a key's network
    // marks only the latest counts, since it ends last. Key 102 is marked
    // by block 2's FAULTS item and from the network; block 2 is pruned as
    // an ancestor of finalized, and the chain mark is all 102 keeps. Key
    // 101's network mark of epoch 0 gives way to its mark of epoch 1.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(30_500));
    run.event(Event::Evidence { keys: vec![r(101)] });
    run.event(ev(NewBlock { faults: vec![vec![r(102)]], ..block(2, 1, 1) }));
    run.event(tick(60_100));
    run.event(Event::Evidence { keys: vec![r(101), r(102)] });
    let marks = |run: &Runner| run.store().saved().marks.unwrap();
    assert_eq!(marks(&run), vec![(r(101), Mark::Network(1)), (r(102), Mark::Block(r(2))), (r(102), Mark::Network(1))]);
    run.event(ev(block(3, 2, 2)));
    run.event(tick(90_100));
    let fx = run.event(ev(NewBlock { justified: c(1, 3), finalized: c(1, 3), ..block(4, 3, 3) }));
    assert!(fx.contains(&Effect::Pruned { roots: vec![r(1), r(2)] }), "{fx:?}");
    assert_eq!(marks(&run), vec![(r(101), Mark::Network(1)), (r(102), Mark::Chain)]);
    let fx = run.event(Event::Evidence { keys: vec![r(102)] });
    assert!(written(&fx).is_empty(), "a chain mark takes nothing more: {fx:?}");
}

#[test]
fn a_restart_keeps_only_the_marks_that_decide_each_key() {
    // Marks read from disk in their order, ascending: key 101's two
    // network marks leave the later, and key 102's chain mark takes the
    // place of its block mark, which comes before it.
    let anchor = NewBlock { root: r(1), ..NewBlock::default() };
    let marks = vec![
        (r(101), Mark::Network(0)),
        (r(101), Mark::Network(1)),
        (r(102), Mark::Block(r(1))),
        (r(102), Mark::Chain),
    ];
    let saved = Saved { time_ms: 60_000, marks: Some(marks), ..at(1) };
    let (s, _) = restore(r(1), Disk::new(saved, vec![anchor]), 60_000, None, Options::default(), &CLOCK).unwrap();
    assert_eq!(s.saved().marks, Some(vec![(r(101), Mark::Network(1)), (r(102), Mark::Chain)]));
    assert_eq!(s.equivocators().collect::<Vec<_>>(), vec![r(101), r(102)]);
}

#[test]
fn restore_refuses_network_marks_made_after_its_clock() {
    // The store makes every network mark at its clock's epoch, and a
    // restart's clock never runs back. A disk holding one made after the
    // epoch of the clock the store would start with is damaged. The clock
    // on disk is 60,000 ms, epoch 1.
    let anchor = NewBlock { root: r(1), ..NewBlock::default() };
    let disk = |made: u64| Saved { time_ms: 60_000, marks: Some(vec![(r(101), Mark::Network(made))]), ..at(1) };
    let go = |made: u64, t: u64| {
        restore(r(1), Disk::new(disk(made), vec![anchor.clone()]), t, None, Options::default(), &CLOCK).map(|_| ())
    };
    let refused = Err(Restore::Invalid(Invalid("a network mark made after the clock's epoch")));
    assert_eq!(go(2, 60_000), refused, "a mark of epoch 2 on a clock in epoch 1");
    assert_eq!(go(1, 60_000), Ok(()), "a mark of the clock's own epoch");
    assert_eq!(go(2, 120_000), Ok(()), "a restart in epoch 2");
}

#[test]
fn a_day_unions_marks_last_until_the_day_leaves_the_window() {
    // 8.8: the keys a held bundle proves join its vote pair's day's union,
    // whose marks last while the day is in the fault window, through any
    // finality stall, until the day's UnionOut. Key 101 is in day 3's
    // union and marked from the network in epoch 1; key 102 is in day 3's
    // and day 4's unions. Finalized reaching epoch 5 ends the network mark,
    // not the unions'. Day 5 leaving changes nothing; day 3 leaving unmarks
    // 101, with the write, and day 4's union keeps 102 marked.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(60_100));
    let fx = run.event(Event::Union { day: 3, keys: vec![r(101), r(102)] });
    assert_eq!(written(&fx), vec![Some(vec![(r(101), Mark::Union(3)), (r(102), Mark::Union(3))])]);
    run.event(Event::Union { day: 4, keys: vec![r(102)] });
    run.event(Event::Evidence { keys: vec![r(101)] });
    run.event(ev(block(2, 1, 1)));
    run.event(tick(330_100));
    let fx = run.event(ev(NewBlock { justified: c(5, 2), finalized: c(5, 2), ..block(3, 10, 2) }));
    assert!(fx.contains(&Effect::Finalized { from: c(0, 1), to: c(5, 2) }), "{fx:?}");
    assert!(!fx.iter().any(|e| matches!(e, Effect::MarkExpired { .. })), "{fx:?}");
    let unions = vec![(r(101), Mark::Union(3)), (r(102), Mark::Union(3)), (r(102), Mark::Union(4))];
    assert_eq!(run.store().saved().marks, Some(unions));
    let fx = run.event(Event::UnionOut { day: 5 });
    assert!(fx.is_empty(), "a day with no mark: {fx:?}");
    let fx = run.event(Event::UnionOut { day: 3 });
    assert_eq!(fx.iter().filter(|e| matches!(e, Effect::MarkExpired { .. })).count(), 1, "{fx:?}");
    assert!(fx.contains(&Effect::MarkExpired { key: r(101) }), "{fx:?}");
    assert_eq!(written(&fx), vec![Some(vec![(r(102), Mark::Union(4))])]);
    assert_eq!(run.store().equivocators().collect::<Vec<_>>(), vec![r(102)]);
}

#[test]
fn a_restart_takes_the_unions_marks_from_the_holding() {
    // The shell's holding is the one authority for the day unions' marks:
    // a restart rebuilds them from it, whatever the store's own write holds
    // of them. On disk, key 101 has a network mark and day 3's and day 4's
    // union marks, and key 102 day 4's alone. The holding lists day 3's
    // union with 101 and 103, and no day 4, which left the window. 101
    // keeps its network mark and day 3's, 102 is no longer marked, 103 is,
    // and the rebuild writes the marks. Over a write that already holds
    // the same, it writes nothing.
    let anchor = NewBlock { root: r(1), ..NewBlock::default() };
    let marks =
        vec![(r(101), Mark::Network(1)), (r(101), Mark::Union(3)), (r(101), Mark::Union(4)), (r(102), Mark::Union(4))];
    let holding: BTreeMap<u64, Vec<B32>> = [(3, vec![r(101), r(103)])].into_iter().collect();
    let go = |marks: Vec<(B32, Mark)>| {
        let disk = Disk {
            saved: Saved { time_ms: 60_000, marks: Some(marks), ..at(1) },
            blocks: vec![anchor.clone()],
            unions: holding.clone(),
            release_at: None,
        };
        restore(r(1), disk, 60_000, None, Options::default(), &CLOCK).unwrap()
    };
    let (s, fx) = go(marks);
    let kept = vec![(r(101), Mark::Network(1)), (r(101), Mark::Union(3)), (r(103), Mark::Union(3))];
    assert_eq!(written(&fx), vec![Some(kept.clone())]);
    assert_eq!((s.saved().marks, s.equivocators().collect::<Vec<_>>()), (Some(kept.clone()), vec![r(101), r(103)]));
    let (_, fx) = go(kept);
    assert!(written(&fx).is_empty(), "the holding as written: {fx:?}");
}

#[test]
fn a_restart_after_a_union_out_gives_the_holdings_state_whichever_write_landed() {
    // Day 3 leaving the window is two writes, the store's marks and the
    // shell's holding, in no set order. Whichever landed before a crash, a
    // restart gives exactly the holding's union marks: key 101 unmarked
    // once the holding's write landed, marked by day 3's union while it
    // hadn't.
    let mut run = Runner::new(&case(), Options::default());
    run.event(tick(60_100));
    run.event(Event::Union { day: 3, keys: vec![r(101)] });
    let (marks_before, holding_before) = (run.saved.clone(), BTreeMap::from([(3, vec![r(101)])]));
    run.event(Event::UnionOut { day: 3 });
    let (marks_after, holding_after) = (run.saved.clone(), BTreeMap::new());
    let anchor = NewBlock { root: r(1), ..NewBlock::default() };
    let go = |saved: &Saved, unions: &BTreeMap<u64, Vec<B32>>| {
        let disk =
            Disk { saved: saved.clone(), blocks: vec![anchor.clone()], unions: unions.clone(), release_at: None };
        let (s, _) = restore(r(1), disk, 60_200, None, Options::default(), &CLOCK).unwrap();
        s.equivocators().collect::<Vec<_>>()
    };
    assert_eq!(go(&marks_after, &holding_after), Vec::<B32>::new(), "both writes landed");
    assert_eq!(go(&marks_before, &holding_after), Vec::<B32>::new(), "only the holding's");
    assert_eq!(go(&marks_after, &holding_before), vec![r(101)], "only the marks'");
    assert_eq!(go(&marks_before, &holding_before), vec![r(101)], "neither");
}

/// The traces' clock with 8.2's backup at 15 s and the proposer's send
/// time 500 ms: a backup's block is boosted only from 14,500 ms into its
/// slot (8.8 step 2), the reference's BACKUP_P.
const BACKUP: FixedClock =
    FixedClock { values: Values { backup_delay_ms: 15_000, block_send_ms: 500, ..CLOCK.values }, ..CLOCK };

fn backup_run(s: Store, e: Event) -> (Store, Vec<Effect>) {
    step(s, e, &BACKUP)
}

/// A store on the backup's clock at slot 1, the roster answered.
fn backup_store(at: u64) -> Store {
    let (s, _) = Store::new(r(1), 0, Options::default(), &BACKUP).expect("anchor");
    let (s, _) = backup_run(s, Event::Weights { checkpoint: c(0, 1), roster: std_roster() });
    backup_run(s, tick(at)).0
}

fn ranked(root: u64, slot: u64, parent: u64, arrival_ms: u64, rank: u8) -> NewBlock {
    NewBlock { arrival_ms, rank, ..block(root, slot, parent) }
}

#[test]
fn an_early_backup_block_is_not_boosted() {
    // 8.8 step 2 from rule version 4: a backup's block (rank 1) at 1 s,
    // before backupDelayMs - blockSendMs, is held but not boosted, and the
    // proposer's block at 1.2 s takes the boost and the head
    // (backup/early-not-boosted). Must fail: the boost reading no rank.
    let s = backup_store(31_200);
    let (s, _) = backup_run(s, ev(ranked(3, 1, 1, 31_000, 1)));
    assert_eq!((s.boost_root(), s.boost_rank()), ([0; 32], 0));
    let (s, _) = backup_run(s, ev(ranked(2, 1, 1, 31_200, 0)));
    assert_eq!((s.boost_root(), s.boost_rank(), head_of(&s)), (r(2), 0, 2));
}

#[test]
fn a_backup_block_from_its_floor_is_boosted() {
    // 14,499 ms into its slot a backup's block is not boosted; at 14,500,
    // backupDelayMs less blockSendMs, it is (backup/floor-edge). A
    // proposer's block at 14,499 would be: the floor is the backup's alone.
    let s = backup_store(44_500);
    let (s, _) = backup_run(s, ev(ranked(3, 1, 1, 44_499, 1)));
    assert_eq!(s.boost_root(), [0; 32]);
    let (s, _) = backup_run(s, ev(ranked(4, 1, 1, 44_500, 1)));
    assert_eq!((s.boost_root(), s.boost_rank(), head_of(&s)), (r(4), 1, 4));
    let v = BACKUP.values;
    assert_eq!(v.backup_floor_ms(), 14_500);
    let timely = chain_node::sm::forkchoice::timely;
    assert!(timely(&v, 0, 14_499) && !timely(&v, 1, 14_499) && timely(&v, 1, 14_500));
    assert!(!timely(&v, 0, 17_000) && !timely(&v, 1, 17_000) && timely(&v, 1, 16_999));
}

#[test]
fn a_timely_proposer_block_takes_the_boost_from_a_backups() {
    // The backup's block at 15.2 s takes the boost; the proposer's at 16 s,
    // within the window, takes it back, and the head (backup/primary-
    // takes-boost). The same when the proposer's block arrived first but
    // was added later, as one that waited for the TDH day keeps its
    // arrival (backup/primary-added-after-backup). Past the window it
    // doesn't (backup/late-primary-loses). Never the reverse: a backup's
    // block doesn't take the boost from a proposer's. At the next slot the
    // boost and its rank end. Must fail: no transfer, or a backup's block
    // never boosted.
    let s = backup_store(46_000);
    let (s, _) = backup_run(s, ev(ranked(3, 1, 1, 45_200, 1)));
    assert_eq!((s.boost_root(), s.boost_rank(), head_of(&s)), (r(3), 1, 3));
    let (s, _) = backup_run(s, ev(ranked(2, 1, 1, 46_000, 0)));
    assert_eq!((s.boost_root(), s.boost_rank(), head_of(&s)), (r(2), 0, 2));
    let (s, _) = backup_run(s, ev(ranked(4, 1, 1, 46_100, 1)));
    assert_eq!((s.boost_root(), s.boost_rank()), (r(2), 0), "never the reverse");
    let (s, _) = backup_run(s, tick(60_000));
    assert_eq!((s.boost_root(), s.boost_rank()), ([0; 32], 0), "slot 2 begins");

    let s = backup_store(50_000);
    let (s, _) = backup_run(s, ev(ranked(3, 1, 1, 45_200, 1)));
    let (s, _) = backup_run(s, ev(ranked(2, 1, 1, 32_000, 0)));
    assert_eq!((s.boost_root(), s.boost_rank(), head_of(&s)), (r(2), 0, 2), "added after, arrived first");

    let s = backup_store(47_500);
    let (s, _) = backup_run(s, ev(ranked(3, 1, 1, 45_200, 1)));
    let (s, _) = backup_run(s, ev(ranked(2, 1, 1, 47_500, 0)));
    assert_eq!((s.boost_root(), s.boost_rank(), head_of(&s)), (r(3), 1, 3), "past the window");
}

#[test]
fn a_restart_keeps_no_rank() {
    // A restart starts with no boost and so no rank (8.8): the backup's
    // block it held is held again, unboosted.
    let s = backup_store(46_000);
    let (s, _) = backup_run(s, ev(ranked(3, 1, 1, 45_200, 1)));
    assert_eq!(s.boost_rank(), 1);
    let blocks = vec![NewBlock { root: r(1), arrival_ms: 0, ..NewBlock::default() }, ranked(3, 1, 1, 45_200, 1)];
    let (t, _) = restore(r(1), Disk::new(s.saved(), blocks), 46_000, None, Options::default(), &BACKUP).unwrap();
    assert_eq!((t.boost_root(), t.boost_rank()), ([0; 32], 0));
    assert!(t.block(&r(3)).is_some());
}
