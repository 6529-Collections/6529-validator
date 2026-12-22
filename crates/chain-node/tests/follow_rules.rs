//! The follow machine's rules, one test each (CHAIN-SPEC 3.3 and 8.7,
//! ENGINE.md 7). P61 has no vectors for it; each case is written from the
//! text it names.

mod sync_util;

use chain_node::sm::follow::{Cfg, Effect, Event, Follow, Illegal, State, Stop, Target, Why};
use chain_node::sm::sync;
use sync_util::{chain, root, Net, NetPeer, SLOT_MS};

const T0: u64 = 1_000_000;

fn target() -> Target {
    Target { epoch: 9, root: [0x77; 32] }
}

fn following() -> Follow {
    let mut f = Follow::new(Cfg::default(), T0);
    f.apply(T0, Event::Sync { catching_up: false, heard: true, peers: true });
    assert_eq!(f.state(), State::Following);
    f
}

/// A node starts catching up: it hasn't compared its head with any peer's.
/// The first peer heard, with sync not catching up, makes it follow.
#[test]
fn it_starts_catching_up_until_a_peer_is_heard() {
    let mut f = Follow::new(Cfg::default(), T0);
    assert_eq!(f.state(), State::CatchingUp);
    assert!(!f.may_sign());
    assert_eq!(f.apply(T0 + 1, Event::Sync { catching_up: false, heard: false, peers: true }), vec![]);
    let fx = f.apply(T0 + 2, Event::Sync { catching_up: false, heard: true, peers: true });
    assert_eq!(fx, vec![Effect::State(State::Following)]);
    assert!(f.may_sign());
}

/// A node alone, as on a one-node devnet, follows `alone_ms` after it
/// starts.
#[test]
fn a_node_alone_follows_after_alone_ms() {
    let mut f = Follow::new(Cfg::default(), T0);
    assert_eq!(f.apply(T0 + Cfg::default().alone_ms - 1, Event::Tick), vec![]);
    assert_eq!(f.apply(T0 + Cfg::default().alone_ms, Event::Tick), vec![Effect::State(State::Following)]);
}

/// A node with peers whose statuses haven't come doesn't follow at
/// `alone_ms`, which would sign on an old head: it waits for a status.
#[test]
fn a_node_with_peers_waits_for_a_status() {
    let mut f = Follow::new(Cfg::default(), T0);
    f.apply(T0 + 1, Event::Sync { catching_up: false, heard: false, peers: true });
    assert_eq!(f.apply(T0 + 10 * Cfg::default().alone_ms, Event::Tick), vec![]);
    assert!(!f.may_sign());
    let fx = f.apply(T0 + 10 * Cfg::default().alone_ms, Event::Sync { catching_up: false, heard: true, peers: true });
    assert_eq!(fx, vec![Effect::State(State::Following)]);
}

/// A list that comes after `release_ms` and names a newer release still
/// says the update is coming.
#[test]
fn a_late_newer_list_says_the_update_is_coming() {
    let mut f = following();
    f.apply(T0 + 1, Event::Unfollowable { target: target() });
    f.apply(T0 + 1 + Cfg::default().release_ms, Event::Tick);
    assert_eq!(f.state(), State::Stopped { stop: Stop::Votes(target()), why: Why::ReleaseMayNeedUpdate });
    let fx = f.apply(T0 + 2 + Cfg::default().release_ms, Event::ReleaseList { newer: true });
    assert_eq!(fx, vec![Effect::State(State::Stopped { stop: Stop::Votes(target()), why: Why::UpdateComing })]);
    assert_eq!(
        f.apply(T0 + 3 + Cfg::default().release_ms, Event::ReleaseList { newer: true }),
        vec![Effect::Illegal(Illegal::UnaskedList)],
        "one list a stop"
    );
}

/// ENGINE.md 7: while sync is catching up the node is catching up and signs
/// nothing; it follows again when sync is done.
#[test]
fn catching_up_while_sync_is() {
    let mut f = following();
    assert_eq!(
        f.apply(T0 + 1, Event::Sync { catching_up: true, heard: true, peers: true }),
        vec![Effect::State(State::CatchingUp)]
    );
    assert!(!f.may_sign());
    assert_eq!(
        f.apply(T0 + 2, Event::Sync { catching_up: false, heard: true, peers: true }),
        vec![Effect::State(State::Following)]
    );
}

/// A run of empty slots doesn't stop proposals: with no peer holding newer
/// blocks, sync isn't catching up, and the node follows however far the
/// clock has run past its head. It asks every peer's status and raises the
/// alert once the lag passes `lag_slots`.
#[test]
fn a_run_of_empty_slots_doesnt_stop_proposals() {
    let a = chain(1, 1..=10, None);
    let mut n = Net::new(sync::Cfg::default(), None, 11 * SLOT_MS);
    for b in &a {
        n.engine.known.insert(b.root, b.slot);
    }
    n.queue.push_back(sync::Event::Local(n.local()));
    n.add_peer("o1", NetPeer::new(&a, (0, 0), true));
    n.add_peer("o2", NetPeer::new(&a, (0, 0), true));
    n.run(1_000);
    let mut f = Follow::new(Cfg::default(), n.now_ms);
    f.apply(n.now_ms, Event::Sync { catching_up: n.m.catching_up(), heard: true, peers: true });
    assert!(f.may_sign());
    // Forty empty slots: nobody has a block past slot 10.
    let mut alerts = 0;
    for _ in 0..40 {
        n.tick(SLOT_MS);
        f.apply(n.now_ms, Event::Sync { catching_up: n.m.catching_up(), heard: true, peers: true });
        let fx = f.apply(n.now_ms, Event::Head { head_slot: 10, now_slot: n.now_ms / SLOT_MS });
        alerts += fx.iter().filter(|e| matches!(e, Effect::Lagging { .. })).count();
        assert!(f.may_sign(), "still proposing and voting at slot {}", n.now_ms / SLOT_MS);
    }
    assert!(!n.m.catching_up());
    assert!(alerts >= 1, "the lag past lag_slots alerts");
    assert_eq!(n.engine.head_slot(), 10);
    let _ = root(1, 10);
}

/// The lag alert comes at most once every `ask_ms`, with the slots behind.
#[test]
fn the_lag_alert_at_most_once_every_ask_ms() {
    let mut f = following();
    let lag = Cfg::default().lag_slots;
    assert_eq!(f.apply(T0 + 1, Event::Head { head_slot: 100, now_slot: 100 + lag }), vec![], "at the bound: no alert");
    assert_eq!(
        f.apply(T0 + 2, Event::Head { head_slot: 100, now_slot: 101 + lag }),
        vec![Effect::Lagging { behind: lag + 1 }]
    );
    assert_eq!(f.apply(T0 + 3, Event::Head { head_slot: 100, now_slot: 102 + lag }), vec![]);
    let later = T0 + 2 + Cfg::default().ask_ms;
    assert_eq!(
        f.apply(later, Event::Head { head_slot: 100, now_slot: 103 + lag }),
        vec![Effect::Lagging { behind: lag + 3 }]
    );
    assert!(f.may_sign());
}

/// 8.7: votes past the threshold for a target the node doesn't hold: it
/// first fetches the newest release list, its state unchanged meanwhile.
/// A list with no newer release stops it: the release may need an update.
#[test]
fn stop_following_after_the_release_list() {
    let mut f = following();
    assert_eq!(f.apply(T0 + 1, Event::Unfollowable { target: target() }), vec![Effect::FetchReleases]);
    assert!(f.checking() && f.may_sign(), "8.7: the list first");
    let fx = f.apply(T0 + 2, Event::ReleaseList { newer: false });
    assert_eq!(fx, vec![Effect::State(State::Stopped { stop: Stop::Votes(target()), why: Why::ReleaseMayNeedUpdate })]);
    assert!(!f.may_sign());
}

/// A list that names a newer release settles it: the update is coming, and
/// the node stops until it restarts on it.
#[test]
fn a_newer_release_settles_it() {
    let mut f = following();
    f.apply(T0 + 1, Event::Unfollowable { target: target() });
    let fx = f.apply(T0 + 2, Event::ReleaseList { newer: true });
    assert_eq!(fx, vec![Effect::State(State::Stopped { stop: Stop::Votes(target()), why: Why::UpdateComing })]);
}

/// No list within `release_ms`: stopped, the release may need an update.
#[test]
fn no_list_in_time_stops_it() {
    let mut f = following();
    f.apply(T0 + 1, Event::Unfollowable { target: target() });
    assert_eq!(f.apply(T0 + Cfg::default().release_ms, Event::Tick), vec![]);
    let fx = f.apply(T0 + 1 + Cfg::default().release_ms, Event::Tick);
    assert_eq!(fx, vec![Effect::State(State::Stopped { stop: Stop::Votes(target()), why: Why::ReleaseMayNeedUpdate })]);
}

/// Holding the target's block as valid ends the stop (PLAN 1.3: resume when
/// the block is held as valid); another block doesn't.
#[test]
fn holding_the_target_resumes() {
    let mut f = following();
    f.apply(T0 + 1, Event::Unfollowable { target: target() });
    f.apply(T0 + 2, Event::ReleaseList { newer: false });
    assert_eq!(f.apply(T0 + 3, Event::Held { root: [0x78; 32] }), vec![]);
    assert_eq!(f.apply(T0 + 4, Event::Held { root: target().root }), vec![Effect::State(State::Following)]);
}

/// Holding the target while its list is fetched ends the check.
#[test]
fn holding_the_target_ends_the_check() {
    let mut f = following();
    f.apply(T0 + 1, Event::Unfollowable { target: target() });
    f.apply(T0 + 2, Event::Held { root: target().root });
    assert!(!f.checking());
    let fx = f.apply(T0 + 3, Event::ReleaseList { newer: false });
    assert_eq!(fx, vec![Effect::Illegal(Illegal::UnaskedList)]);
    assert!(f.may_sign());
}

/// A stop outlasts sync: catching up or not, a stopped node stays stopped.
#[test]
fn a_stop_outlasts_sync() {
    let mut f = following();
    f.apply(T0 + 1, Event::Unfollowable { target: target() });
    f.apply(T0 + 2, Event::ReleaseList { newer: false });
    assert_eq!(f.apply(T0 + 3, Event::Sync { catching_up: true, heard: true, peers: true }), vec![]);
    assert_eq!(f.apply(T0 + 4, Event::Sync { catching_up: false, heard: true, peers: true }), vec![]);
    assert!(matches!(f.state(), State::Stopped { .. }));
}

/// One target at a time: another while checking or stopped is ignored.
#[test]
fn one_target_at_a_time() {
    let mut f = following();
    f.apply(T0 + 1, Event::Unfollowable { target: target() });
    let other = Target { epoch: 10, root: [0x79; 32] };
    assert_eq!(f.apply(T0 + 2, Event::Unfollowable { target: other }), vec![]);
    f.apply(T0 + 3, Event::ReleaseList { newer: false });
    assert_eq!(f.apply(T0 + 4, Event::Unfollowable { target: other }), vec![]);
    assert_eq!(f.state(), State::Stopped { stop: Stop::Votes(target()), why: Why::ReleaseMayNeedUpdate });
}

/// Illegal moves are reported and change nothing.
#[test]
fn illegal_moves() {
    let mut f = following();
    let before = f.clone();
    assert_eq!(f.apply(T0 - 1, Event::Tick), vec![Effect::Illegal(Illegal::ClockBack { now_ms: T0 - 1, was_ms: T0 })]);
    assert_eq!(f.apply(T0, Event::ReleaseList { newer: true }), vec![Effect::Illegal(Illegal::UnaskedList)]);
    assert_eq!(f, before);
}

/// The rules' stop of the list of sequence 5: rule version 6 from slot
/// 47,520.
fn rules_stop(why: Why) -> State {
    State::Stopped { stop: Stop::Rules { rule_version: 6, slot: 47_520, sequence: 5 }, why }
}

fn rules_due(sequence: u64, newer: bool) -> Event {
    Event::RulesDue { rule_version: 6, slot: 47_520, sequence, newer }
}

/// The rules' start stops a following node at once, with no vote count
/// and no release list fetched: the list in hand says why. Sync, a block
/// held and the clock don't end it. The mutant "the rules' word ignored"
/// keeps it following and fails here.
#[test]
fn the_rules_start_stops_a_node_at_once_and_holds() {
    let mut f = following();
    let fx = f.apply(T0 + 1, rules_due(5, true));
    assert_eq!(fx, vec![Effect::State(rules_stop(Why::UpdateComing))]);
    assert!(!f.may_sign());
    assert!(!f.checking(), "no release list fetched");
    assert_eq!(f.apply(T0 + 2, Event::Sync { catching_up: false, heard: true, peers: true }), vec![]);
    assert_eq!(f.apply(T0 + 3, Event::Held { root: [0; 32] }), vec![]);
    assert_eq!(f.apply(T0 + 4, Event::Held { root: target().root }), vec![]);
    assert_eq!(f.apply(T0 + 10 * Cfg::default().release_ms, Event::Tick), vec![]);
    assert_eq!(f.state(), rules_stop(Why::UpdateComing));
}

/// A list that names no newer release stops the node saying it may need
/// an update; a later list that names one says the update is coming.
#[test]
fn the_rules_stop_says_an_update_is_coming_once_the_list_names_one() {
    let mut f = following();
    assert_eq!(f.apply(T0 + 1, rules_due(5, false)), vec![Effect::State(rules_stop(Why::ReleaseMayNeedUpdate))]);
    assert_eq!(f.apply(T0 + 2, rules_due(5, false)), vec![], "the same word again changes nothing");
    let fx = f.apply(T0 + 3, rules_due(6, true));
    let stop = Stop::Rules { rule_version: 6, slot: 47_520, sequence: 6 };
    assert_eq!(fx, vec![Effect::State(State::Stopped { stop, why: Why::UpdateComing })]);
}

/// Only a newer list lifts the rules' stop: one of the sequence that
/// stopped it, or an older one, changes nothing; one of a higher sequence
/// that starts no rule version this release can't run by now does. The
/// mutant "any list lifts it" fails here.
#[test]
fn only_a_newer_list_lifts_the_rules_stop() {
    let mut f = following();
    f.apply(T0 + 1, rules_due(5, true));
    assert_eq!(f.apply(T0 + 2, Event::RulesLifted { sequence: 4 }), vec![]);
    assert_eq!(f.apply(T0 + 3, Event::RulesLifted { sequence: 5 }), vec![]);
    assert!(!f.may_sign());
    assert_eq!(f.apply(T0 + 4, Event::RulesLifted { sequence: 6 }), vec![Effect::State(State::Following)]);
    assert!(f.may_sign());
    // With no stop, a lift is nothing.
    assert_eq!(f.apply(T0 + 5, Event::RulesLifted { sequence: 7 }), vec![]);
}

/// Both stops at once: the rules' is the one shown, and holding 8.7's
/// target ends 8.7's alone; while the rules' holds, a new 8.7 target
/// fetches no list.
#[test]
fn the_rules_stop_outranks_and_outlasts_8_7s() {
    let mut f = following();
    f.apply(T0 + 1, Event::Unfollowable { target: target() });
    f.apply(T0 + 2, Event::ReleaseList { newer: false });
    assert_eq!(f.state(), State::Stopped { stop: Stop::Votes(target()), why: Why::ReleaseMayNeedUpdate });
    assert_eq!(f.apply(T0 + 3, rules_due(5, true)), vec![Effect::State(rules_stop(Why::UpdateComing))]);
    assert_eq!(f.apply(T0 + 4, Event::Held { root: target().root }), vec![]);
    assert_eq!(f.state(), rules_stop(Why::UpdateComing));
    let other = Target { epoch: 10, root: [0x79; 32] };
    assert_eq!(f.apply(T0 + 5, Event::Unfollowable { target: other }), vec![], "no list fetched");
    assert_eq!(f.apply(T0 + 6, Event::RulesLifted { sequence: 6 }), vec![Effect::State(State::Following)]);
}

/// A rules' stop kept across a restart starts the machine stopped, and it
/// ends as ever: not by a block held or the same list, by a newer list.
#[test]
fn a_kept_rules_stop_starts_the_machine_stopped() {
    let stop = Stop::Rules { rule_version: 6, slot: 47_520, sequence: 5 };
    let mut f = Follow::new_stopped(Cfg::default(), T0, &[(stop, Why::UpdateComing)]);
    assert_eq!(f.stops(), vec![(stop, Why::UpdateComing)]);
    assert_eq!(f.state(), rules_stop(Why::UpdateComing));
    assert!(!f.may_sign());
    assert_eq!(f.apply(T0 + 1, Event::Sync { catching_up: false, heard: true, peers: true }), vec![]);
    assert_eq!(f.apply(T0 + 2, Event::Held { root: [0; 32] }), vec![]);
    assert_eq!(f.apply(T0 + 3, Event::RulesLifted { sequence: 5 }), vec![]);
    assert_eq!(f.apply(T0 + 4, Event::RulesLifted { sequence: 6 }), vec![Effect::State(State::Following)]);
}

/// Both stops kept across a restart come back both: the rules' shown, and
/// once a newer list lifts it, 8.7's still holds until its target's block
/// is held. The stops are what the kept file keeps; none kept is a fresh
/// start. The mutant "the kept file keeps the shown stop alone" loses
/// 8.7's here and follows at the lift.
#[test]
fn both_stops_kept_come_back_both() {
    let rules = Stop::Rules { rule_version: 6, slot: 47_520, sequence: 5 };
    let kept = [(Stop::Votes(target()), Why::ReleaseMayNeedUpdate), (rules, Why::UpdateComing)];
    let mut f = Follow::new_stopped(Cfg::default(), T0, &kept);
    assert_eq!(f.stops(), kept.to_vec());
    assert_eq!(f.state(), rules_stop(Why::UpdateComing));
    f.apply(T0 + 1, Event::Sync { catching_up: false, heard: true, peers: true });
    let fx = f.apply(T0 + 2, Event::RulesLifted { sequence: 6 });
    let votes = State::Stopped { stop: Stop::Votes(target()), why: Why::ReleaseMayNeedUpdate };
    assert_eq!(fx, vec![Effect::State(votes)], "8.7's stop still holds");
    assert_eq!(f.apply(T0 + 3, Event::Held { root: target().root }), vec![Effect::State(State::Following)]);
    assert!(f.stops().is_empty());
    // Following, 8.7 then the rules: stops() gives both, 8.7's first.
    let mut g = following();
    g.apply(T0 + 1, Event::Unfollowable { target: target() });
    g.apply(T0 + 2, Event::ReleaseList { newer: false });
    g.apply(T0 + 3, rules_due(5, true));
    assert_eq!(g.stops(), kept.to_vec());
    // None kept: a fresh start, catching up.
    assert_eq!(Follow::new_stopped(Cfg::default(), T0, &[]), Follow::new(Cfg::default(), T0));
}
