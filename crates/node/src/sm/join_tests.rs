//! The join machine's tests: one per row of the table (DESIGN.md §2.3),
//! the status against the old functions (characterization), environments
//! that must never leave the node stuck, restarts, and random sequences
//! against the invariants.

use super::*;
use proptest::prelude::*;

/// Day 20765, 01:00 UTC: before the day's final trigger.
const DAY: u32 = 20_765;
const NOW: u64 = DAY as u64 * 86_400 + 3_600;
const R: B32 = [1; 32];
const R2: B32 = [2; 32];
const HOW: Agreed = Agreed { agreed: 1, asked: 1, checkpoint: true };

fn cfg() -> Cfg {
    Cfg { network_mode: true, log_gap: 3_600 }
}

fn pass_cp(peers: u32, need: u32, hist: Hist, cp: Option<u32>) -> Event {
    Event::Pass { peers, need, hist, newest_checkpoint: cp, source_ready: true }
}

fn pass(peers: u32, need: u32, hist: Hist) -> Event {
    pass_cp(peers, need, hist, Some(DAY))
}

fn run(s: Join, e: Event, now: u64) -> (Join, Vec<Effect>) {
    step(&cfg(), s, e, now)
}

fn is_illegal(fx: &[Effect]) -> bool {
    fx.iter().any(|f| matches!(f, Effect::Illegal { .. }))
}

fn starts(fx: &[Effect]) -> usize {
    fx.iter().filter(|f| matches!(f, Effect::StartWalk { .. })).count()
}

/// A node with one peer and a checkpoint, its walk just started.
fn walking() -> Join {
    let (s, fx) = run(Join::new(&cfg()), pass(1, 1, Hist::Awaiting), NOW);
    assert_eq!(starts(&fx), 1);
    s
}

fn reproducing(expect: Option<B32>) -> Join {
    Join {
        phase: Phase::Reproducing { day: DAY, expect, confirm: Confirm::NotYet },
        peers: Peers { connected: 1, need: 1 },
        ..Join::new(&cfg())
    }
}

fn found() -> Found {
    Found { day: DAY, cycle_root: R, how: HOW }
}

// ------------------------------------------------------------- the table

#[test]
fn row_1_off_takes_passes_and_nothing_else() {
    let off = Join::new(&Cfg { network_mode: false, log_gap: 3_600 });
    assert_eq!(off.phase, Phase::Off);
    for h in [Hist::Empty, Hist::Checking, Hist::Held] {
        assert_eq!(run(off.clone(), pass(3, 2, h), NOW), (off.clone(), vec![]));
    }
    let (s, fx) = run(off.clone(), Event::WalkStage(Walk::Asking), NOW);
    assert_eq!(s, off);
    assert!(is_illegal(&fx));
}

#[test]
fn row_2_the_data_source_holding_the_history_is_held() {
    let (s, fx) = run(Join::new(&cfg()), pass(0, 1, Hist::Held), NOW);
    assert_eq!((s.phase, fx), (Phase::Held { day: None }, vec![]));
    let held = Join { phase: Phase::Held { day: Some(DAY) }, ..Join::new(&cfg()) };
    assert_eq!(run(held.clone(), pass(0, 1, Hist::Held), NOW).0.phase, held.phase);
}

#[test]
fn row_3_an_import_seen_at_a_pass_closes_the_days_before_and_owes_the_timeline() {
    for from in [Phase::Seeking { next_at: 0 }, Phase::Held { day: None }, Phase::Stopped { day: 1, checkpoint: None }]
    {
        let s = Join { phase: from, ..Join::new(&cfg()) };
        let (s, fx) = run(s, pass(1, 1, Hist::Imported { day: DAY }), NOW);
        assert_eq!(s.phase, Phase::Reproducing { day: DAY, expect: None, confirm: Confirm::NotYet });
        assert_eq!(fx, vec![Effect::CloseBefore { day: DAY }, Effect::Joined]);
    }
}

#[test]
fn row_4_the_days_before_are_closed_on_every_pass() {
    let (s, fx) = run(reproducing(Some(R)), pass(1, 1, Hist::Imported { day: DAY }), NOW);
    assert_eq!(s.phase, reproducing(Some(R)).phase);
    assert_eq!(fx, vec![Effect::CloseBefore { day: DAY }]);
}

#[test]
fn row_5_another_imported_day_starts_again_without_an_expected_root() {
    let (s, fx) = run(reproducing(Some(R)), pass(1, 1, Hist::Imported { day: DAY + 1 }), NOW);
    assert_eq!(s.phase, Phase::Reproducing { day: DAY + 1, expect: None, confirm: Confirm::NotYet });
    assert_eq!(fx, vec![Effect::CloseBefore { day: DAY + 1 }, Effect::Joined]);
}

/// Found while re-checking J4: a bundle dropped while the old code's
/// `joining` was set left `join_due` returning for good.
#[test]
fn row_6_a_dropped_history_goes_back_to_asking() {
    let s = Join { note: Some(Note::Here { day: DAY, how: HOW }), permille: Some(900), ..reproducing(Some(R)) };
    let (s, fx) = run(s, pass(1, 1, Hist::Awaiting), NOW);
    assert_eq!(s.phase, Phase::Seeking { next_at: NOW });
    assert_eq!((s.note, s.permille), (None, None));
    assert_eq!(fx, vec![Effect::Log(JoinLog::Lost)]);
    // And the next pass asks again.
    let (_, fx) =
        run(Join { phase: Phase::Seeking { next_at: NOW }, ..Join::new(&cfg()) }, pass(1, 1, Hist::Awaiting), NOW);
    assert_eq!(starts(&fx), 1);
}

#[test]
fn rows_7_8_a_stop_ends_only_with_a_newer_checkpoint() {
    let stopped = Join { phase: Phase::Stopped { day: DAY, checkpoint: Some(DAY) }, ..Join::new(&cfg()) };
    let (s, fx) = run(stopped.clone(), pass_cp(3, 1, Hist::Awaiting, Some(DAY)), NOW);
    assert_eq!(s.phase, stopped.phase);
    assert_eq!(fx, vec![]);
    let (s, fx) = run(stopped, pass_cp(3, 1, Hist::Awaiting, Some(DAY + 7)), NOW);
    assert_eq!(s.phase, Phase::Seeking { next_at: NOW });
    assert_eq!(fx, vec![Effect::ClearAlert { code: AlertCode::HistoryStopped, day: Some(DAY) }]);
}

#[test]
fn row_9_no_walk_while_checking_walking_or_without_a_store() {
    let fresh = Join::new(&cfg());
    assert_eq!(starts(&run(fresh.clone(), pass(2, 1, Hist::Checking), NOW).1), 0);
    let no_store = Event::Pass { peers: 2, need: 1, hist: Hist::Empty, newest_checkpoint: None, source_ready: false };
    assert_eq!(starts(&run(fresh, no_store, NOW).1), 0);
    assert_eq!(starts(&run(walking(), pass(2, 1, Hist::Awaiting), NOW + 3_600).1), 0, "one walk at a time");
}

#[test]
fn row_10_too_few_peers_says_so() {
    let (s, fx) = run(Join::new(&cfg()), pass(1, 2, Hist::Empty), NOW);
    let note = Note::PeersWaiting { connected: 1, need: 2 };
    assert_eq!(s.note, Some(note.clone()));
    assert_eq!(fx, vec![Effect::Log(JoinLog::Note(note))]);
    assert!(s.walk.is_none());
}

#[test]
fn row_11_an_attempt_starts_when_due_and_says_it_asks() {
    let s = walking();
    assert_eq!(s.phase, Phase::Seeking { next_at: NOW + RETRY_SECS });
    assert_eq!(s.walk, Some(WalkRun { at: NOW, peers: 1, stage: Walk::Asking }));
    assert_eq!(s.note, Some(Note::Asking { peers: 1 }));
    assert_eq!(s.tries.checkpoint_at_last, Some(DAY));
}

#[test]
fn row_11_sooner_a_new_peer_the_final_trigger_or_a_newer_checkpoint() {
    // After a failure the next attempt is 30 s away; make it far.
    let mut s = Join { phase: Phase::Seeking { next_at: NOW + 200_000 }, ..Join::new(&cfg()) };
    s.tries.last_at = NOW - 100;
    s.tries.fewest_peers = 1;
    s.tries.checkpoint_at_last = Some(DAY);
    assert_eq!(starts(&run(s.clone(), pass(1, 1, Hist::Empty), NOW).1), 0, "not due");
    assert_eq!(starts(&run(s.clone(), pass(2, 1, Hist::Empty), NOW).1), 1, "a peer more");
    let t = crate::driver::final_trigger(DAY);
    assert_eq!(starts(&run(s.clone(), pass(1, 1, Hist::Empty), t).1), 1, "today's final trigger");
    // D3: a newer checkpoint, once.
    let (s, fx) = run(s, pass_cp(1, 1, Hist::Empty, Some(DAY + 1)), NOW);
    assert_eq!(starts(&fx), 1);
    let (s, _) = run(s, Event::WalkEnded { result: Err(Why::NoHeader), hist: Hist::Empty, peers: 1 }, NOW + 1);
    let (_, fx) = run(s, pass_cp(1, 1, Hist::Empty, Some(DAY + 1)), NOW + 2);
    assert_eq!(starts(&fx), 0, "the same checkpoint does not start another");
}

#[test]
fn row_11_asking_replaces_only_a_shortfall_of_peers() {
    let mut s = Join::new(&cfg());
    s.note = Some(Note::Why(Why::FirstCertificate));
    let (s, _) = run(s, pass(1, 1, Hist::Empty), NOW);
    assert_eq!(s.note, Some(Note::Why(Why::FirstCertificate)), "the last reason stays while the walk asks");
    let mut s2 = Join::new(&cfg());
    s2.note = Some(Note::Why(Why::Short(HistoryShort { need: 1, answered: 0, asked: 1, silent: 1 })));
    let (s2, _) = run(s2, pass(1, 1, Hist::Empty), NOW);
    assert_eq!(s2.note, Some(Note::Asking { peers: 1 }));
}

#[test]
fn row_12_more_peers_start_the_ladder_again() {
    let mut s = Join { phase: Phase::Seeking { next_at: NOW + 10_000 }, ..Join::new(&cfg()) };
    s.tries.failures = 4;
    s.tries.fewest_peers = 1;
    s.tries.last_at = NOW - 10;
    s.tries.checkpoint_at_last = Some(DAY);
    let (s, fx) = run(s, pass(2, 1, Hist::Empty), NOW);
    assert_eq!(starts(&fx), 0, "within a minute of the last attempt");
    assert_eq!(s.tries.failures, 0);
}

#[test]
fn row_13_a_lost_walk_never_blocks_the_next() {
    let (s, fx) = run(walking(), Event::WalkLost { detail: "the lane is gone".into() }, NOW + 5);
    assert!(s.walk.is_none());
    assert_eq!(fx, vec![], "the panic handler raises its own alert");
    // J1: the next attempt comes when due.
    assert_eq!(starts(&run(s, pass(1, 1, Hist::Empty), NOW + RETRY_SECS).1), 1);
    // No walk: nothing was lost.
    assert!(is_illegal(&run(Join::new(&cfg()), Event::WalkLost { detail: String::new() }, NOW).1));
}

#[test]
fn rows_14_15_the_walk_stage_moves_forward_only() {
    let agreed = Walk::Agreed { day: DAY, how: HOW };
    let (s, fx) = run(walking(), Event::WalkStage(agreed.clone()), NOW + 1);
    assert_eq!((s.permille, s.note.clone()), (Some(100), Some(Note::Walk(agreed.clone()))));
    assert_eq!(fx, vec![Effect::Log(JoinLog::Note(Note::Walk(agreed)))]);
    let signers = Walk::Signers { day: DAY };
    let (s, _) = run(s, Event::WalkStage(signers.clone()), NOW + 2);
    assert_eq!(s.permille, Some(800));
    // The driver ahead: reproducing at 900, the walk's 800 is not shown.
    let ahead = Join { permille: Some(900), note: Some(Note::Here { day: DAY, how: HOW }), ..s };
    let (s, fx) = run(ahead.clone(), Event::WalkStage(signers), NOW + 3);
    assert_eq!(s, ahead);
    assert_eq!(fx, vec![]);
}

#[test]
fn row_16_a_failure_waits_along_the_ladder() {
    let mut s = walking();
    let mut waits = vec![];
    for i in 0..5u64 {
        let now = NOW + i * 10_000;
        if s.walk.is_none() {
            let (n, _) = run(Join { phase: Phase::Seeking { next_at: 0 }, ..s }, pass(1, 1, Hist::Empty), now);
            s = n;
        }
        let (n, _) = run(s, Event::WalkEnded { result: Err(Why::NoHeader), hist: Hist::Empty, peers: 1 }, now);
        let Phase::Seeking { next_at } = n.phase else { panic!() };
        waits.push(next_at - now);
        s = n;
    }
    assert_eq!(waits, vec![30, 60, 120, 600, 600]);
    assert_eq!(s.note, Some(Note::Why(Why::NoHeader)));
    assert_eq!(s.permille, None);
}

#[test]
fn row_16_too_few_answers_come_again_within_a_minute() {
    let mut s = walking();
    s.tries.failures = 7;
    let short = Why::Short(HistoryShort { need: 1, answered: 0, asked: 2, silent: 2 });
    let (s, _) = run(s, Event::WalkEnded { result: Err(short), hist: Hist::Empty, peers: 1 }, NOW + 5);
    assert_eq!(s.phase, Phase::Seeking { next_at: NOW + 5 + SOONEST_SECS });
}

#[test]
fn row_16_an_unchanged_reason_is_logged_at_most_hourly() {
    let mut s = walking();
    s.tries.failures = 6;
    s.note = Some(Note::Why(Why::NoHeader));
    s.tries.logged_at = NOW;
    let (_, fx) =
        run(s.clone(), Event::WalkEnded { result: Err(Why::NoHeader), hist: Hist::Empty, peers: 1 }, NOW + 60);
    assert_eq!(fx, vec![]);
    let (_, fx) = run(s, Event::WalkEnded { result: Err(Why::NoHeader), hist: Hist::Empty, peers: 1 }, NOW + 3_600);
    assert_eq!(fx.len(), 1);
}

/// D2: the second refusal in a row raises the alert and waits an hour.
#[test]
fn row_16_two_refusals_in_a_row_wait_an_hour() {
    let refused = || Why::ImportRefused { detail: "disk full".into() };
    let (s, fx) = run(walking(), Event::WalkEnded { result: Err(refused()), hist: Hist::Awaiting, peers: 1 }, NOW);
    assert!(!fx.iter().any(|f| matches!(f, Effect::Alert(_))));
    let (s, _) = run(Join { phase: Phase::Seeking { next_at: 0 }, ..s }, pass(1, 1, Hist::Awaiting), NOW + 100);
    let (s, fx) = run(s, Event::WalkEnded { result: Err(refused()), hist: Hist::Awaiting, peers: 1 }, NOW + 200);
    assert!(fx.contains(&Effect::Alert(JoinAlert::ImportRefused { detail: "disk full".into() })));
    assert_eq!(s.phase, Phase::Seeking { next_at: NOW + 200 + IMPORT_RETRY_SECS });
    // A success ends it.
    let (s, _) = run(Join { phase: Phase::Seeking { next_at: 0 }, ..s }, pass(1, 1, Hist::Awaiting), NOW + 5_000);
    let (_, fx) =
        run(s, Event::WalkEnded { result: Ok(found()), hist: Hist::Imported { day: DAY }, peers: 1 }, NOW + 5_100);
    assert!(fx.contains(&Effect::ClearAlert { code: AlertCode::HistoryImport, day: None }));
}

#[test]
fn row_17_the_walk_found_and_imported_the_history() {
    let (s, fx) =
        run(walking(), Event::WalkEnded { result: Ok(found()), hist: Hist::Imported { day: DAY }, peers: 1 }, NOW + 9);
    assert_eq!(s.phase, Phase::Reproducing { day: DAY, expect: Some(R), confirm: Confirm::NotYet });
    assert_eq!((s.permille, s.walk.clone()), (Some(900), None));
    let here = Note::Here { day: DAY, how: HOW };
    assert_eq!(
        fx,
        vec![
            Effect::Log(JoinLog::Note(here)),
            Effect::RecordJoin { day: DAY, imported: true },
            Effect::CloseBefore { day: DAY },
            Effect::Joined
        ]
    );
}

#[test]
fn row_18_the_walk_ends_after_the_history_is_held() {
    let s = Join { phase: Phase::Held { day: Some(DAY) }, ..walking() };
    let (s, fx) = run(s, Event::WalkEnded { result: Ok(found()), hist: Hist::Held, peers: 1 }, NOW + 9);
    assert_eq!(s.phase, Phase::Held { day: Some(DAY) });
    assert_eq!(fx, vec![Effect::RecordJoin { day: DAY, imported: false }, Effect::Joined, Effect::AskJoinGrants]);
}

#[test]
fn row_19_a_reproduced_root_is_confirmed() {
    for expect in [None, Some(R)] {
        let (s, fx) = run(reproducing(expect), Event::Reproduced { day: DAY, root: R }, NOW);
        assert_eq!(s.phase, Phase::Reproducing { day: DAY, expect, confirm: Confirm::Pending { root: R } });
        assert_eq!(fx, vec![Effect::Confirm { day: DAY, root: R }]);
    }
}

#[test]
fn row_20_a_root_that_differs_is_dropped_and_never_confirmed() {
    let (s, fx) = run(reproducing(Some(R)), Event::Reproduced { day: DAY, root: R2 }, NOW);
    assert_eq!(s.phase, Phase::Seeking { next_at: NOW });
    assert_eq!(fx[0], Effect::Drop { day: DAY, root: R2 });
    assert!(!fx.iter().any(|f| matches!(f, Effect::Confirm { .. })));
    assert!(fx.contains(&Effect::Alert(JoinAlert::Mismatch {
        day: DAY,
        root: Some(R2),
        expect: Some(R),
        pinned: true
    })));
}

#[test]
fn row_21_a_confirmed_root_holds_the_history() {
    let mut s = reproducing(Some(R));
    s.tries.mismatch = Some(Mismatch { day: DAY - 1, root: R2, times: 1 });
    let (s, _) = run(s, Event::Reproduced { day: DAY, root: R }, NOW);
    let (s, fx) = run(s, Event::Confirmed { day: DAY, result: Ok(()) }, NOW);
    assert_eq!(s.phase, Phase::Held { day: Some(DAY) });
    assert_eq!(s.permille, Some(1000));
    assert_eq!(
        fx,
        vec![
            Effect::Log(JoinLog::Note(Note::Reproduced { day: DAY })),
            Effect::HeldFrom,
            Effect::AskJoinGrants,
            Effect::ClearAlert { code: AlertCode::HistoryMismatch, day: Some(DAY - 1) }
        ]
    );
}

#[test]
fn row_22_a_store_error_keeps_the_expected_root() {
    let (s, _) = run(reproducing(Some(R)), Event::Reproduced { day: DAY, root: R }, NOW);
    let (s, _) =
        run(s, Event::Confirmed { day: DAY, result: Err(ConfirmError::Store { detail: "i/o: full".into() }) }, NOW);
    assert_eq!(s.phase, Phase::Reproducing { day: DAY, expect: Some(R), confirm: Confirm::Failed });
    assert_eq!(s.note, Some(Note::ConfirmLater { detail: "i/o: full".into() }));
}

/// D1: the same pinned root twice stops; without a checkpoint it asks again.
#[test]
fn row_23_the_same_pinned_root_twice_stops() {
    let wrong = || Event::Confirmed { day: DAY, result: Err(ConfirmError::NotTheAgreedRoot { day: DAY }) };
    for (need, stops) in [(1, true), (2, false)] {
        let mut s = Join { peers: Peers { connected: 2, need }, ..reproducing(None) };
        for round in 1..=2 {
            s.phase = Phase::Reproducing { day: DAY, expect: None, confirm: Confirm::NotYet };
            let (n, _) = run(s, Event::Reproduced { day: DAY, root: R2 }, NOW);
            let (n, fx) = run(n, wrong(), NOW);
            s = n;
            if round == 2 && stops {
                assert_eq!(s.phase, Phase::Stopped { day: DAY, checkpoint: Some(DAY) });
                assert_eq!(s.note, Some(Note::Stopped { day: DAY }));
                assert!(fx.contains(&Effect::Alert(JoinAlert::Stopped { day: DAY, root: R2 })));
            } else {
                assert_eq!(s.phase, Phase::Seeking { next_at: NOW }, "need {need}, round {round}");
                assert_eq!(s.note, Some(Note::Mismatch));
            }
            s.tries.newest_checkpoint = Some(DAY);
        }
    }
}

#[test]
fn row_24_no_agreement_held_any_more_asks_again() {
    let e = Event::Confirmed {
        day: DAY,
        result: Err(ConfirmError::NoAgreement { detail: "no imported agreement".into() }),
    };
    let (s, _) = run(reproducing(None), Event::Reproduced { day: DAY, root: R }, NOW);
    let (s, _) = run(s, e, NOW);
    assert_eq!(s.phase, Phase::Seeking { next_at: NOW });
    assert_eq!(s.note, Some(Note::Why(Why::NotConfirmed { detail: "no imported agreement".into() })));
}

/// The grants lane's failing sequence (seed cc 93b38985...): a walk that
/// started before the data source reported an import ends after the day
/// was held. A confirmation nobody asked for no longer holds the day (it is
/// illegal); one asked for does, and a walk that then ends with the data
/// source reporting an import of that day starts it reproducing again.
#[test]
fn a_walk_that_ends_after_the_day_is_held() {
    let pass_at =
        |peers, hist, ready| Event::Pass { peers, need: 1, hist, newest_checkpoint: None, source_ready: ready };
    let walk_ended = Event::WalkEnded { result: Ok(found()), hist: Hist::Imported { day: DAY }, peers: 1 };
    let (s, _) = run(Join::new(&cfg()), pass_at(2, Hist::Awaiting, true), 0);
    let (s, _) = run(s, pass_at(0, Hist::Imported { day: DAY }, false), 0);
    assert_eq!(s.phase, Phase::Reproducing { day: DAY, expect: None, confirm: Confirm::NotYet });
    let (n, fx) = run(s.clone(), Event::Confirmed { day: DAY, result: Ok(()) }, 0);
    assert_eq!(n, s);
    assert!(is_illegal(&fx));
    let (s, _) = run(s, Event::Reproduced { day: DAY, root: R }, 0);
    let (s, _) = run(s, Event::Confirmed { day: DAY, result: Ok(()) }, 0);
    assert_eq!((s.phase.clone(), s.permille), (Phase::Held { day: Some(DAY) }, Some(1000)));
    let (s, _) = run(s, walk_ended, 0);
    assert_eq!(s.phase, Phase::Reproducing { day: DAY, expect: Some(R), confirm: Confirm::NotYet });
    assert_eq!(s.permille, Some(900));
}

/// The T12 gate's failing sequence (3 Dec, seed cc 93fea686...): as above,
/// but the data source reports the import of the day held again before the
/// walk ends. Progress stays forward within each attempt (J-I8).
#[test]
fn a_walk_that_ends_after_a_new_import_of_the_day_held() {
    let pass_at =
        |peers, hist, ready| Event::Pass { peers, need: 1, hist, newest_checkpoint: None, source_ready: ready };
    let imported = Hist::Imported { day: DAY };
    let events = [
        pass_at(1, Hist::Awaiting, true),
        pass_at(0, imported, false),
        Event::Reproduced { day: DAY, root: R },
        Event::Confirmed { day: DAY, result: Ok(()) },
        pass_at(0, imported, false),
        Event::WalkEnded { result: Ok(found()), hist: imported, peers: 1 },
    ];
    let mut s = Join::new(&cfg());
    for e in events {
        let before = s.clone();
        let (after, fx) = run(s, e.clone(), NOW);
        assert!(!is_illegal(&fx), "{e:?}");
        let forward = progress_forward(&before, &after, &e);
        assert!(forward, "{:?} -> {:?} on {e:?}", before.permille, after.permille);
        s = after;
    }
    assert_eq!(s.phase, Phase::Reproducing { day: DAY, expect: Some(R), confirm: Confirm::NotYet });
}

/// Lean lane's finding: only the confirmation asked is taken. An answer
/// with nothing pending (none asked, or the last ask failed) is row 25; a
/// walk that agrees on another root than the one pending drops the ask.
#[test]
fn only_the_confirmation_asked_holds_the_history() {
    let ok = || Event::Confirmed { day: DAY, result: Ok(()) };
    for confirm in [Confirm::NotYet, Confirm::Failed] {
        let s = Join { phase: Phase::Reproducing { day: DAY, expect: Some(R), confirm }, ..reproducing(Some(R)) };
        let (n, fx) = run(s.clone(), ok(), NOW);
        assert_eq!(n, s);
        assert!(is_illegal(&fx), "{fx:?}");
    }
    let (s, _) = run(reproducing(Some(R2)), Event::Reproduced { day: DAY, root: R2 }, NOW);
    assert_eq!(s.phase, Phase::Reproducing { day: DAY, expect: Some(R2), confirm: Confirm::Pending { root: R2 } });
    let walk = Event::WalkEnded { result: Ok(found()), hist: Hist::Imported { day: DAY }, peers: 1 };
    let s = Join { walk: Some(WalkRun { at: NOW, peers: 1, stage: Walk::Asking }), ..s };
    let (s, _) = run(s, walk, NOW);
    assert_eq!(s.phase, Phase::Reproducing { day: DAY, expect: Some(R), confirm: Confirm::NotYet });
    let (n, fx) = run(s.clone(), ok(), NOW);
    assert_eq!(n, s, "the late answer for R2 holds nothing");
    assert!(is_illegal(&fx), "{fx:?}");
}

#[test]
fn row_25_a_pair_with_no_row_changes_nothing() {
    let cases = [
        (Join::new(&cfg()), Event::Reproduced { day: DAY, root: R }),
        (Join::new(&cfg()), Event::Confirmed { day: DAY, result: Ok(()) }),
        (reproducing(Some(R)), Event::Reproduced { day: DAY + 1, root: R }),
        (Join::new(&cfg()), Event::WalkStage(Walk::Asking)),
        (Join::new(&cfg()), Event::WalkEnded { result: Ok(found()), hist: Hist::Held, peers: 1 }),
    ];
    for (s, e) in cases {
        let (n, fx) = run(s.clone(), e.clone(), NOW);
        assert_eq!(n, s, "{e:?}");
        assert_eq!(fx, vec![Effect::Illegal { from: phase_name(&s.phase).into(), event: event_name(&e).into() }]);
    }
}

// ------------------------------------------------------ status and words

/// node-net's words when every peer failed during the download. The old
/// parser read the note they make as a shortfall of peers, because it
/// begins "waiting for" and holds " to serve the history".
const FAILED_DOWNLOAD: &str = "unavailable: every peer failed to serve the history at leaf 5 of 9";

/// The one note whose stage changes on purpose (DESIGN §2.3).
fn changed_on_purpose(n: &Note) -> bool {
    matches!(n, Note::Why(Why::Download { detail }) if detail == FAILED_DOWNLOAD)
}

fn all_notes() -> Vec<Note> {
    let whys = vec![
        Why::Short(HistoryShort { need: 2, answered: 1, asked: 2, silent: 1 }),
        Why::Short(HistoryShort { need: 1, answered: 0, asked: 1, silent: 0 }),
        Why::Unavailable { detail: "the client refuses this round".into() },
        Why::FirstCertificate,
        Why::BeingSigned { day: DAY },
        Why::NoAgreement { day: DAY },
        Why::NoStrongAgreed,
        Why::CheckpointRefused { day: DAY, detail: "no certificate".into() },
        Why::PinRefused { day: DAY, detail: "cutoff".into() },
        Why::CheckpointsAfterToday { today: DAY },
        Why::NoCheckpoint,
        Why::NoChainCheckpoint,
        Why::NoHeader,
        Why::BundleUrl,
        Why::BundleFile { path: "x.bin".into(), detail: "missing".into() },
        Why::Download { detail: "unavailable: no peer".into() },
        Why::Download { detail: FAILED_DOWNLOAD.into() },
        Why::ImportRefused { detail: "refused: bad".into() },
        Why::NotConfirmed { detail: "no imported agreement".into() },
    ];
    let mut notes = vec![
        Note::PeersWaiting { connected: 0, need: 1 },
        Note::PeersWaiting { connected: 1, need: 2 },
        Note::Asking { peers: 3 },
        Note::Walk(Walk::Agreed { day: DAY, how: HOW }),
        Note::Walk(Walk::Agreed { day: DAY, how: Agreed { agreed: 2, asked: 3, checkpoint: false } }),
        Note::Walk(Walk::Checking { day: DAY, bytes: 132_456_789 }),
        Note::Walk(Walk::Signers { day: DAY }),
        Note::Here { day: DAY, how: HOW },
        Note::ConfirmLater { detail: "i/o: full".into() },
        Note::Mismatch,
        Note::Reproduced { day: DAY },
        Note::Stopped { day: DAY },
    ];
    notes.extend(whys.into_iter().map(Note::Why));
    notes
}

fn to_state(h: &SeenHist) -> node_api::ports::HistoryState {
    use node_api::ports::HistoryState as H;
    match h {
        SeenHist::Empty => H::Empty,
        SeenHist::Checking { done, total } => H::Checking { done: *done, total: *total },
        SeenHist::Awaiting => H::AwaitingAgreement,
        SeenHist::Imported { day } => H::Imported { day: *day },
        SeenHist::Held { kind, through } => H::Held { kind: *kind, through: *through },
    }
}

/// The words the page and the CLI read stay byte for byte, and the stage
/// and progress with them: `view` against the old functions, which parse
/// the note, over every note, history state, bundle and scan.
#[test]
fn the_status_is_the_old_status_for_every_note_and_state() {
    use node_api::types::HistoryKind;
    let states = [
        SeenHist::Empty,
        SeenHist::Checking { done: 3, total: 10 },
        SeenHist::Awaiting,
        SeenHist::Imported { day: DAY },
        SeenHist::Held { kind: HistoryKind::NetworkAgreed, through: 13_657_062 },
        SeenHist::Held { kind: HistoryKind::FullCheck, through: 1 },
    ];
    let bundles = [None, Some((5, 10)), Some((0, 0))];
    let blocks = [
        None,
        Some(st::BlocksView { read: 3, total: 10, ..Default::default() }),
        Some(st::BlocksView { read: 0, total: 10, headers: Some(4), ..Default::default() }),
    ];
    let mut notes: Vec<Option<Note>> = all_notes().into_iter().filter(|n| !changed_on_purpose(n)).map(Some).collect();
    notes.push(None);
    let mut checked = 0;
    for network_mode in [true, false] {
        let c = Cfg { network_mode, log_gap: 3_600 };
        for state in &states {
            for bundle in bundles {
                for b in &blocks {
                    for note in &notes {
                        for permille in [None, Some(100), Some(800), Some(900), Some(1000)] {
                            let s = Join { note: note.clone(), permille, ..Join::new(&c) };
                            let seen = Seen { state: state.clone(), bundle, blocks: b.clone() };
                            let new = view(&c, &s, &seen);
                            let hs = to_state(state);
                            let words = note.as_ref().map(Note::words);
                            let (history, progress, source) =
                                super::old::history_view(&hs, network_mode, permille, bundle, b.as_ref());
                            let scanning = network_mode && b.is_some();
                            let stage =
                                super::old::history_stage(&hs, network_mode, bundle, words.as_deref(), scanning);
                            let old_note = super::old::history_note(&hs, network_mode, words.clone(), source, scanning);
                            let ctx = format!("{state:?} {bundle:?} {b:?} {note:?} {permille:?} {network_mode}");
                            assert_eq!(new.history, history, "{ctx}");
                            assert_eq!(new.progress_permille, progress, "{ctx}");
                            assert_eq!(new.stage.as_deref(), stage, "{ctx}");
                            assert_eq!(new.note, old_note, "{ctx}");
                            checked += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(checked > 10_000, "{checked}");
}

/// The sentences the old code wrote, for the notes whose words are worth
/// reading in full here.
#[test]
fn the_notes_say_what_they_said() {
    assert_eq!(
        Note::PeersWaiting { connected: 1, need: 2 }.words(),
        "waiting for two peers to serve the history of a STRONG cycle (1 connected). If this lasts, add the address \
         of another validator, in Settings › Peers or with validator peers add"
    );
    assert_eq!(
        Note::Why(Why::Short(HistoryShort { need: 2, answered: 1, asked: 2, silent: 1 })).words(),
        "waiting for two peers to serve the history: 1 of the 2 asked answered; 1 did not answer this round"
    );
    assert_eq!(
        Note::Why(Why::NoHeader).words(),
        "waiting for the network's history: the agreed certificate has no header"
    );
    assert_eq!(
        Note::Walk(Walk::Checking { day: 7, bytes: 132_456_789 }).words(),
        "checking the history of cycle 7 (132.5 MB) against what the network agreed on"
    );
    assert!(Note::Why(Why::BeingSigned { day: DAY }).words().starts_with(BEING_SIGNED));
}

/// The old stage parser and the typed stage agree on every note.
#[test]
fn the_stage_of_each_note_is_the_parsed_one() {
    for n in all_notes().into_iter().filter(|n| !changed_on_purpose(n)) {
        assert_eq!(Note::stage(Some(&n)), super::old::join_stage(&n.words()), "{n:?}");
    }
    assert_eq!(Note::stage(None), st::STAGE_ASKING);
}

/// A download every peer failed is a failed download, not a shortfall of
/// peers: shown ASKING (the old parser said PEERS), its words kept while
/// the next attempt asks, and the next attempt on the ladder, not within a
/// minute (each one downloads the history again).
#[test]
fn a_failed_download_is_no_longer_read_as_a_shortfall_of_peers() {
    let n = Note::Why(Why::Download { detail: FAILED_DOWNLOAD.into() });
    assert_eq!(super::old::join_stage(&n.words()), st::STAGE_PEERS, "the old parser");
    assert_eq!(Note::stage(Some(&n)), st::STAGE_ASKING);
    assert!(!Note::gives_way_to_asking(Some(&n)));
    assert!(!Why::Download { detail: FAILED_DOWNLOAD.into() }.soon());
}

/// D6: the three numbers beside the note.
#[test]
fn the_status_names_the_peers_needed_and_the_day_waited_for() {
    let seen = Seen { state: SeenHist::Awaiting, bundle: None, blocks: None };
    let (s, _) = run(Join::new(&cfg()), pass(1, 2, Hist::Awaiting), NOW);
    let v = view(&cfg(), &s, &seen);
    assert_eq!((v.peers_needed, v.peers_connected, v.waits_for_day), (Some(2), Some(1), None));
    let s = Join { note: Some(Note::Why(Why::BeingSigned { day: DAY })), peers: Peers { connected: 3, need: 1 }, ..s };
    let v = view(&cfg(), &s, &seen);
    assert_eq!(
        (v.stage.as_deref(), v.peers_needed, v.peers_connected, v.waits_for_day),
        (Some("BEING_SIGNED"), Some(1), None, Some(DAY))
    );
    let held = Seen { state: SeenHist::Held { kind: node_api::types::HistoryKind::NetworkAgreed, through: 9 }, ..seen };
    assert_eq!(view(&cfg(), &s, &held).peers_needed, None);
    assert!(s.waits_for_the_network());
}

#[test]
fn the_alert_words_say_what_happened_and_the_one_thing_to_do() {
    let stopped = JoinAlert::Stopped { day: DAY, root: R2 };
    assert_eq!(stopped.code(), "HISTORY_STOPPED");
    assert!(stopped.words().contains("Report it on 6529.io/validator"));
    let pinned = JoinAlert::Mismatch { day: DAY, root: Some(R2), expect: Some(R), pinned: true };
    assert!(!pinned.words().contains("another validator"), "under a checkpoint no other validator sent a bad history");
    let open = JoinAlert::Mismatch { day: DAY, root: Some(R2), expect: None, pinned: false };
    assert!(open.words().starts_with("A history another validator sent"));
    assert_eq!(JoinAlert::ImportRefused { detail: String::new() }.code(), "HISTORY_IMPORT");
}

// ---------------------------------------------------- environments

/// What the walk, the data source and the computation do in a run.
#[derive(Clone, Copy)]
enum Env {
    NoPeers,
    WalkFails,
    RootMatches,
    RootDiffersPinned,
    ImportRefused,
    LaneGone,
}

/// Runs a node for `secs` protocol seconds, a pass every 30 s, the walk
/// ending 10 s after it starts. Returns the attempts' start times and the
/// end state.
fn simulate(env: Env, secs: u64) -> (Vec<u64>, Join, Hist) {
    let c = cfg();
    let mut s = Join::new(&c);
    let mut hist = Hist::Awaiting;
    let mut started = vec![];
    let mut walk_ends: Option<u64> = None;
    let peers = if matches!(env, Env::NoPeers) { 0 } else { 2 };
    let mut now = NOW;
    while now < NOW + secs {
        let (n, fx) = step(&c, s, pass(peers, 1, hist), now);
        s = n;
        assert!(!is_illegal(&fx));
        for f in &fx {
            if let Effect::StartWalk { .. } = f {
                started.push(now);
                if matches!(env, Env::LaneGone) {
                    let (n, _) = step(&c, s.clone(), Event::WalkLost { detail: "gone".into() }, now);
                    s = n;
                } else {
                    walk_ends = Some(now + 10);
                }
            }
        }
        if walk_ends.is_some_and(|t| now >= t) {
            walk_ends = None;
            let result = match env {
                Env::WalkFails | Env::NoPeers | Env::LaneGone => Err(Why::NoStrongAgreed),
                Env::ImportRefused => Err(Why::ImportRefused { detail: "full".into() }),
                Env::RootMatches | Env::RootDiffersPinned => {
                    hist = Hist::Imported { day: DAY };
                    Ok(found())
                }
            };
            let (n, fx) = step(&c, s, Event::WalkEnded { result, hist, peers }, now);
            s = n;
            assert!(!is_illegal(&fx));
            if let Some(day) = s.reproducing_day() {
                let root = if matches!(env, Env::RootDiffersPinned) { R2 } else { R };
                let (n, fx) = step(&c, s, Event::Reproduced { day, root }, now);
                s = n;
                for f in fx {
                    match f {
                        Effect::Confirm { day, root } => {
                            let result = if root == R { Ok(()) } else { Err(ConfirmError::NotTheAgreedRoot { day }) };
                            hist = if root == R { Hist::Held } else { Hist::Awaiting };
                            s = step(&c, s, Event::Confirmed { day, result }, now).0;
                        }
                        Effect::Drop { .. } => hist = Hist::Awaiting,
                        _ => {}
                    }
                }
            }
        }
        now += 30;
    }
    (started, s, hist)
}

/// J-I4, J-I5, J-I6: every environment ends or keeps asking at a bounded
/// pace, and says what to do.
#[test]
fn no_environment_leaves_the_node_stuck() {
    let day = 6 * 3_600;
    let gaps = |t: &[u64]| t.windows(2).map(|w| w[1] - w[0]).collect::<Vec<_>>();

    let (t, s, _) = simulate(Env::NoPeers, day);
    assert!(t.is_empty());
    assert_eq!(s.note, Some(Note::PeersWaiting { connected: 0, need: 1 }), "says to add a validator's address");

    let (t, _, _) = simulate(Env::WalkFails, day);
    assert!(gaps(&t).iter().all(|g| *g <= RETRY_SECS + 30), "{:?}", gaps(&t));
    assert!(t.len() > 30);

    let (t, s, hist) = simulate(Env::RootMatches, day);
    assert_eq!((t.len(), s.phase, hist), (1, Phase::Held { day: Some(DAY) }, Hist::Held));

    let (t, s, _) = simulate(Env::RootDiffersPinned, day);
    assert_eq!(t.len(), 2, "D1: the same pinned root twice, then no more");
    assert_eq!(s.phase, Phase::Stopped { day: DAY, checkpoint: Some(DAY) });

    let (t, _, _) = simulate(Env::ImportRefused, day);
    assert!(gaps(&t).iter().skip(1).all(|g| *g >= IMPORT_RETRY_SECS), "D2: hourly after two: {:?}", gaps(&t));
    assert!(t.len() <= 8);

    let (t, s, _) = simulate(Env::LaneGone, day);
    assert!(t.len() > 10, "J1: a lost walk never blocks the next");
    assert!(s.walk.is_none());
}

// --------------------------------------------------------------- restarts

/// A restart keeps nothing of the machine; the first pass brings the phase
/// back from the data source: J-I2, J-I3, and no walk while it holds or
/// imports a history.
#[test]
fn a_restart_comes_back_from_the_data_source() {
    for hist in [Hist::Empty, Hist::Checking, Hist::Awaiting, Hist::Imported { day: DAY }, Hist::Held] {
        for peers in [0, 1, 2] {
            let (s, fx) = step(&cfg(), Join::new(&cfg()), pass(peers, 1, hist), NOW);
            match hist {
                Hist::Held => assert_eq!(s.phase, Phase::Held { day: None }),
                Hist::Imported { day } => {
                    assert_eq!(s.phase, Phase::Reproducing { day, expect: None, confirm: Confirm::NotYet });
                    assert!(fx.contains(&Effect::CloseBefore { day }) && fx.contains(&Effect::Joined));
                }
                _ => assert!(matches!(s.phase, Phase::Seeking { .. })),
            }
            if matches!(hist, Hist::Imported { .. } | Hist::Held | Hist::Checking) {
                assert_eq!(starts(&fx), 0, "{hist:?}");
            }
        }
    }
}

// ------------------------------------------------------------- properties

fn hist_strategy() -> impl Strategy<Value = Hist> {
    prop_oneof![
        Just(Hist::Empty),
        Just(Hist::Checking),
        Just(Hist::Awaiting),
        (0u32..2).prop_map(|d| Hist::Imported { day: DAY + d }),
        Just(Hist::Held),
    ]
}

fn root_strategy() -> impl Strategy<Value = B32> {
    prop_oneof![Just(R), Just(R2)]
}

fn why_strategy() -> impl Strategy<Value = Why> {
    prop_oneof![
        Just(Why::Short(HistoryShort { need: 1, answered: 0, asked: 1, silent: 1 })),
        Just(Why::FirstCertificate),
        Just(Why::BeingSigned { day: DAY }),
        Just(Why::NoStrongAgreed),
        Just(Why::ImportRefused { detail: "x".into() }),
    ]
}

fn event_strategy() -> impl Strategy<Value = Event> {
    prop_oneof![
        4 => (0u32..4, 1u32..3, hist_strategy(), proptest::option::of(0u32..3), proptest::bool::weighted(0.9)).prop_map(
            |(peers, need, hist, cp, source_ready)| Event::Pass {
                peers,
                need,
                hist,
                newest_checkpoint: cp.map(|c| DAY + c),
                source_ready
            }
        ),
        1 => prop_oneof![
            Just(Walk::Asking),
            Just(Walk::Agreed { day: DAY, how: HOW }),
            Just(Walk::Checking { day: DAY, bytes: 1 }),
            Just(Walk::Signers { day: DAY })
        ]
        .prop_map(Event::WalkStage),
        1 => (why_strategy(), hist_strategy(), 0u32..3).prop_map(|(why, hist, peers)| Event::WalkEnded {
            result: Err(why),
            hist,
            peers
        }),
        1 => (0u32..2, root_strategy(), hist_strategy()).prop_map(|(d, root, hist)| Event::WalkEnded {
            result: Ok(Found { day: DAY + d, cycle_root: root, how: HOW }),
            hist,
            peers: 1
        }),
        1 => Just(Event::WalkLost { detail: String::new() }),
        2 => (0u32..2, root_strategy()).prop_map(|(d, root)| Event::Reproduced { day: DAY + d, root }),
        2 => (0u32..2, 0u8..5).prop_map(|(d, k)| Event::Confirmed {
            day: DAY + d,
            result: match k {
                0 => Ok(()),
                1 => Err(ConfirmError::NotTheAgreedRoot { day: DAY + d }),
                2 => Err(ConfirmError::NoAgreement { detail: "x".into() }),
                3 => Err(ConfirmError::OtherCycle { held: DAY + 1 - d, day: DAY + d }),
                _ => Err(ConfirmError::Store { detail: "x".into() }),
            }
        }),
    ]
}

/// J-I8, progress forward within an attempt: the progress falls only when
/// an attempt ends or a new one begins.
fn progress_forward(before: &Join, after: &Join, e: &Event) -> bool {
    if after.permille >= before.permille {
        return true;
    }
    // The data source reporting an import of what this node held starts it
    // reproducing again: a new attempt. A pass that does so leaves the held
    // figure as it was (rows 3-5 set no progress), so the attempt's own
    // first figure can come a step later; the held figure is never this
    // attempt's progress.
    matches!(e, Event::WalkEnded { result: Err(_), .. })
        || (matches!(after.phase, Phase::Seeking { .. } | Phase::Stopped { .. })
            && !matches!(before.phase, Phase::Seeking { .. }))
        || (matches!(before.phase, Phase::Held { .. }) && matches!(after.phase, Phase::Reproducing { .. }))
        || (before.permille == Some(HELD_PERMILLE) && !matches!(before.phase, Phase::Held { .. }))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    /// Random sequences: no illegal move changes the state (J-I0), one walk
    /// at a time (J-I1), no confirmation of a root other than the expected
    /// one and Held only from the data source or a confirmation (J-I2),
    /// entering Reproducing closes the days before and owes the timeline
    /// (J-I3), the next attempt within the hour (J-I4), progress forward
    /// within an attempt (J-I8).
    #[test]
    fn random_sequences_keep_the_invariants(
        events in proptest::collection::vec((event_strategy(), 0u64..900), 1..60)
    ) {
        let c = cfg();
        let mut s = Join::new(&c);
        let mut now = NOW;
        for (e, dt) in events {
            now += dt;
            let before = s.clone();
            let (after, fx) = step(&c, s, e.clone(), now);
            if is_illegal(&fx) {
                prop_assert_eq!(&after, &before);
                prop_assert_eq!(fx.len(), 1);
            }
            if before.walk.is_some() {
                prop_assert_eq!(starts(&fx), 0);
            }
            prop_assert!(starts(&fx) <= 1);
            if starts(&fx) == 1 {
                prop_assert!(after.walk.is_some());
            }
            for f in &fx {
                if let (Effect::Confirm { day, root }, Phase::Reproducing { day: d, expect: Some(x), .. }) = (f, &before.phase) {
                    prop_assert_eq!((day, root), (d, x));
                }
            }
            if matches!(after.phase, Phase::Held { .. }) && !matches!(before.phase, Phase::Held { .. }) {
                let from_source = matches!(e, Event::Pass { hist: Hist::Held, .. });
                // Held by a confirmation only when it answers the one asked,
                // with the root reproduced here, which is the agreed one.
                let confirmed = matches!(e, Event::Confirmed { result: Ok(()), .. })
                    && matches!(before.phase, Phase::Reproducing { confirm: Confirm::Pending { root }, expect, .. }
                        if expect.is_none_or(|x| x == root));
                prop_assert!(from_source || confirmed, "{:?} on {:?}", before.phase, e);
            }
            if let Phase::Reproducing { day, .. } = after.phase {
                if before.reproducing_day() != Some(day) {
                    let close = Effect::CloseBefore { day };
                    prop_assert!(fx.contains(&close));
                    prop_assert!(fx.contains(&Effect::Joined));
                }
            }
            if let Phase::Seeking { next_at } = after.phase {
                prop_assert!(next_at <= now + IMPORT_RETRY_SECS);
            }
            let forward = progress_forward(&before, &after, &e);
            prop_assert!(forward, "{:?} -> {:?} on {:?}", before.permille, after.permille, e);
            s = after;
        }
    }

    /// Every state and event serializes and reads back as itself, the form
    /// the vectors and the transition log use.
    #[test]
    fn the_json_reads_back(events in proptest::collection::vec((event_strategy(), 0u64..900), 1..20)) {
        let c = cfg();
        let mut s = Join::new(&c);
        let mut now = NOW;
        for (e, dt) in events {
            now += dt;
            let json = serde_json::to_string(&e).unwrap();
            prop_assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), e.clone());
            let (n, fx) = step(&c, s, e, now);
            let json = serde_json::to_string(&(&n, &fx)).unwrap();
            let back: (Join, Vec<Effect>) = serde_json::from_str(&json).unwrap();
            prop_assert_eq!(back, (n.clone(), fx));
            s = n;
        }
    }
}

// ----------------------------------------- the status's stages, from api.rs

/// `view` for a node in the network mode (or not), with `permille` and
/// `note` as the machine holds them.
fn shown(
    state: SeenHist,
    network_mode: bool,
    permille: Option<u32>,
    bundle: Option<(u64, u64)>,
    blocks: Option<st::BlocksView>,
    note: Option<Note>,
) -> HistoryFields {
    let c = Cfg { network_mode, log_gap: 3_600 };
    view(&c, &Join { permille, note, ..Join::new(&c) }, &Seen { state, bundle, blocks })
}

/// Round 1: a joiner showed `history_progress_permille: null` for days
/// while it took and reproduced the network's history. Every stage of D130
/// moves the progress forward, and the words say the stage.
#[test]
fn the_history_progress_moves_through_every_stage_of_a_join() {
    use node_api::types::HistoryKind;
    let v = |s: SeenHist, p: Option<u32>, bundle: Option<(u64, u64)>| shown(s, true, p, bundle, None, None);
    let f = v(SeenHist::Awaiting, None, None);
    assert_eq!((f.history.as_str(), f.progress_permille), ("NONE", None), "no agreement yet: no progress to show");
    assert!(f.note.unwrap().contains("two peers"));
    assert_eq!(v(SeenHist::Awaiting, Some(100), None).progress_permille, Some(100), "the agreement found");
    let f = v(SeenHist::Awaiting, Some(100), Some((5_000, 20_000)));
    assert_eq!(f.progress_permille, Some(275), "100 + a quarter of 700");
    assert!(f.note.unwrap().contains("5000 of 20000 leaves"));
    assert_eq!(v(SeenHist::Awaiting, Some(100), Some((20_000, 20_000))).progress_permille, Some(800));
    assert_eq!(v(SeenHist::Awaiting, Some(800), None).progress_permille, Some(800), "the bundle checked");
    let f = v(SeenHist::Checking { done: 10, total: 20 }, Some(800), None);
    assert_eq!((f.history.as_str(), f.progress_permille), ("NETWORK_AGREED", Some(850)));
    // Imported, its blocks not read yet: their start (B101); the cache
    // builder keeps a higher value shown before (`forward_only`).
    let f = v(SeenHist::Imported { day: 20_745 }, Some(900), None);
    assert_eq!((f.history.as_str(), f.progress_permille), ("NETWORK_AGREED", Some(850)));
    assert!(f.note.unwrap().contains("reproducing"));
    let held = SeenHist::Held { kind: HistoryKind::NetworkAgreed, through: 1 };
    assert_eq!(v(held, Some(1000), None).progress_permille, Some(1000));
    // A full check keeps its own count.
    let f = shown(SeenHist::Checking { done: 1, total: 4 }, false, None, None, None, None);
    assert_eq!((f.history.as_str(), f.progress_permille), ("FULL_CHECK", Some(250)));
}

/// Round 3: the join's note hid the data source's count while it checked
/// the blocks after the agreed history; each stage shows its own.
#[test]
fn the_blocks_after_the_agreed_history_show_their_own_count() {
    let signers = Some(Note::Walk(Walk::Signers { day: 20_745 }));
    let f = shown(SeenHist::Checking { done: 10, total: 20 }, true, Some(800), None, None, signers.clone());
    assert!(f.note.as_deref().unwrap().starts_with("checking the blocks after the agreed history: 10 of 20"), "{f:?}");
    let f = shown(SeenHist::Imported { day: 20_745 }, true, Some(900), None, None, signers.clone());
    assert_eq!(f.note, signers.as_ref().map(Note::words));
    let f = shown(SeenHist::Awaiting, true, None, None, None, None);
    assert_eq!(f.note.as_deref(), Some("waiting for two peers to serve the history of a STRONG cycle"));
}

/// B82: "Rebuild and match" sat at 90% for about 30 minutes while a
/// joining node read every Ethereum block since the agreed history. While
/// they are read, the stage is the blocks', the note counts them from where
/// the pass began, and the progress moves from 850 to 900: B101, to 875 as
/// the headers are linked, then to 900 as the blocks are read.
#[test]
fn the_blocks_after_the_agreed_history_move_the_progress() {
    let imported = SeenHist::Imported { day: 20_745 };
    let b = |read| Some(st::BlocksView { read, total: 96_000, eta_secs: Some(720), headers: None });
    let h = |headers| Some(st::BlocksView { read: 0, total: 96_000, eta_secs: None, headers: Some(headers) });
    let at = |blocks| shown(imported.clone(), true, Some(900), None, blocks, None);
    let f = at(h(0));
    assert_eq!((f.history.as_str(), f.progress_permille), ("NETWORK_AGREED", Some(850)), "not 90% from the start");
    assert_eq!(f.note.as_deref(), Some("reading the block headers after the agreed history: 0 of 96000"));
    assert_eq!(at(h(48_000)).progress_permille, Some(862));
    let f = at(b(0));
    assert_eq!(f.progress_permille, Some(875), "the headers are linked");
    assert_eq!(f.note.as_deref(), Some("checking the blocks after the agreed history: 0 of 96000"));
    assert_eq!(at(b(48_000)).progress_permille, Some(887));
    assert_eq!(at(b(96_000)).progress_permille, Some(900));
    let checking = SeenHist::Checking { done: 12_000_000, total: 12_096_000 };
    let f = shown(checking, true, Some(800), None, b(41_200), None);
    assert_eq!(f.progress_permille, Some(885));
    assert!(f.note.unwrap().ends_with(": 41200 of 96000"), "the pass's own count, not the history's");
    // The note and the stage are the blocks' while they are read; the
    // join's "reproducing" once they are.
    let here = Some(Note::Here { day: 20_745, how: HOW });
    let f = shown(imported.clone(), true, Some(900), None, b(10), here.clone());
    assert_eq!(
        (f.stage.as_deref(), f.note.as_deref()),
        (Some(st::STAGE_BLOCKS), Some("checking the blocks after the agreed history: 10 of 96000"))
    );
    let f = shown(imported.clone(), true, Some(900), None, None, here.clone());
    assert_eq!((f.stage.as_deref(), f.note), (Some(st::STAGE_REBUILDING), here.as_ref().map(Note::words)));
    // Without a count: imported, its blocks not read yet (B101: 900 here
    // went back to 850 when their count came); a full check keeps its own.
    assert_eq!(at(None).progress_permille, Some(850));
    let f = shown(SeenHist::Checking { done: 1, total: 4 }, false, None, None, b(1), None);
    assert_eq!((f.history.as_str(), f.progress_permille), ("FULL_CHECK", Some(250)));
}

/// Owner, 2026-11-01: the page shows how close a joiner is to signing,
/// stage by stage, from the status rather than from the note's words.
#[test]
fn every_note_names_its_stage() {
    use node_api::types::HistoryKind;
    let stage = |n: Note| shown(SeenHist::Empty, true, None, None, None, Some(n)).stage.unwrap();
    assert_eq!(stage(Note::PeersWaiting { connected: 1, need: 2 }), st::STAGE_PEERS);
    assert_eq!(stage(Note::PeersWaiting { connected: 0, need: 1 }), st::STAGE_PEERS);
    let short = |need, answered, asked| Note::Why(Why::Short(HistoryShort { need, answered, asked, silent: 0 }));
    assert_eq!(stage(short(1, 0, 2)), st::STAGE_PEERS);
    assert_eq!(stage(short(2, 1, 2)), st::STAGE_PEERS);
    assert_eq!(stage(Note::Why(Why::FirstCertificate)), st::STAGE_FIRST_CERTIFICATE);
    assert_eq!(stage(Note::Why(Why::BeingSigned { day: 20_771 })), st::STAGE_BEING_SIGNED);
    assert_eq!(stage(Note::Asking { peers: 3 }), st::STAGE_ASKING);
    assert_eq!(stage(Note::Why(Why::NoAgreement { day: 20_770 })), st::STAGE_ASKING);
    assert_eq!(stage(Note::Walk(Walk::Agreed { day: 20_770, how: HOW })), st::STAGE_DOWNLOADING);
    assert_eq!(stage(Note::Walk(Walk::Checking { day: 20_770, bytes: 1_200_000 })), st::STAGE_CHECKING);
    assert_eq!(stage(Note::Walk(Walk::Signers { day: 20_770 })), st::STAGE_CHECKING);
    assert_eq!(stage(Note::Here { day: 20_770, how: HOW }), st::STAGE_REBUILDING);
    // The history's own state where it says, and nothing once it is held.
    let at = |s: SeenHist, network: bool, bundle| shown(s, network, None, bundle, None, None).stage;
    assert_eq!(at(SeenHist::Awaiting, true, Some((5, 20))).as_deref(), Some(st::STAGE_DOWNLOADING));
    assert_eq!(at(SeenHist::Imported { day: 1 }, true, None).as_deref(), Some(st::STAGE_REBUILDING));
    assert_eq!(at(SeenHist::Checking { done: 1, total: 2 }, true, None).as_deref(), Some(st::STAGE_BLOCKS));
    assert_eq!(at(SeenHist::Checking { done: 1, total: 2 }, false, None).as_deref(), Some(st::STAGE_FULL_CHECK));
    assert_eq!(at(SeenHist::Empty, false, None).as_deref(), Some(st::STAGE_FULL_CHECK));
    let held = SeenHist::Held { kind: HistoryKind::NetworkAgreed, through: 1 };
    assert_eq!(shown(held, true, None, None, None, Some(Note::Mismatch)).stage, None);
    for s in [st::STAGE_PEERS, st::STAGE_FIRST_CERTIFICATE, st::STAGE_BEING_SIGNED, st::STAGE_ASKING] {
        assert!(st::HISTORY_STAGES.contains(&s));
    }
}

/// Round 2: the join's notes are the history client's own words when they
/// say what it waits for (the page maps them), and the waiting note says
/// what to do if it lasts.
#[test]
fn the_join_notes_say_what_the_node_waits_for() {
    let two = Note::Why(Why::Short(HistoryShort { need: 2, answered: 1, asked: 2, silent: 0 }));
    assert_eq!(two.words(), "waiting for two peers to serve the history: 1 of the 2 asked answered");
    assert_eq!(
        Note::Why(Why::NoAgreement { day: 20_760 }).words(),
        "waiting for the network's history: cycle 20760: the peers asked do not agree on a STRONG certificate \
         and its history yet"
    );
    let w = Note::PeersWaiting { connected: 1, need: 2 }.words();
    assert!(w.starts_with("waiting for two peers to serve the history of a STRONG cycle (1 connected)"), "{w}");
    let one = Note::PeersWaiting { connected: 0, need: 1 }.words();
    assert!(one.starts_with("waiting for a peer to serve the history of a STRONG cycle (0 connected)"), "{one}");
    assert!(w.contains("Settings › Peers") && w.contains("validator peers add"), "{w}");
}

/// B84: 30 s, 1 min, 2 min after the first failures in a row, then the
/// normal ten minutes; the log says when, in words.
#[test]
fn a_failed_join_waits_along_the_ladder() {
    let waits: Vec<u64> = (1..=6).map(retry_secs).collect();
    assert_eq!(waits, vec![30, 60, 120, 600, 600, 600]);
    assert_eq!(retry_secs(0), 30);
    assert_eq!(retry_words(30), "in 30 seconds of protocol time");
    assert_eq!(retry_words(60), "in 1 minute of protocol time");
    assert_eq!(retry_words(600), "in 10 minutes of protocol time");
    assert_eq!(retry_words(0), "at once");
}

/// D2: after two refusals in a row, hourly; a peer that comes back or the
/// day's final trigger does not bring the next download (each is about
/// 132 MB), a newer checkpoint does.
#[test]
fn after_two_refusals_only_the_hour_or_a_newer_checkpoint_brings_an_attempt() {
    let mut s = Join { phase: Phase::Seeking { next_at: NOW + IMPORT_RETRY_SECS }, ..Join::new(&cfg()) };
    s.tries.refusals = IMPORT_REFUSALS_MAX;
    s.tries.fewest_peers = 1;
    s.tries.last_at = NOW - 100;
    s.tries.checkpoint_at_last = Some(DAY);
    assert_eq!(starts(&run(s.clone(), pass(2, 1, Hist::Awaiting), NOW).1), 0, "a peer came back");
    let t = crate::driver::final_trigger(DAY);
    let at_t = Join { phase: Phase::Seeking { next_at: t + IMPORT_RETRY_SECS }, ..s.clone() };
    assert_eq!(starts(&run(at_t, pass(1, 1, Hist::Awaiting), t).1), 0, "the final trigger");
    assert_eq!(starts(&run(s.clone(), pass_cp(1, 1, Hist::Awaiting, Some(DAY + 1)), NOW).1), 1, "a newer checkpoint");
    assert_eq!(starts(&run(s, pass(1, 1, Hist::Awaiting), NOW + IMPORT_RETRY_SECS).1), 1, "the hour");
}
