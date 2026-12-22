//! The cycle machine: every row of its table, the whole stage-by-event
//! matrix in three moments of a day, random runs checked against the
//! machine's promises, and the JSON the Lean vectors use.

use super::*;
use serde_json::json;

const N: u32 = 20_765;
const A: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
const B: &str = "0x2222222222222222222222222222222222222222222222222222222222222222";
const KEY: &str = "0xabababababababababababababababababababababababababababababababab";

fn cfg() -> Cfg {
    Cfg::default()
}

fn t() -> u64 {
    boundary(N)
}

fn win() -> Window {
    Window::normal(N)
}

/// A step that the table allows.
fn ok(c: Cycle, e: Event, now: u64) -> (Cycle, Vec<Effect>) {
    let (n, fx) = step(&cfg(), c, e.clone(), now);
    assert!(!fx.iter().any(|f| matches!(f, Effect::Illegal { .. })), "{e:?} at {now}: {fx:?}");
    (n, fx)
}

/// A step that the table does not allow: the state is unchanged.
fn illegal(c: &Cycle, e: Event, now: u64) {
    let (n, fx) = step(&cfg(), c.clone(), e.clone(), now);
    assert_eq!(&n, c, "{e:?} changed the state");
    assert_eq!(fx, vec![Effect::Illegal { from: c.stage.clone(), event: e }]);
}

fn computed(root: &str) -> Event {
    Event::Computed {
        root: root.into(),
        gate: Gate::Signable,
        weights_held: true,
        before_start: false,
        before_history: false,
    }
}

/// A cycle computed in its window, signable, at `t + 900`.
fn ready() -> Cycle {
    let c = Cycle::new(N);
    let (c, _) = ok(c, Event::Input { finalized_unix: t() + 780, next_timestamp: t() + 12 }, t() + 800);
    let (c, _) = ok(c, Event::ComputeStarted, t() + 800);
    let (c, _) = ok(c, computed(A), t() + 900);
    let (c, _) = ok(c, Event::Tick { trusted: true }, t() + 900);
    c
}

#[test]
fn a_day_from_closed_to_frozen() {
    let w = win();
    let c = Cycle::new(N);
    assert_eq!(view(&cfg(), &c, t()).state, CycleState::Closed);
    let (c, _) = ok(c, Event::Wait { reason: WaitReason::WaitingFinality, trusted: true }, t() + 100);
    assert_eq!(c.stage, Stage::Closed { wait: Some(Wait { reason: WaitReason::WaitingFinality, since: t() + 100 }) });
    // Hours before the late time a "not final" proves nothing.
    assert_eq!(c.unfinal_seen, None);
    let v = view(&cfg(), &c, t() + 100);
    assert_eq!((v.waiting, v.waiting_since), (Some(WaitReason::WaitingFinality), Some(t() + 100)));
    // The source changes its reason: the wait keeps its start.
    let (c, _) = ok(c, Event::Wait { reason: WaitReason::WaitingSource, trusted: true }, t() + 200);
    assert_eq!(c.stage, Stage::Closed { wait: Some(Wait { reason: WaitReason::WaitingSource, since: t() + 100 }) });
    let (c, _) = ok(c, Event::Input { finalized_unix: t() + 780, next_timestamp: t() + 12 }, t() + 800);
    assert_eq!(c.stage, Stage::Computing { weights_missing: false, missed: None });
    assert_eq!(c.window, Win::of(&w));
    let (c, _) = ok(c, Event::ComputeStarted, t() + 800);
    assert_eq!(c.compute, Compute { pending: true, attempts: 1 });
    let (c, _) = ok(c, computed(A), t() + 900);
    assert_eq!((c.root.as_deref(), c.compute), (Some(A), Compute::default()));
    assert!(c.may_sign(t() + 900));
    let (c, _) = ok(c, Event::Signed, t() + 1000);
    assert_eq!(c.stage, Stage::Signed);
    // A second key signs later in the window: not an illegal step.
    let (c, _) = ok(c, Event::Signed, t() + 2000);
    let (c, _) = ok(c, Event::Tick { trusted: true }, w.closes + 1);
    assert_eq!(c.phase, Phase::Tolerance);
    assert!(c.close_due() && !c.may_sign(w.closes));
    let (c, _) = ok(c, Event::Close { weights_held: true }, w.closes + 1);
    assert!(c.closed_done && !c.close_due());
    assert_eq!(c.stage, Stage::Signed);
    let (c, _) = ok(c, Event::Tick { trusted: true }, w.closes + 301);
    assert_eq!(c.phase, Phase::Closed);
    assert!(!c.final_due());
    let (c, _) = ok(c, Event::Tick { trusted: true }, w.final_at());
    assert!(c.final_due());
    let (c, _) = ok(c, Event::Final { holds_cert: true }, w.final_at());
    assert_eq!(c.stage, Stage::Certified { reason: None });
    assert!(!c.final_due() && !c.freeze_due());
    let (c, _) = ok(c, Event::Tick { trusted: true }, w.frozen_at());
    let (c, _) = ok(c, Event::Freeze, w.frozen_at());
    assert_eq!(c.stage, Stage::Frozen { reason: None });
    let v = view(&cfg(), &c, w.frozen_at());
    assert_eq!((v.state, v.waiting, v.not_signed), (CycleState::Frozen, None, None));
}

#[test]
fn no_result_and_refused_roots_end_not_signed_with_their_reason() {
    let c = Cycle::new(N);
    let (c, _) = ok(c, Event::NoResult { reason: NotSignedReason::InputInvalid }, t() + 800);
    assert_eq!(c.stage, Stage::NotSigned { reason: Some(Reason::P53(NotSignedReason::InputInvalid)) });
    assert_eq!(view(&cfg(), &c, t()).not_signed.as_deref(), Some("INPUT_INVALID"));

    let c = ready();
    let mut c2 = c.clone();
    c2.stage = Stage::Computing { weights_missing: false, missed: None };
    let e = Event::Computed {
        root: A.into(),
        gate: Gate::Refused(NotSignedReason::DualRunMismatch),
        weights_held: true,
        before_start: false,
        before_history: false,
    };
    let (n, _) = ok(c2.clone(), e, t() + 900);
    assert_eq!(n.stage, Stage::NotSigned { reason: Some(Reason::P53(NotSignedReason::DualRunMismatch)) });
    assert!(!n.may_sign(t() + 900));
    for (before_history, code) in [(false, "UNCHECKED"), (true, "BEFORE_HISTORY")] {
        let e = Event::Computed {
            root: A.into(),
            gate: Gate::Unchecked,
            weights_held: true,
            before_start: false,
            before_history,
        };
        let (n, _) = ok(c2.clone(), e, t() + 900);
        assert_eq!(view(&cfg(), &n, t()).not_signed.as_deref(), Some(code));
    }
}

#[test]
fn a_day_computed_after_its_close_says_why_it_could_not_sign() {
    let c = Cycle::new(N);
    let (c, _) = ok(c, Event::Input { finalized_unix: t() + 780, next_timestamp: t() + 12 }, t() + 800);
    let late = win().closes + 600;
    let (c, _) = ok(c, Event::Tick { trusted: true }, late);
    assert_eq!(c.phase, Phase::Closed);
    for (start, history, code) in
        [(false, false, "WINDOW_CLOSED"), (true, true, "BEFORE_START"), (false, true, "BEFORE_HISTORY")]
    {
        let e = Event::Computed {
            root: A.into(),
            gate: Gate::Signable,
            weights_held: true,
            before_start: start,
            before_history: history,
        };
        let (n, _) = ok(c.clone(), e, late);
        let v = view(&cfg(), &n, late);
        assert_eq!((v.state, v.not_signed.as_deref(), v.missed), (CycleState::NotSigned, Some(code), true));
    }
}

#[test]
fn a_cycle_waiting_for_weights_says_so_while_computing_and_not_after_the_close() {
    // Bug 23: the record ended NOT_SIGNED with `waiting` still set.
    let mut c = ready();
    c.stage = Stage::Computing { weights_missing: false, missed: None };
    let e = Event::Computed {
        root: A.into(),
        gate: Gate::Signable,
        weights_held: false,
        before_start: false,
        before_history: false,
    };
    let (c, _) = ok(c, e, t() + 900);
    assert_eq!(view(&cfg(), &c, t() + 900).waiting, Some(WaitReason::WaitingWeights));
    let (c, _) = ok(c, Event::Tick { trusted: true }, win().closes + 1);
    let (c, _) = ok(c, Event::Close { weights_held: false }, win().closes + 1);
    let v = view(&cfg(), &c, win().closes + 1);
    assert_eq!((v.state, v.waiting, v.not_signed.as_deref()), (CycleState::NotSigned, None, Some("WAITING_WEIGHTS")));
}

#[test]
fn a_key_signs_once_the_weights_arrive() {
    let mut c = ready();
    c.stage = Stage::Computing { weights_missing: true, missed: None };
    let (c, _) = ok(c, Event::Signed, t() + 1000);
    assert_eq!(c.stage, Stage::Signed);
}

#[test]
fn not_signed_then_signed_while_the_window_is_open_but_never_after_a_reason() {
    let c = ready();
    let (c, _) = ok(c, Event::NoneSigned, t() + 1000);
    assert_eq!(c.stage, Stage::NotSigned { reason: None });
    let (c, _) = ok(c, Event::NoneSigned, t() + 1100);
    let (c, _) = ok(c, Event::Signed, t() + 1200);
    assert_eq!(c.stage, Stage::Signed);
    let mut d = ready();
    d.stage = Stage::NotSigned { reason: Some(Reason::P53(NotSignedReason::DualRunMismatch)) };
    illegal(&d, Event::Signed, t() + 1200);
    illegal(&d, Event::NoneSigned, t() + 1200);
}

#[test]
fn a_node_without_keys_and_a_joiner_close_their_days_without_signing() {
    let c = ready();
    let (n, _) = ok(c.clone(), Event::NoKeys, t() + 900);
    let v = view(&cfg(), &n, t() + 900);
    assert_eq!((v.state, v.not_signed), (CycleState::NotSigned, None));
    illegal(&n, Event::NoKeys, t() + 900);
    for (start, code) in [(false, "BEFORE_HISTORY"), (true, "BEFORE_START")] {
        let (n, _) = ok(Cycle::new(N), Event::BeforeHistory { before_start: start }, t());
        assert_eq!(view(&cfg(), &n, t()).not_signed.as_deref(), Some(code));
        let (n, _) = ok(c.clone(), Event::BeforeHistory { before_start: start }, t());
        assert_eq!(view(&cfg(), &n, t()).not_signed.as_deref(), Some(code));
    }
    let mut s = c;
    s.stage = Stage::Signed;
    illegal(&s, Event::BeforeHistory { before_start: false }, t());
}

#[test]
fn certified_only_with_a_certificate_and_never_from_computing() {
    let w = win();
    // Bug 21: a Computing day at the final time is not finalized.
    let c = ready();
    let (c, _) = ok(c, Event::Tick { trusted: true }, w.final_at());
    assert!(c.close_due() && !c.final_due(), "a Computing day closes, it is never finalized");
    assert!(c.window_over);
    illegal(&c, Event::Final { holds_cert: true }, w.final_at());
    // Bug 22: a NOT_SIGNED day without a certificate stays NOT_SIGNED and
    // freezes from there.
    let mut n = c.clone();
    n.stage = Stage::NotSigned { reason: Some(Reason::WindowClosed) };
    let (n2, _) = ok(n.clone(), Event::Final { holds_cert: false }, w.final_at());
    assert_eq!(n2.stage, n.stage);
    // A missed day whose final certificate comes from peers later.
    let (n3, _) = ok(n2, Event::Final { holds_cert: true }, w.final_at() + 7200);
    assert_eq!(n3.stage, Stage::Certified { reason: Some(Reason::WindowClosed) });
    assert_eq!(view(&cfg(), &n3, w.final_at()).not_signed.as_deref(), Some("WINDOW_CLOSED"));
    let (n4, _) = ok(n.clone(), Event::Tick { trusted: true }, w.frozen_at());
    let (n4, _) = ok(n4, Event::Freeze, w.frozen_at());
    assert_eq!(n4.stage, Stage::Frozen { reason: Some(Reason::WindowClosed) });
    let mut s = c;
    s.stage = Stage::Signed;
    illegal(&s, Event::Freeze, w.frozen_at());
}

#[test]
fn a_second_root_halts_the_day_once_and_for_good() {
    let c = ready();
    let (c, _) = ok(c, Event::Signed, t() + 1000);
    let (c, _) = ok(c, Event::ComputeStarted, t() + 2000);
    let (c, fx) = ok(c, computed(B), t() + 2100);
    assert_eq!(fx, vec![Effect::Nondeterminism { first: A.into(), second: B.into() }]);
    assert!(c.halted && c.root.as_deref() == Some(A));
    assert!(!c.may_sign(t() + 2200));
    illegal(&c, Event::Signed, t() + 2200);
    illegal(&c, Event::NoneSigned, t() + 2200);
    // Said once; and a restart keeps it.
    let (c2, fx) = ok(c.clone(), computed(B), t() + 2300);
    assert!(fx.is_empty());
    let c3 = restore(persist(&c2));
    assert!(c3.halted && c3.root.as_deref() == Some(A));
}

#[test]
fn a_second_root_before_any_key_signed_ends_the_day_with_its_reason() {
    let c = ready();
    let (c, _) = ok(c, Event::ComputeStarted, t() + 1000);
    let (c, fx) = ok(c, computed(B), t() + 1100);
    assert_eq!(fx.len(), 1);
    assert_eq!(c.stage, Stage::NotSigned { reason: Some(Reason::P53(NotSignedReason::DualRunMismatch)) });
    let (c, _) = ok(ready(), Event::NoneSigned, t() + 1000);
    let (c2, _) = ok(c, Event::ComputeStarted, t() + 1000);
    let (c2, _) = ok(c2, computed(B), t() + 1100);
    assert_eq!(view(&cfg(), &c2, t()).not_signed.as_deref(), Some("DUAL_RUN_MISMATCH"));
}

#[test]
fn a_late_computation_on_an_untrusted_clock_is_recorded_missed_at_the_close() {
    let w = win();
    let c = Cycle::new(N);
    let e = Event::Input { finalized_unix: t() + 780, next_timestamp: t() + 12 };
    let (c, _) = ok(c, e, t() + 800);
    let (c, _) = ok(c, Event::ComputeStarted, t() + 800);
    // The clock reads past the close and is not trusted: no time moves.
    let (c, _) = ok(c, Event::Tick { trusted: false }, w.closes + 100);
    let (c, _) = ok(c, computed(A), w.closes + 100);
    assert_eq!(c.stage, Stage::Computing { weights_missing: false, missed: Some(Reason::WindowClosed) });
    let (c, _) = ok(c, Event::Tick { trusted: true }, w.closes + 200);
    let (c, _) = ok(c, Event::Close { weights_held: true }, w.closes + 200);
    let v = view(&cfg(), &c, w.closes + 200);
    assert_eq!((v.not_signed.as_deref(), v.missed), (Some("WINDOW_CLOSED"), true));
}

#[test]
fn a_key_the_signer_did_not_know_is_tried_again_after_a_restart() {
    let c = ready();
    let (c, _) = ok(c, Event::Refused { key: KEY.into(), double_vote: false }, t() + 1000);
    assert!(c.is_refused(KEY));
    assert!(!restore(persist(&c)).is_refused(KEY));
    let (c, _) = ok(c, Event::Refused { key: KEY.into(), double_vote: true }, t() + 1000);
    assert!(restore(persist(&c)).is_refused(KEY));
}

#[test]
fn the_first_not_final_near_the_late_time_is_kept() {
    let late_by = t() + keys::provisional::LATE_IF_NOT_FINAL_BY_SECS;
    let wait = Event::Wait { reason: WaitReason::WaitingFinality, trusted: true };
    let (c, _) = ok(Cycle::new(N), wait.clone(), late_by - 301);
    assert_eq!(c.unfinal_seen, None);
    let (c, _) = ok(c, wait.clone(), late_by - 300);
    assert_eq!(c.unfinal_seen, Some(late_by - 300));
    let (c, _) = ok(c, wait, late_by + 600);
    assert_eq!(c.unfinal_seen, Some(late_by - 300), "kept: the record is not written on every ask");
}

#[test]
fn a_not_final_on_an_untrusted_clock_does_not_count_for_late() {
    let (c, _) = ok(Cycle::new(N), Event::Wait { reason: WaitReason::WaitingFinality, trusted: false }, t() + 64_800);
    assert_eq!(c.unfinal_seen, None);
    assert_eq!(view(&cfg(), &c, t()).waiting, Some(WaitReason::WaitingFinality));
}

#[test]
fn only_the_end_of_this_nodes_window_waits_for_the_clock() {
    let w = win();
    // A day certified and closed: an untrusted clock holds nothing, and the
    // day freezes by it (the network's certificates never wait for a clock).
    let mut c = ready();
    c.stage = Stage::Certified { reason: None };
    c.window_over = true;
    c.closed_done = true;
    let (n, _) = ok(c.clone(), Event::Tick { trusted: false }, w.final_at() + 10);
    assert_eq!(n.held_since, None);
    let (n, _) = ok(c, Event::Tick { trusted: false }, w.frozen_at());
    assert_eq!((n.held_since, n.phase), (None, Phase::Frozen));
    assert!(n.freeze_due());
    // A frozen day never waits.
    let mut f = ready();
    f.stage = Stage::Frozen { reason: None };
    let (n, _) = ok(f, Event::Tick { trusted: false }, w.frozen_at() + 10);
    assert_eq!(n.held_since, None);
}

#[test]
fn time_moves_only_forward_and_the_window_ends_only_on_a_trusted_clock() {
    let w = win();
    let c = ready();
    // A clock that jumped ahead without a reference: the day's time follows
    // it (finals are the network's), but this node's window does not end,
    // its close waits, and the record says it waits for the clock.
    let (c, _) = ok(c, Event::Tick { trusted: false }, w.final_at() + 10);
    assert_eq!((c.phase, c.window_over), (Phase::Final, false));
    assert_eq!(c.held_since, Some(w.final_at() + 10));
    let v = view(&cfg(), &c, w.final_at() + 10);
    assert_eq!((v.waiting, v.waiting_since), (Some(WaitReason::Clock), Some(w.final_at() + 10)));
    illegal(&c, Event::Close { weights_held: true }, w.final_at() + 10);
    let (c, _) = ok(c, Event::Tick { trusted: false }, w.final_at() + 70);
    assert_eq!(c.held_since, Some(w.final_at() + 10));
    // The clock comes back to the real time: the window is still open, and
    // the day's time stays where it came (it never goes back).
    let (c, _) = ok(c, Event::Tick { trusted: true }, t() + 1000);
    assert_eq!((c.phase, c.window_over, c.held_since), (Phase::Final, false, None));
    assert!(c.may_sign(t() + 1000));
    // After the close, a clock stepped back opens nothing again.
    let (c, _) = ok(c, Event::Tick { trusted: true }, w.closes + 10);
    let (c, _) = ok(c, Event::Close { weights_held: true }, w.closes + 10);
    let (c, _) = ok(c, Event::Tick { trusted: true }, w.closes - 600);
    assert!(c.window_over && c.phase >= Phase::Tolerance);
    assert!(!c.may_sign(w.closes - 600));
    illegal(&c, Event::Signed, w.closes - 600);
    // A clock behind the real time holds nothing.
    let (c, _) = ok(c, Event::Tick { trusted: false }, w.closes - 600);
    assert_eq!(c.held_since, None);
}

#[test]
fn an_input_on_an_untrusted_clock_is_computed() {
    // The day's votes are judged by its window, for the network: a clock
    // this node can't check holds none of it.
    let c = Cycle::new(N);
    let (c, _) = ok(c, Event::Tick { trusted: false }, t() + 800);
    let (c, _) = ok(c, Event::Input { finalized_unix: t() + 780, next_timestamp: t() + 12 }, t() + 800);
    assert_eq!(c.stage, Stage::Computing { weights_missing: false, missed: None });
}

#[test]
fn a_closed_cycle_has_no_time_until_its_window_is_chosen() {
    let c = Cycle::new(N);
    let (c, _) = ok(c, Event::Tick { trusted: true }, win().final_at());
    assert_eq!(c.phase, Phase::Open);
    let (c, _) = ok(c, Event::Tick { trusted: false }, win().final_at());
    assert_eq!(c.held_since, None);
}

#[test]
fn a_late_cycle_takes_a_later_window() {
    let late_by = t() + keys::provisional::LATE_IF_NOT_FINAL_BY_SECS;
    let f = late_by + 7200;
    // The node saw the source wait at the late time.
    let c = Cycle::new(N);
    let (c, _) = ok(c, Event::Wait { reason: WaitReason::WaitingFinality, trusted: true }, late_by - 300);
    let (c, _) = ok(c, Event::Input { finalized_unix: f, next_timestamp: t() + 12 }, f);
    assert_eq!(c.window, Win::of(&Window::for_cycle(N, f)));
    assert!(view(&cfg(), &c, f).window.late);
    // One more second before it, and the node judged nothing: normal.
    let c = Cycle::new(N);
    let (c, _) = ok(c, Event::Wait { reason: WaitReason::WaitingFinality, trusted: true }, late_by - 301);
    let (c, _) = ok(c, Event::Input { finalized_unix: f, next_timestamp: t() + 12 }, f);
    assert_eq!(c.window, Win::of(&win()));
    // The chain itself shows it.
    let (c, _) = ok(Cycle::new(N), Event::Input { finalized_unix: f, next_timestamp: late_by + 1 }, f);
    assert!(c.window.window_day > N);
    // Final by the late time: normal, whatever the node saw.
    let (c, _) = ok(Cycle::new(N), Event::Input { finalized_unix: late_by, next_timestamp: late_by + 1 }, f);
    assert_eq!(c.window, Win::of(&win()));
}

#[test]
fn the_late_judgement_and_every_settled_fact_survive_a_restart() {
    let c = Cycle::new(N);
    let (c, _) = ok(c, Event::Wait { reason: WaitReason::WaitingFinality, trusted: true }, t() + 64_600);
    let (c, _) = ok(c, Event::AskSent { peer: "p".into() }, t() + 64_600);
    let r = restore(persist(&c));
    assert_eq!(r.unfinal_seen, Some(t() + 64_600));
    assert_eq!(r.stage, c.stage);
    assert_eq!(r.ask, Ask::Owed);
    // A key the comparison didn't wait for is refused for the day, across
    // a restart, and the state's JSON only names the set once it holds one.
    let c = ready();
    assert!(serde_json::to_value(&c).unwrap().get("unwaited").is_none());
    let (c, _) = ok(c, Event::Unwaited { keys: BTreeSet::from([KEY.to_string()]) }, t() + 900);
    assert!(c.is_refused(KEY) && restore(persist(&c)).is_refused(KEY));
    assert_eq!(serde_json::to_value(&c).unwrap()["unwaited"], json!([KEY]));
    assert_eq!(
        serde_json::to_value(Event::Unwaited { keys: BTreeSet::from([KEY.to_string()]) }).unwrap(),
        json!({"Unwaited": {"keys": [KEY]}})
    );
    // Once the comparison went out, no key signs the day, one the node
    // didn't hold then included, across a restart; the JSON says so only
    // then.
    let c = ready();
    assert!(serde_json::to_value(&c).unwrap().get("compare_sent").is_none());
    let (c, _) = ok(c, Event::CompareSent, t() + 900);
    assert!(c.is_refused("0xany") && restore(persist(&c)).is_refused("0xany"));
    assert_eq!(serde_json::to_value(&c).unwrap()["compare_sent"], json!(true));
    assert_eq!(serde_json::to_value(Event::CompareSent).unwrap(), json!("CompareSent"));
    let c = ready();
    let (c, _) = ok(c, Event::Refused { key: KEY.into(), double_vote: true }, t() + 1000);
    let (c, _) = ok(c, Event::ComputeStarted, t() + 1000);
    let r = restore(persist(&c));
    assert_eq!(r.compute, Compute { pending: false, attempts: 1 });
    assert!(r.refused.contains(KEY));
    let mut expect = c.clone();
    expect.compute.pending = false;
    expect.ask = Ask::Owed;
    expect.unknown_keys.clear();
    assert_eq!(r, expect);
}

#[test]
fn a_computation_that_never_comes_back_is_said_from_the_third_start_on() {
    let mut c = ready();
    for i in 1..=4u8 {
        let (n, fx) = ok(c, Event::ComputeStarted, t() + u64::from(i));
        let stuck: Vec<_> = fx.into_iter().filter(|f| matches!(f, Effect::ComputeStuck { .. })).collect();
        assert_eq!(stuck.len(), usize::from(i >= 3), "attempt {i}");
        // The process dies with it: a restart clears the job, not the count.
        c = restore(persist(&n));
        assert_eq!(c.compute.attempts, i);
    }
    let (c, _) = ok(c, Event::ComputeStarted, t() + 10);
    illegal(&c, Event::ComputeStarted, t() + 10);
    let (c, _) = ok(c, Event::ComputeLost, t() + 11);
    illegal(&c, Event::ComputeLost, t() + 12);
    let (c, _) = ok(c, Event::ComputeStarted, t() + 13);
    let (c, _) = ok(c, computed(A), t() + 14);
    assert_eq!(c.compute, Compute::default());
}

#[test]
fn the_votes_asked_before_signing() {
    let c = ready();
    assert!(!c.ask_heard());
    let (c, _) = ok(c, Event::AskSent { peer: "p".into() }, t());
    let (c, _) = ok(c, Event::AskSent { peer: "q".into() }, t());
    let (c, _) = ok(c, Event::AskFailed { peer: "q".into() }, t() + 5);
    assert_eq!(
        c.ask,
        Ask::Asking {
            pending: BTreeSet::from(["p".to_string()]),
            failed: BTreeMap::from([("q".to_string(), t() + 5)])
        }
    );
    // A page with more to come is not an answer yet.
    let (c, _) = ok(c, Event::AskAnswered { peer: "p".into(), full: false }, t() + 6);
    assert!(!c.ask_heard());
    let (c, _) = ok(c, Event::AskAnswered { peer: "p".into(), full: true }, t() + 7);
    assert!(c.ask_heard());
    illegal(&c, Event::AskSent { peer: "r".into() }, t() + 8);
    let (c, _) = ok(c, Event::AskFailed { peer: "r".into() }, t() + 9);
    assert!(c.ask_heard());
    assert_eq!(restore(persist(&c)).ask, Ask::Owed);
}

#[test]
fn a_record_from_before_the_machine_reads_as_its_state() {
    let w = core_window();
    let base = Legacy {
        day: N,
        state: CycleState::Closed,
        waiting: Some(WaitReason::WaitingSource),
        not_signed: None,
        window: &w,
        cycle_root: None,
        updated_unix: t() + 50,
    };
    let (c, unknown) = from_legacy(&base);
    assert!(!unknown);
    assert_eq!(c.stage, Stage::Closed { wait: Some(Wait { reason: WaitReason::WaitingSource, since: t() + 50 }) });
    assert_eq!(c.window, Win::of(&win()));
    let (c, _) = from_legacy(&Legacy { state: CycleState::Open, waiting: None, ..base.clone() });
    assert_eq!(c.stage, Stage::Closed { wait: None });
    let (c, _) = from_legacy(&Legacy {
        state: CycleState::Computing,
        waiting: Some(WaitReason::WaitingWeights),
        cycle_root: Some(A),
        ..base.clone()
    });
    assert_eq!((c.stage, c.root.as_deref()), (Stage::Computing { weights_missing: true, missed: None }, Some(A)));
    let (c, _) = from_legacy(&Legacy { state: CycleState::NotSigned, not_signed: Some("BEHIND"), ..base.clone() });
    assert_eq!(c.stage, Stage::NotSigned { reason: Some(Reason::Behind) });
    assert!(!c.closed_done, "the close steps run once more, as after any restart");
    let (c, unknown) =
        from_legacy(&Legacy { state: CycleState::Certified, not_signed: Some("NO_SUCH_CODE"), ..base.clone() });
    assert!(unknown && c.closed_done);
    assert_eq!(c.stage, Stage::Certified { reason: Some(Reason::Behind) });
    // A certified day is past its final time, a frozen one frozen: no tick
    // is needed to know it.
    assert_eq!(c.phase, Phase::Final);
    // A code this build doesn't know fails closed: the day can't be signed.
    let (c, unknown) = from_legacy(&Legacy {
        state: CycleState::NotSigned,
        not_signed: Some("NO_SUCH_CODE"),
        cycle_root: Some(A),
        ..base.clone()
    });
    assert!(unknown);
    assert_eq!(c.stage, Stage::NotSigned { reason: Some(Reason::Behind) });
    assert!(!c.may_sign(t() + 60));
    assert_eq!(Reason::Behind.wire(), None, "and claims nothing on the wire");
    let (c, _) = from_legacy(&Legacy { state: CycleState::Frozen, not_signed: Some("WINDOW_CLOSED"), ..base });
    assert_eq!(c.stage, Stage::Frozen { reason: Some(Reason::WindowClosed) });
    assert_eq!(c.phase, Phase::Frozen);
    // A late window keeps its day.
    let lw = Window::late(N, N + 1).unwrap();
    let lv = WindowView {
        opens: lw.opens,
        closes: lw.closes,
        final_at: lw.final_at(),
        frozen_at: lw.frozen_at(),
        late: true,
    };
    let (c, _) = from_legacy(&Legacy {
        day: N,
        state: CycleState::Signed,
        waiting: None,
        not_signed: None,
        window: &lv,
        cycle_root: None,
        updated_unix: 0,
    });
    assert_eq!(c.window.window_day, N + 1);
    assert_eq!(view(&cfg(), &c, 0).window, lv);
}

fn core_window() -> WindowView {
    let w = win();
    WindowView { opens: w.opens, closes: w.closes, final_at: w.final_at(), frozen_at: w.frozen_at(), late: false }
}

// ------------------------------------------------------------ the matrix

/// The nine stage shapes of the matrix.
fn shapes() -> [Stage; 9] {
    [
        Stage::Closed { wait: None },
        Stage::Closed { wait: Some(Wait { reason: WaitReason::WaitingFinality, since: t() }) },
        Stage::Computing { weights_missing: false, missed: None },
        Stage::Computing { weights_missing: true, missed: None },
        Stage::Signed,
        Stage::NotSigned { reason: None },
        Stage::NotSigned { reason: Some(Reason::P53(NotSignedReason::DualRunMismatch)) },
        Stage::Certified { reason: None },
        Stage::Frozen { reason: None },
    ]
}

/// Every event, in the matrix's row order.
fn events() -> Vec<Event> {
    vec![
        Event::Wait { reason: WaitReason::WaitingSource, trusted: true },
        Event::Input { finalized_unix: t() + 780, next_timestamp: t() + 12 },
        Event::ComputeStarted,
        Event::ComputeLost,
        Event::NoResult { reason: NotSignedReason::InputInvalid },
        computed(A),
        Event::BeforeHistory { before_start: false },
        Event::NoKeys,
        Event::Signed,
        Event::NoneSigned,
        Event::Refused { key: KEY.into(), double_vote: true },
        Event::AskSent { peer: "p".into() },
        Event::AskAnswered { peer: "p".into(), full: true },
        Event::AskFailed { peer: "p".into() },
        Event::Tick { trusted: true },
        Event::Tick { trusted: false },
        Event::Close { weights_held: true },
        Event::Final { holds_cert: true },
        Event::Final { holds_cert: false },
        Event::Freeze,
    ]
}

/// A cycle of `shape` at the moment `phase`, with what a node would hold
/// then. A CLOSED cycle has no root and no time.
fn at(shape: &Stage, phase: Phase) -> Cycle {
    let closed = matches!(shape, Stage::Closed { .. });
    Cycle {
        stage: shape.clone(),
        phase: if closed { Phase::Open } else { phase },
        window_over: !closed && phase >= Phase::Tolerance,
        closed_done: !closed && phase >= Phase::Final,
        root: (!closed).then(|| A.to_string()),
        ..Cycle::new(N)
    }
}

/// Checks one moment's matrix: per event a row of nine marks, one per
/// shape: `I` illegal, `=` allowed and nothing changes, `C` allowed and
/// something changes.
fn check(phase: Phase, now: u64, rows: &[&str]) {
    let evs = events();
    assert_eq!(rows.len(), evs.len());
    for (e, row) in evs.iter().zip(rows) {
        for (shape, mark) in shapes().iter().zip(row.chars()) {
            let c = at(shape, phase);
            let (n, fx) = step(&cfg(), c.clone(), e.clone(), now);
            let got = if fx.iter().any(|f| matches!(f, Effect::Illegal { .. })) {
                assert_eq!(n, c);
                'I'
            } else if n == c {
                '='
            } else {
                'C'
            };
            assert_eq!(got, mark, "{phase:?}: {e:?} at {shape:?}");
        }
    }
}

#[test]
fn every_stage_and_event_in_the_window() {
    check(
        Phase::Open,
        t() + 1000,
        &[
            "CC=======", // Wait
            "CC=======", // Input
            "IICCCCCCC", // ComputeStarted
            "IIIIIIIII", // ComputeLost
            "CCCC=====", // NoResult
            "II=C=====", // Computed, the same root
            "CCCCIIIII", // BeforeHistory
            "IICCIIIII", // NoKeys
            "IICC=CIII", // Signed
            "IICC==III", // NoneSigned
            "CCCCCCCCI", // Refused
            "CCCCCCCCC", // AskSent
            "CCCCCCCCC", // AskAnswered
            "CCCCCCCCC", // AskFailed
            "=========", // Tick, trusted
            "=========", // Tick, not trusted
            "IIIIIIIII", // Close
            "IIIIIIIII", // Final, a certificate held
            "IIIIIIIII", // Final, none
            "IIIIIIIII", // Freeze
        ],
    );
}

#[test]
fn every_stage_and_event_after_the_final_time() {
    check(
        Phase::Final,
        win().final_at() + 10,
        &[
            "CC=======",
            "CC=======",
            "IICCCCCCC",
            "IIIIIIIII",
            "CCCC=====",
            "IICC=====",
            "CCCCIIIII",
            "IICCIIIII",
            "IIIIIIIII",
            "IIIIIIIII",
            "CCCCCCCCI",
            "CCCCCCCCC",
            "CCCCCCCCC",
            "CCCCCCCCC",
            "=========",
            "=========",
            "IIIIIIIII",
            "IIIICCCII",
            "IIIIC==II",
            "IIIIIIIII",
        ],
    );
}

#[test]
fn every_stage_and_event_once_frozen() {
    check(
        Phase::Frozen,
        win().frozen_at() + 10,
        &[
            "CC=======",
            "CC=======",
            "IICCCCCCC",
            "IIIIIIIII",
            "CCCC=====",
            "IICC=====",
            "CCCCIIIII",
            "IICCIIIII",
            "IIIIIIIII",
            "IIIIIIIII",
            "CCCCCCCCI",
            "CCCCCCCCC",
            "CCCCCCCCC",
            "CCCCCCCCC",
            "=========",
            "=========",
            "IIIIIIIII",
            "IIIICCCII",
            "IIIIC==II",
            "IIIIICCCI",
        ],
    );
}

#[test]
fn the_close_from_every_stage() {
    let now = win().closes + 10;
    for (shape, mark) in shapes().iter().zip("IICCCCCCI".chars()) {
        let c = at(shape, Phase::Tolerance);
        let (n, fx) = step(&cfg(), c.clone(), Event::Close { weights_held: true }, now);
        let illegal = fx.iter().any(|f| matches!(f, Effect::Illegal { .. }));
        assert_eq!(illegal, mark == 'I', "{shape:?}");
        if !illegal {
            assert!(n.closed_done);
        }
    }
}

// ------------------------------------------------------- random runs

/// splitmix64: a seeded generator, so a failing run repeats.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn flip(&mut self) -> bool {
        self.next() & 1 == 1
    }
}

fn any_event(r: &mut Rng) -> Event {
    let reasons = [WaitReason::WaitingFinality, WaitReason::WaitingSource, WaitReason::WaitingHistory];
    let roots = [A, B];
    let peers = ["p", "q"];
    let gate = match r.below(3) {
        0 => Gate::Signable,
        1 => Gate::Refused(NotSignedReason::DualRunMismatch),
        _ => Gate::Unchecked,
    };
    match r.below(22) {
        0 => Event::Wait { reason: reasons[r.below(3) as usize], trusted: r.below(4) != 0 },
        1 => Event::Input {
            // Up to nine days late: some late windows freeze before their
            // final time.
            finalized_unix: t() + if r.below(4) == 0 { r.below(9 * 86_400) } else { r.below(80_000) },
            next_timestamp: t() + r.below(80_000),
        },
        2 => Event::ComputeStarted,
        3 => Event::ComputeLost,
        4 => Event::NoResult { reason: NotSignedReason::InputInvalid },
        5 => Event::Computed {
            root: roots[r.below(2) as usize].into(),
            gate,
            weights_held: r.flip(),
            before_start: r.flip(),
            before_history: r.flip(),
        },
        6 => Event::BeforeHistory { before_start: r.flip() },
        7 => Event::NoKeys,
        8 | 9 => Event::Signed,
        10 => Event::NoneSigned,
        11 => Event::Refused { key: KEY.into(), double_vote: r.flip() },
        12 => Event::AskSent { peer: peers[r.below(2) as usize].into() },
        13 => Event::AskAnswered { peer: peers[r.below(2) as usize].into(), full: r.flip() },
        14 => Event::AskFailed { peer: peers[r.below(2) as usize].into() },
        15 | 16 => Event::Tick { trusted: r.below(4) != 0 },
        17 => Event::Close { weights_held: r.flip() },
        18 => Event::Final { holds_cert: r.flip() },
        19 => Event::Unwaited { keys: BTreeSet::from([KEY.to_string()]) },
        20 => Event::CompareSent,
        _ => Event::Freeze,
    }
}

/// Rank of a stage on the way through a day.
fn rank(s: &Stage) -> u8 {
    match s {
        Stage::Closed { .. } => 0,
        Stage::Computing { .. } => 1,
        Stage::Signed | Stage::NotSigned { .. } => 2,
        Stage::Certified { .. } => 3,
        Stage::Frozen { .. } => 4,
    }
}

#[test]
fn random_runs_keep_every_promise() {
    let cfg = cfg();
    let mut r = Rng(0x6529);
    let legacy_view = core_window();
    let states = [
        CycleState::Closed,
        CycleState::Computing,
        CycleState::Signed,
        CycleState::NotSigned,
        CycleState::Certified,
        CycleState::Frozen,
    ];
    for run in 0..20_000 {
        // Every fifth run starts from a record written before the machine.
        let mut s = if run % 5 == 0 {
            let codes = [None, Some("WINDOW_CLOSED"), Some("BEHIND"), Some("DUAL_RUN_MISMATCH")];
            from_legacy(&Legacy {
                day: N,
                state: states[r.below(6) as usize],
                waiting: if r.flip() { Some(WaitReason::WaitingWeights) } else { None },
                not_signed: codes[r.below(4) as usize],
                window: &legacy_view,
                cycle_root: if r.flip() { Some(A) } else { None },
                updated_unix: t(),
            })
            .0
        } else {
            Cycle::new(N)
        };
        let mut nondet_said = 0;
        let mut now = t() + r.below(3600);
        for _ in 0..40 {
            // Mostly forward, sometimes a jump either way.
            now = match r.below(10) {
                0 => now.saturating_sub(r.below(90_000)),
                1 => now + r.below(9 * 86_400),
                _ => now + r.below(3 * 3600),
            };
            let e = any_event(&mut r);
            let before = s.clone();
            let (n, fx) = step(&cfg, s, e.clone(), now);
            let illegal = fx.iter().any(|f| matches!(f, Effect::Illegal { .. }));
            let ctx = format!("run {run}, {e:?} at {now} from {before:?}");
            // COMPUTE_STUCK exactly when a start reaches the limit or goes
            // past it.
            let stuck = fx.iter().any(|f| matches!(f, Effect::ComputeStuck { .. }));
            let reached = e == Event::ComputeStarted && !illegal && n.compute.attempts >= cfg.stuck_after;
            assert_eq!(stuck, reached, "{ctx}");
            nondet_said += fx.iter().filter(|f| matches!(f, Effect::Nondeterminism { .. })).count();
            assert!(nondet_said <= 1, "{ctx}: NONDETERMINISM said twice");
            if nondet_said == 1 {
                assert!(n.halted, "{ctx}");
            }
            // A key signs only where it may, the second key too.
            if e == Event::Signed && !illegal {
                assert!(before.may_sign(now), "{ctx}");
            }
            // 1. An illegal step changes nothing and says only that.
            if illegal {
                assert_eq!(n, before, "{ctx}");
                assert_eq!(fx.len(), 1, "{ctx}");
            }
            // 2. Time moves forward, on a tick only; the window ends on a
            //    trusted tick only, for good.
            assert!(n.phase >= before.phase, "{ctx}");
            if n.phase != before.phase {
                assert!(matches!(e, Event::Tick { .. }), "{ctx}");
            }
            assert!(n.window_over >= before.window_over, "{ctx}");
            if n.window_over && !before.window_over {
                assert_eq!(e, Event::Tick { trusted: true }, "{ctx}");
            }
            // 3. A cycle without its window has no time.
            if matches!(n.stage, Stage::Closed { .. }) {
                assert_eq!(n.phase, Phase::Open, "{ctx}");
            }
            // 4. What is settled stays settled.
            assert!(n.closed_done >= before.closed_done && n.halted >= before.halted, "{ctx}");
            assert!(n.refused.is_superset(&before.refused), "{ctx}");
            assert!(n.unwaited.is_superset(&before.unwaited), "{ctx}");
            assert!(n.compare_sent >= before.compare_sent, "{ctx}");
            if before.root.is_some() {
                assert_eq!(n.root, before.root, "{ctx}");
            }
            // 5. Stages move forward. Within SIGNED and NOT_SIGNED only two
            //    moves: a key signs once a cause clears, or a second root
            //    gives a day no key signed its reason.
            assert!(rank(&n.stage) >= rank(&before.stage), "{ctx}");
            if before.stage != n.stage && rank(&n.stage) == 2 && rank(&before.stage) == 2 {
                let mismatch = Stage::NotSigned { reason: Some(Reason::P53(NotSignedReason::DualRunMismatch)) };
                assert!(
                    (before.stage == Stage::NotSigned { reason: None })
                        && (n.stage == Stage::Signed || (n.stage == mismatch && n.halted)),
                    "{ctx}"
                );
            }
            // A halted day signs nothing more.
            if before.halted {
                assert!(n.stage != Stage::Signed || before.stage == Stage::Signed, "{ctx}");
            }
            // 6. Signing only in the open window; the close, the final step
            //    and freezing only once their time came on a trusted clock.
            if n.stage == Stage::Signed && before.stage != Stage::Signed {
                assert!(!n.window_over && now <= n.window.closes && now >= n.window.opens, "{ctx}");
            }
            if n.closed_done && !before.closed_done {
                assert!(n.window_over, "{ctx}");
            }
            if matches!(n.stage, Stage::Certified { .. }) && !matches!(before.stage, Stage::Certified { .. }) {
                assert!(n.phase >= Phase::Final, "{ctx}");
                assert!(
                    before.stage == Stage::Signed || e == Event::Final { holds_cert: true },
                    "{ctx}: CERTIFIED without a certificate"
                );
            }
            if matches!(n.stage, Stage::Frozen { .. }) && !matches!(before.stage, Stage::Frozen { .. }) {
                assert_eq!(n.phase, Phase::Frozen, "{ctx}");
            }
            // 7. A restart at any point keeps all but the job and the ask.
            let back = restore(persist(&n));
            let mut expect = n.clone();
            expect.compute.pending = false;
            expect.ask = Ask::Owed;
            expect.unknown_keys.clear();
            assert_eq!(back, expect, "{ctx}");
            assert_eq!(restore(persist(&back)), back, "{ctx}");
            // 8. The record never says waiting on a settled day, unless for
            //    the clock; and its fields round-trip through JSON.
            let v = view(&cfg, &n, now);
            if v.waiting.is_some() && n.held_since.is_none() {
                assert!(matches!(n.stage, Stage::Closed { .. } | Stage::Computing { .. }), "{ctx}");
            }
            assert_eq!(v.window.opens, n.window.opens);
            let json = serde_json::to_string(&n).unwrap();
            assert_eq!(serde_json::from_str::<Cycle>(&json).unwrap(), n, "{ctx}");
            s = if r.below(25) == 0 { back } else { n };
        }
    }
}

// --------------------------------------------------------------- JSON

#[test]
fn the_json_is_what_the_interfaces_say() {
    let c = Cycle::new(N);
    let v = serde_json::to_value(&c).unwrap();
    assert_eq!(
        v,
        json!({
            "day": N,
            "stage": {"Closed": {"wait": null}},
            "window": {"window_day": N, "opens": t(), "closes": win().closes},
            "phase": "Open",
            "window_over": false,
            "closed_done": false,
            "compute": {"pending": false, "attempts": 0},
            "root": null,
            "halted": false,
            "refused": [],
            "unknown_keys": [],
            "ask": "Owed",
            "unfinal_seen": null,
            "held_since": null
        })
    );
    let shapes = [
        (
            Stage::Closed { wait: Some(Wait { reason: WaitReason::WaitingFinality, since: 5 }) },
            json!({"Closed": {"wait": {"reason": "WAITING_FINALITY", "since": 5}}}),
        ),
        (
            Stage::Computing { weights_missing: false, missed: None },
            json!({"Computing": {"weights_missing": false, "missed": null}}),
        ),
        (Stage::Signed, json!("Signed")),
        (Stage::NotSigned { reason: None }, json!({"NotSigned": {"reason": null}})),
        (Stage::NotSigned { reason: Some(Reason::WindowClosed) }, json!({"NotSigned": {"reason": "WINDOW_CLOSED"}})),
        (Stage::Certified { reason: None }, json!({"Certified": {"reason": null}})),
        (
            Stage::Frozen { reason: Some(Reason::P53(NotSignedReason::DualRunMismatch)) },
            json!({"Frozen": {"reason": "DUAL_RUN_MISMATCH"}}),
        ),
    ];
    for (s, j) in shapes {
        assert_eq!(serde_json::to_value(&s).unwrap(), j);
        assert_eq!(serde_json::from_value::<Stage>(j).unwrap(), s);
    }
    let events = [
        (
            Event::Wait { reason: WaitReason::WaitingSource, trusted: true },
            json!({"Wait": {"reason": "WAITING_SOURCE", "trusted": true}}),
        ),
        (
            Event::Input { finalized_unix: 2, next_timestamp: 1 },
            json!({"Input": {"finalized_unix": 2, "next_timestamp": 1}}),
        ),
        (Event::ComputeStarted, json!("ComputeStarted")),
        (Event::NoResult { reason: NotSignedReason::InputInvalid }, json!({"NoResult": {"reason": "INPUT_INVALID"}})),
        (
            Event::Computed {
                root: A.into(),
                gate: Gate::Refused(NotSignedReason::DualRunMismatch),
                weights_held: true,
                before_start: false,
                before_history: false,
            },
            json!({"Computed": {"root": A, "gate": {"Refused": "DUAL_RUN_MISMATCH"}, "weights_held": true,
                   "before_start": false, "before_history": false}}),
        ),
        (Event::Tick { trusted: true }, json!({"Tick": {"trusted": true}})),
        (Event::Final { holds_cert: false }, json!({"Final": {"holds_cert": false}})),
        (Event::Freeze, json!("Freeze")),
        (Event::AskAnswered { peer: "p".into(), full: true }, json!({"AskAnswered": {"peer": "p", "full": true}})),
    ];
    for (e, j) in events {
        assert_eq!(serde_json::to_value(&e).unwrap(), j);
        assert_eq!(serde_json::from_value::<Event>(j).unwrap(), e);
    }
    assert_eq!(
        serde_json::to_value(Effect::Illegal { from: Stage::Signed, event: Event::Freeze }).unwrap(),
        json!({"Illegal": {"from": "Signed", "event": "Freeze"}})
    );
    assert_eq!(
        serde_json::to_value(Effect::ComputeStuck { attempts: 3 }).unwrap(),
        json!({"ComputeStuck": {"attempts": 3}})
    );
    assert_eq!(
        serde_json::to_value(Ask::Asking { pending: BTreeSet::from(["a".into()]), failed: BTreeMap::new() }).unwrap(),
        json!({"Asking": {"pending": ["a"], "failed": {}}})
    );
    assert_eq!(
        serde_json::to_value(cfg()).unwrap(),
        json!({"late_after_secs": 64800, "unfinal_margin_secs": 300, "stuck_after": 3})
    );
    // A key reason is never a cycle's: still, an unknown code is refused.
    assert!(serde_json::from_value::<Stage>(json!({"NotSigned": {"reason": "NOPE"}})).is_err());
}

#[test]
fn the_view_writes_the_record_fields_as_before() {
    let c = ready();
    let v = view(&cfg(), &c, t() + 900);
    assert_eq!(serde_json::to_value(v.state).unwrap(), json!("COMPUTING"));
    assert_eq!(v.window, core_window());
    assert!(v.may_sign && !v.settled && !v.missed);
    let mut d = c.clone();
    d.stage = Stage::NotSigned { reason: Some(Reason::BeforeHistory) };
    let v = view(&cfg(), &d, t() + 900);
    assert!(v.settled && v.missed);
    assert_eq!(v.not_signed.as_deref(), Some("BEFORE_HISTORY"));
    d.stage = Stage::NotSigned { reason: Some(Reason::P53(NotSignedReason::DualRunMismatch)) };
    assert!(!view(&cfg(), &d, t() + 900).missed);
    d.phase = Phase::Tolerance;
    d.window_over = true;
    d.stage = Stage::Signed;
    assert!(view(&cfg(), &d, win().closes + 1).settled);
}
