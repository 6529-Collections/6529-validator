//! CHAIN_OFF (node_api::chain_off; the node review's M3): while the 6529
//! chain is stopped on this computer the daily driver raises it each pass,
//! from what `Node::set_chain_stop` reports, and clears it the pass the
//! chain runs again.
//! - With automatic updates on and able to install, a stop the next
//!   release fixes is a note (AL4) that needs nothing of the holder.
//! - With them off, Check for new releases off, both, on but unable to
//!   install (blocked, no updater), an install that doesn't update by
//!   itself, or a stop only the holder can fix (the store's lock, its
//!   disk), it needs the holder (AL2), each in its own words.
//! - Turning automatic updates on or off while the chain is stopped moves it
//!   from one row to the other at the next pass.
//! - A report that panics changes nothing that pass: the daily pass goes
//!   on, and the alert stays as it was.

mod common;

use common::*;
use node_api::chain_off::{
    ChainStop, Fix, BY_HAND, CANT_INSTALL, CHAIN_OFF, DISK_STEP, LOCKED_STEP, STOPPED, TURN_ON_BOTH, TURN_ON_CHECK,
    TURN_ON_UPDATES,
};
use node_api::status::{AutoView, UpdateView, AUTO_BLOCKED, AUTO_IDLE, AUTO_OFF};
use node_api::types::AlertLevel;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const HALT_ON: &str = "The 6529 chain stopped on this computer, so it earns no $fake6529 until it runs again. \
                       Daily TDH signing goes on. A release fixes this, and it installs by itself.";
const HALT_OFF: &str = "The 6529 chain stopped on this computer, so it earns no $fake6529 until it runs again. \
                        Daily TDH signing goes on. In Settings › About, turn on Install updates automatically to get \
                        the fix (or run validator update auto on).";
const HALT_BY_HAND: &str = "The 6529 chain stopped on this computer, so it earns no $fake6529 until it runs again. \
                            Daily TDH signing goes on. This validator doesn't install updates by itself. Install the \
                            release that fixes this when it's out.";

/// A release check whose automatic updates the test sets, with Check for
/// new releases on unless a test turns it off.
struct Auto {
    view: Mutex<UpdateView>,
}

impl Default for Auto {
    fn default() -> Auto {
        Auto { view: Mutex::new(UpdateView { check: true, ..UpdateView::default() }) }
    }
}

impl Auto {
    /// The switch, as autodl::view gives it: OFF while it or the check is
    /// off.
    fn set(&self, on: bool) {
        let mut v = self.view.lock().unwrap();
        let state = if on && v.check { AUTO_IDLE } else { AUTO_OFF };
        v.auto = Some(AutoView { on, state: state.into(), ..AutoView::default() });
    }

    fn set_view(&self, a: AutoView) {
        self.view.lock().unwrap().auto = Some(a);
    }

    /// Check for new releases, the switch kept as it is.
    fn set_check(&self, check: bool) {
        let on = {
            let mut v = self.view.lock().unwrap();
            v.check = check;
            v.auto.as_ref().is_some_and(|a| a.on)
        };
        self.set(on);
    }

    /// An install that doesn't update by itself: no `auto`.
    fn by_hand(&self) {
        self.view.lock().unwrap().auto = None;
    }
}

impl node_api::ports::Updates for Auto {
    fn view(&self) -> UpdateView {
        self.view.lock().unwrap().clone()
    }
    fn check_now(&self) -> UpdateView {
        self.view()
    }
    fn set_check(&self, _: bool) {}
    fn auto_result_seen(&self, _: u64) -> UpdateView {
        self.view()
    }
}

fn alert(sim: &Sim, id: &str) -> Option<node_api::types::Alert> {
    sim.node(0).status_api().alerts().into_iter().find(|a| a.id == id)
}

fn halt() -> ChainStop {
    ChainStop { code: Some(0xF001), fix: Fix::Release, detail: "the chain's engine halted (0xF001): a test".into() }
}

/// A sim whose node 0 reads `stop` for the chain and `auto` for updates.
fn sim(tag: &str) -> (Sim, Arc<Mutex<Option<ChainStop>>>, Arc<Auto>) {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants = grants_for(&devnet(), &ids, &keys);
    let sim = Sim::new(tag, specs, ids, grants);
    let stop: Arc<Mutex<Option<ChainStop>>> = Arc::default();
    let s = stop.clone();
    sim.node(0).set_chain_stop(Arc::new(move || s.lock().unwrap().clone()));
    let auto = Arc::new(Auto::default());
    sim.node(0).set_updates(auto.clone());
    (sim, stop, auto)
}

/// A halt the next release fixes, with automatic updates on, is a note;
/// turned off, it needs the holder, at the next pass; on again, a note
/// again. The pass the chain runs, it goes.
#[test]
fn a_halt_is_a_note_with_automatic_updates_on_and_needs_you_with_them_off() {
    let (mut sim, stop, auto) = sim("chain-off-auto");
    auto.set(true);
    sim.step();
    assert!(alert(&sim, CHAIN_OFF).is_none(), "the chain runs: nothing");
    *stop.lock().unwrap() = Some(halt());
    sim.step();
    let a = alert(&sim, CHAIN_OFF).expect("raised");
    assert_eq!((a.level, a.message.as_str()), (AlertLevel::AL4, HALT_ON));
    assert_eq!(a.needs_you, Some(false), "the next update fixes it: nothing to do");
    auto.set(false);
    sim.step();
    let a = alert(&sim, CHAIN_OFF).expect("still raised");
    assert_eq!((a.level, a.message.as_str()), (AlertLevel::AL2, HALT_OFF));
    assert_eq!(a.needs_you, Some(true), "automatic updates off: the holder's step");
    auto.set(true);
    sim.step();
    let a = alert(&sim, CHAIN_OFF).expect("still raised");
    assert_eq!((a.level, a.message.as_str(), a.needs_you), (AlertLevel::AL4, HALT_ON, Some(false)));
    *stop.lock().unwrap() = None;
    sim.step();
    assert!(alert(&sim, CHAIN_OFF).is_none(), "gone the pass the chain runs");
}

/// Automatic updates on but unable to install (blocked, or no updater
/// runs) need the holder, in words that point at the Automatic updates
/// line, never "turn on". Off to unable is a change of words alone: raised
/// afresh.
#[test]
fn updates_that_cant_install_need_you_in_their_own_words() {
    let (mut sim, stop, auto) = sim("chain-off-cant");
    *stop.lock().unwrap() = Some(halt());
    auto.set(false);
    sim.step();
    assert!(alert(&sim, CHAIN_OFF).expect("raised").message.ends_with(TURN_ON_UPDATES));
    let blocked = AutoView { on: true, state: AUTO_BLOCKED.into(), ..AutoView::default() };
    let no_updater = AutoView {
        on: true,
        state: AUTO_IDLE.into(),
        waiting_for: Some(node_api::install::NO_UPDATER.into()),
        ..AutoView::default()
    };
    for view in [blocked, no_updater] {
        auto.set_view(view.clone());
        sim.step();
        let a = alert(&sim, CHAIN_OFF).expect("raised");
        assert_eq!((a.level, a.needs_you), (AlertLevel::AL2, Some(true)), "{view:?}");
        assert!(a.message.ends_with(CANT_INSTALL), "{view:?}: {}", a.message);
        assert!(!a.message.contains("Turn on"));
        assert!(!a.acknowledged);
    }
}

/// Check for new releases off: with automatic updates on, the step is the
/// check's, never "turn on automatic updates"; with both off, both. An
/// install with no switch at all is told to install the fix itself. Each
/// needs the holder, and each change of words is raised afresh.
#[test]
fn the_check_off_and_an_install_by_hand_each_get_their_own_step() {
    let (mut sim, stop, auto) = sim("chain-off-check");
    *stop.lock().unwrap() = Some(halt());
    auto.set(true);
    auto.set_check(false);
    sim.step();
    let a = alert(&sim, CHAIN_OFF).expect("raised");
    assert_eq!((a.level, a.needs_you), (AlertLevel::AL2, Some(true)));
    assert!(a.message.ends_with(TURN_ON_CHECK), "{}", a.message);
    assert!(!a.message.contains("Install updates automatically"), "it is on: {}", a.message);
    auto.set(false);
    sim.step();
    let a = alert(&sim, CHAIN_OFF).expect("raised");
    assert_eq!((a.level, a.needs_you), (AlertLevel::AL2, Some(true)));
    assert!(a.message.ends_with(TURN_ON_BOTH), "{}", a.message);
    auto.set_check(true);
    auto.by_hand();
    sim.step();
    let a = alert(&sim, CHAIN_OFF).expect("raised");
    assert_eq!((a.level, a.message.as_str(), a.needs_you), (AlertLevel::AL2, HALT_BY_HAND, Some(true)));
    assert!(a.message.ends_with(BY_HAND));
    assert!(!a.acknowledged);
    auto.set(true);
    sim.step();
    assert_eq!(alert(&sim, CHAIN_OFF).expect("raised").level, AlertLevel::AL4, "both on: a note again");
}

/// The holder's own stops (the store's lock, its disk) need them whatever
/// the updates do, each with its step; with no release check at all, a
/// halt needs them too, told to install the fix themselves.
#[test]
fn the_holders_own_stops_need_them_and_so_does_a_halt_with_no_updater() {
    let (mut sim, stop, auto) = sim("chain-off-holder");
    auto.set(true);
    for (fix, step) in [(Fix::Locked, LOCKED_STEP), (Fix::Disk, DISK_STEP)] {
        *stop.lock().unwrap() = Some(ChainStop { code: None, fix, detail: "the store didn't open".into() });
        sim.step();
        let a = alert(&sim, CHAIN_OFF).expect("raised");
        let words = format!("{STOPPED} {step}");
        assert_eq!((a.level, a.message.as_str(), a.needs_you), (AlertLevel::AL2, words.as_str(), Some(true)));
    }

    let (specs, ids, keys) = equal(4, 1_000);
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut bare = Sim::new("chain-off-bare", specs, ids, grants);
    bare.node(0).set_chain_stop(Arc::new(|| Some(halt())));
    bare.step();
    let a = alert(&bare, CHAIN_OFF).expect("raised");
    assert_eq!((a.level, a.message.as_str()), (AlertLevel::AL2, HALT_BY_HAND), "no release check: the holder's step");
}

/// A chain report that panics is caught: the pass goes on, raises nothing
/// new, and leaves a raised alert as it was rather than clearing it.
#[test]
fn a_report_that_panics_leaves_the_daily_pass_and_the_alert_alone() {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = Sim::new("chain-off-panic", specs, ids, grants);
    let broken = Arc::new(AtomicBool::new(false));
    let b = broken.clone();
    sim.node(0).set_chain_stop(Arc::new(move || {
        if b.load(Ordering::SeqCst) {
            panic!("the chain's report broke");
        }
        Some(halt())
    }));
    sim.step();
    assert_eq!(alert(&sim, CHAIN_OFF).expect("raised").message, HALT_BY_HAND);
    broken.store(true, Ordering::SeqCst);
    sim.step();
    sim.step();
    assert_eq!(alert(&sim, CHAIN_OFF).expect("kept, not cleared").message, HALT_BY_HAND);
    assert!(sim.node(0).status_api().alerts().iter().all(|a| a.code != "PANIC"), "no program error raised");
}

/// A change of level or words is raised afresh (driver.rs chain_alert: a
/// clear, then the raise), never left acknowledged under new words. After
/// an acknowledgement each change gives an alert that isn't acknowledged
/// and was raised at that pass:
/// - updates turned off, AL4 to AL2;
/// - unable to install, new words at AL2;
/// - back on, AL2 to AL4.
///
/// The book's own raise would keep the acknowledgement and the first raise
/// time, so without the clear this test fails.
#[test]
fn a_change_of_level_or_words_is_raised_afresh_after_an_acknowledgement() {
    use node_api::status::{ControlCommand, ControlReply};
    let (mut sim, stop, auto) = sim("chain-off-afresh");
    *stop.lock().unwrap() = Some(halt());
    auto.set(true);
    sim.step();
    let api = sim.node(0).status_api();
    let mut held = alert(&sim, CHAIN_OFF).expect("raised");
    assert_eq!(held.level, AlertLevel::AL4);
    let blocked = AutoView { on: true, state: AUTO_BLOCKED.into(), ..AutoView::default() };
    for (what, level) in
        [("updates off", AlertLevel::AL2), ("unable to install", AlertLevel::AL2), ("back on", AlertLevel::AL4)]
    {
        let dismissed =
            api.control(ControlCommand::Acknowledge { id: held.id.clone(), raised_unix: Some(held.raised_unix) });
        assert!(matches!(dismissed, Ok(ControlReply::Ok)), "{what}: {dismissed:?}");
        assert!(alert(&sim, CHAIN_OFF).expect("kept").acknowledged, "{what}: acknowledged");
        match what {
            "updates off" => auto.set(false),
            "unable to install" => auto.set_view(blocked.clone()),
            _ => auto.set(true),
        }
        sim.clock.advance(60);
        sim.step();
        let a = alert(&sim, CHAIN_OFF).expect("raised");
        assert_eq!(a.level, level, "{what}");
        assert_ne!(a.message, held.message, "{what}: new words");
        assert!(!a.acknowledged, "{what}: raised afresh, not left acknowledged");
        assert!(
            a.raised_unix > held.raised_unix,
            "{what}: raised at this pass, {} then {}",
            held.raised_unix,
            a.raised_unix
        );
        held = a;
    }
}
