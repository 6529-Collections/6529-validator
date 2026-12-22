//! The 6529 chain's TDH days this node lacks, worked out again from its own
//! stored Ethereum data (rc.21). A day the daily path computed before this
//! computer's chain bridge existed (every validator running on 13 Nov, for
//! the chain's first day, 20770), or whose hand-over was lost, never
//! reached the chain's days; and each later day, whose change list needs
//! the day before, followed it. The chain then holds every block that
//! applies such a day back for good (P61 2.8 step 7).
//!
//! The backfill takes, one at a time and in order, each day the chain will
//! apply that its days lack ([`node_api::ports::ChainDays::wanted`]):
//!
//! 1. once the day before is held, which the day's change list reads
//!    ([`node_api::ports::ChainDays::day_before_held`]; a wait before, with
//!    no work done), the day's input once more from the store alone
//!    ([`DataSource::past_input`]), as the kind this node's own record of
//!    the day names;
//! 2. both programs on it ([`Compute::recompute`]): never signable;
//! 3. the checks against what this node computed and signed that day
//!    ([`check`]);
//! 4. the day written for the chain as the hand-over writes it, marked as
//!    worked out again ([`node_api::ports::ChainDays::computed_again`]).
//!
//! The days at or below the release's chain checkpoint (rc.22) come from
//! the chain as old days, their lists fetched from peers: the chain's days
//! want none of them (`OwnDays::set_checkpoint`), so a validator that never
//! computed one follows the chain once it holds the days after them.
//!
//! It runs as a job on the node's compute lane: one job at a time there, so
//! it never runs beside the daily computation, whose peak it would double,
//! and the daily computation waits at most one backfilled day (about 8 s on
//! a mainnet store). It starts only once the store's history is held. A
//! wait (the store busy, the day before not written yet) is tried again
//! with a growing pause; a refusal (a root that differs, a kind the chain
//! never takes) is said once, at warn, and not tried again until the next
//! start.

use std::collections::BTreeMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

use node_api::hex::h32;
use node_api::ports::{AgainError, Compute, ComputeContext, DataError, DataSource};
use node_api::status::CycleRecord;
use node_api::types::ComputedCycle;
use node_api::PortError;
use protocol::messages::NotSignedReason;

use crate::node::Ports;

/// The first pause after a wait, protocol seconds; it doubles to
/// [`MAX_WAIT`].
pub const FIRST_WAIT: u64 = 60;
/// The longest pause after a wait: five minutes, so that a node whose
/// store was busy near the switch slot starts its days soon after.
pub const MAX_WAIT: u64 = 300;
/// How often the backfill looks again while it has nothing to do.
pub const IDLE_RECHECK: u64 = 3_600;
/// How long after this node computed a day the backfill leaves it to the
/// hand-over: ten minutes.
pub const HAND_OVER_SECS: u64 = 600;

/// The newest day the backfill asks for, at `now`, of the newest day this
/// node computed (`newest`, with when it computed it): that day itself once
/// its hand-over has had [`HAND_OVER_SECS`], or when its time isn't known
/// (an older release computed it); else the day before.
pub fn through(newest: Option<(u32, Option<u64>)>, now: u64) -> Option<u32> {
    let (day, at) = newest?;
    if at.is_some_and(|t| now < t.saturating_add(HAND_OVER_SECS)) {
        day.checked_sub(1)
    } else {
        Some(day)
    }
}
/// The most days asked of the chain's days at once.
pub const DAYS_ASKED: usize = 64;

/// What one day's backfill came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Worked out again, checked and written: the chain takes it.
    Written,
    /// Held already when it came to be written (the hand-over came first),
    /// or this node's own day checked and found the same: nothing written,
    /// nothing to say.
    Held,
    /// This node's own day, as it handed it to the chain when it came,
    /// differed from the same day worked out again and checked, which took
    /// its place.
    Replaced,
    /// Not now: tried again after a pause.
    Wait(String),
    /// Not this day, for good this run.
    Refused(String),
}

/// The backfill's place in the driver's core.
#[derive(Debug, Default)]
pub struct State {
    /// When the next day may start, protocol time.
    pub next_at: u64,
    /// The pause after the next wait.
    pub wait: u64,
    /// A day's job is out on the compute lane.
    pub running: Option<u32>,
    /// Days refused this run, with why.
    pub refused: BTreeMap<u32, String>,
    /// Of the days asked for this run, those this node held already, asked
    /// to be checked (`ChainDays::to_verify`): a refusal of one leaves the
    /// day as this node computed it.
    pub checks: std::collections::BTreeSet<u32>,
    /// Days written this run, in order.
    pub written: Vec<u32>,
    /// The last wait said, so a pause in a row is said once.
    pub last_wait: Option<(u32, String)>,
    /// The release checkpoint's old days as the chain's days last gave them
    /// ([`node_api::ports::ChainDays::old_days`]).
    pub old: Option<(u32, bool)>,
}

/// Whether this computer follows the chain's TDH days, as `GET /chain`'s
/// `tdh_days.follows` says it, and while it doesn't, the first day it can't
/// work out again and why: every day it lacks held (`wanted` empty), or a
/// day it lacks refused this run (`refused`), or not known yet. A refused
/// day at or below the release checkpoint's TDH day while the chain doesn't
/// trust the checkpoint yet (`old`, its walk under way) is not known: once
/// the chain does, it comes as an old day.
pub fn follows(
    wanted: &[u32],
    refused: &BTreeMap<u32, String>,
    old: Option<(u32, bool)>,
) -> (Option<bool>, Option<String>) {
    match wanted.iter().find_map(|d| refused.get(d).map(|why| (*d, why))) {
        Some((d, _)) if old.is_some_and(|(through, trusted)| !trusted && d <= through) => (None, None),
        Some((d, why)) => (Some(false), Some(format!("TDH day {d}: {why}"))),
        None if wanted.is_empty() => (Some(true), None),
        None => (None, None),
    }
}

impl State {
    /// Notes the release checkpoint's old days as the chain's days give them
    /// at `now`. When they change (the chain came to trust the checkpoint),
    /// the next look may come at once: the days left, and whether this
    /// computer follows, are looked at again without an idle hour's wait.
    pub fn old_days(&mut self, old: Option<(u32, bool)>, now: u64) {
        if self.old != old {
            self.old = old;
            self.next_at = self.next_at.min(now);
        }
    }

    /// The next day to work out again, of `wanted` (in order): the first
    /// not written this run, unless it was refused, which stops the days
    /// after it too, since each day's change list needs the day before.
    pub fn next_of(&self, wanted: &[u32]) -> Option<u32> {
        wanted.iter().copied().find(|d| !self.written.contains(d)).filter(|d| !self.refused.contains_key(d))
    }

    /// Takes a day's outcome at `now`: when the next may start, and what
    /// the log says (`(warn, line)`), if anything.
    pub fn took(&mut self, day: u32, outcome: Outcome, now: u64) -> Option<(bool, String)> {
        self.running = None;
        match outcome {
            Outcome::Written => {
                self.written.push(day);
                self.next_at = now;
                self.wait = FIRST_WAIT;
                self.last_wait = None;
                Some((
                    false,
                    format!(
                        "chain: worked out TDH day {day} again from this computer's Ethereum data; it matches the \
                         day this validator computed when it came, and this validator holds it for the chain"
                    ),
                ))
            }
            Outcome::Held => {
                self.written.push(day);
                self.next_at = now;
                self.wait = FIRST_WAIT;
                self.last_wait = None;
                None
            }
            Outcome::Replaced => {
                self.written.push(day);
                self.next_at = now;
                self.wait = FIRST_WAIT;
                self.last_wait = None;
                Some((
                    true,
                    format!(
                        "chain: TDH day {day} as this validator computed it when it came differs from the same day \
                         worked out again from this computer's Ethereum data, in its lists; the day worked out \
                         again takes its place"
                    ),
                ))
            }
            Outcome::Wait(why) => {
                let wait = if self.wait == 0 { FIRST_WAIT } else { self.wait };
                self.next_at = now.saturating_add(wait);
                self.wait = wait.saturating_mul(2).min(MAX_WAIT);
                let said = self.last_wait.as_ref() == Some(&(day, why.clone()));
                self.last_wait = Some((day, why.clone()));
                (!said).then(|| {
                    (
                        false,
                        format!("chain: TDH day {day} isn't worked out again yet ({why}); trying again in {wait} s"),
                    )
                })
            }
            Outcome::Refused(why) => {
                self.next_at = now;
                self.wait = FIRST_WAIT;
                self.last_wait = None;
                let line = if self.checks.contains(&day) {
                    format!(
                        "chain: TDH day {day} can't be checked against this computer's Ethereum data ({why}); it \
                         stays as this validator computed it when it came"
                    )
                } else {
                    format!(
                        "chain: TDH day {day} can't be worked out again from this computer's Ethereum data ({why}); \
                         the chain here can't take a block that applies it until this validator has the day"
                    )
                };
                self.refused.insert(day, why);
                Some((true, line))
            }
        }
    }
}

/// The checks a day worked out again must pass before the chain takes it,
/// against this node's own record of the day (what it computed and signed)
/// and of the day before: the cycle root, the history root and count, and
/// B_(N-1) and the history through it, which the cycle root doesn't commit
/// (the chain's actor window reads B_(N-1)). The record of the day before
/// may be missing (a node off that day); B_(N-1) must not be.
///
/// # Errors
///
/// What differs, in words.
pub fn check(cycle: &ComputedCycle, rec: &CycleRecord, prev: Option<&CycleRecord>) -> Result<(), String> {
    let root = h32(&cycle.cycle_root);
    let Some(own) = rec.cycle_root.as_deref() else {
        return Err("this validator didn't work out the day when it came, so it has no root to check it against".into());
    };
    if own != root {
        return Err(format!("its cycle root {root} isn't the {own} this node signed"));
    }
    // A root this node signed may be a minority one: the day's STRONG
    // certificate, when this node holds one, names the network's.
    let strong = rec.certificate.iter().chain(rec.other_roots.iter()).find(|c| c.level == "STRONG");
    if let Some(c) = strong.filter(|c| !c.cycle_root.eq_ignore_ascii_case(&root)) {
        return Err(format!(
            "its cycle root {root} isn't the network's, {}, which the day's STRONG certificate names",
            c.cycle_root
        ));
    }
    let history = h32(&cycle.history.root);
    if rec.history_root.as_deref() != Some(history.as_str()) || rec.history_count != Some(cycle.history.count) {
        return Err(format!(
            "its history {history} ({} logs) isn't the {} ({:?}) this node had",
            cycle.history.count,
            show(&rec.history_root),
            rec.history_count
        ));
    }
    let b = cycle.diagnostics.prev_cutoff_number;
    if b == 0 {
        return Err("it has no B_(N-1)".into());
    }
    if let Some(p) = prev {
        if let Some(h) = &p.header {
            if h.cutoff_number != b {
                return Err(format!("its B_(N-1) is block {b}, not the day before's block {}", h.cutoff_number));
            }
        }
        if let (Some(ph), Some(root), Some(count)) = (&cycle.prev_history, &p.history_root, p.history_count) {
            if h32(&ph.root) != *root || ph.count != count {
                return Err("its history through B_(N-1) isn't the day before's".into());
            }
        }
    }
    if cycle.records.delegation_events.is_none() {
        return Err("it keeps no delegation events".into());
    }
    Ok(())
}

fn show(v: &Option<String>) -> &str {
    v.as_deref().unwrap_or("none")
}

/// The class of a past input's error: a wait, or a refusal.
pub fn classify(e: DataError) -> Outcome {
    match e {
        DataError::Waiting(_, m) => Outcome::Wait(m),
        // The store's schema is ahead of this release: the daily path waits
        // too.
        DataError::NoResult(NotSignedReason::UnknownFormat, m) => Outcome::Wait(m),
        DataError::NoResult(_, m) => Outcome::Refused(m),
        DataError::Port(PortError::Refused(m) | PortError::Invalid(m)) => Outcome::Refused(m),
        DataError::Port(other) => Outcome::Wait(other.to_string()),
    }
}

/// Day `day` worked out again on the job's thread: input, both programs,
/// the checks, the write. A panic anywhere in it is a refusal.
pub(crate) fn run_day<D: DataSource, C: Compute<Input = D::Input>>(
    ports: &Ports<D, C>,
    ctx: &ComputeContext,
    day: u32,
) -> Outcome {
    match catch_unwind(AssertUnwindSafe(|| work(ports, ctx, day))) {
        Ok(o) => o,
        Err(_) => Outcome::Refused("working it out again panicked".into()),
    }
}

fn work<D: DataSource, C: Compute<Input = D::Input>>(ports: &Ports<D, C>, ctx: &ComputeContext, day: u32) -> Outcome {
    let Some(days) = &ports.chain_days else { return Outcome::Refused("the chain is off".into()) };
    let rec =
        match ports.store.cycle(day) {
            Ok(Some(r)) => r,
            // The backfill asks for no day past the newest this node computed:
            // a day with no record is one it never computed.
            Ok(None) => return Outcome::Refused(
                "this node didn't compute the day, so it keeps no record of it; a later release takes such a day from \
                 the chain itself"
                    .into(),
            ),
            Err(e) => return Outcome::Wait(e.to_string()),
        };
    // No record of the day before is a node off that day; a record that
    // can't be read is a wait, never a skipped check.
    let prev = match day.checked_sub(1).map(|p| ports.store.cycle(p)) {
        Some(Ok(r)) => r,
        Some(Err(e)) => return Outcome::Wait(format!("the day before's record: {e}")),
        None => None,
    };
    let Some(kind) = rec.history_kind else {
        return Outcome::Refused("this node's record of the day names no history kind".into());
    };
    // The day's change list reads the day before: without it, the input and
    // both programs would run for nothing. The first day past the release's
    // checkpoint waits here until the chain has applied the day before.
    if !days.day_before_held(day) {
        return Outcome::Wait(format!(
            "TDH day {} isn't held here yet, and this day's change list reads it",
            day.saturating_sub(1)
        ));
    }
    let prepared = match ports.data.past_input(day, kind) {
        Ok(p) => p,
        Err(e) => return classify(e),
    };
    let cycle = match ports.compute.recompute(&prepared, ctx) {
        Ok(c) => c,
        Err(why) => return Outcome::Refused(why),
    };
    drop(prepared);
    if let Err(why) = check(&cycle, &rec, prev.as_ref()) {
        return Outcome::Refused(why);
    }
    match days.computed_again(&cycle, ctx.network.sinks()) {
        Ok(true) => Outcome::Written,
        // Held already: this node's own day, checked against this one.
        Ok(false) => match days.verified_again(&cycle, ctx.network.sinks()) {
            Ok(Some(true)) => Outcome::Replaced,
            Ok(_) => Outcome::Held,
            Err(AgainError::Wait(why)) => Outcome::Wait(why),
            Err(AgainError::Refused(why)) => Outcome::Refused(why),
        },
        Err(AgainError::Wait(why)) => Outcome::Wait(why),
        Err(AgainError::Refused(why)) => Outcome::Refused(why),
    }
}

/// Whether the backfill may run: only once the store's history is held (a
/// history imported from the network counts once its agreed root is
/// reproduced, which makes it held).
pub fn history_held(state: &node_api::ports::HistoryState) -> bool {
    matches!(state, node_api::ports::HistoryState::Held { .. })
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::status::{HeaderView, WindowView};
    use node_api::types::CycleState;
    use node_api::types::HistoryKind;
    use std::sync::Arc;

    const FIRST: u32 = 20_745;

    fn genesis() -> node_api::DevnetGenesis {
        node_api::DevnetGenesis::parse(&format!(
            r#"
format = 1
name = "backfilltest"
epoch_real_unix_ms = 0
first_day = {FIRST}
last_day = {}
cycle_seconds = 120
lead_seconds = 3600
finality_delay_seconds = 900
groups = []
[bundles]
kind = "synthetic"
seed = 6529
[[identities]]
wallets = ["0x1111111111111111111111111111111111111111"]
rank = 1
[[nodes]]
name = "node-0"
listen = "/ip4/127.0.0.1/tcp/47000"
peer_id = "12D3KooWPV73WbhAVvdzHbs8NM2QCbbBQgfX6pUFB2D9FjM7isL3"
ui_bind = "127.0.0.1:46000"
bootstrap = true
"#,
            FIRST + 3
        ))
        .unwrap()
    }

    /// Day `day` of the synthetic devnet worked out again, and the record a
    /// node that computed it keeps.
    fn worked_out(day: u32) -> (ComputedCycle, CycleRecord) {
        let clock = Arc::new(node_api::ManualClock::at(u64::from(FIRST + 3) * 86_400 + 3_600));
        let src = node_compute::ReplaySource::new(genesis(), clock);
        let net = genesis().network().unwrap();
        let past = src.past_input(day, HistoryKind::Replay).unwrap();
        let c = node_compute::recompute(&past, &net).unwrap();
        let r = record_of(&c);
        (c, r)
    }

    fn record_of(c: &ComputedCycle) -> CycleRecord {
        let window = WindowView { opens: 0, closes: 68_400, final_at: 70_200, frozen_at: 604_800, late: false };
        let mut r = CycleRecord::new(c.day, CycleState::Certified, window, 0);
        r.header = Some(HeaderView::of(&c.header));
        r.cycle_root = Some(h32(&c.cycle_root));
        r.history_root = Some(h32(&c.history.root));
        r.history_count = Some(c.history.count);
        r.history_kind = Some(c.history_kind);
        r
    }

    /// What the backfill handed to the chain's days.
    #[derive(Default)]
    struct Taken(std::sync::Mutex<Vec<(u32, [u8; 32])>>);

    impl node_api::ports::ChainDays for Taken {
        fn computed(&self, _: &ComputedCycle, _: commit::tdh::Sinks) {}

        fn computed_again(&self, c: &ComputedCycle, _: commit::tdh::Sinks) -> Result<bool, AgainError> {
            self.0.lock().unwrap().push((c.day, c.cycle_root));
            Ok(true)
        }
    }

    /// Chain days that lack the day before every day.
    #[derive(Default)]
    struct NoDayBefore(Taken);

    impl node_api::ports::ChainDays for NoDayBefore {
        fn computed(&self, _: &ComputedCycle, _: commit::tdh::Sinks) {}

        fn day_before_held(&self, _: u32) -> bool {
            false
        }

        fn computed_again(&self, c: &ComputedCycle, sinks: commit::tdh::Sinks) -> Result<bool, AgainError> {
            self.0.computed_again(c, sinks)
        }
    }

    /// A day whose day before isn't held waits before any work: no input,
    /// no programs, nothing written (the node review's item 11, and the
    /// first day past the release's checkpoint until the chain has applied
    /// the day before).
    #[test]
    fn a_day_whose_day_before_isnt_held_waits_before_any_work() {
        use node_api::ports::Store as _;
        let day = FIRST + 2;
        let (_, rec) = worked_out(day);
        let data = crate::testnode::data_dir("backfill-no-day-before");
        let net = genesis().network().unwrap();
        let days = Arc::new(NoDayBefore::default());
        let store = Arc::new(crate::FileStore::open(&data.store()).unwrap());
        let clock = Arc::new(node_api::ManualClock::at(u64::from(FIRST + 3) * 86_400 + 3_600));
        let ports = Ports {
            clock: clock.clone(),
            store: store.clone(),
            signer: Arc::new(crate::KeystoreSigner::in_memory(&data, &net, vec![]).unwrap()),
            data: node_compute::ReplaySource::new(genesis(), clock),
            compute: node_compute::DualCompute,
            network: Arc::new(crate::testnode::Alone),
            comparator: None,
            chain_days: Some(days.clone()),
        };
        let ctx = ComputeContext { network: net, faults: Default::default(), python: None };
        let _remove = crate::testnode::Remove(data.root().to_path_buf());
        store.put_cycle(&rec).unwrap();
        let out = run_day(&ports, &ctx, day);
        assert!(
            matches!(&out, Outcome::Wait(why) if why.contains(&format!("TDH day {} isn't held", day - 1))),
            "{out:?}"
        );
        assert!(days.0 .0.lock().unwrap().is_empty(), "nothing written");
    }

    /// One day through the job's own path, on the synthetic devnet's replay
    /// and the dual compute: written once this node's record of it is the
    /// day worked out again; a wait with no record; refused when the record
    /// differs, or names a kind the chain never takes.
    #[test]
    fn a_day_runs_through_the_input_the_programs_the_checks_and_the_write() {
        let day = FIRST + 2;
        let (cycle, rec) = worked_out(day);
        let (_, prev) = worked_out(day - 1);
        let data = crate::testnode::data_dir("backfill");
        let net = genesis().network().unwrap();
        let taken = Arc::new(Taken::default());
        let store = Arc::new(crate::FileStore::open(&data.store()).unwrap());
        let clock = Arc::new(node_api::ManualClock::at(u64::from(FIRST + 3) * 86_400 + 3_600));
        let ports = Ports {
            clock: clock.clone(),
            store: store.clone(),
            signer: Arc::new(crate::KeystoreSigner::in_memory(&data, &net, vec![]).unwrap()),
            data: node_compute::ReplaySource::new(genesis(), clock),
            compute: node_compute::DualCompute,
            network: Arc::new(crate::testnode::Alone),
            comparator: None,
            chain_days: Some(taken.clone()),
        };
        let ctx = ComputeContext { network: net, faults: Default::default(), python: None };
        let _remove = crate::testnode::Remove(data.root().to_path_buf());
        assert!(matches!(run_day(&ports, &ctx, day), Outcome::Refused(why) if why.contains("didn't compute")));
        use node_api::ports::Store as _;
        store.put_cycle(&prev).unwrap();
        let mut wrong = rec.clone();
        wrong.cycle_root = Some(h32(&[7; 32]));
        store.put_cycle(&wrong).unwrap();
        assert!(matches!(run_day(&ports, &ctx, day), Outcome::Refused(why) if why.contains("cycle root")));
        let mut unchecked = rec.clone();
        unchecked.history_kind = Some(HistoryKind::Unchecked);
        store.put_cycle(&unchecked).unwrap();
        assert!(matches!(run_day(&ports, &ctx, day), Outcome::Refused(_)));
        store.put_cycle(&rec).unwrap();
        assert_eq!(run_day(&ports, &ctx, day), Outcome::Written);
        assert_eq!(*taken.0.lock().unwrap(), vec![(day, cycle.cycle_root)]);
    }

    /// Two paths, one day: the daily path's hand-over of a computed day and
    /// the backfill's write of the same day worked out again give the same
    /// `days/N.bin`, byte for byte; only the backfill's is marked.
    #[test]
    fn the_hand_over_and_the_backfill_write_the_same_day() {
        use chain_node::engine::daily::days::OwnDays;
        use node_api::ports::ChainDays as _;
        let day = FIRST + 2;
        let (cycle, _) = worked_out(day);
        let root = crate::testnode::data_dir("two-paths");
        let _remove = crate::testnode::Remove(root.root().to_path_buf());
        let (a, b) = (root.root().join("handed"), root.root().join("again"));
        let handed = Arc::new(OwnDays::open(a.clone(), day).unwrap());
        let again = Arc::new(OwnDays::open(b.clone(), day).unwrap());
        let fa = crate::chain_days::Feed::to_own_days(handed.clone(), || None).unwrap();
        let fb = crate::chain_days::Feed::to_own_days(again.clone(), || None).unwrap();
        let sinks = genesis().network().unwrap().sinks();
        fa.computed(&cycle, sinks);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while fa.counts().written == 0 {
            assert!(std::time::Instant::now() < deadline, "{:?}", fa.counts());
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(fb.wanted(day, 8), vec![day]);
        fb.computed_again(&cycle, sinks).unwrap();
        assert!(fb.wanted(day, 8).is_empty());
        let (x, y) = (
            std::fs::read(a.join(format!("{day}.bin"))).unwrap(),
            std::fs::read(b.join(format!("{day}.bin"))).unwrap(),
        );
        assert_eq!(x, y, "byte for byte");
        let mark = |d: &std::path::Path| d.join("again").join(format!("{day}.again")).exists();
        assert!(mark(&b) && !mark(&a));
    }

    /// A day worked out again passes only if it is the day this node
    /// computed: each field the checks read, changed alone, refuses it.
    #[test]
    fn a_day_worked_out_again_must_be_the_day_this_node_signed() {
        let (before, prev) = worked_out(FIRST + 1);
        let (day, rec) = worked_out(FIRST + 2);
        assert_eq!(check(&day, &rec, Some(&prev)), Ok(()));
        assert_eq!(check(&day, &rec, None), Ok(()), "a node off the day before has no record of it");
        let other = |f: &dyn Fn(&mut CycleRecord)| {
            let mut r = rec.clone();
            f(&mut r);
            check(&day, &r, Some(&prev)).unwrap_err()
        };
        assert!(other(&|r| r.cycle_root = Some(h32(&[7; 32]))).contains("cycle root"));
        assert!(other(&|r| r.cycle_root = None).contains("didn't work out the day when it came"));
        // The day's STRONG certificate, this node's own or another root's,
        // names the network's root: a minority root this node signed is
        // refused, a certificate below STRONG decides nothing.
        let ours = rec.cycle_root.clone().unwrap();
        assert_eq!(check(&day, &with_cert(&rec, &ours, "STRONG", false), Some(&prev)), Ok(()));
        assert_eq!(check(&day, &with_cert(&rec, &ours.to_uppercase(), "STRONG", false), Some(&prev)), Ok(()));
        let other_root = h32(&[9; 32]);
        for theirs in [false, true] {
            let why = check(&day, &with_cert(&rec, &other_root, "STRONG", theirs), Some(&prev)).unwrap_err();
            assert!(why.contains("STRONG certificate names") && why.contains(&other_root), "{why}");
            assert_eq!(check(&day, &with_cert(&rec, &other_root, "MAJORITY", theirs), Some(&prev)), Ok(()));
        }
        assert!(other(&|r| r.history_root = Some(h32(&[7; 32]))).contains("history"));
        assert!(other(&|r| r.history_count = r.history_count.map(|n| n + 1)).contains("history"));
        let mut moved = prev.clone();
        if let Some(h) = moved.header.as_mut() {
            h.cutoff_number += 1;
        }
        assert!(check(&day, &rec, Some(&moved)).unwrap_err().contains("B_(N-1)"));
        let mut before_moved = prev.clone();
        before_moved.history_count = before_moved.history_count.map(|n| n + 1);
        assert!(check(&day, &rec, Some(&before_moved)).unwrap_err().contains("through B_(N-1)"));
        let mut no_b = day.clone();
        no_b.diagnostics.prev_cutoff_number = 0;
        assert!(check(&no_b, &rec, None).unwrap_err().contains("no B_(N-1)"));
        drop(before);
    }

    /// `rec` with a certificate for `root` at `level`: this node's own
    /// (`certificate`), or another root's (`other_roots`).
    fn with_cert(rec: &CycleRecord, root: &str, level: &str, other: bool) -> CycleRecord {
        let c = node_api::status::CertificateView {
            cycle_day: rec.day,
            cycle_root: root.into(),
            level: level.into(),
            signed_weight: 0,
            w: 0,
            weight_own_node: 0,
            weight_verified: 0,
            raw_signed_tdh: 0,
            raw_registered_tdh: 0,
            network_tdh: 0,
            signing_accounts: 0,
            roster_count: 0,
            roster_root: String::new(),
            weight_basis: String::new(),
            flags: Vec::new(),
            excluded_accounts: 0,
            verified_here: true,
            ours: !other,
            key_count: 0,
            signed_keys: 0,
            roster_accounts: 0,
            signer_weights: Vec::new(),
            unsigned_weights: Vec::new(),
            own_weight: None,
            own_signed: 0,
            reported_by: 0,
            strong_unix: None,
        };
        let mut r = rec.clone();
        if other {
            r.other_roots.push(c);
        } else {
            r.certificate = Some(c);
        }
        r
    }

    #[test]
    fn a_wait_is_said_once_and_paused_longer_each_time() {
        let mut s = State::default();
        assert!(s.took(20_770, Outcome::Wait("busy".into()), 100).is_some());
        assert_eq!((s.next_at, s.wait), (100 + FIRST_WAIT, 2 * FIRST_WAIT));
        assert!(s.took(20_770, Outcome::Wait("busy".into()), 200).is_none(), "said once");
        assert_eq!(s.next_at, 200 + 2 * FIRST_WAIT);
        for _ in 0..10 {
            s.took(20_770, Outcome::Wait("busy".into()), 300);
        }
        assert_eq!(s.wait, MAX_WAIT);
        let (warn, line) = s.took(20_770, Outcome::Written, 400).unwrap();
        assert!(!warn && line.contains("worked out TDH day 20770 again"), "{line}");
        assert_eq!((s.next_at, s.wait, s.written.clone()), (400, FIRST_WAIT, vec![20_770]));
    }

    #[test]
    fn a_refused_day_is_said_at_warn_and_stops_the_days_after_it_this_run() {
        let mut s = State::default();
        let (warn, line) = s.took(20_771, Outcome::Refused("its cycle root differs".into()), 50).unwrap();
        assert!(warn && line.contains("TDH day 20771 can't be worked out again"), "{line}");
        assert_eq!(s.next_of(&[20_771, 20_772]), None, "the next day's change list needs it");
        assert_eq!(s.next_of(&[20_772]), Some(20_772), "once it is held another way");
        // A refused check of a day this node holds: its own words.
        s.checks.insert(20_775);
        let (warn, line) = s.took(20_775, Outcome::Refused("no floors at B_N".into()), 65).unwrap();
        assert!(warn && line.contains("can't be checked") && line.contains("stays as this validator computed it"));
        // This node's own day, unlike the day worked out again, replaced:
        // said at warn.
        let (warn, line) = s.took(20_773, Outcome::Replaced, 70).unwrap();
        assert!(
            warn && line.contains("TDH day 20773 as this validator computed it") && line.contains("takes its place")
        );
        assert_eq!(s.next_of(&[20_773, 20_774]), Some(20_774));
        // A day held already when it came to be written: nothing said, and
        // never asked again this run.
        assert_eq!(s.took(20_772, Outcome::Held, 60), None);
        assert_eq!(s.next_of(&[20_772, 20_773, 20_774]), Some(20_774));
    }

    /// The newest day computed is asked for once its hand-over has had ten
    /// minutes, at once when an older release computed it; before, the day
    /// before it.
    #[test]
    fn the_newest_day_is_asked_for_once_its_hand_over_has_had_its_time() {
        assert_eq!(through(None, 1_000), None);
        assert_eq!(through(Some((20_777, None)), 1_000), Some(20_777), "an older release's");
        assert_eq!(through(Some((20_777, Some(1_000))), 1_000 + HAND_OVER_SECS - 1), Some(20_776));
        assert_eq!(through(Some((20_777, Some(1_000))), 1_000 + HAND_OVER_SECS), Some(20_777));
        assert_eq!(through(Some((0, Some(1_000))), 1_000), None);
    }

    /// Whether this computer follows: every day held, a refused day, or not
    /// known. A refused day at or below the release checkpoint's TDH day is
    /// not known while the chain doesn't trust the checkpoint yet (its walk
    /// under way): it comes as an old day once the chain does.
    #[test]
    fn follows_is_not_known_for_a_refused_day_the_checkpoint_may_give() {
        let refused: BTreeMap<u32, String> = [(20_770, "no record".to_string())].into();
        assert_eq!(follows(&[], &refused, None), (Some(true), None));
        assert_eq!(follows(&[20_771], &refused, None), (None, None), "still to work out");
        let no = (Some(false), Some("TDH day 20770: no record".to_string()));
        assert_eq!(follows(&[20_770, 20_771], &refused, None), no);
        assert_eq!(follows(&[20_770], &refused, Some((20_770, false))), (None, None), "the walk under way");
        assert_eq!(follows(&[20_770], &refused, Some((20_769, false))), no, "above the checkpoint's day");
        assert_eq!(follows(&[20_770], &refused, Some((20_770, true))), no, "trusted and still wanted");
    }

    /// The chain coming to trust the release's checkpoint brings the next
    /// look forward to now: the days it lacks changed.
    #[test]
    fn old_days_that_change_bring_the_next_look_forward() {
        let mut s = State { next_at: 5_000, ..State::default() };
        s.old_days(None, 100);
        assert_eq!(s.next_at, 5_000, "unchanged");
        s.old_days(Some((20_775, false)), 100);
        assert_eq!(s.next_at, 100);
        s.next_at = 5_000;
        s.old_days(Some((20_775, false)), 200);
        assert_eq!(s.next_at, 5_000, "the same");
        s.old_days(Some((20_775, true)), 300);
        assert_eq!((s.next_at, s.old), (300, Some((20_775, true))));
        s.next_at = 50;
        s.old_days(Some((20_776, true)), 400);
        assert_eq!(s.next_at, 50, "never later than it was");
    }

    #[test]
    fn errors_are_waits_or_refusals_by_what_they_say() {
        use node_api::types::WaitReason;
        assert!(matches!(classify(DataError::Waiting(WaitReason::WaitingHistory, "x".into())), Outcome::Wait(_)));
        assert!(matches!(classify(DataError::NoResult(NotSignedReason::UnknownFormat, "x".into())), Outcome::Wait(_)));
        assert!(matches!(
            classify(DataError::NoResult(NotSignedReason::InputInvalid, "x".into())),
            Outcome::Refused(_)
        ));
        assert!(matches!(classify(DataError::Port(PortError::Refused("x".into()))), Outcome::Refused(_)));
        assert!(matches!(classify(DataError::Port(PortError::Unavailable("x".into()))), Outcome::Wait(_)));
        assert!(matches!(classify(DataError::Port(PortError::Io("x".into()))), Outcome::Wait(_)));
    }
}
