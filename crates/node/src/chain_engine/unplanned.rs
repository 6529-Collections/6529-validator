//! The planner's draws, watched (CHAIN_UNPLANNED). A draw that fails leaves
//! its epoch with no duties: the node proposes and votes in none of its
//! slots, and the planner tries again each slot. Before, a failed read
//! dropped the epoch's duties without a word. [`WatchedDraw`] wraps the
//! draw the planner runs and keeps what [`Unplanned`] needs:
//!
//! - **What counts.** Only a failure that costs slots now: this computer
//!   has keys (read at the failure, so a key made while the node runs
//!   counts from then on), it follows the chain, and the epoch is the
//!   current one. A
//!   draw of the next epoch ahead, or one made while catching up on an old
//!   head, is logged once an epoch and raises nothing.
//! - **The log** says each counting epoch's failure once, with the read
//!   that failed, and once more when the epoch's duties are worked out.
//! - **The alert.** The driver raises CHAIN_UNPLANNED each pass while a
//!   counting failure is fresh, in words that don't change with the epoch
//!   or the reason, so its raise time stands and it needs the holder only
//!   once it has lasted an hour ([`Unplanned::words`]). A failure stays
//!   fresh for an epoch's slots while the planner repeats it, and never
//!   past [`AFTER_SLOTS`] slots into the next epoch ([`fresh_until`]): the
//!   planner tries again every slot, so a failure it stopped repeating
//!   means it stopped trying (the chain stopped, fork choice has no head,
//!   the run ended), and one whose epoch is over costs no more slots. A
//!   next epoch that fails too counts from its first slot, within that
//!   margin, so a lasting failure keeps one raise time.
//!
//! Neither changes what it wraps.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use chain_node::driver::draw::Drawn;
use chain_node::driver::duties::Plan;
use chain_node::driver::planner::{Draw, Key};
use chain_node::driver::ports::{Cx, Follow};
use chain_node::sm::forkchoice::SlotClock;
use chain_tx::hash::B32;

use super::run::DiskChain;

/// How many slots into the next epoch a counting failure stays fresh:
/// the margin for the next epoch's own failure to count, on a chain thread
/// slow below normal priority, before the alert would clear and lose its
/// raise time. A thread later than that at an epoch's end lets a lasting
/// failure clear and be raised again, its hour started over: the price of
/// an alert that goes two slots after a recovery.
pub const AFTER_SLOTS: u64 = 2;

/// Until when a counting failure at `now_ms` stays fresh, Unix ms: an
/// epoch's slots (`epoch_slots` of `slot_ms`) from now, but no later than
/// [`AFTER_SLOTS`] past its epoch's end, `epoch_end_ms`.
pub fn fresh_until(now_ms: u64, slot_ms: u64, epoch_slots: u64, epoch_end_ms: u64) -> u64 {
    let slot_ms = slot_ms.max(1);
    now_ms
        .saturating_add(epoch_slots.max(1).saturating_mul(slot_ms))
        .min(epoch_end_ms.saturating_add(AFTER_SLOTS.saturating_mul(slot_ms)))
}

/// What [`Unplanned::failed`] logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    /// Nothing: its epoch's failure was said already.
    Nothing,
    /// At info: a failure that costs no slots now.
    Info,
    /// At warn: a failure that costs slots now.
    Warn,
}

/// The epochs whose draw fails.
#[derive(Debug, Default)]
pub struct Unplanned {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    /// Each counting epoch's failure: until when it is fresh, Unix ms.
    failing: BTreeMap<u64, u64>,
    /// The epochs whose failure the log said, and whether as counting: an
    /// epoch first said ahead of time is said again once it counts, and
    /// not again after.
    said: BTreeSet<(u64, bool)>,
}

impl Unplanned {
    /// Epoch `epoch`'s draw failed for `why`. When it `counts` (keys,
    /// following, the current epoch), it stays fresh until `until_ms`
    /// ([`fresh_until`]). The log says an epoch's failure once at info
    /// while it doesn't count, once at warn when it does, and nothing
    /// more: a warned epoch isn't said again at info.
    pub fn failed(&self, epoch: u64, why: &str, until_ms: u64, counts: bool) -> Said {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        s.said.retain(|(e, _)| e.saturating_add(2) > epoch);
        s.failing.retain(|e, _| *e >= epoch.saturating_sub(1));
        if counts {
            s.failing.insert(epoch, until_ms);
        }
        if s.said.contains(&(epoch, true)) || !s.said.insert((epoch, counts)) {
            return Said::Nothing;
        }
        if counts {
            tracing::warn!(
                "chain: epoch {epoch}'s duties couldn't be worked out, so this computer proposes and votes in none \
                 of its slots: {why}; tried again every slot"
            );
            Said::Warn
        } else {
            tracing::info!("chain: epoch {epoch}'s duties couldn't be worked out yet: {why}; tried again every slot");
            Said::Info
        }
    }

    /// Epoch `epoch`'s plan was drawn.
    pub fn drawn(&self, epoch: u64) {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if s.failing.remove(&epoch).is_some() {
            tracing::info!("chain: epoch {epoch}'s duties are worked out");
        }
        s.said.retain(|(e, _)| *e != epoch);
    }

    /// CHAIN_UNPLANNED's words at `now_ms` while a counting failure is
    /// fresh; `None` once none is.
    pub fn words(&self, now_ms: u64) -> Option<&'static str> {
        let s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        s.failing.values().any(|until| *until >= now_ms).then_some(node_api::chain_off::UNPLANNED)
    }
}

/// The planner's draw, its failures kept in an [`Unplanned`].
pub struct WatchedDraw {
    pub inner: Box<dyn Draw<DiskChain>>,
    pub watch: Arc<Unplanned>,
    /// Whether this computer has chain keys now, read at each failure:
    /// without them it has no duties to miss. A key made while the node
    /// runs counts from its first failure on, not from the next start.
    pub keys: Arc<dyn Fn() -> bool + Send + Sync>,
}

/// Whether a failed draw of `epoch` costs slots now: it follows the chain,
/// `epoch` is the current one, and this computer has keys. `keys` is asked
/// last, only when the rest holds: most failures are of the next epoch,
/// drawn ahead, or made while catching up.
pub fn counts(keys: impl FnOnce() -> bool, follows: &Follow, epoch: u64, current: u64) -> bool {
    *follows == Follow::Following && epoch == current && keys()
}

impl WatchedDraw {
    /// Whether a failed draw of `epoch` costs slots now ([`counts`]), with
    /// the keys this computer has now.
    fn counting(&self, follows: &Follow, epoch: u64, current: u64) -> bool {
        counts(|| (self.keys)(), follows, epoch, current)
    }

    fn failed(&self, cx: &Cx<'_, DiskChain>, epoch: u64, why: &str) {
        let clock = cx.choice.clock();
        let slot_ms = clock.slot_start(cx.now.slot.saturating_add(1)).saturating_sub(clock.slot_start(cx.now.slot));
        let counts = self.counting(cx.following(), epoch, clock.epoch(cx.now.slot));
        let next = clock.first_slot(epoch.saturating_add(1));
        let until =
            fresh_until(cx.now.ms, slot_ms, next.saturating_sub(clock.first_slot(epoch)), clock.slot_start(next));
        self.watch.failed(epoch, why, until, counts);
    }
}

impl Draw<DiskChain> for WatchedDraw {
    fn key(&self, cx: &Cx<'_, DiskChain>, head: &B32, epoch: u64) -> Drawn<Key> {
        let key = self.inner.key(cx, head, epoch);
        if let Err(why) = &key {
            self.failed(cx, epoch, why);
        }
        key
    }

    fn plan(&self, cx: &Cx<'_, DiskChain>, head: &B32, epoch: u64, own: &[B32]) -> Drawn<Plan> {
        let plan = self.inner.plan(cx, head, epoch, own);
        match &plan {
            Ok(_) => self.watch.drawn(epoch),
            Err(why) => self.failed(cx, epoch, why),
        }
        plan
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a failure with keys, while following, of the current epoch
    /// costs slots now.
    #[test]
    fn a_failure_counts_with_keys_following_and_now() {
        assert!(counts(|| true, &Follow::Following, 9, 9));
        assert!(!counts(|| false, &Follow::Following, 9, 9), "no keys: no duties to miss");
        assert!(!counts(|| true, &Follow::CatchingUp, 9, 9), "catching up");
        assert!(!counts(|| true, &Follow::Stopped("a test".into()), 9, 9), "stopped");
        assert!(!counts(|| true, &Follow::Following, 10, 9), "the next epoch, drawn ahead");
        // The keys are asked only when the rest holds.
        let asked = std::cell::Cell::new(0);
        let keys = || {
            asked.set(asked.get() + 1);
            true
        };
        assert!(!counts(keys, &Follow::CatchingUp, 9, 9) && !counts(keys, &Follow::Following, 10, 9));
        assert_eq!(asked.get(), 0, "not asked");
        assert!(counts(keys, &Follow::Following, 9, 9));
        assert_eq!(asked.get(), 1);
    }

    /// Whether this computer has keys is read at each failure: a node that
    /// started with none and has a key made while it runs counts a failure
    /// from then on, and one whose last key went counts none.
    #[test]
    fn a_key_made_while_running_makes_a_failure_count() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let has = Arc::new(AtomicBool::new(false));
        let keys: Arc<dyn Fn() -> bool + Send + Sync> = {
            let has = has.clone();
            Arc::new(move || has.load(Ordering::SeqCst))
        };
        let w = WatchedDraw { inner: super::super::devnet_log::draw(false), watch: Arc::default(), keys };
        assert!(!w.counting(&Follow::Following, 9, 9), "no keys yet: no duties to miss");
        has.store(true, Ordering::SeqCst);
        assert!(w.counting(&Follow::Following, 9, 9), "a key made since counts");
        assert!(!w.counting(&Follow::Following, 10, 9), "the next epoch, drawn ahead, still doesn't");
        has.store(false, Ordering::SeqCst);
        assert!(!w.counting(&Follow::Following, 9, 9));
    }

    /// A counting failure gives the alert's one wording while it is fresh
    /// and its epoch's plan hasn't come; one that doesn't count gives
    /// none; a failure the planner stopped repeating goes stale.
    #[test]
    fn only_a_fresh_counting_failure_is_worded() {
        let u = Unplanned::default();
        assert_eq!(u.words(0), None);
        u.failed(7, "a missing list", 91_000, false);
        assert_eq!(u.words(1_000), None, "the next epoch's draw, or a catch-up's: logged, not alerted");
        u.failed(7, "day 3's roster entry 1: a missing list", 91_000, true);
        let w = u.words(50_000).unwrap();
        assert!(w.contains("Daily TDH signing goes on") && !w.contains("epoch 7"), "{w}");
        assert_eq!(u.words(91_001), None, "not repeated while fresh: stale");
        u.failed(8, "another read", 210_000, true);
        assert_eq!(u.words(150_000), Some(w), "the same words for another epoch and reason");
        u.drawn(8);
        assert_eq!(u.words(150_000), None, "its plan came");
    }

    /// The log says an epoch's failure once ahead of time at info, once at
    /// warn when it counts, then nothing, not even at info again; a later
    /// epoch is said afresh, and so is an epoch whose plan came and that
    /// fails again.
    #[test]
    fn each_epoch_is_said_once_ahead_and_once_when_it_counts() {
        let u = Unplanned::default();
        assert_eq!(u.failed(7, "a read", 0, false), Said::Info);
        assert_eq!(u.failed(7, "a read", 0, false), Said::Nothing);
        assert_eq!(u.failed(7, "a read", 0, true), Said::Warn);
        assert_eq!(u.failed(7, "a read", 0, true), Said::Nothing);
        assert_eq!(u.failed(7, "a read", 0, false), Said::Nothing, "no info after its warn");
        assert_eq!(u.failed(8, "a read", 0, true), Said::Warn);
        u.drawn(8);
        assert_eq!(u.failed(8, "a read", 0, true), Said::Warn, "failing again after its plan came");
    }

    /// Fresh for an epoch's slots, but never past two slots into the next
    /// epoch: a node that recovers in the next epoch loses the alert two
    /// slots in.
    #[test]
    fn a_failure_is_fresh_an_epoch_but_not_past_its_epoch() {
        // 30 s slots, 8 an epoch, the epoch ending at 240 s.
        assert_eq!(fresh_until(10_000, 30_000, 8, 240_000), 250_000, "an epoch's slots from now");
        assert_eq!(fresh_until(200_000, 30_000, 8, 240_000), 300_000, "two slots past the epoch's end");
        assert_eq!(fresh_until(u64::MAX, 30_000, 8, u64::MAX), u64::MAX);
        assert_eq!(fresh_until(5, 0, 0, 0), 2, "a zero slot or epoch reads as one");
    }
}
