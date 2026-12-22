//! The driver's time: the clock it reads ([`Time`]) and the slot clock over
//! chain-tx's schedule that fork choice reads ([`ScheduleClock`]).

use std::sync::Arc;

use chain_tx::schedule::Schedule;

use crate::sm::forkchoice::{SlotClock, Values};

/// The time the driver reads. The node crate implements it over node-api's
/// `Clock`: `now_ms` is `Clock::now_millis`, protocol time, and `may_sign`
/// is `Clock::health().may_sign()`. When the mesh's ping clock lands, it
/// replaces the source and nothing else changes.
pub trait Time: Send + Sync {
    /// Protocol time in Unix milliseconds.
    fn now_ms(&self) -> u64;

    /// Whether the clock is trusted. Fork choice moves its clock only then,
    /// since a tick ahead is written to disk and outlives every restart
    /// (8.8, `forkchoice::restore`), and the node signs only then. The
    /// driver restores fork choice only on a trusted clock too, so 2.7's
    /// age check at a restart reads a trusted time.
    fn may_sign(&self) -> bool;
}

/// The slot clock (3.4) over a schedule that `Schedule::check` passes: each
/// entry's rule set from its activation slot and time. A slot of one rule
/// set lasts that set's `slotMs`, and its epochs that set's
/// `slotsPerEpoch`. 3.3 puts entry 0 at an epoch boundary of its day, an
/// epoch or more before its rosterFixMs, and every later
/// entry at a UTC day boundary, and 3.4 makes an epoch divide a day, so each
/// entry begins an epoch. The first day's slots run from entry 0's time.
///
/// The schedule's reads return `None` only past u64 or before entry 0's
/// activation time; the clock saturates past u64 and gives slot 0 before
/// activation, as fork choice's `SlotClock` asks.
#[derive(Clone, Debug)]
pub struct ScheduleClock {
    sched: Arc<Schedule>,
    /// Each entry's first epoch.
    epochs: Vec<u64>,
}

impl ScheduleClock {
    /// The clock over `sched`, or what `Schedule::check` finds wrong with
    /// it.
    pub fn new(sched: Arc<Schedule>) -> Result<ScheduleClock, Vec<String>> {
        let faults = sched.check();
        if !faults.is_empty() {
            return Err(faults);
        }
        let epochs = sched.entries().iter().map(|e| sched.epoch(e.activation_slot).unwrap_or(u64::MAX)).collect();
        Ok(ScheduleClock { sched, epochs })
    }

    pub fn schedule(&self) -> &Schedule {
        &self.sched
    }

    /// `cycleDay(slot)`: the UTC day of the slot's start.
    pub fn cycle_day(&self, slot: u64) -> u64 {
        self.sched.cycle_day(slot).unwrap_or(u64::MAX)
    }

    /// The first day of the fault window for a block at `slot` (8.5): its
    /// day less `faultWindowDays` (key 0x0408) in force at the slot, as
    /// chain-exec's FAULTS check reads it. Day `d` leaves the window at the
    /// first slot of day `d + faultWindowDays + 1`.
    pub fn window_first_day(&self, slot: u64) -> u64 {
        let days = self.rules_at(slot).fault_window_days;
        self.cycle_day(slot).saturating_sub(u64::from(days))
    }

    /// Whether rule version 4's rules are in force at `slot` (8.2, 8.3):
    /// the voter's wait on a block that holds no rank-0 boost, the hold of
    /// an early backup copy, the backup duty. Before it, every rule keeps
    /// rc.20's behaviour.
    pub fn backup_rules(&self, slot: u64) -> bool {
        self.rules_at(slot).version >= chain_tx::rules::BACKUP_RULE_VERSION
    }

    /// The rule set in force at `slot`. Entry 0 activates at slot 0, so a
    /// checked schedule has one at every slot.
    fn rules_at(&self, slot: u64) -> &chain_tx::rules::Rules {
        self.sched.rules_at(slot).expect("a checked schedule's entry 0 is in force from slot 0")
    }
}

impl SlotClock for ScheduleClock {
    fn slot_at(&self, t_ms: u64) -> u64 {
        match self.sched.slot_at_ms(t_ms) {
            Some(s) => s,
            // Past u64 only: a checked schedule's slots are at least 1 s.
            None if self.sched.entries().first().is_some_and(|e| t_ms >= e.activation_time_ms) => u64::MAX,
            None => 0,
        }
    }

    fn slot_start(&self, slot: u64) -> u64 {
        self.sched.slot_start_ms(slot).unwrap_or(u64::MAX)
    }

    fn epoch(&self, slot: u64) -> u64 {
        self.sched.epoch(slot).unwrap_or(u64::MAX)
    }

    /// The first slot of epoch `epoch`: in the entry whose epochs hold it,
    /// the entry's activation slot and that many of its epochs on.
    fn first_slot(&self, epoch: u64) -> u64 {
        let i = self.epochs.iter().rposition(|e| *e <= epoch).unwrap_or(0);
        let (Some(entry), Some(rules)) = (self.sched.entries().get(i), self.sched.rules(i)) else {
            return 0;
        };
        let into = epoch.saturating_sub(self.epochs[i]);
        into.saturating_mul(u64::from(rules.slots_per_epoch)).saturating_add(entry.activation_slot)
    }

    fn values(&self, slot: u64) -> Values {
        Values::from(self.rules_at(slot))
    }
}
