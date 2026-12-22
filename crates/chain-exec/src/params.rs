//! The rule values execution reads (CHAIN-SPEC §3.2's keys), and the
//! block a transaction runs in.
//!
//! chain-tx's `Rules` holds every value of the rule set in force at the
//! block's slot (3.2). Execution reads them there: `Params` is that rule
//! set and the activation day, which is not a rule value, and reads as
//! its `Rules`. The fee step checks that its own `Rules` is the same rule
//! set (`Params::agrees_with`).

use chain_tx::rules::Rules;

/// One day in milliseconds.
pub const DAY_MS: u64 = 86_400_000;

/// The rule set in force at the block, the activation day and the
/// chain's epoch clock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Params {
    /// Every rule value (3.2), and the network: an approval's signing
    /// domain names it (1.12).
    pub rules: Rules,
    /// The activation day, the day of the rule schedule's entry 0's
    /// `activationTimeMs`: the first day TDH_DAILY_APPLY applies and the
    /// binding step's first day (5.7), and execution's one source of it.
    /// Not a rule value: `new` leaves it zero and the node sets it. Zero
    /// names no day, so once a day is applied, TDH_DAILY_APPLY, the binding
    /// step and IDENTITY_CREATE's lag gate stop the block rather than read
    /// it.
    pub activation_day: u32,
    /// The chain's epoch clock (3.4, 4.5), the schedule's: SERVING_GRANT's
    /// signed form reads the block's epoch and the epoch 7 days before the
    /// block for its anchor (P61 1.17), CHAMPION_RELEASE the block's slot
    /// for its record and CHAMPION_LIST for its window (`slot_at`). Not a
    /// rule value either: `new`
    /// gives none, and a caller that runs a block's transactions sets its
    /// schedule's (`EpochClock::of`), as chain-block's frame, judge and
    /// anchor do.
    pub epochs: EpochClock,
}

/// One schedule entry's clock: from `activation_ms` on, slots of
/// `slot_ms` numbered from `first_slot`, the entry's `activationSlot`, and
/// epochs of `slots_per_epoch` slots, the first numbered `first_epoch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockEntry {
    pub activation_ms: u64,
    pub first_slot: u64,
    pub first_epoch: u64,
    pub slot_ms: u64,
    pub slots_per_epoch: u64,
}

impl ClockEntry {
    /// The first slot and first epoch 3.4 gives an entry activating at `t`
    /// after this one. Its slot is rule 4's: this entry's first slot plus
    /// the slots of `slot_ms` from this activation to `t`, which must be a
    /// slot start, as the schedule's check has it. Its epoch is
    /// `epochStart`'s: this entry's first epoch plus those slots' epochs of
    /// `slots_per_epoch`, which must be whole, since 3.4 puts every
    /// activation on an epoch boundary. `None` unless `t` is one of this
    /// entry's epoch starts after its activation, and past u64.
    fn next_at(&self, t: u64) -> Option<(u64, u64)> {
        let dt = t.checked_sub(self.activation_ms).filter(|dt| *dt > 0)?;
        if dt.checked_rem(self.slot_ms)? != 0 {
            return None;
        }
        let slots = dt.checked_div(self.slot_ms)?;
        if slots.checked_rem(self.slots_per_epoch)? != 0 {
            return None;
        }
        let epochs = slots.checked_div(self.slots_per_epoch)?;
        Some((self.first_slot.checked_add(slots)?, self.first_epoch.checked_add(epochs)?))
    }
}

/// The chain's epoch clock: its schedule's entries' clocks, activation
/// ascending (3.4). `epoch_at(t)` is 4.5's `epochAt(t)`, the epoch of the
/// slot in progress at time `t` on the clock of the last entry active by
/// then, and 0 before entry 0, as 4.5 takes `Emin` 0 before the
/// activation. Empty, it names epoch 0 at every time. `slot_at(t)` is
/// 3.4's `slotAt(t)`, which has no slot before entry 0.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EpochClock(Vec<ClockEntry>);

impl EpochClock {
    /// The clock of `entries`, each with a slot and an epoch of at least
    /// one, each later entry starting where the clock before it is (3.4):
    /// activated later, at one of the earlier entry's epoch starts, its
    /// first slot the slot the earlier clock gives then (rule 4, exactly)
    /// and its first epoch that slot's epoch (`epochStart`, whole). `None`
    /// for any other list, one past u64 among them.
    pub fn new(entries: Vec<ClockEntry>) -> Option<EpochClock> {
        let lengths = entries.iter().all(|e| e.slot_ms > 0 && e.slots_per_epoch > 0);
        let follow =
            entries.windows(2).all(|w| w[0].next_at(w[1].activation_ms) == Some((w[1].first_slot, w[1].first_epoch)));
        (lengths && follow).then_some(EpochClock(entries))
    }

    /// A schedule's clock: each entry's activation time and slot, the
    /// epoch of its activation slot, and its rule set's slot and epoch
    /// lengths. For a schedule `check` accepts, it reads slots and epochs
    /// as the schedule's own `slot_at_ms` and `epoch` do. `None` for a
    /// schedule with no entry, or where the schedule's `epoch` has none at
    /// an entry's activation slot: past u64, or an epoch of 0 in the rule
    /// set in force there, the entry's own when activation slots strictly
    /// increase. A length of 0 that still gives a clock is 1 here: a slot
    /// of 0, which `check` refuses and for which `slot_at_ms` gives no
    /// slot, or an epoch of 0 not in force at its entry's activation slot.
    pub fn of(sched: &chain_tx::schedule::Schedule) -> Option<EpochClock> {
        let mut out = Vec::with_capacity(sched.entries().len());
        for (i, e) in sched.entries().iter().enumerate() {
            let r = sched.rules(i)?;
            out.push(ClockEntry {
                activation_ms: e.activation_time_ms,
                first_slot: e.activation_slot,
                first_epoch: sched.epoch(e.activation_slot)?,
                slot_ms: u64::from(r.slot_ms).max(1),
                slots_per_epoch: u64::from(r.slots_per_epoch).max(1),
            });
        }
        (!out.is_empty()).then_some(EpochClock(out))
    }

    /// `rules`' own clock from time 0, epoch 0, as `Params::lone_schedule`
    /// has it: a test's with no schedule, never a chain's (test-only).
    #[cfg(any(test, feature = "test-clock"))]
    pub fn lone(rules: &Rules) -> EpochClock {
        let e = ClockEntry {
            activation_ms: 0,
            first_slot: 0,
            first_epoch: 0,
            slot_ms: u64::from(rules.slot_ms).max(1),
            slots_per_epoch: u64::from(rules.slots_per_epoch).max(1),
        };
        EpochClock(vec![e])
    }

    /// `epochAt(t)` (4.5).
    pub fn epoch_at(&self, t: u64) -> u64 {
        match self.0.iter().rev().find(|e| e.activation_ms <= t) {
            Some(e) => e.first_epoch.saturating_add((t - e.activation_ms) / e.slot_ms / e.slots_per_epoch),
            None => 0,
        }
    }

    /// `slotAt(t)` (3.4): the slot in progress at time `t` on the clock of
    /// the last entry active by then. At a block's `timeMs`, which is its
    /// slot's start (2.5's `timeMs = slotStart(slot)`), the block's slot.
    /// `None` before entry 0, where 3.4 names no slot, so a clock with no
    /// entry (`EpochClock::default()`) has none at any time: a reader gets
    /// `None`, not a slot counted from 1970. `None` past u64 too.
    pub fn slot_at(&self, t: u64) -> Option<u64> {
        let e = self.0.iter().rev().find(|e| e.activation_ms <= t)?;
        e.first_slot.checked_add((t - e.activation_ms).checked_div(e.slot_ms)?)
    }
}

impl core::ops::Deref for Params {
    type Target = Rules;

    fn deref(&self) -> &Rules {
        &self.rules
    }
}

impl Params {
    /// The rule set `rules`, with no activation day and no epoch clock
    /// (`EpochClock::default()`, epoch 0 at every time). The settle, award,
    /// switch and payout paths that build it read no epoch. Three handlers
    /// read the clock. SERVING_GRANT's signed form (1.17's check 1): with no
    /// clock no anchor is an ended epoch, so it refuses the grant (0x1002)
    /// rather than number epochs from 1970. CHAMPION_RELEASE and
    /// CHAMPION_LIST: with no clock no slot is at the block's time, so each
    /// stops the block. A caller that runs them sets the schedule's clock
    /// (`EpochClock::of`), a test `lone`'s.
    pub fn new(rules: Rules) -> Params {
        Params { epochs: EpochClock::default(), rules, activation_day: 0 }
    }

    /// `new` with the rule set's own clock from time 0 (`EpochClock::lone`):
    /// a test's that runs signed grants, CHAMPION_RELEASE or CHAMPION_LIST
    /// (the handler tests' `run_release` and `rv18_clock`), with no
    /// schedule. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn lone(rules: Rules) -> Params {
        Params { epochs: EpochClock::lone(&rules), ..Params::new(rules) }
    }

    /// Whether `rules` is this rule set: the fee step's `Rules` and the
    /// block's must be one.
    pub fn agrees_with(&self, rules: &Rules) -> bool {
        self.rules == *rules
    }

    /// Rule version 1 (`Rules::v1`), with `networkId` zero and no
    /// activation day: the node sets both.
    pub fn v1() -> Params {
        Params::new(Rules::v1([0; 32]))
    }

    /// Section 7's values of this rule set (7.1, 7.4, 7.5), checked, at
    /// its rule set's settle prices (5.4, `SettleRules::new`); `None` when
    /// they break 3.2's rules, and under `vestRule` 2, whose settle reads
    /// the schedule's day A (`settle_rules_in`). So no settle path runs
    /// rule version 1's release on a rule set that vests linearly.
    pub fn settle_rules(&self) -> Option<chain_econ::daily::SettleRules> {
        if self.rules.is_linear() {
            return None;
        }
        self.settle_rules_with(None)
    }

    /// Section 7's values in either vesting rule, `sched` the schedule the
    /// block runs on: under `vestRule` 2 (D181) the linear rule, with A
    /// and the rule set in force on day A - 1 from the schedule
    /// (`Schedule::linear_from`), never from state, so the activation day
    /// stays a schedule input set at the cut. `None` when the values break
    /// 3.2's rules, or a rule set with `vestRule` 2 has no entry setting it
    /// in `sched`.
    pub fn settle_rules_in(&self, sched: &chain_tx::schedule::Schedule) -> Option<chain_econ::daily::SettleRules> {
        if !self.rules.is_linear() {
            return self.settle_rules_with(None);
        }
        let (from_day, before) = sched.linear_from()?;
        let linear = chain_econ::daily::LinearRule {
            linear: chain_econ::linear::Linear::new(self.vest_divisor).ok()?,
            from_day,
            before: chain_econ::vesting::Vesting::new(before.vest_divisor, before.vest_dust).ok()?,
        };
        self.settle_rules_with(Some(linear))
    }

    /// The rule set's section 7 values and prices with no linear rule, for
    /// what reads only them, never a settle: the read side's next payout
    /// and the switch's prices (`switch_work`).
    pub fn settle_tables(&self) -> Option<chain_econ::daily::SettleRules> {
        self.settle_rules_with(None)
    }

    /// The switch's prices (3.6) at this rule set's table, under `vestRule`
    /// 2 (`linear`) with the entries' reads (`with_vest_entries`, D181):
    /// the step passes the rule set before the switch's, the deletion its
    /// own, as the reference's switch.py reads them.
    pub fn switch_work(&self, linear: bool) -> Option<chain_econ::switch::work::Prices> {
        let p = self.settle_tables()?.switch_work();
        Some(if linear { p.with_vest_entries() } else { p })
    }

    /// The one place section 7's values meet their prices: `SettleValues`
    /// from the rule set, the linear rule `linear`, and the rule set's
    /// settle table.
    fn settle_rules_with(
        &self,
        linear: Option<chain_econ::daily::LinearRule>,
    ) -> Option<chain_econ::daily::SettleRules> {
        let v = chain_econ::daily::SettleValues {
            issuance_start_day: self.issuance_start_day,
            proposer_share_bps: self.proposer_share_bps,
            vesting: chain_econ::vesting::Vesting::new(self.vest_divisor, self.vest_dust).ok()?,
            max_payout_credits: self.max_payout_credits,
            max_settle_credits: self.max_settle_credits,
            payout_credit_fee: self.payout_credit_fee,
            off_roster_settle_days: self.off_roster_settle_days,
            off_roster_work_bps: self.off_roster_work_bps,
            linear,
        };
        // The settle's prices by the rule set's price table (5.4, its rule
        // version's): one match, no wildcard, so a table added later must
        // name its settle prices here. spec_prices'
        // `the_settle_seam_maps_each_rule_set_to_its_own_table` holds each
        // table to its own.
        let prices = match self.rules.price_table {
            chain_tx::rules::PriceTable::V1 => chain_econ::daily::SettlePrices::V1,
            chain_tx::rules::PriceTable::L => chain_econ::daily::SettlePrices::L,
            // Rule version 6 keeps every price of a step rule version 5 runs
            // (P61 1.14, 5.4): the settle's are rule version 1's.
            chain_tx::rules::PriceTable::W1 => chain_econ::daily::SettlePrices::V1,
        };
        chain_econ::daily::SettleRules::new(v, prices).ok()
    }

    /// Rule version 1 on network `network_id` from `activation_day`.
    pub fn v1_at(network_id: chain_tx::hash::B32, activation_day: u32) -> Params {
        Params { activation_day, ..Params::new(Rules::v1(network_id)) }
    }

    /// Rule version 1's values with the later rule versions' operations
    /// open (`Rules::with_later_ops`), with `networkId` zero and no
    /// activation day: the rule set of CHAIN-SPEC's [L] text, which the
    /// tests of those operations and the spec's vectors for them run under.
    /// No block runs it: only tests and chain-fuzz, the one tool, have it
    /// (the `test-clock` feature, chain-tx's `Schedule::new_l`). CI checks
    /// the normal build without chain-fuzz (`cargo check --workspace
    /// --exclude chain-fuzz`).
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_later_ops() -> Params {
        Params::new(Rules::with_later_ops([0; 32]))
    }

    /// A schedule of this rule set alone, entry 0 at slot 0 and time 0,
    /// rule set L's when this is: the clock of a caller that runs blocks
    /// with no chain behind them, tests and the cost bench, which alone
    /// have it (the `test-clock` feature). A chain's schedule is its own
    /// (3.3).
    #[cfg(any(test, feature = "test-clock"))]
    pub fn lone_schedule(&self) -> chain_tx::schedule::Schedule {
        use chain_tx::schedule::{Entry, Schedule};
        let e = vec![Entry::new(self.rules.version, self.rules.params(), 0, 0)];
        match self.rules.rule_set.kind() {
            chain_tx::rules::RuleSetKind::L => Schedule::new_l(e, self.network_id),
            chain_tx::rules::RuleSetKind::V1 => Schedule::new(e, self.network_id),
        }
    }

    /// `with_later_ops` on network `network_id` from `activation_day`.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_later_ops_at(network_id: chain_tx::hash::B32, activation_day: u32) -> Params {
        Params { activation_day, ..Params::new(Rules::with_later_ops(network_id)) }
    }
}

/// What a block gives execution besides state: its height and time, the
/// rule values in force, the committed TDH lists (`tdh`), and the block's
/// entry-change ordinal, one for the whole block (P61 1.16: system work's
/// entry changes first, then each transaction's).
#[derive(Clone, Copy)]
pub struct Env<'a> {
    pub block: Block,
    pub params: &'a Params,
    pub tdh: &'a dyn crate::tdh::TdhInputs,
    pub entry_ordinal: &'a crate::EntryOrdinal,
}

/// The block a transaction or a queue item runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub height: u64,
    /// The block's slot start time in ms: `tau` in P40, the time every
    /// window and expiry is judged at.
    pub time_ms: u64,
}

impl Block {
    /// The block's cycle day, `tau div 86,400,000` (CHAIN-SPEC 2.1). `None`
    /// past uint32, some 11 million years on.
    pub fn cycle_day(&self) -> Option<u32> {
        u32::try_from(self.time_ms / DAY_MS).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 4.5's `epochAt` on 6529 AI's vectors' clock: 30-second
    /// slots, 8 an epoch from genesis, then 16 from a later entry; 0
    /// before genesis. A schedule's clock reads its own epochs.
    #[test]
    fn the_epoch_clock() {
        let (g, later) = (G, LATER);
        let c = two_entries();
        let at = |t: u64| c.epoch_at(t);
        assert_eq!((at(0), at(g - 1), at(g), at(g + 239_999), at(g + 240_000)), (0, 0, 0, 0, 1));
        assert_eq!((at(later - 1), at(later)), (146_299, 146_300));
        assert_eq!((at(later + 479_999), at(later + 480_000)), (146_300, 146_301));
        assert_eq!((at(1_832_198_400_000), at(1_832_198_400_000 - 7 * DAY_MS)), (146_480, 144_140));
        assert_eq!(EpochClock::default().epoch_at(g), 0);
        assert!(EpochClock::new(vec![c.0[1], c.0[0]]).is_none());
        let p = Params::lone(Rules::v1([3; 32]));
        let sched = p.lone_schedule();
        let of = EpochClock::of(&sched).unwrap();
        assert_eq!(of, p.epochs);
        // `new` has no clock: epoch 0 whenever.
        assert_eq!(Params::new(Rules::v1([3; 32])).epochs, EpochClock::default());
        for t in [0, 29_999, 30_000, 7 * DAY_MS + 1, 400 * DAY_MS] {
            assert_eq!(of.epoch_at(t), sched.epoch(sched.slot_at_ms(t).unwrap()).unwrap(), "{t}");
        }
    }

    /// 6529 AI's vectors' genesis, and their later entry's activation.
    const G: u64 = 1_797_000_000_000;
    const LATER: u64 = 1_832_112_000_000;

    /// The clock of `the_epoch_clock`: 30-second slots, 8 an epoch from
    /// `G`, then 16 from `LATER`, whose activation slot 3.4's rule 4 gives,
    /// 35,112,000,000 ms after `G` at 30,000 ms a slot: 1,170,400, the
    /// first of epoch 146,300.
    fn two_entries() -> EpochClock {
        EpochClock::new(vec![
            ClockEntry { activation_ms: G, first_slot: 0, first_epoch: 0, slot_ms: 30_000, slots_per_epoch: 8 },
            ClockEntry {
                activation_ms: LATER,
                first_slot: 1_170_400,
                first_epoch: 146_300,
                slot_ms: 30_000,
                slots_per_epoch: 16,
            },
        ])
        .unwrap()
    }

    /// 3.4's `slotAt(t)`: the slot whose start is a block's `timeMs` (2.5),
    /// and the slot in progress between starts; at each entry's activation
    /// its own first slot, and at an epoch's last slot the slot before the
    /// next epoch's first. Before entry 0 there is no slot, and a clock with
    /// no entry has none at any time.
    #[test]
    fn the_slot_clock() {
        let c = two_entries();
        let at = |t: u64| c.slot_at(t);
        // Before the activation: none, whatever the time.
        assert_eq!((at(0), at(G - 1)), (None, None));
        assert_eq!(EpochClock::default().slot_at(G), None);
        assert_eq!(EpochClock::default().slot_at(u64::MAX), None);
        // The activation boundary: slot 0 starts at G.
        assert_eq!((at(G), at(G + 29_999), at(G + 30_000)), (Some(0), Some(0), Some(1)));
        // Epoch 0's last slot, 7, and epoch 1's first, 8.
        let last = G + 7 * 30_000;
        assert_eq!((at(last), c.epoch_at(last)), (Some(7), 0));
        assert_eq!((at(last + 30_000), c.epoch_at(last + 30_000)), (Some(8), 1));
        // The later entry's activation: its own first slot, the slot after
        // the earlier clock's last.
        assert_eq!((at(LATER - 1), at(LATER)), (Some(1_170_399), Some(1_170_400)));
        assert_eq!(c.epoch_at(LATER), 146_300);
        // Epoch 146,300's last slot on the later clock's 16 an epoch.
        let last = LATER + 15 * 30_000;
        assert_eq!((at(last), c.epoch_at(last)), (Some(1_170_415), 146_300));
        assert_eq!((at(last + 30_000), c.epoch_at(last + 30_000)), (Some(1_170_416), 146_301));
        // A later entry with shorter slots counts on its own clock, not the
        // first's: 10 slots of 100 ms, then slots of 50 ms from slot 10.
        let short = EpochClock::new(vec![
            ClockEntry { activation_ms: 1_000, first_slot: 0, first_epoch: 0, slot_ms: 100, slots_per_epoch: 5 },
            ClockEntry { activation_ms: 2_000, first_slot: 10, first_epoch: 2, slot_ms: 50, slots_per_epoch: 5 },
        ])
        .unwrap();
        let at = |t: u64| short.slot_at(t);
        assert_eq!((at(999), at(1_000), at(1_999), at(2_000), at(2_049)), (None, Some(0), Some(9), Some(10), Some(10)));
        assert_eq!((at(2_050), at(2_100), at(2_250)), (Some(11), Some(12), Some(15)));
        // Past u64: none.
        let far = EpochClock::new(vec![ClockEntry {
            activation_ms: 0,
            first_slot: u64::MAX,
            first_epoch: 0,
            slot_ms: 1,
            slots_per_epoch: 1,
        }])
        .unwrap();
        assert_eq!((far.slot_at(0), far.slot_at(1)), (Some(u64::MAX), None));
        // A later entry's first slot may not go back.
        let back = |first_slot| ClockEntry { first_slot, ..c.0[1] };
        assert!(EpochClock::new(vec![c.0[0], back(0)]).is_none());
        assert!(EpochClock::new(vec![ClockEntry { first_slot: 1, ..c.0[0] }, back(0)]).is_none());
    }

    /// `new` takes a later entry only where the clock before it is (3.4):
    /// activated later, at one of the earlier entry's epoch starts, its first
    /// slot the earlier clock's slot then (rule 4, exactly) and its first
    /// epoch that slot's epoch (`epochStart`), both on the earlier entry's
    /// lengths. Anything else is refused, a clock whose sums pass u64, or
    /// with a length of 0, among them, and nothing panics.
    #[test]
    fn a_later_entry_starts_where_the_clock_before_it_is() {
        let c = two_entries();
        let (e0, e1) = (c.0[0], c.0[1]);
        let with = |e: ClockEntry| EpochClock::new(vec![e0, e]);
        // Rule 4 exactly: 35,112,000,000 ms of 30,000 ms slots, 1,170,400.
        assert!(with(e1).is_some());
        for first_slot in [0, 1_170_399, 1_170_401, u64::MAX] {
            assert!(with(ClockEntry { first_slot, ..e1 }).is_none(), "first slot {first_slot}");
        }
        // epochStart: 1,170,400 slots of 8 an epoch, 146,300, not the later
        // entry's 16.
        for first_epoch in [0, 73_150, 146_299, 146_301] {
            assert!(with(ClockEntry { first_epoch, ..e1 }).is_none(), "first epoch {first_epoch}");
        }
        // Any epoch start of the earlier clock: 8 slots after LATER, slot
        // 1,170,408, the first of epoch 146,301. Not a slot start inside an
        // epoch: slot 1,170,401 is the second of epoch 146,300.
        let next = ClockEntry { activation_ms: LATER + 240_000, first_slot: 1_170_408, first_epoch: 146_301, ..e1 };
        assert!(with(next).is_some());
        assert!(with(ClockEntry { activation_ms: LATER + 30_000, first_slot: 1_170_401, ..e1 }).is_none());
        // Never between two slot starts, at the earlier activation or
        // before it.
        assert!(with(ClockEntry { activation_ms: LATER + 1, ..e1 }).is_none());
        assert!(with(ClockEntry { activation_ms: G, first_slot: 0, first_epoch: 0, ..e1 }).is_none());
        assert!(EpochClock::new(vec![e1, e0]).is_none());
        // The earlier entry's lengths, whatever the later's: 1,000 ms of
        // 100 ms slots, 5 an epoch, is slot 10 and epoch 2.
        let first =
            ClockEntry { activation_ms: 1_000, first_slot: 0, first_epoch: 0, slot_ms: 100, slots_per_epoch: 5 };
        let later = |slot_ms, slots_per_epoch| ClockEntry {
            activation_ms: 2_000,
            first_slot: 10,
            first_epoch: 2,
            slot_ms,
            slots_per_epoch,
        };
        assert!(EpochClock::new(vec![first, later(50, 5)]).is_some());
        assert!(EpochClock::new(vec![first, later(200, 2)]).is_some());
        assert!(EpochClock::new(vec![first, ClockEntry { first_slot: 20, first_epoch: 4, ..later(50, 5) }]).is_none());
        // A length of 0 in the earlier entry: refused, not a division by 0.
        assert!(EpochClock::new(vec![ClockEntry { slot_ms: 0, ..e0 }, e1]).is_none());
        assert!(EpochClock::new(vec![ClockEntry { slots_per_epoch: 0, ..e0 }, e1]).is_none());
        // Past u64: refused, not wrapped to 0.
        let top =
            ClockEntry { activation_ms: 0, first_slot: u64::MAX - 1, first_epoch: 0, slot_ms: 1, slots_per_epoch: 1 };
        let after =
            |activation_ms, first_slot, first_epoch| ClockEntry { activation_ms, first_slot, first_epoch, ..top };
        assert!(EpochClock::new(vec![top, after(1, u64::MAX, 1)]).is_some());
        assert!(EpochClock::new(vec![top, after(2, 0, 2)]).is_none());
        let top = ClockEntry { first_slot: 0, first_epoch: u64::MAX, ..top };
        assert!(EpochClock::new(vec![top, after(1, 1, 0)]).is_none());
    }

    /// A schedule's clock reads slots as the schedule does: each entry's
    /// activation slot, and `slot_at` agreeing with `Schedule::slot_at_ms`
    /// at every boundary, over a schedule of two entries whose second sets
    /// its own slot length.
    #[test]
    fn a_schedule_s_clock_reads_its_slots() {
        use chain_tx::schedule::{rule_entry, Entry, Schedule};
        let net = [0x65; 32];
        let start = 20_770 * DAY_MS;
        let first = vec![Entry::new(1, Rules::v1(net).params(), 0, start)];
        // The second entry at the slot the first's clock gives its day, with
        // slotMs (0x0101) 60,000: 3.4 needs nothing more for a new length.
        let at = rule_entry(&Schedule::new(first.clone(), net), 2, Some(20_771)).unwrap();
        let longer = vec![(0x0101, 60_000u32.to_be_bytes().to_vec())];
        let second = Entry::new(2, longer, at.activation_slot, at.activation_time_ms);
        let sched = Schedule::new(vec![first[0].clone(), second.clone()], net);
        assert_eq!((sched.rules(0).unwrap().slot_ms, sched.rules(1).unwrap().slot_ms), (30_000, 60_000));
        let c = EpochClock::of(&sched).unwrap();
        assert_eq!(c.0.iter().map(|e| e.first_slot).collect::<Vec<_>>(), vec![0, second.activation_slot]);
        assert!(second.activation_slot > 0);
        let (a, t1) = (second.activation_slot, second.activation_time_ms);
        let ts = [0, start - 1, start, start + 29_999, start + 30_000, t1 - 1, t1, t1 + 1, t1 + 30_000];
        for t in ts.into_iter().chain([t1 + 59_999, t1 + 60_000, t1 + 7 * DAY_MS]) {
            assert_eq!(c.slot_at(t), sched.slot_at_ms(t), "{t}");
        }
        // The second entry's own length: 30,000 ms in is still its first
        // slot, 60,000 ms in its second.
        assert_eq!(
            (c.slot_at(t1 - 1), c.slot_at(t1 + 30_000), c.slot_at(t1 + 60_000)),
            (Some(a - 1), Some(a), Some(a + 1))
        );
        for s in [0, 1, a - 1, a, a + 1, a + 2] {
            let t = sched.slot_start_ms(s).unwrap();
            assert_eq!(c.slot_at(t), Some(s), "slot {s} at its start");
        }
    }

    #[test]
    fn params_are_the_rule_set_and_the_activation_day() {
        let net = [0x65; 32];
        let rules = Rules::v1(net);
        let p = Params::new(rules.clone());
        assert!(p.agrees_with(&rules));
        assert_eq!(p.activation_day, 0);
        assert!(Params { activation_day: 20_769, ..p.clone() }.agrees_with(&rules), "not a rule value");
        assert_eq!(Params::v1_at(net, 20_769), Params { activation_day: 20_769, ..p.clone() });
        // It reads as its Rules: every value has one source.
        assert_eq!((p.network_id, p.min_pending_amount, p.senior_days), (net, rules.min_pending_amount, 2));
        assert_eq!(p.system_work_ru(), rules.system_work_ru());
        // Another rule set, or another network, is not this one.
        assert!(!Params::new(Rules { max_merged_aliases: 4, ..rules.clone() }).agrees_with(&rules));
        assert!(!Params::new(Rules { state_ru_per_byte: 8, ..rules.clone() }).agrees_with(&rules));
        assert!(!Params::v1().agrees_with(&rules), "network zero");
    }

    #[test]
    fn rule_version_1() {
        // CHAIN-SPEC §3.2's table, as chain-tx's Rules::v1 has
        // it: the values execution reads (systemWorkBps 1,000 since the
        // re-price).
        let p = Params::v1();
        assert_eq!((p.max_session_keys, p.max_grants), (64, 256));
        assert_eq!(p.handle_cooldown_ms, 2_592_000_000);
        assert_eq!((p.state_ru_per_byte, p.nonce_window), (50, 16));
        assert_eq!((p.max_wallets_per_identity, p.system_chunk_items), (16, 1_024));
        assert_eq!((p.txs_max_ru(), p.system_work_bps, p.system_work_ru()), (20_000_000, 1_000, 2_000_000));
        assert_eq!((p.max_ratings_per_rater, p.tdh_apply_from_ms), (4_096, 7_200_000));
        assert_eq!(p.pending_expiry_ms, 2_592_000_000);
        assert_eq!((p.max_pending_per_sender, p.max_pending_per_recipient), (64, 64));
        assert_eq!(p.min_pending_amount, 10u128.pow(18));
        assert_eq!(p.version, 1);
        // CHAIN-SPEC 1.3: one operation, an address account's
        // transfer to an address, credited at once. The [L] set keeps every
        // value and opens the later operations.
        assert_eq!(p.ops, vec![(chain_tx::ops::code::BALANCE_TRANSFER, 1)]);
        assert_eq!(p.principal_zero_only_ops, vec![chain_tx::ops::code::BALANCE_TRANSFER]);
        assert_eq!(p.transfer_recipient_kinds, vec![chain_tx::ops::RECIPIENT_ADDRESS]);
        assert!(!p.transfer_memo && !p.pending_credits && !p.fees_vest);
        let l = Params::with_later_ops();
        assert!(l.pending_credits && l.transfer_memo && l.ops.len() > 1);
        let narrowed = Rules {
            ops: p.ops.clone(),
            principal_zero_ops: p.principal_zero_ops.clone(),
            principal_zero_only_ops: p.principal_zero_only_ops.clone(),
            transfer_recipient_kinds: p.transfer_recipient_kinds.clone(),
            transfer_memo: false,
            pending_credits: false,
            rule_set: chain_tx::rules::RuleSet::for_tests(chain_tx::rules::RuleSetKind::V1),
            price_table: chain_tx::rules::PriceTable::V1,
            fault_exclusion_from: 0,
            safety_exclusion: 0,
            system_work_bps: 1_000,
            padded_vote_bytes: 466,
            ..l.rules.clone()
        };
        assert_eq!(
            narrowed, p.rules,
            "the definition fields and price table, the exclusions, the system budget and paddedVoteBytes alone differ"
        );
        assert_eq!((l.fault_exclusion_from, l.safety_exclusion), (1, 1));
        // draft B: rule version 1's system budget is 1,000 bps of the
        // block's work, rule set L's keeps 250.
        assert_eq!(l.system_work_bps, 250);
        // draft D: rule version 1's padded vote is 466 bytes, one Tor cell
        // of data after the transport's framing; rule set L keeps 498.
        assert_eq!((p.padded_vote_bytes, l.padded_vote_bytes), (466, 498));
        assert_eq!(
            Params::with_later_ops_at([5; 32], 9),
            Params { activation_day: 9, ..Params::new(Rules::with_later_ops([5; 32])) }
        );
        assert_eq!((p.recovery_delay_ms, p.policy_delay_ms), (2_592_000_000, 172_800_000));
        assert_eq!((p.max_proposal_ms, p.max_open_proposals), (2_592_000_000, 20));
        assert_eq!((p.senior_days, p.keep_wait_ms, p.max_merged_aliases), (2, 604_800_000, 8));
        assert_eq!((p.network_id, p.activation_day), ([0; 32], 0));
        // draft E's section 8 keys, 0x0406 to 0x040A, carried as every rule
        // value is: maxRosterKeys, rosterFixMs (22:00 UTC),
        // faultWindowDays, incidentLadder and faultExclusionFrom, which
        // rule version 1 launches at 0, as safetyExclusion (draft C: no
        // exclusion at launch, 7.4).
        assert_eq!((p.max_roster_keys, p.roster_fix_ms, p.fault_window_days), (13_796, 79_200_000, 5));
        let l = p.incident_ladder;
        assert_eq!((l.first, l.second, l.third, l.lookback_days, l.margin_days), (30, 365, 1_461, 730, 7));
        assert_eq!((p.fault_exclusion_from, p.safety_exclusion), (0, 0));
    }

    #[test]
    fn the_cycle_day_is_tau_div_a_day() {
        let at = |time_ms| Block { height: 1, time_ms }.cycle_day();
        assert_eq!(at(0), Some(0));
        assert_eq!(at(DAY_MS - 1), Some(0));
        assert_eq!(at(DAY_MS), Some(1));
        assert_eq!(at(1_794_445_260_000), Some(20_769));
        assert_eq!(at(u64::from(u32::MAX) * DAY_MS), Some(u32::MAX));
        assert_eq!(at((u64::from(u32::MAX) + 1) * DAY_MS), None);
    }
}
