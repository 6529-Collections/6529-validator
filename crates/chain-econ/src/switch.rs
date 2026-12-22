//! CHAIN-SPEC 3.6, the switch to $6529, its pure parts (the network
//! draft A, with move 4's off-roster list): the switch step's
//! bounds, price and stop of the settle, and the deletion's cursor, its
//! five phases unit by unit, each unit's price and the block's cut. The
//! caller, chain-exec, reads what a unit needs through `View` and writes
//! what it returns.
//!
//! From rule version 18 the deletion also takes the delivery jobs that
//! hold the retired asset (P61 1.31, "At the switch to $6529";
//! the draft rules, lines 15896-15924 and 40108-40117): phase
//! 5 meets their DELIVERY_JOB_END items, and phase 7, JOBS, after phase 5
//! and after the pools' phase 6, walks the outbox's indexes below
//! SwitchJobs' `jobsTo` (0x0925), one index a unit. SwitchJobs is read
//! once in each block phase 7 runs, at the block's start or in the unit
//! that opens phase 7.
//!
//! From rule version 19 a rule set that runs pools (P61 "Pools"; 3.6's
//! phase 6) has phase 6, POOLS, after phase 5: one position, 0, the assets
//! numbered between $fake6529 and $6529, each pool share's pool losing its
//! reserve of the retired asset. Whether it does is no CurrencySwitch
//! field: the caller sets `Cursor::pools` from the rule set in force, and
//! without it phase 6 has no position.
//!
//! ```text
//! CurrencySwitch = (bytes32 retired, uint32 day, uint8 phase, uint64 next, uint64 sub,
//!                   uint64 subEnd, bytes32 subject, uint32 fromDay, uint32 accounts,
//!                   uint64 principals, uint64 addresses, uint64 queueFrom, uint64 queueTo,
//!                   uint32 offAccounts)
//! ```
//!
//! **What chain-exec calls.**
//! - At the switch entry's activation slot, after the entry is appended
//!   and before the slot's epoch processing (5.1), outside the system
//!   budget: `switch_cursor` for the cursor it writes, from what it read
//!   before the step (`StepIn`), and `step_work_at` for its price. The step's
//!   writes are its own: every open FeeShare deleted (7.3's walk from
//!   `FeeShares.oldestSlot`) and FeeShares at rest; FEE_POOL's and
//!   FORFEIT_POOL's retired balances deleted; each fee resource's
//!   FeeMarket at its `minBaseFee` in the new rule set; the settle and
//!   the best-effort walk stopped as `settle_stop` gives: SettleCursor, a
//!   walk's later DaySplits and its SettleRange, OffRosterWalk's `left`;
//!   `Asset[$6529]` (`chain_tx::ids::asset_6529`) with its ASSET number;
//!   every amount deleted added to the retired asset's `burned`.
//! - While CurrencySwitch exists, as system work's first step (5.1):
//!   `block_at` for the block's units within the system budget and
//!   `systemChunkItems`, then each unit's `Action` written in order, the
//!   amounts it deletes added to the retired asset's `burned`, and the
//!   cursor after the block written, or CurrencySwitch deleted when it is
//!   `None`. No settle starts and the best-effort walk takes no account
//!   while CurrencySwitch exists (7.5, `daily::off_unit_may_start`).
//! - When an account joins the settle's list while CurrencySwitch exists,
//!   it keeps its off-roster place (`daily::listing_leaves_off_roster`):
//!   phase 2 walks the off-roster list by position, so no place may move
//!   under it (vector `switchRejoin`).
//! - From rule version 18, when the rule set before the switch registers
//!   the outbox, the switch step writes SwitchJobs with `jobsTo`,
//!   OutboxState's `count` as the step reads it, one read more (3.6 step
//!   6). At `count` 0 the record is all zero, so it is not stored (4.1)
//!   and phase 7 has no position; the step still reads OutboxState, 3,700.
//!   CurrencySwitch keeps its fields: the cursor read from it takes
//!   `jobs_to` from SwitchJobs, 0 when there is none. Phase 7 is the last
//!   phase, so SwitchJobs is deleted with CurrencySwitch, once the walk
//!   passes its last position.
//!
//! Each unit reads the state the units before it in the block left. A
//! day's AwardDay, an account's list, a queue bucket's count and an item's
//! Pending are each read by the unit that writes them, or by no later one,
//! so `View` gives them as at the block's start. A job's DeliveryJob is
//! read by every unit that names the job, and a block's units can name one
//! job twice (phase 5 through its item, then phase 7 through its index):
//! a job an earlier unit of the block deleted reads as gone to the units
//! after it, which `block_at` tracks itself (`job_there`). No unit writes
//! a DeliveryJob but to delete it, so no job appears within a block.
//! EntryJobs, which the deletion keeps, reads the same to every unit;
//! which jobs a unit deletes, the caller reads as it writes.

use crate::daily::{OffRosterWalk, SettleCursor};

/// A 32-byte word: an asset id, an account, a key id.
pub type B32 = [u8; 32];

const ZERO: B32 = [0; 32];

/// The deletion's phases, in their order (3.6). Phase 6, POOLS, from rule
/// version 19, has its one position in a rule set that runs pools
/// (`Cursor::pools`). Phase 7, JOBS, from rule version 18, has one where
/// SwitchJobs holds a `jobsTo` above 0.
pub const PHASE_AWARD_DAYS: u8 = 1;
pub const PHASE_BUCKETS: u8 = 2;
pub const PHASE_PRINCIPALS: u8 = 3;
pub const PHASE_ADDRESSES: u8 = 4;
pub const PHASE_PENDING: u8 = 5;
pub const PHASE_POOLS: u8 = 6;
pub const PHASE_JOBS: u8 = 7;

/// The holder kinds the deletion's units delete (1.6).
pub const H_PRINCIPAL: u8 = 1;
pub const H_ADDRESS: u8 = 2;
pub const H_UNVESTED: u8 = 3;
pub const H_FEE_ACCRUAL: u8 = 4;
pub const H_PENDING: u8 = 15;
pub const H_CLAIMABLE: u8 = 27;
/// Phase 6's: a pool's reserves, the holder its poolId (rule version 19).
pub const H_POOL_RESERVE: u8 = 23;

/// The number kinds phases 3 and 4 walk (1.6).
pub const NUM_PRINCIPAL: u8 = 1;
pub const NUM_ADDRESS: u8 = 3;
/// The number kind phase 6 walks: ASSET (1.6).
pub const NUM_ASSET: u8 = 2;
/// An Asset record's kind for a pool's share, whose `controller` is its
/// pool (rule version 19, "Pools").
pub const ASSET_KIND_LP: u8 = 4;
/// Phase 6's first ASSET number: 1 is $fake6529's own.
pub const FIRST_POOLS_NUMBER: u64 = 2;

/// The days after S the last pending credit made before the switch can be
/// due in: `pendingExpiryMs` is at most 365 days (3.2), so `queueTo` is S +
/// 365.
pub const QUEUE_SPAN_DAYS: u64 = 365;

/// $6529's Asset record (1.6, 3.6 step 5): 1 NATIVE, 18 decimals, the cap,
/// none issued or burned, no controller.
pub const ASSET_KIND_NATIVE: u8 = 1;
pub const ASSET_DECIMALS: u8 = 18;
pub const ASSET_6529_SYMBOL: &str = "$6529";

/// The switch's work (3.6), in RU: each unit its reads as 7.5 counts them,
/// at 5.4's read price in rule version 1 (3,700 a read,
/// `daily::work::from_reads`) and at the 9 November 500 under rule set L
/// (the reference's `prices.L_PRICES`' 13 switch rows).
/// Every function here takes the rule set's prices.
///
/// **No other way to a table**, as for the settle's (`daily::work`): the
/// two tables (`V1`, `L` below) are private to this module, reached only
/// by their rule set through `Prices::of(SettlePrices)`, which only
/// `SettleRules::new` calls. So the settle rules carry the switch's table
/// of the same rule set as the settle's (`SettleRules::switch_work`), and
/// chain-exec reads it there: one seam, `SettlePrices`, picks both.
/// `Prices`'s fields are private with getters, so no code outside this
/// module builds a `Prices` or changes a price, and the tests name the
/// tables as `Prices::V1` and `Prices::L`, under `cfg(test)` or the
/// `test-values` feature only.
///
/// Assumption: as for the settle's tables, the compiler holds this in every
/// normal build; a build of test targets turns `test-values` on across its
/// graph, and chain-tx's no_bare_prices scan is the check there.
pub mod work {
    use crate::daily::work::{from_reads, VEST_READ_RU};
    use crate::daily::SettlePrices;

    /// Rule version 1's table, at the cold read price: 37,000 for the step
    /// and 3,700 a share; the deletion's units at 3,700 a read. Private:
    /// reached only through `Prices::of(SettlePrices::V1)`.
    const V1: Prices = Prices {
        switch: from_reads(5_000, 0),
        switch_share: from_reads(500, 0),
        block: from_reads(1_000, 0),
        open_day: from_reads(500, 0),
        key_index: from_reads(1_000, 0),
        open_account: from_reads(1_000, 0),
        own_bucket: from_reads(1_500, 0),
        key_bucket: from_reads(2_000, 0),
        number: from_reads(1_500, 0),
        open_queue: from_reads(500, 0),
        queue_item: from_reads(500, 0),
        pending_check: from_reads(1_000, 0),
        pending_delete: from_reads(1_000, 0),
        vest_entries: VEST_READ_RU,
        switch_jobs: from_reads(500, 0),
        entry_jobs: from_reads(500, 0),
        absent: 2_400,
        job: from_reads(1_000, 0),
        open_pools: from_reads(500, 0),
        asset_number: from_reads(1_000, 0),
        share: from_reads(500, 0),
    };

    /// Rule set L's table, the 9 November prices. Private: reached only
    /// through `Prices::of(SettlePrices::L)`.
    const L: Prices = Prices {
        switch: 5_000,
        switch_share: 500,
        block: 1_000,
        open_day: 500,
        key_index: 1_000,
        open_account: 1_000,
        own_bucket: 1_500,
        key_bucket: 2_000,
        number: 1_500,
        open_queue: 500,
        queue_item: 500,
        pending_check: 1_000,
        pending_delete: 1_000,
        vest_entries: 500,
        switch_jobs: 500,
        entry_jobs: 500,
        absent: 500,
        job: 1_000,
        open_pools: 500,
        asset_number: 1_000,
        share: 500,
    };

    /// The switch's prices in one rule set: always one of the two tables,
    /// whole. Read through the getters of the same names.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Prices {
        /// The switch step: FeeShares, the two pools, SettleCursor, the
        /// retired Asset, ASSET's NumberCounter and $6529's IdToNumber, the
        /// PRINCIPAL and ADDRESS NumberCounter records, and Queue; and each
        /// open FeeShare it deletes.
        switch: u64,
        switch_share: u64,
        /// The deletion in a block: CurrencySwitch and the retired Asset.
        block: u64,
        /// Phase 1: opening a day, its AwardDay; a KeyDayAt index and its
        /// KeyDay.
        open_day: u64,
        key_index: u64,
        /// Phase 2: opening an account, SettleAccountAt and SettleAccount;
        /// an own bucket's Bucket and two balances; a key bucket's, with its
        /// BucketAt.
        open_account: u64,
        own_bucket: u64,
        key_bucket: u64,
        /// Phases 3 and 4: NumberToId and two balances.
        number: u64,
        /// Phase 5: opening a queue bucket, its QueueBucket; a QueueItem; a
        /// PENDING_EXPIRE item's Pending and held balance; the two
        /// PendingCount records, when it deletes.
        open_queue: u64,
        queue_item: u64,
        pending_check: u64,
        pending_delete: u64,
        /// 7.4 under `vestRule` 2 (D181, the draft rules lines 47137-47139 at
        /// the reference): phase 2's read and delete of a bucket's
        /// VestEntries, with its UNVESTED balance, and the step's of
        /// ForfeitEntries, with FORFEIT_POOL; 5,200 in rule version 1, the
        /// reference's `switch.WORK_VEST_ENTRIES`.
        vest_entries: u64,
        /// From rule version 18 (P61 1.31; 3.6's step 6 and work table,
        /// the draft rules, lines 39947-39953 and 40170-40183 in
        /// draft C): the switch step's read of OutboxState, and SwitchJobs,
        /// read once in each block phase 7 runs, at the block's start or in
        /// the unit that opens phase 7; an outbox index's EntryJobs; a
        /// record read absent, 5.4's 2,400 in rule version 1 (500 under
        /// rule set L, as its other reads), an index's EntryJobs or the
        /// DeliveryJob of a job that is gone; and a job that exists, of
        /// either asset, its DeliveryJob and escrow. A DELIVERY_JOB_END
        /// item met in phase 5 prices its jobs the same: class 1 JOBS its
        /// entry's EntryJobs and each job listed, class 2 CLAIM_END the job
        /// it names. Rule set L registers no outbox, so it writes no
        /// SwitchJobs and meets no DELIVERY_JOB_END item.
        switch_jobs: u64,
        entry_jobs: u64,
        absent: u64,
        job: u64,
        /// From rule version 19 (P61 "Pools"; 3.6's work table), phase 6:
        /// opening it, $6529's IdToNumber; an ASSET number, its NumberToId
        /// and Asset; a pool's share, its pool's reserve of the retired
        /// asset.
        open_pools: u64,
        asset_number: u64,
        share: u64,
    }

    impl Prices {
        /// The table `p` names, by an exhaustive match. Visible to
        /// chain-econ alone, where `SettleRules::new` is its one caller.
        pub(crate) const fn of(p: SettlePrices) -> Prices {
            match p {
                SettlePrices::V1 => V1,
                SettlePrices::L => L,
            }
        }

        /// Rule version 1's table by name, for tests only: this crate's
        /// (`cfg(test)`) and those that turn on `test-values`, which only a
        /// dev-dependency does.
        #[cfg(any(test, feature = "test-values"))]
        pub const V1: Prices = Prices::of(SettlePrices::V1);
        /// Rule set L's table by name, for tests only, as `V1`.
        #[cfg(any(test, feature = "test-values"))]
        pub const L: Prices = Prices::of(SettlePrices::L);

        /// The fields' getters, each documented at its field.
        pub const fn switch(&self) -> u64 {
            self.switch
        }
        pub const fn switch_share(&self) -> u64 {
            self.switch_share
        }
        pub const fn block(&self) -> u64 {
            self.block
        }
        pub const fn open_day(&self) -> u64 {
            self.open_day
        }
        pub const fn key_index(&self) -> u64 {
            self.key_index
        }
        pub const fn open_account(&self) -> u64 {
            self.open_account
        }
        pub const fn own_bucket(&self) -> u64 {
            self.own_bucket
        }
        pub const fn key_bucket(&self) -> u64 {
            self.key_bucket
        }
        pub const fn number(&self) -> u64 {
            self.number
        }
        pub const fn open_queue(&self) -> u64 {
            self.open_queue
        }
        pub const fn queue_item(&self) -> u64 {
            self.queue_item
        }
        pub const fn pending_check(&self) -> u64 {
            self.pending_check
        }
        pub const fn pending_delete(&self) -> u64 {
            self.pending_delete
        }
        pub const fn vest_entries(&self) -> u64 {
            self.vest_entries
        }
        pub const fn switch_jobs(&self) -> u64 {
            self.switch_jobs
        }
        pub const fn entry_jobs(&self) -> u64 {
            self.entry_jobs
        }
        pub const fn absent(&self) -> u64 {
            self.absent
        }
        pub const fn job(&self) -> u64 {
            self.job
        }
        pub const fn open_pools(&self) -> u64 {
            self.open_pools
        }
        pub const fn asset_number(&self) -> u64 {
            self.asset_number
        }
        pub const fn share(&self) -> u64 {
            self.share
        }

        /// The table under `vestRule` 2 (D181, the draft rules lines
        /// 47137-47139; the reference's `switch.py`):
        /// the switch step reads and deletes ForfeitEntries with
        /// FORFEIT_POOL, and each bucket's unit of phase 2 its VestEntries
        /// with its UNVESTED balance, `vest_entries` more each. So
        /// `step_work_at`, `Cursor::unit_at`, `block_at` and `size_at` at
        /// this table price the deletion of a chain whose rule set in force
        /// has `vestRule` 2. Every other unit is as it was.
        ///
        /// Assumption: the reference prices the step's read by the rule set
        /// before the switch and the deletion's by the rule set in force.
        /// The two agree on every chain where `vestRule` 2 came before the
        /// switch's entry, since `vestRule` never falls (3.2); the caller
        /// takes the step's table from the rule set before the switch.
        pub const fn with_vest_entries(self) -> Prices {
            Prices {
                switch: self.switch + self.vest_entries,
                own_bucket: self.own_bucket + self.vest_entries,
                key_bucket: self.key_bucket + self.vest_entries,
                ..self
            }
        }
    }
}

/// The switch step's price at a rule set's prices `p`: `p.switch()` and
/// `p.switch_share()` for each open FeeShare it deletes. In rule version 1
/// 37,000 and 3,700 a share, 96,200 RU at launch's 16; rule set L's
/// 5,000, 500 and 13,000.
pub fn step_work_at(open_shares: u64, p: &work::Prices) -> u64 {
    p.switch() + p.switch_share() * open_shares
}

/// The deletion's cursor, as CurrencySwitch holds it, and from rule
/// version 18 phase 7's bound, which SwitchJobs holds beside it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    /// The retired asset's id, $fake6529's.
    pub retired: B32,
    /// S, the switch day.
    pub day: u32,
    /// The position: its phase, and in it a day, an account index, a
    /// number or a queue bucket.
    pub phase: u8,
    pub next: u64,
    /// Within the position: the next index to run, the position's count,
    /// read by its first unit, and in phase 2 its account.
    pub sub: u64,
    pub sub_end: u64,
    pub subject: B32,
    /// The bounds the switch step fixed.
    pub from_day: u32,
    pub accounts: u32,
    pub principals: u64,
    pub addresses: u64,
    pub queue_from: u64,
    pub queue_to: u64,
    /// The off-roster list's length at the switch (7.5, draft B): phase 2's
    /// positions from `accounts` up, one an off-roster account.
    pub off_accounts: u32,
    /// From rule version 18, SwitchJobs' `jobsTo` (0x0925): phase 7's
    /// positions, the outbox's indexes below it. It is no field of
    /// CurrencySwitch, which keeps its own: the switch step writes it in
    /// its own record when the outbox exists, and the caller reads it
    /// beside the cursor; 0 when there is none, and phase 7 then has no
    /// position.
    pub jobs_to: u64,
    /// From rule version 19, whether the rule set in force runs pools (P61
    /// "Pools"), so phase 6 has its one position. No field of
    /// CurrencySwitch either: the caller sets it from the rule set before
    /// it walks. Read from a record it is `false`, and phase 6 has none.
    pub pools: bool,
}

/// What the switch step reads before it writes (3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepIn {
    /// The currencyAsset of the rule set before the entry, $fake6529's id.
    pub retired: B32,
    /// S: the entry's day, `T_S / 86,400,000`.
    pub day: u32,
    /// SettleCursor's `finishedDay` and `accounts`, and OffRosterWalk's
    /// `count`, the off-roster list's length (7.5).
    pub finished_day: u32,
    pub accounts: u32,
    pub off_accounts: u32,
    /// `issuanceStartDay` before the entry.
    pub old_issuance_start_day: u32,
    /// The PRINCIPAL and ADDRESS NumberCounter's `next`, 1 when the
    /// counter is absent (1.6).
    pub principal_next: u64,
    pub address_next: u64,
    /// The EXPIRY queue's `headBucket` while it holds an item (`pending`
    /// above 0), else `None`.
    pub queue_head: Option<u64>,
}

/// 7.5's next day to settle as read before the step: `max(finishedDay +
/// 1, issuanceStartDay)`, phase 1's first day.
pub fn from_day(finished_day: u32, old_issuance_start_day: u32) -> u32 {
    finished_day.saturating_add(1).max(old_issuance_start_day)
}

/// The cursor the switch step writes: its bounds, at phase 1's first
/// position with `sub`, `subEnd` and `subject` at 0, and `jobs_to` 0, which
/// the caller sets from the SwitchJobs it writes. Day S - 1 is never
/// settled before the switch, so phase 1 always has a position; a state
/// where it has none is one no rule makes (`InvalidRecord`).
pub fn switch_cursor(s: &StepIn) -> Result<Cursor, crate::Error> {
    let queue_to = u64::from(s.day) + QUEUE_SPAN_DAYS;
    let c = Cursor {
        retired: s.retired,
        day: s.day,
        from_day: from_day(s.finished_day, s.old_issuance_start_day),
        accounts: s.accounts,
        off_accounts: s.off_accounts,
        principals: s.principal_next.saturating_sub(1),
        addresses: s.address_next.saturating_sub(1),
        queue_from: s.queue_head.unwrap_or(queue_to + 1),
        queue_to,
        ..Cursor::default()
    };
    match c.start(PHASE_AWARD_DAYS) {
        Some(c) if c.phase == PHASE_AWARD_DAYS && c.next < u64::from(s.day) => Ok(c),
        _ => Err(crate::Error::InvalidRecord),
    }
}

/// What the switch step writes of the settle and the best-effort walk
/// (3.6 steps 4 and 6, `settle_stop`). A walk under way stops between two
/// units, and the days before S are never settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettleStop {
    /// SettleCursor: `finishedDay` S - 1, `day` 0, its `accounts`,
    /// `prevDayEnd` and `dayEnd` kept, every other field at rest. The two
    /// ends stay: they count the settle's list by the ends of days, which
    /// the switch does not change, and the next walk's range reads them.
    pub cursor: SettleCursor,
    /// A walk of more than one day under way: its later days, whose
    /// DaySplits records are deleted, first and last.
    pub day_splits: Option<(u32, u32)>,
    /// A walk under way: SettleRange is deleted (no record for a walk of
    /// one day).
    pub settle_range: bool,
    /// OffRosterWalk with `left` 0, when the best-effort walk had some
    /// left; `None` writes nothing. Its `count` and `next` stay, so its
    /// pass goes on from its place after the switch.
    pub off_walk: Option<OffRosterWalk>,
}

/// The switch step's stop of the settle on switch day `day`, from
/// SettleCursor `c`, its `last_day` read from SettleRange
/// (`SettleCursor::walk_last`), and OffRosterWalk `off`. 3.6 step 4 (the network
/// draft D): SettleCursor becomes (`finishedDay` S - 1, `day` 0, its
/// `accounts`, `prevDayEnd` and `dayEnd`, every other field at rest); the
/// list and its day-boundary prefixes are unchanged, so day S's walk takes
/// its range from them (7.5).
pub fn settle_stop(day: u32, c: &SettleCursor, off: &OffRosterWalk) -> SettleStop {
    let (first, last) = (c.day, c.walk_last());
    SettleStop {
        cursor: SettleCursor {
            finished_day: day.saturating_sub(1),
            accounts: c.accounts,
            prev_day_end: c.prev_day_end,
            day_end: c.day_end,
            ..SettleCursor::default()
        },
        day_splits: (c.under_way() && last > first).then(|| (first + 1, last)),
        settle_range: c.under_way(),
        off_walk: (off.left != 0).then_some(OffRosterWalk { left: 0, ..*off }),
    }
}

impl Cursor {
    /// A phase's positions, first and last; empty when the first is past
    /// the last. Phase 2's are the settle's list's accounts, then the
    /// off-roster list's from `accounts` up; phase 6's one, 0, with pools;
    /// phase 7's the outbox's indexes below `jobsTo`. Phase 6 without
    /// pools, and any number that names no phase, has none.
    pub fn range(&self, phase: u8) -> (u64, u64) {
        match phase {
            PHASE_AWARD_DAYS => (u64::from(self.from_day), u64::from(self.day).wrapping_sub(1)),
            PHASE_BUCKETS => (0, self.listed().wrapping_sub(1)),
            PHASE_PRINCIPALS => (1, self.principals),
            PHASE_ADDRESSES => (1, self.addresses),
            PHASE_PENDING => (self.queue_from, self.queue_to),
            PHASE_POOLS if self.pools => (0, 0),
            PHASE_JOBS => (0, self.jobs_to.wrapping_sub(1)),
            _ => (1, 0),
        }
    }

    /// Phase 2's positions: both lists' accounts.
    fn listed(&self) -> u64 {
        u64::from(self.accounts) + u64::from(self.off_accounts)
    }

    fn has(&self, phase: u8) -> bool {
        let (first, last) = self.range(phase);
        match phase {
            // An empty range wraps its last below its first.
            PHASE_AWARD_DAYS => self.day > 0 && first <= last,
            PHASE_BUCKETS => self.listed() > 0,
            PHASE_JOBS => self.jobs_to > 0,
            _ => first <= last,
        }
    }

    /// The cursor at the first position of `phase`, or of the next phase
    /// that has one; `None` when none is left.
    pub fn start(self, phase: u8) -> Option<Cursor> {
        (phase..=PHASE_JOBS).find(|p| self.has(*p)).map(|p| Cursor {
            phase: p,
            next: self.range(p).0,
            sub: 0,
            sub_end: 0,
            subject: ZERO,
            ..self
        })
    }

    /// After a position closes: the next one, or the next phase's first;
    /// `None` after the last phase. From phase 5 the walk goes to phase 6
    /// with pools, else past it, then to phase 7 where `jobsTo` is above 0.
    fn move_on(self) -> Option<Cursor> {
        if self.next < self.range(self.phase).1 {
            return Some(Cursor { next: self.next + 1, sub: 0, sub_end: 0, subject: ZERO, ..self });
        }
        if self.phase >= PHASE_JOBS {
            return None;
        }
        self.start(self.phase + 1)
    }

    /// Whether this is a cursor a switch step and its units write, checked
    /// whenever one is read from CurrencySwitch: its phase from 1 to 7 and
    /// one with a position (phase 6 only with pools), `next` within that
    /// phase's range, and an open position's `sub` below its `subEnd`; in phases 3,
    /// 4 and 7, whose every unit closes its position, `sub`, `subEnd` and
    /// `subject` at 0 (3.6). Anything else is `InvalidRecord`; `unit_at`
    /// and `block_at` read a checked cursor alone.
    pub fn check(&self) -> Result<(), crate::Error> {
        let (first, last) = self.range(self.phase);
        let phase = (PHASE_AWARD_DAYS..=PHASE_JOBS).contains(&self.phase) && self.has(self.phase);
        let open = self.sub == 0 || self.sub < self.sub_end;
        let numbers = matches!(self.phase, PHASE_PRINCIPALS | PHASE_ADDRESSES | PHASE_JOBS);
        let at_rest = !numbers || (self.sub, self.sub_end, self.subject) == (0, 0, ZERO);
        if !phase || self.next < first || self.next > last || !open || !at_rest {
            return Err(crate::Error::InvalidRecord);
        }
        Ok(())
    }

    /// One unit at the cursor: what it does and its price at a rule set's
    /// prices `p`, and the cursor after it, `None` once the deletion has
    /// finished. The cursor is one `check` passes, as `block_at` checks it.
    /// Every job it names is read from `view` as it stands.
    pub fn unit_at<V: View>(&self, view: &V, p: &work::Prices) -> (Unit, Option<Cursor>) {
        self.unit_in(view, p, &mut Vec::new())
    }

    /// `unit_at` within a block: `taken`, the jobs the block's units before
    /// this one deleted, which read as gone though the block's start holds
    /// them; a job this unit deletes joins them (`job_there`).
    fn unit_in<V: View>(&self, view: &V, p: &work::Prices, taken: &mut Vec<B32>) -> (Unit, Option<Cursor>) {
        let mut c = *self;
        let n = c.next;
        let mut work = 0;
        match c.phase {
            PHASE_AWARD_DAYS => {
                let day = n as u32;
                if c.sub == 0 {
                    work += p.open_day();
                    let keys = view.award_day_keys(day);
                    if keys == 0 {
                        return (Unit { action: Action::EmptyDay { day }, closes: true, work }, c.move_on());
                    }
                    c.sub_end = keys;
                }
                let index = c.sub;
                work += p.key_index();
                let key = view.key_day_at(day, index);
                c.sub += 1;
                let closes = c.sub == c.sub_end;
                let action = Action::KeyIndex { day, index, key, closes_day: closes };
                (Unit { action, closes, work }, if closes { c.move_on() } else { Some(c) })
            }
            PHASE_BUCKETS => {
                if c.sub == 0 {
                    work += p.open_account();
                    // An off-roster account, from `accounts` up, has its
                    // own bucket alone (7.5).
                    let (account, buckets) = match n.checked_sub(u64::from(c.accounts)) {
                        None => view.settle_account(n),
                        Some(i) => (view.off_roster_at(i), 1),
                    };
                    c.subject = account;
                    c.sub_end = buckets;
                }
                let (account, index) = (c.subject, c.sub);
                let key = match index {
                    0 => {
                        work += p.own_bucket();
                        ZERO
                    }
                    i => {
                        work += p.key_bucket();
                        view.bucket_at(&account, i)
                    }
                };
                c.sub += 1;
                let closes = c.sub >= c.sub_end;
                let action = Action::Bucket { account, index, key };
                (Unit { action, closes, work }, if closes { c.move_on() } else { Some(c) })
            }
            PHASE_PRINCIPALS | PHASE_ADDRESSES => {
                let (num, kind) =
                    if c.phase == PHASE_PRINCIPALS { (NUM_PRINCIPAL, H_PRINCIPAL) } else { (NUM_ADDRESS, H_ADDRESS) };
                work += p.number();
                let id = view.number_to_id(num, n);
                (Unit { action: Action::Number { kind, number: n, id }, closes: true, work }, c.move_on())
            }
            PHASE_POOLS => {
                // Its first unit reads $6529's ASSET number, which the
                // switch step gave it: the numbers to visit are 2 to it
                // less one, every asset made before the switch.
                if c.sub == 0 {
                    work += p.open_pools();
                    let count = view.switch_asset_number().saturating_sub(FIRST_POOLS_NUMBER);
                    if count == 0 {
                        return (Unit { action: Action::NoAssetNumbers, closes: true, work }, c.move_on());
                    }
                    c.sub_end = count;
                }
                let number = c.sub + FIRST_POOLS_NUMBER;
                work += p.asset_number();
                let (asset, pool) = view.asset_at(number);
                if pool.is_some() {
                    work += p.share();
                }
                c.sub += 1;
                let closes = c.sub == c.sub_end;
                let action = Action::AssetNumber { number, asset, pool };
                (Unit { action, closes, work }, if closes { c.move_on() } else { Some(c) })
            }
            PHASE_JOBS => {
                // Index 0 is the unit that opens phase 7, which reads
                // SwitchJobs; a block that starts past it reads SwitchJobs
                // at its start (`block_at`).
                if n == 0 {
                    work += p.switch_jobs();
                }
                work = work.saturating_add(index_work(view, n, p, taken));
                (Unit { action: Action::Jobs { index: n }, closes: true, work }, c.move_on())
            }
            _ => {
                if c.sub == 0 {
                    work += p.open_queue();
                    let count = view.queue_bucket_count(n);
                    if count == 0 {
                        return (
                            Unit { action: Action::EmptyQueueBucket { bucket: n }, closes: true, work },
                            c.move_on(),
                        );
                    }
                    c.sub_end = count;
                }
                let seq = c.sub;
                work += p.queue_item();
                let action = match view.pending_item(n, seq) {
                    Some((id, holds)) => {
                        work += p.pending_check();
                        let delete_pending = holds.then(|| {
                            work += p.pending_delete();
                            id
                        });
                        Action::QueueItem { bucket: n, seq, delete_pending }
                    }
                    // From rule version 18 (P61 1.31), a DELIVERY_JOB_END
                    // item: the jobs it names, at phase 7's prices.
                    None => match view.job_item(n, seq) {
                        Some(item) => {
                            work = work.saturating_add(item_work(view, &item, p, taken));
                            Action::DeliveryJobEnd { bucket: n, seq, item }
                        }
                        None => Action::QueueItem { bucket: n, seq, delete_pending: None },
                    },
                };
                c.sub += 1;
                let closes = c.sub == c.sub_end;
                (Unit { action, closes, work }, if closes { c.move_on() } else { Some(c) })
            }
        }
    }
}

/// An outbox index's work in phase 7 (P61 1.31; the draft rules, line 40171 at
/// the reference): its EntryJobs, absent or present, and each job it
/// lists in its order, priced as the unit finds it (`job_work`).
fn index_work<V: View>(view: &V, index: u64, p: &work::Prices, taken: &mut Vec<B32>) -> u64 {
    let Some(ids) = view.entry_jobs(index) else { return p.absent() };
    let mut work = p.entry_jobs();
    for id in &ids {
        work = work.saturating_add(job_work(view, id, p, taken));
    }
    work
}

/// What a DELIVERY_JOB_END item met in phase 5 adds to its QueueItem's
/// read, as phase 7 prices the same reads (the draft rules, line 40171 and
/// 40173-40177): class 1 JOBS its entry's, as
/// phase 7's unit of that index; class 2 CLAIM_END the one job it names,
/// its `objectRef`.
fn item_work<V: View>(view: &V, item: &JobItem, p: &work::Prices, taken: &mut Vec<B32>) -> u64 {
    match *item {
        JobItem::Jobs { index } => index_work(view, index, p, taken),
        JobItem::ClaimEnd { job } => job_work(view, &job, p, taken),
    }
}

/// One job a unit names, by presence, as 1.31's `on_consumed` row prices
/// the same list (the draft rules, line 15837 and 40171): a
/// job that exists, of either asset, its DeliveryJob and escrow, 7,400 in
/// rule version 18; one that is gone, its DeliveryJob read absent, 2,400.
fn job_work<V: View>(view: &V, job: &B32, p: &work::Prices, taken: &mut Vec<B32>) -> u64 {
    if job_there(view, job, taken) {
        p.job()
    } else {
        p.absent()
    }
}

/// Whether job `job` exists when the unit runs, on the state the block's
/// units before it left: not when one of them deleted it (`taken`), nor
/// when the block's start holds no DeliveryJob for it. A job holding the
/// retired asset is there, and this unit deletes it: it joins `taken`.
fn job_there<V: View>(view: &V, job: &B32, taken: &mut Vec<B32>) -> bool {
    if taken.contains(job) {
        return false;
    }
    match view.job(job) {
        JobRead::Gone => false,
        JobRead::Retired => {
            taken.push(*job);
            true
        }
        JobRead::Kept => true,
    }
}

/// A job's DeliveryJob as a unit reads it (P61 1.31): what the unit pays
/// to read it, and whether the unit deletes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobRead {
    /// No record: the job ended, or the deletion took it.
    Gone,
    /// It holds the retired asset: the unit deletes it with its escrow.
    Retired,
    /// It holds another asset, $6529, and stays.
    Kept,
}

/// What a unit reads (3.6's table), as at the block's start: a unit reads
/// no record a unit before it in the block writes, but for a job's
/// DeliveryJob, which `block_at` tracks itself (`job_there`).
pub trait View {
    /// `AwardDay[day].keys`, 0 when the day has no record.
    fn award_day_keys(&self, day: u32) -> u64;
    /// `KeyDayAt[(day, index)].keyId`, `None` for an index the stopped
    /// settle consumed.
    fn key_day_at(&self, day: u32, index: u64) -> Option<B32>;
    /// `SettleAccountAt[index].account` and that account's
    /// `SettleAccount.buckets`.
    fn settle_account(&self, index: u64) -> (B32, u64);
    /// `OffRosterAt[index].account`, the off-roster list's account at
    /// `index` (7.5). Every index below `offAccounts` holds one while the
    /// deletion runs: the list only grows then, and an account that leaves
    /// it keeps its place (3.6).
    fn off_roster_at(&self, index: u64) -> B32;
    /// `BucketAt[(account, index)].keyId`, for an index from 1.
    fn bucket_at(&self, account: &B32, index: u64) -> B32;
    /// `NumberToId[(kind, 0, number)].id`.
    fn number_to_id(&self, kind: u8, number: u64) -> B32;
    /// `QueueBucket[(EXPIRY, bucket)].count`, 0 when it has no record.
    fn queue_bucket_count(&self, bucket: u64) -> u64;
    /// For the EXPIRY queue's item `(bucket, seq)`: `None` unless it is a
    /// PENDING_EXPIRE item; else its pending id, and whether its Pending
    /// record exists and holds the retired asset (a Balance of holder kind
    /// 15 in it).
    fn pending_item(&self, bucket: u64, seq: u64) -> Option<(B32, bool)>;
    /// From rule version 18 (P61 1.31), for the EXPIRY queue's item
    /// `(bucket, seq)` that is no PENDING_EXPIRE item: what it names when it
    /// is a DELIVERY_JOB_END item of class 1 JOBS, whose `objectRef` is an
    /// outbox index, or of class 2 CLAIM_END; else `None`, an item that has
    /// run among them.
    fn job_item(&self, bucket: u64, seq: u64) -> Option<JobItem>;
    /// From rule version 18: the job ids `EntryJobs[index]` lists, in its
    /// order, `None` when it has no record. The deletion keeps every
    /// EntryJobs.
    fn entry_jobs(&self, index: u64) -> Option<Vec<B32>>;
    /// From rule version 18: job `job`'s DeliveryJob, gone, or holding the
    /// retired asset or another.
    fn job(&self, job: &B32) -> JobRead;
    /// From rule version 19, phase 6: $6529's ASSET number,
    /// `IdToNumber[(2, 0, $6529)].number`, which the switch step assigned.
    /// No default: a view that forgot it would close phase 6 at once and
    /// delete nothing.
    fn switch_asset_number(&self) -> u64;
    /// From rule version 19, phase 6: `NumberToId[(2, 0, number)].id`, and
    /// for a pool's share (an Asset of kind 4) the pool its `controller`
    /// names. No default, as for `switch_asset_number`.
    fn asset_at(&self, number: u64) -> (B32, Option<B32>);
}

/// A DELIVERY_JOB_END item (0x0F79, rule version 18) as phase 5 meets it
/// (P61 1.31).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobItem {
    /// Class 1 JOBS: the jobs of the entry at outbox index `index`.
    Jobs { index: u64 },
    /// Class 2 CLAIM_END: the job `job`.
    ClaimEnd { job: B32 },
}

/// What a unit writes. Every amount it deletes is added to the retired
/// asset's `burned`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Phase 1, an empty day: `AwardDay[day]` deleted.
    EmptyDay { day: u32 },
    /// Phase 1: `KeyDayAt[(day, index)]` and its KeyDay `(day, key)`
    /// deleted, none when the index was consumed (`key` `None`); and
    /// `AwardDay[day]` when the index is the day's last.
    KeyIndex { day: u32, index: u64, key: Option<B32>, closes_day: bool },
    /// Phase 2: the bucket's UNVESTED and FEE_ACCRUAL balances of the
    /// retired asset deleted (holder `holder(account, key)`, 7.3), and its
    /// daily record reset: `cycle`, `award`, `released`, `fees`,
    /// `forfeited` and `charged` to 0, `index` and `lastDay` kept, a record
    /// left all zero deleted (4.1). `index` 0 is the own bucket, key zero,
    /// and an off-roster account's only one.
    Bucket { account: B32, index: u64, key: B32 },
    /// Phases 3 and 4: the holder's PRINCIPAL or ADDRESS (`kind`) and
    /// CLAIMABLE balances of the retired asset deleted.
    Number { kind: u8, number: u64, id: B32 },
    /// Phase 5, an empty queue bucket: nothing.
    EmptyQueueBucket { bucket: u64 },
    /// Phase 5: an item. With `delete_pending`, its Pending record and its
    /// PENDING balance of the retired asset deleted and both PendingCount
    /// `open` lowered by one; the QueueItem stays and does nothing when it
    /// runs (4.4).
    QueueItem { bucket: u64, seq: u64, delete_pending: Option<B32> },
    /// Phase 5, from rule version 18: a DELIVERY_JOB_END item. Each job it
    /// names that holds the retired asset, a JOBS item's entry's in
    /// EntryJobs' order or a CLAIM_END item's one, loses its escrow and its
    /// DeliveryJob; a job gone or of another asset is left. EntryJobs and
    /// the QueueItem stay, and the item finds no job to return when it runs
    /// (4.4).
    DeliveryJobEnd { bucket: u64, seq: u64, item: JobItem },
    /// Phase 6, POOLS, from rule version 19, with no asset numbered between
    /// $fake6529 and $6529: nothing.
    NoAssetNumbers,
    /// Phase 6: an ASSET number. For a pool's share, `pool`, the pool's
    /// reserve of the retired asset, `Balance[(23, pool, retired)]`,
    /// deleted; for another asset, nothing. The pool's other reserve stays.
    AssetNumber { number: u64, asset: B32, pool: Option<B32> },
    /// Phase 7, JOBS: outbox index `index`'s jobs, as a JOBS item's in
    /// phase 5. EntryJobs, the OutboxEntry and ResultExport hold no money
    /// and are kept: the entry carries on with no job.
    Jobs { index: u64 },
}

/// One unit of the deletion: what it writes, whether it closes its
/// position, and its price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unit {
    pub action: Action,
    pub closes: bool,
    pub work: u64,
}

/// The deletion's units in one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub units: Vec<Unit>,
    /// The block's own price (`work::Prices::block`), SwitchJobs' read
    /// when the block starts in phase 7 past its first index, and the
    /// units' work.
    pub work: u64,
    /// The cursor after the block, `None` when the deletion finished:
    /// CurrencySwitch deleted.
    pub cursor: Option<Cursor>,
}

/// The deletion's units in one block, from `c` (3.6): the first always
/// runs; another starts only while the block's deletion work is below
/// `budget`, the system budget, and fewer than `chunk_items`,
/// `systemChunkItems`, units have run. So a block passes the budget by at
/// most one unit, at most 22,200 RU in rule version 1 (3,000 at rule set
/// L's prices, which meets no job item); from rule version 18 at most
/// 40,700, a JOBS item with four present jobs that opens its queue bucket
/// (the draft rules). SwitchJobs is read
/// once in each block phase 7 runs: here, at the block's start, when the
/// block starts past phase 7's first index, else in the unit that opens
/// phase 7 (`Cursor::unit_at`).
/// `view` is the state at the block's start; a job a unit of the block
/// deletes reads as gone to the units after it. Refused, `InvalidRecord`,
/// for a cursor `Cursor::check` refuses: the caller read it from
/// CurrencySwitch. At a rule set's prices `p`.
pub fn block_at<V: View>(
    c: Cursor,
    view: &V,
    budget: u64,
    chunk_items: u64,
    p: &work::Prices,
) -> Result<Block, crate::Error> {
    c.check()?;
    let jobs_read = if c.phase == PHASE_JOBS && c.next > 0 { p.switch_jobs() } else { 0 };
    let (mut units, mut used, mut at) = (Vec::new(), p.block() + jobs_read, Some(c));
    let mut taken = Vec::new();
    while let Some(c) = at {
        if !units.is_empty() && (used >= budget || units.len() as u64 >= chunk_items) {
            break;
        }
        let (u, after) = c.unit_in(view, p, &mut taken);
        used += u.work;
        units.push(u);
        at = after;
    }
    Ok(Block { units, work: used, cursor: at })
}

/// A deletion's size (3.6, vector `deletionSize`): one unsettled day of
/// `keys` keys, `accounts` listed accounts holding `key_buckets` key
/// buckets between them, the numbered principals and addresses, and the
/// queue's walk: `empty_buckets` buckets with no item and `item_buckets`
/// holding `items` pending credits, each deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
    pub units: u64,
    pub ru: u64,
    /// Blocks of a full system budget (each less the block's 1,000).
    pub blocks: u64,
    /// The units of the same mix a day's budget of 2,880 blocks holds.
    pub units_per_day_budget: u64,
}

/// A deletion's size at a rule set's prices `p`. Refused, `InvalidRecord`,
/// for a budget at or below a block's own price (`p.block()`), which leaves
/// no room for a unit.
#[allow(clippy::too_many_arguments)]
pub fn size_at(
    keys: u64,
    accounts: u64,
    key_buckets: u64,
    principals: u64,
    addresses: u64,
    empty_buckets: u64,
    item_buckets: u64,
    items: u64,
    budget: u64,
    p: &work::Prices,
) -> Result<Size, crate::Error> {
    let ru = p.open_day()
        + keys * p.key_index()
        + accounts * (p.open_account() + p.own_bucket())
        + key_buckets * p.key_bucket()
        + (principals + addresses) * p.number()
        + (empty_buckets + item_buckets) * p.open_queue()
        + items * (p.queue_item() + p.pending_check() + p.pending_delete());
    let units = keys + accounts + key_buckets + principals + addresses + empty_buckets + items;
    let per_block = budget.checked_sub(p.block()).filter(|x| *x > 0).ok_or(crate::Error::InvalidRecord)?;
    let blocks = ru.div_ceil(per_block);
    let units_per_day_budget = (2_880u128 * u128::from(per_block) * u128::from(units) / u128::from(ru)) as u64;
    Ok(Size { units, ru, blocks, units_per_day_budget })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tests' figures are rule set L's, at the 9 November prices (3.6's [L] column).
    const L: work::Prices = work::Prices::L;

    /// A state for the units' reads: days, accounts, the off-roster list,
    /// numbers, queue; from rule version 18 the queue's DELIVERY_JOB_END
    /// items, each outbox index's EntryJobs and each job there, a job not
    /// listed gone; from rule version 19 $6529's ASSET number and the pool
    /// shares numbered below it, each with its pool.
    #[derive(Default)]
    struct State {
        days: std::collections::BTreeMap<u32, Vec<Option<B32>>>,
        accounts: Vec<(B32, Vec<B32>)>,
        off: Vec<B32>,
        queue: std::collections::BTreeMap<u64, Vec<Option<(B32, bool)>>>,
        job_items: std::collections::BTreeMap<(u64, u64), JobItem>,
        entry_jobs: std::collections::BTreeMap<u64, Vec<B32>>,
        jobs: std::collections::BTreeMap<B32, JobRead>,
        asset_6529: u64,
        shares: std::collections::BTreeMap<u64, B32>,
    }

    impl View for State {
        fn award_day_keys(&self, day: u32) -> u64 {
            self.days.get(&day).map_or(0, |k| k.len() as u64)
        }
        fn key_day_at(&self, day: u32, index: u64) -> Option<B32> {
            self.days[&day][index as usize]
        }
        fn settle_account(&self, index: u64) -> (B32, u64) {
            let (a, keys) = &self.accounts[index as usize];
            (*a, keys.len() as u64 + 1)
        }
        fn off_roster_at(&self, index: u64) -> B32 {
            self.off[index as usize]
        }
        fn bucket_at(&self, account: &B32, index: u64) -> B32 {
            self.accounts.iter().find(|(a, _)| a == account).unwrap().1[index as usize - 1]
        }
        fn number_to_id(&self, kind: u8, number: u64) -> B32 {
            let mut w = [kind; 32];
            w[31] = number as u8;
            w
        }
        fn queue_bucket_count(&self, bucket: u64) -> u64 {
            self.queue.get(&bucket).map_or(0, |i| i.len() as u64)
        }
        fn pending_item(&self, bucket: u64, seq: u64) -> Option<(B32, bool)> {
            self.queue[&bucket][seq as usize]
        }
        fn job_item(&self, bucket: u64, seq: u64) -> Option<JobItem> {
            self.job_items.get(&(bucket, seq)).copied()
        }
        fn entry_jobs(&self, index: u64) -> Option<Vec<B32>> {
            self.entry_jobs.get(&index).cloned()
        }
        fn job(&self, job: &B32) -> JobRead {
            self.jobs.get(job).copied().unwrap_or(JobRead::Gone)
        }
        fn switch_asset_number(&self) -> u64 {
            self.asset_6529
        }
        fn asset_at(&self, number: u64) -> (B32, Option<B32>) {
            assert!((FIRST_POOLS_NUMBER..self.asset_6529).contains(&number), "number {number}");
            ([number as u8; 32], self.shares.get(&number).copied())
        }
    }

    fn step(day: u32, finished: u32, principals: u64, addresses: u64, head: Option<u64>) -> StepIn {
        StepIn {
            retired: [9; 32],
            day,
            finished_day: finished,
            accounts: 2,
            off_accounts: 0,
            old_issuance_start_day: 100,
            principal_next: principals + 1,
            address_next: addresses + 1,
            queue_head: head,
        }
    }

    #[test]
    fn the_switch_steps_cursor() {
        // fromDay: the next day to settle, or issuanceStartDay before any.
        assert_eq!((from_day(0, 100), from_day(104, 100), from_day(99, 100)), (100, 105, 100));
        let c = switch_cursor(&step(106, 104, 3, 2, Some(103))).unwrap();
        assert_eq!((c.phase, c.next, c.sub, c.sub_end, c.subject), (PHASE_AWARD_DAYS, 105, 0, 0, ZERO));
        assert_eq!((c.from_day, c.principals, c.addresses, c.queue_from, c.queue_to), (105, 3, 2, 103, 471));
        // An empty queue starts past its last bucket; absent counters are
        // next 1, nothing numbered.
        let c = switch_cursor(&step(106, 104, 0, 0, None)).unwrap();
        assert_eq!((c.principals, c.addresses, c.queue_from), (0, 0, 472));
        // Day S - 1 settled already: no rule makes that state.
        assert_eq!(switch_cursor(&step(106, 105, 0, 0, None)), Err(crate::Error::InvalidRecord));
        assert_eq!(step_work_at(16, &L), 13_000);
        // The off-roster list's length is phase 2's second bound.
        let c = switch_cursor(&StepIn { off_accounts: 3, ..step(106, 104, 0, 0, None) }).unwrap();
        assert_eq!((c.accounts, c.off_accounts, c.range(PHASE_BUCKETS)), (2, 3, (0, 4)));
    }

    /// 3.6 step 4: a walk of several days stops, its later
    /// days' DaySplits and its SettleRange go, SettleCursor keeps
    /// `accounts`, `prevDayEnd` and `dayEnd`, and the best-effort walk's
    /// `left` returns to 0, its place kept.
    #[test]
    fn the_switch_stops_the_walks() {
        let split = crate::daily::AwardSplit { amount: 5, total: 9, cut_remainder: 1, cut_key: [3; 32] };
        let walk = SettleCursor {
            finished_day: 101,
            day: 102,
            accounts: 7,
            walk_end: 5,
            prev_day_end: 5,
            day_end: 6,
            next: 2,
            buckets_left: 1,
            credits_left: 4,
            day_credits_left: 8,
            step: 2,
            proposer_issue: split,
            voter_issue: split,
            proposer_return: split,
            voter_return: split,
            last_day: 104,
        };
        let off = OffRosterWalk { count: 9, next: 4, left: 3 };
        let rest =
            SettleCursor { finished_day: 105, accounts: 7, prev_day_end: 5, day_end: 6, ..SettleCursor::default() };
        let s = settle_stop(106, &walk, &off);
        assert_eq!(s.cursor, rest);
        assert_eq!((s.day_splits, s.settle_range), (Some((103, 104)), true));
        assert_eq!(s.off_walk, Some(OffRosterWalk { count: 9, next: 4, left: 0 }));
        // A walk of one day has no later day; SettleRange, absent, goes
        // all the same. A cursor read without its SettleRange reads as one.
        for last_day in [102, 0] {
            let s = settle_stop(106, &SettleCursor { last_day, ..walk }, &off);
            assert_eq!((s.cursor, s.day_splits, s.settle_range), (rest, None, true), "{last_day}");
        }
        // No walk under way: nothing of a walk to delete. A best-effort
        // walk with nothing left takes no write.
        let idle = SettleCursor { day: 0, last_day: 0, ..walk };
        let s = settle_stop(106, &idle, &OffRosterWalk { left: 0, ..off });
        assert_eq!((s.cursor, s.day_splits, s.settle_range, s.off_walk), (rest, None, false, None));
    }

    /// Phase 2: the settle's list, then the off-roster list's
    /// `offAccounts` accounts from position `accounts` up, each its own
    /// bucket alone in one unit, 2,500 at rule set L's prices (18,500 in
    /// rule version 1, 7.5's switch exception).
    #[test]
    fn phase_2_walks_both_lists() {
        let (k, a, x, y) = ([1; 32], [0xa; 32], [0xc; 32], [0xd; 32]);
        let s = State { accounts: vec![(a, vec![k])], off: vec![x, y], ..State::default() };
        let mut c = switch_cursor(&StepIn { accounts: 1, off_accounts: 2, ..step(106, 104, 0, 0, None) }).unwrap();
        c.queue_from = c.queue_to + 1;
        let b = block_at(c, &s, u64::MAX, 1_024, &L).unwrap();
        let got: Vec<_> = b.units.iter().map(|u| (u.action, u.closes, u.work)).collect();
        use Action::*;
        assert_eq!(
            got,
            vec![
                (EmptyDay { day: 105 }, true, 500),
                (Bucket { account: a, index: 0, key: ZERO }, false, 2_500),
                (Bucket { account: a, index: 1, key: k }, true, 2_000),
                (Bucket { account: x, index: 0, key: ZERO }, true, 2_500),
                (Bucket { account: y, index: 0, key: ZERO }, true, 2_500),
            ]
        );
        assert_eq!(b.cursor, None);
        let v = work::Prices::V1;
        assert_eq!(v.open_account() + v.own_bucket(), 18_500);
        // An off-roster list alone has phase 2's positions; neither list,
        // none.
        let only = Cursor { accounts: 0, off_accounts: 2, phase: PHASE_BUCKETS, next: 1, ..c };
        assert_eq!((only.check(), only.range(PHASE_BUCKETS)), (Ok(()), (0, 1)));
        assert_eq!(only.unit_at(&s, &L).0.action, Bucket { account: y, index: 0, key: ZERO });
        let none = Cursor { off_accounts: 0, ..only };
        assert_eq!(none.check(), Err(crate::Error::InvalidRecord));
        assert_eq!(Cursor { next: 2, ..only }.check(), Err(crate::Error::InvalidRecord), "past the last place");
    }

    #[test]
    fn the_walk_unit_by_unit() {
        let (k1, k2, a, b) = ([1; 32], [2; 32], [0xa; 32], [0xb; 32]);
        let mut s = State::default();
        // Day 104: two indices, the first consumed by the stopped settle;
        // day 105: none.
        s.days.insert(104, vec![None, Some(k1)]);
        s.accounts = vec![(a, vec![k2]), (b, vec![])];
        // Bucket 103: an item that deletes; 104 empty; 105: one that does
        // not.
        s.queue.insert(103, vec![Some(([7; 32], true)), None]);
        s.queue.insert(105, vec![Some(([8; 32], false))]);
        let mut c = switch_cursor(&StepIn { queue_head: Some(103), ..step(106, 103, 1, 1, None) }).unwrap();
        c.queue_to = 105;
        let mut got = Vec::new();
        let mut at = Some(c);
        while let Some(c) = at {
            let (u, next) = c.unit_at(&s, &L);
            got.push((u.action, u.closes, u.work));
            at = next;
        }
        use Action::*;
        assert_eq!(
            got,
            vec![
                (KeyIndex { day: 104, index: 0, key: None, closes_day: false }, false, 1_500),
                (KeyIndex { day: 104, index: 1, key: Some(k1), closes_day: true }, true, 1_000),
                (EmptyDay { day: 105 }, true, 500),
                (Bucket { account: a, index: 0, key: ZERO }, false, 2_500),
                (Bucket { account: a, index: 1, key: k2 }, true, 2_000),
                (Bucket { account: b, index: 0, key: ZERO }, true, 2_500),
                (
                    Number {
                        kind: H_PRINCIPAL,
                        number: 1,
                        id: [
                            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
                            1, 1
                        ]
                    },
                    true,
                    1_500
                ),
                (
                    Number {
                        kind: H_ADDRESS,
                        number: 1,
                        id: [
                            3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                            3, 1
                        ]
                    },
                    true,
                    1_500
                ),
                (QueueItem { bucket: 103, seq: 0, delete_pending: Some([7; 32]) }, false, 3_000),
                (QueueItem { bucket: 103, seq: 1, delete_pending: None }, true, 500),
                (EmptyQueueBucket { bucket: 104 }, true, 500),
                (QueueItem { bucket: 105, seq: 0, delete_pending: None }, true, 2_000),
            ]
        );
        // The same walk in blocks: the first unit always runs, another only
        // below the budget and the chunk's count.
        let b = block_at(c, &s, 3_000, 1_024, &L).unwrap();
        assert_eq!((b.units.len(), b.work), (2, 1_000 + 1_500 + 1_000));
        let b = block_at(c, &s, 1, 1_024, &L).unwrap();
        assert_eq!((b.units.len(), b.work), (1, 2_500));
        let b = block_at(c, &s, 1_000_000, 3, &L).unwrap();
        assert_eq!(b.units.len(), 3);
        let b = block_at(c, &s, 1_000_000, 1_024, &L).unwrap();
        assert_eq!((b.units.len(), b.cursor), (12, None));
    }

    /// A stored cursor is checked before a block reads it: a phase from 1
    /// to 7 with a position (phase 7's is checked with SwitchJobs, in
    /// `phase_7_comes_after_phase_5_and_is_checked`), a position within its
    /// phase's range, and `sub` below `subEnd` once a position is open.
    /// Phase 255, the last u8, would overflow the walk to the next phase.
    #[test]
    fn a_stored_cursor_is_checked() {
        let s = State::default();
        let c = switch_cursor(&step(106, 103, 2, 2, Some(103))).unwrap();
        assert_eq!(c.check(), Ok(()));
        let bad = Err(crate::Error::InvalidRecord);
        for phase in [0, 6, 255] {
            let x = Cursor { phase, ..c };
            assert_eq!(x.check(), bad, "phase {phase}");
            assert_eq!(block_at(x, &s, 1_000_000, 1_024, &L).map(|b| b.units.len()), Err(crate::Error::InvalidRecord));
        }
        // Each phase's first and last positions pass; one past either side
        // fails.
        for phase in PHASE_AWARD_DAYS..=PHASE_PENDING {
            let (first, last) = c.range(phase);
            let at = |next| Cursor { phase, next, ..c };
            assert_eq!((at(first).check(), at(last).check()), (Ok(()), Ok(())), "phase {phase}");
            assert_eq!(at(last + 1).check(), bad, "phase {phase}: past its last");
            if first > 0 {
                assert_eq!(at(first - 1).check(), bad, "phase {phase}: before its first");
            }
        }
        // A position open part way, and one whose sub has passed subEnd.
        let open = Cursor { sub: 1, sub_end: 2, ..c };
        assert_eq!((open.check(), Cursor { sub: 2, ..open }.check()), (Ok(()), bad));
        // A phase with no position at all: buckets with no account.
        assert_eq!(Cursor { phase: PHASE_BUCKETS, next: 0, accounts: 0, ..c }.check(), bad);
        // Phases 3 and 4: a number's unit closes its position, so `sub`,
        // `subEnd` and `subject` are always 0 there (3.6, "with the three
        // fields at 0"); any one above 0 is refused, `sub` below `subEnd`
        // as well.
        for phase in [PHASE_PRINCIPALS, PHASE_ADDRESSES] {
            let at = Cursor { phase, next: 1, ..c };
            assert_eq!(at.check(), Ok(()), "phase {phase}");
            for x in
                [Cursor { sub: 1, sub_end: 2, ..at }, Cursor { sub_end: 1, ..at }, Cursor { subject: [7; 32], ..at }]
            {
                assert_eq!(x.check(), bad, "phase {phase}: {x:?}");
                assert_eq!(
                    block_at(x, &s, 1_000_000, 1_024, &L).map(|b| b.units.len()),
                    Err(crate::Error::InvalidRecord)
                );
            }
        }
        // With no SwitchJobs the last unit of phase 5 ends the walk, never
        // phase 6.
        let end = Cursor { phase: PHASE_PENDING, next: c.queue_to, ..c };
        assert_eq!(end.unit_at(&s, &L).1, None);
    }

    #[test]
    fn a_phase_with_no_position_is_skipped() {
        // No account, principal, address or queue item: phase 1 alone.
        let mut s = State::default();
        s.days.insert(105, vec![Some([1; 32])]);
        let mut c = switch_cursor(&StepIn { accounts: 0, ..step(106, 104, 0, 0, None) }).unwrap();
        c.accounts = 0;
        c.queue_from = c.queue_to + 1;
        let b = block_at(c, &s, 1_000_000, 1_024, &L).unwrap();
        assert_eq!((b.units.len(), b.cursor), (1, None));
    }

    #[test]
    fn the_size_example() {
        // 3.6: 92,132 units of 161,979,500 RU, 325 blocks.
        let s = size_at(13_796, 14_000, 14_000, 20_000, 20_000, 336, 30, 10_000, 500_000, &L).unwrap();
        assert_eq!((s.units, s.ru, s.blocks), (92_132, 161_979_500, 325));
        // A budget at or below a block's own 1,000 RU holds no unit.
        for budget in [0, 999, 1_000] {
            assert_eq!(size_at(1, 1, 0, 0, 0, 0, 0, 0, budget, &L), Err(crate::Error::InvalidRecord), "{budget}");
        }
        assert_eq!(size_at(1, 1, 0, 0, 0, 0, 0, 0, 1_001, &L).map(|s| s.blocks), Ok(4_000));
    }

    /// 3.6 in rule version 1: the step at 37,000 and
    /// 3,700 a share, 96,200 at launch's 16; the deletion's units at 3,700
    /// a read; and its own mix, no principal and no pending credit:
    /// 14,000 accounts with a key bucket each, 20,000 addresses and an
    /// unsettled day of 13,796 keys, 61,796 units of 790,294,100 RU, 397
    /// blocks of 2,000,000 RU each less its 7,400.
    #[test]
    fn rule_version_1s_prices() {
        let v = work::Prices::V1;
        assert_eq!((step_work_at(0, &v), step_work_at(16, &v), v.switch_share()), (37_000, 96_200, 3_700));
        assert_eq!((step_work_at(0, &L), step_work_at(16, &L)), (5_000, 13_000));
        assert_eq!(
            (v.block(), v.open_day(), v.key_index(), v.open_account(), v.own_bucket(), v.key_bucket(), v.number()),
            (7_400, 3_700, 7_400, 7_400, 11_100, 14_800, 11_100)
        );
        assert_eq!(
            (v.open_queue(), v.queue_item(), v.pending_check(), v.pending_delete()),
            (3_700, 3_700, 7_400, 7_400)
        );
        // A block passes its budget by one unit at most: a queue bucket's
        // first unit, its item a pending credit it deletes, 22,200 (3,000
        // at rule set L's prices).
        assert_eq!(v.open_queue() + v.queue_item() + v.pending_check() + v.pending_delete(), 22_200);
        assert_eq!(L.open_queue() + L.queue_item() + L.pending_check() + L.pending_delete(), 3_000);
        let s = size_at(13_796, 14_000, 14_000, 0, 20_000, 0, 0, 0, 2_000_000, &v).unwrap();
        assert_eq!((s.units, s.ru, s.blocks), (61_796, 790_294_100, 397));
        // From rule version 18 (P61 1.31): SwitchJobs and EntryJobs a read
        // each, a record read absent (EntryJobs, a gone job's DeliveryJob)
        // 2,400, a job that exists two reads; under rule set L 500 a read,
        // present or absent.
        assert_eq!((v.switch_jobs(), v.entry_jobs(), v.absent(), v.job()), (3_700, 3_700, 2_400, 7_400));
        assert_eq!((L.switch_jobs(), L.entry_jobs(), L.absent(), L.job()), (500, 500, 500, 1_000));
    }

    /// From rule version 18 (P61 1.31; the draft rules, line 15837 and 40170-40196),
    /// at rule version 1's read prices, which rule
    /// version 18 keeps, each job priced by presence: 7,400 for one that
    /// exists, of either asset, 2,400 for one that is gone. Phase 5 meets a
    /// JOBS item with four present jobs that opens its queue bucket,
    /// 40,700, and CLAIM_END items, 11,100 for a present job of either
    /// asset and 6,100 for a gone one; then phase 7, past phase 6, walks
    /// the outbox's indexes below `jobsTo`: the unit that opens it reads
    /// SwitchJobs, 37,000 with four present jobs; an index with no
    /// EntryJobs, 2,400; one listing three present jobs and a gone one,
    /// 28,300. Index 3, at `jobsTo`, lists a job and is never walked, and
    /// the last index below it ends the deletion. Within a block a job a
    /// unit before deleted is gone: in one block phase 7's index 0 finds
    /// the four $fake6529 jobs its JOBS item took, 17,000, and index 2 the
    /// one a CLAIM_END item took, 23,300; a $6529 job stays.
    #[test]
    fn phase_7_and_the_job_items_unit_by_unit() {
        let v = work::Prices::V1;
        let mut s = State::default();
        let id = |b: u8| [b; 32];
        // Queue bucket 103: a JOBS item for index 0, a CLAIM_END item for
        // a $fake6529 job index 2 lists, a pending credit that deletes, an
        // item of another kind, a CLAIM_END item for a gone job and one
        // for a $6529 job index 2 lists.
        s.queue.insert(103, vec![None, None, Some(([7; 32], true)), None, None, None]);
        s.job_items.insert((103, 0), JobItem::Jobs { index: 0 });
        s.job_items.insert((103, 1), JobItem::ClaimEnd { job: id(0x20) });
        s.job_items.insert((103, 4), JobItem::ClaimEnd { job: id(0x08) });
        s.job_items.insert((103, 5), JobItem::ClaimEnd { job: id(0x21) });
        // EntryJobs: four $fake6529 jobs at index 0; none at 1; at 2 a
        // $fake6529 job, a $6529 one, a gone one and a $fake6529 one; and
        // one at 3, jobsTo itself.
        s.entry_jobs.insert(0, vec![id(0x10), id(0x11), id(0x12), id(0x13)]);
        s.entry_jobs.insert(2, vec![id(0x20), id(0x21), id(0x22), id(0x23)]);
        s.entry_jobs.insert(3, vec![id(0x30)]);
        for j in [0x10, 0x11, 0x12, 0x13, 0x20, 0x23, 0x30] {
            s.jobs.insert(id(j), JobRead::Retired);
        }
        s.jobs.insert(id(0x21), JobRead::Kept);
        let c = switch_cursor(&step(106, 104, 0, 0, Some(103))).unwrap();
        let c = Cursor { phase: PHASE_PENDING, next: 103, queue_to: 103, jobs_to: 3, ..c };
        assert_eq!(c.check(), Ok(()));
        // Unit by unit, each from the state as given.
        let mut got = Vec::new();
        let mut at = Some(c);
        while let Some(c) = at {
            let (u, next) = c.unit_at(&s, &v);
            got.push((u.action, u.closes, u.work));
            at = next;
        }
        use Action::*;
        let end = |seq, item| DeliveryJobEnd { bucket: 103, seq, item };
        let claim = |job| JobItem::ClaimEnd { job };
        assert_eq!(
            got,
            vec![
                (end(0, JobItem::Jobs { index: 0 }), false, 40_700),
                (end(1, claim(id(0x20))), false, 11_100),
                (QueueItem { bucket: 103, seq: 2, delete_pending: Some([7; 32]) }, false, 18_500),
                (QueueItem { bucket: 103, seq: 3, delete_pending: None }, false, 3_700),
                (end(4, claim(id(0x08))), false, 6_100),
                (end(5, claim(id(0x21))), true, 11_100),
                (Jobs { index: 0 }, true, 37_000),
                (Jobs { index: 1 }, true, 2_400),
                (Jobs { index: 2 }, true, 28_300),
            ]
        );
        // In one block, index 0's jobs and 0x20 are gone by phase 7: index
        // 0 is SwitchJobs, EntryJobs and four gone jobs, 3,700 + 3,700 +
        // 4 x 2,400; index 2 is EntryJobs, 0x20 gone, 0x21 and 0x23
        // present and 0x22 gone, 3,700 + 2,400 + 7,400 + 2,400 + 7,400.
        let b = block_at(c, &s, u64::MAX, 1_024, &v).unwrap();
        let works: Vec<u64> = b.units.iter().map(|u| u.work).collect();
        assert_eq!(works, [40_700, 11_100, 18_500, 3_700, 6_100, 11_100, 17_000, 2_400, 23_300]);
        assert_eq!((b.work, b.cursor), (7_400 + works.iter().sum::<u64>(), None));
        // In blocks of six units and the rest: phase 5 alone, then a block
        // that starts at index 0, reads SwitchJobs in its first unit and
        // reads the jobs from its own start.
        let b = block_at(c, &s, u64::MAX, 6, &v).unwrap();
        let at0 = b.cursor.unwrap();
        assert_eq!((b.units.len(), at0.phase, at0.next), (6, PHASE_JOBS, 0));
        let b = block_at(at0, &s, u64::MAX, 1_024, &v).unwrap();
        assert_eq!((b.units.len(), b.work, b.cursor), (3, 7_400 + 37_000 + 2_400 + 28_300, None));
        // A block that starts past index 0 reads SwitchJobs at its start.
        let rest = block_at(at0, &s, u64::MAX, 1, &v).unwrap().cursor.unwrap();
        assert_eq!((rest.phase, rest.next, rest.jobs_to), (PHASE_JOBS, 1, 3));
        let b = block_at(rest, &s, u64::MAX, 1_024, &v).unwrap();
        assert_eq!((b.units.len(), b.work, b.cursor), (2, 7_400 + 3_700 + 2_400 + 28_300, None));
    }

    /// Without pools phase 6 has no position, whatever `jobsTo` (its walk
    /// with pools: `phase_6_walks_the_assets_made_before_the_switch`). Phase 7 follows phase 5,
    /// or the last earlier phase with a position, where `jobsTo` is above
    /// 0, and a stored cursor in it is checked as in phases 3 and 4: an
    /// index below `jobsTo`, and `sub`, `subEnd` and `subject` at 0.
    #[test]
    fn phase_7_comes_after_phase_5_and_is_checked() {
        let s = State::default();
        let bad = Err(crate::Error::InvalidRecord);
        let c = switch_cursor(&step(106, 103, 2, 2, Some(103))).unwrap();
        // The last queue bucket ends the walk with no SwitchJobs, and opens
        // phase 7 with one.
        let end = Cursor { phase: PHASE_PENDING, next: c.queue_to, ..c };
        assert_eq!(end.unit_at(&s, &L).1, None);
        let with = Cursor { jobs_to: 2, ..end };
        let opened = with.unit_at(&s, &L).1.unwrap();
        assert_eq!((opened.phase, opened.next, opened.sub, opened.sub_end), (PHASE_JOBS, 0, 0, 0));
        assert_eq!(with.range(PHASE_POOLS), (1, 0));
        assert_eq!(Cursor { phase: PHASE_POOLS, next: 1, ..with }.check(), bad);
        // Phase 7's indexes below jobsTo pass, jobsTo does not, and with
        // jobsTo 0 none does.
        let at = |next| Cursor { phase: PHASE_JOBS, next, ..with };
        assert_eq!((at(0).check(), at(1).check(), at(2).check()), (Ok(()), Ok(()), bad));
        assert_eq!(Cursor { jobs_to: 0, ..at(0) }.check(), bad);
        let o = at(1);
        for x in [Cursor { sub: 1, sub_end: 2, ..o }, Cursor { sub_end: 1, ..o }, Cursor { subject: [7; 32], ..o }] {
            assert_eq!(x.check(), bad, "{x:?}");
        }
        // Its last index ends the walk; no phase follows it.
        assert_eq!(o.unit_at(&s, &L).1, None);
        assert_eq!(Cursor { phase: PHASE_JOBS + 1, next: 0, ..with }.check(), bad);
        // With an empty queue, the last address passes on to phase 7.
        let last = Cursor { phase: PHASE_ADDRESSES, next: 2, queue_from: c.queue_to + 1, ..with };
        assert_eq!(last.check(), Ok(()));
        let after = last.unit_at(&s, &L).1.unwrap();
        assert_eq!((after.phase, after.next), (PHASE_JOBS, 0));
    }

    /// Phase 6 with pools (P61 "Pools", rule version 19): $6529 numbered
    /// 6, numbers 3 and 5 pool shares. Its opening with number 2, then 3 to
    /// 5, one a unit, a share's unit reading its pool's reserve too; then
    /// phase 7 where `jobsTo` is above 0. Without pools the same cursor
    /// walks as before, and with no asset made before the switch the
    /// opening closes the phase.
    #[test]
    fn phase_6_walks_the_assets_made_before_the_switch() {
        let s = State { asset_6529: 6, shares: [(3, [0x53; 32]), (5, [0x55; 32])].into(), ..State::default() };
        // Phase 1's one empty day, phase 5's one empty bucket, then phase 6.
        let c = switch_cursor(&step(106, 104, 0, 0, None)).unwrap();
        let c = Cursor { accounts: 0, queue_from: 107, queue_to: 107, pools: true, ..c };
        let b = block_at(c, &s, u64::MAX, 1_024, &L).unwrap();
        let got: Vec<_> = b.units.iter().map(|u| (u.action, u.closes, u.work)).collect();
        use Action::*;
        assert_eq!(
            got,
            vec![
                (EmptyDay { day: 105 }, true, 500),
                (EmptyQueueBucket { bucket: 107 }, true, 500),
                (AssetNumber { number: 2, asset: [2; 32], pool: None }, false, 1_500),
                (AssetNumber { number: 3, asset: [3; 32], pool: Some([0x53; 32]) }, false, 1_500),
                (AssetNumber { number: 4, asset: [4; 32], pool: None }, false, 1_000),
                (AssetNumber { number: 5, asset: [5; 32], pool: Some([0x55; 32]) }, true, 1_500),
            ]
        );
        assert_eq!(b.cursor, None);
        assert_eq!(c.range(PHASE_POOLS), (0, 0));
        // Phase 7 follows it: SwitchJobs' read and index 0's absent
        // EntryJobs.
        let jobs = block_at(Cursor { jobs_to: 1, ..c }, &s, u64::MAX, 1_024, &L).unwrap();
        assert_eq!(jobs.units[..6], b.units[..]);
        assert_eq!(jobs.units[6..], [Unit { action: Jobs { index: 0 }, closes: true, work: 1_000 }]);
        // Stopped inside it, the cursor checks; without pools phase 6 has
        // no position, so the same cursor is refused and the walk ends
        // after phase 5, unit for unit as before.
        let inside = Cursor { phase: PHASE_POOLS, next: 0, sub: 2, sub_end: 4, ..c };
        assert_eq!(inside.check(), Ok(()));
        assert_eq!(inside.unit_at(&s, &L).0.action, AssetNumber { number: 4, asset: [4; 32], pool: None });
        let bad = Err(crate::Error::InvalidRecord);
        assert_eq!(Cursor { pools: false, ..inside }.check(), bad);
        assert_eq!(Cursor { next: 1, ..inside }.check(), bad);
        assert_eq!(Cursor { sub: 4, ..inside }.check(), bad);
        let without = block_at(Cursor { pools: false, ..c }, &s, u64::MAX, 1_024, &L).unwrap();
        assert_eq!(without.units, b.units[..2].to_vec());
        // With nothing made before the switch, $6529 numbered 2, the
        // opening closes the phase in one unit.
        let none = State { asset_6529: 2, ..State::default() };
        let b = block_at(c, &none, u64::MAX, 1_024, &L).unwrap();
        assert_eq!(b.units.last().map(|u| (u.action, u.closes, u.work)), Some((NoAssetNumbers, true, 500)));
        let v = work::Prices::V1;
        assert_eq!((v.open_pools(), v.asset_number(), v.share()), (3_700, 7_400, 3_700));
        assert_eq!((L.open_pools(), L.asset_number(), L.share()), (500, 1_000, 500));
    }
}
