//! 3.2's commit rule from rule version 13, counted jointly (P61 3.2 at
//! the reference, "From rule version
//! 13 the rule counts the steps that share the system budget together";
//! the reference's `joint_commit.py`, which `schedule.system_commit_records`
//! calls from rule version 13).
//!
//! The steps that draw on a block's system budget share that one budget
//! (5.1), so from rule version 13 the rule counts them together, not each
//! at the whole budget alone (`Rules::system_commit_records` before it). A
//! block's system records are at most the sum of five parts:
//! - the free part: each budget-drawing step's first unit, at the most
//!   records one unit of that step writes (a first unit always runs, and
//!   the budget is passed by at most one unit a step);
//! - the fill: the most records any mix of the steps' other units writes
//!   within the system budget, each unit at its price and its most
//!   records, each step within its own limits (MERGE_WORK within half the
//!   budget and 30,000 RU more, the best-effort walk within its share), an
//!   exact knapsack over the units' prices in hundreds of RU;
//! - the records the steps share, each key once a block;
//! - the writes inside the steps at no RU (`rules::NO_RU_WRITES`, and the
//!   settle walk's finish beyond its AwardDay);
//! - the separate parts, each at its own most and charged no RU: 8.1's
//!   lapse sweep at its cap and the renewals' marks, the day's membership
//!   records, the fence cursor's chunk where the seat runs, the records
//!   slot processing writes in rule version 13's opening block and rule
//!   version 18's entry block, and `importRecordsPerBlock`.
//!
//! The count is the larger of the settle's block and the switch deletion's,
//! which never run in one block. Its unit kinds are the reference's, each at
//! the reference's price and records (`kinds`, which the tests pin to it), so
//! the count is the reference's; and as the reference takes each unit at its
//! step's price or less and its records or more, against the steps as the
//! validator runs them it can only be over. Past `EXACT_HUNDREDS_MAX`
//! hundreds of budget the fill counts the densest kind's rate over the
//! whole budget, and every once-a-block unit beside it: more, never fewer.
//! The prices are rule version 1's whatever the rule set's, as 3.2's other
//! rules take them (`work::Prices::for_3_2_system_rules`).
//!
//! From rule version 14 (P61 3.2 and 1.23 in
//! draft A) the 6529 NFT market's queue,
//! MARKET, runs last, a step of its own: its first ORDER_END in the free
//! part, its others in the fill, each at 20,300 RU and 6 records, and its
//! head record once among the shared records. The count takes the step
//! where the rule set runs the market (`Rules::market`), as the system
//! step runs the queue (chain-exec `items::run_market_queue`): rule version
//! 14's row on, `MARKET_FROM`.
//!
//! At rule version 13 with rule version 12's entry values
//! (`importRecordsPerBlock` 6,293, `awardWalkDaysMax` 1) the rule counts
//! 8,015 of the 23,776, and 8,017 in the block that runs the opening step
//! and the handle corrections' activation; at rule version 14 with the same
//! values, 8,022: the MARKET queue's first item and its head record beside
//! rule version 13's 8,015; and at rule version 15,
//! 8,022 again, in its entry's block too, which runs no opening records
//! (`FIGURES`). From rule version 17 (founder-run champions, proposed) the
//! daily champion pass's first unit adds 1 to the free part
//! (`championPass`) and ChampionScan 1 to the shared records
//! (`championScan`): 8,024. Rule version 18's entry block writes the listed
//! contracts' EthDeliver beside them: 8,025 there.
//!
//! Under a rule set with messaging devices (`Rules::devices`, which row 18
//! opens; P61 "Messaging devices and records") the queue has one
//! kind more, a GRANT_END that also deletes the key's MlsDevice, and
//! MERGE_WORK one more, step 3's unit that revokes a grant of q and
//! deletes its MlsDevice. Neither is denser than the kinds beside it, so
//! the count does not move: 8,024 at the opening rule version, and 8,025
//! in rule version 18's entry block (the draft rules lines 26365-26367 at
//! the reference; the reference's `schedule.queue_kinds` and
//! `joint_commit._merge_kinds` there).

use crate::merges::commit as m;
use crate::rules::{Rules, NO_RU_WRITES};
use crate::work::ptdh::{self, Item};
use crate::work::{from_reads, Prices};

/// The rule version from which 3.2's commit rule counts jointly.
pub const JOINT_FROM: u32 = 13;

/// The figures 3.2 states for the joint count (the reference for rule
/// version 13, draft A for rule version 14, draft B for rule version 15,
/// draft C for rule versions 16 and 17, and draft D for rule version 17's
/// entry block), each a case of its `vectors-commit.json` (`jointCommit`):
/// (the case, the rule version, `awardWalkDaysMax`,
/// `importRecordsPerBlock`, the entry's block, the records). Rule version
/// 13 at rule version 12's entry values, and at rule version 10's values
/// with one-day and seven-day walks; rule versions 14 to 17 at rule version
/// 12's entry values, 15's and 17's entry blocks beside them. At draft C
/// rule version 16, a day with no change, counts 15's 8,022, and
/// founder-run champions add 2 from rule version 17, 8,024. Rule version
/// 17's entry block counts 8,024 too: it writes no EthDeliver, since the
/// listed contracts open at rule version 18 (the draft rules line 39133 at
/// the reference). Rule version 18 counts 8,024, its
/// families adding no record to the binding block, and 8,025 in its entry's
/// block, which writes EthDeliver (`ETH_DELIVER_OPENING_RECORDS`).
/// The figures are kept here alone; the tests read them.
pub const FIGURES: [(&str, u32, u16, u32, bool, u64); 14] = [
    ("ruleVersion13", 13, 1, 6_293, false, 8_015),
    ("ruleVersion13Opening", 13, 1, 6_293, true, 8_017),
    ("ruleVersion13Walk1", 13, 1, 6_400, false, 8_122),
    ("ruleVersion13Walk1Opening", 13, 1, 6_400, true, 8_124),
    ("ruleVersion13Walk7", 13, 7, 6_400, false, 8_144),
    ("ruleVersion13Walk7Opening", 13, 7, 6_400, true, 8_146),
    ("ruleVersion14", 14, 1, 6_293, false, 8_022),
    ("ruleVersion15", 15, 1, 6_293, false, 8_022),
    ("ruleVersion15Opening", 15, 1, 6_293, true, 8_022),
    ("ruleVersion16", 16, 1, 6_293, false, 8_022),
    ("ruleVersion17", 17, 1, 6_293, false, 8_024),
    ("ruleVersion17Opening", 17, 1, 6_293, true, 8_024),
    ("ruleVersion18", 18, 1, 6_293, false, 8_024),
    ("ruleVersion18Opening", 18, 1, 6_293, true, 8_025),
];

/// The most hundreds of RU of system budget the fill counts exactly: 10,000,000
/// RU, five times rule version 10's budget. Past it the fill is the densest
/// kind's rate over the budget and the once-a-block units (`fill`), so a rule
/// set's check stays bounded in time and memory however large its maxRu.
pub const EXACT_HUNDREDS_MAX: u64 = 100_000;

/// The rule version whose opening block writes the records below, outside
/// the budget, at slot processing: rule version 13's opening step's one
/// ("Ethereum input: rule version 13") and the handle corrections'
/// `HandleFixImport` ("Handle corrections: rule version 13").
pub const OPENING_RULE_VERSION: u32 = 13;
pub const OPENING_STEP_RECORDS: u64 = 1;
pub const HANDLE_FIX_ACTIVATION_RECORDS: u64 = 1;

/// The rule version whose entry block writes the listed contracts'
/// EthDeliver at slot processing, outside the budget, after rule version
/// 13's opening at the same slot (the Ethereum lines' "The opening";
/// chain-exec `eth::lines::open`): 1 record, `ethDeliverOpening` (the
/// reference's `joint_commit.entry_block_records`).
pub const ETH_DELIVER_OPENING_RULE_VERSION: u32 = 18;
pub const ETH_DELIVER_OPENING_RECORDS: u64 = 1;

/// The Ethereum input's clean-up, from rule version 13: its first unit and
/// the stop write after it, 3, in the free part; its other units, each
/// deleting a root's EthRootAt and the EthTally it names, 2 records for 2
/// reads and 2 writes, in the fill.
pub const ETH_CLEAN_FROM: u32 = 13;
const ETH_CLEAN_FREE: u64 = 2 + 1;

/// 7.5's marks' clean-up, from rule version 13 (`settle_start`): its first
/// unit, a mark and the day's AttestDay, 3, in the free part; its other
/// units in the fill; MarkClean once among the shared records.
pub const MARKS_FROM: u32 = 13;
const MARK_CLEAN_FREE: u64 = 3;

/// The queue's kinds the summed count's `rules::queue_kinds` does not list,
/// which the joint count takes as the reference's `schedule.queue_kinds`
/// does: from rule version 12 the 6529 NFT's RECEIPT_END (1.22), 10 records
/// (the Receipt's deletion, the Class's pendingQty, the Work's provenance
/// root or the numbered Unit, the sender's Holding and its two Owned
/// counters, both ReceiptCounts, its QueueItem's deletion and its bucket's
/// record) at `work::nft::receipt_end`; and from rule version 13
/// ETH_PROOF_END (1.20), the record's deletion with its QueueItem's and its
/// bucket's record, 3, at 5,000 and a read, or an EthHeader's item, which
/// can add itself again, 4, at two reads more (the reference's
/// `eth_proof.PROOF_END_RU`, `PROOF_END_RE_RU`).
pub const RECEIPT_END_FROM: u32 = 12;
const RECEIPT_END_RECORDS: u64 = 10;
pub const ETH_PROOF_END_FROM: u32 = 13;
const ETH_PROOF_END_COMPUTE: u64 = 5_000;
const ETH_PROOF_END_RECORDS: u64 = 3;
const ETH_PROOF_END_HEADER_RECORDS: u64 = 4;

/// The 6529 NFT market's queue, MARKET (queue 4), from rule version 14
/// (1.23): a step of its own, last of system work. Each item is an
/// ORDER_END at `work::market::ORDER_END_RUN`, 20,300 RU, writing at most 6
/// records (its QueueItem's deletion and its bucket's record, the Order's
/// deletion, MakerOrders, and for pooled units the maker's Holding and the
/// Work; a numbered unit's writes 5); its queue's head record is shared.
/// The rule version whose row opens the market; the count reads the rule
/// set's own `Rules::market`.
pub const MARKET_FROM: u32 = 14;
const ORDER_END_RECORDS: u64 = 6;
const MARKET_QUEUE_SHARED: u64 = 1;

/// Founder-run champions' daily champion pass (rule version 17),
/// a step of its own after the rating scan, where the rule set runs the
/// champions (`Rules::champions`): a unit per champion reads the Champion,
/// the REP total and cap(c), with its compute
/// (`work::champions::PASS_UNIT`, the same in every table), and writes the
/// Champion at most (`work::champions::PASS_RECORDS`); ChampionScan, once a
/// block, is shared.
const CHAMPION_UNIT_RECORDS: u64 = crate::work::champions::PASS_RECORDS;
const CHAMPION_SCAN_SHARED: u64 = 1;

/// Each freeze notice removes its item and at most one bucket. Each
/// clock has one head and can bring one finished bucket from the prior
/// block. The day head uses WorkCursor and the minute head uses Queue.
const NOTICE_RECORDS: u64 = 2;
const NOTICE_SHARED: u64 = 4;

/// Messaging devices' two kinds, where the rule set has them (`Rules::devices`;
/// P61 "Messaging devices and records", "The commit rule", the draft rules lines
/// 26349-26359). A GRANT_END that deletes the grant's
/// SessionKey also deletes the key's MlsDevice when present: 1.14's 21 records
/// and the MlsDevice, 22, at rule version 6's GRANT_END and one present read
/// more (79,000 RU at rule version 1's prices). MERGE_WORK's step 3 unit that
/// revokes a grant of q writes q's Capability, SessionKey and Principal, the
/// NAMESPACE_CLEANUP QueueItem it queues and that day's QueueBucket, and the
/// MlsDevice, 6 records, at the grant's read, 3,000, CAPABILITY_REVOKE's 15,700
/// and one present read more, and the step's own
/// `merges::commit::STEP_PER_UNIT` (27,400 RU).
const GRANT_END_DEVICE_RECORDS: u64 = 22;
const MERGE_DEVICE_REVOKE_RECORDS: u64 = 6;

/// The champion pass's unit: `work::champions::PASS_UNIT` whatever the
/// prices, as the reads it holds are 3,700 in every table.
fn champion_unit(_: &Prices) -> u64 {
    crate::work::champions::PASS_UNIT
}

/// 8.10's clean-up from rule version 5: its first unit and the pair's end
/// after it, which runs with no room test, 6.
const ATTEST_CLEAN_FREE: u64 = 4 + 2;

/// 5.6's rating scan's reduction that deletes a rater's last rating of
/// matter 3 under a live pTDH grant: two RatingTotal, the Rating, its
/// RatingByTarget, the RatingAt, the RaterBudget, the moved RaterAt and
/// RaterBudget and the last RaterAt and RaterCount[3], and the grant's and
/// the summary's `used`, 12.
const RATING_EMPTIES: u64 = 2 + 1 + 1 + 1 + 1 + 3 + 1 + 2;

/// 1.16's vote scan: a unit writes up to 8 at a cut to 0's price, 7 reads
/// and 5,000 (chain-exec's `decisions::Work::scan_cut_to_zero`); the one
/// carried end of an empty budget, 5 records for 5 reads.
const VOTE_UNIT_RECORDS: u64 = 8;
const VOTE_CUT_COMPUTE: u64 = 5_000;

/// 7.5's best-effort walk's settling unit: VestEntries, the two balances,
/// an AUTO account's CLAIMABLE balance, the address credit with its first
/// number records (4), the Bucket and the list's removal (6).
const WALK_SETTLE_RECORDS: u64 = 1 + 2 + 1 + 4 + 1 + 6;

/// MERGE_WORK's room: a unit after its first starts only below half the
/// budget, and the last may pass it by its own price, at most a step of
/// 25,000 and its 5,000.
const MERGE_STEP_ROOM: u64 = 25_000 + 5_000;

/// 7.5's settle unit work and 3.6's deletion's, rule version 1's (the
/// reference's `settle.py` and `switch.py`; chain-econ's `daily::work` and
/// `switch::work` V1 tables, which chain-econ's tests hold these to): an
/// account's turn, a bucket settled, a key bucket folded, an account that
/// has left, VestEntries and its compute, a linear day, a key bucket's
/// KeyDay, the mode's read, the marks' clean-up's units; and the
/// deletion's key index, open day, key bucket, number, queue item, pending
/// check and delete, and its VestEntries read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnitWork {
    pub account: u64,
    pub bucket: u64,
    pub fold: u64,
    pub leave: u64,
    pub vest_entries: u64,
    pub linear_day: u64,
    pub day_keyday: u64,
    pub mode: u64,
    pub mark_clean: u64,
    pub mark_day: u64,
    pub mark_day_end: u64,
    pub key_index: u64,
    pub open_day: u64,
    pub key_bucket: u64,
    pub number: u64,
    pub queue_item: u64,
    pub pending_check: u64,
    pub pending_delete: u64,
    pub deletion_vest: u64,
    /// The vote scan's cut to 0.
    pub vote_cut: u64,
}

impl UnitWork {
    /// At the 3.2 system rules' prices (rule version 1's).
    pub fn v1() -> UnitWork {
        UnitWork::of(Prices::for_3_2_system_rules())
    }

    fn of(p: &Prices) -> UnitWork {
        let fr = |old, compute| from_reads(old, compute, p.read());
        UnitWork {
            account: fr(2_000, 0),
            bucket: fr(3_500, 500),
            fold: fr(4_000, 0),
            leave: fr(1_000, 0),
            vest_entries: p.vest_read() + crate::rules::VEST_COMPUTE,
            linear_day: 1_000,
            day_keyday: fr(500, 0),
            mode: fr(500, 0),
            mark_clean: 2 * (p.read() + p.commit()),
            mark_day: p.read(),
            mark_day_end: p.commit(),
            key_index: fr(1_000, 0),
            open_day: fr(500, 0),
            key_bucket: fr(2_000, 0),
            number: fr(1_500, 0),
            queue_item: fr(500, 0),
            pending_check: fr(1_000, 0),
            pending_delete: fr(1_000, 0),
            deletion_vest: p.vest_read(),
            vote_cut: 7 * p.read() + VOTE_CUT_COMPUTE,
        }
    }

    /// One unit of the marks' clean-up on a day with `keys` marks, `i`
    /// already deleted; with `reads_day`, the block's first unit on the
    /// day, which reads its AttestDay. Every caller passes `keys` of 1 or
    /// more (a day with no mark has no unit here).
    fn mark_clean_unit(&self, keys: u64, i: u64, reads_day: bool) -> Item {
        let last = i + 1 == keys;
        let day = if reads_day { self.mark_day } else { 0 };
        let end = if last { self.mark_day_end } else { 0 };
        Item { price: self.mark_clean + day + end, records: 2 + u64::from(last) }
    }
}

/// The settle's unit with the most records: a key bucket settled over the
/// walk's `cap` days, 2 x cap + 8, or a leaver's 13 when that is more.
pub fn settle_most(cap: u64) -> u64 {
    (2 * cap + 8).max(13)
}

/// The settle walk's finish beyond the one AwardDay the shared records
/// hold: an AwardDay a day of the walk, a DaySplits for each day after the
/// first, and SettleRange for a walk of more than one day.
pub fn finish_extra(cap: u64) -> u64 {
    (cap + cap.saturating_sub(1) + u64::from(cap > 1)).saturating_sub(1)
}

/// Which block the count is of: the settle's or the switch deletion's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    Settle,
    Deletion,
}

/// The five parts of one block's count, each summed (the reference's
/// `joint_commit_records` parts: `free`, `fill`, `shared`, `noRu`, then the
/// separate parts by name).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JointParts {
    pub free: u64,
    pub fill: u64,
    pub shared: u64,
    pub no_ru: u64,
    pub sweep: u64,
    pub renewal_marks: u64,
    pub membership_day: u64,
    pub import: u64,
    pub fence_cursor: u64,
    /// The entry block's slot-processing records: at rule version 13 the
    /// opening step's and `HandleFixImport`, 2; at rule version 18 the
    /// listed contracts' EthDeliver, 1; 0 in any other block.
    pub opening: u64,
}

impl JointParts {
    pub fn total(&self) -> u64 {
        [
            self.free,
            self.fill,
            self.shared,
            self.no_ru,
            self.sweep,
            self.renewal_marks,
            self.membership_day,
            self.import,
            self.fence_cursor,
            self.opening,
        ]
        .iter()
        .fold(0u64, |a, x| a.saturating_add(*x))
    }
}

/// One block's count step by step, by the reference's names
/// (`joint_detail`'s groups: `free`, `fill`, `shared`, `noRu`, `separate`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Steps {
    pub free: Vec<(&'static str, u64)>,
    pub fill: u64,
    pub shared: Vec<(&'static str, u64)>,
    pub no_ru: Vec<(&'static str, u64)>,
    pub separate: Vec<(&'static str, u64)>,
}

/// The unit kinds a block's fill counts, as (price in RU, records): the
/// pool of the steps that draw on the shared budget with no RU cap of
/// their own and the ones a block runs at most once, MERGE_WORK's (any
/// mix, and once), and the best-effort walk's (the settle's block alone).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kinds {
    pub pool: Vec<Item>,
    pub once: Vec<Item>,
    pub merge: Vec<Item>,
    pub merge_once: Vec<Item>,
    pub walk: Vec<Item>,
}

fn settle_kinds(w: &UnitWork, cap: u64, p: &Prices) -> Vec<Item> {
    let fr = |old, compute| from_reads(old, compute, p.read());
    let vest2 = 2 * w.vest_entries;
    let mut out = vec![
        Item { price: w.account + w.leave, records: 13 },
        Item { price: w.bucket, records: 13 },
        Item { price: w.account + w.bucket + w.leave, records: 26 },
        Item { price: w.fold + vest2, records: 11 },
        Item { price: w.account + w.fold + vest2 + w.leave, records: 24 },
    ];
    for d in 1..=cap {
        let price = w.bucket + w.vest_entries + (d - 1) * (w.linear_day + w.day_keyday) + w.mode + fr(1_500, 0);
        out.push(Item { price, records: 2 * d + 8 });
    }
    out
}

/// 3.6's deletion units: a key index, 3; an empty day, 1; a bucket under
/// vestRule 2, 4; a pending item, 4; a number, 2.
fn deletion_kinds(w: &UnitWork) -> Vec<Item> {
    vec![
        Item { price: w.key_index, records: 3 },
        Item { price: w.open_day, records: 1 },
        Item { price: w.key_bucket + w.deletion_vest, records: 4 },
        Item { price: w.queue_item + w.pending_check + w.pending_delete, records: 4 },
        Item { price: w.number, records: 2 },
    ]
}

/// The queue's kinds at rule version `version`: `rules::queue_kinds` and
/// the ones it leaves out (`RECEIPT_END_FROM`, `ETH_PROOF_END_FROM`), and
/// 6529 AI's AI_CHANNEL_SETTLE where the rule set runs the paid channels
/// (`Rules::ai_channels`): 23,500 RU from the system budget, flat, and 5
/// records, sparser than ESCROW_END's first class, so the count doesn't
/// grow; and where it has messaging devices (`Rules::devices`) a GRANT_END
/// that deletes a device record, sparser than GRANT_END's 21 at 75,300.
fn queue_kinds(r: &Rules, p: &Prices) -> Vec<Item> {
    let mut items = crate::rules::queue_kinds(p, r.version, r.identity_extras);
    if r.version >= RECEIPT_END_FROM {
        items.push(Item { price: crate::work::nft::receipt_end(p), records: RECEIPT_END_RECORDS });
    }
    if r.version >= ETH_PROOF_END_FROM {
        let end = ETH_PROOF_END_COMPUTE + p.read();
        items.push(Item { price: end, records: ETH_PROOF_END_RECORDS });
        items.push(Item { price: end + 2 * p.read(), records: ETH_PROOF_END_HEADER_RECORDS });
    }
    if r.ai_channels() {
        use crate::work::ai_channels::{SETTLE_PRICE, SETTLE_RECORDS};
        if crate::ai_payments::extended(r) {
            // A bridge can change eight index records plus the pop and push
            // (two buckets, two items, one head). Share the cheaper price of
            // the two queues, conservatively, including for a stale pop.
            items.push(Item { price: crate::work::ai_channels::payment_settle(), records: 13 });
        } else {
            items.push(Item { price: SETTLE_PRICE, records: SETTLE_RECORDS });
        }
    }
    if r.devices() {
        items.push(Item { price: p.v6_grant_end() + p.read(), records: GRANT_END_DEVICE_RECORDS });
    }
    items
}

/// The within-budget unit kinds of every step that draws on the shared
/// budget with no RU cap of its own, and the kinds a block runs at most
/// once.
fn pool_kinds(r: &Rules, block: Block, p: &Prices, w: &UnitWork) -> (Vec<Item>, Vec<Item>) {
    let fr = |old, compute| from_reads(old, compute, p.read());
    let (read, commit) = (p.read(), p.commit());
    let mut items = match block {
        Block::Settle => settle_kinds(w, u64::from(r.award_walk_days_max()), p),
        Block::Deletion => deletion_kinds(w),
    };
    // 8.5's raise: FaultRaise and a record a name, at most 3, and the
    // FaultDay of the day the unit finishes.
    items.extend((0..4).map(|n| Item { price: fr(1_500, 0) + read * (1 + 2 * n), records: 1 + n + 1 }));
    // 8.1's roster scan.
    items.push(Item { price: fr(3_000, 1_500) + fr(1_000, 0), records: 2 });
    // 4.4's expiry queue, every kind that runs under the rule version.
    items.extend(queue_kinds(r, p));
    if crate::ai_payments::extended(r) && crate::ai_payments::index_hold(r) {
        // Catch-up is budgeted. Count even a removal at minimum record
        // width, omit reads and round price down to keep an upper bound.
        use crate::work::ai_channels::{COMPUTE, MIGRATION_LIMITS};
        for records in 1..=MIGRATION_LIMITS.writes as u64 {
            let price = COMPUTE + records * 66 * u64::from(r.state_ru_per_byte);
            items.push(Item { price: price / 100 * 100, records });
        }
    }
    // 5.6's rating scan under the pTDH row, its emptying reduction and a
    // rater whose merge gets a place: its Approval-style three reads and a
    // purge approver's compute, a read and an absent read.
    items.extend(ptdh::rating_items(p));
    items.push(Item { price: ptdh::rating_reduced(p, true, true).price(p), records: RATING_EMPTIES });
    items.push(Item { price: 3 * read + crate::work::PURGE_PER_APPROVER + read + p.absent(), records: 3 });
    items.extend(ptdh::grant_scan_items(p));
    items.extend(ptdh::settle_items(p));
    items.push(Item { price: w.vote_cut, records: VOTE_UNIT_RECORDS });
    // 8.10's clean-up: a unit of 4 reads and 4 writes, one of 2 and 2, and
    // a pair's end of 3 and 3, 2 more.
    let rw = read + commit;
    items.extend([Item { price: 4 * rw, records: 4 }, Item { price: 2 * rw, records: 2 }]);
    items.push(Item { price: 3 * rw, records: 2 });
    if r.version >= ETH_CLEAN_FROM {
        items.push(Item { price: 2 * rw, records: 2 });
    }
    if r.version >= MARKS_FROM {
        // A mark mid-day, a day's first, its last, and a day of one mark.
        for (keys, i) in [(3, 1), (2, 0), (2, 1), (1, 0)] {
            items.push(w.mark_clean_unit(keys, i, i == 0));
        }
    }
    if r.market() {
        // The MARKET queue's items after its first, each an ORDER_END.
        items.push(Item { price: crate::work::market::ORDER_END_RUN, records: ORDER_END_RECORDS });
    }
    if r.champions() {
        // The champion pass's units after its first, each a champion's
        // Champion.
        items.push(Item { price: champion_unit(p), records: CHAMPION_UNIT_RECORDS });
    }
    if crate::actions::active(r) {
        items.push(Item { price: crate::work::champions::FREEZE_LAPSE, records: NOTICE_RECORDS });
    }
    let once = vec![ptdh::end_entry().item(p), Item { price: 5 * read, records: 5 }];
    (items, once)
}

/// P65's merge unit's records: the end's, MergeWork and the reserve's
/// record.
fn p65_records() -> u64 {
    ptdh::end(8, true).writes + 2
}

/// 1.32's MERGE_WORK: its units after the first, any mix, and P65's merge
/// unit, and under a rule set with messaging devices step 3's unit that
/// revokes a grant of q and deletes its MlsDevice; and the units a block
/// runs at most once.
fn merge_kinds(r: &Rules, p: &Prices) -> (Vec<Item>, Vec<Item>) {
    let unit = m::RATING + m::STEP_PER_UNIT;
    let close = m::CLOSE + m::ALIAS * m::CLOSE_ALIASES + m::STEP_PER_UNIT;
    let p65 = ptdh::end(8, true).price(p) + ptdh::release(8).price(p) + 3_000 + m::STEP_PER_UNIT;
    let mut items = vec![
        Item { price: close + m::CLEARING, records: m::CLOSE_RECORDS + m::CLEARING_RECORDS },
        Item { price: close, records: m::CLOSE_RECORDS },
        Item { price: unit, records: m::RATING_RUN },
        Item { price: m::CLEARING, records: m::CLEARING_RECORDS },
        Item { price: p65, records: p65_records() },
    ];
    if r.devices() {
        let revoke = m::GRANT_READ + m::GRANT_REVOKE + p.read() + m::STEP_PER_UNIT;
        items.push(Item { price: revoke, records: MERGE_DEVICE_REVOKE_RECORDS });
    }
    let once = vec![
        Item { price: unit, records: m::RATING_RUN + m::REP_END },
        Item { price: unit, records: m::NIC_UNIT },
        Item { price: unit + m::MATTER_3_WAVE, records: m::MATTER_3_UNIT },
        Item { price: 3_000 + unit, records: m::STAGE_5_FIRST },
        Item { price: m::LEFTOVER + m::ROUTES + 2 * m::STEP_PER_UNIT, records: m::STAGE_2_RECORDS + m::ROUTES_RECORDS },
        // The block's last merge's own records, 0 RU in fact.
        Item { price: 100, records: m::MERGE_OWN },
    ];
    (items, once)
}

/// 7.5's best-effort walk: a removal at an account's turn, 6; a settling
/// unit, 15.
fn walk_kinds(w: &UnitWork) -> Vec<Item> {
    vec![
        Item { price: w.account, records: 6 },
        Item { price: w.account + w.bucket + w.vest_entries, records: WALK_SETTLE_RECORDS },
    ]
}

/// The unit kinds a block's fill counts at the rule set's values.
pub fn kinds(r: &Rules, block: Block) -> Kinds {
    kinds_at(r, block, Prices::for_3_2_system_rules())
}

fn kinds_at(r: &Rules, block: Block, p: &Prices) -> Kinds {
    let w = UnitWork::of(p);
    let (pool, once) = pool_kinds(r, block, p, &w);
    let (merge, merge_once) = merge_kinds(r, p);
    let walk = match block {
        Block::Settle => walk_kinds(&w),
        Block::Deletion => Vec::new(),
    };
    Kinds { pool, once, merge, merge_once, walk }
}

/// best[r]: the most records any multiset of `items` and any subset of
/// `once` writes within r hundred RU, r from 0 to `budget` / 100.
fn knapsack(items: &[Item], budget: u64, once: &[Item]) -> Vec<u64> {
    let mut best = ptdh::knapsack(&ptdh::kinds(items), budget / 100);
    for o in once.iter().filter(|o| o.records > 0) {
        let c = usize::try_from(ptdh::hundreds(o.price)).unwrap_or(usize::MAX);
        let before = best.clone();
        for (r, b) in best.iter_mut().enumerate().skip(c) {
            *b = (*b).max(before[r - c] + o.records);
        }
    }
    best
}

/// (records, least hundreds) at each count a group's table reaches.
fn steps(best: &[u64]) -> Vec<(u64, usize)> {
    let mut out: Vec<(u64, usize)> = Vec::new();
    for (r, &v) in best.iter().enumerate() {
        if out.last().is_none_or(|&(last, _)| v > last) {
            out.push((v, r));
        }
    }
    out
}

/// The fill: the most records the steps' units after their first write
/// within the budget, MERGE_WORK's within its room and the walk's within
/// its share, all three from the one budget. Past `EXACT_HUNDREDS_MAX`
/// hundreds of budget, every kind of the three at the densest one's rate
/// over the whole budget, and every once-a-block unit beside it: more,
/// never fewer.
fn fill(r: &Rules, k: &Kinds) -> u64 {
    let budget = r.system_work_ru();
    if budget / 100 > EXACT_HUNDREDS_MAX {
        let all: Vec<Item> = k.pool.iter().chain(&k.merge).chain(&k.walk).copied().collect();
        let rate = ptdh::at_densest(&ptdh::kinds(&all), budget / 100);
        let once: u64 = k.once.iter().chain(&k.merge_once).map(|o| o.records).sum();
        return rate.saturating_add(once);
    }
    let pool = knapsack(&k.pool, budget, &k.once);
    let gm = knapsack(&k.merge, budget / 2 + MERGE_STEP_ROOM, &k.merge_once);
    let walk_room = r.off_roster_share().unwrap_or(budget).min(budget);
    let gw = match k.walk.is_empty() {
        false => knapsack(&k.walk, walk_room, &[]),
        true => vec![0],
    };
    let cells = pool.len() - 1;
    let (sm, sw) = (steps(&gm), steps(&gw));
    let mut top = 0;
    for &(vm, cm) in &sm {
        for &(vw, cw) in &sw {
            if let Some(left) = cells.checked_sub(cm).and_then(|x| x.checked_sub(cw)) {
                top = top.max(pool[left] + vm + vw);
            }
        }
    }
    top
}

/// Each budget-drawing step's first unit, at its most records, by step.
fn free_steps(r: &Rules, block: Block, p: &Prices, w: &UnitWork) -> Vec<(&'static str, u64)> {
    let most = |items: &[Item]| items.iter().map(|i| i.records).max().unwrap_or(0);
    let chunked = match block {
        Block::Settle => settle_most(u64::from(r.award_walk_days_max())),
        Block::Deletion => most(&deletion_kinds(w)),
    };
    let walk = match block {
        Block::Settle => WALK_SETTLE_RECORDS,
        Block::Deletion => 0,
    };
    let mut out = vec![
        ("chunked", chunked),
        ("raise", 4),
        ("queue", most(&queue_kinds(r, p))),
        ("mergeWork", p65_records()),
        ("ratingScan", RATING_EMPTIES),
        ("grantScan", most(&ptdh::grant_scan_items(p))),
        ("voteScan", VOTE_UNIT_RECORDS),
        ("offRosterWalk", walk),
        ("rosterScan", 2),
        ("attestCleanUp", ATTEST_CLEAN_FREE),
        ("ptdhSettle", most(&ptdh::settle_items(p))),
    ];
    if r.version >= ETH_CLEAN_FROM {
        out.push(("ethCleanUp", ETH_CLEAN_FREE));
    }
    if r.version >= MARKS_FROM {
        out.push(("markCleanUp", MARK_CLEAN_FREE));
    }
    if r.market() {
        // The MARKET queue's first item, an ORDER_END.
        out.push(("market", ORDER_END_RECORDS));
    }
    if crate::ai_payments::extended(r) {
        out.push(("aiDeciding", 13));
        out.push(("aiReclaim", 13));
    }
    if r.champions() {
        // The champion pass's first unit, a champion's Champion.
        out.push(("championPass", CHAMPION_UNIT_RECORDS));
    }
    if crate::actions::active(r) {
        // Both notice clocks draw on one first item after reclaim.
        out.push(("championNotice", NOTICE_RECORDS));
    }
    out
}

/// Records the steps share, each key once a block, by step.
fn shared_steps(r: &Rules, block: Block) -> Vec<(&'static str, u64)> {
    let mut out = match block {
        // SettleCursor, FORFEIT_POOL, Asset, FEE_POOL, FeeShares, AwardDay,
        // and under vestRule 2 ForfeitEntries; OffRosterWalk; MERGE_WORK's
        // MergeDueQueue.
        Block::Settle => {
            vec![("settle", 6 + u64::from(r.is_linear())), ("offRosterWalk", 1), ("mergeWork", 1)]
        }
        // CurrencySwitch and the retired Asset; MergeDueQueue, FEE_POOL and
        // FeeShares.
        Block::Deletion => vec![("deletion", 2), ("mergeWork", 3)],
    };
    // RosterScan; BindingScan and the TdhDay its pass deletes; TdhDay and
    // Meta; the queue's head record; PtdhScan and PtdhReduce; VoteScan,
    // VoteReduce and VoterBudget; TdhClean.
    out.extend([
        ("rosterScan", 1),
        ("binding", 2),
        ("tdhDailyApply", 2),
        ("queue", 1),
        ("grantScan", 2),
        ("voteScan", 3),
        ("attestCleanUp", 1),
    ]);
    if r.version >= MARKS_FROM {
        out.push(("markCleanUp", 1));
    }
    if r.market() {
        // The MARKET queue's head record.
        out.push(("marketQueue", MARKET_QUEUE_SHARED));
    }
    if crate::ai_payments::extended(r) {
        // Clock, queue head, and a bucket left at a previous count boundary.
        out.push(("aiDecidingHeadAndBucket", 2));
        out.push(("aiClockHeadAndBucket", 3));
    }
    if r.champions() {
        // ChampionScan, its count, day and cursor.
        out.push(("championScan", CHAMPION_SCAN_SHARED));
    }
    if crate::actions::active(r) {
        out.push(("championNoticeHeadsAndBuckets", NOTICE_SHARED));
    }
    out
}

/// Writes inside the steps at no RU, by step: `NO_RU_WRITES` and, beside a
/// settle, the walk's finish.
fn no_ru_steps(r: &Rules, block: Block) -> Vec<(&'static str, u64)> {
    let finish = match block {
        Block::Settle => finish_extra(u64::from(r.award_walk_days_max())),
        Block::Deletion => 0,
    };
    NO_RU_WRITES.iter().copied().chain(std::iter::once(("settleFinish", finish))).collect()
}

/// The parts the steps' spending cannot change, by name.
fn separate_steps(r: &Rules, opening: bool) -> Vec<(&'static str, u64)> {
    let mut out = vec![
        ("sweep", r.sweep_cap().saturating_mul(4).saturating_add(r.lapse_chunks()).saturating_add(1)),
        ("renewalMarks", r.lapse_chunks()),
        ("membershipDay", 2),
        ("import", u64::from(r.import_records_per_block)),
    ];
    if r.validator_seat() {
        out.push(("fenceCursor", u64::from(crate::validator_seat::FENCE_CHUNK_WRITES) + 1));
    }
    if opening && r.version == OPENING_RULE_VERSION {
        out.push(("entryBlock", OPENING_STEP_RECORDS));
        out.push(("handleFixImport", HANDLE_FIX_ACTIVATION_RECORDS));
    }
    if opening && r.version == ETH_DELIVER_OPENING_RULE_VERSION {
        out.push(("ethDeliverOpening", ETH_DELIVER_OPENING_RECORDS));
    }
    out
}

/// One block's count step by step at the rule set's values.
pub fn block_steps(r: &Rules, block: Block, opening: bool) -> Steps {
    let p = Prices::for_3_2_system_rules();
    let w = UnitWork::of(p);
    let k = kinds_at(r, block, p);
    Steps {
        free: free_steps(r, block, p, &w),
        fill: fill(r, &k),
        shared: shared_steps(r, block),
        no_ru: no_ru_steps(r, block),
        separate: separate_steps(r, opening),
    }
}

/// One block's count at the rule set's values: its five parts.
pub fn block_parts(r: &Rules, block: Block, opening: bool) -> JointParts {
    let s = block_steps(r, block, opening);
    let sum = |v: &[(&str, u64)]| v.iter().fold(0u64, |a, &(_, n)| a.saturating_add(n));
    let get = |name: &str| s.separate.iter().find(|(n, _)| *n == name).map_or(0, |&(_, v)| v);
    JointParts {
        free: sum(&s.free),
        fill: s.fill,
        shared: sum(&s.shared),
        no_ru: sum(&s.no_ru),
        sweep: get("sweep"),
        renewal_marks: get("renewalMarks"),
        membership_day: get("membershipDay"),
        import: get("import"),
        fence_cursor: get("fenceCursor"),
        opening: get("entryBlock") + get("handleFixImport") + get("ethDeliverOpening"),
    }
}

/// 3.2's commit count from rule version 13: the larger of the settle's
/// block and the switch deletion's, and its parts. `opening` counts the
/// entry's block: rule version 13's opening step and the handle
/// corrections' activation, or rule version 18's EthDeliver, too.
pub fn joint_commit_records(r: &Rules, opening: bool) -> (u64, JointParts) {
    let settle = block_parts(r, Block::Settle, opening);
    let deletion = block_parts(r, Block::Deletion, opening);
    match settle.total() >= deletion.total() {
        true => (settle.total(), settle),
        false => (deletion.total(), deletion),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fill doesn't depend on the order of a block's kinds. The device
    /// GRANT_END is "one more kind among the queue's in the fill" (P61
    /// "Messaging devices and records", the draft rules lines 26351-26354 at
    /// the reference), and the reference's knapsack keeps the cheapest
    /// price of each record count, whatever the order (`joint_commit.knapsack`,
    /// joint_commit.py line 293 there). `ptdh::kinds` sorts the kinds by
    /// price, so the pool reversed, and the device kind moved to its end, give
    /// the knapsack the same kinds and the block the same fill. The pool's
    /// first kind and its last differ, so kinds kept in the order given would
    /// differ too.
    #[test]
    fn the_fill_takes_the_kinds_in_any_order() {
        let r = crate::mls_devices::opened(Rules { version: 18, ..Rules::champions_preview([1; 32]) });
        assert!(r.devices());
        let device = Item { price: 79_000, records: GRANT_END_DEVICE_RECORDS };
        let kind = |i: &Item| (ptdh::hundreds(i.price), i.records);
        let rev = |v: &[Item]| v.iter().rev().copied().collect::<Vec<_>>();
        for block in [Block::Settle, Block::Deletion] {
            let k = kinds(&r, block);
            assert_eq!(k.pool.iter().filter(|i| **i == device).count(), 1, "{block:?}");
            let counted: Vec<_> = k.pool.iter().filter(|i| i.records > 0).map(kind).collect();
            assert_ne!(counted.first(), counted.last(), "{block:?}");
            let reversed = Kinds {
                pool: rev(&k.pool),
                once: rev(&k.once),
                merge: rev(&k.merge),
                merge_once: rev(&k.merge_once),
                walk: rev(&k.walk),
            };
            let mut last = k.clone();
            last.pool.retain(|i| *i != device);
            last.pool.push(device);
            let want = block_steps(&r, block, false).fill;
            assert_eq!(fill(&r, &k), want, "{block:?}");
            for (name, o) in [("reversed", &reversed), ("the device kind last", &last)] {
                assert_eq!(ptdh::kinds(&o.pool), ptdh::kinds(&k.pool), "{block:?}, {name}");
                assert_eq!(fill(&r, o), want, "{block:?}, {name}");
            }
        }
    }
}
