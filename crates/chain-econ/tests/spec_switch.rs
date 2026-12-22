//! CHAIN-SPEC 3.6, the switch to $6529, chain-econ's pure parts against
//! the spec's vectors: from each vector's records
//! before the switch, the switch step's cursor and price (`switch_cursor`,
//! `step_work_at`), then the deletion unit by unit (`Cursor::unit_at`) and
//! block by block (`block_at`) within each block's budget, every unit's phase,
//! position, reads and price, the amount each block deletes and the cursor
//! after it; and the size of 3.6's example (`deletionSize`).
//!
//! The vectors: `v1Switch`, the switch on rule version 1's chain (v1Log's
//! last state); `deletionWalk`, every phase, stopped and resumed inside a
//! position; `switchNoCounters`, no number counter and an empty queue;
//! `switchStep9`'s deletion under rule set L; and section 7's
//! `switchWait` and `switchRejoin`, the deletion over the
//! off-roster list, which no best-effort walk runs beside and from which
//! no account leaves while it runs. Writing the records each
//! unit names is chain-exec's. Each vector runs at its rule set's prices
//! (5.4, `switch::work::Prices`): v1Switch at rule version 1's, the step
//! at 37,000 and the deletion at 3,700 a read; the others at rule set L's
//! 9 November ones, as the reference writes them. The walk is
//! `common::switch_walk`'s, which spec_settle's `the_currency_switch_log`
//! also runs over its replay of `currencySwitchLog`, block by block.

mod common;

use std::collections::BTreeMap;

use chain_econ::daily::{
    listing_leaves_off_roster, off_unit, off_unit_may_start, OffRosterWalk, OffUnit, SettleCursor,
};
use chain_econ::switch::{self, step_work_at, switch_cursor, work::Prices, Cursor, StepIn, View, B32};
use chain_tx::hash::unhex32;
use common::switch_walk::{cursor_of, walk, Balances};
use serde_json::Value;

/// The spec's vectors, every integer past 15 digits a string
/// (`common::exact`), so none passes through an f64.
fn vectors() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(path).unwrap())).unwrap()
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// A JSON integer that may pass u64.
fn big(v: &Value) -> u128 {
    common::int(v)
}

fn h(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A state's records, `stateKey` to `valueBytes`, as lower-case hex
/// without `0x`, read by family's CE layout (chain-state's records).
struct Records(BTreeMap<String, String>);

impl Records {
    fn of(v: &Value) -> Records {
        Records(
            v.as_array()
                .unwrap()
                .iter()
                .map(|r| {
                    let k = r["stateKey"].as_str().unwrap().trim_start_matches("0x").to_lowercase();
                    let v = r["valueBytes"].as_str().unwrap().trim_start_matches("0x").to_lowercase();
                    (k, v)
                })
                .collect(),
        )
    }

    /// `self`'s records, and those of `later` it does not hold: a record
    /// the walk reads that a block between the switch and it wrote.
    fn with(mut self, later: &Records) -> Records {
        for (k, v) in &later.0 {
            self.0.entry(k.clone()).or_insert_with(|| v.clone());
        }
        self
    }

    /// A record's value fields: past the family and schema version.
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(|v| &v[8..])
    }

    fn uint(s: &str, at: usize, hex_len: usize) -> u128 {
        u128::from_str_radix(&s[at..at + hex_len], 16).unwrap()
    }

    fn word(s: &str, at: usize) -> B32 {
        unhex32(&s[at..at + 64]).unwrap()
    }

    /// A number counter's `next`, 1 when it is absent (1.6).
    fn counter(&self, kind: u8) -> u64 {
        self.get(&format!("0003{kind:02x}{}", h(&[0; 32]))).map_or(1, |v| Self::uint(v, 0, 16) as u64)
    }
}

const PENDING_EXPIRE: u128 = 0x0F3C;

impl Balances for Records {
    fn retired(&self) -> B32 {
        chain_tx::ids::asset_fake6529()
    }

    fn balance(&self, kind: u8, holder: &B32, asset: &B32) -> u128 {
        self.get(&format!("0901{kind:02x}{}{}", h(holder), h(asset))).map_or(0, |v| Self::uint(v, 0, 32))
    }
}

impl View for Records {
    fn award_day_keys(&self, day: u32) -> u64 {
        self.get(&format!("0911{day:08x}")).map_or(0, |v| Self::uint(v, 32, 8) as u64)
    }
    fn key_day_at(&self, day: u32, index: u64) -> Option<B32> {
        self.get(&format!("0913{day:08x}{index:08x}")).map(|v| Self::word(v, 0))
    }
    fn settle_account(&self, index: u64) -> (B32, u64) {
        let a = Self::word(self.get(&format!("0915{index:08x}")).expect("SettleAccountAt"), 0);
        let sa = self.get(&format!("0914{}", h(&a))).expect("SettleAccount");
        (a, Self::uint(sa, 8, 8) as u64)
    }
    fn off_roster_at(&self, index: u64) -> B32 {
        Self::word(self.get(&format!("091d{index:08x}")).expect("OffRosterAt"), 0)
    }
    fn bucket_at(&self, account: &B32, index: u64) -> B32 {
        Self::word(self.get(&format!("0917{}{index:08x}", h(account))).expect("BucketAt"), 0)
    }
    fn number_to_id(&self, kind: u8, number: u64) -> B32 {
        Self::word(self.get(&format!("0004{kind:02x}{}{number:016x}", h(&[0; 32]))).expect("NumberToId"), 0)
    }
    fn queue_bucket_count(&self, bucket: u64) -> u64 {
        self.get(&format!("110401{bucket:016x}")).map_or(0, |v| Self::uint(v, 0, 16) as u64)
    }
    fn pending_item(&self, bucket: u64, seq: u64) -> Option<(B32, bool)> {
        let item = self.get(&format!("110201{bucket:016x}{seq:016x}"))?;
        if Self::uint(item, 0, 4) != PENDING_EXPIRE {
            return None;
        }
        let pid = Self::word(item, 4 + 16);
        let holds = self.get(&format!("0905{}", h(&pid))).is_some()
            && self.get(&format!("09010f{}{}", h(&pid), h(&self.retired()))).is_some();
        Some((pid, holds))
    }
    /// These vectors come before rule version 18: no queue item is a
    /// DELIVERY_JOB_END, and no EntryJobs or DeliveryJob exists.
    fn job_item(&self, _bucket: u64, _seq: u64) -> Option<switch::JobItem> {
        None
    }
    fn entry_jobs(&self, _index: u64) -> Option<Vec<B32>> {
        None
    }
    fn job(&self, _job: &B32) -> switch::JobRead {
        switch::JobRead::Gone
    }
    fn switch_asset_number(&self) -> u64 {
        unreachable!("vectors.json's switch runs no pools")
    }
    fn asset_at(&self, _: u64) -> (B32, Option<B32>) {
        unreachable!("vectors.json's switch runs no pools")
    }
}

/// What the switch step reads, from a state's records: SettleCursor,
/// OffRosterWalk, the number counters and the EXPIRY queue.
fn step_in(r: &Records, day: u32, old_start: u32) -> StepIn {
    // No SettleCursor or OffRosterWalk record reads as at rest, nothing
    // finished and nothing listed (4.1).
    let sc = r.get("0910");
    let q = r.get("110101");
    StepIn {
        retired: r.retired(),
        day,
        finished_day: sc.map_or(0, |sc| Records::uint(sc, 0, 8) as u32),
        accounts: sc.map_or(0, |sc| Records::uint(sc, 16, 8) as u32),
        off_accounts: r.get("091f").map_or(0, |w| Records::uint(w, 0, 8) as u32),
        old_issuance_start_day: old_start,
        principal_next: r.counter(switch::NUM_PRINCIPAL),
        address_next: r.counter(switch::NUM_ADDRESS),
        queue_head: q.filter(|q| Records::uint(q, 32, 16) > 0).map(|q| Records::uint(q, 0, 16) as u64),
    }
}

/// 3.6's system budget under rule set L: 250 bps of TXS's 20,000,000 RU;
/// rule version 1's is 1,000 bps, 2,000,000 RU (3.2).
const BUDGET: u64 = 500_000;
const BUDGET_V1: u64 = 2_000_000;

/// The switch step's cursor and price from the records before it, at the
/// vector's rule set's prices.
fn the_step(name: &str, x: &Value, r: &Records, old_start: u32, p: &Prices) -> Cursor {
    let s = &x["switchStep"];
    let day = n(&x["switchDay"]) as u32;
    let input = step_in(r, day, old_start);
    let c = switch_cursor(&input).unwrap();
    assert_eq!(c, cursor_of(&s["cursor"]), "{name}: the cursor the step writes");
    assert_eq!(u64::from(switch::from_day(input.finished_day, old_start)), n(&s["fromDay"]), "{name}");
    let shares = s["sharesDeleted"].as_array().unwrap().len() as u64;
    assert_eq!(step_work_at(shares, p), n(&s["work"]), "{name}: its work");
    c
}

#[test]
fn v1_switch() {
    // On rule version 1's chain, v1Log's last state: phases 1, 2 and 4,
    // two units a block (systemChunkItems 2 from v1Log's entry 1). Every
    // $fake6529 it deletes, with the switch step's, is what was issued.
    let v = vectors();
    let x = &v["3"]["v1Switch"];
    let r = Records::of(&x["recordsBefore"]);
    // Rule version 1's chain, at its prices: the step at 37,000 and 3,700
    // a share, the deletion at 3,700 a read.
    let c = the_step("v1Switch", x, &r, 20_769, &Prices::V1);
    let blocks = x["deletionBlocks"].as_array().unwrap();
    // At draft C v1Log's last state held 74 records, 19 units in ten
    // blocks at two a block. At draft B it held 72, nine blocks of two
    // units each. At draft D entry 0's paddedVoteBytes
    // 466 moves the schedule root, and with it v1Log's randao mix and
    // issuance: 74 again, one more KeyDay and KeyDayAt, 19 units in ten
    // blocks, the last of one.
    assert_eq!((r.0.len(), blocks.len()), (74, 10), "v1Switch's records and blocks");
    let units: Vec<usize> = blocks.iter().map(|b| b["units"].as_array().unwrap().len()).collect();
    assert_eq!(units, [2, 2, 2, 2, 2, 2, 2, 2, 2, 1], "two units a block, the last one");
    let burned = walk("v1Switch", &r, c, blocks, BUDGET_V1, 2, &Prices::V1).burned;
    let total = burned + big(&x["switchStep"]["burned"]);
    assert_eq!(total, big(&x["issuedBefore"]));
    assert_eq!(big(&x["assetAfter"]["burned"]), total);
    let walked: Vec<&str> = blocks
        .iter()
        .flat_map(|b| b["units"].as_array().unwrap())
        .map(|u| u["phase"].as_str().unwrap())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(walked, x["phasesWalked"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect::<Vec<_>>());
}

#[test]
fn the_deletion_walk() {
    // Every phase, a position stopped and resumed, a pending credit in
    // $6529 that phase 5 leaves.
    let v = vectors();
    let x = &v["3"]["deletionWalk"];
    // The credit in $6529 is made after the switch, so phase 5 reads its
    // queue bucket, item and Pending from the state the walk ends in.
    let r = Records::of(&x["initialRecords"]).with(&Records::of(&x["records"]));
    let c = the_step("deletionWalk", x, &r, 20_769, &Prices::L);
    let blocks = x["blocks"].as_array().unwrap();
    walk("deletionWalk", &r, c, blocks, BUDGET, 1_024, &Prices::L);
    let pending: Vec<Value> = blocks
        .iter()
        .flat_map(|b| b["units"].as_array().unwrap())
        .filter_map(|u| u.get("pendingId").cloned())
        .collect();
    assert_eq!(pending, x["pendingFake"].as_array().unwrap().clone());
    assert!(!pending.contains(&x["pending6529"]));
}

#[test]
fn no_counters_and_an_empty_queue() {
    let v = vectors();
    let x = &v["3"]["switchNoCounters"];
    let r = Records::of(&x["initialRecords"]);
    let c = the_step("switchNoCounters", x, &r, 20_769, &Prices::L);
    assert_eq!((c.principals, c.addresses, c.queue_from, c.queue_to), (0, 0, c.queue_to + 1, c.queue_to));
    walk("switchNoCounters", &r, c, std::slice::from_ref(&x["deletion"]), BUDGET, 1_024, &Prices::L);
}

#[test]
fn switch_step_9s_deletion() {
    // Under rule set L: seven principals and three addresses, one block.
    let v = vectors();
    let x = &v["3"]["switchStep9"];
    let r = Records::of(&x["initialRecords"]);
    let c = the_step("switchStep9", x, &r, 20_769, &Prices::L);
    walk("switchStep9", &r, c, x["deletion"].as_array().unwrap(), BUDGET, 1_024, &Prices::L);
}

#[test]
fn the_deletion_size() {
    let v = vectors();
    let x = &v["3"]["deletionSize"];
    let e = &x["example"];
    let k = |f: &str| n(&e[f]);
    // The vector's figures are rule set L's ([L] 3.6).
    let s = switch::size_at(
        k("keys"),
        k("accounts"),
        k("key_buckets"),
        k("principals"),
        k("addresses"),
        k("empty_buckets"),
        k("item_buckets"),
        k("items"),
        BUDGET,
        &Prices::L,
    )
    .unwrap();
    assert_eq!(
        (s.units, s.ru, s.blocks, s.units_per_day_budget),
        (n(&x["units"]), n(&x["ru"]), n(&x["blocks"]), n(&x["unitsPerDayBudget"]))
    );
    // 325 blocks of 30 s: 2.7 hours.
    assert_eq!(s.blocks * 30, 9_750);
}

/// SettleCursor as a log's step gives it, its four splits aside: the
/// fields the switch step keeps or puts at rest.
fn settle_cursor_of(j: &Value) -> SettleCursor {
    let u = |k: &str| n(&j[k]) as u32;
    SettleCursor {
        finished_day: u("finishedDay"),
        day: u("day"),
        accounts: u("accounts"),
        walk_end: u("walkEnd"),
        prev_day_end: u("prevDayEnd"),
        day_end: u("dayEnd"),
        next: u("next"),
        buckets_left: u("bucketsLeft"),
        credits_left: u("creditsLeft") as u16,
        day_credits_left: u("dayCreditsLeft"),
        step: u("step") as u8,
        ..Default::default()
    }
}

/// The settle across the switch in `currencySwitchLog` (3.6, 7.1): the
/// switch step stops N0 + 1's settle and leaves SettleCursor at day S - 1
/// finished with its accounts, `prevDayEnd` and `dayEnd`, every
/// split at rest; day S's settle is $6529's day 0, D = R0 from
/// `Asset[$6529].issued` 0, and S + 1's follows from it, where the days
/// before S issued from $fake6529's own.
#[test]
fn the_settle_across_the_switch() {
    use chain_econ::daily;
    let v = vectors();
    let x = &v["3"]["currencySwitchLog"];
    let s_day = n(&x["switchDay"]) as u32;
    let log = x["log"].as_array().unwrap();
    let switch_at = log.iter().position(|s| s.get("switch").is_some()).unwrap();
    let sw = &log[switch_at]["switch"];
    let before = &log[switch_at - 1]["settleCursor"];
    let c = cursor_of(&sw["cursor"]);
    // The step's bounds from the cursor it found: fromDay, the accounts.
    let accounts = n(&before["accounts"]) as u32;
    assert_eq!(switch::from_day(n(&before["finishedDay"]) as u32, 20_769), c.from_day);
    assert_eq!((c.day, c.accounts, c.queue_to), (s_day, accounts, u64::from(s_day) + switch::QUEUE_SPAN_DAYS));
    let after = &log[switch_at]["settleCursor"];
    // A walk of one day under way, its range nested in the day ends.
    let walk = settle_cursor_of(before);
    assert_eq!((walk.day, walk.walk_end, walk.prev_day_end, walk.day_end), (20_770, 3, 3, 3));
    let stop = switch::settle_stop(s_day, &walk, &OffRosterWalk::default());
    assert_eq!(stop.cursor, settle_cursor_of(after));
    assert_eq!((stop.day_splits, stop.settle_range, stop.off_walk), (None, true, None));
    for split in ["proposerIssue", "voterIssue", "proposerReturn", "voterReturn"] {
        let s = &after[split];
        assert_eq!((big(&s["amount"]), big(&s["total"]), big(&s["cutRemainder"])), (0, 0, 0), "{split}");
        assert_eq!(s["cutKey"].as_str(), Some(format!("0x{}", h(&[0; 32])).as_str()), "{split}");
    }
    assert_eq!(step_work_at(sw["sharesDeleted"].as_array().unwrap().len() as u64, &Prices::L), n(&sw["work"]));
    // Each settle's D from its currency's own issued, read the block
    // before it starts.
    let mut starts = 0;
    for (i, step) in log.iter().enumerate().skip(1) {
        let Some(st) = step.get("start").filter(|s| !s.is_null()) else { continue };
        let day = n(&st["day"]) as u32;
        let (asset, start_day) = if day >= s_day { ("6529", s_day) } else { ("fake6529", 20_769) };
        let issued = big(&log[i - 1]["assets"][asset]["issued"]);
        assert_eq!(daily::issuance(start_day, day, issued), Ok(big(&st["issuance"])), "day {day}");
        if day == s_day {
            assert_eq!((issued, big(&st["issuance"])), (0, daily::R0), "day S is $6529's day 0");
        }
        starts += 1;
    }
    assert_eq!(starts, 4);
}

/// 3.6's prices against the reference's `prices.py`,
/// which chain-tx pins. Compare all switch rows for rule set L in order
/// and rule version 1's figures against 8.9's `v1Prices`.
#[test]
fn the_switch_prices() {
    let path = format!("{}/../chain-tx/vectors/spec/prices.py", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).unwrap().replace('\r', "");
    let rows: Vec<(String, u64)> = text
        .lines()
        .filter_map(|l| l.strip_prefix("    (\"switch\", \""))
        .map(|l| {
            let (name, rest) = l.split_once("\", None, ").unwrap();
            (name.to_string(), rest.trim_end_matches("),").replace('_', "").parse().unwrap())
        })
        .collect();
    let l = Prices::L;
    let mine = [
        ("WORK_SWITCH", l.switch()),
        ("WORK_SWITCH_SHARE", l.switch_share()),
        ("WORK_BLOCK", l.block()),
        ("WORK_OPEN_DAY", l.open_day()),
        ("WORK_KEY_INDEX", l.key_index()),
        ("WORK_OPEN_ACCOUNT", l.open_account()),
        ("WORK_OWN_BUCKET", l.own_bucket()),
        ("WORK_KEY_BUCKET", l.key_bucket()),
        ("WORK_NUMBER", l.number()),
        ("WORK_OPEN_QUEUE", l.open_queue()),
        ("WORK_QUEUE_ITEM", l.queue_item()),
        ("WORK_PENDING_CHECK", l.pending_check()),
        ("WORK_PENDING_DELETE", l.pending_delete()),
        // 7.4 under vestRule 2 (D181): the step's
        // ForfeitEntries and each bucket's VestEntries, read and deleted.
        ("WORK_VEST_ENTRIES", l.vest_entries()),
        ("WORK_OPEN_POOLS", l.open_pools()),
        ("WORK_ASSET_NUMBER", l.asset_number()),
        ("WORK_SHARE", l.share()),
    ];
    let mine: Vec<(String, u64)> = mine.iter().map(|(k, v)| (k.to_string(), *v)).collect();
    assert_eq!(rows, mine);
    let v = vectors();
    let s = &v["8"]["v1Prices"]["switch"];
    let p = Prices::V1;
    assert_eq!(
        (p.switch(), p.switch_share(), p.own_bucket(), p.key_bucket()),
        (n(&s["step"]), n(&s["share"]), n(&s["ownBucket"]), n(&s["keyBucket"]))
    );
}

/// 7.4 under vestRule 2's switch (D181, `"7".linearVesting.switchLog`,
/// the draft rules): the switch step at
/// rule version 4 reads and deletes ForfeitEntries with FORFEIT_POOL, at
/// rule set L's table under vestRule 2, its work 5,000, 500 for the read
/// and 500 for each of the four open FeeShares; and it leaves no pool
/// entry. The deletion's units, and the entries after the switch, are
/// chain-exec's replay of the log's blocks.
#[test]
fn the_linear_switch_step() {
    let v = vectors();
    let x = &v["7"]["linearVesting"]["switchLog"];
    let st = &x["switchStep"];
    let sw = &st["switch"];
    let shares = sw["sharesDeleted"].as_array().unwrap().len() as u64;
    assert_eq!(step_work_at(shares, &Prices::L.with_vest_entries()), n(&sw["work"]));
    assert_eq!(n(&sw["work"]), step_work_at(shares, &Prices::L) + Prices::L.vest_entries());
    assert_eq!(st["poolEntriesAfterStep"], Value::Array(vec![]));
    // Live entries before it: the pool's and both buckets'.
    for k in ["pool", "P", "Q"] {
        assert!(!x["beforeSwitch"][k].as_array().unwrap().is_empty(), "{k}");
    }
}

/// The off-roster list as phase 2 reads it, beside a settle's list the
/// switch fixed at no account, no award day, number or queue item: each
/// place's account, and the retired asset's own-bucket balances. A place
/// past the list's end is a read no rule makes, which the reference raises
/// on; here it is counted in `missed`.
struct OffList {
    off: Vec<B32>,
    balances: BTreeMap<B32, u128>,
    missed: std::cell::Cell<u32>,
}

impl View for OffList {
    fn award_day_keys(&self, _: u32) -> u64 {
        0
    }
    fn key_day_at(&self, day: u32, index: u64) -> Option<B32> {
        panic!("day {day}, index {index}: no award day")
    }
    fn settle_account(&self, index: u64) -> (B32, u64) {
        panic!("settle place {index}: the switch fixed no account")
    }
    fn off_roster_at(&self, index: u64) -> B32 {
        self.off.get(index as usize).copied().unwrap_or_else(|| {
            self.missed.set(self.missed.get() + 1);
            [0; 32]
        })
    }
    fn bucket_at(&self, account: &B32, index: u64) -> B32 {
        panic!("{account:?}, index {index}: an off-roster account has its own bucket alone")
    }
    fn number_to_id(&self, kind: u8, number: u64) -> B32 {
        panic!("kind {kind}, number {number}: none numbered")
    }
    fn queue_bucket_count(&self, _: u64) -> u64 {
        0
    }
    fn pending_item(&self, bucket: u64, seq: u64) -> Option<(B32, bool)> {
        panic!("bucket {bucket}, seq {seq}: the queue is empty")
    }
    fn job_item(&self, bucket: u64, seq: u64) -> Option<switch::JobItem> {
        panic!("bucket {bucket}, seq {seq}: the queue is empty")
    }
    fn entry_jobs(&self, index: u64) -> Option<Vec<B32>> {
        panic!("outbox index {index}: no outbox")
    }
    fn job(&self, job: &B32) -> switch::JobRead {
        panic!("job {job:?}: no outbox")
    }
    fn switch_asset_number(&self) -> u64 {
        panic!("a walk without phase 6")
    }
    fn asset_at(&self, number: u64) -> (B32, Option<B32>) {
        panic!("ASSET number {number}: a walk without phase 6")
    }
}

impl OffList {
    fn new(off: Vec<B32>, each: u128) -> OffList {
        let balances = off.iter().map(|a| (*a, each)).collect();
        OffList { off, balances, missed: std::cell::Cell::new(0) }
    }

    /// The deletion's blocks from `c` at `budget`, at rule set L's prices:
    /// each block's units, every own bucket's balance deleted as its unit
    /// runs, and no best-effort walk unit while the deletion runs (7.5).
    /// A deletion that has not ended in 100 blocks fails: these lists end
    /// in 10.
    fn delete(&mut self, mut at: Option<Cursor>, budget: u64, walk: &OffRosterWalk) -> Vec<Vec<switch::Action>> {
        let mut blocks = Vec::new();
        while let Some(c) = at {
            assert!(blocks.len() < 100, "the deletion ends");
            assert!(!off_unit_may_start(walk, 0, 0, u64::MAX, 1_024, true), "no best-effort walk beside the deletion");
            let b = switch::block_at(c, self, budget, 1_024, &Prices::L).unwrap();
            for u in &b.units {
                if let switch::Action::Bucket { account, .. } = u.action {
                    self.balances.remove(&account);
                }
            }
            blocks.push(b.units.iter().map(|u| u.action).collect());
            at = b.cursor;
        }
        blocks
    }
}

/// The switch day of the two off-roster vectors' runs, S.
const S_DAY: u32 = 20_773;

/// The switch step's input on switch day `day` over `off` off-roster
/// accounts and no settle account, the day before last finished: phase 1
/// holds day S - 1 alone, with no award day.
fn off_step(day: u32, off: u32) -> StepIn {
    StepIn {
        retired: chain_tx::ids::asset_fake6529(),
        day,
        finished_day: day - 2,
        accounts: 0,
        off_accounts: off,
        old_issuance_start_day: 0,
        principal_next: 1,
        address_next: 1,
        queue_head: None,
    }
}

/// 7.5's one exception to the active validators' 2 days (`switchWait`,
/// draft A): while CurrencySwitch exists no walk starts, and phase 2 walks
/// the off-roster list by position, an account's own bucket a unit at
/// `openAccount + ownBucket`. 40 accounts at a block budget of four of
/// those units take 10 blocks: the first opens day S - 1 too. Each own
/// bucket goes once, in the list's order, and the best-effort walk takes
/// none meanwhile. Then the days the deletion adds at rule version 1's
/// prices, 18,500 RU an account against a block's system budget less the
/// sweep's cap (the vector's `v1BlockRoom`), 2,880 blocks a day.
#[test]
fn the_switch_waits_for_the_off_roster_list() {
    let v = vectors();
    let x = &v["7"]["switchWait"];
    let count = n(&x["offRosterAccounts"]) as u32;
    let l = Prices::L;
    let unit = l.open_account() + l.own_bucket();
    assert_eq!(n(&x["blockBudget"]), 4 * unit);
    let off: Vec<B32> = (0..count).map(|i| [i as u8 + 1; 32]).collect();
    let mut list = OffList::new(off.clone(), 50 * 10u128.pow(18));
    let c = switch_cursor(&off_step(S_DAY, count)).unwrap();
    assert_eq!((c.accounts, c.off_accounts, c.range(switch::PHASE_BUCKETS)), (0, count, (0, u64::from(count) - 1)));
    let walk = OffRosterWalk { count, next: 0, left: count.div_ceil(7) };
    assert!(off_unit_may_start(&walk, 0, 0, u64::MAX, 1_024, false), "the walk runs once the deletion ends");
    let blocks = list.delete(Some(c), n(&x["blockBudget"]), &walk);
    assert_eq!(blocks.len() as u64, n(&x["deletionBlocks"]));
    assert_eq!(x["noWalkWhileUnderWay"], Value::Bool(true));
    assert_eq!(blocks.iter().map(Vec::len).collect::<Vec<_>>(), [5, 4, 4, 4, 4, 4, 4, 4, 4, 4]);
    let visited: Vec<B32> = blocks
        .iter()
        .flatten()
        .filter_map(|a| match a {
            switch::Action::Bucket { account, index: 0, key } if *key == [0; 32] => Some(*account),
            _ => None,
        })
        .collect();
    assert_eq!(visited, off, "every own bucket, once, in the list's order");
    assert!(list.balances.is_empty() && list.missed.get() == 0, "no $fake6529 left");
    // The days it adds: n x 18,500 / (2,880 x room), to two places.
    let v1 = Prices::V1;
    let v1_unit = v1.open_account() + v1.own_bucket();
    assert_eq!(v1_unit, n(&x["v1UnitRu"]));
    let room = n(&x["v1BlockRoom"]);
    let days = x["extraDays"].as_object().unwrap();
    assert_eq!(days.len(), 4);
    for (accounts, want) in days {
        let a: u128 = accounts.parse().unwrap();
        let (num, den) = (a * u128::from(v1_unit) * 100, 2_880 * u128::from(room));
        let hundredths = (2 * num + den) / (2 * den);
        assert_eq!(hundredths, (want.as_f64().unwrap() * 100.0).round() as u128, "{accounts} accounts");
    }
}

/// 3.6's rejoin during the deletion (`switchRejoin`, draft A): A, B and C
/// off the roster with 50 $fake6529 each, and a walk under way when the
/// switch comes, which stops it. One deletion unit runs; then A's new key
/// earns on day S, so A joins the settle's list. It keeps its off-roster
/// place (`listing_leaves_off_roster` while CurrencySwitch exists), so the
/// deletion, walking the list by position, deletes all three own buckets'
/// $fake6529. After the switch the best-effort walk finds A back on the
/// settle's list and B's and C's own buckets gone, and each leaves the list
/// uncounted. The vector's mutation removes A's place at once: C moves into
/// it, the walk reads a place past the list's end, and A's 50 stays.
#[test]
fn a_rejoin_keeps_its_place_through_the_deletion() {
    let v = vectors();
    let x = &v["7"]["switchRejoin"];
    let e = 10u128.pow(18);
    let (a, b, c) = ([0xa; 32], [0xb; 32], [0xc; 32]);
    let run = |keep_rule: bool| {
        let mut list = OffList::new(vec![a, b, c], 50 * e);
        let mut walk = OffRosterWalk { count: 3, next: 0, left: 0 };
        // A walk under way at the switch: it stops, and the off-roster walk
        // keeps its place.
        let settle = SettleCursor { finished_day: S_DAY - 2, day: S_DAY - 1, ..SettleCursor::default() };
        let stop = switch::settle_stop(S_DAY, &settle, &walk);
        assert_eq!((stop.cursor.finished_day, stop.cursor.day, stop.off_walk), (S_DAY - 1, 0, None));
        let cursor = switch_cursor(&off_step(S_DAY, walk.count)).unwrap();
        let first = switch::block_at(cursor, &list, 1, 1_024, &Prices::L).unwrap();
        assert_eq!(first.units.len(), 1, "one deletion unit");
        // A's new key earns on day S: A joins the settle's list.
        let leaves = if keep_rule { listing_leaves_off_roster(true, true) } else { true };
        if leaves {
            let m = walk.remove(0).unwrap();
            for mv in m.moves.iter().flatten() {
                list.off[mv.to as usize] = list.off[mv.from as usize];
            }
            list.off.truncate(m.deleted as usize);
        }
        let during = walk;
        list.delete(first.cursor, 1_000_000_000, &walk);
        let left: Vec<u128> = [a, b, c].iter().map(|z| list.balances.get(z).copied().unwrap_or(0)).collect();
        (during, list.missed.get(), left, list)
    };
    let want = |k: &str| {
        let w = &x[k]["offWalkAfterRejoin"];
        let left: Vec<u128> = x[k]["fake6529Left"].as_array().unwrap().iter().map(big).collect();
        (OffRosterWalk { count: n(&w["count"]) as u32, next: n(&w["next"]) as u32, left: n(&w["left"]) as u32 }, left)
    };
    let (during, missed, left, list) = run(true);
    assert_eq!((during, left), want("keepsPlace"));
    assert_eq!((missed, x["keepsPlace"]["raised"].is_null()), (0, true));
    // After the switch: A is back on the settle's list, and B's and C's own
    // Bucket records are gone with the deletion's reset, so each place
    // leaves the list, uncounted.
    for (z, on_settle_list) in [(a, true), (b, false), (c, false)] {
        let unit = off_unit(&z, on_settle_list, None, S_DAY, &z).unwrap();
        assert!(unit == OffUnit::Leave && !unit.counted(), "{z:?}");
    }
    assert_eq!(list.off, [a, b, c], "no place moved");
    let (during, missed, left, _) = run(false);
    assert_eq!((during, left), want("mutation"));
    assert!(missed > 0 && !x["mutation"]["raised"].is_null(), "the mutation reads a place past the list's end");
}
