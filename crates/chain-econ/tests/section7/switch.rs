//! Section 3's switch to $6529 (3.6) on the section 7 model, for
//! `currencySwitchLog`: the switch step at the first slot of the entry that
//! changes currencyAsset, the deletion block by block through
//! `common::switch_walk` (chain-econ's `switch::block_at`) over the model's
//! state, the EXPIRY queue's pending credits (1.10, 4.4), and what each
//! block and the deletion's end leave: both Asset records, CurrencySwitch,
//! the $fake6529 balances left and the records after the deletion.

use std::collections::{BTreeMap, BTreeSet};

use chain_econ::awards::FeeShare;
use chain_econ::switch::{self, Action, Cursor as Deletion, StepIn, View};
use chain_tx::rules::Rules;
use serde_json::Value;

use super::model::{Bucket, State, ZERO};
use super::replay::{b32, int};
use super::B32;
use crate::common::switch_walk::{self, cursor_of, Balances};

pub const DAY_MS: u64 = 86_400_000;

fn hx(s: &str, at: usize, n: usize) -> u128 {
    u128::from_str_radix(&s[at..at + n], 16).unwrap()
}

fn word(s: &str, at: usize) -> B32 {
    b32(&Value::String(s[at..at + 64].into()))
}

fn bytes(v: &Value) -> Vec<u8> {
    let h = v.as_str().unwrap().trim_start_matches("0x");
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
}

/// The EXPIRY queue (4.4) as the log's pending credits use it: each item
/// in the bucket of its due day, never behind the head.
#[derive(Clone, Debug, Default)]
pub struct Queue {
    head: u64,
    seq: u64,
    pending: u64,
    buckets: BTreeMap<u64, Vec<Option<B32>>>,
}

impl Queue {
    /// An item due at `due_ms`, added at `now_ms`, in the bucket of its
    /// day, never behind the head.
    fn add(&mut self, due_ms: u64, now_ms: u64, pid: B32) {
        if self.pending == 0 {
            (self.head, self.seq) = (now_ms / DAY_MS, 0);
        }
        self.buckets.entry((due_ms / DAY_MS).max(self.head)).or_default().push(Some(pid));
        self.pending += 1;
    }

    /// The items due by `now_ms`, in order, each `(bucket, seq, pendingId)`.
    fn run(&mut self, now_ms: u64) -> Vec<(u64, u64, B32)> {
        let mut out = Vec::new();
        while self.pending > 0 && (self.head + 1) * DAY_MS <= now_ms {
            let b = self.head;
            match self.buckets.get_mut(&b).and_then(|items| items.get_mut(self.seq as usize)) {
                Some(item) => {
                    out.push((b, self.seq, item.take().unwrap()));
                    self.seq += 1;
                    self.pending -= 1;
                }
                None => {
                    self.buckets.remove(&b);
                    (self.head, self.seq) = (b + 1, 0);
                }
            }
        }
        if self.pending == 0 {
            self.buckets.remove(&self.head);
            (self.head, self.seq) = (0, 0);
        }
        out
    }

    /// The head bucket while the queue holds an item.
    fn head(&self) -> Option<u64> {
        (self.pending > 0).then_some(self.head)
    }
}

/// What the switch adds to a replay.
#[derive(Clone, Debug, Default)]
pub struct Switch {
    /// CurrencySwitch, while the deletion runs.
    pub cursor: Option<Deletion>,
    /// The retired asset's balances the deletion has still to delete,
    /// `(holderKind, holder)`.
    pub retired: BTreeMap<(u8, B32), u128>,
    /// The retired asset and its `issued`, once the switch has run.
    pub retired_of: Option<(B32, u128)>,
    /// What the switch step and the deletion add to `Asset[$fake6529].burned`.
    pub burned: u128,
    /// Pending credits (1.10): id to amount.
    pub pending: BTreeMap<B32, u128>,
    pub queue: Queue,
    /// NumberToId, from the log's carried records.
    numbers: BTreeMap<(u8, u64), B32>,
    carried: Vec<(String, String)>,
    pub switches: usize,
    pub deletion_blocks: usize,
    pub deletion_units: usize,
    /// Votes for a day before issuanceStartDay, which earn nothing.
    pub unearned: usize,
}

impl Switch {
    pub fn new(x: &Value) -> Switch {
        let records = x.get("carriedRecords").and_then(Value::as_array).into_iter().flatten();
        let hex_of = |v: &Value| v.as_str().unwrap().trim_start_matches("0x").to_lowercase();
        let carried: Vec<(String, String)> =
            records.map(|r| (hex_of(&r["stateKey"]), hex_of(&r["valueBytes"]))).collect();
        let numbers = carried
            .iter()
            .filter(|(k, _)| k.starts_with("0004"))
            .map(|(k, v)| ((hx(k, 4, 2) as u8, hx(k, 70, 16) as u64), word(v, 8)))
            .collect();
        Switch { numbers, carried, ..Switch::default() }
    }

    /// The block's stand-ins for 1.10's pending credits and 4.4's run of
    /// the EXPIRY queue: after the switch a credit's $fake6529 goes back
    /// to no one and is deleted (3.6). The run's price (`queueRu`) and
    /// where a return goes are chain-exec's. And 3.6's step: each base fee
    /// at its floor in the new rule set, the parent's above it.
    pub fn stand_ins(&mut self, txs: &Value, at: &str, now_ms: u64, rules: &Rules) {
        if let Some(p) = txs.get("pending") {
            let pid = b32(&p["id"]);
            assert!(self.pending.insert(pid, int(&p["amount"])).is_none(), "{at}: a pending id");
            self.queue.add(now_ms + rules.pending_expiry_ms, now_ms, pid);
        }
        if let Some(q) = txs.get("queue").and_then(Value::as_array) {
            let ran = self.queue.run(now_ms);
            let got: Vec<(u64, u64)> = ran.iter().map(|r| (r.0, r.1)).collect();
            let want: Vec<(u64, u64)> = q.iter().map(|i| (int(&i["bucket"]) as u64, int(&i["seq"]) as u64)).collect();
            assert_eq!(got, want, "{at}: the queue's run");
            for ((_, _, pid), item) in ran.iter().zip(q) {
                assert_eq!(item["kind"].as_str(), Some("0x0F3C"), "{at}: PENDING_EXPIRE");
                let amount = self.pending.remove(pid).unwrap();
                let returned = match self.retired.remove(&(switch::H_PENDING, *pid)) {
                    Some(held) => {
                        assert_eq!(held, amount, "{at}");
                        self.burned += held;
                        0
                    }
                    None => amount,
                };
                assert_eq!(int(&item["result"]["returned"]), returned, "{at}: what the credit returns");
            }
        }
        if let Some(fees) = txs.get("baseFees").and_then(Value::as_object) {
            for (id, fee) in fees {
                let floor = rules.fee_resources.iter().find(|(r, _)| r.to_string() == *id).unwrap().1.min_base_fee;
                assert_eq!(int(fee), floor, "{at}: base fee {id}");
                assert!(int(&txs["parentBaseFees"][id]) > floor, "{at}: the parent's base fee {id}");
            }
        }
    }

    /// 3.6's switch step on the model, at the first slot of the entry that
    /// changes currencyAsset, against the log's `switch`: every open
    /// FeeShare deleted, its price; the two pools' $fake6529 deleted;
    /// SettleCursor at rest with day S - 1 finished, its `accounts`,
    /// `prevDayEnd` and `dayEnd` kept (3.6 step 4); a walk's later days'
    /// DaySplits and its SettleRange gone, the best-effort walk's `left` at
    /// 0; and the deletion's cursor from what the step reads, the number
    /// counters from the carried records. `issued` becomes $6529's, and
    /// every balance the model keeps the retired asset's. The model keeps
    /// no principal's or address's balance: those are the log's watched
    /// ones from the block before, and the log's lists of $fake6529
    /// balances then check they are all.
    #[allow(clippy::too_many_arguments)]
    pub fn step(
        &mut self,
        st: &mut State,
        shares: &mut BTreeMap<u64, FeeShare>,
        at: &str,
        x: &Value,
        prev: &Rules,
        day: u32,
        sw: &Value,
        before: &Value,
    ) {
        // The lists the deletion's phase 2 reads, the model's, are the
        // carried records'.
        for (k, v) in &self.carried {
            match &k[..4] {
                "0914" => assert_eq!(
                    st.settle_account.get(&word(k, 4)).copied(),
                    Some((hx(v, 8, 8) as u32, hx(v, 16, 8) as u32)),
                    "{at}: SettleAccount"
                ),
                "0915" => assert_eq!(st.settle_at[&(hx(k, 4, 8) as u32)], word(v, 8), "{at}: SettleAccountAt"),
                "0917" => {
                    assert_eq!(st.bucket_at[&(word(k, 4), hx(k, 68, 8) as u32)], word(v, 8), "{at}: BucketAt")
                }
                _ => {}
            }
        }
        let listed = self.carried.iter().filter(|(k, _)| k.starts_with("0914")).count();
        assert_eq!(listed, st.settle_account.len(), "{at}");
        let counter = |kind: u8| {
            let key = format!("0003{kind:02x}{}", "0".repeat(64));
            self.carried.iter().find(|(k, _)| *k == key).map_or(1, |(_, v)| hx(v, 8, 16) as u64)
        };
        let input = StepIn {
            retired: prev.currency_asset,
            day,
            finished_day: st.cursor.finished_day,
            accounts: st.cursor.accounts,
            off_accounts: st.off_walk.count,
            old_issuance_start_day: prev.issuance_start_day,
            principal_next: counter(switch::NUM_PRINCIPAL),
            address_next: counter(switch::NUM_ADDRESS),
            queue_head: self.queue.head(),
        };
        let c = switch::switch_cursor(&input).unwrap();
        assert_eq!(c, cursor_of(&sw["cursor"]), "{at}: the deletion's cursor");
        let from = switch::from_day(input.finished_day, input.old_issuance_start_day);
        assert_eq!(u128::from(from), int(&sw["fromDay"]), "{at}: fromDay");
        let deleted: Vec<u64> = std::mem::take(shares).into_keys().collect();
        let want: Vec<u64> = sw["sharesDeleted"].as_array().unwrap().iter().map(|s| int(s) as u64).collect();
        assert_eq!(deleted, want, "{at}: every open FeeShare");
        // currencySwitchLog runs under rule set L's entry 0, at its prices.
        let p = switch::work::Prices::L;
        assert_eq!(switch::step_work_at(deleted.len() as u64, &p), int(&sw["work"]) as u64, "{at}: the step's work");
        let burned = st.fee_pool + st.forfeit_pool;
        assert_eq!(burned, int(&sw["burned"]), "{at}: the pools' $fake6529");
        (st.fee_pool, st.forfeit_pool) = (0, 0);
        // What stays of the retired asset until the deletion: the buckets',
        // the claimables, the pending credits', and the principals' and
        // addresses'.
        let kept = [super::model::UNVESTED, super::model::FEE_ACCRUAL, super::model::CLAIMABLE];
        let mut retired: BTreeMap<(u8, B32), u128> = std::mem::take(&mut st.balance)
            .into_iter()
            .filter(|((kind, _), a)| kept.contains(kind) && *a > 0)
            .collect();
        for (pid, amount) in &self.pending {
            retired.insert((switch::H_PENDING, *pid), *amount);
        }
        for (label, v) in before["balances"].as_object().unwrap() {
            if label.contains(' ') || label.ends_with("_POOL") || int(v) == 0 {
                continue;
            }
            let holder = x["accounts"].get(label).map(b32).unwrap_or_else(|| {
                let mut w = ZERO;
                w[12..].copy_from_slice(&bytes(&x["addresses"][label]));
                w
            });
            let kind = if holder[..12] == [0; 12] { switch::H_ADDRESS } else { switch::H_PRINCIPAL };
            retired.insert((kind, holder), int(v));
        }
        assert_eq!(
            burned + retired.values().sum::<u128>(),
            st.issued,
            "{at}: every $fake6529 issued is in a pool or a balance the replay keeps"
        );
        self.retired = retired;
        self.retired_of = Some((prev.currency_asset, st.issued));
        self.burned = burned;
        st.issued = 0;
        // 3.6 step 4, as chain-econ's settle_stop.
        let walk_last = st.walk_end();
        if st.cursor.day != 0 {
            for d in st.cursor.day + 1..=walk_last {
                st.day_splits.remove(&d);
            }
            st.settle_range = None;
        }
        st.off_walk.left = 0;
        let c0 = st.cursor;
        st.cursor = super::model::Cursor {
            finished_day: day - 1,
            accounts: c0.accounts,
            prev_day_end: c0.prev_day_end,
            day_end: c0.day_end,
            ..super::model::Cursor::default()
        };
        self.cursor = Some(c);
        st.switch_under_way = true;
        self.switches += 1;
    }

    /// One block's deletion units (3.6), system work's first step while
    /// CurrencySwitch exists, against the block's `deletion`, under the
    /// block's budget; what each unit writes, on the model. Returns whether
    /// the deletion finished in it.
    pub fn deletion(&mut self, st: &mut State, at: &str, step: &Value, budget: u64, items: u64) -> bool {
        let Some(c) = self.cursor else {
            assert!(step.get("deletion").is_none(), "{at}: no deletion runs");
            return false;
        };
        let p = switch::work::Prices::L;
        let w = {
            let view = SwitchView { st, sw: self };
            switch_walk::walk(at, &view, c, std::slice::from_ref(&step["deletion"]), budget, items, &p)
        };
        self.delete(st, &w.units);
        self.burned += w.burned;
        self.cursor = w.cursor;
        self.deletion_blocks += 1;
        self.deletion_units += w.units.len();
        if self.cursor.is_none() {
            st.switch_under_way = false;
        }
        self.cursor.is_none()
    }

    /// The deletion's units, what each writes of the model: a day's
    /// KeyDays, KeyDayAt and AwardDay; a bucket's retired balances, and its
    /// record reset, `index` and `lastDay` kept, one left all zero deleted;
    /// a number's retired balance and claimable; a pending credit's record
    /// and balance.
    fn delete(&mut self, st: &mut State, units: &[switch::Unit]) {
        for u in units {
            match u.action {
                Action::EmptyDay { day } => close_day(st, day),
                Action::KeyIndex { day, index, key, closes_day } => {
                    if let Some(k) = key {
                        assert!(st.key_day.remove(&(day, k)).is_some(), "KeyDay ({day})");
                    }
                    st.key_day_at.remove(&(day, index as u32));
                    if closes_day {
                        close_day(st, day);
                    }
                }
                Action::Bucket { account, key, .. } => {
                    let h = super::model::holder(&account, &key);
                    for kind in [switch::H_UNVESTED, switch::H_FEE_ACCRUAL] {
                        self.retired.remove(&(kind, h));
                    }
                    if let Some(b) = st.bucket.get(&(account, key)).copied() {
                        let reset = Bucket { index: b.index, last_day: b.last_day, ..Bucket::default() };
                        match reset == Bucket::default() {
                            true => st.bucket.remove(&(account, key)),
                            false => st.bucket.insert((account, key), reset),
                        };
                    }
                }
                Action::Number { kind, id, .. } => {
                    self.retired.remove(&(kind, id));
                    self.retired.remove(&(switch::H_CLAIMABLE, id));
                }
                Action::EmptyQueueBucket { .. } => {}
                Action::QueueItem { delete_pending, .. } => {
                    if let Some(pid) = delete_pending {
                        assert!(self.pending.remove(&pid).is_some(), "a Pending record");
                        self.retired.remove(&(switch::H_PENDING, pid));
                    }
                }
                Action::DeliveryJobEnd { .. } | Action::Jobs { .. } => panic!("no delivery job in this log"),
                // Phase 6 is a rule set with pools' alone; this one has none.
                Action::NoAssetNumbers | Action::AssetNumber { .. } => panic!("phase 6 with no pools"),
            }
        }
    }

    /// After each block: both Asset records, CurrencySwitch and the
    /// $fake6529 balances left; at the deletion's end, the records it
    /// leaves.
    pub fn check(&self, st: &State, step: &Value, at: &str, finished: bool, records: &Value) {
        if let Some(a) = step.get("assets") {
            let (issued, burned) = self.retired_of.map_or((st.issued, 0), |(_, issued)| (issued, self.burned));
            let fake = &a["fake6529"];
            assert_eq!((int(&fake["issued"]), int(&fake["burned"])), (issued, burned), "{at}: Asset[$fake6529]");
            match self.retired_of {
                Some(_) => assert_eq!(
                    (int(&a["6529"]["issued"]), int(&a["6529"]["burned"])),
                    (st.issued, 0),
                    "{at}: Asset[$6529]"
                ),
                None => assert!(a["6529"].is_null(), "{at}: no Asset[$6529] before the switch"),
            }
        }
        if let Some(cs) = step.get("currencySwitch") {
            assert_eq!(self.cursor, cs.as_object().map(|_| cursor_of(cs)), "{at}: CurrencySwitch");
        }
        if let (Some(left), Some((retired, _))) = (step.get("fake6529Balances"), self.retired_of) {
            let want: BTreeSet<(u8, B32)> = left
                .as_array()
                .unwrap()
                .iter()
                .map(|b| {
                    assert_eq!(b32(&b["assetId"]), retired, "{at}");
                    (int(&b["holderKind"]) as u8, b32(&b["holder"]))
                })
                .collect();
            let got: BTreeSet<(u8, B32)> = self.retired.keys().copied().collect();
            assert_eq!(got, want, "{at}: the $fake6529 balances left");
        }
        if finished {
            self.after_deletion(st, at, records);
        }
    }

    /// The state the deletion leaves (3.6), the log's
    /// `recordsAfterDeletion`, against the model: AwardDay, KeyDay and
    /// KeyDayAt; every Bucket record, each the deletion reset with its index
    /// and lastDay and the block ends' enrollments since; the EXPIRY queue;
    /// and no Balance, Pending or CurrencySwitch record of the retired
    /// asset.
    fn after_deletion(&self, st: &State, at: &str, records: &Value) {
        let (retired, _) = self.retired_of.unwrap();
        assert!(self.retired.is_empty() && self.pending.is_empty() && self.cursor.is_none(), "{at}: finished");
        let mut award_days = BTreeMap::new();
        let mut key_days = BTreeMap::new();
        let mut key_day_at = BTreeMap::new();
        let mut buckets = BTreeMap::new();
        let mut queue = (None, BTreeMap::new(), BTreeMap::new());
        for r in records.as_array().unwrap() {
            let k = r["stateKey"].as_str().unwrap().trim_start_matches("0x");
            let v = r["valueBytes"].as_str().unwrap().trim_start_matches("0x");
            match &k[..4] {
                "0901" => assert_ne!(word(k, 70), retired, "{at}: a $fake6529 balance left"),
                "0905" => panic!("{at}: a Pending record left"),
                "0911" => {
                    award_days.insert(hx(k, 4, 8) as u32, (hx(v, 8, 32), hx(v, 40, 8) as u32));
                }
                "0912" => {
                    let kd = (word(v, 8), hx(v, 72, 8), hx(v, 80, 32), hx(v, 112, 8) as u32);
                    key_days.insert((hx(k, 4, 8) as u32, word(k, 12)), kd);
                }
                "0913" => {
                    key_day_at.insert((hx(k, 4, 8) as u32, hx(k, 12, 8) as u32), word(v, 8));
                }
                "0916" => {
                    let b = Bucket {
                        index: hx(v, 8, 8) as u32,
                        last_day: hx(v, 16, 8) as u32,
                        cycle: hx(v, 24, 8) as u32,
                        award: hx(v, 32, 32),
                        released: hx(v, 64, 32),
                        fees: hx(v, 96, 32),
                        forfeited: hx(v, 128, 32),
                        charged: hx(v, 160, 32),
                    };
                    buckets.insert((word(k, 4), word(k, 68)), b);
                }
                "1101" => queue.0 = Some((hx(v, 8, 16) as u64, hx(v, 40, 16) as u64)),
                "1102" => {
                    queue.1.insert((hx(k, 6, 16) as u64, hx(k, 22, 16) as u64), word(v, 28));
                }
                "1104" => {
                    queue.2.insert(hx(k, 6, 16) as u64, hx(v, 8, 16) as u64);
                }
                "091a" | "091A" => panic!("{at}: CurrencySwitch left"),
                _ => {}
            }
        }
        assert_eq!(st.award_day, award_days, "{at}: AwardDay");
        let mine: BTreeMap<(u32, B32), (B32, u128, u128, u32)> =
            st.key_day.iter().map(|(dk, kd)| (*dk, (kd.account, kd.blocks, kd.votes, kd.index))).collect();
        assert_eq!(mine, key_days, "{at}: KeyDay");
        assert_eq!(st.key_day_at, key_day_at, "{at}: KeyDayAt");
        assert_eq!(st.bucket, buckets, "{at}: Bucket");
        let q = &self.queue;
        let items: BTreeMap<(u64, u64), B32> = q
            .buckets
            .iter()
            .flat_map(|(b, items)| items.iter().enumerate().filter_map(move |(i, p)| p.map(|p| ((*b, i as u64), p))))
            .collect();
        let counts: BTreeMap<u64, u64> = q.buckets.iter().map(|(b, items)| (*b, items.len() as u64)).collect();
        assert_eq!(queue, (q.head().map(|h| (h, q.pending)), items, counts), "{at}: the EXPIRY queue");
    }
}

/// A day's AwardDay and its KeyDayAt go (3.6 phase 1).
fn close_day(st: &mut State, day: u32) {
    st.award_day.remove(&day);
    st.key_day_at.retain(|(d, _), _| *d != day);
}

/// What the deletion reads (3.6) in a replay: the model's AwardDay and
/// KeyDayAt (an index whose KeyDay the stopped settle consumed has none),
/// its settle lists, its queue and pending credits and the retired asset's
/// balances; NumberToId from the log's carried records.
struct SwitchView<'a> {
    st: &'a State,
    sw: &'a Switch,
}

impl View for SwitchView<'_> {
    fn award_day_keys(&self, day: u32) -> u64 {
        self.st.award_day.get(&day).map_or(0, |ad| u64::from(ad.1))
    }
    fn key_day_at(&self, day: u32, index: u64) -> Option<B32> {
        let k = *self.st.key_day_at.get(&(day, index as u32))?;
        self.st.key_day.contains_key(&(day, k)).then_some(k)
    }
    fn settle_account(&self, index: u64) -> (B32, u64) {
        let a = self.st.settle_at[&(index as u32)];
        (a, u64::from(self.st.settle_account[&a].1))
    }
    fn off_roster_at(&self, index: u64) -> B32 {
        self.st.off_at[&(index as u32)]
    }
    fn bucket_at(&self, account: &B32, index: u64) -> B32 {
        self.st.bucket_at[&(*account, index as u32)]
    }
    fn number_to_id(&self, kind: u8, number: u64) -> B32 {
        self.sw.numbers[&(kind, number)]
    }
    fn queue_bucket_count(&self, bucket: u64) -> u64 {
        self.sw.queue.buckets.get(&bucket).map_or(0, |items| items.len() as u64)
    }
    fn pending_item(&self, bucket: u64, seq: u64) -> Option<(B32, bool)> {
        let pid = (*self.sw.queue.buckets.get(&bucket)?.get(seq as usize)?)?;
        let holds = self.sw.pending.contains_key(&pid) && self.sw.retired.contains_key(&(switch::H_PENDING, pid));
        Some((pid, holds))
    }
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
        unreachable!("the model's rule sets run no pools")
    }
    fn asset_at(&self, _: u64) -> (B32, Option<B32>) {
        unreachable!("the model's rule sets run no pools")
    }
}

impl Balances for SwitchView<'_> {
    fn retired(&self) -> B32 {
        self.sw.retired_of.unwrap().0
    }
    fn balance(&self, kind: u8, holder: &B32, asset: &B32) -> u128 {
        assert_eq!(*asset, self.retired());
        self.sw.retired.get(&(kind, *holder)).copied().unwrap_or(0)
    }
}
