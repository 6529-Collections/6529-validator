//! A chain of blocks the tests make up, run through the section 7 model as
//! the logs' blocks are (`replay`): the day boundary, slot processing's
//! weights, the walk's start over its range, the chunks, the best-effort
//! walk, then the block's end, its proposer's block and its votes' weight,
//! and its authorization changes. The accounts are address accounts with no
//! route, so every payout is one credit the model makes, and no fee is
//! charged. With `one_day`, each walk takes one day, the reference's
//! `_per_day`: walks of a day each.

use std::collections::BTreeMap;

use chain_econ::switch::{self, Action, Cursor as Deletion, StepIn, View};
use chain_tx::rules::Rules;
use serde_json::{json, Value};

use super::model::{holder, Bucket, Cursor, Prices, State, CLAIMABLE, FEE_ACCRUAL, R7, UNVESTED};
use super::replay::{b32, int, Clock, Piece, DAY_MS};
use super::{Money, B32};

/// The first day of every chain made up here: issuanceStartDay at launch.
pub const N0: u32 = 20_769;
const BIG: u64 = 1_000_000_000;

pub struct Chain<'m, M: Money> {
    pub m: &'m M,
    pub s: State,
    pub clock: Clock,
    pub p: Prices,
    pub one_day: bool,
    pub parent: Option<u64>,
    /// What each account is paid, by its word, and every unit run.
    pub paid: BTreeMap<B32, u128>,
    pub units: Vec<Value>,
    /// The settle's budget a block, 10^9 unless a test sets it.
    pub budget: u64,
    /// Each block's slot, the first day of the walk its units belong to (0
    /// for none), its walk's units and its best-effort units.
    pub blocks: Vec<(u64, u32, Vec<Value>, Vec<Value>)>,
    /// Each walk's first day and its range when it started: the accounts
    /// below walkEnd.
    pub ranges: Vec<(u32, Vec<B32>)>,
    /// Every slot's committee weight, 100 unless a chain sets it
    /// (vectors_settle's Chain's `slot_w`).
    pub slot_w: u128,
    /// Each walk's start: its block's slot, FORFEIT_POOL before it, and the
    /// start's value as the vectors give it.
    pub starts: Vec<(u64, u128, Value)>,
    /// The open FeeShares by slot (7.3): each block's own after its end,
    /// those whose window has closed gone. Their amounts are all 0 here, no
    /// block paying a fee.
    pub open_shares: Vec<u64>,
    /// NumberToId's principals, numbered from 1 (1.5), which the switch's
    /// deletion walks.
    pub numbered: Vec<B32>,
    /// 3.6 at the slot whose entry changes currencyAsset: each switch
    /// step's slot, its value, and the deletion's cursor; the deletion
    /// under way, and its blocks.
    pub switched: Vec<(u64, Value, Deletion)>,
    pub deletion: Option<Deletion>,
    pub deletion_blocks: usize,
}

impl<'m, M: Money> Chain<'m, M> {
    /// A chain from day N0's first slot under `rules`.
    pub fn new(m: &'m M, rules: Rules, off: (u32, u32), one_day: bool) -> Chain<'m, M> {
        let piece = Piece { slot: 0, time_ms: u64::from(N0) * DAY_MS, epoch: 0, rules, off };
        Chain {
            m,
            s: State { shadow: m.shadow(), ..State::default() },
            clock: Clock { pieces: vec![piece] },
            p: Prices::L,
            one_day,
            parent: None,
            paid: BTreeMap::new(),
            units: Vec::new(),
            budget: BIG,
            blocks: Vec::new(),
            ranges: Vec::new(),
            slot_w: 100,
            starts: Vec::new(),
            open_shares: Vec::new(),
            numbered: Vec::new(),
            switched: Vec::new(),
            deletion: None,
            deletion_blocks: 0,
        }
    }

    pub fn r7(&self, slot: u64) -> R7 {
        self.clock.r7(slot)
    }

    fn count(&mut self, units: &Value) {
        for u in units.as_array().unwrap() {
            let mut credits: Vec<&Value> = u.get("credits").and_then(Value::as_array).into_iter().flatten().collect();
            if let Some(f) = u.get("foldSettled") {
                credits.extend(f["credits"].as_array().unwrap());
            }
            if let Some(d) = u.get("destinationSettled") {
                credits.extend(d["credits"].as_array().unwrap());
            }
            for c in credits {
                assert!(c.get("fee").is_none(), "no route, no fee");
                *self.paid.entry(b32(&c["id"])).or_insert(0) += int(&c["amount"]);
            }
            self.units.push(u.clone());
        }
    }

    /// One block at `slot`: `proposer`'s block, `votes` (slot, key,
    /// account, w), then `names`, the authorization's changes, from the
    /// next block on.
    pub fn block(
        &mut self,
        slot: u64,
        proposer: (B32, B32),
        votes: &[(u64, B32, B32, u128)],
        names: &[(B32, Option<B32>)],
    ) {
        let r = self.r7(slot);
        let day = self.clock.day(slot);
        let parent_day = self.parent.map(|q| self.clock.day(q));
        self.s.day_boundary(day, parent_day);
        for sl in self.parent.map_or(1, |q| q + 1)..=slot {
            // 3.6: the switch step at the first slot of the entry that
            // changes currencyAsset (settle.run_block).
            let i = self.clock.index(sl);
            if i > 0
                && self.clock.pieces[i].slot == sl
                && self.clock.pieces[i - 1].rules.currency_asset != self.clock.pieces[i].rules.currency_asset
            {
                self.switch_step(sl, i);
            }
            let d = self.clock.day(sl);
            self.s.slot_weight(d, self.slot_w);
        }
        let n = self.s.cursor.finished_day.saturating_add(1).max(r.issuance_start_day);
        if self.s.cursor.day == 0 && !self.s.switch_under_way && self.clock.votes_closed(slot, n) {
            let mut last = n;
            while !self.one_day && self.clock.votes_closed(slot, last + 1) {
                last += 1;
            }
            let clock = &self.clock;
            let pool = self.s.forfeit_pool;
            let st = self.s.start(self.m, &r, &self.p, n, last, &|d| clock.day_slots(d));
            self.starts.push((slot, pool, st));
            let range = (0..self.s.cursor.walk_end).map(|i| self.s.settle_at[&i]).collect();
            self.ranges.push((n, range));
        }
        if let Some(c) = self.deletion {
            self.delete(c, &r);
        }
        let walk_day = self.s.cursor.day;
        let settle = self.s.chunks(self.m, &r, &self.p, self.budget, &[]);
        let room = self.budget.saturating_sub(int(&settle["work"]) as u64);
        let off = self.s.off_roster_walk(self.m, &r, &self.p, room, &[]);
        self.count(&settle["units"]);
        self.count(&off["units"]);
        self.blocks.push((
            slot,
            walk_day,
            settle["units"].as_array().unwrap().clone(),
            off["units"].as_array().unwrap().clone(),
        ));
        for v in votes {
            assert!(!self.s.day_closed(self.clock.day(v.0), r.issuance_start_day), "a vote for a closed day");
        }
        self.s.earn(day, proposer.0, proposer.1, 1, 0);
        for (sl, k, a, w) in votes {
            // 3.6: a vote for a day before issuanceStartDay, the switch's,
            // earns nothing.
            if self.clock.day(*sl) >= r.issuance_start_day {
                self.s.earn(self.clock.day(*sl), *a, *k, 0, *w);
            }
        }
        // 7.3's FeeShares: the closed ones go, the block's own opens.
        let (e0, vie) = (self.clock.epoch(slot), u64::from(self.clock.piece(slot).rules.vote_inclusion_epochs));
        let clock = &self.clock;
        self.open_shares.retain(|s| clock.epoch(*s) + vie > e0);
        self.open_shares.push(slot);
        // The block's AUTH section, a stand-in (vectors_settle's Chain): each
        // key its proposer and votes earn for named by that account, then
        // the block's changes.
        self.s.auth.insert(proposer.1, proposer.0);
        for (_, k, a, _) in votes {
            self.s.auth.insert(*k, *a);
        }
        for (k, a) in names {
            match a {
                Some(a) => self.s.auth.insert(*k, *a),
                None => self.s.auth.remove(k),
            };
        }
        self.parent = Some(slot);
    }

    /// 3.6's switch step on the model at slot `sl`, the first of piece `i`
    /// (settle.py's run_block, switch.py's switch_step): every open
    /// FeeShare deleted; the two pools' retired amounts deleted, and under
    /// vestRule 2 in the rule set before the switch ForfeitEntries with
    /// FORFEIT_POOL; the settle at rest with day S - 1 finished, a walk's
    /// later DaySplits and its range gone, the best-effort walk's `left` 0;
    /// `issued` the new asset's, 0; and the deletion's cursor from what the
    /// step reads. Its work at rule set L's switch table, the logs'.
    fn switch_step(&mut self, sl: u64, i: usize) {
        let prev = self.clock.pieces[i - 1].rules.clone();
        let day = self.clock.day(sl);
        let input = StepIn {
            retired: prev.currency_asset,
            day,
            finished_day: self.s.cursor.finished_day,
            accounts: self.s.cursor.accounts,
            off_accounts: self.s.off_walk.count,
            old_issuance_start_day: prev.issuance_start_day,
            principal_next: self.numbered.len() as u64 + 1,
            address_next: 1,
            queue_head: None,
        };
        let c = switch::switch_cursor(&input).unwrap();
        let shares = std::mem::take(&mut self.open_shares);
        let lin = prev.vest_rule == 2;
        let p = if lin { switch::work::Prices::L.with_vest_entries() } else { switch::work::Prices::L };
        let burned = self.s.fee_pool + self.s.forfeit_pool;
        (self.s.fee_pool, self.s.forfeit_pool) = (0, 0);
        self.s.pool_entries.clear();
        let st = &mut self.s;
        let walk_last = st.walk_end();
        if st.cursor.day != 0 {
            for d in st.cursor.day + 1..=walk_last {
                st.day_splits.remove(&d);
            }
            st.settle_range = None;
        }
        st.off_walk.left = 0;
        let c0 = st.cursor;
        st.cursor = Cursor {
            finished_day: day - 1,
            accounts: c0.accounts,
            prev_day_end: c0.prev_day_end,
            day_end: c0.day_end,
            ..Cursor::default()
        };
        st.issued = 0;
        st.switch_under_way = true;
        let v = json!({ "work": switch::step_work_at(shares.len() as u64, &p), "sharesDeleted": shares,
            "burned": burned.to_string(), "fromDay": switch::from_day(input.finished_day, input.old_issuance_start_day) });
        self.switched.push((sl, v, c));
        self.deletion = Some(c);
    }

    /// One block's deletion units (3.6) under the block's budget, at rule
    /// set L's switch table under the rule set in force, and what each
    /// writes of the model: a day's KeyDays, KeyDayAt and AwardDay; a
    /// bucket's retired balances, under vestRule 2 its VestEntries, and its
    /// record reset, `index` and `lastDay` kept; a principal's credited
    /// amounts and claimable.
    fn delete(&mut self, c: Deletion, r: &R7) {
        let lin = r.lin.is_some();
        let p = if lin { switch::work::Prices::L.with_vest_entries() } else { switch::work::Prices::L };
        let b = {
            let view = ModelView { st: &self.s, numbered: &self.numbered };
            switch::block_at(c, &view, self.budget, u64::from(r.system_chunk_items), &p).unwrap()
        };
        for u in &b.units {
            match u.action {
                Action::EmptyDay { day } => close_day(&mut self.s, day),
                Action::KeyIndex { day, index, key, closes_day } => {
                    if let Some(k) = key {
                        self.s.key_day.remove(&(day, k));
                    }
                    self.s.key_day_at.remove(&(day, index as u32));
                    if closes_day {
                        close_day(&mut self.s, day);
                    }
                }
                Action::Bucket { account, key, .. } => {
                    let h = holder(&account, &key);
                    self.s.balance.remove(&(UNVESTED, h));
                    self.s.balance.remove(&(FEE_ACCRUAL, h));
                    if lin {
                        self.s.vest.remove(&(account, key));
                    }
                    if let Some(x) = self.s.bucket.get(&(account, key)).copied() {
                        let reset = Bucket { index: x.index, last_day: x.last_day, ..Bucket::default() };
                        if reset == Bucket::default() {
                            self.s.bucket.remove(&(account, key));
                        } else {
                            self.s.bucket.insert((account, key), reset);
                        }
                    }
                }
                Action::Number { id, .. } => {
                    self.paid.remove(&id);
                    self.s.balance.remove(&(CLAIMABLE, id));
                }
                Action::EmptyQueueBucket { .. } | Action::QueueItem { .. } => {}
                // A made-up chain has no outbox, so no delivery job.
                Action::DeliveryJobEnd { .. } | Action::Jobs { .. } => {}
                // Phase 6 is a rule set with pools' alone; this chain has none.
                Action::NoAssetNumbers | Action::AssetNumber { .. } => panic!("phase 6 on a chain with no pools"),
            }
        }
        self.deletion = b.cursor;
        self.deletion_blocks += 1;
        if b.cursor.is_none() {
            self.s.switch_under_way = false;
        }
    }
}

/// A day's AwardDay and its KeyDayAt go (3.6 phase 1).
fn close_day(st: &mut State, day: u32) {
    st.award_day.remove(&day);
    st.key_day_at.retain(|(d, _), _| *d != day);
}

/// What the deletion reads of a made-up chain: the model's AwardDay,
/// KeyDayAt, lists and buckets, and the numbered principals. No queue and
/// no outbox.
struct ModelView<'a> {
    st: &'a State,
    numbered: &'a [B32],
}

impl View for ModelView<'_> {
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
        assert_eq!(kind, switch::NUM_PRINCIPAL, "a made-up chain numbers principals alone");
        self.numbered[number as usize - 1]
    }
    fn queue_bucket_count(&self, _bucket: u64) -> u64 {
        0
    }
    fn pending_item(&self, _bucket: u64, _seq: u64) -> Option<(B32, bool)> {
        None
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
