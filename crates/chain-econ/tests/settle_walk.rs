//! Section 7.5's walk over its lists, as `daily`'s helpers keep them, with
//! buckets and accounts joining and leaving while a settle runs: every
//! bucket an account's list holds when the walk enters the account is
//! visited exactly once, every account listed when the settle starts is
//! entered exactly once, and every KeyDay of the day is consumed. An
//! account that leaves and joins again while the settle runs is a new
//! listing, which the walk reaches again (7.5), so visits count by
//! listing, and every listing made while the settle runs is entered
//! exactly once too. Each unit's payout takes a random number of credits,
//! which the cursor counts against the account's and the day's budgets.
//! Folds change the lists as 7.5 says: a key bucket its
//! account no longer names folds into its account's own bucket; [L] only
//! when the account its payouts reach, through a binding or a merge, names
//! the key does it fold into that account's bucket of the key, enrolled
//! at the end of that account's list (`fold_into`). No other account that
//! names the key takes the bucket. An own bucket whose payout reaches
//! another account folds into that account's, listing it, and loses its
//! record. Only an idle own bucket loses its record otherwise; a key bucket
//! leaves by its fold.
//! Incidents (7.2) are one record an account: a write lists no account and
//! no unit deletes one, and every unit of an account's walk forfeits by
//! the step its first unit read, whatever is written while the walk is
//! inside the account. And the cursor refuses what no walk does: entering
//! with no account to visit, and starting a day other than the next.

use std::collections::{BTreeMap, BTreeSet};

use chain_econ::daily::{
    self, account_leaves, enroll, fold_into, incident_step, leave, list_account, unit_kind, FoldInto, Incident,
    SettleCursor, SettlePrices, SettleRules, SettleValues, StartIn, UnitKind, B32,
};
use proptest::prelude::*;

const N: u32 = 20_769;

fn word(x: u32) -> B32 {
    let mut w = [0u8; 32];
    w[28..].copy_from_slice(&x.to_be_bytes());
    w
}

/// The lists: accounts in index order, each one's buckets (its own, key 0,
/// at index 0), each key bucket's lastDay, the own buckets with a record,
/// the day's KeyDays (account, key), and each account's Incident.
#[derive(Default)]
struct Lists {
    accounts: Vec<u32>,
    lists: BTreeMap<u32, Vec<u32>>,
    last_day: BTreeMap<(u32, u32), u32>,
    own_record: BTreeSet<u32>,
    key_days: BTreeSet<(u32, u32)>,
    incidents: BTreeMap<u32, Incident>,
    cursor: SettleCursor,
}

impl Lists {
    fn settle_account(&self, a: u32) -> Option<(u32, u32)> {
        let list = self.lists.get(&a)?;
        Some((self.accounts.iter().position(|x| *x == a).unwrap() as u32, list.len() as u32))
    }

    /// A key bucket joins with `last_day`, the account listed first if it is
    /// not; a listed bucket's lastDay rises.
    fn enroll(&mut self, a: u32, key: u32, last_day: u32) {
        if let Some(d) = self.last_day.get_mut(&(a, key)) {
            *d = (*d).max(last_day);
            return;
        }
        let e = enroll(self.cursor.accounts, self.settle_account(a)).unwrap();
        if let Some(i) = e.listed.joins_at {
            assert_eq!(i as usize, self.accounts.len());
            self.accounts.push(a);
            self.lists.insert(a, vec![0]);
        }
        self.cursor.listed(&e.listed).unwrap();
        let list = self.lists.get_mut(&a).unwrap();
        assert_eq!(e.bucket_index as usize, list.len());
        list.push(key);
        self.last_day.insert((a, key), last_day);
    }

    /// An account listed, by an own bucket's fold.
    fn list(&mut self, a: u32) {
        let l = list_account(self.cursor.accounts, self.settle_account(a)).unwrap();
        if l.joins_at.is_some() {
            self.accounts.push(a);
            self.lists.insert(a, vec![0]);
        }
        self.cursor.listed(&l).unwrap();
    }

    /// 7.2's write of the period `day` to `day` at `step` into the
    /// account's Incident: no list changes.
    fn incident(&mut self, a: u32, day: u32, step: u8) {
        let before = (self.cursor.accounts, self.accounts.clone());
        let rec = self.incidents.get(&a).copied().unwrap_or_default();
        let (open, unfinished) = (self.cursor.open_day(), self.cursor.unfinished_day(None));
        self.incidents.insert(a, rec.with_period(open, unfinished, day.max(open), day.max(open), step).unwrap());
        assert_eq!((self.cursor.accounts, self.accounts.clone()), before, "a write lists no account");
    }

    fn remove_bucket(&mut self, a: u32, index: u32) {
        let list = self.lists.get_mut(&a).unwrap();
        let moved = leave(index, list.len() as u32, 1).unwrap();
        let key = list.swap_remove(index as usize);
        assert_eq!(moved.is_some(), (index as usize) < list.len());
        self.last_day.remove(&(a, key));
    }
}

/// One step: before the settle, a key bucket with weight for the day (a
/// KeyDay), one from an earlier day, or an incident for the day at a step;
/// before or during it, an incident for the next day at a step, which
/// raises the step of a period that covers day N and goes on; during it,
/// a bucket joining for the next day, or the next unit, which removes the
/// bucket when its fold or its idle day says so.
#[derive(Clone, Debug)]
enum Op {
    Weight(u32, u32),
    Earlier(u32, u32),
    Incident(u32, u8),
    /// An incident for day N + 1, which section 8 may write while day N's
    /// settle runs, as a class-S raise does: it joins a period that still
    /// covers a day the settle has not started, at the higher step.
    LaterIncident(u32, u8),
    Joins(u32, u32),
    /// The next unit: whether its account's authorization still names its
    /// key; another account, 0 for none, that names the key now or that
    /// the account's payout reaches (only an account above it, as merges
    /// and bindings never loop); whether its bucket is idle; and the
    /// credits its payout makes.
    Unit(bool, u32, bool, u16),
}

fn ops() -> impl Strategy<Value = (Vec<Op>, Vec<Op>)> {
    let acct = 1u32..6;
    let key = 1u32..9;
    let before = prop_oneof![
        3 => (acct.clone(), key.clone()).prop_map(|(a, k)| Op::Weight(a, k)),
        2 => (acct.clone(), key.clone()).prop_map(|(a, k)| Op::Earlier(a, k)),
        1 => (acct.clone(), 1u8..4).prop_map(|(a, s)| Op::Incident(a, s)),
        1 => (acct.clone(), 1u8..4).prop_map(|(a, s)| Op::LaterIncident(a, s)),
    ];
    let during = prop_oneof![
        1 => (1u32..9, key).prop_map(|(a, k)| Op::Joins(a, k)),
        1 => (1u32..9, 1u8..4).prop_map(|(a, s)| Op::LaterIncident(a, s)),
        4 => (any::<bool>(), prop_oneof![2 => Just(0u32), 1 => 1u32..9], any::<bool>(), 0u16..40)
            .prop_map(|(named, to, idle, n)| Op::Unit(named, to, idle, n)),
    ];
    (proptest::collection::vec(before, 0..24), proptest::collection::vec(during, 0..120))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn the_walk_visits_each_bucket_once((before, during) in ops()) {
        let rules = SettleRules::new(SettleValues::V1, SettlePrices::V1).unwrap();
        let mut l = Lists { cursor: SettleCursor { finished_day: N - 1, ..SettleCursor::default() }, ..Lists::default() };
        for op in &before {
            match *op {
                Op::Weight(a, k) => {
                    l.enroll(a, k, N);
                    l.key_days.insert((a, k));
                }
                Op::Earlier(a, k) => l.enroll(a, k, N - 1),
                Op::Incident(a, step) => l.incident(a, N, step),
                Op::LaterIncident(a, step) => l.incident(a, N + 1, step),
                _ => unreachable!(),
            }
        }
        let at_start: BTreeSet<u32> = l.accounts.iter().copied().collect();
        let s = daily::start(&rules, &StartIn { day: N, issued: 0, forfeit_pool: 0, slots: 4, vote_total: 0, keys: &[] })
            .unwrap();
        l.cursor.begin_day(N, &s, &rules).unwrap();
        let (mut entered, mut visited, mut consumed) = (BTreeMap::new(), BTreeMap::new(), BTreeSet::new());
        // Each account's listing: how many times it has left the list.
        let mut listing: BTreeMap<u32, u32> = BTreeMap::new();
        let mut snapshot: BTreeSet<u32> = BTreeSet::new();
        let mut ops = during.into_iter().chain(std::iter::repeat(Op::Unit(true, 0, false, 1)));
        let mut steps = 0;
        // The listings made while the settle runs, and the credits taken.
        let mut made: BTreeSet<(u32, u32)> = BTreeSet::new();
        let mut taken_today = 0u32;
        // The step the walk's account's first unit read.
        let mut read_step = 0u8;
        while l.cursor.walking() {
            steps += 1;
            prop_assert!(steps < 10_000, "the walk ends");
            match ops.next().unwrap() {
                Op::Joins(a, k) => {
                    let listed = l.lists.contains_key(&a);
                    l.enroll(a, k, N + 1);
                    if !listed {
                        made.insert((a, listing.get(&a).copied().unwrap_or(0)));
                    }
                }
                Op::LaterIncident(a, step) => l.incident(a, N + 1, step),
                Op::Unit(named, to, idle, n) => {
                    let a = l.accounts[l.cursor.next as usize];
                    let g = listing.get(&a).copied().unwrap_or(0);
                    let len = l.lists[&a].len() as u32;
                    let rec = l.incidents.get(&a).copied().unwrap_or_default();
                    if l.cursor.entering() {
                        *entered.entry((a, g)).or_insert(0) += 1;
                        snapshot = l.lists[&a].iter().copied().collect();
                        read_step = incident_step(&rec, N).unwrap();
                    }
                    let j = l.cursor.enter(len, &rec, &rules).unwrap();
                    // Every unit of the account forfeits by the step its
                    // first unit read, whatever was written since.
                    prop_assert_eq!(l.cursor.step, read_step);
                    let key = l.lists[&a][j as usize];
                    prop_assert!(snapshot.contains(&key), "bucket {key} of {a} joined after the walk entered");
                    *visited.entry((a, g, key)).or_insert(0) += 1;
                    let last = l.last_day.get(&(a, key)).copied().unwrap_or(0);
                    let other = (to != 0 && to != a).then_some(to);
                    let reaches = other.filter(|t| *t > a);
                    // A listing a fold makes is one the walk must reach.
                    let mut lists = |l: &mut Lists, b: u32| {
                        if !l.lists.contains_key(&b) {
                            made.insert((b, listing.get(&b).copied().unwrap_or(0)));
                        }
                    };
                    match unit_kind(&word(key), named, last, N, reaches.is_some()) {
                        UnitKind::KeyFold => {
                            if let FoldInto::Linked(n) = fold_into(&word(a), other.map(word).as_ref(), &word(reaches.unwrap_or(a))).unwrap() {
                                let b = u32::from_be_bytes(n[28..].try_into().unwrap());
                                lists(&mut l, b);
                                l.enroll(b, key, N);
                            }
                            l.remove_bucket(a, j);
                        }
                        UnitKind::OwnFold => {
                            let b = reaches.unwrap();
                            lists(&mut l, b);
                            l.list(b);
                            // The record goes, whatever a later day's
                            // incident period covers.
                            l.own_record.remove(&a);
                        }
                        UnitKind::Settle => {
                            prop_assert!(key == 0 || named || last >= N);
                            if l.key_days.remove(&(a, key)) {
                                consumed.insert((a, key));
                            }
                            // Only an idle own bucket loses its record; any
                            // other own bucket's takes the day's values.
                            if key == 0 {
                                if idle {
                                    l.own_record.remove(&a);
                                } else {
                                    l.own_record.insert(a);
                                }
                            }
                        }
                    }
                    // The payout takes what it may of `n` credits, from the
                    // account's maxPayoutCredits and the day's
                    // maxSettleCredits.
                    let mut credits = l.cursor.credits();
                    let take = u32::from(n).min(credits.left());
                    prop_assert!(credits.take(take));
                    taken_today += take;
                    l.cursor.bucket_done(credits).unwrap();
                    prop_assert_eq!(l.cursor.day_credits_left, rules.max_settle_credits - taken_today);
                    prop_assert!(l.cursor.credits_left <= rules.max_payout_credits);
                    if j == 0 {
                        let leaves = account_leaves(l.lists[&a].len() as u32, l.own_record.contains(&a));
                        if leaves {
                            let i = l.accounts.iter().position(|x| *x == a).unwrap() as u32;
                            let moved = leave(i, l.accounts.len() as u32, 0).unwrap();
                            l.accounts.swap_remove(i as usize);
                            prop_assert_eq!(moved.is_some(), (i as usize) < l.accounts.len());
                            l.lists.remove(&a);
                            *listing.entry(a).or_insert(0) += 1;
                        }
                        l.cursor.account_done_one_day(leaves).unwrap();
                        prop_assert_eq!(l.cursor.step, 0, "the step goes with the account's turn");
                        prop_assert_eq!(l.cursor.accounts as usize, l.accounts.len());
                        // Every bucket the account held when the walk entered
                        // it was visited, once.
                        for k in &snapshot {
                            prop_assert_eq!(visited.get(&(a, g, *k)).copied(), Some(1), "bucket {} of {}", k, a);
                        }
                    }
                }
                _ => unreachable!(),
            }
        }
        prop_assert_eq!(l.cursor.finished_day, N);
        for a in &at_start {
            prop_assert_eq!(entered.get(&(*a, 0)).copied(), Some(1), "account {}", a);
        }
        for m in &made {
            prop_assert_eq!(entered.get(m).copied(), Some(1), "listing {:?} made during the settle", m);
        }
        // What no walk does: enter with no account to visit, start the day
        // again or a day skipped ahead. The next day starts.
        let (rest, len) = (l.cursor, l.accounts.len() as u32);
        let none = Incident::default();
        prop_assert_eq!(l.cursor.enter(len.max(1), &none, &rules), Err(chain_econ::Error::InvalidRecord));
        prop_assert_eq!(l.cursor, rest);
        for day in [N, N + 2] {
            let mut c = l.cursor;
            prop_assert_eq!(c.begin_day(day, &s, &rules), Err(chain_econ::Error::InvalidRecord));
        }
        let mut next = l.cursor;
        prop_assert!(next.begin_day(N + 1, &s, &rules).is_ok());
        // The next settle walks the accounts still listed, each by the step
        // of its period on N + 1, whatever day N's walk did with its own
        // bucket: no Incident went with it.
        while next.walking() {
            let a = l.accounts[next.next as usize];
            let rec = l.incidents.get(&a).copied().unwrap_or_default();
            let j = next.enter(l.lists[&a].len() as u32, &rec, &rules).unwrap();
            prop_assert_eq!(next.step, incident_step(&rec, N + 1).unwrap());
            next.bucket_done(next.credits()).unwrap();
            if j == 0 {
                next.account_done_one_day(false).unwrap();
            }
        }
        prop_assert!(entered.values().all(|n| *n == 1));
        prop_assert!(visited.values().all(|n| *n == 1));
        prop_assert!(l.key_days.is_empty(), "every KeyDay of the day consumed: {:?} left", l.key_days);
        prop_assert!(!consumed.is_empty() || !before.iter().any(|o| matches!(o, Op::Weight(..))));
    }
}

// ------------------------------------------------- move 4
//
// 7.5's walk at move 4, through the section 7 model and chain-econ's
// cursor (`section7`): random chains run one unit a block, so walks span
// blocks while accounts join, keys change and accounts leave for the
// off-roster list. Each walk takes exactly its range, the accounts listed
// by the end of its last day, each once, and none listed after. And the
// off-roster list's order rule: a pass takes each account at most once, a
// removal never moving one the pass has not taken into its taken part.

mod common;
mod section7;

use section7::chain::Chain;
use section7::model::{OffWalk, State};
use section7::replay::{b32, log_rules};
use section7::{Money, Src};

fn seven() -> serde_json::Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: serde_json::Value = serde_json::from_str(&common::exact(&std::fs::read_to_string(path).unwrap())).unwrap();
    all["7"].clone()
}

fn account(i: usize) -> B32 {
    let mut w = [0u8; 32];
    w[12] = 0xB0;
    w[31] = i as u8;
    w
}

/// A day of a random chain: the accounts that propose, each with the key it
/// names that day (a new key drops the old one), and the days of gap after.
type Day = (Vec<(usize, u32)>, u32);

fn days() -> impl Strategy<Value = Vec<Day>> {
    let day = (proptest::collection::vec((0usize..7, 1u32..4), 0..4), prop_oneof![5 => Just(0u32), 1 => 1u32..4]);
    proptest::collection::vec(day, 3..12)
}

/// Runs the days one unit a block, each day's blocks one an account, with a
/// filler account's blocks after, until the chain has settled what it can.
fn run_days<'m, M: Money>(m: &'m M, plan: &[Day]) -> Chain<'m, M> {
    let (rules, off) = log_rules(&seven());
    let mut ch = Chain::new(m, rules, off, false);
    ch.budget = 1;
    let mut named: BTreeMap<usize, u32> = BTreeMap::new();
    let (mut day, mut slot) = (0u64, 1u64);
    for (proposers, gap) in plan {
        day += u64::from(*gap);
        slot = slot.max(4 * day + 1);
        for (i, k) in proposers.iter().take(3) {
            if slot >= 4 * day + 4 {
                break;
            }
            let key = word(1_000 * *i as u32 + k);
            let mut names = Vec::new();
            if let Some(old) = named.insert(*i, *k).filter(|o| o != k) {
                names.push((word(1_000 * *i as u32 + old), None));
            }
            // The day's first block carries each proposer's late vote for
            // the day before's last slot: a new account's first weight, for
            // an earlier day, brings it into that day's range (7.3).
            let votes: Vec<(u64, B32, B32, u128)> = if slot == 4 * day + 1 && day > 0 {
                proposers
                    .iter()
                    .take(3)
                    .map(|(j, kj)| (4 * day - 1, word(1_000 * *j as u32 + kj), account(*j), 10))
                    .collect()
            } else {
                Vec::new()
            };
            ch.block(slot, (account(*i), key), &votes, &names);
            slot += 1;
        }
        day += 1;
    }
    for _ in 0..60 {
        ch.block(slot, (account(99), word(99_999)), &[], &[]);
        slot += 1;
    }
    ch
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(40))]

    /// Each walk enters exactly the accounts of its range at its start,
    /// each once, and no account listed after it started; chain-econ's
    /// cursor agrees with the model's at every range move.
    #[test]
    fn a_walk_takes_its_range(plan in days()) {
        let ch = run_days(&Src, &plan);
        for (n, range) in ch.ranges.iter().filter(|(n, _)| *n <= ch.s.cursor.finished_day) {
            let mut entered: BTreeMap<B32, u32> = BTreeMap::new();
            for (_, walk, units, _) in ch.blocks.iter().filter(|b| b.1 == *n) {
                prop_assert_eq!(*walk, *n);
                for u in units.iter().filter(|u| u.get("accountDone").is_some()) {
                    *entered.entry(b32(&u["account"])).or_insert(0) += 1;
                }
            }
            let want: BTreeMap<B32, u32> = range.iter().map(|a| (*a, 1)).collect();
            prop_assert_eq!(entered, want, "walk {}", n);
        }
    }
}

/// An off-roster list's operation: an account joins its end, the walk
/// takes the next, an account leaves, or a walk's finish tops it up.
#[derive(Clone, Debug)]
enum OffOp {
    Push,
    Take,
    Remove(usize),
    TopUp(u32),
}

fn off_ops() -> impl Strategy<Value = Vec<OffOp>> {
    proptest::collection::vec(
        prop_oneof![
            3 => Just(OffOp::Push),
            3 => Just(OffOp::Take),
            2 => (0usize..32).prop_map(OffOp::Remove),
            1 => (1u32..8).prop_map(OffOp::TopUp),
        ],
        0..80,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// 7.5's order rule through the model and chain-econ's OffRosterWalk: a
    /// removal keeps the pass's order, the places below `next` holding
    /// only accounts the pass has taken and those from it only accounts it
    /// has not, and no account is taken twice in a pass.
    #[test]
    fn a_removal_keeps_the_pass(ops in off_ops()) {
        let mut s = State { shadow: true, ..State::default() };
        let (mut made, mut taken) = (0u32, BTreeSet::new());
        for op in ops {
            match op {
                OffOp::Push => {
                    made += 1;
                    let a = word(made);
                    let i = s.off_walk.count;
                    s.off_at.insert(i, a);
                    s.off_account.insert(a, i + 1);
                    s.off_walk.count += 1;
                }
                OffOp::Take => {
                    let w = s.off_walk;
                    if w.left > 0 && w.next < w.count {
                        let a = s.off_at[&w.next];
                        prop_assert!(taken.insert(a), "taken twice in a pass");
                        s.off_walk = OffWalk { next: w.next + 1, left: w.left - 1, ..w };
                    }
                }
                OffOp::Remove(i) => {
                    if s.off_walk.count > 0 {
                        let a = s.off_at[&(i as u32 % s.off_walk.count)];
                        s.remove_off_roster(a);
                        taken.remove(&a);
                    }
                }
                OffOp::TopUp(k) => {
                    let w = s.off_walk;
                    if w.count > 0 {
                        if w.next >= w.count {
                            taken.clear();
                        }
                        s.off_walk = OffWalk {
                            next: if w.next >= w.count { 0 } else { w.next },
                            left: w.count.min(w.left + w.count.div_ceil(k)),
                            ..w
                        };
                    }
                }
            }
            let w = s.off_walk;
            for i in 0..w.count {
                prop_assert_eq!(taken.contains(&s.off_at[&i]), i < w.next, "place {} of {:?}", i, w);
                prop_assert_eq!(s.off_account[&s.off_at[&i]], i + 1);
            }
            prop_assert!(w.next <= w.count && w.left <= w.count);
        }
    }
}

// ------------------------------------------------- the ranged walk

/// One step of a walk over its range (7.5): the walk's
/// next unit, its account leaving the list or not; an account outside the
/// range leaving (its place picked modulo the list); an account joining
/// the list's end, and, for a late vote's weight for an earlier day, into
/// dayEnd's range (`_earlier_day`); or the next day's first block.
///
/// Assumption: rule version 1's ranges. Only [L]'s fold destinations join
/// the walk's range itself (`_into_walk`), which can put an account past
/// dayEnd; a later account's join into dayEnd's range can then move a
/// visited one back inside the walk's range, past `next`. That is the
/// spec's to settle (raised with the spec lane), so the joins here are
/// dayEnd's alone.
#[derive(Clone, Debug)]
enum RangedOp {
    Unit(bool),
    Remove(u8),
    Join(bool),
    Boundary,
}

fn ranged_ops() -> impl Strategy<Value = Vec<RangedOp>> {
    prop::collection::vec(
        prop_oneof![
            6 => any::<bool>().prop_map(RangedOp::Unit),
            2 => any::<u8>().prop_map(RangedOp::Remove),
            3 => any::<bool>().prop_map(RangedOp::Join),
            1 => Just(RangedOp::Boundary),
        ],
        0..60,
    )
}

/// A removal's moves on the list: each `(from, to)`, then the last place
/// goes (`SettleCursor::unlist`).
fn apply_moves(list: &mut Vec<u64>, moves: &[(u32, u32)]) {
    for (from, to) in moves {
        list[*to as usize] = list[*from as usize];
    }
    list.pop();
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// The walk of days n to m over its range, as chain-econ's cursor keeps
    /// it (`begin`, `unlist`, `into_range`, `day_boundary`): a random list
    /// with accounts joining across two day boundaries, the walk ranged at
    /// dayEnd or prevDayEnd, then units, removals outside the range,
    /// joiners, some into dayEnd's range, and later days' boundaries, until
    /// the walk has taken its range, when it finishes (`_finish`). Every
    /// listing is visited at most once; at the walk's end every account
    /// inside its range has been visited and none outside it.
    #[test]
    fn the_ranged_walk_visits_each_listing_once(
        l0 in 0usize..12,
        j1 in 0usize..6,
        j2 in 0usize..6,
        extra in 0u32..3,
        late in any::<bool>(),
        ops in ranged_ops(),
    ) {
        let rules = SettleRules::new(SettleValues::V1, SettlePrices::L).unwrap();
        let mut c = SettleCursor::default();
        let (mut list, mut id): (Vec<u64>, u64) = (Vec::new(), 0);
        let join = |c: &mut SettleCursor, list: &mut Vec<u64>, id: &mut u64| {
            let i = c.list().unwrap();
            assert_eq!(i as usize, list.len());
            *id += 1;
            list.push(*id);
        };
        // The list by the ends of two days: l0 accounts, then j1, then j2.
        let d0 = 1_000;
        for _ in 0..l0 {
            join(&mut c, &mut list, &mut id);
        }
        c.day_boundary(Some(d0 - 1), d0);
        for _ in 0..j1 {
            join(&mut c, &mut list, &mut id);
        }
        c.day_boundary(Some(d0), d0 + 1);
        for _ in 0..j2 {
            join(&mut c, &mut list, &mut id);
        }
        // The walk of n to m at block day m + 1 (its range dayEnd) or m + 2
        // (prevDayEnd).
        let n = SettleValues::V1.issuance_start_day;
        let m = n + extra;
        let days: Vec<daily::DayIn> =
            (n..=m).map(|d| daily::DayIn { day: d, slots: 4, vote_total: 0, keys: &[] }).collect();
        let starts = daily::start_range(&rules, 0, 0, &days).unwrap();
        let (prev_end, day_end) = (c.prev_day_end, c.day_end);
        c.begin(n, m, &starts[0], &rules, m + 1 + u32::from(late)).unwrap();
        prop_assert_eq!(c.walk_end, if late { prev_end } else { day_end });
        prop_assert_eq!((c.prev_day_end, c.day_end), (c.walk_end, day_end), "the ranges nest");
        // The walk takes the accounts its range holds at its start, and in
        // rule version 1 no other: one listed later joins dayEnd's range at
        // most, which a walk's range never passes.
        let in_walk: BTreeSet<u64> = list[..c.walk_end as usize].iter().copied().collect();
        let mut visits: BTreeMap<u64, u32> = BTreeMap::new();
        let mut day = d0 + 1;
        let unit = |c: &mut SettleCursor, list: &mut Vec<u64>, visits: &mut BTreeMap<u64, u32>, leaves: bool| {
            *visits.entry(list[c.next as usize]).or_insert(0) += 1;
            c.enter(1, &Incident::default(), &rules).unwrap();
            c.bucket_done(c.credits()).unwrap();
            if leaves {
                let moves = c.unlist(c.next).unwrap();
                apply_moves(list, &moves);
            }
            c.account_done(leaves).unwrap();
        };
        for op in ops {
            // The walk finishes in the block that takes its range's last
            // account.
            if c.walk_done() {
                break;
            }
            match op {
                RangedOp::Unit(leaves) => {
                    unit(&mut c, &mut list, &mut visits, leaves);
                }
                RangedOp::Remove(k) => {
                    if c.accounts > 0 {
                        let i = u32::from(k) % c.accounts;
                        match c.unlist(i) {
                            Ok(moves) => apply_moves(&mut list, &moves),
                            // Only the walk removes inside its range.
                            Err(_) => prop_assert!(i < c.walk_end && i != c.next),
                        }
                    }
                }
                RangedOp::Join(earlier) => {
                    join(&mut c, &mut list, &mut id);
                    if earlier {
                        for (a, b) in c.into_range(c.accounts - 1, daily::Range::Day) {
                            list.swap(a as usize, b as usize);
                        }
                    }
                }
                RangedOp::Boundary => {
                    c.day_boundary(Some(day), day + 1);
                    day += 1;
                }
            }
            prop_assert_eq!(list.len() as u32, c.accounts);
            prop_assert!(visits.values().all(|v| *v == 1), "an account visited twice: {:?}", visits);
        }
        while c.walking() {
            unit(&mut c, &mut list, &mut visits, false);
        }
        prop_assert!(c.walk_done());
        let end = c.walk_end.min(c.accounts) as usize;
        prop_assert!(visits.values().all(|v| *v == 1), "an account visited twice: {:?}", visits);
        for (i, a) in list.iter().enumerate() {
            prop_assert_eq!(visits.contains_key(a), i < end, "place {} of {:?}, range end {}", i, list, end);
            prop_assert_eq!(visits.contains_key(a), in_walk.contains(a), "{} of {:?}: in the walk at its start", a, list);
        }
        prop_assert!(visits.keys().all(|a| in_walk.contains(a)), "an account outside the walk's range visited");
        c.finish().unwrap();
    }
}
