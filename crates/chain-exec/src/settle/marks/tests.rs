//! Rule version 13's marks over state (P61 7.5, "The start from rule
//! version 13"): the bounded start, the key bucket's unit's mark read, the
//! settle's MarkClean read and the marks' clean-up; and the spec's
//! `settleStart`, `markClean` and `markRead` vectors (vectors-commit.json)
//! replayed against them. The reference models counts, not attestation
//! state, so the vectors replay the records and RU it counts; what the
//! records hold, and that pay is unchanged, the state tests here check.

use super::*;
use crate::money;
use crate::params::{Block, Params, DAY_MS};
use crate::settle::{
    chunks_with, day_boundary, forfeit_pool, range_end_under, ready_under, set_balance, shares, start_with, At,
    AttestRule, AwardParts, Chunks, KeyRead, Ran, SlotClock, Started, Unit,
};
use crate::typed::{Asset, AwardDay, KeyDayAt, Principal, SettleCursorRecord};
use chain_econ::daily;
use chain_state::keys::{family as f, HolderKind};
use chain_state::state::StateError;
use chain_state::{Entries, Overlay, Recorder, State};
use std::collections::{BTreeMap, BTreeSet};

const W: u32 = 20_789;
const CUR: fn() -> B32 = chain_tx::ids::asset_fake6529;
const VIE: u64 = 2;

fn id(l: &str) -> B32 {
    chain_tx::hash::keccak256(format!("rv13 marks {l}").as_bytes())
}

fn account(l: &str) -> B32 {
    id(&format!("account {l}"))
}

fn key(l: &str) -> B32 {
    id(&format!("key {l}"))
}

/// 30-second slots from 20 days before W, 8 slots an epoch.
struct Clock {
    t0: u64,
}

impl Clock {
    fn new() -> Clock {
        Clock { t0: u64::from(W - 20) * DAY_MS }
    }

    fn run<T>(&self, f: impl FnOnce(&SlotClock<'_>) -> T) -> T {
        let t0 = self.t0;
        let epoch = |x: u64| x / 8;
        let slot_at = move |t: u64| t.saturating_sub(t0) / 30_000;
        f(&SlotClock { epoch: &epoch, slot_at_ms: &slot_at, t0_ms: t0 })
    }

    /// A slot in day `d`'s second hour: every earlier day's votes have
    /// closed.
    fn slot_in(&self, d: u32) -> u64 {
        (u64::from(d) * DAY_MS + 3_600_000 - self.t0) / 30_000
    }
}

/// Rule set L's values, with rule version 13's flag or without.
fn params(bounded: bool) -> Params {
    let mut p = Params::with_later_ops();
    p.rules.settle_start_bounded = bounded;
    p
}

/// Principals for `accounts`, the currency's Asset, FORFEIT_POOL at `pool`,
/// and the settle finished through W - 1.
fn world(accounts: &[B32], pool: u128) -> State {
    let mut s = State::new();
    for a in accounts {
        let pr = Principal { kind: 1, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut s, &keys::principal(a), &pr).unwrap();
    }
    let asset = Asset { kind: 1, decimals: 18, cap: chain_econ::SUPPLY_CAP, ..Asset::default() };
    typed::put(&mut s, &keys::asset(&CUR()), &asset).unwrap();
    set_balance(&mut s, HolderKind::System, &forfeit_pool(), &CUR(), pool).unwrap();
    let c = daily::SettleCursor { finished_day: W - 1, ..Default::default() };
    typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
    s
}

/// Day `d`'s weights, each `(account, key, blocks, votes)`, and T_v.
fn earn_day(s: &mut State, d: u32, weights: &[(B32, B32, u32, u128)], vote_total: u128) {
    day_boundary(s, Some(d - 1), d).unwrap();
    for (a, k, blocks, votes) in weights {
        crate::awards::earn(s, d, d, a, k, *blocks, *votes).unwrap();
    }
    let k = keys::award_day(d);
    let ad = typed::get::<AwardDay, _>(&*s, &k).unwrap();
    typed::put(s, &k, &AwardDay { vote_total, ..ad }).unwrap();
}

#[derive(Default)]
struct BlockRun {
    started: Option<Started>,
    chunks: Chunks,
}

/// One block's settle as `step` runs it under `params`: the day boundary,
/// the start once a day is ready under the award rule, bounded under the
/// flag, then the chunks within `budget`, with the mark read under the
/// flag.
#[allow(clippy::too_many_arguments)]
fn block(
    s: &mut dyn StateWrite,
    clock: &Clock,
    params: &Params,
    slot: u64,
    parent_day: u32,
    covers: &dyn Fn(u32) -> bool,
    budget: u64,
    names: &BTreeMap<B32, B32>,
) -> BlockRun {
    let rules = params.settle_rules().unwrap();
    let day = ((clock.t0 + slot * 30_000) / DAY_MS) as u32;
    day_boundary(s, Some(parent_day), day).unwrap();
    // TDH has applied through every day the walks here take.
    let rule = AttestRule { tdh_current: W + 30, covers };
    let bounded = runs(&params.rules);
    let mut out = BlockRun::default();
    clock.run(|c| {
        if let Some(n) = ready_under(&*s, &rules, c, VIE, slot, Some(&rule)).unwrap() {
            let m = range_end_under(c, VIE, slot, n, Some(&rule), None);
            out.started = Some(start_with(s, &rules, c, n, m, day, &CUR(), Some(&rule), bounded).unwrap());
        }
    });
    if crate::awards::settle_cursor(&*s).unwrap().under_way() {
        let at = At { block: Block { height: 9, time_ms: u64::from(day) * DAY_MS }, params, rules: &rules };
        out.chunks = chunks_with(s, &at, names, budget, bounded.then_some(covers)).unwrap();
    }
    out
}

/// What each key's units paid, by key.
fn paid_by_key(ran: &[Ran]) -> BTreeMap<B32, AwardParts> {
    let mut out: BTreeMap<B32, AwardParts> = BTreeMap::new();
    for r in ran {
        for u in &r.units {
            if let Unit::Settled { key_id, parts, .. } = u {
                let e = out.entry(*key_id).or_default();
                e.proposer_issued += parts.proposer_issued;
                e.voter_issued += parts.voter_issued;
                e.proposer_returned += parts.proposer_returned;
                e.voter_returned += parts.voter_returned;
            }
        }
    }
    out
}

fn total(p: &AwardParts) -> u128 {
    p.proposer_issued + p.voter_issued + p.proposer_returned + p.voter_returned
}

/// The units as they ran, their work aside.
fn without_work(ran: &[Ran]) -> Vec<Ran> {
    ran.iter().map(|r| Ran { work: 0, ..r.clone() }).collect()
}

/// The families of rule version 5's marks and MarkClean.
const MARK_FAMILIES: [u16; 4] = [f::ATTEST_DAY, f::KEY_ATTEST_AT, f::KEY_ATTEST, f::MARK_CLEAN];

/// Every record of the state but the marks' and MarkClean.
fn without_marks(s: &State) -> Entries {
    let fam = |k: &Vec<u8>| keys::family_of(k).unwrap();
    s.entries().unwrap().into_iter().filter(|(k, _)| !MARK_FAMILIES.contains(&fam(k))).collect()
}

/// A state writer that counts each write and delete it passes on, by key:
/// the records a step writes, as 3.2 counts them.
struct Counting<'a> {
    s: &'a mut State,
    writes: BTreeMap<Vec<u8>, u32>,
}

impl<'a> Counting<'a> {
    fn new(s: &'a mut State) -> Counting<'a> {
        Counting { s, writes: BTreeMap::new() }
    }

    fn total(&self) -> u32 {
        self.writes.values().sum()
    }

    fn of_family(&self, family: u16) -> u32 {
        self.writes.iter().filter(|(k, _)| keys::family_of(k) == Some(family)).map(|(_, n)| n).sum()
    }
}

impl chain_state::state::StateView for Counting<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.s.get(key)
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        self.s.range_counted(prefix, count)
    }
}

impl StateWrite for Counting<'_> {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), StateError> {
        *self.writes.entry(key.to_vec()).or_default() += 1;
        self.s.set(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StateError> {
        *self.writes.entry(key.to_vec()).or_default() += 1;
        self.s.delete(key)
    }
}

/// Award day `d`'s marks for `keys`, in order, as `awards::mark_attested`
/// writes them.
fn mark_day(s: &mut State, d: u32, ks: &[B32]) {
    for k in ks {
        crate::awards::mark_attested(s, d, k).unwrap();
    }
}

fn marked(s: &State, d: u32, k: &B32) -> bool {
    crate::awards::attested(s, d, k).unwrap()
}

/// The four accounts of the walk tests, one key each, earning on W and W +
/// 1; A and B attested W, A and C attested W + 1, D neither.
struct Four {
    keys: Vec<B32>,
    names: BTreeMap<B32, B32>,
}

fn four() -> (State, Four) {
    let ls = ["A", "B", "C", "D"];
    let accounts: Vec<B32> = ls.iter().map(|l| account(l)).collect();
    let keys_: Vec<B32> = ls.iter().map(|l| key(l)).collect();
    let names = keys_.iter().copied().zip(accounts.iter().copied()).collect();
    let mut s = world(&accounts, 9_100 * 10u128.pow(18));
    let w = |i: usize, b: u32, v: u128| (accounts[i], keys_[i], b, v);
    earn_day(&mut s, W, &[w(0, 700, 400), w(1, 500, 300), w(2, 400, 200), w(3, 300, 100)], 1_000);
    earn_day(&mut s, W + 1, &[w(0, 300, 60), w(1, 200, 40), w(2, 100, 20), w(3, 50, 10)], 200);
    mark_day(&mut s, W, &[keys_[0], keys_[1]]);
    mark_day(&mut s, W + 1, &[keys_[0], keys_[2]]);
    (s, Four { keys: keys_, names })
}

/// Both days covered.
fn covered(d: u32) -> bool {
    d >= W
}

/// The spec's vectors-commit.json (the fixture manifest),
/// whose groups `settleStart`, `markClean`, `markRead` and `markSequence`
/// are draft A's: draft B adds rule version 14's `jointCommit` case,
/// draft C rule versions 15 and 16's four, and draft D the champions'
/// pass to rule version 16's two; rule version 16's two count rule version
/// 15's 8,022. At draft E only `jointCommit` changes: rule version 17's
/// entry block counts 8,024, as its other case does, since the Ethereum
/// delivery opens at 18, and rule version 18's two cases come in, 8,024
/// and 8,025 in its entry block.
fn vectors() -> serde_json::Value {
    use sha2::{Digest, Sha256};
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/vectors-commit.json");
    let bytes = std::fs::read(path).unwrap();
    let hash: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hash, "0fa7035f7efd273da8e54e16dbec435e084ba6b71270b0b7c6fe8e85344e985d", "the pinned copy");
    serde_json::from_slice(&bytes).unwrap()
}

// ------------------------------------------------------------ the start

/// From rule version 13 the start writes only its walk's own records: a
/// DaySplits for W + 1, SettleRange, SettleCursor, and MarkClean at the
/// first walk. It rewrites no KeyDay, deletes no mark, and fixes the same
/// splits, forfeits and reads as the start before it.
#[test]
fn a_walk_from_rule_version_13_writes_only_its_walks_records() {
    let (s, x) = four();
    let clock = Clock::new();
    let rules = params(true).settle_rules().unwrap();
    let rule = AttestRule { tdh_current: W + 30, covers: &covered };
    let start = |bounded: bool| {
        let mut s = s.copy_full();
        let mut c = Counting::new(&mut s);
        let st = clock.run(|ck| start_with(&mut c, &rules, ck, W, W + 1, W + 3, &CUR(), Some(&rule), bounded)).unwrap();
        let writes = c.writes.clone();
        (st, writes, s)
    };
    let (st13, w13, s13) = start(true);
    let (st12, w12, s12) = start(false);
    assert_eq!(st13, st12, "the same splits, forfeits and reads");
    let fams = |w: &BTreeMap<Vec<u8>, u32>| w.keys().map(|k| keys::family_of(k).unwrap()).collect::<BTreeSet<u16>>();
    assert_eq!(fams(&w13), BTreeSet::from([f::DAY_SPLITS, f::SETTLE_RANGE, f::SETTLE_CURSOR, f::MARK_CLEAN]));
    assert_eq!(w13.values().sum::<u32>(), 4, "(D - 1) + [D > 1] + SettleCursor, and MarkClean once");
    assert_eq!(typed::get::<MarkClean, _>(&s13, &keys::mark_clean()).unwrap(), MarkClean { day: W, i: 0 });
    // Every KeyDay as it was, every mark kept.
    for d in [W, W + 1] {
        for k in &x.keys {
            let kd = |st: &State| typed::get::<KeyDay, _>(st, &keys::key_day(d, k)).unwrap();
            assert_eq!(kd(&s13), kd(&s), "day {d}");
        }
    }
    assert!(marked(&s13, W, &x.keys[0]) && marked(&s13, W + 1, &x.keys[2]));
    // Before rule version 13: the four unmarked keys' KeyDays rewritten to
    // 0 and the two days' marks deleted, 2 x 2 + 1 a day.
    assert_eq!(w12.iter().filter(|(k, _)| keys::family_of(k) == Some(f::KEY_DAY)).count(), 4);
    let marks12: u32 =
        w12.iter().filter(|(k, _)| MARK_FAMILIES[..3].contains(&keys::family_of(k).unwrap())).map(|(_, n)| n).sum();
    assert_eq!(marks12, 2 * (2 * 2 + 1));
    assert!(!records::exists(&s12, &keys::mark_clean()).unwrap());
    // A later walk finds MarkClean and leaves it.
    let mut s2 = s13.copy_full();
    assert_eq!(open(&mut s2, W + 5), Ok(false));
    assert_eq!(s2.roots(), s13.roots());
}

/// The spec's `settleStart` (vectors-commit.json): the start's records by
/// walk length, 350 keys a day, every key marked. Before rule version 13
/// D (2R + 1) + (D - 1) + [D > 1] + 2, from it (D - 1) + [D > 1] + 2, each
/// counted here as the writes and deletes the start makes, ForfeitEntries
/// among them (the linear rule from before the walk). MarkClean, which the
/// first walk under rule version 13 alone writes, is there before.
#[test]
fn the_starts_records_replay_settle_start() {
    use chain_econ::daily::LinearRule;
    use chain_econ::linear::Linear;
    let v = vectors();
    let cases = v["settleStart"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let (a, r) = (account("all"), 350u32);
    let ks: Vec<B32> = (0..r).map(|i| key(&format!("all {i}"))).collect();
    let clock = Clock::new();
    let mut rules = params(true).settle_rules().unwrap();
    rules.linear = Some(LinearRule { linear: Linear::V3, from_day: W - 10, before: chain_econ::vesting::Vesting::V1 });
    let rule = AttestRule { tdh_current: W + 30, covers: &covered };
    for c in cases {
        let (days, keys_n) = (c["days"].as_u64().unwrap() as u32, c["keys"].as_u64().unwrap() as u32);
        assert_eq!(keys_n, r);
        let mut s = world(&[a], 9_100 * 10u128.pow(18));
        for d in W..W + days {
            typed::put(&mut s, &keys::award_day(d), &AwardDay { vote_total: u128::from(r), keys: r }).unwrap();
            for (i, k) in (0u32..).zip(&ks) {
                typed::put(&mut s, &keys::key_day_at(d, i), &KeyDayAt { key_id: *k }).unwrap();
                let kd = KeyDay { account: a, blocks: 1, votes: 1, index: i };
                typed::put(&mut s, &keys::key_day(d, k), &kd).unwrap();
            }
            mark_day(&mut s, d, &ks);
        }
        typed::put(&mut s, &keys::mark_clean(), &MarkClean { day: W - 3, i: 0 }).unwrap();
        let count = |bounded: bool| {
            let mut s = s.copy_full();
            let mut cw = Counting::new(&mut s);
            let last = W + days - 1;
            clock.run(|ck| start_with(&mut cw, &rules, ck, W, last, W + 9, &CUR(), Some(&rule), bounded)).unwrap();
            assert_eq!(cw.of_family(f::FORFEIT_ENTRIES), 1, "ForfeitEntries written");
            assert_eq!(cw.of_family(f::MARK_CLEAN), 0);
            cw.total()
        };
        assert_eq!(u64::from(count(false)), c["before"].as_u64().unwrap(), "{days} days before rule version 13");
        assert_eq!(u64::from(count(true)), c["from13"].as_u64().unwrap(), "{days} days from rule version 13");
    }
}

// ------------------------------------------------------------ the units

/// Pay is byte for byte the same: the same walk under rule version 12 and
/// 13 pays every key the same parts, by the same units, and leaves the same
/// state but for the marks, which rule version 13 keeps, and MarkClean.
/// A covered day's unmarked key is paid nothing: its share of D is never
/// issued and its share of Q stays in FORFEIT_POOL. Once the clean-up has
/// passed the walk's days, the states differ only by MarkClean.
#[test]
fn pay_is_the_same_as_before_13_and_an_unmarked_key_gets_nothing() {
    let (s, x) = four();
    let clock = Clock::new();
    let slot = clock.slot_in(W + 2);
    let run = |bounded: bool| {
        let mut s = s.copy_full();
        let r = block(&mut s, &clock, &params(bounded), slot, W + 1, &covered, u64::MAX / 4, &x.names);
        (s, r)
    };
    let (s12, r12) = run(false);
    let (s13, r13) = run(true);
    let (st, st12) = (r13.started.unwrap(), r12.started.unwrap());
    assert_eq!((st.day, st.last_day), (W, W + 1));
    assert_eq!(st, st12);
    assert_eq!((r13.chunks.done, r12.chunks.done), (Some(W), Some(W)), "one block takes the walk");
    assert_eq!(without_work(&r13.chunks.ran), without_work(&r12.chunks.ran), "the same units, the same parts");
    assert_eq!(without_marks(&s13), without_marks(&s12), "the same state but the marks");
    // The work: MarkClean read by the block's first unit, and a mark read
    // beside each KeyDay deleted, every day covered: 4 keys x 2 days.
    let read = params(true).rules.prices().read();
    assert_eq!(r13.chunks.work, r12.chunks.work + read + 8 * read);
    // Each day's unmarked keys are paid nothing for it.
    let paid = paid_by_key(&r13.chunks.ran);
    for (d, i) in [(W, 2usize), (W, 3), (W + 1, 1), (W + 1, 3)] {
        let days: Vec<_> = r13
            .chunks
            .ran
            .iter()
            .flat_map(|r| &r.units)
            .filter_map(|u| match u {
                Unit::Settled { key_id, days, .. } if *key_id == x.keys[i] => Some(days.clone()),
                _ => None,
            })
            .flatten()
            .filter(|p| p.day == d)
            .collect();
        assert_eq!(days.len(), 1);
        assert_eq!(total(&days[0].parts), 0, "key {i} unmarked on {d}");
    }
    assert_eq!(total(&paid[&x.keys[3]]), 0, "D attested neither day");
    assert!(total(&paid[&x.keys[0]]) > 0);
    // What goes unpaid stays: issued grew by the paid issue shares, the
    // pool fell by the paid return shares, each day's as the start cut it.
    let issued = |st: &State| typed::get::<Asset, _>(st, &keys::asset(&CUR())).unwrap().issued;
    let pool = |st: &State| money::balance(st, HolderKind::System, &forfeit_pool(), &CUR()).unwrap();
    let (iss, back) = st.days.iter().fold((0, 0), |(i, b), d| (i + d.paid_issue, b + d.paid_return));
    assert_eq!(issued(&s13) - issued(&s), iss);
    assert_eq!(pool(&s) - pool(&s13), back);
    for (d, day) in st.days.iter().enumerate() {
        let sum: u128 = st.read[d].keys.iter().map(|k| total(&shares(day, k).unwrap())).sum();
        assert_eq!(sum, day.paid_issue + day.paid_return);
    }
    // The marks stay until the clean-up passes their days; then only
    // MarkClean remains of them.
    assert!(marked(&s13, W, &x.keys[1]) && !marked(&s12, W, &x.keys[1]));
    let mut s13c = s13.copy_full();
    let r = clean(&mut s13c, &params(true).rules, u64::MAX / 4, 1_024).unwrap();
    assert_eq!((r.units, r.marks, r.days.clone(), r.cursor), (4, 4, vec![W, W + 1], Some((W + 2, 0))));
    let mut left = s13c.entries().unwrap();
    left.retain(|(k, _)| keys::family_of(k) != Some(f::MARK_CLEAN));
    assert_eq!(left, s12.entries().unwrap(), "after the clean-up the states differ by MarkClean alone");
}

/// The walk over several blocks, one unit a block: each block's first unit
/// reads MarkClean (5.4's present read), and pay stays as before.
#[test]
fn a_walk_over_many_blocks_reads_mark_clean_once_a_block() {
    let (s, x) = four();
    let clock = Clock::new();
    let read = params(true).rules.prices().read();
    let run = |bounded: bool| {
        let mut s = s.copy_full();
        let (mut slot, mut parent, mut out) = (clock.slot_in(W + 2), W + 1, Vec::new());
        loop {
            let r = block(&mut s, &clock, &params(bounded), slot, parent, &covered, 1, &x.names);
            out.push(r.chunks.clone());
            (slot, parent) = (slot + 1, W + 2);
            if r.chunks.done.is_some() {
                break;
            }
            assert!(out.len() < 50);
        }
        (s, out)
    };
    let (s12, b12) = run(false);
    let (s13, b13) = run(true);
    assert_eq!(b12.len(), b13.len());
    for (a, b) in b13.iter().zip(&b12) {
        assert_eq!(a.units, 1);
        assert_eq!(without_work(&a.ran), without_work(&b.ran));
        // A key bucket's unit reads a mark for each KeyDay it deletes.
        let key_days: u64 = a
            .ran
            .iter()
            .flat_map(|r| &r.units)
            .map(|u| match u {
                Unit::Settled { days, key_id, .. } if *key_id != chain_tx::hash::ZERO32 => days.len() as u64,
                _ => 0,
            })
            .sum();
        assert_eq!(a.work, b.work + read + key_days * read);
    }
    assert_eq!(without_marks(&s13), without_marks(&s12));
}

/// A walk that started before rule version 13 and runs its units in
/// blocks under it (P61 7.5: the units read marks only in a walk that
/// started under rule version 13 or later; vector `markRead`): its start
/// deleted the marks and rewrote the unmarked KeyDays, and MarkClean is
/// absent, so the block's first unit pays the absent read and no unit reads
/// a mark: pay is rule version 12's. Were the units to read marks there, every covered key
/// would find none and be paid nothing (the spec's `mutationReadsMarks`),
/// which the walk's own MarkClean, planted, shows.
#[test]
fn a_walk_started_before_13_reads_no_mark_in_blocks_of_13() {
    let (s, x) = four();
    let clock = Clock::new();
    let budget = u64::MAX / 4;
    // The walk started under rule version 12, then its units under 12 or
    // under 13.
    let started = |s: &mut State| {
        let rules = params(false).settle_rules().unwrap();
        let rule = AttestRule { tdh_current: W + 30, covers: &covered };
        day_boundary(s, Some(W + 1), W + 2).unwrap();
        clock.run(|c| start_with(s, &rules, c, W, W + 1, W + 2, &CUR(), Some(&rule), false)).unwrap()
    };
    let units = |s: &mut State, bounded: bool| {
        let p = params(bounded);
        let rules = p.settle_rules().unwrap();
        let at = At { block: Block { height: 9, time_ms: u64::from(W + 2) * DAY_MS }, params: &p, rules: &rules };
        chunks_with(s, &at, &x.names, budget, bounded.then_some(&covered as &dyn Fn(u32) -> bool)).unwrap()
    };
    let mut s12 = s.copy_full();
    started(&mut s12);
    let mut s13 = s12.copy_full();
    let mut planted = s12.copy_full();
    let c12 = units(&mut s12, false);
    let c13 = units(&mut s13, true);
    assert_eq!(without_work(&c13.ran), without_work(&c12.ran));
    assert_eq!(c13.work, c12.work + params(true).rules.prices().absent(), "MarkClean's absent read, no mark read");
    assert_eq!(s13.roots(), s12.roots());
    // The mutation: the units read marks in this walk. Every mark went at
    // its start, so each covered key counts as absent.
    typed::put(&mut planted, &keys::mark_clean(), &MarkClean { day: W, i: 0 }).unwrap();
    let wrong = units(&mut planted, true);
    assert!(paid_by_key(&c12.ran).values().any(|p| total(p) > 0));
    assert!(paid_by_key(&wrong.ran).values().all(|p| total(p) == 0), "the mutation pays no one");
}

/// The spec's `markRead` (vectors-commit.json): a covered day of three
/// keys, a, b and c, earning 5, 3 and 2, a and b marked, its walk started
/// under rule version 12 or 13 and its units run under 12 or 13. Replayed:
/// the KeyDays and marks the start leaves (`keyDays`, `marks`,
/// `markClean`); what the block's first settle unit pays to know whether
/// the units read marks (`blockRu`), beyond their mark reads, at rule
/// version 13's table (rule version 1's read and absent prices); and the
/// weights the units count (`counted`), each key paid exactly its shares of
/// the start's cut at them. In the walk that crosses the activation, the
/// mutation that reads its marks (`mutationReadsMarks`), MarkClean planted,
/// counts every key as absent.
#[test]
fn the_units_mark_read_replays_mark_read() {
    let v = vectors();
    let cases = v["markRead"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    let ls = ["a", "b", "c"];
    let accounts: Vec<B32> = ls.iter().map(|l| account(&format!("read {l}"))).collect();
    let ks: Vec<B32> = ls.iter().map(|l| key(&format!("read {l}"))).collect();
    let names: BTreeMap<B32, B32> = ks.iter().copied().zip(accounts.iter().copied()).collect();
    let clock = Clock::new();
    let v1p = |bounded: bool| {
        let mut p = Params::v1();
        p.rules.settle_start_bounded = bounded;
        p
    };
    assert_eq!(v1p(true).currency_asset, CUR());
    let num = |j: &serde_json::Value| j.as_u64().unwrap();
    for c in cases {
        let (sv, bv) = (num(&c["startRuleVersion"]), num(&c["blockRuleVersion"]));
        let mut s = world(&accounts, 9_100 * 10u128.pow(18));
        let earned = [5u32, 3, 2];
        let w: Vec<_> = (0..3).map(|i| (accounts[i], ks[i], earned[i], u128::from(earned[i]))).collect();
        earn_day(&mut s, W, &w, 10);
        mark_day(&mut s, W, &ks[..2]);
        // The walk of W starts under the start's rule version.
        let ps = v1p(sv >= 13);
        let rules = ps.settle_rules().unwrap();
        let rule = AttestRule { tdh_current: W + 30, covers: &covered };
        day_boundary(&mut s, Some(W), W + 1).unwrap();
        let st =
            clock.run(|ck| start_with(&mut s, &rules, ck, W, W, W + 1, &CUR(), Some(&rule), runs(&ps.rules))).unwrap();
        for (i, l) in ls.iter().enumerate() {
            let kd = typed::get::<KeyDay, _>(&s, &keys::key_day(W, &ks[i])).unwrap();
            assert_eq!(u64::from(kd.blocks), num(&c["keyDays"][l]), "{l}'s KeyDay, start {sv}");
            let listed = c["marks"].as_array().unwrap().iter().any(|m| m.as_str() == Some(l));
            assert_eq!(marked(&s, W, &ks[i]), listed, "{l}'s mark, start {sv}");
        }
        assert_eq!(kept(&s).unwrap(), c["markClean"].as_bool().unwrap());
        // Its units under the block's rule version, against the same
        // units with no mark read at all.
        let pb = v1p(bv >= 13);
        let units = |s: &State, bounded: bool| {
            let mut s = s.copy_full();
            let rules = pb.settle_rules().unwrap();
            let at = At { block: Block { height: 9, time_ms: u64::from(W + 1) * DAY_MS }, params: &pb, rules: &rules };
            chunks_with(&mut s, &at, &names, u64::MAX / 4, bounded.then_some(&covered as &dyn Fn(u32) -> bool)).unwrap()
        };
        let none = units(&s, false);
        let ran = units(&s, runs(&pb.rules));
        let reads = c["readsMarks"].as_bool().unwrap();
        let mark_reads = if reads { 3 * pb.rules.prices().read() } else { 0 };
        assert_eq!(ran.work - none.work - mark_reads, num(&c["blockRu"]), "start {sv}, block {bv}");
        let at_weights = |ran: &Chunks, want: &serde_json::Value| {
            let paid = paid_by_key(&ran.ran);
            for (i, l) in ls.iter().enumerate() {
                let w = num(&want[l]) as u32;
                let read = KeyRead { key_id: ks[i], blocks: w, votes: u128::from(w), ..Default::default() };
                let share = shares(&st.days[0], &read).unwrap();
                assert_eq!(paid.get(&ks[i]).copied().unwrap_or_default(), share, "{l}, start {sv}, block {bv}");
            }
        };
        at_weights(&ran, &c["counted"]);
        if let Some(m) = c.get("mutationReadsMarks") {
            let mut planted = s.copy_full();
            typed::put(&mut planted, &keys::mark_clean(), &MarkClean { day: W, i: 0 }).unwrap();
            at_weights(&units(&planted, true), m);
        }
    }
}

/// The spec's `markSequence` (vectors-commit.json): the walk of day 100
/// starts under rule version 12 and its units finish it under 13, then day
/// 101's walk runs under 13, and the clean-up runs after each block; days W
/// and W + 1 here. Keys a, b and c earn 5, 3 and 2 on both days, a and b
/// marked. Each block replayed: MarkClean after it; the units' MarkClean
/// read (`markReadRu`), beyond their mark reads, at rule version 13's
/// table; the weights they count, each key paid exactly its shares at
/// them; and the clean-up's units, records and RU, nothing while MarkClean
/// is absent. The mutation, a start under rule version 12 that writes
/// MarkClean, counts every key of day 100 as absent
/// (`mutationStartWritesAt12`).
#[test]
fn the_activation_sequence_replays_mark_sequence() {
    let v = vectors();
    let steps = v["markSequence"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 4);
    let num = |j: &serde_json::Value| j.as_u64().unwrap();
    let day_of = |j: &serde_json::Value| W + (num(j) as u32 - 100);
    let ls = ["a", "b", "c"];
    let accounts: Vec<B32> = ls.iter().map(|l| account(&format!("sequence {l}"))).collect();
    let ks: Vec<B32> = ls.iter().map(|l| key(&format!("sequence {l}"))).collect();
    let names: BTreeMap<B32, B32> = ks.iter().copied().zip(accounts.iter().copied()).collect();
    let clock = Clock::new();
    let v1p = |bounded: bool| {
        let mut p = Params::v1();
        p.rules.settle_start_bounded = bounded;
        p
    };
    let mut s = world(&accounts, 9_100 * 10u128.pow(18));
    let earned = [5u32, 3, 2];
    for d in [W, W + 1] {
        let w: Vec<_> = (0..3).map(|i| (accounts[i], ks[i], earned[i], u128::from(earned[i]))).collect();
        earn_day(&mut s, d, &w, 10);
        mark_day(&mut s, d, &ks[..2]);
    }
    let rule = AttestRule { tdh_current: W + 30, covers: &covered };
    // A one-day walk of `day` starts in a block of day + 1 under `rv`.
    let start = |s: &mut State, day: u32, rv: u64| {
        let p = v1p(rv >= 13);
        let rules = p.settle_rules().unwrap();
        clock.run(|ck| start_with(s, &rules, ck, day, day, day + 1, &CUR(), Some(&rule), runs(&p.rules))).unwrap()
    };
    // The units in a block of `day` under `rv`, and the same units with no
    // mark read at all, for the read's price.
    let units = |s: &mut State, day: u32, rv: u64| {
        let p = v1p(rv >= 13);
        let rules = p.settle_rules().unwrap();
        let at = At { block: Block { height: 9, time_ms: u64::from(day) * DAY_MS }, params: &p, rules: &rules };
        let none = chunks_with(&mut s.copy_full(), &at, &names, u64::MAX / 4, None).unwrap();
        let covers = runs(&p.rules).then_some(&covered as &dyn Fn(u32) -> bool);
        (none, chunks_with(s, &at, &names, u64::MAX / 4, covers).unwrap())
    };
    let paid_at = |ran: &Chunks, st: &Started, want: &serde_json::Value, what: &str| {
        let paid = paid_by_key(&ran.ran);
        for (i, l) in ls.iter().enumerate() {
            let w = num(&want[l]) as u32;
            let read = KeyRead { key_id: ks[i], blocks: w, votes: u128::from(w), ..Default::default() };
            let share = shares(&st.days[0], &read).unwrap();
            assert_eq!(paid.get(&ks[i]).copied().unwrap_or_default(), share, "{l}, {what}");
        }
    };
    let mark_clean = |s: &State| {
        kept(s).unwrap().then(|| typed::get::<MarkClean, _>(s, &keys::mark_clean()).unwrap()).map(|m| (m.day, m.i))
    };
    let want_after =
        |step: &serde_json::Value| step["markCleanAfter"].as_array().map(|a| (day_of(&a[0]), num(&a[1]) as u32));
    let clean_up = |s: &mut State, step: &serde_json::Value| {
        let r = clean(s, &v1p(true).rules, u64::MAX / 4, 1_024).unwrap();
        let want = &step["cleanUp"];
        let got = (u64::from(r.units), u64::from(r.records), r.work);
        assert_eq!(got, (num(&want["units"]), num(&want["records"]), num(&want["ru"])), "{}", step["event"]);
    };
    let read = v1p(true).rules.prices().read();
    let mut walk_start: Option<Started> = None;
    for step in steps {
        let (rv, event) = (num(&step["ruleVersion"]), step["event"].as_str().unwrap());
        match event {
            "start 100" => walk_start = Some(start(&mut s, W, rv)),
            "units and finish 100" | "start, units and finish 101" => {
                let (day, block_day) = if event.ends_with("100") { (W, W + 1) } else { (W + 1, W + 2) };
                if day == W + 1 {
                    day_boundary(&mut s, Some(W + 1), W + 2).unwrap();
                    walk_start = Some(start(&mut s, day, rv));
                }
                let st = walk_start.clone().unwrap();
                if day == W {
                    // The mutation: the start under rule version 12 had
                    // written MarkClean.
                    let mut planted = s.copy_full();
                    typed::put(&mut planted, &keys::mark_clean(), &MarkClean { day: W, i: 0 }).unwrap();
                    let (_, wrong) = units(&mut planted, block_day, rv);
                    paid_at(&wrong, &st, &v["markSequence"]["mutationStartWritesAt12"], "the mutation");
                }
                let (none, ran) = units(&mut s, block_day, rv);
                assert_eq!(ran.done, Some(day), "{event}");
                let reads = step["readsMarks"].as_bool().unwrap();
                let mark_reads = if reads { 3 * read } else { 0 };
                assert_eq!(ran.work - none.work - mark_reads, num(&step["markReadRu"]), "{event}");
                paid_at(&ran, &st, &step["counted"], event);
                clean_up(&mut s, step);
            }
            "no walk" => clean_up(&mut s, step),
            other => panic!("a step this test doesn't know: {other}"),
        }
        assert_eq!(mark_clean(&s), want_after(step), "MarkClean after {event}");
    }
    // MarkClean stays: the clean-up only moved it.
    assert_eq!(mark_clean(&s), Some((W + 2, 0)));
}

/// An uncovered day's unit reads no mark, and a key of it is paid as
/// before whatever its mark: the read and its price come only with a
/// covered day.
#[test]
fn an_uncovered_day_reads_no_mark() {
    let (s, x) = four();
    let clock = Clock::new();
    let slot = clock.slot_in(W + 2);
    let none = |_: u32| false;
    let run = |bounded: bool| {
        let mut s = s.copy_full();
        let r = block(&mut s, &clock, &params(bounded), slot, W + 1, &none, u64::MAX / 4, &x.names);
        (s, r)
    };
    let (s12, r12) = run(false);
    let (s13, r13) = run(true);
    assert_eq!(without_work(&r13.chunks.ran), without_work(&r12.chunks.ran));
    assert_eq!(r13.chunks.work, r12.chunks.work + params(true).rules.prices().read(), "MarkClean alone");
    assert_eq!(without_marks(&s13), without_marks(&s12));
    let paid = paid_by_key(&r13.chunks.ran);
    assert!(x.keys.iter().all(|k| total(&paid[k]) > 0), "every key paid");
    // The units read no KeyAttest.
    let mut s13r = s.copy_full();
    let p = params(true);
    let rules = p.settle_rules().unwrap();
    let rule = AttestRule { tdh_current: W + 30, covers: &none };
    day_boundary(&mut s13r, Some(W + 1), W + 2).unwrap();
    clock.run(|c| start_with(&mut s13r, &rules, c, W, W + 1, W + 2, &CUR(), Some(&rule), true)).unwrap();
    let rec = Recorder::new(&s13r);
    let mut o = Overlay::new(&rec);
    let at = At { block: Block { height: 9, time_ms: u64::from(W + 2) * DAY_MS }, params: &p, rules: &rules };
    chunks_with(&mut o, &at, &x.names, u64::MAX / 4, Some(&none)).unwrap();
    assert!(!rec.keys().iter().any(|k| keys::family_of(k) == Some(f::KEY_ATTEST)));
}

// ------------------------------------------------------------ the clean-up

/// Days W (3 marks), W + 1 (none), W + 2 (2) and W + 3 (2) with the settle
/// finished through W + 2, MarkClean at (W, 0), and rule version 1's
/// prices (rule version 13's table's read, absent read and write).
fn marked_days() -> (State, Vec<B32>) {
    let ks: Vec<B32> = (0..3).map(|i| key(&format!("clean {i}"))).collect();
    let mut s = State::new();
    mark_day(&mut s, W, &ks);
    mark_day(&mut s, W + 2, &ks[..2]);
    mark_day(&mut s, W + 3, &ks[1..]);
    let c = daily::SettleCursor { finished_day: W + 2, ..Default::default() };
    typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
    typed::put(&mut s, &keys::mark_clean(), &MarkClean { day: W, i: 0 }).unwrap();
    (s, ks)
}

fn v1() -> chain_tx::rules::Rules {
    chain_tx::rules::Rules::v1([0; 32])
}

#[test]
fn the_prices_are_the_work_tables() {
    let p = MarkPrices::of(&v1());
    assert_eq!((p.mark(), p.block()), (21_200, 7_400));
    assert_eq!(p.unit(3, 0, true), (21_200 + 3_700, 2));
    assert_eq!(p.unit(3, 1, false), (21_200, 2));
    assert_eq!(p.unit(3, 1, true), (21_200 + 3_700, 2), "a block that resumes the day reads AttestDay");
    assert_eq!(p.unit(3, 2, false), (21_200 + 6_900, 3));
    assert_eq!(p.unit(1, 0, true), (21_200 + 3_700 + 6_900, 3));
    assert_eq!(p.unit(0, 0, true), (2_400, 0));
}

/// The clean-up deletes the settled days' marks in order, each day's from
/// its list's end, a day with no AttestDay a unit of its own, and writes
/// MarkClean once a block; it stops at the budget, the first unit always
/// running, and never touches a day after finishedDay.
#[test]
fn the_clean_up_deletes_settled_days_in_order_and_writes_mark_clean_once_a_block() {
    let (mut s, ks) = marked_days();
    let p = MarkPrices::of(&v1());
    // A block whose room holds the step, W's first two units and no more.
    let room = p.block() + p.unit(3, 0, true).0 + p.unit(3, 1, false).0;
    let mut c = Counting::new(&mut s);
    let r = clean(&mut c, &v1(), room, 1_024).unwrap();
    assert_eq!((r.units, r.marks, r.cursor, r.work), (2, 2, Some((W, 2)), room));
    assert_eq!(c.writes.get(&keys::mark_clean()), Some(&1), "MarkClean written once");
    assert_eq!((c.total(), r.records), (5, 5));
    // From the list's end: index 2 then 1.
    assert!(!records::exists(&s, &keys::key_attest_at(W, 2)).unwrap() && !marked(&s, W, &ks[2]));
    assert!(!records::exists(&s, &keys::key_attest_at(W, 1)).unwrap() && !marked(&s, W, &ks[1]));
    assert!(marked(&s, W, &ks[0]) && records::exists(&s, &keys::attest_day(W)).unwrap());
    // The next block resumes W: its first unit reads AttestDay again. W's
    // last mark, W + 1's empty day, then W + 2's two.
    let mut c = Counting::new(&mut s);
    let r = clean(&mut c, &v1(), u64::MAX / 4, 1_024).unwrap();
    assert_eq!(r.days, vec![W, W + 1, W + 2]);
    assert_eq!((r.units, r.marks, r.cursor), (4, 3, Some((W + 3, 0))));
    let want = p.block() + p.unit(3, 2, true).0 + p.unit(0, 0, true).0 + p.unit(2, 0, true).0 + p.unit(2, 1, false).0;
    assert_eq!(r.work, want);
    assert_eq!(c.writes.get(&keys::mark_clean()), Some(&1));
    // MarkClean, W's last mark and AttestDay, W + 1 none, W + 2's two marks
    // and its AttestDay.
    assert_eq!((c.total(), r.records), (9, 9));
    for d in [W, W + 2] {
        assert!(!records::exists(&s, &keys::attest_day(d)).unwrap());
        assert!(ks.iter().all(|k| !marked(&s, d, k)));
    }
    // W + 3 is after finishedDay: untouched, and a block with nothing to
    // clean runs no unit, spends nothing and writes nothing.
    assert!(marked(&s, W + 3, &ks[1]) && marked(&s, W + 3, &ks[2]));
    let before = s.roots();
    let r = clean(&mut s, &v1(), u64::MAX / 4, 1_024).unwrap();
    assert_eq!(r, Cleaned::default());
    assert_eq!(s.roots(), before);
}

/// The room test takes the next unit at its own price (settle.py's
/// mark_clean_plan), not at a fixed dearest unit as 8.10's clean-up does:
/// `markClean`'s run at 300,000 RU, its block 27. From (100, 338) of
/// days 100 (350 marks) and 102 (283) the block runs day 100's last 12
/// marks, the resumed first one reading AttestDay, day 101's empty unit
/// and day 102's first: 14 units, 299,700 RU, 28 records, MarkClean (102,
/// 1). A fixed dearest-unit test (31,800) would stop after 12, at 272,400
/// RU, and the chains would split.
#[test]
fn the_room_test_takes_the_next_unit_at_its_own_price() {
    let mut s = State::new();
    for (d, n) in [(100u32, 350u32), (102, 283)] {
        let ks: Vec<B32> = (0..n).map(|i| key(&format!("{d} {i}"))).collect();
        mark_day(&mut s, d, &ks);
    }
    let c = daily::SettleCursor { finished_day: 102, ..Default::default() };
    typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
    typed::put(&mut s, &keys::mark_clean(), &MarkClean { day: 100, i: 338 }).unwrap();
    let mut cw = Counting::new(&mut s);
    let r = clean(&mut cw, &v1(), 300_000, 1_024).unwrap();
    assert_eq!((r.units, r.work, r.records, r.cursor), (14, 299_700, 28, Some((102, 1))));
    assert_eq!(cw.total(), 28);
    let p = MarkPrices::of(&v1());
    let twelve = p.block() + p.unit(350, 338, true).0 + 10 * p.mark() + p.unit(350, 349, false).0;
    assert_eq!(twelve, 272_400);
    let dearest = p.unit(1, 0, true).0;
    assert!(twelve + dearest > 300_000, "a fixed dearest-unit test stops after 12");
    assert!(twelve + p.unit(0, 0, false).0 + p.unit(283, 0, true).0 <= 300_000, "the own-price test runs 2 more");
}

/// Must-fail (c): a unit that would pass the budget does not run; only the
/// step's first unit always runs, and systemChunkItems stops it too.
#[test]
fn a_unit_past_the_budget_does_not_run() {
    let p = MarkPrices::of(&v1());
    let first = p.block() + p.unit(3, 0, true).0;
    for (room, units) in [(0, 1), (first - 1, 1), (first, 1), (first + p.unit(3, 1, false).0 - 1, 1)] {
        let (mut s, _) = marked_days();
        let r = clean(&mut s, &v1(), room, 1_024).unwrap();
        assert_eq!(r.units, units, "room {room}");
        assert_eq!(typed::get::<MarkClean, _>(&s, &keys::mark_clean()).unwrap(), MarkClean { day: W, i: 1 });
    }
    let (mut s, _) = marked_days();
    let r = clean(&mut s, &v1(), first + p.unit(3, 1, false).0, 1_024).unwrap();
    assert_eq!(r.units, 2, "the second unit fits exactly");
    // systemChunkItems: at 1 only the first runs, whatever the room.
    let (mut s, _) = marked_days();
    assert_eq!(clean(&mut s, &v1(), u64::MAX / 4, 1).unwrap().units, 1);
}

/// What the clean-up doesn't expect stops the block, with nothing written.
#[test]
fn a_broken_mark_list_stops_the_block() {
    type Plant = Box<dyn Fn(&mut State)>;
    let cases: Vec<(&str, Plant)> = vec![
        ("MarkClean with no SettleCursor", Box::new(|s| records::remove(s, &keys::settle_cursor()).unwrap())),
        (
            "MarkClean part-way through a day with no AttestDay",
            Box::new(|s| typed::put(s, &keys::mark_clean(), &MarkClean { day: W + 1, i: 1 }).unwrap()),
        ),
        (
            "MarkClean past its day's marks",
            Box::new(|s| typed::put(s, &keys::mark_clean(), &MarkClean { day: W, i: 3 }).unwrap()),
        ),
        ("a mark list with a gap", Box::new(|s| records::remove(s, &keys::key_attest_at(W, 2)).unwrap())),
        (
            "a listed mark with no KeyAttest",
            Box::new(|s| records::remove(s, &keys::key_attest(W, &key("clean 2"))).unwrap()),
        ),
    ];
    for (why, plant) in cases {
        let (mut s, _) = marked_days();
        plant(&mut s);
        let mut o = Overlay::new(&s);
        assert_eq!(clean(&mut o, &v1(), u64::MAX / 4, 1_024), Err(ExecError::Invariant(why)));
    }
    // No MarkClean: no step, no read past MarkClean's.
    let (mut s, _) = marked_days();
    records::remove(&mut s, &keys::mark_clean()).unwrap();
    let rec = Recorder::new(&s);
    let mut o = Overlay::new(&rec);
    assert_eq!(clean(&mut o, &v1(), u64::MAX / 4, 1_024), Ok(Cleaned::default()));
    assert_eq!(rec.keys(), BTreeSet::from([keys::mark_clean()]));
}

/// The spec's `markClean` (vectors-commit.json): runs of the clean-up over
/// settled days from MarkClean (100, 0), block by block, each at its room
/// and systemChunkItems: each block's units, records, RU and MarkClean
/// after, replayed over real marks, the records as the writes and deletes
/// the step makes.
#[test]
fn the_clean_up_replays_mark_clean() {
    let v = vectors();
    let runs_ = v["markClean"].as_array().unwrap();
    assert!(runs_.len() >= 3);
    for run in runs_ {
        let room = run["room"].as_u64().unwrap();
        let items = run["systemChunkItems"].as_u64().unwrap() as u32;
        let finished = run["finishedDay"].as_u64().unwrap() as u32;
        let mc = run["markClean"].as_array().unwrap();
        let mut s = State::new();
        for (d, n) in run["marks"].as_object().unwrap() {
            let d: u32 = d.parse().unwrap();
            let ks: Vec<B32> = (0..n.as_u64().unwrap()).map(|i| key(&format!("{d} {i}"))).collect();
            mark_day(&mut s, d, &ks);
        }
        let c = daily::SettleCursor { finished_day: finished, ..Default::default() };
        typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
        let start = MarkClean { day: mc[0].as_u64().unwrap() as u32, i: mc[1].as_u64().unwrap() as u32 };
        typed::put(&mut s, &keys::mark_clean(), &start).unwrap();
        let blocks = run["blocks"].as_array().unwrap();
        for (n, b) in blocks.iter().enumerate() {
            let mut cw = Counting::new(&mut s);
            let r = clean(&mut cw, &v1(), room, items).unwrap();
            let after = b["markCleanAfter"].as_array().unwrap();
            let got = (u64::from(r.units), u64::from(r.records), r.work, r.cursor);
            let want = (
                b["units"].as_u64().unwrap(),
                b["records"].as_u64().unwrap(),
                b["ru"].as_u64().unwrap(),
                Some((after[0].as_u64().unwrap() as u32, after[1].as_u64().unwrap() as u32)),
            );
            assert_eq!(got, want, "room {room}, systemChunkItems {items}, block {n}");
            assert_eq!(u64::from(cw.total()), want.1, "the records written, block {n}");
        }
        // The run ends past finishedDay: every mark of a settled day gone.
        assert_eq!(clean(&mut s, &v1(), room, items).unwrap(), Cleaned::default());
        let fams = s.entries().unwrap().into_iter().filter_map(|(k, _)| keys::family_of(&k)).collect::<BTreeSet<_>>();
        assert_eq!(fams, BTreeSet::from([f::SETTLE_CURSOR, f::MARK_CLEAN]));
    }
}

// ------------------------------------------------------------ the gate

/// Must-fail (a): the flag off at a rule version 13 rule set changes
/// nothing: the start is rule version 12's, its 2R + 1 deletes a day and
/// its rewrites there, no MarkClean, and the chunks read no MarkClean.
#[test]
fn without_the_flag_rule_version_13_changes_nothing() {
    let (s, x) = four();
    let clock = Clock::new();
    let slot = clock.slot_in(W + 2);
    let mut p = params(false);
    p.rules.version = 13;
    let mut a = s.copy_full();
    let (r13, diff) = {
        let rec = Recorder::new(&a);
        let mut o = Overlay::new(&rec);
        let r13 = block(&mut o, &clock, &p, slot, W + 1, &covered, u64::MAX / 4, &x.names);
        assert!(!rec.keys().iter().any(|k| keys::family_of(k) == Some(f::MARK_CLEAN)), "no MarkClean read");
        (r13, o.into_diff())
    };
    a.apply(&diff).unwrap();
    let mut b = s.copy_full();
    let r12 = block(&mut b, &clock, &params(false), slot, W + 1, &covered, u64::MAX / 4, &x.names);
    assert_eq!(r13.started, r12.started);
    assert_eq!(r13.chunks, r12.chunks);
    assert_eq!(a.roots(), b.roots());
    assert!(!records::exists(&a, &keys::mark_clean()).unwrap());
    for d in [W, W + 1] {
        assert!(!records::exists(&a, &keys::attest_day(d)).unwrap(), "the start deleted {d}'s marks");
    }
}

/// Must-fail (b), in a block's system work: a rule set at rule version 12
/// never runs the marks' clean-up, reads no MarkClean and writes none,
/// whatever the state holds; the same block with rule version 13's flag
/// runs it after 8.10's clean-up, its work in the block's total.
#[test]
fn rule_version_12_never_runs_the_clean_up() {
    use crate::consensus::Cx8;
    use crate::params::Env;
    use crate::tdh::HeldLists;
    let (mut s, ks) = marked_days();
    typed::put(&mut s, &keys::meta(), &crate::typed::Meta { tdh_cycle_current: 0 }).unwrap();
    let held = HeldLists::new();
    let ordinal = crate::EntryOrdinal::new();
    // Day W + 3's first hour: day W + 3's votes still come, so no walk
    // starts and the settle runs no unit.
    let time_ms = u64::from(W + 3) * DAY_MS + 3_600_000;
    let run_in = |s: &mut dyn StateWrite, p: &Params| {
        let env = Env { block: Block { height: 9, time_ms }, params: p, tdh: &held, entry_ordinal: &ordinal };
        // Rule version 1's clock, its rule set replaced by the one under
        // test, which no row of this table builds.
        let rules = p.rules.clone();
        let sched = Params::v1().lone_schedule().map_rule_sets(|_| rules.clone());
        let slot = sched.slot_at_ms(time_ms).unwrap();
        crate::system::run(s, &env, &Cx8::bare(&sched, slot)).unwrap()
    };
    let at = |version: u32, bounded: bool| {
        let mut r = chain_tx::rules::Rules { version, ..v1() };
        r.settle_start_bounded = bounded;
        Params { activation_day: W, ..Params::new(r) }
    };
    let rec = Recorder::new(&s);
    let mut o = Overlay::new(&rec);
    let r12 = run_in(&mut o, &at(12, false));
    assert_eq!(r12.marks, Cleaned::default());
    assert!(!rec.keys().contains(&keys::mark_clean()), "no MarkClean read");
    let diff = o.into_diff();
    assert!(!diff.keys().any(|k| MARK_FAMILIES.contains(&keys::family_of(k).unwrap())), "no mark touched");
    let mut s13 = s.copy_full();
    let r13 = run_in(&mut s13, &at(13, true));
    assert_eq!((r13.marks.units, r13.marks.cursor), (6, Some((W + 3, 0))));
    assert!(r13.marks.work > 0);
    assert_eq!(r13.used(), r12.used() + r13.marks.work, "the clean-up's work, and nothing else, added");
    assert!(ks.iter().all(|k| !marked(&s13, W, k)) && marked(&s13, W + 3, &ks[1]));
}

/// Rule version 13's two clean-ups in one block, as row 13 opens both (P61
/// 5.1): the Ethereum head attestations' runs right after 8.10's, then the
/// marks' on what it left. With a dead pair of two roots on EthClean and
/// the marked days above, the block ends the pair (two roots and its end,
/// each record of it deleted) and cleans the same marks as the block
/// without the input; its total is that block's and the Ethereum
/// clean-up's work, nothing else. Without the input the pair stays.
#[test]
fn the_ethereum_clean_up_and_the_marks_in_one_block() {
    use crate::consensus::Cx8;
    use crate::params::Env;
    use crate::tdh::HeldLists;
    use crate::typed::{EthClean, EthInput, EthPair, EthRootAt, EthRound, EthTally};
    let (mut s, ks) = marked_days();
    typed::put(&mut s, &keys::meta(), &crate::typed::Meta { tdh_cycle_current: 0 }).unwrap();
    // A pair at or below the committed head's number, so dead (1.19).
    let pair = EthPair { number: 7, round: W };
    let head = chain_tx::eth_input::EthHead { number: 10, ..Default::default() };
    typed::put(&mut s, &keys::eth_input(), &EthInput { seq: 1, head, event_total: 0, oldest_head: 10 }).unwrap();
    let mut eth_keys = vec![keys::eth_round(pair.number, pair.round), keys::eth_clean()];
    for i in 0..2u32 {
        let root = [u8::try_from(i).unwrap() + 1; 32];
        let at = keys::eth_root_at(pair.number, pair.round, i);
        let tally = keys::eth_tally(pair.number, pair.round, &root);
        typed::put(&mut s, &at, &EthRootAt { attest_root: root }).unwrap();
        let t = EthTally { keys: 1, weight: 1, weight_class1: 1, weight_class2: 0 };
        typed::put(&mut s, &tally, &t).unwrap();
        eth_keys.extend([at, tally]);
    }
    typed::put(&mut s, &eth_keys[0], &EthRound { roots: 2, signed: vec![0x0f] }).unwrap();
    typed::put(&mut s, &keys::eth_clean(), &EthClean { pairs: vec![pair] }).unwrap();
    let held = HeldLists::new();
    let ordinal = crate::EntryOrdinal::new();
    let time_ms = u64::from(W + 3) * DAY_MS + 3_600_000;
    let run_in = |s: &mut dyn StateWrite, p: &Params| {
        let env = Env { block: Block { height: 9, time_ms }, params: p, tdh: &held, entry_ordinal: &ordinal };
        let rules = p.rules.clone();
        let sched = Params::v1().lone_schedule().map_rule_sets(|_| rules.clone());
        let slot = sched.slot_at_ms(time_ms).unwrap();
        crate::system::run(s, &env, &Cx8::bare(&sched, slot)).unwrap()
    };
    let mut marks_only = chain_tx::rules::Rules { version: 13, ..v1() };
    marks_only.settle_start_bounded = true;
    let mut both = marks_only.clone();
    let mut d = chain_tx::versions::Definition::of(&both);
    chain_tx::eth_input::open(&mut d);
    both.define(&d);
    chain_tx::eth_input::set_entry_values(&mut both, chain_tx::schedule::TEST_ETH_START);
    assert!(both.eth_input() && !marks_only.eth_input());
    let mut a = s.copy_full();
    let r_marks = run_in(&mut a, &Params { activation_day: W, ..Params::new(marks_only) });
    assert_eq!(r_marks.eth_clean, crate::eth::head::Cleaned::default());
    assert!(eth_keys.iter().all(|k| records::exists(&a, k).unwrap()), "without the input the pair stays");
    let mut b = s.copy_full();
    let r_both = run_in(&mut b, &Params { activation_day: W, ..Params::new(both) });
    assert_eq!((r_both.eth_clean.units, r_both.eth_clean.pairs.clone()), (3, vec![pair]));
    assert!(r_both.eth_clean.work > 0);
    assert!(eth_keys.iter().all(|k| !records::exists(&b, k).unwrap()), "the pair's records deleted");
    assert_eq!(r_both.marks, r_marks.marks, "the marks' clean-up as without the input");
    assert_eq!(r_both.used(), r_marks.used() + r_both.eth_clean.work, "the two works, and nothing else, added");
    assert!(ks.iter().all(|k| !marked(&b, W, k)) && marked(&b, W + 3, &ks[1]));
}

// ------------------------------------------------------------ through the step

/// `settle::step` itself, as system work runs it, over the same walk
/// (`four`'s days W and W + 1) under rule version 5's award rule with rule
/// version 13's flag and without, one unit a block. With the flag the start
/// keeps every KeyDay and mark and writes MarkClean (W, 0), and the units
/// read the marks; without it the start rewrites the unmarked KeyDays to 0
/// and deletes the marks. Pay is the same, unit for unit, and so is the
/// state but for the marks and MarkClean. This is `step`'s own reading of
/// the flag, for the start (`bounded`) and for the units (`reads`).
#[test]
fn settle_step_keeps_the_marks_under_the_flag_and_pays_the_same() {
    use crate::consensus::Cx8;
    let (mut s0, x) = four();
    typed::put(&mut s0, &keys::meta(), &crate::typed::Meta { tdh_cycle_current: W + 30 }).unwrap();
    let rules = |bounded: bool| Rules {
        version: chain_tx::rules::TDH_AGREE_RULE_VERSION,
        tdh_agree_mode: 1,
        tdh_apply_from_ms: 0,
        settle_start_bounded: bounded,
        ..v1()
    };
    let start_ms = u64::from(W + 2) * DAY_MS + 3_600_000;
    let walk = |bounded: bool| {
        let r = rules(bounded);
        let params = Params::new(r.clone());
        let sched = Params::v1().lone_schedule().map_rule_sets(|_| r.clone());
        let mut s = s0.copy_full();
        day_boundary(&mut s, Some(W + 1), W + 2).unwrap();
        let first = sched.slot_at_ms(start_ms).unwrap();
        let (mut runs_, mut after_first) = (Vec::new(), None);
        for i in 0..50u64 {
            let slot = first + i;
            let time_ms = sched.slot_start_ms(slot).unwrap();
            let cx = Cx8 { names: &x.names, ..Cx8::bare(&sched, slot) };
            let run = crate::settle::step(&mut s, Block { height: 9 + i, time_ms }, &params, &cx, 1).unwrap();
            let done = run.chunks.done.is_some();
            runs_.push(run);
            if i == 0 {
                after_first = Some(s.copy_full());
            }
            if done {
                return (s, after_first.unwrap(), runs_);
            }
        }
        panic!("the walk finishes within 50 blocks");
    };
    let (s13, first13, runs13) = walk(true);
    let (s12, first12, runs12) = walk(false);
    assert_eq!(runs13.len(), runs12.len());
    assert_eq!(runs13[0].start, runs12[0].start, "the same start");
    assert_eq!(runs13[0].start.as_ref().map(|st| (st.day, st.last_day)), Some((W, W + 1)));
    // After the first block, one unit in: every KeyDay left is as it was
    // under the flag, and the unmarked ones are rewritten to 0 without it;
    // the marks stay only under the flag, with MarkClean.
    let unmarked = [(W, 2usize), (W, 3), (W + 1, 1), (W + 1, 3)];
    let mut left = 0;
    for d in [W, W + 1] {
        for (i, k) in x.keys.iter().enumerate() {
            let kk = keys::key_day(d, k);
            if !records::exists(&first13, &kk).unwrap() {
                continue;
            }
            left += 1;
            let was = typed::get::<KeyDay, _>(&s0, &kk).unwrap();
            assert_eq!(typed::get::<KeyDay, _>(&first13, &kk).unwrap(), was, "day {d}, key {i}, with the flag");
            let want12 = if unmarked.contains(&(d, i)) { KeyDay { blocks: 0, votes: 0, ..was } } else { was };
            assert_eq!(typed::get::<KeyDay, _>(&first12, &kk).unwrap(), want12, "day {d}, key {i}, without it");
        }
    }
    assert!(left >= 4, "the first unit leaves unmarked KeyDays to read");
    assert!(marked(&first13, W, &x.keys[0]) && marked(&first13, W + 1, &x.keys[2]));
    assert!(!marked(&first12, W, &x.keys[0]) && !records::exists(&first12, &keys::attest_day(W)).unwrap());
    assert!(kept(&first13).unwrap());
    assert_eq!(typed::get::<MarkClean, _>(&first13, &keys::mark_clean()).unwrap(), MarkClean { day: W, i: 0 });
    assert!(!kept(&first12).unwrap());
    // The same units and pay, and the same state but the marks.
    for (a, b) in runs13.iter().zip(&runs12) {
        assert_eq!(without_work(&a.chunks.ran), without_work(&b.chunks.ran));
    }
    assert_eq!(without_marks(&s13), without_marks(&s12));
    let ran13: Vec<Ran> = runs13.iter().flat_map(|r| r.chunks.ran.clone()).collect();
    let paid = paid_by_key(&ran13);
    assert_eq!(total(&paid[&x.keys[3]]), 0, "D attested neither day");
    assert!(total(&paid[&x.keys[0]]) > 0);
}

/// A linked fold under the flag (7.5's fold into the account a merge links
/// the folding account to): A, MERGED into T, holds key K's bucket for day
/// W + 1; T holds K's bucket for day W, when K, unmarked there, earned for
/// T. The walk of W to W + 2 reaches A first, and A's K bucket folds into
/// T's on W + 2, T's bucket first settling its days before the fold
/// (`dest_prep`), which reads K's mark for day W beside the KeyDay it
/// deletes: absent, so K is paid nothing for W there. Pay and state are
/// rule version 12's, whose start rewrote that KeyDay to 0.
#[test]
fn a_linked_folds_receiving_bucket_reads_the_mark_and_pays_as_before() {
    let (a, t) = (account("link A"), account("link T"));
    let (k, k2) = (key("link K"), key("link K2"));
    let mut s = world(&[a, t], 9_100 * 10u128.pow(18));
    // A is listed first, by K2 on W.
    earn_day(&mut s, W, &[(a, k2, 300, 60), (t, k, 200, 40)], 100);
    earn_day(&mut s, W + 1, &[(a, k, 100, 20)], 20);
    earn_day(&mut s, W + 2, &[(a, k2, 50, 10)], 10);
    mark_day(&mut s, W, &[k2]);
    mark_day(&mut s, W + 1, &[k]);
    mark_day(&mut s, W + 2, &[k2]);
    let pr = typed::get::<Principal, _>(&s, &keys::principal(&a)).unwrap();
    typed::put(&mut s, &keys::principal(&a), &Principal { status: Principal::MERGED, merged_into: t, ..pr }).unwrap();
    let names = BTreeMap::from([(k, t), (k2, a)]);
    let clock = Clock::new();
    let slot = clock.slot_in(W + 3);
    let run = |bounded: bool| {
        let mut s = s.copy_full();
        let r = block(&mut s, &clock, &params(bounded), slot, W + 2, &covered, u64::MAX / 4, &names);
        (s, r)
    };
    let (s12, r12) = run(false);
    let (s13, r13) = run(true);
    assert_eq!(r13.started.as_ref().map(|st| (st.day, st.last_day)), Some((W, W + 2)));
    assert_eq!(r13.chunks.done, Some(W), "one block takes the walk");
    assert_eq!(without_work(&r13.chunks.ran), without_work(&r12.chunks.ran), "the same units, the same pay");
    assert_eq!(without_marks(&s13), without_marks(&s12));
    // The receiving bucket's settle before the fold: T's K bucket over day
    // W, its KeyDay read and its mark absent, paid nothing for the day.
    let dest: Vec<&Unit> = r13
        .chunks
        .ran
        .iter()
        .filter(|r| r.account == a && r.key_id == k)
        .flat_map(|r| &r.units)
        .filter(|u| matches!(u, Unit::Settled { account, key_id, .. } if *account == t && *key_id == k))
        .collect();
    assert_eq!(dest.len(), 1, "T's K bucket settles before the fold");
    let Unit::Settled { days, first, .. } = dest[0] else { unreachable!() };
    assert_eq!(*first, W);
    assert_eq!(days.iter().map(|p| (p.day, total(&p.parts))).collect::<Vec<_>>(), vec![(W, 0)]);
    assert!(r13.chunks.ran.iter().flat_map(|r| &r.units).any(|u| matches!(u, Unit::Folded { to, .. } if *to == t)));
}

// ------------------------------------------------------------ the switch

/// MarkClean across the switch (3.6; 7.5 and 8.10's "Open: the switch" at
/// the reference): with MarkClean at (W, 0) and the marks of days W to
/// W + 2 not yet cleaned, the switch on day S = W + 3 stops the settle
/// (finishedDay S - 1) and its deletion runs to its end; MarkClean and the
/// marks survive both. The clean-up then reaches finishedDay S - 1, the
/// days no walk took included, and leaves MarkClean at (S, 0).
#[test]
fn mark_clean_survives_the_switch_and_the_clean_up_reaches_s_minus_1() {
    let fake = chain_tx::ids::asset_fake6529();
    let sw_day = W + 3;
    let ks: Vec<B32> = (0..2).map(|i| key(&format!("switch {i}"))).collect();
    let mut s = State::new();
    let asset = Asset {
        kind: chain_econ::switch::ASSET_KIND_NATIVE,
        decimals: chain_econ::switch::ASSET_DECIMALS,
        cap: chain_econ::SUPPLY_CAP,
        symbol: "$fake6529".to_string(),
        ..Asset::default()
    };
    typed::put(&mut s, &keys::asset(&fake), &asset).unwrap();
    let c = daily::SettleCursor { finished_day: W - 1, ..Default::default() };
    typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
    for d in W..sw_day {
        mark_day(&mut s, d, &ks);
    }
    typed::put(&mut s, &keys::mark_clean(), &MarkClean { day: W, i: 0 }).unwrap();
    let mut prev = Params::with_later_ops().rules;
    prev.settle_start_bounded = true;
    let next = Rules {
        version: 2,
        min_tx_rule_version: 2,
        issuance_start_day: sw_day,
        currency_asset: chain_tx::ids::asset_6529(),
        ..prev.clone()
    };
    crate::switch::step(&mut s, &prev, &next, sw_day, 1).unwrap();
    assert_eq!(crate::awards::cursor(&s).unwrap().finished_day, sw_day - 1);
    let p = Params::new(next.clone());
    let prices = p.switch_work(false).unwrap();
    let mut blocks = 0;
    while crate::switch::under_way(&s).unwrap() {
        blocks += 1;
        assert!(blocks < 20, "the deletion ends");
        crate::switch::deletion(&mut s, p.system_work_ru(), u64::from(p.system_chunk_items), &prices, false).unwrap();
    }
    assert_eq!(typed::get::<MarkClean, _>(&s, &keys::mark_clean()).unwrap(), MarkClean { day: W, i: 0 });
    for d in W..sw_day {
        assert!(ks.iter().all(|k| marked(&s, d, k)), "day {d}'s marks stay through the switch");
    }
    let r = clean(&mut s, &next, u64::MAX / 4, 1_024).unwrap();
    assert_eq!((r.days.clone(), r.marks, r.cursor), ((W..sw_day).collect::<Vec<_>>(), 6, Some((sw_day, 0))));
    for d in W..sw_day {
        assert!(!records::exists(&s, &keys::attest_day(d)).unwrap() && ks.iter().all(|k| !marked(&s, d, k)));
    }
    assert_eq!(typed::get::<MarkClean, _>(&s, &keys::mark_clean()).unwrap(), MarkClean { day: sw_day, i: 0 });
    assert_eq!(clean(&mut s, &next, u64::MAX / 4, 1_024).unwrap(), Cleaned::default(), "nothing past S - 1");
}
