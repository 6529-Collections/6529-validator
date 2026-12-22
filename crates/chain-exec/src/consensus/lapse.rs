//! 8.1's lapse pass and lapse sweep (CHAIN-SPEC 8.1 in
//! draft A), in one place: the fix's marks (`mark`) and the system step
//! that removes the marked entries whose lease is still ended (`sweep`).
//!
//! ```text
//! LapseSweep = (uint64 leaseAtMs, uint32 next)
//! LapseBits[uint32 chunk] = (bytes bits)
//! ```
//!
//! A fix that passes over lapsed entries marks each one's list index in
//! LapseBits, `CHUNK` indices a record, bit b of byte b / 8 low first,
//! trailing zero bytes left out, and writes LapseSweep with its lease time
//! and the list's length; one that passes over none deletes them. A fix
//! that finds a pass under way reads every chunk to rewrite the marks. The
//! sweep, the first step of a block's system work (5.1), at most `cap`
//! steps a block (AUTH's `maxItems` + 1), takes the highest mark below
//! `next`, clears it, sets `next` to it, and removes the entry when its
//! lease has ended at `leaseAtMs` and is still ended. A lease is judged by
//! the `leaseMs` in force at
//! `leaseAtMs`'s slot, for the fix and the sweep alike (`lease_ms_at`).
//! When no mark is left below `next` the pass ends, and LapseSweep and its
//! chunks go. So a mark exists only while a pass is under way, and only
//! below `next` (8.1's invariant, `invariant::check`).
//!
//! Its moving parts are here alone: the chunk size (`CHUNK`), the marks'
//! order and the walk's direction (`mark`, `highest_below`), the steps a
//! block (`cap`), the removal's price
//! (`crate::prices::Prices::sweep_removal`) and the "ended" test's
//! duration (`lease_ms_at`).

use std::collections::{BTreeMap, BTreeSet};

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;
use chain_tx::rules::Rules;
use chain_tx::schedule::Schedule;

use super::{roster, Cx8};
use crate::error::ExecError;
use crate::prices::Prices;
use crate::typed::{self, CandidateAt, LapseBits, LapseSweep};

/// The list indices one LapseBits record marks.
pub const CHUNK: u32 = 32_000;

/// The most LapseBits records under `rules`: `maxCandidates`' indices,
/// `CHUNK` a record, 10 at launch.
pub fn chunks(rules: &Rules) -> u32 {
    u32::try_from(rules.max_candidates().div_ceil(u64::from(CHUNK))).unwrap_or(u32::MAX)
}

/// The lapse sweep's steps a block under `rules` (8.1 in
/// draft B): AUTH's `maxItems` + 1, 9 at launch, so a block whose steps
/// each reach a lapsed mark removes one more than AUTH can join. The
/// reference's `sweep_cap`.
///
/// Assumption: the cap is read from the block's rule values, the ones
/// the sweep runs under, as the reference reads `ctx.rules()`; 8.1 names
/// AUTH's `maxItems` and no slot.
pub fn cap(rules: &Rules) -> u32 {
    u32::from(rules.section_cap(chain_tx::rules::SECTION_AUTH).max_items) + 1
}

/// The `leaseMs` that judges a lease at the lease time `lease_at_ms`
/// (8.1 step 1): the rule values' in force at that time's slot, the parent
/// block's, so the fix and the sweep, which knows only the lease time,
/// judge alike across an activation.
pub fn lease_ms_at(sched: &Schedule, lease_at_ms: u64) -> Result<u64, ExecError> {
    let gap = || ExecError::Invariant("a lease time past the rule schedule");
    let slot = sched.slot_at_ms(lease_at_ms).ok_or_else(gap)?;
    Ok(sched.rules_at(slot).ok_or_else(gap)?.lease_ms)
}

/// Whether a lease has ended at the lease time `lease_at_ms` under
/// `lease_ms` (8.1 step 1): `max(authorizedMs, lastVoteMs) + leaseMs` at or
/// before it.
pub fn ended(authorized_ms: u64, last_vote_ms: u64, lease_at_ms: u64, lease_ms: u64) -> bool {
    chain_tx::consensus::lease_ended(authorized_ms, last_vote_ms, lease_at_ms, lease_ms)
}

/// Bit `b` of a chunk's bits: byte b / 8, low first.
fn bit(bits: &[u8], b: u32) -> bool {
    bits.get((b / 8) as usize).is_some_and(|x| (x >> (b % 8)) & 1 == 1)
}

/// A chunk's bits with each of `marks` set, its trailing zero bytes left
/// out by construction.
fn bits_of(marks: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    for b in marks {
        let byte = (b / 8) as usize;
        if byte >= out.len() {
            out.resize(byte + 1, 0);
        }
        out[byte] |= 1 << (b % 8);
    }
    out
}

/// The fix's last writes for the sweep (8.1 step 1, the reference's
/// `sweep_mark`): with `lapsed` the list indices it passed over at its
/// lease time `lease_at_ms`, each one's mark, and LapseSweep from the
/// list's end; with none, LapseSweep and its chunks go. A pass under way
/// may hold marks in any of `chunks(rules)`, so the fix reads each to
/// rewrite it. Returns the chunks it read.
pub fn mark(s: &mut dyn StateWrite, lapsed: &[u32], lease_at_ms: u64, rules: &Rules) -> Result<u64, ExecError> {
    let sk = keys::lapse_sweep();
    let under_way = records::exists(&*s, &sk)?;
    let mut marks: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for i in lapsed {
        marks.entry(i / CHUNK).or_default().push(i % CHUNK);
    }
    let old: BTreeSet<u32> = if under_way { (0..chunks(rules)).collect() } else { BTreeSet::new() };
    let all: BTreeSet<u32> = old.iter().copied().chain(marks.keys().copied()).collect();
    for c in all {
        let k = keys::lapse_bits(c);
        let held = old.contains(&c) && records::exists(&*s, &k)?;
        match marks.get(&c) {
            Some(m) => typed::put(s, &k, &LapseBits { bits: bits_of(m) })?,
            None if held => records::remove(s, &k)?,
            None => {}
        }
    }
    if !lapsed.is_empty() {
        let next = roster::scan(&*s)?.candidates;
        typed::put(s, &sk, &LapseSweep { lease_at_ms, next })?;
    } else if under_way {
        records::remove(s, &sk)?;
    }
    Ok(old.len() as u64)
}

/// The records a block's renewals read (8.1's renewal rule, 8.3), block
/// state work of VOTES and AUTH together: LapseSweep once and each
/// LapseBits chunk at most once, whichever renewal reads it first, at most
/// 11 records, 40,700 RU at launch; and the chunks they write. The
/// reference's `RenewalMeter`, which sits on the
/// block's context there. Here the block makes one (`for_block`) and passes
/// it to VOTES and then AUTH (`votes::apply`, `auth::apply`), since Cx8 is
/// shared and read-only, and reads its `work` afterwards. Its chunk writes
/// sit outside RU under 3.2's commit rule, and an AUTH item's own work
/// counts none of these records (`is_renewal_record`).
///
/// CHAIN-SPEC 8.1, "A renewal clears its own mark":
/// "These reads are the block's state work, VOTES' and AUTH's together,
/// not an item's: an AUTH item's own row (above) does not change, whichever
/// renewal reads a record first" (vector `renewalBlock`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Renewals {
    /// The records read, each once, with the renewal that read it first.
    read: Vec<(RenewalRecord, Renewer)>,
    /// The chunks a renewal wrote.
    written: BTreeSet<u32>,
    /// 8.1's bound on the records: LapseSweep and every chunk.
    bound: u64,
}

/// A record a block's renewals read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenewalRecord {
    LapseSweep,
    LapseBits(u32),
}

/// What renewed: a vote's raise of `lastVoteMs`, or an AUTH item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Renewer {
    Vote,
    Auth,
}

impl Default for Renewals {
    /// A meter with no bound, for an authorization or a vote run outside a
    /// block (tests, the anchor).
    fn default() -> Renewals {
        Renewals { read: Vec::new(), written: BTreeSet::new(), bound: u64::MAX }
    }
}

impl Renewals {
    /// A block's meter under its rule values: at most LapseSweep and
    /// `chunks(rules)` records, 11 at launch.
    pub fn for_block(rules: &Rules) -> Renewals {
        Renewals { bound: 1 + u64::from(chunks(rules)), ..Renewals::default() }
    }

    fn note(&mut self, record: RenewalRecord, by: Renewer) -> Result<(), ExecError> {
        if self.read.iter().all(|(r, _)| *r != record) {
            self.read.push((record, by));
            if self.read.len() as u64 > self.bound {
                return Err(ExecError::Invariant("a block's renewals read past 8.1's bound"));
            }
        }
        Ok(())
    }

    /// The records read, in the order first read, each with its first
    /// reader.
    pub fn read(&self) -> &[(RenewalRecord, Renewer)] {
        &self.read
    }

    /// The records the block's renewals read: LapseSweep, once any renewal
    /// ran, and each chunk once.
    pub fn reads(&self) -> u64 {
        self.read.len() as u64
    }

    /// The chunks they wrote, each once, outside RU (3.2's commit rule).
    pub fn chunks_written(&self) -> u64 {
        self.written.len() as u64
    }

    /// Their work at the block's rule set's read price (5.4): 8.3's block
    /// state work for VOTES' and AUTH's renewals, charged to the block.
    ///
    /// Assumption: chain-exec computes it here and charges it nowhere. The
    /// block frame that runs VOTES and AUTH adds it to the block's work
    /// (the node lane's); in this crate only the test frame does (v1_log).
    pub fn work(&self, prices: &Prices) -> u64 {
        self.reads() * prices.read()
    }
}

/// Whether `key` is a record the renewals read and write, LapseSweep or a
/// LapseBits chunk: block state work, which an AUTH item's own count
/// leaves out (`Renewals`).
pub fn is_renewal_record(key: &[u8]) -> bool {
    use chain_state::keys::family::{LAPSE_BITS, LAPSE_SWEEP};
    key.len() >= 2 && matches!(u16::from_be_bytes([key[0], key[1]]), LAPSE_SWEEP | LAPSE_BITS)
}

/// 8.1's renewal rule: while a pass runs, an entry
/// renewed by a vote that raises its `lastVoteMs`, or by an AUTH item that
/// renews it while it stays listed, clears its own LapseBits mark when its
/// list index is below `LapseSweep.next`. LapseSweep's fields do not
/// change. So every mark the sweep reaches is an entry lapsed at the fix and
/// not renewed since. The reference's `clear_own_mark`. The caller holds
/// `account` listed; an account off the list, or one with no pass under
/// way, writes nothing. A chunk left with no mark goes, trailing zero bytes
/// left out as the fix writes them.
///
/// What it reads it records in the block's `renewals`, block state work
/// (`Renewals`), never an item's, with `by` its renewer: LapseSweep, read
/// by every renewal, present or not, and the chunk of an index below
/// `next`, present or not; and the chunk it writes. The entry's
/// ValidatorAuth the caller has read already.
pub fn clear_own(s: &mut dyn StateWrite, account: &B32, by: Renewer, renewals: &mut Renewals) -> Result<(), ExecError> {
    let sk = keys::lapse_sweep();
    renewals.note(RenewalRecord::LapseSweep, by)?;
    if !records::exists(&*s, &sk)? {
        return Ok(());
    }
    let sw = typed::get::<LapseSweep, _>(&*s, &sk)?;
    let at = typed::get_present::<crate::typed::ValidatorAuth, _>(
        &*s,
        &keys::validator_auth(account),
        "a renewed account with no ValidatorAuth",
    )?
    .candidate_at;
    let Some(i) = at.checked_sub(1).filter(|i| *i < sw.next) else {
        return Ok(());
    };
    let (c, b) = (i / CHUNK, i % CHUNK);
    let k = keys::lapse_bits(c);
    renewals.note(RenewalRecord::LapseBits(c), by)?;
    if !records::exists(&*s, &k)? {
        return Ok(());
    }
    let mut bits = typed::get::<LapseBits, _>(&*s, &k)?.bits;
    if !bit(&bits, b) {
        return Ok(());
    }
    bits[(b / 8) as usize] &= !(1u8 << (b % 8));
    while bits.last() == Some(&0) {
        bits.pop();
    }
    if bits.is_empty() {
        records::remove(s, &k)?;
    } else {
        typed::put(s, &k, &LapseBits { bits })?;
    }
    renewals.written.insert(c);
    Ok(())
}

/// What a block's lapse sweep did: its work, inside the system budget, and
/// the accounts it removed, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Swept {
    pub work: u64,
    pub removed: Vec<B32>,
}

/// The chunks a block's sweep has read, each once, at `sweep_chunk`.
struct Chunks {
    held: BTreeMap<u32, Vec<u8>>,
    dirty: BTreeSet<u32>,
}

impl Chunks {
    fn get(
        &mut self,
        view: &dyn StateView,
        c: u32,
        prices: &Prices,
        used: &mut u64,
    ) -> Result<&mut Vec<u8>, ExecError> {
        if let std::collections::btree_map::Entry::Vacant(e) = self.held.entry(c) {
            let k = keys::lapse_bits(c);
            let bits = if records::exists(view, &k)? { typed::get::<LapseBits, _>(view, &k)?.bits } else { Vec::new() };
            e.insert(bits);
            *used += prices.sweep_chunk();
        }
        Ok(self.held.get_mut(&c).expect("held"))
    }

    /// The highest marked index below `next`, a chunk at a time down.
    fn highest_below(
        &mut self,
        view: &dyn StateView,
        next: u32,
        prices: &Prices,
        used: &mut u64,
    ) -> Result<Option<u32>, ExecError> {
        let mut i = i64::from(next) - 1;
        while i >= 0 {
            let (c, b) = ((i / i64::from(CHUNK)) as u32, (i % i64::from(CHUNK)) as u32);
            let bits = self.get(view, c, prices, used)?;
            let top = (bits.len() as u64 * 8).saturating_sub(1).min(u64::from(b)) as u32;
            if !bits.is_empty() {
                if let Some(j) = (0..=top).rev().find(|j| bit(bits, *j)) {
                    return Ok(Some(c * CHUNK + j));
                }
            }
            i = i64::from(c) * i64::from(CHUNK) - 1;
        }
        Ok(None)
    }
}

/// 8.1's lapse sweep at the block of `cx.slot`, within `budget`, what the
/// steps before it left of the system budget (5.1). From `LapseSweep.next`
/// down, each step reads only the highest marked index, clears its mark
/// and sets `next` to it; it removes the entry (`roster::candidate_remove`)
/// when its lease has ended at `leaseAtMs` and is still ended. The list's
/// last entry moves into the hole, which is at `next` now: reached
/// already or joined since, it needs no mark. A mark at or past the list's
/// end, its index left by another step's removal, is cleared. The first
/// step of a block always runs; after it, a step runs while the block has
/// run fewer than `cap` steps and the budget left has room for one that
/// reads a chunk and removes. A step is one mark reached; the
/// step that finds no mark left ends the pass and counts against neither.
/// When no mark is left below `next` the pass ends, and LapseSweep and
/// its chunks go. Its work is at the block's rule set's prices
/// (`Prices::of`); its writes are outside RU (5.4), and 3.2's commit rule
/// bounds them.
pub fn sweep(s: &mut dyn StateWrite, cx: &Cx8<'_>, budget: u64) -> Result<Swept, ExecError> {
    let gap = || ExecError::Invariant("a slot past the rule schedule");
    let rules = cx.sched.rules_at(cx.slot).ok_or_else(gap)?;
    let prices = Prices::of(rules);
    let sk = keys::lapse_sweep();
    let step = prices.sweep_chunk() + prices.sweep_entry() + prices.sweep_removal();
    let cap = cap(rules);
    let mut out = Swept::default();
    let mut ch = Chunks { held: BTreeMap::new(), dirty: BTreeSet::new() };
    let (mut ran, mut steps) = (false, 0u32);
    loop {
        if !records::exists(&*s, &sk)? {
            break;
        }
        if ran && (budget.saturating_sub(out.work) < step || steps >= cap) {
            break;
        }
        let sw = typed::get::<LapseSweep, _>(&*s, &sk)?;
        let found = ch.highest_below(&*s, sw.next, &prices, &mut out.work)?;
        ran = true;
        let Some(i) = found else {
            // Every mark reached: the pass ends, its records with it.
            for c in 0..chunks(rules) {
                if ch.held.contains_key(&c) || records::exists(&*s, &keys::lapse_bits(c))? {
                    ch.held.insert(c, Vec::new());
                    ch.dirty.insert(c);
                }
            }
            records::remove(s, &sk)?;
            break;
        };
        let (c, b) = (i / CHUNK, i % CHUNK);
        let bits = ch.held.get_mut(&c).expect("read by the search");
        bits[(b / 8) as usize] &= !(1u8 << (b % 8));
        ch.dirty.insert(c);
        typed::put(s, &sk, &LapseSweep { next: i, ..sw })?;
        out.work += prices.sweep_entry();
        steps += 1;
        if i < roster::scan(&*s)?.candidates {
            let e = typed::get_present::<CandidateAt, _>(&*s, &keys::candidate_at(i), "a candidate list with a gap")?;
            if ended(e.authorized_ms, e.last_vote_ms, sw.lease_at_ms, lease_ms_at(cx.sched, sw.lease_at_ms)?) {
                out.work += prices.sweep_removal();
                roster::candidate_remove(s, &e.account)?;
                out.removed.push(e.account);
            }
        }
    }
    for c in ch.dirty {
        let mut bits = ch.held.remove(&c).unwrap_or_default();
        while bits.last() == Some(&0) {
            bits.pop();
        }
        let k = keys::lapse_bits(c);
        if !bits.is_empty() {
            typed::put(s, &k, &LapseBits { bits })?;
        } else if records::exists(&*s, &k)? {
            records::remove(s, &k)?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bits_are_low_first_with_no_trailing_zeros() {
        assert_eq!(bits_of(&[0]), vec![1]);
        assert_eq!(bits_of(&[9, 1]), vec![2, 2]);
        assert_eq!(bits_of(&[23]), vec![0, 0, 0x80]);
        assert!(bit(&[0, 0, 0x80], 23) && !bit(&[0, 0, 0x80], 22) && !bit(&[0x80], 23));
    }

    #[test]
    fn ten_chunks_at_launch() {
        let r = Rules::v1([0; 32]);
        assert_eq!((r.max_candidates(), chunks(&r)), (308_484, 10));
    }

    use crate::consensus::fixture::{N0, NID, T0};
    use crate::typed::ValidatorAuth;
    use chain_state::State;
    use chain_tx::schedule::Entry;

    /// The fixture's clock (`fixture::sched`) with AUTH's `maxItems` at
    /// `items`.
    fn sched_items(items: u16) -> Schedule {
        let mut r = Rules::with_later_ops(NID);
        r.slot_ms = 21_600_000;
        r.slots_per_epoch = 2;
        r.section_caps[usize::from(chain_tx::rules::SECTION_AUTH) - 1].max_items = items;
        Schedule::new_l(vec![Entry::new(1, r.params(), 0, T0)], NID)
    }

    /// `n` listed accounts, none of which has voted or authorized since
    /// time 0, so every lease has ended at T0; each entry kept by the hooks.
    fn listed(n: u32) -> State {
        let mut s = State::new();
        for i in 0..n {
            let mut a = [0u8; 32];
            a[12..].copy_from_slice(&[0x40 + i as u8; 20]);
            let va = ValidatorAuth { keys: 1, candidate_at: i + 1, weight: 1, ..ValidatorAuth::default() };
            typed::put(&mut s, &keys::validator_auth(&a), &va).unwrap();
            typed::put(&mut s, &keys::candidate_at(i), &CandidateAt { account: a, ..CandidateAt::default() }).unwrap();
            super::super::entries::refresh(&mut s, &[a]).unwrap();
        }
        let sc = crate::typed::RosterScan { candidates: n, oldest_roster: N0, ..Default::default() };
        typed::put(&mut s, &keys::roster_scan(), &sc).unwrap();
        s
    }

    #[test]
    fn the_cap_is_auth_max_items_and_one() {
        // draft B's 8.1: at most AUTH's maxItems + 1 steps a block, 9 at
        // launch, 3 on lapseSweep's clock of maxItems 2.
        assert_eq!(cap(&Rules::v1([0; 32])), 9);
        assert_eq!(cap(sched_items(2).rules_at(1).unwrap()), 3);
        assert_eq!(cap(sched_items(0).rules_at(1).unwrap()), 1);
    }

    #[test]
    fn a_block_sweeps_at_most_its_cap_whatever_the_budget() {
        // Seven lapsed entries, all marked: with every budget, a block
        // removes the cap's three, the next three more, and the third the
        // last one and ends the pass, its step that finds no mark left
        // counting against no cap.
        let sc = sched_items(2);
        let rules = sc.rules_at(1).unwrap().clone();
        let mut s = listed(7);
        mark(&mut s, &(0..7).collect::<Vec<_>>(), T0, &rules).unwrap();
        let cx = Cx8::bare(&sc, 1);
        let mut removed = vec![];
        for block in 0..3 {
            let swept = sweep(&mut s, &cx, u64::MAX).unwrap();
            removed.push(swept.removed.len());
            if block < 2 {
                assert!(records::exists(&s, &keys::lapse_sweep()).unwrap(), "block {block}: a pass under way");
            }
        }
        assert_eq!(removed, vec![3, 3, 1]);
        assert!(!records::exists(&s, &keys::lapse_sweep()).unwrap(), "the pass ends");
        assert_eq!(roster::scan(&s).unwrap().candidates, 0);
        // A cap of one, AUTH's maxItems 0: one removal a block.
        let sc = sched_items(0);
        let mut s = listed(2);
        mark(&mut s, &[0, 1], T0, sc.rules_at(1).unwrap()).unwrap();
        let swept = sweep(&mut s, &Cx8::bare(&sc, 1), u64::MAX).unwrap();
        assert_eq!(swept.removed.len(), 1);
    }

    fn account_at(s: &State, i: u32) -> B32 {
        typed::get::<CandidateAt, _>(s, &keys::candidate_at(i)).unwrap().account
    }

    #[test]
    fn a_vote_that_renews_an_entry_clears_its_own_mark() {
        // draft B's renewal rule, lapseSweep's renewalClears in small: six
        // marked entries, and the three the sweep would reach first vote
        // after the fix. Each clears its own mark, LapseSweep unchanged, so
        // the sweep at its cap of three reaches the other three, all
        // lapsed, and removes them. With the marks left, it would reach the
        // three renewed and remove none.
        let sc = sched_items(2);
        let rules = sc.rules_at(1).unwrap().clone();
        let mut s = listed(6);
        mark(&mut s, &(0..6).collect::<Vec<_>>(), T0, &rules).unwrap();
        let sw = typed::get::<LapseSweep, _>(&s, &keys::lapse_sweep()).unwrap();
        let renewed: Vec<B32> = (3..6).map(|i| account_at(&s, i)).collect();
        for a in &renewed {
            super::super::votes::raise_last_vote(&mut s, a, T0 + 1, false, &mut Default::default()).unwrap();
        }
        assert_eq!(typed::get::<LapseBits, _>(&s, &keys::lapse_bits(0)).unwrap().bits, vec![0b111]);
        assert_eq!(typed::get::<LapseSweep, _>(&s, &keys::lapse_sweep()).unwrap(), sw, "LapseSweep unchanged");
        let swept = sweep(&mut s, &Cx8::bare(&sc, 1), u64::MAX).unwrap();
        assert_eq!(swept.removed.len(), 3, "the three lapsed, none renewed");
        assert!(swept.removed.iter().all(|a| !renewed.contains(a)));
        // A vote that raises no lastVoteMs renews nothing and clears nothing;
        // a renewed entry whose mark is gone, or an account off the list,
        // writes nothing.
        let mut s = listed(3);
        mark(&mut s, &[0, 1, 2], T0, &rules).unwrap();
        let a = account_at(&s, 2);
        let before = s.roots();
        super::super::votes::raise_last_vote(&mut s, &a, 0, false, &mut Default::default()).unwrap();
        assert_eq!(s.roots(), before, "no raise, no clear");
        super::super::votes::raise_last_vote(&mut s, &a, T0 + 1, false, &mut Default::default()).unwrap();
        assert_eq!(typed::get::<LapseBits, _>(&s, &keys::lapse_bits(0)).unwrap().bits, vec![0b11]);
        // The last mark cleared takes its chunk with it.
        for i in [0, 1] {
            let a = account_at(&s, i);
            super::super::votes::raise_last_vote(&mut s, &a, T0 + 1, false, &mut Default::default()).unwrap();
        }
        assert!(!records::exists(&s, &keys::lapse_bits(0)).unwrap(), "no mark left, no chunk");
        assert!(records::exists(&s, &keys::lapse_sweep()).unwrap(), "the pass is the sweep's to end");
    }

    #[test]
    fn a_renewal_at_or_past_next_clears_nothing() {
        // The rule clears a mark only below LapseSweep.next. A planted mark
        // at `next` (no state the rules reach holds one, 8.1's invariant)
        // stays when its entry renews.
        let sc = sched_items(2);
        let rules = sc.rules_at(1).unwrap().clone();
        let mut s = listed(3);
        mark(&mut s, &[0, 1, 2], T0, &rules).unwrap();
        let sw = typed::get::<LapseSweep, _>(&s, &keys::lapse_sweep()).unwrap();
        typed::put(&mut s, &keys::lapse_sweep(), &LapseSweep { next: 2, ..sw }).unwrap();
        let bits = typed::get::<LapseBits, _>(&s, &keys::lapse_bits(0)).unwrap().bits;
        let a = account_at(&s, 2);
        super::super::votes::raise_last_vote(&mut s, &a, T0 + 1, false, &mut Default::default()).unwrap();
        assert_eq!(typed::get::<LapseBits, _>(&s, &keys::lapse_bits(0)).unwrap().bits, bits);
    }

    #[test]
    fn a_blocks_renewals_read_each_record_once_whoever_reads_first() {
        // The spec lane's ruling (draft C's RenewalMeter): two votes and an
        // AUTH item renew in one block, all in chunk 0. LapseSweep and the
        // chunk are read once, by the first vote; the chunk is written once
        // though three marks clear; the work is two reads.
        let sc = sched_items(2);
        let rules = sc.rules_at(1).unwrap().clone();
        let mut s = listed(4);
        mark(&mut s, &[0, 1, 2, 3], T0, &rules).unwrap();
        let mut m = Renewals::for_block(&rules);
        for i in [3, 2] {
            let a = account_at(&s, i);
            super::super::votes::raise_last_vote(&mut s, &a, T0 + 1, false, &mut m).unwrap();
        }
        let a = account_at(&s, 1);
        clear_own(&mut s, &a, Renewer::Auth, &mut m).unwrap();
        assert_eq!(
            m.read(),
            &[(RenewalRecord::LapseSweep, Renewer::Vote), (RenewalRecord::LapseBits(0), Renewer::Vote)]
        );
        assert_eq!((m.reads(), m.chunks_written()), (2, 1));
        let l = Prices::table(chain_tx::rules::RuleSetKind::L);
        assert_eq!(m.work(&l), 2 * l.read());
        assert_eq!(typed::get::<LapseBits, _>(&s, &keys::lapse_bits(0)).unwrap().bits, vec![1]);
        // With no pass under way a renewal reads LapseSweep alone, and
        // writes nothing.
        let mut s = listed(2);
        let mut m = Renewals::for_block(&rules);
        let a = account_at(&s, 1);
        super::super::votes::raise_last_vote(&mut s, &a, T0 + 1, false, &mut m).unwrap();
        assert_eq!((m.read(), m.chunks_written()), (&[(RenewalRecord::LapseSweep, Renewer::Vote)][..], 0));
    }

    #[test]
    fn a_blocks_renewals_reading_past_the_bound_stop_the_block() {
        // 8.1's bound, LapseSweep and every chunk: with maxRosterKeys 1 the
        // list's bound fits one chunk, so a block's renewals read at most
        // two records. A third, a chunk past the bound, comes only from a
        // broken list, and stops the block.
        let mut r = sched_items(2).rules_at(1).unwrap().clone();
        r.max_roster_keys = 1;
        assert_eq!(chunks(&r), 1);
        let mut s = listed(1);
        mark(&mut s, &[0], T0, &r).unwrap();
        let sw = typed::get::<LapseSweep, _>(&s, &keys::lapse_sweep()).unwrap();
        typed::put(&mut s, &keys::lapse_sweep(), &LapseSweep { next: 40_000, ..sw }).unwrap();
        let far = [0x77u8; 32];
        let va = crate::typed::ValidatorAuth { keys: 1, candidate_at: CHUNK + 1, ..Default::default() };
        typed::put(&mut s, &keys::validator_auth(&far), &va).unwrap();
        let mut m = Renewals::for_block(&r);
        let a = account_at(&s, 0);
        clear_own(&mut s, &a, Renewer::Auth, &mut m).unwrap();
        assert_eq!(
            clear_own(&mut s, &far, Renewer::Auth, &mut m),
            Err(ExecError::Invariant("a block's renewals read past 8.1's bound"))
        );
    }
}
