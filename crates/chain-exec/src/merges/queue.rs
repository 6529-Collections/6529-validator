//! The chain's queue of merges (P61, "Merges the chain finishes"; IG.4.9,
//! G8): the merges the rating scan meets, in the order it meets them, and
//! the MERGE_WORK system step that runs their units.
//!
//! - **The scan's hook** (`hook_price`, `meet`). At each rater x a step of
//!   5.6's scan takes, in any matter, the scan reads `MergeWork[x]`, or for
//!   a MERGING x `MergeWork[Principal[x].mergedInto]`. When it finds one it
//!   passes over x, and when that merge's `duePlace` is 0 it gives it a
//!   place: `MergeDueAt[tail]` = the merge's key, `duePlace` = `tail` + 1,
//!   `tail` + 1. The MergeWork read adds 2,400 RU to a rater checked, or
//!   3,700 when it finds one; a place adds the MergeDueQueue read, 3,700, or
//!   2,400 while the record is absent. The writes are inside those prices.
//! - **The MERGE_WORK step** (`step`), after the binding step and before
//!   the rating scan, under a rule set that runs the merges. It first reads
//!   MergeDueQueue, 3,700 RU, or 2,400 while absent, in every block; that
//!   read counts as its use. While `head` is below `tail` it takes
//!   `MergeDueAt[head]`, whose read and the MergeWork's are inside the next
//!   unit's price:
//!   1. when `MergeWork[into]` is absent, or its `duePlace` is not `head` +
//!      1, a clearing unit of 5,000 RU deletes the place and raises `head`;
//!   2. otherwise it runs that merge's next unit, with the free moves that
//!      lead to it, at its price, paid from the merge's reserve: one
//!      `unitFee` to FEE_POOL while `unitsPaid` is above 0, `unitsPaid` one
//!      lower; a P65 unit `p65_weight` of each, never below 0. The unit that
//!      ends the merge pays its own `unitFee` first, then one for the
//!      clearing of its place, then the rest goes back to `reservePayer` and
//!      the reserve ends.
//!
//!   Each merge unit the step runs counts `STEP_PER_UNIT` more against the
//!   step's limits: the place's and MergeWork's reads, the reserve's
//!   payment and MergeWork written back, the step's own work beside the
//!   unit's price (the F2/F3 lead's adoption of cost_bench's figure, 30
//!   Nov). A clearing unit's 5,000 holds its own reads.
//!
//!   Its first unit in a block always runs. After it a unit starts only
//!   while `STEP_ROOM`, 30,000 RU, of the budget remain (the dearest unit's
//!   25,000 and the step's 5,000) and the step has used less than half the
//!   block's system budget; its last can pass that half. A P65 unit, unless
//!   it is the block's first, starts only while its price and
//!   `STEP_PER_UNIT` remain, 324,000 at P65's row, and the step's use with
//!   them stays within the half. The step pays for no state bytes, and
//!   `systemChunkItems` does not apply.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;
use chain_tx::merges as mg;
use chain_tx::rules::Rules;

use super::{next_is_p65, record, reserve, unit_of};
use crate::bindings::merge::work::CLEARING;
use crate::bindings::Note;
use crate::error::ExecError;
use crate::typed::{self, MergeDueAt, MergeDueQueue, MergeWorkKeyed, Principal};

/// Whether `rules` run the chain's queue: the merges under native
/// membership, rule version 10's. Rule set L keeps 5.7's singleton and its
/// step (`bindings::merge::step`).
pub fn runs(rules: &Rules) -> bool {
    mg::runs(rules) && rules.native_membership()
}

/// The merge that names rater `x` for the scan: `MergeWork[x]`, or for a
/// MERGING x `MergeWork[Principal[x].mergedInto]`.
pub fn naming<V: StateView + ?Sized>(view: &V, x: &B32) -> Result<Option<MergeWorkKeyed>, ExecError> {
    let pr = typed::get::<Principal, _>(view, &keys::principal(x))?;
    let key = if pr.status == Principal::MERGING { pr.merged_into } else { *x };
    record(view, &key)
}

/// What the hook adds to the price of checking rater `x`, read before the
/// unit runs, at the read prices `read` and `absent`; and whether a merge
/// names x, so the scan passes over it with no cap read.
pub fn hook_price<V: StateView + ?Sized>(view: &V, x: &B32, read: u64, absent: u64) -> Result<(u64, bool), ExecError> {
    let Some(mw) = naming(view, x)? else { return Ok((absent, false)) };
    let place = match mw.due_place {
        0 if records::exists(view, &keys::merge_due_queue())? => read,
        0 => absent,
        _ => 0,
    };
    Ok((read + place, true))
}

/// The hook's effect at rater `x`: whether a merge names x, and when it
/// has no place yet, its place at the queue's tail.
pub fn meet(s: &mut dyn StateWrite, x: &B32) -> Result<bool, ExecError> {
    let Some(mw) = naming(&*s, x)? else { return Ok(false) };
    if mw.due_place == 0 {
        let qk = keys::merge_due_queue();
        let mut q = typed::get::<MergeDueQueue, _>(&*s, &qk)?;
        typed::put(s, &keys::merge_due_at(q.tail), &MergeDueAt { into: mw.into })?;
        let due = q.tail.checked_add(1).ok_or(ExecError::Invariant("a merge queue past 2^64 places"))?;
        typed::put(s, &keys::merge_work_of(&mw.into), &MergeWorkKeyed { due_place: due, ..mw })?;
        q.tail = due;
        typed::put(s, &qk, &q)?;
    }
    Ok(true)
}

/// The prices the hook reads at, under a rule set that runs the merges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hook {
    pub read: u64,
    pub absent: u64,
}

impl Hook {
    /// Under `rules`, when they run the chain's queue (`runs`).
    pub fn of(rules: &Rules) -> Option<Hook> {
        let p = rules.prices();
        runs(rules).then_some(Hook { read: p.read(), absent: p.absent() })
    }
}

/// The MERGE_WORK step's own work for each merge unit it runs, beside the
/// unit's price: `MergeDueAt[head]` and the MergeWork it names read, the
/// reserve's payment into FEE_POOL (its record, FEE_POOL and FeeShares
/// written) and MergeWork written back with `unitsPaid`. cost_bench on a
/// lanes box measured about 4,600 RU of it a unit (8.6 us at 1.87 ns a
/// RU, `MERGE_WORK queue (rv10): a merge's units paid`, 30 Nov). The
/// reserve pays each unit's `unitFee` as before; this is the step's use.
pub const STEP_PER_UNIT: u64 = 5_000;

/// The room a unit after the block's first needs left of the step's
/// budget: the dearest unit's work and `STEP_PER_UNIT`, 30,000 RU (the
/// F2/F3 lead's room rule, 30 Nov); a P65 unit's own is its price and
/// `STEP_PER_UNIT`.
pub const STEP_ROOM: u64 = mg::DEAREST_UNIT + STEP_PER_UNIT;

/// `unitFee x units`, the reserve's payment for that many units.
fn fees(mw: &MergeWorkKeyed, units: u64) -> Result<u128, ExecError> {
    mw.unit_fee.checked_mul(u128::from(units)).ok_or(ExecError::Invariant("a reserve payment past 2^128"))
}

/// One block's MERGE_WORK step over the queue, under `rules`, within
/// `budget`, what the steps before it left, and `share`, half the block's
/// system budget. Returns the RU it used, its MergeDueQueue read included.
/// Balances move in the currency `cur`.
#[allow(clippy::too_many_arguments)]
pub fn step(
    s: &mut dyn StateWrite,
    rules: &Rules,
    budget: u64,
    share: u64,
    now: u64,
    height: u64,
    cooldown_ms: u64,
    notes: &mut Vec<Note>,
    cur: &B32,
) -> Result<u64, ExecError> {
    let p = rules.prices();
    let qk = keys::merge_due_queue();
    let mut used = if records::exists(&*s, &qk)? { p.read() } else { p.absent() };
    let mut q = typed::get::<MergeDueQueue, _>(&*s, &qk)?;
    let p65 = rules.ptdh().then(|| mg::p65_unit(p));
    // Messaging devices: step 3 also ends the revoked key's device record,
    // one read more (`bindings::merge::unit_in`).
    let devices = rules.devices().then(|| p.read());
    let weight = mg::p65_weight(p);
    let mut ran = false;
    while q.head < q.tail {
        let left = budget.saturating_sub(used);
        let into =
            typed::get_present::<MergeDueAt, _>(&*s, &keys::merge_due_at(q.head), "a queue place below tail")?.into;
        let place = q.head.checked_add(1).ok_or(ExecError::Invariant("a merge queue past 2^64 places"))?;
        let Some(before) = record(&*s, &into)?.filter(|mw| mw.due_place == place) else {
            // 1. The clearing unit: that merge ended, or another into the
            // same identity began with no place or a later one.
            if ran && (left < STEP_ROOM || used >= share) {
                break;
            }
            records::remove(s, &keys::merge_due_at(q.head))?;
            q.head = place;
            typed::put(s, &qk, &q)?;
            used = used.saturating_add(CLEARING);
            ran = true;
            continue;
        };
        // 2. The merge's next unit.
        let is_p65 = next_is_p65(&before, p65);
        if ran {
            let fits = match p65.filter(|_| is_p65) {
                Some(price) => {
                    let with = price.saturating_add(STEP_PER_UNIT);
                    left >= with && used.saturating_add(with) <= share
                }
                None => left >= STEP_ROOM && used < share,
            };
            if !fits {
                break;
            }
        }
        let seat = rules.validator_seat();
        let Some((ru, note)) = unit_of(s, &into, p65, now, height, cooldown_ms, cur, seat, devices)? else {
            return Err(ExecError::Invariant("a rule version 10 merge unit that waits"));
        };
        used = used.saturating_add(ru).saturating_add(STEP_PER_UNIT);
        ran = true;
        notes.extend(note.map(Note::Merge));
        match record(&*s, &into)? {
            Some(now_mw) => {
                // Point 2: the reserve pays the unit, `p65_weight` units for
                // a P65 unit, while `unitsPaid` is above 0.
                let paid = (if is_p65 { weight } else { 1 }).min(now_mw.units_paid);
                reserve::pay_fee(s, &before.merge_id, &before.reserve_asset, fees(&before, paid)?)?;
                let units_paid = now_mw.units_paid - paid;
                typed::put(s, &keys::merge_work_of(&into), &MergeWorkKeyed { units_paid, ..now_mw })?;
            }
            None => {
                // Point 4: the unit itself, first, then its place's clearing,
                // then the rest back to the payer and the reserve's end.
                let own = before.units_paid.min(1);
                let asset = &before.reserve_asset;
                reserve::pay_fee(s, &before.merge_id, asset, fees(&before, own)?)?;
                reserve::pay_fee(s, &before.merge_id, asset, before.unit_fee)?;
                reserve::end(s, &before.merge_id, &before.reserve_payer, asset, height)?;
            }
        }
    }
    Ok(used)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bindings::MergeUnit;
    use crate::money;
    use crate::typed::{Balance, MergeWork};
    use chain_state::keys::HolderKind;
    use chain_state::State;
    use chain_tx::hash::address_word;
    use chain_tx::versions::Definition;

    const P: B32 = [0xa1; 32];
    const Q: B32 = [0xb2; 32];
    const PAYER: [u8; 20] = [0xea; 20];
    const ID: B32 = [0x5f; 32];
    const FEE: u128 = 1_000;

    fn rules() -> Rules {
        let mut r = Rules::row7_preview([0; 32]);
        let mut d = Definition::of(&r);
        chain_tx::merges::open(&mut d);
        r.define(&d);
        r
    }

    fn cur() -> B32 {
        chain_tx::ids::asset_fake6529()
    }

    /// q merging into p at stage 7's slots, 3,500 RU a unit, with a
    /// reserve of `units` x FEE from PAYER.
    fn merging(s: &mut State, into: B32, from: B32, id: B32, units: u64) {
        let pr = Principal { kind: 1, status: Principal::MERGING, merged_into: into, ..Principal::default() };
        typed::put(s, &keys::principal(&from), &pr).unwrap();
        typed::put(s, &keys::principal(&into), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        let mw = MergeWorkKeyed {
            from,
            into,
            stage: 7,
            next: 1,
            merge_id: id,
            unit_fee: FEE,
            units_paid: units,
            reserve_payer: PAYER,
            reserve_asset: cur(),
            ..MergeWorkKeyed::default()
        };
        typed::put(s, &keys::merge_work_of(&into), &mw).unwrap();
        let k = keys::balance(HolderKind::Address, &address_word(&PAYER), &cur());
        let had = typed::get::<Balance, _>(&*s, &k).unwrap().amount;
        typed::put(s, &k, &Balance { amount: had + u128::from(units) * FEE }).unwrap();
        reserve::hold(s, &rules(), &PAYER, &id, &cur(), u128::from(units) * FEE).unwrap();
    }

    fn pool(s: &State) -> u128 {
        money::balance(s, HolderKind::System, &crate::fees::fee_pool(), &cur()).unwrap()
    }

    fn run(s: &mut State, budget: u64, share: u64) -> (u64, Vec<Note>) {
        let mut notes = Vec::new();
        let used = step(s, &rules(), budget, share, 1_000, 9, 0, &mut notes, &cur()).unwrap();
        (used, notes)
    }

    /// The merges over `multisig_preview`'s identity policies, and with
    /// `seat` the validator seat opened over them (rule version 12,
    /// `validator_seat::open`).
    fn policy_rules(seat: bool) -> Rules {
        let mut r = Rules::multisig_preview([0; 32]);
        let mut d = Definition::of(&r);
        chain_tx::merges::open(&mut d);
        if seat {
            chain_tx::validator_seat::open(&mut d);
        }
        r.define(&d);
        r
    }

    /// Rule version 12 on the chain's queue (P61's units table, stage 3):
    /// the routes unit of a queued merge reads q's seat, 3,000 RU, and
    /// deletes it with q's AccountPolicy, 2,500 more. A rule set without the
    /// seat reads nothing for it and leaves the record.
    #[test]
    fn the_queues_routes_unit_deletes_qs_seat_only_under_the_seat() {
        let seat = typed::ValidatorSeat { account: [9; 32], set_height: 3 };
        let ran = |r: &Rules| {
            let mut s = State::new();
            merging(&mut s, P, Q, ID, 10);
            let mw = record(&s, &P).unwrap().unwrap();
            typed::put(&mut s, &keys::merge_work_of(&P), &MergeWorkKeyed { stage: 3, next: 1, ..mw }).unwrap();
            typed::put(&mut s, &keys::validator_seat(&Q), &seat).unwrap();
            meet(&mut s, &Q).unwrap();
            let mut notes = Vec::new();
            let used = step(&mut s, r, 1_000_000, 0, 1_000, 9, 0, &mut notes, &cur()).unwrap();
            assert_eq!(notes, vec![Note::Merge(MergeUnit::Routes)]);
            (used, records::exists(&s, &keys::validator_seat(&Q)).unwrap())
        };
        let (below, at12) = (policy_rules(false), policy_rules(true));
        assert!(!below.validator_seat() && at12.validator_seat());
        let (plain, kept) = ran(&below);
        assert!(kept, "below the seat the record stays");
        let seat_ru = crate::bindings::merge::work::SEAT_READ + crate::bindings::merge::work::SEAT_DELETE;
        assert_eq!(ran(&at12), (plain + seat_ru, false), "read, deleted and priced");
    }

    #[test]
    fn the_hook_gives_a_merge_one_place_and_names_both_sides() {
        let mut s = State::new();
        merging(&mut s, P, Q, ID, 10);
        let (read, absent) = (3_700, 2_400);
        // p (MergeWork[p]) and q (MERGING, its mergedInto p): both named; the
        // first meeting pays the queue's read, absent at first.
        assert_eq!(hook_price(&s, &P, read, absent), Ok((read + absent, true)));
        assert_eq!(hook_price(&s, &[0x33; 32], read, absent), Ok((absent, false)));
        assert_eq!(meet(&mut s, &Q), Ok(true));
        let q = typed::get::<MergeDueQueue, _>(&s, &keys::merge_due_queue()).unwrap();
        assert_eq!((q.head, q.tail), (0, 1));
        assert_eq!(typed::get::<MergeDueAt, _>(&s, &keys::merge_due_at(0)).unwrap().into, P);
        assert_eq!(record(&s, &P).unwrap().unwrap().due_place, 1);
        // Met again, by either side: no second place, the MergeWork read only.
        assert_eq!(hook_price(&s, &P, read, absent), Ok((read, true)));
        assert_eq!(meet(&mut s, &P), Ok(true));
        assert_eq!(typed::get::<MergeDueQueue, _>(&s, &keys::merge_due_queue()).unwrap().tail, 1);
        assert_eq!(meet(&mut s, &[0x33; 32]), Ok(false));
    }

    #[test]
    fn the_step_reads_the_queue_in_every_block() {
        let mut s = State::new();
        assert_eq!(run(&mut s, 1_000_000, 1_000_000).0, 2_400, "absent");
        // A queue of (0, 0) is all zero, so no record: the scan's first place
        // writes it. One drained since is present and empty.
        typed::put(&mut s, &keys::merge_due_queue(), &MergeDueQueue::default()).unwrap();
        assert_eq!(run(&mut s, 1_000_000, 1_000_000).0, 2_400, "all zero is absent");
        typed::put(&mut s, &keys::merge_due_queue(), &MergeDueQueue { head: 3, tail: 3 }).unwrap();
        assert_eq!(run(&mut s, 1_000_000, 1_000_000).0, 3_700, "present and empty");
        // With no budget left the read is still made, and no unit.
        assert_eq!(run(&mut s, 0, 0).0, 3_700);
    }

    #[test]
    fn queued_merges_run_in_order_paid_from_their_reserves() {
        let mut s = State::new();
        let (p2, q2, id2) = ([0xa2; 32], [0xb3; 32], [0x6f; 32]);
        merging(&mut s, P, Q, ID, 100);
        merging(&mut s, p2, q2, id2, 100);
        meet(&mut s, &p2).unwrap();
        meet(&mut s, &Q).unwrap();
        // One unit only: share 0 lets the first unit run, no more. It counts
        // its price and the step's own 5,000.
        let (used, notes) = run(&mut s, 1_000_000, 0);
        assert_eq!(STEP_PER_UNIT, 5_000);
        assert_eq!(used, 3_700 + 3_500 + 5_000);
        assert_eq!(notes, vec![Note::Merge(MergeUnit::Statement { slot: 1, deleted: false })]);
        // p2's merge ran first, its place first; its reserve paid FEE.
        assert_eq!((record(&s, &p2).unwrap().unwrap().next, record(&s, &P).unwrap().unwrap().next), (2, 1));
        assert_eq!(record(&s, &p2).unwrap().unwrap().units_paid, 99);
        assert_eq!(pool(&s), FEE);
        assert_eq!(reserve::held(&s, &id2, &cur()).unwrap(), Some(99 * FEE));
        // Within half of 100,000: units while 30,000 remain and under the
        // half, the last passing it, each 3,500 and the step's 5,000.
        let (used, notes) = run(&mut s, 100_000, 50_000);
        assert_eq!(notes.len(), 6, "3,700 + 6 x 8,500 = 54,700, the 6th passing 50,000");
        assert_eq!(used, 3_700 + 6 * 8_500);
    }

    #[test]
    fn an_ended_merge_pays_its_unit_and_its_clearing_and_the_place_is_cleared() {
        let mut s = State::new();
        merging(&mut s, P, Q, ID, 5);
        meet(&mut s, &Q).unwrap();
        // The merge at its last unit: stage 8 closes it.
        let mw = record(&s, &P).unwrap().unwrap();
        typed::put(&mut s, &keys::merge_work_of(&P), &mw.with(&MergeWork { stage: 8, ..mw.work() })).unwrap();
        let payer = |s: &State| money::balance(s, HolderKind::Address, &address_word(&PAYER), &cur()).unwrap();
        let before = payer(&s) + pool(&s) + reserve::held(&s, &ID, &cur()).unwrap().unwrap();
        let (used, _) = run(&mut s, 1_000_000, 1_000_000);
        // The close (5,000 and the step's 5,000), then the clearing unit
        // (5,000, its reads its own), in one block.
        assert_eq!(used, 3_700 + 5_000 + STEP_PER_UNIT + 5_000);
        assert!(record(&s, &P).unwrap().is_none());
        assert_eq!(reserve::held(&s, &ID, &cur()).unwrap(), None, "the reserve ended");
        assert_eq!(pool(&s), 2 * FEE, "the unit and the clearing");
        assert_eq!(payer(&s), 3 * FEE, "the rest back");
        assert_eq!(payer(&s) + pool(&s), before, "conserved");
        let q = typed::get::<MergeDueQueue, _>(&s, &keys::merge_due_queue()).unwrap();
        assert_eq!((q.head, q.tail), (1, 1));
        assert!(!records::exists(&s, &keys::merge_due_at(0)).unwrap());
    }

    #[test]
    fn a_place_of_a_later_merge_into_the_same_identity_is_cleared() {
        // A merge into p ended by a transaction; a later one into p began
        // and the scan gave it a later place: the old place is cleared, not
        // run at the other's turn.
        let mut s = State::new();
        merging(&mut s, P, Q, ID, 10);
        typed::put(&mut s, &keys::merge_due_queue(), &MergeDueQueue { head: 0, tail: 2 }).unwrap();
        typed::put(&mut s, &keys::merge_due_at(0), &MergeDueAt { into: P }).unwrap();
        typed::put(&mut s, &keys::merge_due_at(1), &MergeDueAt { into: P }).unwrap();
        let mw = record(&s, &P).unwrap().unwrap();
        typed::put(&mut s, &keys::merge_work_of(&P), &MergeWorkKeyed { due_place: 2, ..mw }).unwrap();
        // Room for the clearing unit and then one more unit, no third.
        let (used, notes) = run(&mut s, 1_000_000, 3_700 + 5_000 + 1);
        assert_eq!(used, 3_700 + 5_000 + 3_500 + STEP_PER_UNIT);
        assert_eq!(notes.len(), 1, "the later place's merge ran one unit");
        assert!(!records::exists(&s, &keys::merge_due_at(0)).unwrap());
        assert_eq!(typed::get::<MergeDueQueue, _>(&s, &keys::merge_due_queue()).unwrap().head, 1);
        assert_eq!(record(&s, &P).unwrap().unwrap().next, 2);
        // A place whose merge is gone, with nothing else: cleared too.
        let mut s2 = State::new();
        typed::put(&mut s2, &keys::merge_due_queue(), &MergeDueQueue { head: 0, tail: 1 }).unwrap();
        typed::put(&mut s2, &keys::merge_due_at(0), &MergeDueAt { into: [0x44; 32] }).unwrap();
        assert_eq!(run(&mut s2, 1_000_000, 0).0, 3_700 + 5_000, "the first unit always runs");
    }

    #[test]
    fn a_unit_needs_30000_left_after_the_first() {
        let mut s = State::new();
        merging(&mut s, P, Q, ID, 100);
        meet(&mut s, &Q).unwrap();
        // 3,700 + 3,500 + 5,000 used; 30,000 - 1 left then: no second unit.
        assert_eq!(STEP_ROOM, 30_000);
        let first = 3_700 + 3_500 + STEP_PER_UNIT;
        let (used, _) = run(&mut s, first + 29_999, 1_000_000);
        assert_eq!(used, first);
        let (used, _) = run(&mut s, first + 30_000, 1_000_000);
        assert_eq!(used, first + 3_500 + STEP_PER_UNIT);
        // A reserve that no longer has a record (the switch's deletion):
        // units run, unitsPaid falls, nothing moves.
        let held = reserve::held(&s, &ID, &cur()).unwrap().unwrap();
        reserve::end(&mut s, &ID, &[0x01; 20], &cur(), 9).unwrap();
        let before = record(&s, &P).unwrap().unwrap().units_paid;
        let pool_before = pool(&s);
        run(&mut s, 1_000_000, 0);
        assert_eq!(record(&s, &P).unwrap().unwrap().units_paid, before - 1);
        assert_eq!(pool(&s), pool_before);
        assert!(held > 0);
    }

    /// The switch to $6529: a unit MERGE_WORK runs while the reserve is
    /// held in the retired asset first burns it (`held_money::drop_retired`);
    /// no move is made after, and `unitsPaid` falls all the same.
    #[test]
    fn after_the_switch_a_unit_burns_a_reserve_in_the_retired_asset() {
        let mut s = State::new();
        merging(&mut s, P, Q, ID, 10);
        let asset = typed::Asset { kind: 1, decimals: 18, issued: 1_000_000_000, ..typed::Asset::default() };
        typed::put(&mut s, &keys::asset(&cur()), &asset).unwrap();
        meet(&mut s, &Q).unwrap();
        let six = chain_tx::ids::asset_6529();
        let mut notes = Vec::new();
        let used = step(&mut s, &rules(), 1_000_000, 0, 1_000, 9, 0, &mut notes, &six).unwrap();
        assert_eq!(used, 3_700 + 3_500 + STEP_PER_UNIT, "the unit runs as before");
        assert_eq!(reserve::held(&s, &ID, &cur()).unwrap(), None, "burned");
        assert_eq!(typed::get::<typed::Asset, _>(&s, &keys::asset(&cur())).unwrap().burned, 10 * FEE);
        assert_eq!(record(&s, &P).unwrap().unwrap().units_paid, 9, "unitsPaid falls");
        let pool6 = money::balance(&s, HolderKind::System, &crate::fees::fee_pool(), &six).unwrap();
        assert_eq!((pool(&s), pool6), (0, 0), "no fee moves in either asset");
        // Later units find nothing to burn and move nothing.
        step(&mut s, &rules(), 1_000_000, 0, 1_000, 9, 0, &mut notes, &six).unwrap();
        assert_eq!(typed::get::<typed::Asset, _>(&s, &keys::asset(&cur())).unwrap().burned, 10 * FEE);
        assert_eq!(record(&s, &P).unwrap().unwrap().units_paid, 8);
    }

    /// 3.2's count of MERGE_WORK's records (chain-tx's `merges::commit`)
    /// prices the units as this step and the merge's units use them, and
    /// counts the step where this step runs.
    #[test]
    fn the_commit_rule_counts_this_steps_own_work() {
        use crate::bindings::{cost, merge::work};
        use chain_tx::merges::commit as c;
        assert_eq!((c::STEP_PER_UNIT, c::CLEARING), (STEP_PER_UNIT, CLEARING));
        assert_eq!((c::ROUTES, c::CLOSE), (work::ROUTES, work::CLOSE));
        assert_eq!((c::GRANT_READ, c::GRANT_REVOKE), (work::GRANT_READ, work::GRANT_REVOKE));
        assert_eq!((c::RATING, c::MATTER_3_WAVE), (work::RATING, work::WAVE_READ));
        assert_eq!(c::LEFTOVER, work::LEFTOVER + work::LEFTOVER_NUMBER);
        assert_eq!(c::ALIAS, cost::RECORD);
        assert_eq!(c::close_use(), work::CLOSE + cost::RECORD * c::CLOSE_ALIASES + STEP_PER_UNIT);
        for r in [rules(), Rules::row7_preview([0; 32]), Rules::with_later_ops([0; 32])] {
            assert_eq!(runs(&r), chain_tx::merges::runs_step(&r));
        }
        assert!(runs(&rules()));
    }

    /// Messaging devices under the native merges (`runs`: IDENTITY_MERGE and
    /// native membership) with `mls_devices::open` (the draft rules lines
    /// 26322-26329): the chain's queue runs step 3's
    /// revoking unit through `unit_of` with the rule set's devices, so q's
    /// grant and its key are revoked and the key's MlsDevice record is
    /// deleted, the unit 3,000 + 15,700 + 3,700 = 22,400. Under the merges
    /// alone the record stays and the unit is 18,700. Each run counts the
    /// queue's read and the step's own 5,000 beside its one unit (share 0).
    #[test]
    fn a_queued_merge_ends_qs_device_record_under_devices() {
        use crate::typed::{Capability, MlsDevice, SessionKey};
        let (key, gid) = ([0x5a; 32], [0x6a; 32]);
        let mut s = State::new();
        merging(&mut s, P, Q, ID, 10);
        let qq = Principal {
            kind: 1,
            status: Principal::MERGING,
            merged_into: P,
            grants: 1,
            session_keys: 1,
            ..Principal::default()
        };
        typed::put(&mut s, &keys::principal(&Q), &qq).unwrap();
        let g = Capability {
            version: 1,
            grantor: Q,
            grantee_kind: chain_tx::ops::GRANTEE_KEY,
            grantee: key,
            expires_at: u64::MAX,
            status: Capability::ACTIVE,
            ..Capability::default()
        };
        typed::put(&mut s, &keys::capability(&gid), &g).unwrap();
        crate::numbers::assign(&mut s, crate::numbers::kind::GRANT, &Q, &gid, 1).unwrap();
        let k = SessionKey { key_type: 2, grant_id: gid, status: SessionKey::ACTIVE, ..SessionKey::default() };
        typed::put(&mut s, &keys::session_key(&Q, &key), &k).unwrap();
        let device = MlsDevice { version: 1, status: 1, ..MlsDevice::default() };
        typed::put(&mut s, &keys::mls_device(&Q, &key), &device).unwrap();
        let mw = record(&s, &P).unwrap().unwrap();
        let at_3 = mw.with(&MergeWork { stage: 3, matter: 0, next: 1, ..mw.work() });
        typed::put(&mut s, &keys::merge_work_of(&P), &at_3).unwrap();
        meet(&mut s, &Q).unwrap();
        let with = {
            let mut r = rules();
            let mut d = Definition::of(&r);
            chain_tx::mls_devices::open(&mut d);
            r.define(&d);
            r
        };
        assert!(runs(&with) && with.devices(), "native merges with devices");
        assert!(runs(&rules()) && !rules().devices(), "native merges without");
        let go = |r: &Rules| {
            let mut s = s.fork();
            let mut notes = Vec::new();
            let used = step(&mut s, r, 1_000_000, 0, 1_000, 9, 0, &mut notes, &cur()).unwrap();
            let key_status = typed::get::<SessionKey, _>(&s, &keys::session_key(&Q, &key)).unwrap().status;
            let grant_status = typed::get::<Capability, _>(&s, &keys::capability(&gid)).unwrap().status;
            let present = records::exists(&s, &keys::mls_device(&Q, &key)).unwrap();
            (used - 3_700 - STEP_PER_UNIT, notes, present, key_status, grant_status)
        };
        let revoked = || vec![Note::Merge(MergeUnit::Grant { grant: gid, revoked: true })];
        assert_eq!(go(&with), (22_400, revoked(), false, SessionKey::REVOKED, Capability::REVOKED));
        assert_eq!(go(&rules()), (18_700, revoked(), true, SessionKey::REVOKED, Capability::REVOKED));
    }
}
