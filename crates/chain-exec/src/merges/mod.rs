//! Identity merges under native membership (P61, "Identity merges: rule
//! version 10 (Fri 4 Dec)"): what IDENTITY_MERGE and IDENTITY_MERGE_STEP
//! (`handlers::merges`) share.
//!
//! - **The record**: `MergeWork[into]`, the family's keyed form
//!   (`typed::MergeWorkKeyed`, `keys::merge_work_of`). Rule set L's merges
//!   keep the singleton and `bindings::merge::step`.
//! - **The start's step 1** (`start`): each wallet of q, ascending by
//!   address, unbound from q and bound to p with `via` 5 MERGED, its `cid`
//!   kept and its `boundCycle` the merge's TDH cycle (`MergeWork.day`,
//!   `Meta.tdhCycleCurrent` at the start's block: F5's control rule reads
//!   when a wallet joined p), the membership log taking UNBIND then BIND; no
//!   money moves, no LeftAt, no wait. q becomes MERGING, and `MergeWork[p]`
//!   is written with the reserve's fields. Rule set L's start keeps a
//!   wallet's `boundCycle` (`bindings::rule`).
//! - **The units a transaction runs** (`run_units`): 5.7's steps 2 to 8 as
//!   the section changes them (`bindings::merge::unit_in` under
//!   `Form::Native`, the units rule set L's merges run, not a copy), up to
//!   the transaction's `maxUnits`, each starting only while the room the
//!   transaction keeps for a unit remains of its `maxWork` (for a P65 unit,
//!   its own room, `chain_tx::merges::p65_room`), until the unit that
//!   deletes MergeWork.
//! - **The return** (`settle`): one `unitFee` for each unit the
//!   transaction ran, a P65 unit counting `p65_weight` of them, from the
//!   reserve to `reservePayer`, `unitsPaid` lowered by as many; or, after
//!   the unit that ends the merge, the reserve's end (point 4). The
//!   reserve's moves are `reserve`'s.
//! - **The chain's queue** (`queue`): the rating scan's hook gives a merge
//!   it meets a place, and the MERGE_WORK system step runs the queued
//!   merges' units in order, paid from their reserves into FEE_POOL.
//!
//! - **Identity policies** (1.9's "A merge"), in a rule version that opens
//!   them: each side signs by its POLICY rule when it holds a policy
//!   (`signer::merge_signers`); step 9 reads q's AccountPolicy (`tx`); the
//!   start gives a p that holds no policy q's policy in force, with no
//!   pending change and `seq` 0 (`start`); the routes unit deletes q's
//!   AccountPolicy and FeeSpend with its routes.

pub mod queue;
pub mod reserve;

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;

use crate::bindings::merge::{unit_in, Form, P65_WALK};
use crate::bindings::MergeUnit;
use crate::error::{ExecError, Fail};
use crate::handlers::Cx;
use crate::membership;
use crate::typed::{self, AccountPolicy, MergeWorkKeyed, Principal};

/// `MergeWork[into]`, while a merge into `into` is under way.
pub fn record<V: StateView + ?Sized>(view: &V, into: &B32) -> Result<Option<MergeWorkKeyed>, ExecError> {
    let k = keys::merge_work_of(into);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<MergeWorkKeyed, _>(view, &k)?))
}

/// Whether a merge into `p` is under way: RATING_SET's first check under a
/// rule set that runs the merges reads `MergeWork[p]` in place of the
/// singleton (5.5), and fails 0x2705 while it exists. The identity merged
/// has no wallet and signs nothing.
pub fn merging_into<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<bool, ExecError> {
    Ok(records::exists(view, &keys::merge_work_of(p))?)
}

/// Whether a merge under way names `x`, as the identity merged into
/// (`MergeWork[x]`) or as the one merged (MERGING, its `mergedInto` naming
/// the merge's key): rule set L's `ratings::scan::merging` for the keyed
/// form. RATING_SET's first check and PTDH_RATE's read it under a rule set
/// that runs the merges, and fail 0x2705 while it holds (5.5).
pub fn names<V: StateView + ?Sized>(view: &V, x: &B32) -> Result<bool, ExecError> {
    if merging_into(view, x)? {
        return Ok(true);
    }
    Ok(typed::get::<Principal, _>(view, &keys::principal(x))?.status == Principal::MERGING)
}

/// The start's step 1 under native membership (effect 3): q's wallets move
/// to p, ascending by address, each charged `per_moved_wallet` as it moves;
/// q becomes MERGING with `wallets` 0 and `mergedInto` p, its `anchor`
/// kept; then `MergeWork[p]` = `work`.
///
/// In a rule version with identity policies (1.9's "A merge", not an
/// unbinding): when p holds a policy, q's wallets join p as non-members of
/// it and it stays unchanged; when p holds none and q holds one,
/// `AccountPolicy[p]` = (q's policy in force, no pending change, `seq` 0),
/// written as q's wallets join p: a change of q's already due is that
/// policy, one not yet due is dropped. q's own record stays until the
/// routes unit.
///
/// With P65's row each move keeps p's receiving mask as IDENTITY_JOIN does
/// (`ptdh::mask::bound`), charged as made: the wallet's PtdhHolder and p's
/// read, and the mask's write. q's mask follows each unbinding's swap too
/// (`ptdh::mask::unbound`), so no bit of q's outlives its wallets, which
/// the vote scan's credit would refuse; those reads are of q's PtdhHolder,
/// which check 7 has read and charged, and they are charged no more.
///
/// Under the validator seat (`Rules::validator_seat`, rule version 12) each
/// move unbinds its wallet from q as every unbinding of native membership
/// does (`membership::unbind_under`): q's seat is read, charged at the read
/// price as made, and deleted when it names the wallet. Below rule version
/// 12 nothing is read for it and the price is as before.
pub fn start(s: &mut dyn StateWrite, cx: &Cx<'_>, work: &MergeWorkKeyed) -> Result<(), Fail> {
    let (p, q) = (work.into, work.from);
    let prices = cx.params.prices();
    let ptdh = cx.params.rules.ptdh();
    let mut ws = crate::bindings::bound_wallets(&*s, &q)?;
    ws.sort_unstable();
    for w in &ws {
        cx.meter.add(chain_tx::merges::per_moved_wallet(prices))?;
        let b = crate::bindings::binding_of(&*s, w)?
            .ok_or(Fail::Stop(ExecError::Invariant("a BoundAt entry with no binding")))?;
        let out = membership::unbind_under(s, &q, w, &cx.params.rules, None)?;
        if out.seat != 0 {
            cx.meter.add(prices.read() * out.seat)?;
        }
        // Its `cid` kept; `boundCycle` the merge's TDH cycle, the day the
        // wallet joins p, not the day it joined q.
        let into = membership::bind_merged(s, &p, w, b.cid, work.day, cx.block.height, ptdh)?;
        cx.meter.add(into.ru(prices))?;
    }
    if cx.params.rules.identity_policies() && crate::policy::record(&*s, &p)?.is_none() {
        if let Some(f) = crate::policy::in_force(&*s, &q, cx.block.time_ms)? {
            let carried = AccountPolicy { policy: f.policy, pending: None, seq: 0 };
            crate::policy::put(s, &p, &carried)?;
        }
    }
    let qq = membership::principal(&*s, &q)?;
    if qq.wallets != 0 {
        return Err(Fail::Stop(ExecError::Invariant("a merging identity still holding a wallet")));
    }
    typed::put(s, &keys::principal(&q), &Principal { status: Principal::MERGING, wallets: 0, merged_into: p, ..qq })?;
    typed::put(s, &keys::merge_work_of(&p), work)?;
    Ok(())
}

/// What a transaction's units did: how many ran; how many the reserve
/// counts them as (`paid`: one a unit, `p65_weight` a P65 unit); whether
/// the last deleted MergeWork; and each unit's note.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ran {
    pub units: u64,
    pub paid: u64,
    pub ended: bool,
    pub notes: Vec<MergeUnit>,
}

/// Whether `rec`'s next unit is a P65 unit, under a rule set with P65's
/// row: stage 3 at `matter` 1. No free move leads to one.
pub fn next_is_p65(rec: &MergeWorkKeyed, p65: Option<u64>) -> bool {
    p65.is_some() && rec.stage == 3 && rec.matter == P65_WALK
}

/// One unit of the merge into `into` with the free moves that lead to it
/// (P61: they cost nothing and are no unit). Returns its RU and note, or
/// `None` when no unit runs (rule set L's wait, which rule version 10's
/// units never meet).
///
/// The switch to $6529 (P61, "The reserve", point 5; 3.6): a unit run
/// while `reserveAsset` is not the currency in force, `cur`, first burns
/// the reserve still held in the retired asset
/// (`held_money::drop_retired`). From then on the reserve holds nothing in
/// `cur`, so no unit's move is made, and `unitsPaid` falls as before.
///
/// `seat` is whether the rule set runs the validator seat
/// (`Rules::validator_seat`, rule version 12): then the routes unit reads
/// q's seat and deletes it with q's AccountPolicy (`merge::unit_in`).
/// `devices` is the rule set's read price when it has messaging devices
/// (`Rules::devices`): then step 3's revoking unit also deletes the key's
/// MlsDevice record, that read more (`merge::unit_in`).
#[allow(clippy::too_many_arguments)]
pub fn unit_of(
    s: &mut dyn StateWrite,
    into: &B32,
    p65: Option<u64>,
    now: u64,
    height: u64,
    cooldown: u64,
    cur: &B32,
    seat: bool,
    devices: Option<u64>,
) -> Result<Option<(u64, Option<MergeUnit>)>, ExecError> {
    let first = record(&*s, into)?.ok_or(ExecError::Invariant("a merge's units with no MergeWork"))?;
    if first.reserve_asset != *cur {
        crate::held_money::drop_retired(s, &first.merge_id, &first.reserve_asset, cur)?;
    }
    loop {
        let rec = record(&*s, into)?.ok_or(ExecError::Invariant("a merge's units with no MergeWork"))?;
        let mw = rec.work();
        let form = Form::Native { rec: Box::new(rec), p65 };
        match unit_in(s, mw, &form, now, height, cooldown, cur, seat, devices)? {
            None => return Ok(None),
            Some((0, _)) => continue,
            Some(ran) => return Ok(Some(ran)),
        }
    }
}

/// Runs units of the merge into `into` inside a transaction (IDENTITY_MERGE's
/// effect 4, IDENTITY_MERGE_STEP's effects): up to `max_units`, in order. A
/// unit starts only while `maxWork`, less what the meter has added so far
/// (sigWork, the envelope's state, the opWork and the state written so
/// far), is at least `room`; each unit's price is added as it runs, its new
/// state as it writes. The moves from one stage or matter to the next cost
/// nothing and are no unit: the transaction takes those that lead to its
/// next unit as it reaches them, and none after its last. It ends when it
/// has run `max_units` units, when the room is gone, or when the unit that
/// deletes MergeWork has run.
///
/// With P65's row a P65 unit starts only while `p65_room` remains, its
/// price fixed before it runs and its new state (5.7's item 7): a
/// transaction that reaches one with less room ends there, with success,
/// and the next sender runs it. It counts one of `max_units` and
/// `p65_weight` units in the return.
pub fn run_units(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    into: &B32,
    max_units: u64,
    room: u64,
    p65_room: u64,
) -> Result<Ran, Fail> {
    let mut ran = Ran::default();
    let (cur, now, height) = (&cx.params.currency_asset, cx.block.time_ms, cx.block.height);
    let cooldown = cx.params.handle_cooldown_ms;
    let rules = &cx.params.rules;
    let p65 = rules.ptdh().then(|| chain_tx::merges::p65_unit(rules.prices()));
    // Messaging devices: step 3 also ends the revoked key's device record,
    // one read more (`bindings::merge::unit_in`).
    let devices = rules.devices().then(|| rules.prices().read());
    let weight = chain_tx::merges::p65_weight(rules.prices());
    while ran.units < max_units {
        let rec = record(&*s, into)?.ok_or(Fail::Stop(ExecError::Invariant("a merge's units with no MergeWork")))?;
        let p65_next = next_is_p65(&rec, p65);
        let need = if p65_next { p65_room } else { room };
        if cx.meter.max_work().saturating_sub(cx.meter.ru_used()) < need {
            break;
        }
        // The free moves that lead to the next unit, then the unit.
        let seat = rules.validator_seat();
        let Some((ru, note)) = unit_of(s, into, p65, now, height, cooldown, cur, seat, devices)? else {
            return Err(Fail::Stop(ExecError::Invariant("a rule version 10 merge unit that waits")));
        };
        cx.meter.add(ru)?;
        ran.units += 1;
        ran.paid += if p65_next { weight } else { 1 };
        ran.notes.extend(note);
        if record(&*s, into)?.is_none() {
            ran.ended = true;
            break;
        }
    }
    Ok(ran)
}

/// The return after a transaction's units (effect 5; point 1, or point 4
/// when it ran the unit that ends the merge), from `before`, the merge's
/// record when the units started, whose reserve fields no unit changes.
/// - The merge goes on: one `unitFee` for each unit run, `p65_weight` for
///   a P65 unit (`Ran::paid`), from the reserve to `Balance[ADDRESS
///   reservePayer]`, never to an identity or the sender; `unitsPaid` falls
///   by as many.
/// - The merge ended: one `unitFee` to FEE_POOL when it held a place in the
///   chain's queue (`duePlace` not 0, for the unit that will clear it),
///   then the rest of the reserve to `reservePayer` and the reserve's
///   record deleted.
///
/// While the reserve has no record (point 5) no move is made, and
/// `unitsPaid` falls all the same. U bounds the units a merge can have, so
/// a transaction never runs more than `unitsPaid` covers; were it ever to,
/// it returns what the reserve covers and `unitsPaid` stops at 0, and the
/// reserve still holds `unitsPaid x unitFee`.
pub fn settle(s: &mut dyn StateWrite, cx: &Cx<'_>, before: &MergeWorkKeyed, ran: &Ran) -> Result<(), Fail> {
    // Point 5: each move reads the reserve at `reserveAsset`; after the
    // switch the unit before it has burned that record (`unit_of`), so none
    // is made.
    let (cur, height) = (&before.reserve_asset, cx.block.height);
    if ran.ended {
        if before.due_place != 0 {
            reserve::pay_fee(s, &before.merge_id, cur, before.unit_fee)?;
        }
        reserve::end(s, &before.merge_id, &before.reserve_payer, cur, height)?;
        return Ok(());
    }
    if ran.paid == 0 {
        return Ok(());
    }
    let now =
        record(&*s, &before.into)?.ok_or(Fail::Stop(ExecError::Invariant("a merge that goes on with no MergeWork")))?;
    let covered = ran.paid.min(now.units_paid);
    let back = before
        .unit_fee
        .checked_mul(u128::from(covered))
        .ok_or(Fail::Stop(ExecError::Invariant("a merge's return past 2^128")))?;
    reserve::pay_out(s, &before.merge_id, &before.reserve_payer, cur, back, height)?;
    let units_paid = now.units_paid - covered;
    typed::put(s, &keys::merge_work_of(&before.into), &MergeWorkKeyed { units_paid, ..now })?;
    Ok(())
}
