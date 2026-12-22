//! A grant's bookkeeping (P65 sections 3, 7 and 8): how its amounts move
//! between the grantor's `out`, its `held` and the grantee's `in`, and how
//! it leaves state.
//!
//! PTDH_REVOKE, the grant scan's lapse and cuts, the lent-vote cut and the
//! grant settle all end, cut and settle grants. They share these functions
//! so that the same event leaves the same state, whoever causes it.
//!
//! Every helper reads a record, changes it and writes it back before the
//! next record is touched. A grantee wallet bound to its own grantor puts
//! the mask bit on the grantor's own PtdhHolder, so no holder is ever kept
//! in memory across a call that may write another.
//!
//! What counts where, for a grant of amount `a` and held `h`:
//! - its decision side, while its scope has a decision family and
//!   `votesEnded` is 0: `a` in each vote key's live `out` (`outU`, `outA`,
//!   or `Out.amount` with `Out.grants`), and, once ACTIVE, `a` in each
//!   key's `in` under its grantee (`inU`, `inA`, or `In.amount` with
//!   `In.grants`);
//! - `h` in each key's held `out` (`heldU`, `heldA`, `Out.held`), from the
//!   scope's decision keys whatever `votesEnded` holds, until its settle;
//! - `a` once in each budget family's total (`outRep`, `outNic`,
//!   `outWaveRep`), and its `used` in the summary's, while PENDING or
//!   ACTIVE.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;

use super::holder::PRINCIPAL;
use super::key::{ALL_DECISIONS, DECISION, UNLIMITED, WAVE};
use super::list::SETTLE;
use super::status::{ACTIVE, ENDED, PENDING};
use super::{put_holder, Families, LENT_NEXT_NONE};
use crate::error::ExecError;
use crate::typed::{
    self, LentCut, LentCutAt, PtdhGrant, PtdhGrantAt, PtdhGrantorAt, PtdhHolder, PtdhIn, PtdhList, PtdhListCount,
    PtdhNarrowAt, PtdhOut, PtdhReduce, PtdhScan, PtdhScope, VoteScan,
};

const NO_GRANT: &str = "a pTDH grant named by a list or a caller is absent";
const NO_SCOPE: &str = "a pTDH grant's scope is absent";
const NO_OUT: &str = "a live narrow key of a grant has no PtdhOut";
const NO_IN: &str = "an ACTIVE grant's narrow key has no PtdhIn";
const NO_GRANT_AT: &str = "a PtdhGrantAt index below grantsOut with no record";
const NO_NARROW_AT: &str = "a PtdhNarrowAt index below narrowKeys with no record";
const NO_GRANTOR_AT: &str = "a PtdhGrantorAt index below grantors with no record";
const BELOW_ZERO: &str = "a pTDH amount or count below zero";
const PAST_MAX: &str = "a pTDH amount or count past its width";

/// A grant as the bookkeeping reads it: the record, its scope's families
/// and its vote keys in scope order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    pub id: B32,
    pub grant: PtdhGrant,
    pub families: Families,
    pub keys: Vec<(u8, B32)>,
}

impl Loaded {
    /// Whether its decision side still counts: a decision family and
    /// `votesEnded` 0 (P65 section 3, `votesEnded`).
    pub fn votes_live(&self) -> bool {
        self.families.decisions && self.grant.votes_ended == 0
    }

    /// Whether it counts in a budget family.
    pub fn has_budget(&self) -> bool {
        self.families.budget()
    }

    /// Whether ending it, as a revoke or a lapse does, deletes it at once:
    /// PENDING, or no live decision side and nothing held.
    pub fn deleted_by_end(&self) -> bool {
        self.grant.status == PENDING || (!self.votes_live() && self.grant.held == 0)
    }
}

/// The grant `id` with its scope; its absence is a broken invariant.
pub fn load<V: StateView + ?Sized>(view: &V, id: &B32) -> Result<Loaded, ExecError> {
    let grant = typed::get_present::<PtdhGrant, _>(view, &keys::ptdh_grant(id), NO_GRANT)?;
    let scope = typed::get_present::<PtdhScope, _>(view, &keys::ptdh_scope(&grant.scope_id), NO_SCOPE)?.scope;
    Ok(Loaded { id: *id, families: scope.families(), keys: scope.vote_keys(), grant })
}

/// The grant record `id` alone, when it exists: enough to decide a skip
/// without reading its scope.
pub fn grant<V: StateView + ?Sized>(view: &V, id: &B32) -> Result<Option<PtdhGrant>, ExecError> {
    let k = keys::ptdh_grant(id);
    match records::exists(view, &k)? {
        true => typed::get(view, &k).map(Some),
        false => Ok(None),
    }
}

/// The grant `id`, when it exists.
pub fn find<V: StateView + ?Sized>(view: &V, id: &B32) -> Result<Option<Loaded>, ExecError> {
    match records::exists(view, &keys::ptdh_grant(id))? {
        true => load(view, id).map(Some),
        false => Ok(None),
    }
}

/// P65 section 3's D: the vote scan day whose finish settles a change made
/// now, on TDH day `m`. M when no vote scan of a day at or after M has
/// started, else M + 1. One VoteScan read; absent, under a rule set without
/// the waves row, it reads as no scan.
pub fn settle_day<V: StateView + ?Sized>(view: &V, m: u32) -> Result<u32, ExecError> {
    let vs = typed::get::<VoteScan, _>(view, &keys::vote_scan())?;
    let started = vs.finished_day >= m || (vs.scanning != 0 && vs.scan_day >= m);
    match started {
        true => m.checked_add(1).ok_or(ExecError::Invariant(PAST_MAX)),
        false => Ok(m),
    }
}

/// Appends `id` to day list `list` of `day` (LAPSE or SETTLE).
pub fn append(s: &mut dyn StateWrite, list: u8, day: u32, id: &B32) -> Result<(), ExecError> {
    let ck = keys::ptdh_list_count(list, day);
    let count = typed::get::<PtdhListCount, _>(&*s, &ck)?.count;
    typed::put(s, &keys::ptdh_list(list, day, count), &PtdhList { grant_id: *id })?;
    let next = count.checked_add(1).ok_or(ExecError::Invariant(PAST_MAX))?;
    typed::put(s, &ck, &PtdhListCount { count: next })
}

/// `settleDay = max(settleDay, D)`, with a SETTLE entry only when it
/// changes, so a grant that changes twice before its scan settles once.
fn mark_settle(s: &mut dyn StateWrite, g: &mut PtdhGrant, id: &B32, m: u32) -> Result<(), ExecError> {
    let d = settle_day(&*s, m)?;
    if d > g.settle_day {
        g.settle_day = d;
        append(s, SETTLE, d, id)?;
    }
    Ok(())
}

fn add(x: u64, by: i128) -> Result<u64, ExecError> {
    let v = i128::from(x).checked_add(by).ok_or(ExecError::Invariant(PAST_MAX))?;
    match v {
        v if v < 0 => Err(ExecError::Invariant(BELOW_ZERO)),
        v => u64::try_from(v).map_err(|_| ExecError::Invariant(PAST_MAX)),
    }
}

fn add32(x: u32, by: i64) -> Result<u32, ExecError> {
    let v = i64::from(x).checked_add(by).ok_or(ExecError::Invariant(PAST_MAX))?;
    match v {
        v if v < 0 => Err(ExecError::Invariant(BELOW_ZERO)),
        v => u32::try_from(v).map_err(|_| ExecError::Invariant(PAST_MAX)),
    }
}

/// The holder `(kind, id)`, all zero when absent.
pub fn holder<V: StateView + ?Sized>(view: &V, kind: u8, id: &B32) -> Result<PtdhHolder, ExecError> {
    typed::get(view, &keys::ptdh_holder(kind, id))
}

/// Changes holder `(kind, id)`'s `inKeys` by `by`, keeping a bound wallet's
/// bit in step with whether it holds any `in`.
fn in_keys(s: &mut dyn StateWrite, kind: u8, id: &B32, by: i64) -> Result<(), ExecError> {
    if by == 0 {
        return Ok(());
    }
    let mut h = holder(&*s, kind, id)?;
    let before = h.in_keys;
    h.in_keys = add32(before, by)?;
    let after = h.in_keys;
    put_holder(s, kind, id, &h)?;
    if (before == 0) != (after == 0) {
        super::mask::in_keys_changed(s, kind, id, after > 0)?;
    }
    Ok(())
}

/// Moves the grantee's `in` at vote key `(kind, id)` by `amount` and its
/// grant count by `grants` (In records only).
fn in_change(
    s: &mut dyn StateWrite,
    l: &Loaded,
    kind: u8,
    id: &B32,
    amount: i128,
    grants: i64,
) -> Result<(), ExecError> {
    let (hk, who) = (l.grant.grantee_kind, l.grant.grantee);
    match kind {
        UNLIMITED | ALL_DECISIONS => {
            let mut h = holder(&*s, hk, &who)?;
            let field = if kind == UNLIMITED { &mut h.in_u } else { &mut h.in_a };
            let before = *field;
            *field = add(before, amount)?;
            let after = *field;
            put_holder(s, hk, &who, &h)?;
            // inKeys counts 1 while inU, and 1 while inA, is above 0.
            match (before == 0, after == 0) {
                (true, false) => in_keys(s, hk, &who, 1),
                (false, true) => in_keys(s, hk, &who, -1),
                _ => Ok(()),
            }
        }
        WAVE | DECISION => {
            let k = keys::ptdh_in(hk, &who, kind, id);
            let existed = records::exists(&*s, &k)?;
            if !existed && (amount < 0 || grants < 0) {
                return Err(ExecError::Invariant(NO_IN));
            }
            let mut r = typed::get::<PtdhIn, _>(&*s, &k)?;
            r.amount = add(r.amount, amount)?;
            r.grants = add32(r.grants, grants)?;
            let gone = r.amount == 0 && r.grants == 0;
            match gone {
                true => records::remove(s, &k)?,
                false => typed::put(s, &k, &r)?,
            }
            match (existed, gone) {
                (false, false) => in_keys(s, hk, &who, 1),
                (true, true) => in_keys(s, hk, &who, -1),
                _ => Ok(()),
            }
        }
        _ => Err(ExecError::Invariant("a vote key of a reserved kind")),
    }
}

/// Moves the grantor's decision `out` at vote key `(kind, id)`: its live
/// amount by `amount`, its held amount by `held`, and (narrow keys only)
/// its grant count by `grants`. An Out at all zero leaves state and its
/// PtdhNarrowAt entry.
fn out_change(
    s: &mut dyn StateWrite,
    grantor: &B32,
    kind: u8,
    id: &B32,
    amount: i128,
    held: i128,
    grants: i64,
) -> Result<(), ExecError> {
    match kind {
        UNLIMITED | ALL_DECISIONS => {
            let mut h = holder(&*s, PRINCIPAL, grantor)?;
            if kind == UNLIMITED {
                h.out_u = add(h.out_u, amount)?;
                h.held_u = add(h.held_u, held)?;
            } else {
                h.out_a = add(h.out_a, amount)?;
                h.held_a = add(h.held_a, held)?;
            }
            put_holder(s, PRINCIPAL, grantor, &h)
        }
        WAVE | DECISION => {
            let k = keys::ptdh_out(grantor, kind, id);
            let mut o = typed::get_present::<PtdhOut, _>(&*s, &k, NO_OUT)?;
            o.amount = add(o.amount, amount)?;
            o.held = add(o.held, held)?;
            o.grants = add32(o.grants, grants)?;
            match o.amount == 0 && o.held == 0 && o.grants == 0 {
                true => {
                    records::remove(s, &k)?;
                    narrow_remove(s, grantor, o.narrow_index)
                }
                false => typed::put(s, &k, &o),
            }
        }
        _ => Err(ExecError::Invariant("a vote key of a reserved kind")),
    }
}

/// Removes entry `i` of the grantor's PtdhNarrowAt by swap with the last,
/// rewriting the moved key's `narrowIndex`. With no narrow key left,
/// `decPeak` is 0 (P65 section 3).
fn narrow_remove(s: &mut dyn StateWrite, grantor: &B32, i: u32) -> Result<(), ExecError> {
    let mut h = holder(&*s, PRINCIPAL, grantor)?;
    let last = h.narrow_keys.checked_sub(1).ok_or(ExecError::Invariant(BELOW_ZERO))?;
    if i != last {
        let moved = typed::get_present::<PtdhNarrowAt, _>(&*s, &keys::ptdh_narrow_at(grantor, last), NO_NARROW_AT)?;
        typed::put(s, &keys::ptdh_narrow_at(grantor, i), &moved)?;
        let mk = keys::ptdh_out(grantor, moved.kind, &moved.id);
        let mut mo = typed::get_present::<PtdhOut, _>(&*s, &mk, NO_OUT)?;
        mo.narrow_index = i;
        typed::put(s, &mk, &mo)?;
    }
    records::remove(s, &keys::ptdh_narrow_at(grantor, last))?;
    h.narrow_keys = last;
    if last == 0 {
        h.dec_peak = 0;
    }
    put_holder(s, PRINCIPAL, grantor, &h)
}

/// Moves the grantor's budget-family totals by `by`, once per family the
/// grant counts in.
fn budget_change(s: &mut dyn StateWrite, l: &Loaded, by: i128) -> Result<(), ExecError> {
    if !l.has_budget() || by == 0 {
        return Ok(());
    }
    let g = &l.grant.grantor;
    let mut h = holder(&*s, PRINCIPAL, g)?;
    if l.families.rep {
        h.out_rep = add(h.out_rep, by)?;
    }
    if l.families.nic {
        h.out_nic = add(h.out_nic, by)?;
    }
    if l.families.wave_rep {
        h.out_wave_rep = add(h.out_wave_rep, by)?;
    }
    put_holder(s, PRINCIPAL, g, &h)
}

/// An ending grant's `used` leaves the summary: its ratings become the
/// grantor's own (P65 section 7). The grant's own counts are zeroed, since
/// an ENDED grant is never live for RATING_SET's check 5 or PTDH_RATE.
fn used_leave(s: &mut dyn StateWrite, l: &mut Loaded) -> Result<(), ExecError> {
    let g = l.grant.grantor;
    let gr = &mut l.grant;
    if gr.used_rep == 0 && gr.used_nic == 0 && gr.used_wave_rep == 0 {
        return Ok(());
    }
    let mut h = holder(&*s, PRINCIPAL, &g)?;
    h.used_rep = add(h.used_rep, -i128::from(gr.used_rep))?;
    h.used_nic = add(h.used_nic, -i128::from(gr.used_nic))?;
    h.used_wave_rep = add(h.used_wave_rep, -i128::from(gr.used_wave_rep))?;
    (gr.used_rep, gr.used_nic, gr.used_wave_rep) = (0, 0, 0);
    put_holder(s, PRINCIPAL, &g, &h)
}

/// The decision side of an ACTIVE grant of amount `amount` leaves the
/// grantee's `in` and moves from live to held in the grantor's `out`; with
/// `ending`, the grant stops counting in each narrow key's grant counts.
fn votes_to_held(s: &mut dyn StateWrite, l: &Loaded, amount: u64, ending: bool) -> Result<(), ExecError> {
    let a = i128::from(amount);
    let grants = if ending { -1 } else { 0 };
    for (kind, id) in &l.keys {
        in_change(s, l, *kind, id, -a, grants)?;
        out_change(s, &l.grant.grantor, *kind, id, -a, a, grants)?;
    }
    Ok(())
}

/// The decision side of a PENDING grant of amount `amount` leaves the
/// grantor's live `out` at once; with `ending`, it stops counting in each
/// narrow key's grant count.
fn votes_leave(s: &mut dyn StateWrite, l: &Loaded, amount: u64, ending: bool) -> Result<(), ExecError> {
    let a = i128::from(amount);
    let grants = if ending { -1 } else { 0 };
    for (kind, id) in &l.keys {
        out_change(s, &l.grant.grantor, *kind, id, -a, 0, grants)?;
    }
    Ok(())
}

/// What `end` did to a grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// It left state at once.
    Deleted,
    /// It is ENDED with `held`, which its settle releases.
    Held,
}

/// Ends a PENDING or ACTIVE grant as a revoke and a lapse do (P65 sections
/// 7, 8 phase 1 and 10, PTDH_REVOKE), on TDH day `m`:
/// - PENDING, or no live decision side and no `held`: deleted with its
///   `out`, its budget share and its `used`;
/// - no live decision side (`votesEnded` 1) but `held`: its budget side
///   returns, and it is ENDED until its settle deletes it;
/// - ACTIVE with a live decision side: its `in` leaves per key, `amount`
///   moves to `held`, its budget side returns, and it is ENDED with
///   `settleDay = max(settleDay, D)` and a SETTLE entry.
///
/// VoteScan is read only in the last case, for D.
pub fn end(s: &mut dyn StateWrite, id: &B32, m: u32) -> Result<Ended, ExecError> {
    let mut l = load(&*s, id)?;
    end_loaded(s, &mut l, m)
}

fn end_loaded(s: &mut dyn StateWrite, l: &mut Loaded, m: u32) -> Result<Ended, ExecError> {
    let (status, amount) = (l.grant.status, l.grant.amount);
    if status != PENDING && status != ACTIVE {
        return Err(ExecError::Invariant("an ENDED grant ended again"));
    }
    let votes = l.votes_live();
    if l.deleted_by_end() {
        if votes {
            votes_leave(s, l, amount, true)?;
        }
        budget_change(s, l, -i128::from(amount))?;
        used_leave(s, l)?;
        delete_grant(s, &l.id)?;
        return Ok(Ended::Deleted);
    }
    budget_change(s, l, -i128::from(amount))?;
    used_leave(s, l)?;
    if votes {
        votes_to_held(s, l, amount, true)?;
        l.grant.held = add(l.grant.held, i128::from(amount))?;
        mark_settle(s, &mut l.grant, &l.id, m)?;
    }
    l.grant.amount = 0;
    l.grant.status = ENDED;
    typed::put(s, &keys::ptdh_grant(&l.id), &l.grant)?;
    Ok(Ended::Held)
}

/// Cuts a PENDING or ACTIVE grant by `cut`, `0 < cut <= amount`, in the
/// reduction of day `day` (P65 section 8, phase 2): its live `out` and the
/// budget totals fall by `cut`; an ACTIVE grant's `in` falls too, and `cut`
/// moves to `held` with a SETTLE entry; a PENDING grant's leaves at once.
/// A grant left at 0 then ends as a lapse ends it, which the result gives;
/// a grant with some amount left gives none.
pub fn cut(s: &mut dyn StateWrite, id: &B32, cut: u64, day: u32, m: u32) -> Result<Option<Ended>, ExecError> {
    let mut l = load(&*s, id)?;
    let (status, amount) = (l.grant.status, l.grant.amount);
    if (status != PENDING && status != ACTIVE) || cut == 0 || cut > amount {
        return Err(ExecError::Invariant("a cut outside a live grant's amount"));
    }
    let c = i128::from(cut);
    if l.votes_live() {
        match status {
            ACTIVE => {
                votes_to_held(s, &l, cut, false)?;
                l.grant.held = add(l.grant.held, c)?;
                mark_settle(s, &mut l.grant, id, m)?;
            }
            _ => votes_leave(s, &l, cut, false)?,
        }
    }
    budget_change(s, &l, -c)?;
    l.grant.amount = amount - cut;
    l.grant.cut_day = day;
    typed::put(s, &keys::ptdh_grant(id), &l.grant)?;
    match l.grant.amount {
        0 => end_loaded(s, &mut l, m).map(Some),
        _ => Ok(None),
    }
}

/// What the lent-vote cut did to a grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LentOutcome {
    /// ENDED, `votesEnded` 1, or no decision family: untouched.
    Skipped,
    /// No budget family: it ended as a lapse ends it.
    Ended(Ended),
    /// Its decision side ended and its budget side stays, `votesEnded` 1.
    VotesEnded,
}

/// A majority change's lent-vote cut of one grant (P65 section 8, phase 3),
/// on TDH day `m`. An ACTIVE grant's `in` leaves at once and its live
/// decision `out` moves to `held` with a SETTLE entry; a PENDING grant's
/// decision `out` leaves at once. A grant with a budget family keeps its
/// amount there with `votesEnded` 1, and no longer counts in its narrow
/// keys' grant counts; any other ends as a lapse ends it.
pub fn end_votes(s: &mut dyn StateWrite, id: &B32, m: u32) -> Result<LentOutcome, ExecError> {
    let mut l = load(&*s, id)?;
    if l.grant.status == ENDED || !l.votes_live() {
        return Ok(LentOutcome::Skipped);
    }
    if !l.has_budget() {
        return end_loaded(s, &mut l, m).map(LentOutcome::Ended);
    }
    let amount = l.grant.amount;
    match l.grant.status {
        ACTIVE => {
            votes_to_held(s, &l, amount, true)?;
            l.grant.held = add(l.grant.held, i128::from(amount))?;
            mark_settle(s, &mut l.grant, id, m)?;
        }
        _ => votes_leave(s, &l, amount, true)?,
    }
    l.grant.votes_ended = 1;
    typed::put(s, &keys::ptdh_grant(id), &l.grant)?;
    Ok(LentOutcome::VotesEnded)
}

/// The grant settle's activation (P65 section 8): a PENDING grant becomes
/// ACTIVE, and a live decision side adds its `in` under its grantee, with
/// `inU`, `inA`, `inKeys` and a bound wallet's mask bit.
pub fn activate(s: &mut dyn StateWrite, id: &B32) -> Result<(), ExecError> {
    let mut l = load(&*s, id)?;
    if l.grant.status != PENDING {
        return Err(ExecError::Invariant("an activation of a grant that is not PENDING"));
    }
    if l.votes_live() {
        let a = i128::from(l.grant.amount);
        for (kind, key) in &l.keys {
            in_change(s, &l, *kind, key, a, 1)?;
        }
    }
    l.grant.status = ACTIVE;
    typed::put(s, &keys::ptdh_grant(id), &l.grant)
}

/// The grant settle's release (P65 section 8): `held` leaves the grantor's
/// decision `out`, from the scope's decision keys whatever `votesEnded`
/// holds, and is cleared; an ENDED grant then leaves state, which the
/// result says.
pub fn release(s: &mut dyn StateWrite, id: &B32) -> Result<bool, ExecError> {
    let mut l = load(&*s, id)?;
    let h = i128::from(l.grant.held);
    if h == 0 {
        return Err(ExecError::Invariant("a release of a grant with nothing held"));
    }
    for (kind, key) in &l.keys {
        out_change(s, &l.grant.grantor, *kind, key, 0, -h, 0)?;
    }
    l.grant.held = 0;
    match l.grant.status {
        ENDED => delete_grant(s, id).map(|()| true),
        _ => typed::put(s, &keys::ptdh_grant(id), &l.grant).map(|()| false),
    }
}

/// Deletes grant `id` (P65 section 3, "ENDED grants"): its scope's `refs`
/// falls (the scope leaves at 0), it leaves PtdhGrantAt by swap and
/// PtdhByGrantee, `grantsOut` falls, and a grantor at 0 leaves
/// PtdhGrantorAt by swap. Every cursor walking a list it leaves is clamped
/// to the list's new length: PtdhReduce's and the lent cut's over the
/// grantor's grants, PtdhScan's over the grantors. Its `out`, `in`,
/// budget share and `used` must already be gone.
pub fn delete_grant(s: &mut dyn StateWrite, id: &B32) -> Result<(), ExecError> {
    let g = typed::get_present::<PtdhGrant, _>(&*s, &keys::ptdh_grant(id), NO_GRANT)?;
    let grantor = g.grantor;
    // A scope is stored once for every grant that names it.
    let sk = keys::ptdh_scope(&g.scope_id);
    let mut scope = typed::get_present::<PtdhScope, _>(&*s, &sk, NO_SCOPE)?;
    scope.refs = add32(scope.refs, -1)?;
    match scope.refs {
        0 => records::remove(s, &sk)?,
        _ => typed::put(s, &sk, &scope)?,
    }
    // Swap removal keeps PtdhGrantAt dense, so grantsOut stays its length.
    let mut h = holder(&*s, PRINCIPAL, &grantor)?;
    let last = h.grants_out.checked_sub(1).ok_or(ExecError::Invariant(BELOW_ZERO))?;
    if g.list_index != last {
        let moved = typed::get_present::<PtdhGrantAt, _>(&*s, &keys::ptdh_grant_at(&grantor, last), NO_GRANT_AT)?;
        typed::put(s, &keys::ptdh_grant_at(&grantor, g.list_index), &moved)?;
        let mk = keys::ptdh_grant(&moved.grant_id);
        let mut mg = typed::get_present::<PtdhGrant, _>(&*s, &mk, NO_GRANT)?;
        mg.list_index = g.list_index;
        typed::put(s, &mk, &mg)?;
    }
    records::remove(s, &keys::ptdh_grant_at(&grantor, last))?;
    records::remove(s, &keys::ptdh_by_grantee(g.grantee_kind, &g.grantee, id))?;
    records::remove(s, &keys::ptdh_grant(id))?;
    h.grants_out = last;
    clamp_grant_cursors(s, &grantor, last)?;
    if last == 0 {
        grantor_leave(s, h.grantor_at)?;
        // A holder that stays (it still holds held amounts or in) keeps no
        // stale index into the list it left (P65 section 3, "ENDED grants").
        h.grantor_at = 0;
    }
    put_holder(s, PRINCIPAL, &grantor, &h)
}

/// Clamps the cursors that walk `grantor`'s PtdhGrantAt to `len`: a
/// PtdhReduce naming it, and the lent cut's `lentNext` while the queue's
/// head entry names it. The sentinel is never clamped.
fn clamp_grant_cursors(s: &mut dyn StateWrite, grantor: &B32, len: u32) -> Result<(), ExecError> {
    let rk = keys::ptdh_reduce();
    if records::exists(&*s, &rk)? {
        let mut red = typed::get::<PtdhReduce, _>(&*s, &rk)?;
        if red.grantor == *grantor && red.next > len {
            red.next = len;
            typed::put(s, &rk, &red)?;
        }
    }
    let sk = keys::ptdh_scan();
    let mut sc = typed::get::<PtdhScan, _>(&*s, &sk)?;
    if sc.lent_next != LENT_NEXT_NONE && sc.lent_next > len {
        let lc = typed::get::<LentCut, _>(&*s, &keys::lent_cut())?;
        let at = typed::get::<LentCutAt, _>(&*s, &keys::lent_cut_at(lc.head))?;
        if at.p == *grantor {
            sc.lent_next = len;
            typed::put(s, &sk, &sc)?;
        }
    }
    Ok(())
}

/// Removes entry `i` of PtdhGrantorAt by swap, rewriting the moved
/// grantor's `grantorAt` and clamping phase 2's cursor.
fn grantor_leave(s: &mut dyn StateWrite, i: u32) -> Result<(), ExecError> {
    let sk = keys::ptdh_scan();
    let mut sc = typed::get::<PtdhScan, _>(&*s, &sk)?;
    let last = sc.grantors.checked_sub(1).ok_or(ExecError::Invariant(BELOW_ZERO))?;
    if i != last {
        let moved = typed::get_present::<PtdhGrantorAt, _>(&*s, &keys::ptdh_grantor_at(last), NO_GRANTOR_AT)?;
        typed::put(s, &keys::ptdh_grantor_at(i), &moved)?;
        let mut mh = holder(&*s, PRINCIPAL, &moved.grantor)?;
        mh.grantor_at = i;
        put_holder(s, PRINCIPAL, &moved.grantor, &mh)?;
    }
    records::remove(s, &keys::ptdh_grantor_at(last))?;
    sc.grantors = last;
    sc.next = sc.next.min(last);
    typed::put(s, &sk, &sc)
}
