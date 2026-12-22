//! Merges (CHAIN-SPEC 5.7, "Merges"): MERGE_WORK runs the rest of a merge
//! as system work after the binding step and before the rating scan, one
//! unit at a time.
//!
//! Step 1, the bindings, runs inside the rule that starts the merge
//! (`rule`). Then, from `MergeWork = (q, p, N, stage, matter, next)`:
//! 2. one unit: q's balance is added to p's;
//! 3. one unit per GRANT number of q: an ACTIVE grant is revoked as
//!    CAPABILITY_REVOKE revokes one; under a rule set with messaging
//!    devices (`Rules::devices`) that includes deleting the revoked key's
//!    MlsDevice record when present, one read more (`unit_under`), so q's
//!    device records do not outlive their keys; then one unit deletes q's
//!    payout routes and its AccountPolicy and FeeSpend records, since q no
//!    longer acts;
//! 4. q's ratings given, one unit each, REP then NIC, each from q's last:
//!    it leaves q's list and is added to p's rating of the same target, a
//!    new one keeping q's `updatedHeight`; one whose target is p or one of
//!    p's aliases is deleted;
//! 5. p's ratings, one unit each, REP then NIC, walking down: one whose
//!    target is q or one of q's aliases is deleted; then one unit gives
//!    p's `mergedFrom` q and q's own aliases, one level deep. `next` 0
//!    means a matter's walk has not started: its first unit waits for a
//!    reduction of p's ratings of the matter and only then takes p's
//!    count, so the walk never reads past the list's end, and the unit
//!    that lowers `next` to 0, or a first unit that finds no rating,
//!    moves on to the next matter;
//! 6. q's unvested buckets stay under q (section 7; no unit);
//! 7. one unit: q's handle becomes RESERVED until block time +
//!    `handleCooldownMs`, with its HANDLE_COOLDOWN_END item, its `handle`
//!    is cleared and its Profile deleted;
//! 8. one unit: q is MERGED, its `mergedFrom` empty, each principal it
//!    named gets `mergedInto` p, and MergeWork is deleted.
//!
//! A unit of step 4, or a matter's first unit of step 5, waits while a
//! reduction of p's or q's ratings of its matter, begun before the merge,
//! is still under way; no reduction of p starts while MergeWork names it
//! (5.6). Moving to the next step or matter costs nothing.
//!
//! After a merge, every read of p's REP or NIC total sums p's own and each
//! `mergedFrom` entry's (`handlers::proposal`); a RATING_SET whose target
//! is MERGING or MERGED passes only when it lowers the rating's size, else
//! 0x210C (`lowers`); and credits the chain makes to q go to its
//! `mergedInto` (`credit_holder`).
//!
//! **Rule version 10's merges** (P61, "Identity merges", `Form::Native`)
//! run the same units from `MergeWork[p]`, the family's keyed form
//! (`crate::merges`), with the section's changes, unit by unit:
//! - stage 2 moves q's leftover `Balance[PRINCIPAL q]` whole to the address
//!   account of q's anchor wallet, never to p (rule version 7's balance
//!   rule), 5,500 RU and 1,000 more when it moves; q holds no claimable
//!   under native membership. The anchor is never zero; were it, the
//!   leftover would stay and the unit still count, never halting;
//! - with P65's row (`Form::Native`'s `p65`, the P65 unit's price) stage
//!   3's routes unit reads q's PtdhHolder, and when q's `grantsOut` is
//!   above 0 the P65 walk follows at stage 3, `matter` 1 (`P65_WALK`): each
//!   unit takes c = min(`next`, `grantsOut`), ends the grant at q's
//!   PtdhGrantAt c - 1 as PTDH_REVOKE ends one (`ptdh::end::end_grant_at`;
//!   an ENDED grant is read and left) and sets `next` = c - 1; the unit
//!   that leaves `next` at 0, or finds c at 0, moves to stage 4. Each is
//!   priced at the P65 unit's price, fixed before it runs;
//! - stage 4 walks matters 1, 2 and 3, the REP of waves; at matter 3 it
//!   reads the wave's record (500 more) and deletes q's rating of a wave
//!   whose controller is p or an entry of p's `mergedFrom`;
//! - stage 5 walks matters 1, 2 and 3; at matter 3 it reads the wave's
//!   record, inside the rating read's 3,000, and deletes p's rating of a
//!   wave whose controller is q or an entry of q's `mergedFrom`;
//! - stage 5's first unit of a matter that finds p with no rating is a
//!   unit, 3,000 RU, not free;
//! - stage 7 walks q's 64 statement slots, one unit a slot, 3,500 RU,
//!   before its handle unit;
//! - stage 8 deletes the keyed record; its caller ends the reserve.
//!
//! The section's units never wait (5.7's item 13): handler check 2 found no
//! reduction of p or q, and the rating scan's hook passes over every rater
//! a keyed merge names (`ratings::scan`, `merges::queue`), so none starts
//! while the merge runs. Rule set L's units keep 5.7's wait.

use chain_state::keys::{self, HolderKind};
use chain_state::queue;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{B32, ZERO32};

use super::{cost, MergeUnit, Moved, Note};
use crate::error::ExecError;
use crate::handlers::grant;
use crate::handlers::handle::handle_key;
use crate::items;
use crate::money;
use crate::numbers;
use crate::ratings::lists::{self, RatingKey, NIC, REP, WAVE_REP};
use crate::typed::{
    self, Capability, Handle, MergeWork, MergeWorkKeyed, Principal, RaterBudget, Rating, RatingAt, RatingReduce,
    RatingTotal, SessionKey, Wave,
};

/// MERGE_WORK's work in RU (5.7, "Cost").
///
/// Rule version 10's units measured by cost_bench on a lanes box (29 Nov,
/// medians of nine, 1.87 ns a RU at the box's secp256k1 recovery), each
/// unit's RU at that rate against its price: stage 2 with a leftover 7,140
/// (6,500); the routes 3,900 (5,000); a rating moved 12,560 (22,000), of a
/// wave 14,410 (22,500); p's rating read 2,570 (3,000); a matter with no
/// rating 3,190 (3,000); the aliases, eight, 5,740 (5,000); a statement
/// slot 2,250 (3,500); the handle 6,270 (15,700); the close with eight
/// aliases 11,990 (25,000). Three small units run up to 15% over their
/// price, each its record's read and keyed write about half its time; for
/// the re-derivation of the units (milestone 2).
pub mod work {
    pub const BALANCE: u64 = 5_000;
    pub const GRANT_READ: u64 = 3_000;
    pub const GRANT_REVOKE: u64 = 15_700;
    pub const ROUTES: u64 = 5_000;
    /// Under the validator seat (rule version 12), step 3's read of q's
    /// ValidatorSeat, and its deletion when q has one.
    pub const SEAT_READ: u64 = 3_000;
    pub const SEAT_DELETE: u64 = 2_500;
    /// A rating moved or deleted.
    pub const RATING: u64 = 22_000;
    pub const RATING_READ: u64 = 3_000;
    pub const ALIASES: u64 = 5_000;
    pub const HANDLE: u64 = 15_700;
    pub const CLOSE: u64 = 5_000;
    /// P61, identity merges (rule version 10): stage 2, 5.7's 5,000 with q's
    /// Principal read for its anchor in place of the claimable's, and 1,000
    /// more when it moves a leftover, the ADDRESS number's lookup and
    /// assignment.
    pub const LEFTOVER: u64 = 5_500;
    pub const LEFTOVER_NUMBER: u64 = 1_000;
    /// Stage 4 at matter 3: the wave's record read.
    pub const WAVE_READ: u64 = 500;
    /// Stage 7's statement slot: 1,000 to read and 2,500 to delete (the
    /// catalogue's A.7).
    pub const STATEMENT_SLOT: u64 = 3_500;
    /// The MERGE_WORK step's clearing unit (P61, "Merges the chain
    /// finishes"): a place of the chain's queue whose merge has ended, or
    /// is another's, deleted and `head` raised.
    pub const CLEARING: u64 = 5_000;
}

/// Stage 3's `matter` while the P65 walk runs (P61, 5.7's item 7).
pub const P65_WALK: u8 = 1;

/// GRANT numbers' kind (1.6).
const GRANT_NUMBER: u8 = numbers::kind::GRANT;

/// Which merge's record a unit runs from, and which rules it follows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Form {
    /// Rule set L's singleton MergeWork and 5.7's units.
    L,
    /// Rule version 10's MergeWork keyed by `into` (P61, "Identity
    /// merges"), with the section's changes: `rec`, the record as it stood
    /// when the unit started, whose reserve fields each write keeps; `p65`,
    /// in a rule set with P65's row, the P65 unit's price
    /// (`chain_tx::merges::p65_unit`), which also turns the P65 walk on.
    Native { rec: Box<MergeWorkKeyed>, p65: Option<u64> },
}

/// Where a credit the chain makes to principal q goes (5.7): once q's
/// `mergedInto` is set the credit goes there, and on again while that
/// one's is set. Until a merge's step 8 a principal merged earlier into q
/// still names q, so a credit takes two steps at most.
/// Each `mergedInto` names a principal: one with no record stops the
/// block rather than take the credit.
pub fn credit_holder<V: StateView + ?Sized>(view: &V, q: &B32) -> Result<B32, ExecError> {
    let mut q = *q;
    for step in 0..3 {
        let k = keys::principal(&q);
        let into = if step == 0 {
            typed::get::<Principal, _>(view, &k)?
        } else {
            typed::get_present::<Principal, _>(view, &k, "a mergedInto that names no principal")?
        }
        .merged_into;
        if into == ZERO32 {
            return Ok(q);
        }
        q = into;
    }
    Err(ExecError::Invariant("a credit past two steps of mergedInto"))
}

/// p's total of a matter and category as (sum, raters): `RatingTotal` of
/// p and of each entry of p's `mergedFrom`, summed, zero where absent.
/// Returns the entries read beside p's own, each one more read.
pub fn total<V: StateView + ?Sized>(
    view: &V,
    target_kind: u8,
    p: &B32,
    matter: u8,
    category: &B32,
) -> Result<((i128, u64), u64), ExecError> {
    let merged = typed::get::<Principal, _>(view, &keys::principal(p))?.merged_from;
    let (mut sum, mut raters) = (0i128, 0u64);
    for t in core::iter::once(p).chain(&merged) {
        let r = typed::get::<RatingTotal, _>(view, &keys::rating_total(target_kind, t, matter, category))?;
        sum = sum.checked_add(r.sum).ok_or(ExecError::Invariant("a total past int128"))?;
        raters = raters.checked_add(r.raters).ok_or(ExecError::Invariant("a raters count past 2^64"))?;
    }
    Ok(((sum, raters), merged.len() as u64))
}

/// Whether a RATING_SET of a MERGING or MERGED target may pass: only one
/// that lowers the rating's size, from `old` to `new`.
pub fn lowers(old: i64, new: i64) -> bool {
    new.unsigned_abs() < old.unsigned_abs()
}

fn principal(s: &dyn StateWrite, p: &B32) -> Result<Principal, ExecError> {
    typed::get::<Principal, _>(s, &keys::principal(p))
}

fn put_principal(s: &mut dyn StateWrite, p: &B32, pr: &Principal) -> Result<(), ExecError> {
    typed::put(s, &keys::principal(p), pr)
}

/// Writes `mw` back where `form` keeps it: the singleton, or the keyed
/// record with its reserve fields as they stood.
fn put_work(s: &mut dyn StateWrite, form: &Form, mw: &MergeWork) -> Result<(), ExecError> {
    match form {
        Form::L => typed::put(s, &keys::merge_work(), mw),
        Form::Native { rec, .. } => typed::put(s, &keys::merge_work_of(&mw.into), &rec.with(mw)),
    }
}

/// Deletes the merge's record: the merge has ended.
fn remove_work(s: &mut dyn StateWrite, form: &Form, mw: &MergeWork) -> Result<(), ExecError> {
    match form {
        Form::L => Ok(records::remove(s, &keys::merge_work())?),
        Form::Native { .. } => Ok(records::remove(s, &keys::merge_work_of(&mw.into))?),
    }
}

/// Whether a reduction of one of `who`'s ratings of `matter` is under way.
fn reducing(s: &dyn StateWrite, matter: u8, who: &[B32]) -> Result<bool, ExecError> {
    let rk = keys::rating_reduce();
    if !records::exists(s, &rk)? {
        return Ok(false);
    }
    let r = typed::get::<RatingReduce, _>(s, &rk)?;
    Ok(r.matter == matter && who.contains(&r.rater))
}

fn count(s: &dyn StateWrite, rater: &B32, matter: u8) -> Result<u32, ExecError> {
    Ok(typed::get::<RaterBudget, _>(s, &keys::rater_budget(rater, matter))?.count)
}

/// Step 4's unit: q's last rating of matter m leaves q's list; unless it
/// names p or one of p's aliases, it is added to p's rating. With
/// `by_controller` (rule version 10's matter 3, a wave's REP) a rating names
/// no principal: it is deleted when the wave's `controller` is p or one of
/// p's aliases, since a wave's controller cannot rate its own wave (0x2701).
fn move_rating(
    s: &mut dyn StateWrite,
    q: &B32,
    p: &B32,
    m: u8,
    aliases: &[B32],
    by_controller: bool,
) -> Result<Moved, ExecError> {
    let i = count(&*s, q, m)?.checked_sub(1).ok_or(ExecError::Invariant("a rating list with nothing left"))?;
    let at = typed::get::<RatingAt, _>(&*s, &keys::rating_at(q, m, i))?;
    let k = RatingKey { rater: *q, matter: m, target_kind: at.target_kind, target: at.target, category: at.category };
    let r = typed::get::<Rating, _>(&*s, &k.rating())?;
    lists::reduce_one(s, q, m, i, 0, 1)?;
    let names_p = if by_controller {
        aliases.contains(&typed::get::<Wave, _>(&*s, &keys::wave(&at.target))?.controller)
    } else {
        at.target_kind == chain_tx::ops::TARGET_PRINCIPAL && aliases.contains(&at.target)
    };
    if names_p {
        return Ok(Moved::Deleted);
    }
    let pk = RatingKey { rater: *p, ..k };
    if !records::exists(&*s, &pk.rating())? {
        lists::set(s, &pk, r.value, r.updated_height, &ZERO32)?;
        return Ok(Moved::Moved);
    }
    let mine = typed::get::<Rating, _>(&*s, &pk.rating())?;
    // The sum, as the reference adds them. Step 6 bounds every rating by
    // maxVoteAbs (2^53 - 1) and a reduction only shrinks one, so a merged
    // rating sums at most 1 + maxMergedAliases of them, below 2^57: an
    // int64 past that is a broken invariant, not a rule.
    let sum = mine.value.checked_add(r.value).ok_or(ExecError::Invariant("a merged rating past int64"))?;
    lists::set(s, &pk, sum, mine.updated_height, &mine.via_grant)?;
    Ok(Moved::Added)
}

/// One unit or free step of MERGE_WORK at block time `now`, under a rule
/// set without messaging devices. Returns its RU and what it did, or
/// `None` when the unit waits for a reduction.
///
/// Balances and claimables move in the currency `cur`. `seat` is whether
/// the rule set runs the validator seat (`Rules::validator_seat`, rule
/// version 12): then step 3 deletes q's seat with its AccountPolicy, and
/// before it reads nothing for it.
pub fn unit(
    s: &mut dyn StateWrite,
    mw: MergeWork,
    now: u64,
    height: u64,
    cooldown_ms: u64,
    cur: &B32,
    seat: bool,
) -> Result<Option<(u64, Option<MergeUnit>)>, ExecError> {
    unit_in(s, mw, &Form::L, now, height, cooldown_ms, cur, seat, None)
}

/// `unit` under a rule set with messaging devices or not (`unit_in`'s
/// `devices`), rule set L's form: the system step's (`step_under`).
#[allow(clippy::too_many_arguments)]
pub fn unit_under(
    s: &mut dyn StateWrite,
    mw: MergeWork,
    now: u64,
    height: u64,
    cooldown_ms: u64,
    cur: &B32,
    seat: bool,
    devices: Option<u64>,
) -> Result<Option<(u64, Option<MergeUnit>)>, ExecError> {
    unit_in(s, mw, &Form::L, now, height, cooldown_ms, cur, seat, devices)
}

/// `unit` for a merge of either form (`Form`): rule set L's singleton, or
/// rule version 10's keyed record, whose units the section changes (the
/// module's text). A free step returns 0 RU; under `Form::Native` every
/// unit costs more than 0. `seat` as `unit` takes it, for either form: the
/// routes unit's read and deletion of q's seat are 5.7's step 3 wherever a
/// rule set runs the validator seat.
///
/// `devices` is the rule set's present read price when it has messaging
/// devices (P61 "Messaging devices and records", rule version 18,
/// proposed; `Rules::devices`), `None` when it has none. With devices,
/// step 3's revocation of a grant whose key is ACTIVE under it also deletes
/// the key's MlsDevice record when present, as CAPABILITY_REVOKE does
/// (`handlers::devices::end_with_key`), and a revoking unit costs that read
/// more: 3,000 + 19,400 (the draft rules in
/// draft B).
#[allow(clippy::too_many_arguments)]
pub fn unit_in(
    s: &mut dyn StateWrite,
    mw: MergeWork,
    form: &Form,
    now: u64,
    height: u64,
    cooldown_ms: u64,
    cur: &B32,
    seat: bool,
    devices: Option<u64>,
) -> Result<Option<(u64, Option<MergeUnit>)>, ExecError> {
    let (q, p) = (mw.from, mw.into);
    let (native, p65) = match form {
        Form::L => (false, None),
        Form::Native { p65, .. } => (true, *p65),
    };
    match mw.stage {
        2 if native => {
            // P61: q's leftover goes whole to its anchor wallet's address
            // account, whose first credit assigns its ADDRESS number; q holds
            // no claimable under native membership.
            let amount = money::balance(&*s, HolderKind::Principal, &q, cur)?;
            let mut ru = work::LEFTOVER;
            let mut moved = 0;
            if amount != 0 {
                // Never zero (1.14's create and remove rules, 4.7's rule 2);
                // should a later rule leave it zero, the leftover stays in
                // `Balance[PRINCIPAL q]` and the unit still counts: it never
                // halts the block.
                let anchor = principal(&*s, &q)?.anchor;
                if anchor != [0; 20] {
                    money::debit(s, HolderKind::Principal, &q, cur, amount)?;
                    money::credit_unbound(s, &anchor, cur, amount, height)?;
                    ru += work::LEFTOVER_NUMBER;
                    moved = amount;
                }
            }
            put_work(s, form, &MergeWork { stage: 3, next: 1, ..mw })?;
            Ok(Some((ru, Some(MergeUnit::Balance(moved)))))
        }
        2 => {
            let amount = money::balance(&*s, HolderKind::Principal, &q, cur)?;
            if amount != 0 {
                money::debit(s, HolderKind::Principal, &q, cur, amount)?;
                money::credit(s, HolderKind::Principal, &p, cur, amount)?;
            }
            // 1.13: q's claimable joins p's, with q's record read.
            let moved = crate::delivery::move_claimable(s, &q, &p, cur)?;
            put_work(s, form, &MergeWork { stage: 3, next: 1, ..mw })?;
            Ok(Some((work::BALANCE + moved, Some(MergeUnit::Balance(amount)))))
        }
        3 if native && mw.matter == P65_WALK => {
            // P61, 5.7's item 7: the P65 walk, down from q's `grantsOut` at
            // the routes unit, clamped to the list as it stands now.
            let price = p65.ok_or(ExecError::Invariant("a P65 walk under a rule set without P65's row"))?;
            let c = mw.next.min(u64::from(crate::ptdh::end::grants_out(&*s, &q)?));
            let (mut index, mut ended) = (None, false);
            if c > 0 {
                let i = u32::try_from(c - 1).map_err(|_| ExecError::Invariant("a grant index past 2^32"))?;
                match crate::ptdh::end::end_grant_at(s, &q, i)? {
                    crate::ptdh::end::Step::Beyond => return Err(ExecError::Invariant("a P65 walk past grantsOut")),
                    crate::ptdh::end::Step::Skipped => {}
                    crate::ptdh::end::Step::Ended(_) => ended = true,
                }
                index = Some(i);
            }
            let next = c.saturating_sub(1);
            let moved =
                if next == 0 { MergeWork { stage: 4, matter: REP, next: 0, ..mw } } else { MergeWork { next, ..mw } };
            put_work(s, form, &moved)?;
            Ok(Some((price, Some(MergeUnit::PtdhGrant { index, ended }))))
        }
        3 => {
            if mw.next < numbers::next(&*s, GRANT_NUMBER, &q)? {
                let gid = numbers::id_of(&*s, GRANT_NUMBER, &q, mw.next)?;
                put_work(s, form, &MergeWork { next: mw.next + 1, ..mw })?;
                let gk = keys::capability(&gid);
                let g = typed::get::<Capability, _>(&*s, &gk)?;
                if !records::exists(&*s, &gk)? || g.status != Capability::ACTIVE {
                    return Ok(Some((work::GRANT_READ, Some(MergeUnit::Grant { grant: gid, revoked: false }))));
                }
                let version = g.version.checked_add(1).ok_or(ExecError::Invariant("a grant's version past 2^32"))?;
                // Messaging devices: whether the revocation revokes the
                // key, read before it does.
                let (grantor, grantee) = (g.grantor, g.grantee);
                let ends_key = devices.is_some() && {
                    let key = typed::get::<SessionKey, _>(&*s, &keys::session_key(&grantor, &grantee))?;
                    key.status == SessionKey::ACTIVE && key.grant_id == gid
                };
                grant::revoke_grant(s, &gid, Capability { version, ..g }, height, now)?;
                if ends_key {
                    crate::handlers::devices::end_with_key(s, &grantor, &grantee)?;
                }
                return Ok(Some((
                    work::GRANT_READ + work::GRANT_REVOKE + devices.unwrap_or(0),
                    Some(MergeUnit::Grant { grant: gid, revoked: true }),
                )));
            }
            // q's default route, and the route of each key its
            // authorization names (8.1). Then that authorization ends:
            // each key it names is DROPPED on the block's day, and q leaves
            // the candidate list.
            records::remove(s, &keys::payout_route(&q, &ZERO32))?;
            let day =
                u32::try_from(now / chain_tx::rules::DAY_MS).map_err(|_| ExecError::Invariant("a day past 2^32"))?;
            for kid in crate::consensus::auth::end_authorization(s, &q, day)? {
                records::remove(s, &keys::payout_route(&q, &kid))?;
            }
            // q no longer acts: its policy and fee allowance go with its
            // routes, and under the validator seat (rule version
            // 12) its seat with its policy. A plain remove: q is a MERGING
            // identity, never an address word. The gated wallet-rules check
            // is listed for rule version 12, with the rules threaded through
            // the merge units.
            records::remove(s, &keys::account_policy(&q))?;
            records::remove(s, &keys::fee_spend(&q))?;
            let seat_ru = match seat {
                true if crate::validator_seat::gone(s, &q)? => work::SEAT_READ + work::SEAT_DELETE,
                true => work::SEAT_READ,
                false => 0,
            };
            // P61, 5.7's item 7: with P65's row the routes unit reads q's
            // PtdhHolder, inside its price, and the P65 walk follows while q
            // gave grants.
            let grants_out = match p65 {
                Some(_) => u64::from(crate::ptdh::end::grants_out(&*s, &q)?),
                None => 0,
            };
            let after = match grants_out {
                0 => MergeWork { stage: 4, matter: REP, next: 0, ..mw },
                n => MergeWork { stage: 3, matter: P65_WALK, next: n, ..mw },
            };
            put_work(s, form, &after)?;
            Ok(Some((work::ROUTES + seat_ru, Some(MergeUnit::Routes))))
        }
        4 => {
            let m = mw.matter;
            if count(&*s, &q, m)? != 0 {
                // Rule set L's wait; rule version 10's units never wait.
                if !native && reducing(&*s, m, &[p, q])? {
                    return Ok(None);
                }
                let mut aliases = vec![p];
                aliases.extend(principal(&*s, &p)?.merged_from);
                let wave = native && m == WAVE_REP;
                let what = move_rating(s, &q, &p, m, &aliases, wave)?;
                let ru = if wave { work::RATING + work::WAVE_READ } else { work::RATING };
                return Ok(Some((ru, Some(MergeUnit::Rating { matter: m, what }))));
            }
            // Rule set L walks REP and NIC; rule version 10 the REP of waves
            // too (1.15).
            let after = match m {
                REP => Some(NIC),
                NIC if native => Some(WAVE_REP),
                _ => None,
            };
            match after {
                Some(next_matter) => put_work(s, form, &MergeWork { matter: next_matter, ..mw })?,
                // Step 5 takes p's count only at each matter's first unit.
                None => put_work(s, form, &MergeWork { stage: 5, matter: REP, next: 0, ..mw })?,
            }
            Ok(Some((0, None)))
        }
        5 => {
            let m = mw.matter;
            // Rule set L walks REP and NIC; rule version 10 the REP of waves
            // too, deleting p's ratings of waves q or q's aliases control.
            if m == REP || m == NIC || (native && m == WAVE_REP) {
                let after = match m {
                    REP => NIC,
                    NIC if native => WAVE_REP,
                    _ => 0,
                };
                let mut next = mw.next;
                if next == 0 {
                    // The matter's first unit: under rule set L it waits
                    // for a reduction of p's ratings of the matter, begun
                    // before the merge, and only then takes p's count.
                    if !native && reducing(&*s, m, &[p])? {
                        return Ok(None);
                    }
                    next = u64::from(count(&*s, &p, m)?);
                    if next == 0 {
                        // Rule set L: free, it moves the matter on and is
                        // not the block's first unit. Rule version
                        // 10: a unit, a rating read's price.
                        put_work(s, form, &MergeWork { matter: after, ..mw })?;
                        let ru = if native { work::RATING_READ } else { 0 };
                        return Ok(Some((ru, Some(MergeUnit::EmptyWalk { matter: m }))));
                    }
                }
                let i = next - 1;
                // The unit that lowers `next` to 0 moves the matter on, so
                // a walk never rests at 0.
                let moved =
                    if i == 0 { MergeWork { matter: after, next: 0, ..mw } } else { MergeWork { next: i, ..mw } };
                put_work(s, form, &moved)?;
                let index = u32::try_from(i).map_err(|_| ExecError::Invariant("a rating index past 2^32"))?;
                let at = typed::get_present::<RatingAt, _>(&*s, &keys::rating_at(&p, m, index), "p's rating at next")?;
                let mut theirs = vec![q];
                theirs.extend(principal(&*s, &q)?.merged_from);
                // At matter 3 the wave's controller, its Wave read inside
                // the rating read's 3,000.
                let names_q = match m {
                    WAVE_REP => theirs.contains(&typed::get::<Wave, _>(&*s, &keys::wave(&at.target))?.controller),
                    _ => at.target_kind == chain_tx::ops::TARGET_PRINCIPAL && theirs.contains(&at.target),
                };
                if names_q {
                    lists::reduce_one(s, &p, m, index, 0, 1)?;
                    let unit = MergeUnit::OwnRating { matter: m, index, deleted: Some(at.target) };
                    return Ok(Some((work::RATING_READ + work::RATING, Some(unit))));
                }
                return Ok(Some((work::RATING_READ, Some(MergeUnit::OwnRating { matter: m, index, deleted: None }))));
            }
            let (pp, qq) = (principal(&*s, &p)?, principal(&*s, &q)?);
            let mut aliases = pp.merged_from.clone();
            aliases.push(q);
            aliases.extend(qq.merged_from.iter().copied());
            put_principal(s, &p, &Principal { merged_from: aliases.clone(), ..pp })?;
            put_work(s, form, &MergeWork { stage: 7, matter: 0, next: 0, ..mw })?;
            Ok(Some((work::ALIASES, Some(MergeUnit::MergedFrom(aliases)))))
        }
        7 => {
            // Rule version 10: q's statement slots, one unit a slot, before
            // the handle unit; a unit that finds `next` 0 sets it to 1 first.
            let slot = mw.next.max(1);
            if native && slot <= chain_tx::merges::STATEMENT_SLOTS {
                let n = u8::try_from(slot).map_err(|_| ExecError::Invariant("a statement slot past 255"))?;
                let sk = keys::statement(&q, &chain_tx::statements::statement_id(&q, n));
                let deleted = records::exists(&*s, &sk)?;
                if deleted {
                    records::remove(s, &sk)?;
                }
                put_work(s, form, &MergeWork { next: slot + 1, ..mw })?;
                return Ok(Some((work::STATEMENT_SLOT, Some(MergeUnit::Statement { slot: n, deleted }))));
            }
            let qq = principal(&*s, &q)?;
            if !qq.handle.is_empty() {
                let until = now.checked_add(cooldown_ms).ok_or(ExecError::Invariant("a cooldown past 2^64 ms"))?;
                let h = Handle { principal_id: ZERO32, status: Handle::RESERVED, since: now, reserved_until: until };
                typed::put(s, &handle_key(&qq.handle)?, &h)?;
                queue::add(s, queue::EXPIRY, now, items::cooldown_end(&qq.handle, until))?;
            }
            records::remove(s, &keys::profile(&q))?;
            let handle = qq.handle.clone();
            put_principal(s, &q, &Principal { handle: String::new(), ..qq })?;
            put_work(s, form, &MergeWork { stage: 8, ..mw })?;
            Ok(Some((work::HANDLE, Some(MergeUnit::Handle(handle)))))
        }
        8 => {
            let qq = principal(&*s, &q)?;
            for a in &qq.merged_from {
                let pa = principal(&*s, a)?;
                put_principal(s, a, &Principal { merged_into: p, ..pa })?;
            }
            let n = qq.merged_from.len() as u64;
            put_principal(s, &q, &Principal { status: Principal::MERGED, merged_from: vec![], ..qq })?;
            remove_work(s, form, &mw)?;
            Ok(Some((work::CLOSE + cost::RECORD * n, Some(MergeUnit::Closed { aliases: n }))))
        }
        _ => Err(ExecError::Invariant("a MergeWork at no stage")),
    }
}

/// One block's turn of MERGE_WORK, after the binding step, within
/// `budget`, what is left of the block's system budget: the block's first
/// unit always runs, and after it a unit or a free step starts only while
/// `min_room` RU remain (the rule set's, `crate::prices::BindingPrices`)
/// and MERGE_WORK has used less than `share`,
/// half the block's system budget rounded down (draft F: 125,000 RU in rule
/// version 1, so the rating scan keeps the rest). Its last unit can pass
/// `share`. Returns the RU used. Balances move in the currency `cur`;
/// `seat` as `unit` takes it. Under a rule set without messaging devices;
/// `step_under` takes either.
#[allow(clippy::too_many_arguments)]
pub fn step(
    s: &mut dyn StateWrite,
    budget: u64,
    share: u64,
    min_room: u64,
    now: u64,
    height: u64,
    cooldown_ms: u64,
    notes: &mut Vec<Note>,
    cur: &B32,
    seat: bool,
) -> Result<u64, ExecError> {
    step_under(s, budget, share, min_room, now, height, cooldown_ms, notes, cur, seat, None)
}

/// `step` under a rule set with messaging devices or not (`unit_under`'s
/// `devices`): the system step's (`system`).
#[allow(clippy::too_many_arguments)]
pub fn step_under(
    s: &mut dyn StateWrite,
    budget: u64,
    share: u64,
    min_room: u64,
    now: u64,
    height: u64,
    cooldown_ms: u64,
    notes: &mut Vec<Note>,
    cur: &B32,
    seat: bool,
    devices: Option<u64>,
) -> Result<u64, ExecError> {
    let (mut used, mut ran) = (0u64, false);
    while !ran || (budget.saturating_sub(used) >= min_room && used < share) {
        let mk = keys::merge_work();
        if !records::exists(&*s, &mk)? {
            break;
        }
        let mw = typed::get::<MergeWork, _>(&*s, &mk)?;
        match unit_under(s, mw, now, height, cooldown_ms, cur, seat, devices)? {
            None => {
                notes.push(Note::MergeWaits);
                break;
            }
            // A free step is not the block's first unit; it may note
            // what it did.
            Some((0, n)) => notes.extend(n.map(Note::Merge)),
            Some((ru, n)) => {
                used += ru;
                ran = true;
                notes.extend(n.map(Note::Merge));
            }
        }
    }
    Ok(used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credit_to_a_merged_principal_needs_its_mergedinto_on_record() {
        // 5.7: Q, MERGED into P, credits P; a mergedInto that names no
        // principal stops the block rather than take the credit.
        let (p, q) = ([0x61; 32], [0x62; 32]);
        let mut s = chain_state::State::new();
        let merged = Principal { kind: 1, status: Principal::MERGED, merged_into: p, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&q), &merged).unwrap();
        assert_eq!(credit_holder(&s, &q), Err(ExecError::Invariant("a mergedInto that names no principal")));
        typed::put(&mut s, &keys::principal(&p), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        assert_eq!(credit_holder(&s, &q), Ok(p));
    }
    use chain_state::State;

    #[test]
    fn step_3_deletes_qs_validator_seat_only_under_the_seat_rule() {
        // Rule version 12: q's seat goes with its AccountPolicy at step 3
        // where the rule set runs the validator seat, its read and deletion
        // priced in the unit; before it step 3 reads nothing for it, and
        // leaves any record as it is, at its old price.
        let (p, q) = ([0x71; 32], [0x72; 32]);
        let mut s = State::new();
        let seat = crate::typed::ValidatorSeat { account: [9; 32], set_height: 3 };
        typed::put(&mut s, &keys::validator_seat(&q), &seat).unwrap();
        let mw = MergeWork { from: q, into: p, day: 1, stage: 3, matter: 0, next: 1 };
        let cur = chain_tx::ids::asset_fake6529();
        let deleted = work::ROUTES + work::SEAT_READ + work::SEAT_DELETE;
        for (rule, kept, ru) in [(true, false, deleted), (false, true, work::ROUTES)] {
            let mut o = chain_state::Overlay::new(&s);
            let ran = unit(&mut o, mw.clone(), 86_400_000, 9, 0, &cur, rule).unwrap();
            assert_eq!(ran.map(|(ru, _)| ru), Some(ru), "seat rule {rule}");
            let mut after = s.fork();
            after.apply(&o.into_diff()).unwrap();
            assert_eq!(records::exists(&after, &keys::validator_seat(&q)).unwrap(), kept, "seat rule {rule}");
            assert_eq!(typed::get::<MergeWork, _>(&after, &keys::merge_work()).unwrap().stage, 4);
        }
    }

    #[test]
    fn a_credit_follows_merged_into_two_steps_at_most() {
        // 5.7: once q's mergedInto is set the credit goes there, and on
        // while that one's is set; until a merge's step 8, a principal
        // merged earlier into q still names q.
        let (a, b, c, d) = ([1; 32], [2; 32], [3; 32], [4; 32]);
        let mut s = State::new();
        let into = |s: &mut State, p: &B32, to: B32| {
            let pr = Principal { kind: 1, status: Principal::MERGED, merged_into: to, ..Principal::default() };
            typed::put(s, &keys::principal(p), &pr).unwrap();
        };
        typed::put(&mut s, &keys::principal(&c), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        assert_eq!(credit_holder(&s, &c), Ok(c), "not merged");
        into(&mut s, &b, c);
        assert_eq!(credit_holder(&s, &b), Ok(c), "one step");
        into(&mut s, &a, b);
        assert_eq!(credit_holder(&s, &a), Ok(c), "two steps");
        typed::put(&mut s, &keys::principal(&d), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        into(&mut s, &c, d);
        assert!(matches!(credit_holder(&s, &a), Err(ExecError::Invariant(_))), "a third");
        assert_eq!(credit_holder(&s, &b), Ok(d));
    }

    /// Rule version 10's P65 walk (P61, 5.7's item 7) over grants q gave:
    /// the routes unit sets `next` = `grantsOut`; each unit takes c =
    /// min(`next`, `grantsOut`) and ends the grant at c - 1 as PTDH_REVOKE
    /// does, an ENDED one read and left; a grant a deletion moves into a
    /// visited place was visited already; the unit that leaves `next` at 0
    /// moves to stage 4. Each unit costs the price it was given.
    #[test]
    fn the_p65_walk_ends_every_grant_q_gave_one_a_unit() {
        use crate::ptdh::end::{end_as_revoke, grants_out};
        use crate::ptdh::status;
        use crate::ptdh::testkit::*;
        let mut w = World::new();
        w.activate(10);
        w.votes(9, None);
        w.decision(1, 1);
        let (q, p) = (identity(1), identity(5));
        w.identity(&q, &[wallet(1)]);
        w.tdh(10, wallet(1), 1_000);
        for n in 2..=5 {
            w.identity(&identity(n), &[wallet(n)]);
        }
        let (wave, nic) = (scope(0, &[1], &[]), scope(crate::ptdh::scope::NIC, &[], &[]));
        w.grant(grant_id(1), &q, World::to(2), &wave, 100, 0);
        w.grant(grant_id(2), &q, World::to(3), &nic, 10, 0);
        w.grant(grant_id(3), &q, World::to(4), &wave, 30, 0);
        w.votes(10, None);
        w.settle_after_votes(10);
        // Grant 3 is ENDED already, held until its settle.
        end_as_revoke(&mut w.s, &grant_id(3)).unwrap();
        assert_eq!(grants_out(&w.s, &q).unwrap(), 3);
        let price = 319_000;
        let rec = MergeWorkKeyed { from: q, into: p, day: 10, stage: 3, next: 1, ..MergeWorkKeyed::default() };
        typed::put(&mut w.s, &keys::merge_work_of(&p), &rec).unwrap();
        let cur = chain_tx::ids::asset_fake6529();
        let run = |s: &mut State, p65: Option<u64>| {
            let rec = typed::get::<MergeWorkKeyed, _>(&*s, &keys::merge_work_of(&p)).unwrap();
            unit_in(s, rec.work(), &Form::Native { rec: Box::new(rec), p65 }, 1, 1, 0, &cur, false, None)
                .unwrap()
                .unwrap()
        };
        let at = |s: &State| {
            let r = typed::get::<MergeWorkKeyed, _>(s, &keys::merge_work_of(&p)).unwrap();
            (r.stage, r.matter, r.next)
        };
        // Without P65's row the routes unit goes to stage 4.
        let mut o = w.s.fork();
        assert_eq!(run(&mut o, None), (work::ROUTES, Some(MergeUnit::Routes)));
        assert_eq!(at(&o), (4, REP, 0));
        // With it, the walk.
        assert_eq!(run(&mut w.s, Some(price)), (work::ROUTES, Some(MergeUnit::Routes)));
        assert_eq!(at(&w.s), (3, P65_WALK, 3));
        let units: Vec<_> = (0..3).map(|_| run(&mut w.s, Some(price))).collect();
        let note = |i: u32, ended| (price, Some(MergeUnit::PtdhGrant { index: Some(i), ended }));
        assert_eq!(units, vec![note(2, false), note(1, true), note(0, true)], "3 skipped, then 2 and 1");
        assert_eq!(at(&w.s), (4, REP, 0));
        for id in [1, 2, 3] {
            let x = w.grant_of(&grant_id(id));
            assert!(x.as_ref().is_none_or(|x| x.status == status::ENDED), "grant {id}: {x:?}");
        }
        // A walk that finds the list empty (P65's settle deleted the rest):
        // one unit, no entry read, then stage 4.
        let none = identity(4);
        let rec = MergeWorkKeyed { from: none, into: p, stage: 3, matter: P65_WALK, next: 5, ..rec };
        typed::put(&mut w.s, &keys::merge_work_of(&p), &rec).unwrap();
        assert_eq!(run(&mut w.s, Some(price)), (price, Some(MergeUnit::PtdhGrant { index: None, ended: false })));
        assert_eq!(at(&w.s), (4, REP, 0));
    }

    /// Messaging devices (P61 "Messaging devices and records", rule version
    /// 18, proposed; the draft rules):
    /// step 3 revokes q's grant as CAPABILITY_REVOKE does, so under a rule
    /// set with devices the revoked key's MlsDevice record goes too and the
    /// unit costs one read more (22,400 at 3,700); without devices the
    /// record stays, and a key enrolled again under another grant keeps its
    /// record when the old grant is revoked.
    #[test]
    fn step_3_ends_the_device_records_of_qs_keys_under_devices() {
        use crate::typed::MlsDevice;
        use chain_tx::ops::GRANTEE_KEY;
        let (p, q, key, gid, other) = ([0x61; 32], [0x62; 32], [0x5a; 32], [0x6a; 32], [0x6b; 32]);
        let mut s = State::new();
        let qq = Principal { kind: 1, status: Principal::MERGING, grants: 1, session_keys: 1, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&q), &qq).unwrap();
        let g = Capability {
            version: 1,
            grantor: q,
            grantee_kind: GRANTEE_KEY,
            grantee: key,
            expires_at: u64::MAX,
            status: Capability::ACTIVE,
            ..Capability::default()
        };
        typed::put(&mut s, &keys::capability(&gid), &g).unwrap();
        let k = SessionKey { key_type: 2, grant_id: gid, status: SessionKey::ACTIVE, ..SessionKey::default() };
        typed::put(&mut s, &keys::session_key(&q, &key), &k).unwrap();
        let device = MlsDevice { version: 1, status: 1, ..MlsDevice::default() };
        typed::put(&mut s, &keys::mls_device(&q, &key), &device).unwrap();
        numbers::assign(&mut s, GRANT_NUMBER, &q, &gid, 1).unwrap();
        let mw = MergeWork { from: q, into: p, day: 1, stage: 3, matter: 0, next: 1 };
        let revoked = Some(MergeUnit::Grant { grant: gid, revoked: true });
        let present = |s: &State| records::exists(s, &keys::mls_device(&q, &key)).unwrap();

        let mut without = s.fork();
        let r = unit_under(&mut without, mw.clone(), 1_000, 10, 0, &ZERO32, false, None).unwrap();
        assert_eq!(r, Some((work::GRANT_READ + work::GRANT_REVOKE, revoked.clone())));
        assert!(present(&without), "no devices: the record stays");

        let mut with = s.fork();
        let r = unit_under(&mut with, mw.clone(), 1_000, 10, 0, &ZERO32, false, Some(3_700)).unwrap();
        assert_eq!(r, Some((22_400, revoked.clone())));
        assert!(!present(&with), "the key's record ends with it");
        let after = typed::get::<SessionKey, _>(&with, &keys::session_key(&q, &key)).unwrap();
        assert_eq!(after.status, SessionKey::REVOKED);
        assert_eq!(typed::get::<MergeWork, _>(&with, &keys::merge_work()).unwrap().next, 2);

        // The key enrolled again under another grant: revoking the old one
        // leaves its key and its record.
        let mut again = s.fork();
        let k2 = SessionKey { grant_id: other, ..k };
        typed::put(&mut again, &keys::session_key(&q, &key), &k2).unwrap();
        let r = unit_under(&mut again, mw, 1_000, 10, 0, &ZERO32, false, Some(3_700)).unwrap();
        assert_eq!(r, Some((22_400, revoked)));
        assert!(present(&again), "another grant's key keeps its record");
    }
}
