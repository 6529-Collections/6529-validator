//! Rule version 18's content changes (P61 "6529 NFT content changes: rule
//! version 18", chain-tx `content`; the checks are the catalogue's part NF3
//! with what it asks of part NF1): POWER_RENOUNCE (0x1406) of a work's EDIT
//! power, by its holder or by a creator's standing right; CONTENT_SET
//! (0x140B), an offer of a new version of a PROPOSE work or the start of
//! its move to FROZEN; POWER_CANCEL (0x1415) of either ending (slot 1) or
//! of a pending freeze (slot 6); and CONTENT_ACCEPT (0x1430), a holder's
//! taking of an offered version for a unit or for its pooled units.
//!
//! **The mode in force** (rule C-M) is `nextMutability` once
//! `nextMutabilityMs` is reached, else the stored `mutability`; nothing
//! is written when a freeze matures. **A work's versions**: version 1 is
//! the Work's own content, which never changes; each offer writes the next
//! ContentVersion and counts itself in the work's Care record, so the
//! latest version is `Care.offers + 1`. A unit shows its `contentVersion`
//! (0 read as 1); a holder's pooled units of a class show its
//! HoldingVersion (absent read as 1). An offer moves no hash and voids
//! nothing; a unit's acceptance is refused while it is listed or
//! encumbered (rule C-B).
//!
//! **Delayed acts** (rule N-D): a renounce or a freeze takes effect after
//! the work's `delayDays`, and until then the principal that sent it, from
//! another wallet, may cancel it. A creator's standing renounce has its own
//! ending in a Standing record, so neither the holder's pending act nor
//! another creator's delays it; the power ends at the earliest ending
//! reached.
//!
//! What rule version 18 opens is `content_ops::Open::RV18`: a work, the
//! EDIT power, slots 1 and 6. A value it does not open is refused 0x010A
//! (`shut`), which step 6 does first.
//!
//! | Operation | Check, in order | Code | Detail field |
//! | --- | --- | --- | --- |
//! | POWER_RENOUNCE | the work exists, not retired, OPEN | 0x1002, 0x3411, 0x3410 | 2 |
//! | POWER_RENOUNCE | the power is listed and in force | 0x3412 | 3 |
//! | POWER_RENOUNCE, the holder's | p holds the power; its own ending not set | 0x3412; 0x100C | 3 |
//! | POWER_RENOUNCE, a standing right | `creators[i]` is p's; no Standing record of it | 0x1004; 0x100C | 4 |
//! | CONTENT_SET | the work exists, not retired, OPEN | 0x1002, 0x3411, 0x3410 | 1 |
//! | CONTENT_SET | EDIT in force and p holds it | 0x3412 | 1 |
//! | CONTENT_SET, offer | the mode in force PROPOSE; the latest version below `MAX_VERSIONS` | 0x3450; 0x1006 | 1 |
//! | CONTENT_SET, offer | the latest offer at least `OFFER_GAP_MS` old | 0x3451 | 1 |
//! | CONTENT_SET, freeze | the mode in force DECLARED or PROPOSE; no freeze pending or past | 0x3450; 0x100C | 1 |
//! | POWER_CANCEL | the work exists, not retired | 0x1002, 0x3411 | 2 |
//! | POWER_CANCEL | the act the body names is pending | 0x341F | 4 |
//! | POWER_CANCEL | p sent it | 0x1004 | 2 |
//! | POWER_CANCEL | the signing wallet is not the act's | 0x3420 | 0 |
//! | CONTENT_ACCEPT | the work exists, not retired, OPEN | 0x1002, 0x3411, 0x3410 | 1 |
//! | CONTENT_ACCEPT | the mode in force PROPOSE | 0x3450 | 1 |
//! | CONTENT_ACCEPT | the class exists | 0x1002 | 2 |
//! | CONTENT_ACCEPT, a unit | it exists; HELD, bits 1 to 15 clear; the signing wallet's | 0x1002, 0x341A, 0x1004 | 3 |
//! | CONTENT_ACCEPT, pooled | the class's numbering NONE; the wallet holds one | 0x341A; 0x3405 | 3; 2 |
//! | CONTENT_ACCEPT | `version` above the one shown, at most the latest | 0x3452 | 4 |
//!
//! **Signers.** The renounce, the offer or freeze and the cancel are
//! signed by a wallet bound to p; the acceptance by the holding wallet,
//! at principal zero. A cancel is not governed for an identity (step 9
//! reads no policy class for it), so one wallet signs it, and check 6
//! makes that wallet another than the act's.
//!
//! **Work** (the section's prices). Each starts with its fixed opWork
//! (chain-tx `work::content_op_work`), its own reads, each present, and
//! adds each other read as it reads it, present or absent (`charged`): an
//! offer's Care record before its mode check and its latest ContentVersion
//! when the work has one; a unit's Unit, or pooled units' Holding and
//! HoldingVersion after the numbering test; a creator's Standing record
//! after the creator test; a standing ending's own Standing record at the
//! pending check and each other creator's after the wallet check, before
//! its first write. A refusal is charged what was added before it. Every
//! check comes before any write.

use crate::handlers::beyond::authority::{self, Who};
use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes;
use chain_tx::content::{MAX_VERSIONS, OFFER_GAP_MS};
use chain_tx::content_ops::{
    act, object_kind, slot, ContentAccept, ContentSet, Open, PowerCancel, PowerRenounce, HOLDER_PATH,
};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::nft_ops::{mutability, numbering, power};
use chain_tx::ops::code;
use chain_tx::schema::Value;
use chain_tx::work::nft as price;

use super::{
    collection_of, covenant_of, event, event_root, existing_class, existing_work, holder_of, holder_principal,
    in_force, retired, shut, unexpected,
};
use crate::error::{ExecError, Fail};
use crate::handlers::Cx;
use crate::heirs;
use crate::signer::Signer;
use crate::typed::{self, Care, ContentVersion, Holding, HoldingVersion, Standing, Unit, Work};

/// A day, in milliseconds: a work's `delayDays` counts in them.
const DAY_MS: u64 = 86_400_000;

/// The mode in force for `work` at `tau` (rule C-M).
fn mode(work: &Work, tau: u64) -> u8 {
    chain_tx::content_ops::mode_in_force(work.mutability, work.next_mutability, work.next_mutability_ms, tau)
}

/// When an act sent at `tau` under a work's `delay_days` takes effect.
fn ends_at(tau: u64, delay_days: u8) -> Result<u64, ExecError> {
    tau.checked_add(u64::from(delay_days) * DAY_MS).ok_or(ExecError::Invariant("an act's end past 2^64 ms"))
}

/// The work a renounce, an offer or a cancel names, which exists and is not
/// retired (each refusal naming `field`), and is OPEN where `open` asks.
fn named_work<V: StateView + ?Sized>(view: &V, cx: &Cx<'_>, id: &B32, field: u32, open: bool) -> Result<Work, Fail> {
    let work = existing_work(view, id, field)?;
    if retired(cx, &work.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, field));
    }
    if open && work.status != Work::OPEN {
        return Err(Fail::field(codes::WORK_NOT_OPEN, field));
    }
    Ok(work)
}

/// The latest version of a work: `Care.offers + 1`, an absent Care record
/// reading as no offers.
fn latest<V: StateView + ?Sized>(view: &V, work_id: &B32) -> Result<(Care, u32), ExecError> {
    let care = typed::get::<Care, _>(view, &keys::care(work_id))?;
    let n = care.offers.checked_add(1).ok_or(ExecError::Invariant("a work's offers at 2^32 - 1"))?;
    Ok((care, n))
}

/// A read the handler adds (the section's prices, 5.4), charged at the
/// rule set's present or absent read as the record is there or not, before
/// anything is read from it. Whether it is there.
fn charged<V: StateView + ?Sized>(view: &V, cx: &Cx<'_>, key: &[u8]) -> Result<bool, Fail> {
    let present = records::exists(view, key)?;
    cx.meter.add(price::content_read(present, cx.params.prices()))?;
    Ok(present)
}

/// POWER_RENOUNCE: the holder's path (`creator` 255) sets the power's own
/// ending; a creator's standing right (`creator` i) writes its Standing
/// record and brings the power's `standingEndsMs` forward to it.
pub fn power_renounce(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PowerRenounce) -> Result<(), Fail> {
    renounce_inner(s, cx, o, None)
}

// The signed extension checks the holder and appends AUTHORITY_USED
// before this reads the subject. Ordinary requests still prove ownership
// here and cannot renounce an office created by an authorized declaration.
pub(in crate::handlers) fn renounce_inner(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &PowerRenounce,
    authorized: Option<(B32, B32)>,
) -> Result<(), Fail> {
    let Signer::Wallet { address: w } = cx.signer else {
        return Err(unexpected(code::POWER_RENOUNCE));
    };
    let open = Open::of(cx.params);
    if o.object_kind != object_kind::WORK || !open.object_kinds.contains(&o.object_kind) {
        return Err(shut(1));
    }
    if authorized.is_none() && !open.renounce_powers.contains(&o.power) {
        return Err(shut(3));
    }
    let (p, tau) = (cx.header.principal, cx.block.time_ms);
    // 3.
    let mut work = named_work(&*s, cx, &o.object_id, 2, true)?;
    if chain_tx::actions::active(cx.params) && authorized.is_none() {
        if authority::declared(s, &o.object_id)? {
            return Err(Fail::field(0x3803, 2));
        }
        if work.state_root != ZERO32 {
            authority::in_force(s, cx, &o.object_id, o.power)?;
        }
    }
    let (by, wallet) = authorized.unwrap_or((p, address_word(w)));
    let coll = collection_of(&*s, &work)?;
    let mut cov = covenant_of(&*s, &o.object_id)?;
    // 4: listed and in force, then the path field 4 chooses.
    let Some(entry) = in_force(&cov, coll.as_ref(), o.power, tau) else {
        return Err(Fail::field(codes::POWER_NOT_HELD, 3));
    };
    let ends_ms = ends_at(tau, cov.delay_days)?;
    let at = cov.powers.iter().position(|x| x.power == o.power).ok_or(ExecError::Invariant("a power in force"))?;
    if o.creator == HOLDER_PATH {
        if authorized.is_none() && !heirs::acts_for(&*s, cx.params, &p, &holder_principal(entry, &work))? {
            return Err(Fail::field(codes::POWER_NOT_HELD, 3));
        }
        if entry.ends_ms != 0 {
            return Err(Fail::field(codes::NO_CHANGE, 3));
        }
        if o.power == power::MINT
            && cx.params.rules.runs(0x1425, 1)
            && crate::handlers::market::extended::has_open_sales(&*s, cx.params, &o.object_id)?
        {
            return Err(Fail::field(0x343d, 3));
        }
        let e = &mut cov.powers[at];
        (e.ends_ms, e.act_by, e.act_wallet) = (ends_ms, by, wallet);
    } else {
        let creator = work.creators.get(usize::from(o.creator)).copied().unwrap_or(ZERO32);
        if !heirs::acts_for(&*s, cx.params, &p, &creator)? {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 4));
        }
        // Its Standing record, read after the creator test.
        let k = keys::standing(&o.object_id, o.power, o.creator);
        if charged(&*s, cx, &k)? {
            return Err(Fail::field(codes::NO_CHANGE, 4));
        }
        typed::put(s, &k, &Standing { ends_ms, act_wallet: address_word(w) })?;
        let e = &mut cov.powers[at];
        e.standing_ends_ms = if e.standing_ends_ms == 0 { ends_ms } else { e.standing_ends_ms.min(ends_ms) };
    }
    typed::put(s, &keys::covenant(&o.object_id), &cov)?;
    let n = u64::from(o.power);
    work.provenance_root =
        event_root(&work.provenance_root, event::POWER_ENDING, tau, cx.tx_id, &by, &ZERO32, n, ends_ms.into());
    typed::put(s, &keys::work(&o.object_id), &work)?;
    Ok(())
}

/// CONTENT_SET: an OFFER writes the work's next version; a FREEZE starts
/// its move to FROZEN after the work's delay.
pub fn content_set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ContentSet) -> Result<(), Fail> {
    content_inner(s, cx, o, None)
}

pub(in crate::handlers) fn content_inner(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &ContentSet,
    authorized: Option<(B32, B32)>,
) -> Result<(), Fail> {
    let Signer::Wallet { address: w } = cx.signer else {
        return Err(unexpected(code::CONTENT_SET));
    };
    if !Open::of(cx.params).acts.contains(&o.act) {
        return Err(shut(2));
    }
    let (p, tau) = (cx.header.principal, cx.block.time_ms);
    // 3.
    let mut work = named_work(&*s, cx, &o.work_id, 1, true)?;
    // 4: EDIT in force, and p its holder.
    let coll = collection_of(&*s, &work)?;
    let cov = covenant_of(&*s, &o.work_id)?;
    if authorized.is_none() {
        if chain_tx::actions::active(cx.params) {
            if authority::declared(s, &o.work_id)? {
                return Err(Fail::field(0x3803, 1));
            }
            if work.state_root != ZERO32 {
                authority::in_force(s, cx, &o.work_id, power::EDIT)?;
            }
        }
        let holder = in_force(&cov, coll.as_ref(), power::EDIT, tau).map(|x| holder_principal(x, &work));
        if !heirs::acts_for(&*s, cx.params, &p, &holder.unwrap_or(ZERO32))? {
            return Err(Fail::field(codes::POWER_NOT_HELD, 1));
        }
    }
    let in_force_mode = mode(&work, tau);
    if o.act == act::OFFER {
        // 5: the Care record, read before the mode check (an absent one,
        // no offers); the mode, the bound, then the gap from the latest
        // offer, read when the work has one.
        charged(&*s, cx, &keys::care(&o.work_id))?;
        let (mut care, n) = latest(&*s, &o.work_id)?;
        if in_force_mode != mutability::PROPOSE {
            return Err(Fail::field(codes::MODE_RULE, 1));
        }
        if n >= MAX_VERSIONS {
            return Err(Fail::field(codes::LIMIT, 1));
        }
        if n > 1 {
            let k = keys::content_version(&o.work_id, n);
            charged(&*s, cx, &k)?;
            let last = typed::get_present::<ContentVersion, _>(&*s, &k, "a work's latest")?;
            if tau < last.offered_ms.saturating_add(OFFER_GAP_MS) {
                return Err(Fail::field(codes::OFFER_EARLY, 1));
            }
        }
        care.offers += 1;
        let version = n + 1;
        typed::put(s, &keys::care(&o.work_id), &care)?;
        let v = ContentVersion {
            manifest_hash: o.manifest_hash,
            content_root: o.content_root,
            content_cid: o.content_cid.clone(),
            note_hash: o.note_hash,
            offered_by: p,
            offered_ms: tau,
        };
        typed::put(s, &keys::content_version(&o.work_id, version), &v)?;
        let (kind, n) = (event::CONTENT_OFFERED, u64::from(version));
        work.provenance_root = event_root(&work.provenance_root, kind, tau, cx.tx_id, &p, &o.manifest_hash, n, 0);
    } else {
        // 6.
        if !matches!(in_force_mode, mutability::DECLARED | mutability::PROPOSE) {
            return Err(Fail::field(codes::MODE_RULE, 1));
        }
        if work.next_mutability_ms != 0 {
            return Err(Fail::field(codes::NO_CHANGE, 1));
        }
        let ends_ms = ends_at(tau, cov.delay_days)?;
        work.next_mutability = mutability::FROZEN;
        work.next_mutability_ms = ends_ms;
        (work.mode_act_by, work.mode_act_wallet) = authorized.unwrap_or((p, address_word(w)));
        let kind = event::MODE_FREEZING;
        work.provenance_root =
            event_root(&work.provenance_root, kind, tau, cx.tx_id, &work.mode_act_by, &ZERO32, 0, ends_ms.into());
    }
    typed::put(s, &keys::work(&o.work_id), &work)?;
    Ok(())
}

/// The act a cancel names, pending at `tau`: who sent it and from which
/// wallet. 0x341F naming field 4 when there is none.
enum Pending {
    /// The holder's own ending of the power at `at` in the covenant.
    Holder { at: usize },
    /// A creator's standing ending, in its Standing record.
    Standing { key: Vec<u8> },
    /// The work's pending freeze.
    Freeze,
}

/// Undo your own pending act. A person needs a different wallet.
/// A shared account has already met its spending rule.
pub fn power_cancel(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PowerCancel) -> Result<(), Fail> {
    cancel_inner(s, cx, o, None)
}

/// The classes dispatcher commits the authority write and cancellation
/// together. A creator's standing right never borrows the holder's proof.
pub(in crate::handlers) fn cancel_authorized(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Err(Fail::field(chain_tx::codes::UNKNOWN_VERSION, 0));
    }
    let o = chain_tx::beyond::classes::cancellation(body, cx.params)?;
    if !matches!(o.slot, slot::POWER | slot::MODE_FREEZE) {
        return Err(shut(3));
    }
    cancel_inner(s, cx, &o, Some(body))
}

fn cancel_inner(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &PowerCancel,
    authorization: Option<&Value>,
) -> Result<(), Fail> {
    let signing_wallet = match cx.signer {
        Signer::Wallet { address } => Some(address_word(address)),
        Signer::Member { .. } if cx.params.joint_19() => None,
        _ => return Err(unexpected(code::POWER_CANCEL)),
    };
    if matches!(cx.params.rules.joint_version(), 19 | 20) {
        match o.slot {
            slot::CLASS_CLOSE | slot::CONTROL_OFFER => return super::works::cancel(s, cx, o, signing_wallet),
            slot::RESALE if o.object_kind == object_kind::WORK => {
                return crate::handlers::market::extended::cancel_resale(s, cx, o)
            }
            _ => {}
        }
    }
    let open = Open::of(cx.params);
    if o.object_kind != object_kind::WORK || !open.object_kinds.contains(&o.object_kind) {
        return Err(shut(1));
    }
    if authorization.is_none() && !open.cancel_slots.contains(&o.slot) {
        return Err(shut(3));
    }
    if authorization.is_none() && o.slot == slot::POWER && !open.cancel_powers.contains(&o.index) {
        return Err(shut(4));
    }
    let (p, tau) = (cx.header.principal, cx.block.time_ms);
    // 3.
    let mut work = named_work(&*s, cx, &o.object_id, 2, false)?;
    let mut cov = covenant_of(&*s, &o.object_id)?;
    // 4: the act is pending; its sender and its wallet.
    let not_pending = || Fail::field(codes::ACT_NOT_PENDING, 4);
    let (pending, sender, wallet) = match (o.slot, o.creator) {
        (slot::POWER, HOLDER_PATH) => {
            let at = cov.powers.iter().position(|x| x.power == o.index).ok_or_else(not_pending)?;
            let e = &cov.powers[at];
            if e.ends_ms == 0 || tau >= e.ends_ms {
                return Err(not_pending());
            }
            (Pending::Holder { at }, e.act_by, e.act_wallet)
        }
        (slot::POWER, i) => {
            // Its Standing record, read here; a power the Covenant does
            // not list has no pending ending.
            let key = keys::standing(&o.object_id, o.index, i);
            if !charged(&*s, cx, &key)? {
                return Err(not_pending());
            }
            if !cov.powers.iter().any(|x| x.power == o.index) {
                return Err(not_pending());
            }
            let st = typed::get::<Standing, _>(&*s, &key)?;
            if tau >= st.ends_ms {
                return Err(not_pending());
            }
            let creator = work.creators.get(usize::from(i)).copied().unwrap_or(ZERO32);
            (Pending::Standing { key }, creator, st.act_wallet)
        }
        (slot::MODE_FREEZE, _) => {
            if work.next_mutability_ms == 0 || tau >= work.next_mutability_ms {
                return Err(not_pending());
            }
            (Pending::Freeze, work.mode_act_by, work.mode_act_wallet)
        }
        _ => return Err(shut(3)),
    };
    if chain_tx::actions::active(cx.params) && authorization.is_none() && authority::declared(s, &o.object_id)? {
        return Err(Fail::field(0x3803, 2));
    }
    // Check 4 takes precedence over the authority check. At the exact
    // ending there is no pending act, even when the office has also ended.
    let authorized = if let Some(body) = authorization {
        if o.creator == HOLDER_PATH {
            let k = if o.slot == slot::POWER { o.index } else { power::EDIT };
            let who = Who::Holder(k);
            authority::authorize(s, cx, &o.object_id, who, code::POWER_CANCEL, body, 6)?;
            work = typed::get(&*s, &keys::work(&o.object_id))?;
            Some(authority::actor(s, cx, &o.object_id, who)?)
        } else {
            authority::own(body, 6)?;
            None
        }
    } else {
        None
    };
    // A courier has no independent right to cancel a collective act.
    // Its office must still match what the pending record bound.
    match authorized {
        Some(actor) if wallet == ZERO32 && o.creator == HOLDER_PATH => {
            if actor != (sender, ZERO32) {
                return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 2));
            }
        }
        _ => {
            if !heirs::acts_for(&*s, cx.params, &p, &sender)? {
                return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 2));
            }
            if signing_wallet == Some(wallet) {
                return Err(Fail::field(codes::CANCEL_SAME_WALLET, 0));
            }
        }
    }
    match pending {
        Pending::Holder { at } => {
            let e = &mut cov.powers[at];
            (e.ends_ms, e.act_by, e.act_wallet) = (0, ZERO32, ZERO32);
            typed::put(s, &keys::covenant(&o.object_id), &cov)?;
        }
        Pending::Standing { key } => {
            // The earliest ending left: each other creator's Standing
            // record of the power, read whether or not it exists.
            let mut earliest = 0u64;
            for i in (0..work.creators.len()).filter(|i| *i != usize::from(o.creator)) {
                let k = keys::standing(&o.object_id, o.index, i as u8);
                if !charged(&*s, cx, &k)? {
                    continue;
                }
                let ends = typed::get::<Standing, _>(&*s, &k)?.ends_ms;
                if ends != 0 && (earliest == 0 || ends < earliest) {
                    earliest = ends;
                }
            }
            records::remove(s, &key)?;
            let at = cov.powers.iter().position(|x| x.power == o.index);
            let at = at.ok_or(ExecError::Invariant("a standing power"))?;
            cov.powers[at].standing_ends_ms = earliest;
            typed::put(s, &keys::covenant(&o.object_id), &cov)?;
        }
        Pending::Freeze => {
            work.next_mutability = 0;
            work.next_mutability_ms = 0;
            (work.mode_act_by, work.mode_act_wallet) = (ZERO32, ZERO32);
        }
    }
    let n = u64::from(o.slot) * 256 + u64::from(o.index);
    let kind = event::ACT_CANCELLED;
    work.provenance_root = event_root(&work.provenance_root, kind, tau, cx.tx_id, &p, &ZERO32, n, o.creator.into());
    typed::put(s, &keys::work(&o.object_id), &work)?;
    Ok(())
}

/// CONTENT_ACCEPT: the holding wallet takes an offered version for a unit
/// it holds, or for its pooled units of a class.
pub fn content_accept(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ContentAccept) -> Result<(), Fail> {
    let Signer::PreIdentity { address: w } = cx.signer else {
        return Err(unexpected(code::CONTENT_ACCEPT));
    };
    let (holder, tau) = (holder_of(w), cx.block.time_ms);
    // 3.
    let mut work = named_work(&*s, cx, &o.work_id, 1, true)?;
    if mode(&work, tau) != mutability::PROPOSE {
        return Err(Fail::field(codes::MODE_RULE, 1));
    }
    let class = existing_class(&*s, &o.work_id, o.class_index)?;
    // 4, then 5 against the version shown; the Unit, or the Holding and the
    // HoldingVersion, each read as 4 comes to it.
    let (_, newest) = latest(&*s, &o.work_id)?;
    let in_range = |shown: u32| o.version > shown.max(1) && o.version <= newest;
    if o.serial != 0 {
        let k = keys::unit(&o.work_id, o.class_index, o.serial);
        if !charged(&*s, cx, &k)? {
            return Err(Fail::field(codes::NOT_FOUND, 3));
        }
        let mut u = typed::get::<Unit, _>(&*s, &k)?;
        if u.status != Unit::HELD || u.flags & !Unit::PRIMARY_PENDING != 0 {
            return Err(Fail::field(codes::UNIT_STATE, 3));
        }
        if u.holder != holder {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 3));
        }
        if !in_range(u.content_version) {
            return Err(Fail::field(codes::VERSION_RANGE, 4));
        }
        u.content_version = o.version;
        let v = o.version.into();
        u.history_root = event_root(&u.history_root, event::CONTENT_ACCEPTED, tau, cx.tx_id, &holder, &ZERO32, 0, v);
        typed::put(s, &k, &u)?;
        return Ok(());
    }
    let pooled = class.numbering == numbering::NONE;
    let pooled = pooled || matches!(cx.params.rules.joint_version(), 19 | 20) && class.numbering == numbering::ON_CLAIM;
    if !pooled {
        return Err(Fail::field(codes::UNIT_STATE, 3));
    }
    let hk = keys::holding(&o.work_id, o.class_index, &holder);
    let k = keys::holding_version(&o.work_id, o.class_index, &holder);
    charged(&*s, cx, &hk)?;
    charged(&*s, cx, &k)?;
    if typed::get::<Holding, _>(&*s, &hk)?.quantity == 0 {
        return Err(Fail::field(codes::INSUFFICIENT_HOLDING, 2));
    }
    if !in_range(typed::get::<HoldingVersion, _>(&*s, &k)?.version) {
        return Err(Fail::field(codes::VERSION_RANGE, 4));
    }
    typed::put(s, &k, &HoldingVersion { version: o.version })?;
    let (n, v) = (u64::from(o.class_index), o.version.into());
    let kind = event::CONTENT_ACCEPTED;
    work.provenance_root = event_root(&work.provenance_root, kind, tau, cx.tx_id, &holder, &ZERO32, n, v);
    typed::put(s, &keys::work(&o.work_id), &work)?;
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod vectors;
