//! Delayed large payments in execution (P61, "Delayed large payments: rule
//! version 17"; chain-tx's `holds` holds the parts with no state).
//!
//! For a wallet W whose policy in force has an EVERYDAY rule, under a rule
//! set that opens PAYMENT_HOLD (`Rules::payments_held`):
//! - **Step 9** (`step9`, after W's judgement, both at admission and in a
//!   block): a payment under MONEY uses a live, due hold that matches it,
//!   or fits the window, else 0x042F naming the count's field;
//!   PAYMENT_HOLD's HOLD and CANCEL check W's live holds. A tip counts only
//!   where its charge falls on W's address. On W's own transaction, at
//!   principal zero in fee mode 3, it counts here: in the window under
//!   MONEY, with a payment's count when there is one; else, for a stop, a
//!   cancel or a lock at a nonceLane of 8 to 15 that MONEY's signers didn't
//!   sign, in the safety bucket, never by helpers alone and never for a
//!   recovery's own starters. On any other transaction such a tip is
//!   refused (0x0213): it counts in neither. A POOL_ADD_LIQUIDITY of W
//!   under MONEY, and a HOLD of one, counts by its Pool record, which the
//!   step reads (rule version 19, "Pools").
//! - **A tip on another principal's transaction** (`foreign_tip`, once fee
//!   coverage has chosen the payer): when its charge falls on W's address,
//!   in W's window only, with the count of a payment W's step made, at one
//!   MoneySpend read and its 150 bytes. A sponsor's tip counts nowhere.
//! - **The writes** (`apply`, after the handler, metered): MoneySpend's
//!   window and safety bucket, HeldPayments with dead holds dropped and a
//!   used or cancelled hold removed, a HOLD's new hold and its HOLD_END
//!   item.
//! - **HOLD_END** (`hold_end`): a hold past its end leaves the record.
//! - **PendingStarters** (`starters_written`, `starters_live`): who started
//!   W's pending recovery, which a recovery's stop reads.

use chain_state::keys;
use chain_state::queue::{self, Item};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::Admitted;
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::holds::{self as h, Window};
use chain_tx::ops::{Op, CANCEL_RECOVERY};
use chain_tx::rules::Rules;
use chain_tx::shared::class;
use chain_tx::wallet_rules::{Path, Verdict, WalletPolicy};

use crate::error::{ExecError, Fail};
use crate::handlers::Cx;
use crate::typed::{self, HeldPayment, HeldPayments, MoneySpend, PendingPolicy, PendingStarters};
use crate::wallet::{WalletRecord, WalletStep};

/// W's MoneySpend, zeros when absent.
pub fn money_spend<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<MoneySpend, ExecError> {
    typed::get::<MoneySpend, _>(view, &keys::money_spend(&address_word(w)))
}

/// W's HeldPayments, `None` when absent.
pub fn held<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Option<HeldPayments>, ExecError> {
    let k = keys::held_payments(&address_word(w));
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<HeldPayments, _>(view, &k)?))
}

/// What step 9 reads of a POOL_ADD_LIQUIDITY's Pool record for its count
/// (rule version 19, "Pools"): the pool's (assetA, assetB), `None` when
/// there is no pool.
fn pool_read<V: StateView + ?Sized>(view: &V, pool_id: &B32) -> Result<h::PoolRead, ExecError> {
    let k = keys::pool(pool_id);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    let p = typed::get::<typed::Pool, _>(view, &k)?;
    Ok(Some((p.asset_a, p.asset_b)))
}

/// W's live holds at `t`: the record's stamp is W's policy's in force
/// (`stamp`), and each hold is before its end.
pub fn live(rec: Option<&HeldPayments>, stamp: &B32, t: u64) -> Vec<HeldPayment> {
    match rec {
        Some(r) if r.stamp == *stamp => r.holds.iter().filter(|x| t < x.end_ms).cloned().collect(),
        _ => Vec::new(),
    }
}

/// The record a list of live holds makes: `None`, deleting it, when none
/// is left.
fn record_of(stamp: B32, holds: Vec<HeldPayment>) -> Option<HeldPayments> {
    (!holds.is_empty()).then_some(HeldPayments { stamp, holds })
}

/// What step 9 found under the section for W's transaction, the writes its
/// handler makes once it succeeds, and its work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HoldStep {
    pub wallet: [u8; 20],
    /// MoneySpend after, when the transaction counts in the window or the
    /// safety bucket.
    pub money_spend: Option<MoneySpend>,
    /// HeldPayments after, when the transaction changes it: `Some(None)`
    /// deletes it.
    pub held: Option<Option<HeldPayments>>,
    /// A HOLD's HOLD_END: its holdId and endMs.
    pub item: Option<(B32, u64)>,
    /// The meter's work beyond the operation's own, as the meter starts.
    pub work: u64,
    /// The bound's: its work at its most and its state bytes.
    pub bound_work: u64,
    pub bound_bytes: u64,
    /// Whether the step reads W's MoneySpend and counts its bytes, as a
    /// payment under MONEY does: a tip that `foreign_tip` counts with it
    /// adds no read and no bytes of its own.
    pub reads_spend: bool,
    /// The field a payment's count names, when the step counted it in the
    /// window: a tip counted with it later that doesn't fit names it too,
    /// as one check of the two would (item 3).
    pub count_field: Option<u32>,
}

impl HoldStep {
    /// The bound's addition at `ru_per_byte`.
    pub fn bound(&self, ru_per_byte: u64) -> u64 {
        self.bound_work.saturating_add(self.bound_bytes.saturating_mul(ru_per_byte))
    }
}

fn over(field: u32) -> Fail {
    Fail::Rule(Reject::field(codes::OVER_WINDOW, field, 0))
}

fn over_tip() -> Fail {
    Fail::Rule(Reject::header(codes::OVER_WINDOW, 15))
}

fn no_tip() -> Fail {
    Fail::Rule(Reject::header(codes::TIP_NEEDS_MONEY, 15))
}

/// Whether W's PendingStarters is live: W's settled pending change is a
/// RECOVERY with its `appliesAtMs`.
pub fn starters_live(rec: &WalletRecord, ps: &PendingStarters, t: u64) -> bool {
    rec.pending_kind(t) == Some(PendingPolicy::RECOVERY)
        && rec.pending.as_ref().is_some_and(|p| p.applies_at_ms == ps.applies_at_ms)
        && !ps.starters.is_empty()
}

/// Step 9 for PAYMENT_HOLD CANCEL under W's policy in force (`pol`),
/// EVERYDAY rule or not: a non-zero holdId names a live hold of W, and a
/// zero one needs W to have one, else 0x0433. The hold, or every hold, is
/// removed.
fn cancel_step<V: StateView + ?Sized>(
    view: &V,
    w: &[u8; 20],
    pol: &WalletPolicy,
    hold_id: &B32,
    t: u64,
) -> Result<HoldStep, Fail> {
    let stamp = h::stamp(pol);
    let holds = live(held(view, w)?.as_ref(), &stamp, t);
    let none = || Fail::Rule(Reject::new(codes::NO_SUCH_HOLD));
    let left = match *hold_id == [0; 32] {
        true if holds.is_empty() => return Err(none()),
        true => Vec::new(),
        false if !holds.iter().any(|x| x.hold_id == *hold_id) => return Err(none()),
        false => holds.into_iter().filter(|x| x.hold_id != *hold_id).collect(),
    };
    Ok(HoldStep { wallet: *w, held: Some(record_of(stamp, left)), work: h::stamp_work(pol), ..HoldStep::default() })
}

/// Step 9 for W's transaction under the section, after W's judgement
/// (`verdict`) over `signers` (role 0's key address, then the
/// co-signers'): `None` when the section doesn't hold W or the transaction
/// counts nothing, else what its handler writes. A HOLD of a wallet with
/// no EVERYDAY rule is 0x0432 naming field 1; its CANCEL needs only a live
/// hold (`cancel_step`), and no tip of it counts here.
#[allow(clippy::too_many_arguments)]
pub fn step9<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    w: &[u8; 20],
    rec: &WalletRecord,
    verdict: &Verdict,
    signers: &[[u8; 20]],
    t: u64,
) -> Result<Option<HoldStep>, Fail> {
    if !rules.payments_held() {
        return Ok(None);
    }
    let pol = &rec.policy;
    if !h::holds_wallet(pol) {
        // Only a HOLD needs the EVERYDAY rule: a hold made before a
        // settled change took the rule away stays live under the same
        // stamp, and a CANCEL still takes it out.
        return match &a.op {
            Op::PaymentHold(o) if o.action == h::HOLD => Err(Fail::Rule(Reject::field(codes::NOT_A_PAYMENT, 1, 0))),
            Op::PaymentHold(o) => cancel_step(view, w, pol, &o.hold_id, t).map(Some),
            _ => Ok(None),
        };
    }
    let hdr = &a.tx.header;
    // A tip counts only where its charge falls on W's address (P61 1.29:
    // step 9's item 1, the draft rules, and
    // the payer paragraph, lines 28196-28221). Step 9 knows
    // the payer here only for W's own transaction, at principal zero in
    // fee mode 3: its tip counts below. Another principal's counts once
    // fee coverage has chosen its payer (`foreign_tip`), and a sponsor's
    // counts nowhere.
    let own = hdr.principal == ZERO32 && !matches!(hdr.fee_mode, 1 | 2);
    let tip = (hdr.tip_per_ru > 0).then(|| h::tip_count(hdr));
    let meets_money = pol.meets(class::MONEY, verdict.set);
    let q = h::window_size(pol.daily_limit, rules);
    let mut step = HoldStep { wallet: *w, ..HoldStep::default() };
    let mut tip_done = false;
    match &a.op {
        Op::PaymentHold(o) if o.action == h::HOLD => {
            // A held operation that is no payment, or that the table has no
            // arm for: 0x0432 naming field 2.
            let not_payment = || Fail::Rule(Reject::field(codes::NOT_A_PAYMENT, 2, 0));
            let held_op = o.held().ok_or_else(not_payment)?;
            // A held POOL_ADD_LIQUIDITY counts by its Pool record, whose read
            // the HOLD's opWork holds (`h::hold_op_work`).
            let pool = match &held_op {
                Op::PoolAddLiquidity(p) => Some(pool_read(view, &p.pool_id)?),
                _ => None,
            };
            let c = match h::count_read(&held_op, rules, pool) {
                Ok(Some(c)) => c,
                _ => return Err(not_payment()),
            };
            let stamp = h::stamp(pol);
            let rec_h = held(view, w)?;
            let mut holds = live(rec_h.as_ref(), &stamp, t);
            if holds.len() >= h::MAX_HOLDS {
                return Err(Fail::Rule(Reject::new(codes::HOLD_FULL)));
            }
            let hid = h::hold_id(&hdr.principal, &address_word(w), o.op_type, o.op_version.into(), &o.body);
            if holds.iter().any(|x| x.hold_id == hid) {
                return Err(Fail::Rule(Reject::new(codes::HOLD_EXISTS)));
            }
            let due_ms = t.checked_add(rules.hold_delay_ms).ok_or(ExecError::Invariant("a hold due past 2^64 ms"))?;
            let end_ms = due_ms.checked_add(rules.hold_life_ms).ok_or(ExecError::Invariant("a hold past 2^64 ms"))?;
            holds.push(HeldPayment { hold_id: hid, amount: c.amount, due_ms, end_ms });
            step.held = Some(record_of(stamp, holds));
            step.item = Some((hid, end_ms));
            step.work = h::stamp_work(pol);
        }
        Op::PaymentHold(o) => step = cancel_step(view, w, pol, &o.hold_id, t)?,
        op => {
            // The table fails closed for an operation that can debit W's
            // currency and has no arm, whatever its signers. A
            // POOL_ADD_LIQUIDITY of W under MONEY counts by its Pool record,
            // which the step reads for it, pool of the currency or not, at
            // 3,700 in the meter and in the bound ("Pools"); with no read the
            // table fails closed for it.
            let pool = match (op, verdict.path) {
                (Op::PoolAddLiquidity(p), Path::Money) => Some(pool_read(view, &p.pool_id)?),
                _ => None,
            };
            let count = h::count_read(op, rules, pool).map_err(Fail::Rule)?;
            if pool.is_some() {
                step.work += chain_tx::work::COLD_PRESENT_READ;
                step.bound_work += chain_tx::work::COLD_PRESENT_READ;
            }
            if let (Some(c), Path::Money) = (count, verdict.path) {
                let body =
                    a.tx.body_bytes().map_err(|_| ExecError::Invariant("an admitted body that doesn't encode"))?;
                let hid = h::hold_id(&hdr.principal, &address_word(w), a.tx.op_type, a.tx.op_version, &body);
                let stamp = h::stamp(pol);
                let ms = money_spend(view, w)?;
                let window = Window { used: ms.used, at_ms: ms.at_ms };
                let rec_h = held(view, w)?;
                let holds = live(rec_h.as_ref(), &stamp, t);
                step.work += h::payment_work(h::stamp_work(pol), body.len() as u64);
                step.bound_work += h::payment_work(h::STAMP_WORK_MOST, body.len() as u64);
                step.bound_bytes = h::PAYMENT_STATE_BYTES;
                step.reads_spend = true;
                tip_done = true;
                let tip = tip.filter(|_| own);
                if holds.iter().any(|x| x.hold_id == hid && x.due_ms <= t) {
                    // A matching hold is always used, even when the count
                    // would fit; its tip still counts in the window.
                    step.held = Some(record_of(stamp, holds.into_iter().filter(|x| x.hold_id != hid).collect()));
                    if let Some(tc) = tip {
                        let after = tc.and_then(|tc| window.fits(q, t, tc)).ok_or_else(over_tip)?;
                        step.money_spend = Some(MoneySpend { used: after.used, at_ms: after.at_ms, ..ms.clone() });
                    }
                } else {
                    let total = match tip {
                        None => Some(c.amount),
                        Some(tc) => tc.and_then(|tc| h::sum(c.amount, tc)),
                    };
                    let after = total.and_then(|n| window.fits(q, t, n)).ok_or_else(|| over(c.field))?;
                    step.money_spend = Some(MoneySpend { used: after.used, at_ms: after.at_ms, ..ms.clone() });
                    step.count_field = Some(c.field);
                }
            }
        }
    }
    // Any other tip: in the window under MONEY; else, on a stop, a cancel
    // or a lock that W's judgement let through, from the safety bucket.
    // Under MONEY a tip whose charge isn't W's own counts here in nothing.
    if let (Some(tc), false) = (tip, tip_done) {
        let read = chain_tx::work::COLD_PRESENT_READ;
        if meets_money {
            if own {
                let ms = money_spend(view, w)?;
                let window = Window { used: ms.used, at_ms: ms.at_ms };
                let after = tc.and_then(|tc| window.fits(q, t, tc)).ok_or_else(over_tip)?;
                step.money_spend = Some(MoneySpend { used: after.used, at_ms: after.at_ms, ..ms.clone() });
                step.work += read;
                step.bound_work += read;
                step.bound_bytes += h::MONEY_SPEND_STATE_BYTES;
            }
        } else {
            // A helper never moves money.
            if verdict.set & !pol.helpers() == 0 {
                return Err(no_tip());
            }
            // The safety bucket takes only W's own unsponsored
            // transaction's tip: a sponsor's, or one on another principal's
            // transaction, would count in neither, so 1.9's rule refuses it
            // (the draft rules).
            if !own {
                return Err(no_tip());
            }
            // A stop of a pending RECOVERY tips only when none of its signers
            // started it: a recovery with no live PendingStarters (pending
            // when the rule set came into force) never does.
            let recovery_stop =
                verdict.path == Path::SoloStop || matches!(&a.op, Op::PolicyCancel(c) if c.kind == CANCEL_RECOVERY);
            if recovery_stop {
                step.work += read;
                step.bound_work += read;
                let ps = typed::get::<PendingStarters, _>(view, &keys::pending_starters(&address_word(w)))?;
                if !starters_live(rec, &ps, t) || signers.iter().any(|s| ps.starters.contains(s)) {
                    return Err(no_tip());
                }
            }
            let ms = money_spend(view, w)?;
            let safety = Window { used: ms.safety_used, at_ms: ms.safety_at_ms };
            let after = tc.and_then(|tc| safety.fits(h::safety_size(pol.daily_limit), t, tc)).ok_or_else(over_tip)?;
            step.money_spend = Some(MoneySpend { safety_used: after.used, safety_at_ms: after.at_ms, ..ms.clone() });
            step.work += read;
            step.bound_work += read;
            step.bound_bytes += h::MONEY_SPEND_STATE_BYTES;
        }
    }
    let counts = step.money_spend.is_some() || step.held.is_some() || step.item.is_some() || step.work > 0;
    Ok(counts.then_some(step))
}

/// The writes of `step` once the transaction's handler has succeeded, in
/// its metered overlay: MoneySpend, HeldPayments (deleted when none is
/// left), and a HOLD's HOLD_END item on queue 1 at the hold's end.
pub fn apply(s: &mut dyn StateWrite, cx: &Cx<'_>, step: &HoldStep) -> Result<(), Fail> {
    let word = address_word(&step.wallet);
    if let Some(ms) = &step.money_spend {
        typed::put(s, &keys::money_spend(&word), ms)?;
    }
    match &step.held {
        Some(Some(r)) => typed::put(s, &keys::held_payments(&word), r)?,
        Some(None) => records::remove(s, &keys::held_payments(&word)).map_err(ExecError::from)?,
        None => {}
    }
    if let Some((hid, end_ms)) = step.item {
        queue::add(s, queue::EXPIRY, cx.block.time_ms, hold_end_item(&step.wallet, &hid, end_ms))
            .map_err(ExecError::from)?;
    }
    Ok(())
}

/// From rule version 17 the envelope's Receivable check of entry 0's key,
/// when it is not W's own, costs a read: W's step has a judgement (a
/// policy in force) and its first signer is a member's key.
fn entry0_check(rules: &Rules, step: &WalletStep) -> u64 {
    let other = step.verdict.is_some() && step.signers.first().is_some_and(|k| *k != step.wallet);
    if rules.payments_held() && other {
        chain_tx::work::COLD_PRESENT_READ
    } else {
        0
    }
}

/// The section's work in the meter as it starts for a transaction with
/// W's step (`step`): its holds' reads and hashes (`HoldStep::work`), entry
/// 0's Receivable check when its key is not W's own, and each NEW_SIGNER
/// key's, 3,700 each from rule version 17.
pub fn step_work(rules: &Rules, step: Option<&WalletStep>, a: &Admitted) -> u64 {
    let new_signers =
        a.tx.signatures.iter().filter(|e| e.role == chain_tx::wallet_rules::ROLE_NEW_SIGNER).count() as u64;
    let checks = if rules.payments_held() { chain_tx::work::COLD_PRESENT_READ * new_signers } else { 0 };
    let Some(step) = step else { return checks };
    checks + entry0_check(rules, step) + step.holds.as_ref().map_or(0, |x| x.work)
}

/// The section's addition to step 9's bound for W's step: its holds' at
/// their most and their state bytes, and entry 0's Receivable check (the
/// NEW_SIGNER keys' are chain-tx's bound's).
pub fn step_bound(rules: &Rules, step: Option<&WalletStep>, ru_per_byte: u64) -> u64 {
    let Some(step) = step else { return 0 };
    entry0_check(rules, step) + step.holds.as_ref().map_or(0, |x| x.bound(ru_per_byte))
}

/// From rule version 17 entry 0's Receivable check where step 9 builds no
/// step for W (`tx`): an IDENTITY_MERGE, whose entry 0 `merge_signers`
/// holds to the policy of W (`wallet`, the `keyId`'s with a policy in
/// force), and an operation of a shared account its members' rules sign
/// (`shared`), whose entry 0's key counts for its member W
/// (`signer::check_shared`), and from rule version 17 an identity's
/// operation on co-signing's path (`cosign`), whose step is the section's,
/// not W's: `tx` passes `shared` for it too. The envelope checks that key's
/// Receivable when it is not W's own, and from rule version 17 the check
/// costs a read, in the meter as it starts and in step 9's bound alike
/// (5.4 [16]; 1.29 "Receivables").
pub fn entry0_without_step(rules: &Rules, a: &Admitted, wallet: Option<&[u8; 20]>, shared: bool) -> u64 {
    let Some(w) = wallet.filter(|_| rules.payments_held()) else { return 0 };
    let merge = matches!(a.op, Op::IdentityMerge(_));
    if !(merge || shared) {
        return 0;
    }
    match chain_tx::wallet_rules::derived_role0(a) {
        Some(k) if k != *w => chain_tx::work::COLD_PRESENT_READ,
        _ => 0,
    }
}

/// A tip on another principal's transaction whose charge falls on wallet
/// W's address, once fee coverage has chosen W to pay (an identity's fee
/// falling to its wallet W, or a shared account's to its member W, from
/// rule version 10): when W's policy in force has an EVERYDAY rule, it
/// counts once, in W's window only, never in its safety bucket, else
/// 0x042F naming header field 15. `None` when it counts nowhere.
///
/// `own` is W's own step for the transaction, when step 9 made one: the
/// tip counts with the payment's count the step made, as one check of the
/// two (item 3), naming the payment's field when they don't fit; the
/// step's MoneySpend moves here, so the record is written once. A
/// payment's step has read MoneySpend and counted its bytes already;
/// otherwise the tip adds one read and MoneySpend's 150 bytes, in the meter
/// and in step 9's bound (P61 1.29: the payer paragraph, the draft rules
/// lines 28196-28221, and the price row, line 28418 at
/// draft A).
pub fn foreign_tip<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    hdr: &chain_tx::header::TxHeader,
    w: &[u8; 20],
    own: Option<&mut HoldStep>,
    t: u64,
) -> Result<Option<HoldStep>, Fail> {
    if !rules.payments_held() || hdr.tip_per_ru == 0 {
        return Ok(None);
    }
    let Some(rec) = crate::wallet::in_force(view, w, t)? else { return Ok(None) };
    if !h::holds_wallet(&rec.policy) {
        return Ok(None);
    }
    let own = own.filter(|s| s.wallet == *w);
    let (reads_spend, field) = own.as_ref().map_or((false, None), |s| (s.reads_spend, s.count_field));
    let ms = match own.and_then(|s| s.money_spend.take()) {
        Some(ms) => ms,
        None => money_spend(view, w)?,
    };
    let window = Window { used: ms.used, at_ms: ms.at_ms };
    let q = h::window_size(rec.policy.daily_limit, rules);
    let after =
        h::tip_count(hdr).and_then(|tc| window.fits(q, t, tc)).ok_or_else(|| field.map_or_else(over_tip, over))?;
    let (read, bytes) = match reads_spend {
        true => (0, 0),
        false => (chain_tx::work::COLD_PRESENT_READ, h::MONEY_SPEND_STATE_BYTES),
    };
    Ok(Some(HoldStep {
        wallet: *w,
        money_spend: Some(MoneySpend { used: after.used, at_ms: after.at_ms, ..ms }),
        work: read,
        bound_work: read,
        bound_bytes: bytes,
        ..HoldStep::default()
    }))
}

/// QUEUE:HOLD_END for W's hold `hid` ending at `end_ms`.
pub fn hold_end_item(w: &[u8; 20], hid: &B32, end_ms: u64) -> Item {
    let data = [&hid[..], &end_ms.to_be_bytes()[..]].concat();
    Item { kind: h::HOLD_END, due_time: end_ms, object_ref: address_word(w), data }
}

/// QUEUE:HOLD_END's effect at `now`: when W's HeldPayments holds a hold
/// with the item's holdId and endMs, at or before the run, it is removed,
/// the record deleted when none is left. A hold made again with the same
/// holdId after a send ends later, so an earlier item leaves it alone.
pub fn hold_end(s: &mut dyn StateWrite, it: &Item, now: u64) -> Result<(), ExecError> {
    let Some(w) = word_address(&it.object_ref) else { return Ok(()) };
    if it.data.len() != h::HOLD_END_DATA_BYTES {
        return Err(ExecError::Invariant("a HOLD_END item's data"));
    }
    let hid: B32 = it.data[..32].try_into().map_err(|_| ExecError::Invariant("a HOLD_END item's holdId"))?;
    let end_ms =
        u64::from_be_bytes(it.data[32..].try_into().map_err(|_| ExecError::Invariant("a HOLD_END item's end"))?);
    let Some(mut r) = held(&*s, &w)? else { return Ok(()) };
    let before = r.holds.len();
    r.holds.retain(|x| !(x.hold_id == hid && x.end_ms == end_ms && end_ms <= now));
    if r.holds.len() == before {
        return Ok(());
    }
    let k = keys::held_payments(&it.object_ref);
    match r.holds.is_empty() {
        true => records::remove(s, &k)?,
        false => typed::put(s, &k, &r)?,
    }
    Ok(())
}

/// PendingStarters for a RECOVERY_START at opVersion 2 under the section:
/// its `appliesAtMs` and the key addresses of its starters, in member
/// order, so a later change that shifts member positions doesn't change
/// whom it names.
pub fn starters_written(pol: &WalletPolicy, starters: u16, applies_at_ms: u64) -> PendingStarters {
    let starters = pol
        .policy
        .members
        .iter()
        .enumerate()
        .filter(|(i, _)| *i < 16 && starters >> i & 1 == 1)
        .filter_map(|(_, m)| word_address(&m.id))
        .collect();
    PendingStarters { applies_at_ms, starters }
}

/// Writes W's PendingStarters (RECOVERY_START at opVersion 2 under the
/// section), overwriting any.
pub fn write_starters(s: &mut dyn StateWrite, w: &[u8; 20], ps: &PendingStarters) -> Result<(), Fail> {
    Ok(typed::put(s, &keys::pending_starters(&address_word(w)), ps)?)
}

/// Deletes W's PendingStarters (a stop of its recovery).
pub fn delete_starters(s: &mut dyn StateWrite, w: &[u8; 20]) -> Result<(), Fail> {
    let k = keys::pending_starters(&address_word(w));
    if records::exists(&*s, &k).map_err(ExecError::from)? {
        records::remove(s, &k).map_err(ExecError::from)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
