//! Fee modes 1 and 2 (P61 1.34, "Fee sponsors"; rule
//! version 12's mode 2 sponsor): a sponsor is a
//! different payer for 6.3's same numbers. A sponsor pays fees only and can never
//! move the sponsored person's money.
//!
//! **Step 9**, in 5.7's order:
//! - part 2, after signer resolution (`resolve`): mode 1's allowance exists,
//!   is before its `expiresAt` and in the currency, else 0x0306; the first
//!   beneficiary that matches (an identity as the principal, an address as
//!   entry 0's wallet), the operation listed and the slot under
//!   `sponsorFailStrikes` failures today, else 0x0308; from rule version 12
//!   (P61 1.34; `Rules::mode2_no_rules`), mode 2's
//!   sponsor address has no AccountPolicy, read for presence alone, else
//!   0x0306 naming header field 12: a wallet with rules sponsors through an
//!   allowance alone;
//! - part 3: a mode-1 tip needs ALLOWS_TIPS and the allowance paying the
//!   failure, else 0x0213 naming header field 15;
//! - part 6 (`cover`): `maxFee >= worst`; mode 2 the sponsor's address
//!   holds `reserve`, else 0x0305 naming header field 12; mode 1 the caps,
//!   else 0x0307, then a second payer by 6.3's rule where the allowance
//!   does not pay a failure, else 0x0305 with detail 0; a session key's FEE
//!   budget, whoever pays.
//!
//! **Execution**: the envelope writes the slot's SponsorUse when absent
//! (`envelope`) and the mode-2 sponsor's Receivable (`tx`); `reserve`
//! leaves the allowance's balance (and the second payer) or the sponsor's address
//! (`take_reserve`); after the handler one holder is charged and every
//! other reservation returns whole, and the allowance's charges go to the
//! slot's SponsorUse, a failure it paid a strike (`settle`).

use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::Admitted;
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::sponsor::{flags, member};

use super::{arithmetic, day_of, fee_budget_left, payer_of, wallet_payer, Charge, Fee, FeeStep, Payer, TxTerms};
use crate::error::{ExecError, Fail};
use crate::held_money;
use crate::money;
use crate::typed::{self, SponsorAllowance, SponsorUse};

/// Header field 12, `sponsorRef`, which 0x0306, 0x0307 and 0x0308 name.
pub const SPONSOR_REF_FIELD: u32 = 12;

/// A sponsored transaction's payer, as step 9 resolved it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sponsor {
    /// Fee mode 1: allowance `id`'s balance, set by `sponsor`, pays, for
    /// beneficiary `slot`, on cycle day `day`; `pays_failure` whether it pays this
    /// transaction's failure; `second` the holder a failure is charged to
    /// when it does not (6.3's payer), set by fee coverage.
    Allowance { id: B32, sponsor: [u8; 20], slot: u8, day: u32, pays_failure: bool, second: Option<(HolderKind, B32)> },
    /// Fee mode 2: the sponsor's `Balance[ADDRESS s]`.
    Address([u8; 20]),
}

fn rule(code: u16, field: u32) -> Fail {
    Fail::Rule(Reject::header(code, field))
}

/// 6.3's terms for the transaction, its `worst` and `reserve`, with the
/// payer's `balance`: what a sponsor's checks read.
fn priced(a: &Admitted, step: &FeeStep<'_>, balance: u128) -> Result<Fee, Fail> {
    let h = &a.tx.header;
    let len = u64::try_from(a.size).map_err(|_| ExecError::Invariant("a transaction past 2^64 bytes"))?;
    let terms = TxTerms::new(len, h.max_work, h.max_fee, h.tip_per_ru);
    let fee = step.block.fee_rules.fee(&step.block.base_fees, terms, Payer::AddressAccount, balance, None);
    Ok(fee.map_err(arithmetic)?)
}

/// The slot whose beneficiary the transaction is: the first member, in
/// list order, that is its principal (an identity) or its entry 0's
/// wallet (an address, whatever the principal). A session key matches only
/// by its identity.
fn slot_of(a: &Admitted, al: &SponsorAllowance) -> Option<u8> {
    let h = &a.tx.header;
    al.beneficiaries
        .iter()
        .position(|m| match m.kind {
            member::PRINCIPAL => h.principal != ZERO32 && m.value == h.principal,
            member::ADDRESS => !h.is_session_key() && m.value == h.key_id,
            _ => false,
        })
        .map(|j| j as u8)
}

/// What step 9's part 2 finds of a fee mode 1 transaction's allowance: its
/// record, the transaction's slot and cycle day, and whether the allowance
/// pays the transaction's failure; or part 2's refusal, 0x0306 or 0x0308.
/// `resolve` and `account_may_pay` both read it, so they can't drift.
struct Mode1 {
    al: SponsorAllowance,
    slot: u8,
    day: u32,
    pays_failure: bool,
}

fn mode1<V: StateView + ?Sized>(view: &V, a: &Admitted, step: &FeeStep<'_>, now_ms: u64) -> Result<Mode1, Fail> {
    let id = a.tx.header.sponsor_ref;
    let k = keys::sponsor_allowance(&id);
    if !records::exists(view, &k)? {
        return Err(rule(codes::SPONSOR_INVALID, SPONSOR_REF_FIELD));
    }
    let al = typed::get::<SponsorAllowance, _>(view, &k)?;
    if now_ms >= al.expires_at || al.asset_id != step.rules.currency_asset {
        return Err(rule(codes::SPONSOR_INVALID, SPONSOR_REF_FIELD));
    }
    let not_eligible = || rule(codes::SPONSOR_NOT_ELIGIBLE, SPONSOR_REF_FIELD);
    let slot = slot_of(a, &al).ok_or_else(not_eligible)?;
    let used = typed::get::<SponsorUse, _>(view, &keys::sponsor_use(&id, slot))?;
    let day = day_of(now_ms)?;
    let (_, failures, fail_spent) = used.day_counts(day);
    if !al.ops.contains(&a.op.code()) || failures >= step.rules.sponsor_fail_strikes {
        return Err(not_eligible());
    }
    let reserve = priced(a, step, 0)?.reserve();
    let pays_failure = al.flags & flags::COVERS_FAILURES != 0
        && fail_spent.checked_add(reserve).is_some_and(|x| x <= al.per_beneficiary_day_fail_cap);
    Ok(Mode1 { al, slot, day, pays_failure })
}

/// Step 9's parts 2 and 3 for fee modes 1 and 2, after signer resolution
/// and before the nonce. Sets the step's sponsor; nothing for mode 3.
pub fn resolve<V: StateView + ?Sized>(view: &V, a: &Admitted, step: &FeeStep<'_>, now_ms: u64) -> Result<(), Fail> {
    let h = &a.tx.header;
    // A step resolves afresh: no sponsor, and none recorded as having paid.
    step.sponsor.set(None);
    step.sponsor_paid.set(None);
    match h.fee_mode {
        1 => {
            let Mode1 { al, slot, day, pays_failure } = mode1(view, a, step, now_ms)?;
            // Part 3: a tip under an allowance is the allowance's money.
            if h.tip_per_ru > 0 && !(al.flags & flags::ALLOWS_TIPS != 0 && pays_failure) {
                return Err(rule(codes::TIP_NEEDS_MONEY, super::TIP_PER_RU_FIELD));
            }
            let (id, sponsor) = (h.sponsor_ref, al.sponsor);
            step.sponsor.set(Some(Sponsor::Allowance { id, sponsor, slot, day, pays_failure, second: None }));
        }
        2 => {
            let s = word_address(&h.sponsor_ref).ok_or(ExecError::Invariant("step 5's sponsor reference"))?;
            // From rule version 12 (P61 1.34), a
            // sponsor whose wallet has rules: a mode-2 approval is one key's
            // signature, which those rules never check. The record is read
            // for presence alone, never decoded, so a record of any form or
            // length refuses.
            if step.rules.mode2_no_rules() && records::exists(view, &crate::wallet::key(&s))? {
                return Err(rule(codes::SPONSOR_INVALID, SPONSOR_REF_FIELD));
            }
            step.sponsor.set(Some(Sponsor::Address(s)));
        }
        _ => {}
    }
    Ok(())
}

/// Step 9's part 6 for a sponsored transaction (`super::cover` hands it
/// on): the checks in the section's order. Keeps the terms for the charge.
pub fn cover<V: StateView + ?Sized>(view: &V, a: &Admitted, step: &FeeStep<'_>, t_ms: u64) -> Result<Fee, Fail> {
    let h = &a.tx.header;
    let cur = &step.rules.currency_asset;
    let sp = step.sponsor.get().ok_or(ExecError::Invariant("fee coverage before sponsor resolution"))?;
    let terms = priced(a, step, u128::MAX)?;
    step.fee.set(Some(terms));
    // The account's own payer pays nothing unless it is mode 1's second
    // payer (below), which then pays as under fee mode 3 (P61 1.34).
    step.wallet.set(None);
    step.own_address.set(false);
    step.account_terms.set(None);
    if terms.coverage_faults(None).iter().any(|(check, _)| *check == 2) {
        return Err(rule(codes::FEE_UNCOVERED, 13));
    }
    let reserve = terms.reserve();
    let fee = match sp {
        Sponsor::Address(s) => {
            let held = money::balance(view, HolderKind::Address, &address_word(&s), cur)?;
            if held < reserve {
                return Err(rule(codes::FEE_UNCOVERED, SPONSOR_REF_FIELD));
            }
            priced(a, step, held)?
        }
        Sponsor::Allowance { id, sponsor, slot, day, pays_failure, .. } => {
            let al = typed::get::<SponsorAllowance, _>(view, &keys::sponsor_allowance(&id))?;
            let held = held_money::held(view, &id, cur)?;
            let used = typed::get::<SponsorUse, _>(view, &keys::sponsor_use(&id, slot))?;
            let (day_spent, _, _) = used.day_counts(day);
            let over = |cap: u128, spent: u128| cap != 0 && spent.checked_add(reserve).is_none_or(|x| x > cap);
            if reserve > al.per_action_cap
                || reserve > held
                || over(al.per_beneficiary_cap, used.spent)
                || over(al.per_beneficiary_day_cap, day_spent)
            {
                return Err(rule(codes::SPONSOR_CAP, SPONSOR_REF_FIELD));
            }
            let mut second = None;
            if !pays_failure {
                // 6.3's payer of an unsponsored transaction: the signing
                // wallet at principal zero; for an identity, rule version
                // 7's one payer.
                let (payer, mut balance) = payer_of(view, a, cur)?;
                let mut holder = match payer {
                    Payer::Principal => (HolderKind::Principal, h.principal),
                    _ => (HolderKind::Address, h.key_id),
                };
                if payer == Payer::Principal && step.rules.waves() {
                    let entry0 = || chain_tx::wallet_rules::derived_signers(a).0;
                    if let Some(w) = wallet_payer(view, step.rules, h, &a.op, balance, reserve, t_ms, &entry0)? {
                        holder = (HolderKind::Address, address_word(&w));
                        balance = money::balance(view, HolderKind::Address, &holder.1, cur)?;
                        // As fee mode 3's coverage: the identity's wallet
                        // pays, its own money when it signs.
                        step.wallet.set(Some(w));
                        step.own_address.set(!h.is_session_key());
                    }
                }
                if balance < reserve {
                    return Err(Fail::Rule(Reject::new(codes::FEE_UNCOVERED)));
                }
                // The second payer's own terms, on its own balance, which
                // step 9's money checks on the account read.
                step.account_terms.set(Some(priced(a, step, balance)?));
                second = Some(holder);
            }
            step.sponsor.set(Some(Sponsor::Allowance { id, sponsor, slot, day, pays_failure, second }));
            priced(a, step, held)?
        }
    };
    step.fee.set(Some(fee));
    if h.is_session_key() && fee_budget_left(view, &h.auth_ref, cur)? < reserve {
        return Err(rule(codes::FEE_UNCOVERED, 5));
    }
    Ok(fee)
}

/// Whether the account's own payer may be charged the transaction's fee,
/// before step 9 resolves the sponsor (P61 1.34): under fee mode 3, and
/// under fee mode 1 unless its allowance pays the transaction's failure;
/// never under fee mode 2. An allowance that `resolve` would refuse counts
/// as paying nothing: that transaction fails there anyway. Wallet rules'
/// judgement reads it for an EVERYDAY payment's spendable, so `maxFee`
/// comes off a wallet's balance only when the wallet may pay it. It reads
/// what `resolve` reads and writes nothing.
pub fn account_may_pay<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    step: &FeeStep<'_>,
    now_ms: u64,
) -> Result<bool, Fail> {
    match a.tx.header.fee_mode {
        1 => match mode1(view, a, step, now_ms) {
            Ok(m) => Ok(!m.pays_failure),
            Err(Fail::Rule(_)) => Ok(true),
            Err(stop) => Err(stop),
        },
        2 => Ok(false),
        _ => Ok(true),
    }
}

/// Step 9's checks on a sponsored draft, as a block runs them: the wallet's
/// judgement and the signers' count of the daily fee allowance
/// (`wallet::draft_counts`, over the key addresses the draft names),
/// `resolve`, fee coverage with work bound `bound`, then the money checks
/// on the account (`super::account_checks`). Returns the sponsor fee
/// coverage completed. API mode's draft and the local API's transfer
/// draft both run it, so a draft refused here is refused by the block.
#[allow(clippy::too_many_arguments)]
pub fn draft_checks<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    block: &super::BlockFees<'_>,
    rules: &chain_tx::rules::Rules,
    bound: u64,
    signers: &[[u8; 20]],
    new_signers: &[[u8; 20]],
    now_ms: u64,
) -> Result<Option<Sponsor>, Fail> {
    let may_pay = account_may_pay(view, a, &FeeStep::new(block, false, rules), now_ms)?;
    let (counts, wallet_counts) = crate::wallet::draft_counts(view, rules, a, signers, new_signers, may_pay, now_ms)?;
    let step = FeeStep::new(block, counts, rules);
    if let Some(c) = wallet_counts {
        step.set_wallet_counts(c);
    }
    resolve(view, a, &step, now_ms)?;
    super::cover(view, a, &step, bound, now_ms)?;
    super::account_checks(view, a, &step, now_ms)?;
    Ok(step.sponsor())
}

/// The envelope's write for fee mode 1: the slot's SponsorUse when absent,
/// (0, the block's cycle day, 0, 0, 0), whatever the handler does.
pub fn envelope(s: &mut dyn StateWrite, step: &FeeStep<'_>) -> Result<(), ExecError> {
    if let Some(Sponsor::Allowance { id, slot, day, .. }) = step.sponsor.get() {
        let k = keys::sponsor_use(&id, slot);
        if !records::exists(&*s, &k)? {
            typed::put(s, &k, &SponsorUse { day, ..SponsorUse::default() })?;
        }
    }
    Ok(())
}

/// Before the handler: `reserve` leaves the sponsor's address (mode 2), or
/// the allowance's balance and, where the allowance does not pay a
/// failure, the second payer too (mode 1).
pub fn take_reserve(s: &mut dyn StateWrite, sp: Sponsor, fee: &Fee, cur: &B32) -> Result<(), ExecError> {
    let r = fee.reserve();
    match sp {
        Sponsor::Address(a) => money::debit(s, HolderKind::Address, &address_word(&a), cur, r),
        Sponsor::Allowance { id, second, .. } => {
            money::debit(s, held_money::KIND, &id, cur, r)?;
            match second {
                Some((kind, holder)) => money::debit(s, kind, &holder, cur, r),
                None => Ok(()),
            }
        }
    }
}

fn give(s: &mut dyn StateWrite, kind: HolderKind, holder: &B32, cur: &B32, amount: u128) -> Result<(), ExecError> {
    if amount == 0 {
        return Ok(());
    }
    money::credit(s, kind, holder, cur, amount)
}

/// After the handler, the charge `c` (base and tip already paid out by
/// `super::pay`): the refund to the holder that paid and every other
/// reservation back whole; for mode 1 the allowance's charge added to the
/// slot's SponsorUse, the day's counts started again on a new cycle day,
/// and a failed handler it paid a strike. Returns whether the second payer
/// paid, so the charge is its own (its FeeSpend).
pub fn settle(
    s: &mut dyn StateWrite,
    sp: Sponsor,
    fee: &Fee,
    c: &Charge,
    ok: bool,
    cur: &B32,
) -> Result<bool, ExecError> {
    let r = fee.reserve();
    match sp {
        Sponsor::Address(a) => {
            give(s, HolderKind::Address, &address_word(&a), cur, c.refund)?;
            Ok(false)
        }
        Sponsor::Allowance { id, slot, day, second, .. } => {
            if let (Some((kind, holder)), false) = (second, ok) {
                // A failure the allowance does not pay: the second payer is
                // charged, the allowance's `reserve` returns whole and nothing
                // is counted against it.
                give(s, kind, &holder, cur, c.refund)?;
                give(s, held_money::KIND, &id, cur, r)?;
                return Ok(true);
            }
            give(s, held_money::KIND, &id, cur, c.refund)?;
            if let Some((kind, holder)) = second {
                give(s, kind, &holder, cur, r)?;
            }
            let k = keys::sponsor_use(&id, slot);
            let mut u = typed::get_present::<SponsorUse, _>(&*s, &k, "the envelope's SponsorUse")?;
            if u.day != day {
                u = SponsorUse { day, day_spent: 0, day_failures: 0, day_fail_spent: 0, ..u };
            }
            let add = |x: u128| x.checked_add(c.charge).ok_or(ExecError::Invariant("a sponsor's spent past 2^128"));
            u.spent = add(u.spent)?;
            u.day_spent = add(u.day_spent)?;
            if !ok {
                u.day_fail_spent = add(u.day_fail_spent)?;
                u.day_failures = u.day_failures.checked_add(1).ok_or(ExecError::Invariant("strikes past 255"))?;
            }
            typed::put(s, &k, &u)?;
            Ok(false)
        }
    }
}

/// `sponsorWork` (5.4): added to a sponsored transaction's opWork first,
/// so a failed handler pays it too. From rule version 12 (P61 1.34,
/// the reference), mode 2's adds the read of the sponsor's
/// AccountPolicy at the absent price: a present one refuses the transaction
/// at `resolve`, before anything is metered.
pub fn work(fee_mode: u8, rules: &chain_tx::rules::Rules) -> u64 {
    let p = rules.prices();
    let (charged, _) = chain_tx::work::sponsor::rules_read(fee_mode, rules.mode2_no_rules(), p);
    chain_tx::work::sponsor::sponsor_work(fee_mode, p) + charged
}

/// What a sponsored transaction adds to step 9's work bound: its
/// `sponsorWork`, with mode 2's read of the sponsor's AccountPolicy at the
/// present price from rule version 12 (P61 1.34), and
/// its `sponsorState` at `stateRuPerByte`.
pub fn bound(fee_mode: u8, rules: &chain_tx::rules::Rules) -> u64 {
    let p = rules.prices();
    let (_, most) = chain_tx::work::sponsor::rules_read(fee_mode, rules.mode2_no_rules(), p);
    let state = chain_tx::work::sponsor::sponsor_state(fee_mode) * u64::from(rules.state_ru_per_byte);
    chain_tx::work::sponsor::sponsor_work(fee_mode, p) + most + state
}
