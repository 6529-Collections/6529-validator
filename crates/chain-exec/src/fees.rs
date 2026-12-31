//! Section 6 in execution: what a transaction pays and where it goes
//! (CHAIN-SPEC 6.3, 6.4), the block's base fees and its end (6.1, 6.2), and
//! 1.9's daily fee allowance, whose FeeSpend the charge writes. The prices
//! and the arithmetic are chain-econ's (`chain_econ::fees`); this module
//! reads and writes the records.
//!
//! **Step 9** (5.7's parts 6 and 7, `tx::execute_charged`):
//! 1. Fee coverage (`cover`): `worst = len x b1 + maxWork x b2`, `reserve =
//!    min(maxFee, worst + maxWork x tipPerRU)`; a KEEP or LEAVE whose payer
//!    holds less than `worst` is due no fee and skips the rest; `maxFee >=
//!    worst`, else 0x0305 naming header field 13; the payer holds
//!    `reserve`, else 0x0305 with detail 0; a session key's grant has
//!    `reserve` of its FEE budget left, else 0x0305 naming header field 5.
//!    The payer is 6.3's: a claim's claimed total, the signing wallet's
//!    address balance for IDENTITY_CREATE at principal zero, else
//!    `Balance[PRINCIPAL p]`. From rule version 7 (`Rules::waves`) an
//!    identity's transaction has one payer of two (`wallet_payer`): the
//!    principal when `Balance[PRINCIPAL p]` covers `reserve`, else one
//!    wallet, all of it: the signing wallet, or a session key's identity's
//!    anchor wallet. The holder is chosen here once; the reservation and
//!    the refund use it (`FeeStep::wallet`). A session key's transaction
//!    the anchor pays carries no tip: tipPerRU above 0 is 0x0305 naming
//!    header field 15, after check 1 and before checks 2 to 4
//!    (`anchor_tip`).
//! 2. The daily fee allowance (`check`): a counted transaction once the
//!    day's `spent` has reached `policyFeePerDay` fails 0x0214.
//! 3. The work bound (0x1009, `tx::admission_bound`), then the block
//!    budget: the block's RU before this transaction plus its `maxWork`
//!    within TXS's RU `maxPerBlock`, else 0x030B naming header field 14.
//!
//! **Execution** (5.1 step 4): after the envelope's writes `reserve` leaves
//! the payer (`take_reserve`), so the handler sees the balance without it;
//! a claim's handler takes it from the claimed total instead (1.10,
//! `FeeStep::claim_reservation`). Whether the handler succeeds or fails,
//! `pay` takes the charge from the outcome: `base` to FEE_POOL and
//! `FeeShares.unassigned`, `tip` to the FEE_ACCRUAL of the proposer key's
//! bucket, the refund to 6.3's holder, the charge to FeeSpend for a
//! counted transaction and to a session key's FEE budget `spent`. None of
//! these writes is metered (5.4).
//!
//! **End of block** (6.2, `end_of_block`): FeeMarket becomes the next
//! block's base fee of each resource of the rule set, the record of any
//! other resource is deleted, and header field 13 lists each resource's
//! use and base fee. Then the fee recipients (6.4 and "Settled for
//! sections 5 to 7", `shares_at_block_end`): each vote the block first
//! includes is paid from its slot's FeeShare, the shares no later block can
//! pay close into `FeeShares.unassigned`, and the block's own FeeShare
//! opens with all of it. The arithmetic is `chain_econ::awards::block_end`;
//! the votes, their weights and the slot's committee weight come from the
//! block (sections 7 and 8).
//!
//! **1.9's daily fee allowance.** While a policy is in force for p, a
//! transaction of p whose wallet signers do not meet the MONEY rule (a
//! session key never does), and that is no PENDING_CLAIM, IDENTITY_KEEP or
//! IDENTITY_LEAVE, counts: chain-tx's `Signers::fee_allowance`. Its
//! `worst` is not compared with what is left: its charge adds to `spent`,
//! which may pass the allowance once. A record of another day reads 0.
//!
//! **The key-epoch envelope** (P61 "Private groups", `cover_epoch`,
//! `take_reserve_epoch`, `pay_epoch`): a group's epoch key's transaction is
//! paid by the group's payer as a transaction its wallet `payerWallet`
//! signed would be (6.3's one payer, D196): `Balance[PRINCIPAL payer]` when
//! it holds the whole reservation, else `Balance[ADDRESS payerWallet]`,
//! never split. Within the group's day cap, half of it for a proposal,
//! until `payUntilMs`. The refund goes back to the source, and the charge
//! to the group's `daySpent`; no FeeSpend, no FEE budget, no tip.

use std::cell::Cell;
use std::collections::BTreeMap;

use chain_econ::awards::{self, VoteWindow};
use chain_econ::fees as econ;
use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{check_fee_allowance, Admitted};
use chain_tx::hash::{address_word, keccak256, word_address, Abi, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::{budget, Op};
use chain_tx::private_groups::{self as pg, RefSlots};
use chain_tx::rules::Rules;

pub use chain_econ::fees::{Charge, Fee, FeeRules, Payer, RefundTo, ResourceUse, TxTerms};

mod draft;
mod position;
pub use crate::handlers::champion_governance::draw_history::{First, Holder, Policy};
pub use crate::handlers::champion_governance::timeline::{
    terms::TermIndex, Frame as ChampionFrame, Item as ChampionItem, ListDisposition, Timeline,
};
pub(crate) use position::{AcceptedPosition, Projection};
pub mod sponsor;
pub use sponsor::Sponsor;

use crate::error::{ExecError, Fail};
use crate::money;
use crate::params::DAY_MS;
use crate::typed::{self, Capability, FeeMarket, FeeShare, FeeShares, FeeSpend, Principal, PrivateGroup};

/// `SystemAccount(name)`, a protocol pool's holder (P31 Â§2.8):
/// `H("6529.SystemAccount.v1", keccak256(name))`.
pub fn system_account(name: &str) -> B32 {
    Abi::tagged("6529.SystemAccount.v1").bytes32(&keccak256(name.as_bytes())).hash()
}

/// FEE_POOL's holder, which every base fee joins (6.4).
pub fn fee_pool() -> B32 {
    system_account("FEE_POOL")
}

pub(crate) fn is_rotation(a: &Admitted) -> bool {
    (a.tx.op_type, a.tx.op_version) == chain_tx::champion_governance::rotation::FORM
}

pub(crate) fn is_voted_act(a: &Admitted) -> bool {
    a.tx.op_type == chain_tx::champion_lifecycle::ACT
        && a.tx.op_version == chain_tx::champion_lifecycle::VOTED_ACT_VERSION
}

pub(crate) fn is_voted_open(a: &Admitted) -> bool {
    is_voted_act(a)
        && a.tx.body.as_struct().and_then(|f| f.first()).and_then(|p| p.as_uint())
            == Some(u128::from(chain_tx::champion_lifecycle::voted::OPEN))
}

pub(crate) fn is_personal_act(a: &Admitted) -> bool {
    a.tx.op_type == chain_tx::champion_lifecycle::ACT && a.tx.op_version == 3
}

// Only ordinary, covered principal fees. No relay, sponsor, anchor
// substitution, waived fee, fixed quote, discretionary debit, or tip.
pub(crate) fn personal_reserve(step: &FeeStep<'_>, h: &TxHeader) -> Result<u128, Fail> {
    if h.tip_per_ru != 0 {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
    }
    covered_principal(step, h)
}

// The two 1113 forms compete at the ordinary fee and tip. Nothing in
// this check modifies the price, credits the payer, or advances the nonce.
pub(crate) fn ballot_reserve(step: &FeeStep<'_>, a: &Admitted) -> Result<u128, Fail> {
    if !crate::ordered::is_ballot_in(a, step.rules)
        || a.tx.header.key_type != 1
        || a.tx.header.auth_ref != ZERO32
        || a.op.code() != a.tx.op_type
        || a.op.version() != a.tx.op_version
    {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
    }
    covered_principal(step, &a.tx.header)
}

fn covered_principal(step: &FeeStep<'_>, h: &TxHeader) -> Result<u128, Fail> {
    let denied = || Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0);
    let f = step.terms().ok_or_else(denied)?;
    if h.principal == ZERO32
        || h.fee_mode != 3
        || h.sponsor_ref != ZERO32
        || step.sponsor().is_some()
        || step.wallet().is_some()
        || f.payer() != Payer::Principal
        || !f.due()
        || f.reserve() == 0
        || f.reserve() > h.max_fee
    {
        return Err(denied());
    }
    Ok(f.reserve())
}

// Check the single native payment. The daily ledger records this value,
// but does not receive or debit any money.
pub(crate) fn personal_paid(c: &Charge, reserve: u128) -> Result<(), ExecError> {
    if c.tip != 0 || c.base != c.charge || c.charge == 0 || c.charge.checked_add(c.refund) != Some(reserve) {
        return Err(ExecError::Invariant("personal ACT fee conservation"));
    }
    Ok(())
}

/// A chain-econ refusal as a step-9 refusal.
fn refused(r: econ::Refusal) -> Fail {
    Fail::Rule(Reject { code: r.code, detail: r.detail })
}

/// chain-econ's arithmetic past its range, which admission rules out.
fn arithmetic(_: chain_econ::Error) -> ExecError {
    ExecError::Invariant("section 6's arithmetic past its range")
}

/// What a block's transactions are judged and charged against (6.3): its
/// fee rules, its base fees (`base_fees_of`), the `ruUsed` of its
/// transactions before this one, and the proposer, whose key's bucket,
/// `money::key_bucket(account, keyId)`, takes the tips in its FEE_ACCRUAL.
#[derive(Clone, Debug)]
pub struct BlockFees<'r> {
    pub fee_rules: &'r FeeRules,
    pub base_fees: Vec<(u8, u128)>,
    pub ru_so_far: u64,
    /// The block's proposer, `(account, keyId)`: its key's bucket takes
    /// the tips, enrolled by the first (6.4, 7.3). `account` is the
    /// block's one reading of the names, after its VOTES, AUTH and FAULTS
    /// sections (5.1 step 3), the one its end takes too: a binding in its
    /// TXS moves no tip (vector `tipAtBinding`).
    pub proposer: (B32, B32),
}

/// 6.2: the block's base fee of each resource of its rule set:
/// `FeeMarket[r]` after slot processing, raised to r's floor, or the floor
/// with no record. That is the parent's record, but in the block whose
/// slot processing runs the switch step, the floors it wrote (3.6).
pub fn base_fees_of<V: StateView + ?Sized>(view: &V, fee_rules: &FeeRules) -> Result<Vec<(u8, u128)>, ExecError> {
    let mut market = Vec::new();
    for (id, _) in fee_rules.resources() {
        let k = keys::fee_market(*id);
        if records::exists(view, &k)? {
            market.push((*id, typed::get::<FeeMarket, _>(view, &k)?.base_fee));
        }
    }
    fee_rules.base_fees(&market).map_err(arithmetic)
}

/// What section 6's fee step hands steps 9 and 10 of one transaction.
#[derive(Debug)]
pub struct FeeStep<'r> {
    pub block: &'r BlockFees<'r>,
    /// chain-tx's `Signers::fee_allowance`: whether the transaction counts
    /// against its account's daily allowance.
    pub counts: bool,
    /// The rule set in force: `policyFeePerDay`.
    pub rules: &'r Rules,
    /// Step 9's terms, once fee coverage has run.
    fee: Cell<Option<Fee>>,
    /// From rule version 7, the wallet that pays an identity's fee when its
    /// leftover is short (`wallet_payer`), once fee coverage has chosen it:
    /// `reserve` leaves its `Balance[ADDRESS w]` and the refund returns
    /// there. `None` when any other holder pays.
    wallet: Cell<Option<[u8; 20]>>,
    /// Whether that wallet is the transaction's own signer, paying from its
    /// own address: a wallet's transaction, not a session key's, whose fee
    /// the anchor wallet pays.
    own_address: Cell<bool>,
    /// The part of a claim's reservation its handler held back.
    held_back: Cell<u128>,
    /// The block's slot on its schedule's clock, for a private group's
    /// reference slot (`at_slot`): `None` until the block gives it.
    ref_slots: Option<RefSlots>,
    position: Option<AcceptedPosition<'r>>,
    pub(crate) store_creation: Option<&'r crate::handlers::standing::follow::producer::Attachment>,
    /// Fee modes 1 and 2 (P61 "Fee sponsors: rule version 11"): the
    /// sponsor step 9 resolved (`sponsor::resolve`) and fee coverage
    /// completed. `None` for fee mode 3.
    sponsor: Cell<Option<sponsor::Sponsor>>,
    /// The sponsor that paid the charge, which `pay` records: `None` in fee
    /// mode 3 and where a second payer paid a failure.
    sponsor_paid: Cell<Option<sponsor::Sponsor>>,
    /// Rule version 9 (proposed): whether the charge counts against the
    /// paying wallet's own allowance when that wallet has a policy
    /// (`set_wallet_counts`), for an identity's transaction whose fee its
    /// wallet pays.
    wallet_counts: Cell<bool>,
    /// P61 "Private groups": a group's stop that 1.29 never starves
    /// (`set_safety_stop`), free of both allowances.
    safety_stop: Cell<bool>,
    /// The terms of the account's own payer, when it may be charged: fee
    /// mode 3's terms, or fee mode 1's second payer's, priced on its own
    /// balance (P61 1.34); `None` while a sponsor pays whatever the
    /// outcome, and before fee coverage.
    account_terms: Cell<Option<Fee>>,
}

impl<'r> FeeStep<'r> {
    // This is a comparison against the native Section 6 terms on a private
    // fixture. It does not modify cover, select an account, or admit a tx.
    #[cfg(test)]
    pub(crate) fn projected_champion(
        block: &'r BlockFees<'r>,
        rules: &'r Rules,
        terms: TxTerms,
        available: u128,
    ) -> Option<Self> {
        let step = Self::new(block, false, rules);
        let price = block.fee_rules.fee(&block.base_fees, terms, Payer::Principal, available, None).ok()?;
        price.cover(None).ok()?;
        step.fee.set(Some(price));
        Some(step)
    }

    pub fn new(block: &'r BlockFees<'r>, counts: bool, rules: &'r Rules) -> FeeStep<'r> {
        FeeStep {
            block,
            counts,
            rules,
            fee: Cell::new(None),
            wallet: Cell::new(None),
            own_address: Cell::new(false),
            held_back: Cell::new(0),
            wallet_counts: Cell::new(false),
            ref_slots: None,
            position: None,
            store_creation: None,
            safety_stop: Cell::new(false),
            sponsor: Cell::new(None),
            sponsor_paid: Cell::new(None),
            account_terms: Cell::new(None),
        }
    }

    /// The terms of the account's own payer once fee coverage has run:
    /// fee mode 3's, or fee mode 1's second payer's, which pays a failure
    /// the allowance doesn't (P61 1.34). `None` when a sponsor pays
    /// whatever the outcome, fee mode 2 and fee mode 1 paying failures:
    /// then the signing wallet pays nothing, and step 9's money checks on
    /// it, its reserve and its daily fee allowance, don't run.
    pub fn account_terms(&self) -> Option<Fee> {
        self.account_terms.get()
    }

    /// The sponsor of a fee mode 1 or 2 transaction, once step 9 has
    /// resolved it; `None` for fee mode 3.
    pub fn sponsor(&self) -> Option<sponsor::Sponsor> {
        self.sponsor.get()
    }

    /// The sponsor that paid the charge, once `pay` has run: fee mode 2's,
    /// or fee mode 1's allowance; `None` in fee mode 3 and where the
    /// handler failed and a second payer paid. A node's index reads it
    /// (chain-block's `Applied::fee_payers`); consensus never does.
    pub fn sponsor_paid(&self) -> Option<sponsor::Sponsor> {
        self.sponsor_paid.get()
    }

    /// The wallet fee coverage chose to pay an identity's fee from rule
    /// version 7 (`wallet_payer`); `None` when another holder pays.
    pub fn wallet(&self) -> Option<[u8; 20]> {
        self.wallet.get()
    }

    /// Whether the transaction's charge counts against its account's daily
    /// fee allowance (P61 1.9, FeeSpend): step 9 counts it (`counts`), unless
    /// the signing wallet pays it from its own address (`wallet`, rule
    /// version 7's payer, for a wallet's transaction): that is the signer's
    /// own money, which the allowance doesn't guard, so it is neither checked
    /// nor counted. Any other payer is checked (0x0214) and counted: the
    /// account's balance, and the anchor wallet that pays a session key's fee,
    /// since a key a stolen wallet granted alone would otherwise spend the
    /// anchor's money unchecked (P61, "Shared accounts and identity policies: rule version 9"). Valid once
    /// fee coverage has chosen the payer. The account is
    /// `wallet::allowance_account`'s: the principal, or with principal zero
    /// a wallet with a policy's own address word.
    pub fn counted(&self) -> bool {
        self.counts && !self.own_address.get() && !self.safety_stop.get()
    }

    /// Private groups (1.29's "Safety transactions are never
    /// starved"): step 9 found the transaction a group's stop that is free
    /// of the daily fee allowances (`private_groups::safety_stop`), so
    /// neither p's (`counted`) nor the paying wallet's (`wallet_counted`)
    /// is checked or counted, and the paying wallet's reserve, which binds
    /// counted charges alone, does not bind it. Step 9 sets it after the
    /// signer and tip rules have passed.
    pub fn set_safety_stop(&self) {
        self.safety_stop.set(true);
    }

    /// Rule version 9 (proposed, DESIGN B4): when the wallet that pays an
    /// identity's fee has a policy, the charge is also that wallet's own
    /// money, which its policy's allowance guards: the signing wallet's
    /// step-9 judgement says whether it counts there
    /// (`wallet::Verdict::counts`), and a session key's charge the anchor
    /// pays always does. Step 9 sets it under wallet rules only, so a rule
    /// set without them never reads a wallet's own allowance.
    pub fn set_wallet_counts(&self, counts: bool) {
        self.wallet_counts.set(counts);
    }

    /// The paying wallet's address word when a wallet with a policy pays an
    /// identity's fee and the charge counts against that wallet's own
    /// allowance (`set_wallet_counts`), else `None`. It is besides
    /// `counted`'s account, not instead of it: a session key's charge the
    /// anchor W pays, when p's policy counts it too, is checked against
    /// FeeSpend[p] and FeeSpend[W] (0x0214 if either is spent) and added
    /// to both, where the shared accounts and identity policies section
    /// meets the wallet rules (rule version 9).
    pub fn wallet_counted(&self) -> Option<B32> {
        match self.wallet.get() {
            Some(w) if self.wallet_counts.get() && !self.safety_stop.get() => Some(address_word(&w)),
            _ => None,
        }
    }

    /// The block's slot and the oldest `refSlot` it admits (P61 rule version
    /// 17, 3.4): a private group's KEY_EPOCH_COMMIT reads them, in either
    /// form. The block and the mempool give them from the schedule
    /// (`private_groups::RefSlots::at`).
    pub fn at_slot(mut self, slots: RefSlots) -> FeeStep<'r> {
        self.ref_slots = Some(slots);
        self
    }

    /// Only the block executor supplies an admitted item's position.
    /// A pool estimate has no such position.
    pub fn at_champion_item(
        mut self,
        parent: (&'r chain_state::state::State, B32, u64),
        block: &crate::Block,
        item: u16,
        admitted: &'r Admitted,
        bls: &'r dyn crate::consensus::Bls,
    ) -> Self {
        self.position = AcceptedPosition::admitted(parent, block, item, admitted, self.rules, bls);
        self
    }

    /// Attach a verified history only to the exact admitted parent.
    pub fn with_champion_history(
        mut self,
        timeline: &'r Timeline<'r>,
        schedule: &chain_tx::schedule::Schedule,
    ) -> Option<Self> {
        if let Some(position) = self.position.as_mut() {
            if position.timeline.is_some()
                || timeline.network() != position.network
                || !timeline.bound(
                    &position.parent_root,
                    position.height.checked_sub(1)?,
                    position.time_ms,
                    position.parent_state,
                    schedule,
                )
            {
                return None;
            }
            position.timeline = Some(timeline);
        }
        Some(self)
    }

    pub(crate) fn champion_position(&self) -> Option<&AcceptedPosition<'r>> {
        self.position.as_ref()
    }

    /// An opt-in second action for the first direct ACT.
    /// The signed attachment travels with the accepted replay inputs.
    pub fn with_store_creation(
        mut self,
        signed: &'r crate::handlers::standing::follow::producer::Attachment,
    ) -> Option<Self> {
        let at = self.position.as_ref()?;
        if self.store_creation.is_some()
            || !chain_tx::actions::active(self.rules)
            || (at.op, at.op_version()) != (chain_tx::champion_lifecycle::ACT, 3)
            || at.timeline().is_none()
            || at.transaction != 0
            || at.ordinal != 0
            || self.block.ru_so_far != 0
        {
            return None;
        }
        self.store_creation = Some(signed);
        Some(self)
    }

    /// `at_slot`'s, or `None` when the caller gave none.
    pub fn ref_slots(&self) -> Option<RefSlots> {
        self.ref_slots
    }

    /// Step 9's fee terms, once fee coverage has run, whether it covered
    /// them or refused.
    pub fn terms(&self) -> Option<Fee> {
        self.fee.get()
    }

    /// What a PENDING_CLAIM's handler takes from the claimed total for the
    /// fee, before it credits the rest (1.10): its `reserve`. 0 for any
    /// other transaction.
    pub fn claim_reservation(&self) -> u128 {
        match self.fee.get() {
            Some(f) if f.due() && f.payer() == Payer::ClaimedTotal => f.reserve(),
            _ => 0,
        }
    }

    /// The claim's handler records what it held back.
    pub fn held_back(&self, amount: u128) {
        self.held_back.set(amount);
    }
}

/// The cycle day of a block's time.
fn day_of(now_ms: u64) -> Result<u32, ExecError> {
    u32::try_from(now_ms / DAY_MS).map_err(|_| ExecError::Invariant("a cycle day past 2^32"))
}

/// The signing wallet's address, entry 0's.
fn signer_address(a: &Admitted) -> Result<[u8; 20], ExecError> {
    word_address(&a.tx.header.key_id).ok_or(ExecError::Invariant("a wallet signer with no address"))
}

/// 6.3's payer and what it holds: a claim's claimed total, the held
/// balances of its items; AWARD_CLAIM's claimed amount (1.13); the signing
/// wallet's address balance at principal zero; else `Balance[PRINCIPAL p]`.
/// At principal zero IDENTITY_CREATE's refund goes to the principal it
/// creates (`Payer::Address`), and an address account's own operation's
/// back to its address (`Payer::AddressAccount`): AWARD_DELIVERY_SET, and
/// rule version 1's BALANCE_TRANSFER (1.3: "the refund returns there").
///
/// Every balance is in the currency `cur`, `currencyAsset` (6.3, 3.6).
pub fn payer_of<V: StateView + ?Sized>(view: &V, a: &Admitted, cur: &B32) -> Result<(Payer, u128), ExecError> {
    let h = &a.tx.header;
    // 1.13: AWARD_CLAIM's payer is the claimed amount, out of the
    // claimable. One above the claimable is step 9's 0x1007 first.
    if let Op::AwardClaim(o) = &a.op {
        let d = crate::delivery::get(view, &crate::delivery::account_of(h), cur)?;
        return Ok((Payer::ClaimedAmount, o.claimed(d.claimable).unwrap_or(0)));
    }
    if let (Op::AwardDeliverySet(_), true) = (&a.op, h.principal == ZERO32) {
        return Ok((Payer::AddressAccount, money::balance(view, HolderKind::Address, &h.key_id, cur)?));
    }
    if let Op::PendingClaim(o) = &a.op {
        let mut total: u128 = 0;
        for id in &o.pending_ids {
            let b = money::balance(view, HolderKind::Pending, id, cur)?;
            total = total.checked_add(b).ok_or(ExecError::Invariant("a claimed total past u128"))?;
        }
        return Ok((Payer::ClaimedTotal, total));
    }
    if h.principal == ZERO32 {
        let payer = match &a.op {
            Op::IdentityCreate(_) => Payer::Address,
            _ => Payer::AddressAccount,
        };
        return Ok((payer, money::balance(view, HolderKind::Address, &h.key_id, cur)?));
    }
    Ok((Payer::Principal, money::balance(view, HolderKind::Principal, &h.principal, cur)?))
}

/// Rule version 7's payer of an identity's fee (P61 6.3): for a
/// transaction of principal p, not zero, whose payer 6.3's table names as
/// `Balance[PRINCIPAL p]`, under a rule set with waves (`Rules::waves`),
/// exactly one holder pays all of it. The principal, when `held`, its
/// `Balance[PRINCIPAL p]`, covers `reserve`, what step 9 holds (for a KEEP
/// or LEAVE, what it holds when a fee is due); otherwise one wallet's
/// `Balance[ADDRESS w]`: the signing wallet, `keyId`, for a wallet's
/// transaction, and the identity's anchor wallet, `Principal.anchor`,
/// which membership keeps a bound wallet, for a session key's. There is
/// no split and no other wallet: a wallet that can't cover it refuses the
/// transaction 0x0305, as the principal would. Returns that wallet, or
/// `None` when the principal pays: before rule version 7, at principal
/// zero, for the claims (6.3's own rows, whose payer is no balance), and
/// for any principal that is not a PERSON (a shared account, or none),
/// as the reference's fees.py has it. Under identity policies
/// (`Rules::identity_policies`, the shared accounts row, P61 1.9) a shared
/// account short of the reservation is paid for by entry 0's wallet, the
/// signing member: a shared account has no session key. From rule version
/// 10 (`signer::shared_by_wallets`) that is a member wallet, never a key
/// address (`signer::shared_fee_wallet`): the member entry 0's key counts
/// for, `entry0` giving that key as step 8 proved it, read at block time
/// `t_ms`'s policies; a key that counts for no member leaves the account
/// to pay.
///
/// Step 9's fee coverage (`cover`) and the draft (chain-api) both choose
/// through this, so they can't drift.
#[allow(clippy::too_many_arguments)]
pub fn wallet_payer<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    h: &TxHeader,
    op: &Op,
    held: u128,
    reserve: u128,
    t_ms: u64,
    entry0: &dyn Fn() -> Option<[u8; 20]>,
) -> Result<Option<[u8; 20]>, Fail> {
    if !rules.waves() || h.principal == ZERO32 || held >= reserve {
        return Ok(None);
    }
    if matches!(op, Op::AwardClaim(_) | Op::PendingClaim(_)) {
        return Ok(None);
    }
    let p = typed::get::<Principal, _>(view, &keys::principal(&h.principal))?;
    if p.kind != Principal::PERSON && !(p.kind == Principal::SHARED && rules.identity_policies()) {
        return Ok(None);
    }
    if h.is_session_key() {
        return Ok(Some(p.anchor));
    }
    if crate::signer::shared_by_wallets(rules, &p) {
        return crate::signer::shared_fee_wallet(view, rules, &h.principal, entry0(), op.code(), t_ms);
    }
    Ok(word_address(&h.key_id).map(Some).ok_or(ExecError::Invariant("a wallet signer with no address"))?)
}

/// A grant's FEE budget left in the currency `cur`, `limit - spent`: 0
/// for a grant with none, or whose FEE budget names another asset. A FEE
/// budget counts only in the currency (6.3's check 4, 3.6), so a grant
/// signed in $fake6529 pays no fee after the switch.
pub fn fee_budget_left<V: StateView + ?Sized>(view: &V, grant: &B32, cur: &B32) -> Result<u128, ExecError> {
    let k = keys::capability(grant);
    if !records::exists(view, &k)? {
        return Ok(0);
    }
    let g = typed::get::<Capability, _>(view, &k)?;
    Ok(g.budgets
        .iter()
        .find(|b| b.kind == budget::FEE && b.asset_id == *cur)
        .map_or(0, |b| b.limit.saturating_sub(b.spent)))
}

/// Step 9's fee coverage, 5.7's part 6 before the allowance (6.3): the
/// transaction's terms at its place in the block, and the checks, the
/// first that fails refusing it. `bound` is step 9's work bound for the
/// transaction (`tx::admission_bound`): a KEEP or LEAVE is due a fee only
/// when its payer holds `len x b1 + bound x b2`. Keeps the terms for the
/// charge.
///
/// From rule version 7 the payer of an identity's transaction is chosen
/// here, once (`wallet_payer`): the principal when it covers the
/// reservation, else one wallet, which then pays as an address account
/// does (`Payer::AddressAccount`: `reserve` leaves its balance and the
/// refund returns there, whatever the outcome). A KEEP's or LEAVE's due
/// rule then reads the chosen payer's balance. A session key's FEE budget
/// check stays, whoever pays. `t_ms` is the block's time, at whose
/// policies a shared account's member wallet is chosen (`wallet_payer`).
pub fn cover<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    step: &FeeStep<'_>,
    bound: u64,
    t_ms: u64,
) -> Result<Fee, Fail> {
    cover_with_total(view, a, step, bound, t_ms, None)
}

pub(crate) fn cover_with_total<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    step: &FeeStep<'_>,
    bound: u64,
    t_ms: u64,
    standing_total: Option<u128>,
) -> Result<Fee, Fail> {
    let h = &a.tx.header;
    // Fee modes 1 and 2: the sponsor pays (P61 "Fee sponsors").
    if matches!(h.fee_mode, 1 | 2) {
        return sponsor::cover(view, a, step, t_ms);
    }
    let cur = &step.rules.currency_asset;
    let (mut payer, mut balance) = match (&a.op, standing_total) {
        (_, Some(total)) => (Payer::ClaimedTotal, total),
        (Op::DeliveryFeeClaim(o), None) if chain_tx::actions::active(step.rules) => {
            (Payer::ClaimedTotal, crate::jobs::claimed_pay(view, &o.job_id)?)
        }
        (Op::DeliveryJobSettle(o), None) if chain_tx::actions::active(step.rules) => {
            (Payer::AddressAccount, crate::jobs::settle_coverage(view, &signer_address(a)?, o, cur)?)
        }
        _ => payer_of(view, a, cur)?,
    };
    // `len`: the TXS item, the SignedTx bytes as carried.
    let len = u64::try_from(a.size).map_err(|_| ExecError::Invariant("a transaction past 2^64 bytes"))?;
    let terms = TxTerms::new(len, h.max_work, h.max_fee, h.tip_per_ru);
    let keep_or_leave = matches!(a.op, Op::IdentityKeep | Op::IdentityLeave).then_some(bound);
    let (fee_rules, base_fees) = (step.block.fee_rules, &step.block.base_fees);
    step.wallet.set(None);
    step.own_address.set(false);
    step.account_terms.set(None);
    // Direct principal transactions cannot fall back to a wallet.
    // Ordinary coverage, fee budgets and network pricing still apply.
    if payer == Payer::Principal
        && step.rules.waves()
        && !is_personal_act(a)
        && !is_voted_act(a)
        && !crate::ordered::is_ballot_in(a, step.rules)
    {
        // The whole reservation, as when a fee is due.
        let reserve = fee_rules.fee(base_fees, terms, payer, balance, None).map_err(arithmetic)?.reserve();
        let entry0 = || chain_tx::wallet_rules::derived_signers(a).0;
        if let Some(w) = wallet_payer(view, step.rules, h, &a.op, balance, reserve, t_ms, &entry0)? {
            payer = Payer::AddressAccount;
            balance = money::balance(view, HolderKind::Address, &address_word(&w), cur)?;
            step.wallet.set(Some(w));
            // The fee allowance exists under identity policies alone (P61
            // 1.9, rule version 9); before them nothing counts against it,
            // and the exemption holds no case.
            step.own_address.set(step.rules.identity_policies() && !h.is_session_key());
        }
    }
    let fee = fee_rules.fee(base_fees, terms, payer, balance, keep_or_leave).map_err(arithmetic)?;
    let left = if h.is_session_key() { Some(fee_budget_left(view, &h.auth_ref, cur)?) } else { None };
    step.fee.set(Some(fee));
    step.account_terms.set(Some(fee));
    anchor_tip(h, step)?;
    fee.cover(left).map_err(refused)?;
    Ok(fee)
}

/// Header field 15, tipPerRU (P28 7.1's numbering).
pub const TIP_PER_RU_FIELD: u32 = 15;

/// Rule version 7's tip rule for a session key (6.3): when the identity's
/// anchor wallet pays a session key's fee (`wallet_payer`), its header's
/// tipPerRU is 0, else
/// 0x0305 FEE_UNCOVERED naming header field 15, inadmissible, before fee
/// coverage's own checks. Otherwise a key granted by any bound wallet,
/// with any FEE budget, could tip a colluding proposer from the anchor's
/// balance. It is read at admission, so it covers grants made under rule
/// version 6 too. A wallet signer may tip from its own balance, and a
/// session key whose identity's own balance pays may tip.
fn anchor_tip(h: &TxHeader, step: &FeeStep<'_>) -> Result<(), Fail> {
    let fee = step.fee.get().ok_or(ExecError::Invariant("the tip rule with no fee terms"))?;
    match anchor_tip_refusal(h, step.wallet.get(), &fee) {
        Some(r) => Err(Fail::Rule(r)),
        None => Ok(()),
    }
}

/// `anchor_tip`'s refusal for a transaction with header `h` whose fee
/// terms are `fee` and whose fee `wallet` pays (`FeeStep::wallet`, `None`
/// when no wallet does): 0x0305 naming header field 15 for a session key's
/// tip, else none. It runs after coverage's check 1, as the reference's
/// fees.py does: a KEEP or LEAVE due no fee is never refused for a tip.
pub fn anchor_tip_refusal(h: &TxHeader, wallet: Option<[u8; 20]>, fee: &Fee) -> Option<Reject> {
    (fee.due() && h.is_session_key() && h.tip_per_ru > 0 && wallet.is_some())
        .then_some(Reject::header(codes::FEE_UNCOVERED, TIP_PER_RU_FIELD))
}

/// The address an address payer's reservation leaves and its refund
/// returns to: the wallet rule version 7 chose for an identity's fee
/// (`FeeStep::wallet`), else the signing wallet, `keyId`.
fn address_payer(h: &TxHeader, step: &FeeStep<'_>) -> B32 {
    step.wallet.get().map_or(h.key_id, |w| address_word(&w))
}

/// Who pays a key-epoch transaction (P61 "Private groups"): the holder of
/// the balance its reservation leaves and its refund returns to, the group
/// payer's `Balance[PRINCIPAL payer]` or its wallet's `Balance[ADDRESS
/// payerWallet]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochSource {
    pub kind: HolderKind,
    pub holder: B32,
}

/// What the key-epoch envelope's fee coverage found: its terms, its source,
/// the group's day and `daySpent` after the day roll, which the charge is
/// added to, and the RU of the paying wallet's policy read (0 when the
/// leftover pays or the wallet holds no policy), which the opWork carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochCover {
    pub fee: Fee,
    pub source: EpochSource,
    pub day: u32,
    pub day_spent: u128,
    pub policy_read: u64,
}

/// The key-epoch envelope's fee coverage, step 9's items 8 to 10 for a
/// transaction of group `group` signed by its epoch key (P61 rule version
/// 17), in its order, against the state at its place in the block; items 6
/// and 7 (the payer, the cap's asset) and every check before them have
/// passed. With no tip, `reserve` is `worst`.
/// 8. `maxFee >= worst`, else 0x0305 naming header field 13 (6.3's check
///    2);
/// 9. after the day roll, `daySpent + reserve` at most `dayCap` for a
///    commit and `dayCap div 2` for a proposal, compared exactly, else
///    0x251B; and the block's time before `payUntilMs`, else 0x2521;
/// 10. the source covers `reserve`, else 0x0305 with detail 0 (6.3's check
///    3): `Balance[PRINCIPAL payer]` when it holds all of it, otherwise
///    `Balance[ADDRESS payerWallet]`, which then pays all of it. Nothing is
///    split, and no other wallet of the payer is read. When payerWallet
///    pays, 1.29's reserve: its `AccountPolicy[ADDRESS payerWallet]` read
///    whole, 12 RU a byte (`work::policy_read`, at most
///    `WALLET_POLICY_READ_MAX`, which admission counts), before the check;
///    a policy there (version 2, an address account's only one) keeps
///    `everydayReserve` in the wallet after `reserve`, locked or not, else
///    0x0217 naming header field 13, free. The leftover and a wallet with
///    no policy keep none, and their read costs nothing. A record whose
///    read passes `WALLET_POLICY_READ_MAX` (a value over 4,020 bytes) is
///    refused 0x1009 naming header field 14, free, before the comparison.
///
/// Keeps the terms for the charge.
pub fn cover_epoch<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    step: &FeeStep<'_>,
    group: &PrivateGroup,
    now_ms: u64,
) -> Result<EpochCover, Fail> {
    let h = &a.tx.header;
    let cur = &step.rules.currency_asset;
    let len = u64::try_from(a.size).map_err(|_| ExecError::Invariant("a transaction past 2^64 bytes"))?;
    let terms = TxTerms::new(len, h.max_work, h.max_fee, h.tip_per_ru);
    let fees = |payer: Payer, held: u128| {
        step.block.fee_rules.fee(&step.block.base_fees, terms, payer, held, None).map_err(arithmetic)
    };
    // `worst` and `reserve` read no balance: price them with none first.
    let priced = fees(Payer::Principal, 0)?;
    if priced.coverage_faults(None).iter().any(|(check, _)| *check == 2) {
        step.fee.set(Some(priced));
        return Err(Fail::Rule(Reject::header(codes::FEE_UNCOVERED, 13)));
    }
    let reserve = priced.reserve();
    let (day, day_spent) = pg::day_rolled(group.day, group.day_spent, day_of(now_ms)?);
    let cap = match a.op {
        Op::KeyEpochCommit(_) => group.day_cap,
        _ => group.day_cap / 2,
    };
    if day_spent.checked_add(reserve).is_none_or(|x| x > cap) {
        return Err(Fail::Rule(Reject::new(codes::GROUP_DAY_CAP)));
    }
    if now_ms >= group.pay_until_ms {
        return Err(Fail::Rule(Reject::new(codes::GROUP_PAY_ENDED)));
    }
    let leftover = money::balance(view, HolderKind::Principal, &group.payer, cur)?;
    let (payer, source, held) = if leftover >= reserve {
        (Payer::Principal, EpochSource { kind: HolderKind::Principal, holder: group.payer }, leftover)
    } else {
        let w = address_word(&group.payer_wallet);
        let held = money::balance(view, HolderKind::Address, &w, cur)?;
        (Payer::AddressAccount, EpochSource { kind: HolderKind::Address, holder: w }, held)
    };
    let fee = fees(payer, held)?;
    step.fee.set(Some(fee));
    fee.cover(None).map_err(refused)?;
    let policy_read = match source.kind {
        HolderKind::Address => match crate::wallet::record_bytes(view, &group.payer_wallet)? {
            None => 0,
            Some(bytes) => {
                // The read is priced before the check, and admission's
                // bound holds it to the largest version 2 value: a record
                // past it is refused 0x1009 naming header field 14, free,
                // as rule version 12's bounded read refuses it, never a
                // read the bound did not count.
                let read = chain_tx::work::policy_read(bytes);
                if read > chain_tx::wallet_rules::WALLET_POLICY_READ_MAX {
                    return Err(Fail::Rule(Reject::header(codes::WORK_EXHAUSTED, 14)));
                }
                if reserve.checked_add(step.rules.everyday_reserve).is_none_or(|need| held < need) {
                    return Err(Fail::Rule(Reject::header(codes::OVER_DAILY_LIMIT, 13)));
                }
                read
            }
        },
        _ => 0,
    };
    Ok(EpochCover { fee, source, day, day_spent, policy_read })
}

/// Before the key-epoch effects: `reserve` leaves the source (6.3), in the
/// currency `cur`.
pub fn take_reserve_epoch(s: &mut dyn StateWrite, cover: &EpochCover, cur: &B32) -> Result<(), ExecError> {
    money::debit(s, cover.source.kind, &cover.source.holder, cur, cover.fee.reserve())
}

/// After the key-epoch effects, which cannot fail: the charge from
/// `ru_used`, `base` to FEE_POOL and `FeeShares.unassigned` (6.4), the
/// refund back to the source, and group g's day roll and `daySpent +
/// charge` written with it. These are the fee's own writes, outside the
/// meter. No tip (step 5 holds `tipPerRU` to 0), no FeeSpend and no FEE
/// budget. Returns the charge.
pub fn pay_epoch(
    s: &mut dyn StateWrite,
    g: &B32,
    step: &FeeStep<'_>,
    cover: &EpochCover,
    ru_used: u64,
) -> Result<Charge, ExecError> {
    let cur = &step.rules.currency_asset;
    let c = cover.fee.charge(ru_used, codes::OK).map_err(arithmetic)?;
    if c.tip != 0 {
        return Err(ExecError::Invariant("a key-epoch transaction's tip, which step 5 refuses"));
    }
    pool_add(s, cur, c.base)?;
    if c.refund != 0 {
        money::credit(s, cover.source.kind, &cover.source.holder, cur, c.refund)?;
    }
    let k = keys::private_group(g);
    let group = typed::get_present::<PrivateGroup, _>(&*s, &k, "a key-epoch transaction's group")?;
    let day_spent =
        cover.day_spent.checked_add(c.charge).ok_or(ExecError::Invariant("a group's daySpent past 2^128"))?;
    typed::put(s, &k, &PrivateGroup { day: cover.day, day_spent, ..group })?;
    Ok(c)
}

/// `amount` of the currency `cur` joins FEE_POOL and
/// `FeeShares.unassigned`, as a transaction's base fee and the settle's
/// credit fees do (6.4, 7.5).
pub fn pool_add(s: &mut dyn StateWrite, cur: &B32, amount: u128) -> Result<(), ExecError> {
    if amount == 0 {
        return Ok(());
    }
    money::credit(s, HolderKind::System, &fee_pool(), cur, amount)?;
    let k = keys::fee_shares();
    let shares = typed::get::<FeeShares, _>(&*s, &k)?;
    let unassigned =
        shares.unassigned.checked_add(amount).ok_or(ExecError::Invariant("FeeShares.unassigned past u128"))?;
    typed::put(s, &k, &FeeShares { unassigned, ..shares })
}

/// Step 9's block budget, after the work bound (6.3): 0x030B naming header
/// field 14.
pub fn block_budget(step: &FeeStep<'_>, max_work: u64) -> Result<(), Fail> {
    step.block.fee_rules.check_block_budget(step.block.ru_so_far, max_work).map_err(refused)
}

/// `FeeSpend[account].spent` read in a block at `now_ms`: 0 for a record of
/// another day, or none.
pub fn spent_today<V: StateView + ?Sized>(view: &V, account: &B32, now_ms: u64) -> Result<u128, ExecError> {
    let k = keys::fee_spend(account);
    if !records::exists(view, &k)? {
        return Ok(0);
    }
    let r = typed::get::<FeeSpend, _>(view, &k)?;
    Ok(if r.day == day_of(now_ms)? { r.spent } else { 0 })
}

/// Step 9's allowance check, after fee coverage: a counted transaction
/// once the day's `spent` has reached `policyFeePerDay` is inadmissible,
/// 0x0214.
pub fn check<V: StateView + ?Sized>(
    view: &V,
    account: &B32,
    counts: bool,
    rules: &Rules,
    now_ms: u64,
) -> Result<(), Fail> {
    if !counts {
        return Ok(());
    }
    check_fee_allowance(spent_today(view, account, now_ms)?, rules).map_err(Fail::Rule)
}

/// Step 9's money checks on the account, after fee coverage, for what its
/// own payer may be charged (`FeeStep::account_terms`; P61 1.34): none
/// while a sponsor pays whatever the outcome. Otherwise, as under fee mode
/// 3: the wallet with a policy whose balance pays, if any (a session key's
/// charge from its identity's anchor wallet counts against that wallet's
/// allowance); the account's daily fee allowance, then the paying
/// wallet's own (0x0214); and a counted charge leaves everydayReserve in
/// the paying wallet (0x0217), its worst charge on its own balance.
/// Step 9 runs it in a block and the API's drafts run it, so they agree.
pub fn account_checks<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    step: &FeeStep<'_>,
    now_ms: u64,
) -> Result<(), Fail> {
    let h = &a.tx.header;
    let Some(terms) = step.account_terms() else { return Ok(()) };
    let payer = crate::wallet::paying_wallet(view, step.rules, h, step)?;
    if payer.is_some() && h.is_session_key() {
        step.set_wallet_counts(true);
    }
    // The account's allowance, then the paying wallet's own: a session
    // key's charge the anchor pays is checked against both when both count
    // (`FeeStep::wallet_counted`).
    check(view, &crate::wallet::allowance_account(h), step.counted(), step.rules, now_ms)?;
    let wallet_counted = step.wallet_counted();
    if let Some(w) = &wallet_counted {
        check(view, w, true, step.rules, now_ms)?;
    }
    if payer.is_some() && (step.counted() || wallet_counted.is_some()) {
        crate::wallet::check_reserve(&terms, step.rules)?;
    }
    Ok(())
}

/// 1.9's bookkeeping of a counted transaction's charge: `spent` grows by
/// it, and a record of an earlier day becomes (the block's day, the
/// charge). Nothing for a transaction that does not count or is charged
/// nothing.
pub fn spend(s: &mut dyn StateWrite, account: &B32, counts: bool, charge: u128, now_ms: u64) -> Result<(), ExecError> {
    if !counts || charge == 0 {
        return Ok(());
    }
    let spent = spent_today(&*s, account, now_ms)?
        .checked_add(charge)
        .ok_or(ExecError::Invariant("a day's fees past 2^128"))?;
    typed::put(s, &keys::fee_spend(account), &FeeSpend { day: day_of(now_ms)?, spent })
}

/// Before the handler: `reserve` leaves the payer fee coverage chose and is
/// in flight (6.3): from rule version 7 an identity's wallet when it pays
/// (`FeeStep::wallet`). A claim's handler takes it from the claimed total
/// instead, and a KEEP or LEAVE due no fee reserves nothing. In the
/// currency `cur`.
pub fn take_reserve(s: &mut dyn StateWrite, a: &Admitted, step: &FeeStep<'_>, cur: &B32) -> Result<(), ExecError> {
    let fee = step.fee.get().ok_or(ExecError::Invariant("no fee terms after fee coverage"))?;
    if !fee.due() {
        return Ok(());
    }
    if let Some(sp) = step.sponsor.get() {
        return sponsor::take_reserve(s, sp, &fee, cur);
    }
    let h = &a.tx.header;
    match fee.payer() {
        Payer::ClaimedTotal => Ok(()),
        Payer::Address | Payer::AddressAccount => {
            money::debit(s, HolderKind::Address, &address_payer(h, step), cur, fee.reserve())
        }
        // 1.13: an AWARD_CLAIM's reservation leaves the account's
        // claimable.
        Payer::ClaimedAmount => crate::delivery::take(s, &crate::delivery::account_of(h), cur, fee.reserve()),
        Payer::Principal => money::debit(s, HolderKind::Principal, &h.principal, cur, fee.reserve()),
    }
}

/// After the handler, success or failure (6.3, 6.4): the charge from the
/// outcome, `ruUsed` and the handler's `code`; `base` to FEE_POOL and
/// `FeeShares.unassigned`, `tip` to the proposer key's FEE_ACCRUAL bucket,
/// the refund to 6.3's holder (from rule version 7 the wallet that paid an
/// identity's fee, `FeeStep::wallet`), the charge to FeeSpend for a counted
/// transaction and to a session key's FEE budget. A refund to an address
/// is a credit to it and assigns no number (1.6). Returns the charge, the
/// result's `feePaid`.
pub fn pay(
    s: &mut dyn StateWrite,
    a: &Admitted,
    step: &FeeStep<'_>,
    ru_used: u64,
    code: u16,
    now_ms: u64,
) -> Result<Charge, ExecError> {
    let fee = step.fee.get().ok_or(ExecError::Invariant("a charge with no fee terms"))?;
    let c = fee.charge(ru_used, code).map_err(arithmetic)?;
    if !fee.due() {
        return Ok(c);
    }
    let h = &a.tx.header;
    let cur = &step.rules.currency_asset;
    let ok = code == codes::OK;
    if fee.payer() == Payer::ClaimedTotal && (!ok || step.held_back.get() != fee.reserve()) {
        // Step 9 checked every item and the claimed total; the admission
        // bound holds the handler's worst state, so it cannot fail.
        return Err(ExecError::Invariant("a claim whose handler did not take its reservation"));
    }
    pool_add(s, cur, c.base)?;
    // The tip to the proposer key's bucket, which a tip above 0 enrolls
    // as of the block's day when it is not listed (7.3, draft A).
    let (account, key_id) = step.block.proposer;
    let day = u32::try_from(now_ms / crate::params::DAY_MS).map_err(|_| ExecError::Invariant("a day past 2^32"))?;
    crate::awards::credit_tip(s, &account, &key_id, cur, c.tip, day)?;
    // Fee modes 1 and 2: the sponsor's refunds and counts; the charge is
    // the principal's own only where a second payer paid it.
    let sponsored = match step.sponsor.get() {
        Some(sp) => Some(sponsor::settle(s, sp, &fee, &c, ok, cur)?),
        None => None,
    };
    if sponsored == Some(false) {
        step.sponsor_paid.set(step.sponsor.get());
    }
    if sponsored.is_none() && c.refund != 0 {
        match fee.payer().refund_to(ok) {
            // draft B: a refund to an address assigns no ADDRESS number;
            // the address has one from the credit that funded it or from
            // PENDING_CLAIM's handler.
            RefundTo::ClaimHolder => {
                let w = signer_address(a)?;
                let bound = match step.rules.reads_through_bindings() && !step.rules.held_transfers {
                    true => money::bound_to(&*s, &w)?,
                    false => None,
                };
                match bound {
                    Some(p) => money::credit(s, HolderKind::Principal, &p, cur, c.refund)?,
                    None => money::credit(s, HolderKind::Address, &address_word(&w), cur, c.refund)?,
                }
            }
            // 1.14: under native membership IDENTITY_CREATE's unused
            // reservation returns to the signer's address, success or
            // failure; the new principal starts at 0.
            RefundTo::NewPrincipal if step.rules.native_membership() => {
                money::credit(s, HolderKind::Address, &address_word(&signer_address(a)?), cur, c.refund)?
            }
            RefundTo::NewPrincipal => {
                let p = ids::object_id(&a.tx_id, 0, ids::kind::PRINCIPAL);
                money::credit(s, HolderKind::Principal, &p, cur, c.refund)?;
            }
            // Rule version 7: the wallet that paid an identity's fee.
            RefundTo::Address => money::credit(s, HolderKind::Address, &address_payer(h, step), cur, c.refund)?,
            // 1.13: back to the claimable, listing an AUTO account again
            // (`chain_econ::delivery::claim_refund`).
            RefundTo::Claimable => crate::delivery::refund(s, &crate::delivery::account_of(h), cur, c.refund)?,
            RefundTo::Principal => money::credit(s, HolderKind::Principal, &h.principal, cur, c.refund)?,
        }
    }
    // The account's allowance: the principal's, or a wallet with a policy's
    // own at its address word with principal zero (rule version 9,
    // proposed, `wallet::allowance_account`); no other transaction with
    // principal zero counts. Then the paying wallet's own, when its policy
    // counts the charge (`wallet_counted`): both, when both count. A charge
    // a sponsor paid counts against neither, by design (P61 1.34): it is
    // the sponsor's money, which the allowance's per-beneficiary caps
    // bound, not the account's.
    if sponsored != Some(false) {
        spend(s, &crate::wallet::allowance_account(h), step.counted(), c.charge, now_ms)?;
        if let Some(w) = step.wallet_counted() {
            spend(s, &w, true, c.charge, now_ms)?;
        }
    }
    if h.is_session_key() && c.charge != 0 {
        let gk = keys::capability(&h.auth_ref);
        let mut g = typed::get_present::<Capability, _>(&*s, &gk, "a session key's grant step 9 read")?;
        let b = g
            .budgets
            .iter_mut()
            .find(|b| b.kind == budget::FEE && b.asset_id == *cur)
            .ok_or(ExecError::Invariant("a session key's charge with no FEE budget in the currency"))?;
        b.spent = b.spent.checked_add(c.charge).ok_or(ExecError::Invariant("a FEE budget's spent past u128"))?;
        typed::put(s, &gk, &g)?;
    }
    Ok(c)
}

/// The end of a block (6.2, 5.1 step 5) under its fee rules, with `base`
/// its base fees, `used` its use of each resource (`FeeRules::block_use`)
/// and `gap` the slots since its parent: each resource's `FeeMarket`
/// becomes the next block's base fee, and the record of a resource the
/// rule set lacks is deleted. Only the parent's rule set's resources can
/// have records, since every block deletes the others: `parent` names
/// them. Returns header field 13.
pub fn end_of_block(
    s: &mut dyn StateWrite,
    fee_rules: &FeeRules,
    parent: &[u8],
    base: &[(u8, u128)],
    used: &[(u8, u64)],
    gap: u64,
) -> Result<Vec<ResourceUse>, ExecError> {
    let field13 = fee_rules.resource_uses(base, used).map_err(arithmetic)?;
    let next = fee_rules.fee_market_after(&field13, gap).map_err(arithmetic)?;
    for id in parent {
        if !next.iter().any(|(r, _)| r == id) {
            records::remove(s, &keys::fee_market(*id))?;
        }
    }
    for (id, fee) in next {
        typed::put(s, &keys::fee_market(id), &FeeMarket { base_fee: fee })?;
    }
    Ok(field13)
}

/// A vote the block first includes (6.4): its slot, the voting key, the
/// bucket that takes the key's income (`money::key_bucket` of the account
/// whose authorization names the key, section 8), and its weight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vote {
    pub slot: u64,
    pub key_id: B32,
    pub bucket: B32,
    pub weight: u128,
}

/// The fee recipients' part of the end of the block at `slot` ("Settled
/// for sections 5 to 7"), after `end_of_block`: `total_weight` is `W`, the
/// weight of the slot's committees, and `votes` those the block first
/// includes, in the block's order.
/// 1. Each vote whose slot has a FeeShare takes `floor(amount x w / W)`
///    from FEE_POOL into the FEE_ACCRUAL of its key's bucket, added to the
///    share's `paid`.
/// 2. From the oldest, each share no block from this one on can pay closes:
///    its record goes and its `amount - paid` joins `unassigned`.
/// 3. This block's FeeShare opens with all of `unassigned`, its own base
///    fees already in it, and is linked as the newest; `unassigned` is 0.
///
/// What `awards::block_end`'s `Overflow` is (7.3): the votes' weight sum
/// for a slot with a live share passing 2^128, in the votes' order as
/// block_end sums them, is the block's data breaking 7.3's bound,
/// `WeightsAboveTotal`, a verdict. Any other sum is state's: none can
/// overflow today (what the live shares owe was summed before, and a
/// credit is never more than its share's unpaid part), and one that did
/// would be a broken invariant, which stops the block.
fn overflow_verdict(
    live: &BTreeMap<u64, awards::FeeShare>,
    votes: &[(u64, B32, u128)],
) -> Result<chain_econ::Error, ExecError> {
    let mut counted: BTreeMap<u64, u128> = BTreeMap::new();
    for (slot, _, w) in votes.iter().filter(|(slot, _, _)| live.contains_key(slot)) {
        let c = counted.entry(*slot).or_insert(0);
        match c.checked_add(*w) {
            Some(x) => *c = x,
            None => return Ok(chain_econ::Error::WeightsAboveTotal),
        }
    }
    Err(ExecError::Invariant("a block-end sum past 2^128 that is not the votes' weights"))
}

/// The live shares are the chain from `FeeShares.oldestSlot` through each
/// `nextSlot` (0: none). Assumption: no FeeShare is at slot 0, the genesis
/// block's, which ends with no votes and no fees. FEE_POOL must hold what
/// the live shares owe plus `unassigned`, or the block stops.
///
/// Returns each credit, `(keyId, amount)` in the votes' order, or
/// `Ok(Err(e))` when the block's votes break the rule: one outside its
/// window, a key voting twice for one slot, or more weight for a slot than
/// its committees'. Assumption: such a block is invalid, under a code section 7
/// assigns. A slot not after the newest share's, a share that paid past its
/// amount, or a pool short of what it owes is a broken invariant. FEE_POOL
/// and the credits are in the currency `cur`.
pub fn shares_at_block_end(
    s: &mut dyn StateWrite,
    window: VoteWindow<'_>,
    slot: u64,
    total_weight: u128,
    votes: &[Vote],
    cur: &B32,
) -> Result<Result<Vec<(B32, u128)>, chain_econ::Error>, ExecError> {
    let sk = keys::fee_shares();
    let head = typed::get::<FeeShares, _>(&*s, &sk)?;
    // The live shares, oldest first.
    let mut live = BTreeMap::new();
    let mut at = head.oldest_slot;
    while at != 0 {
        // An all-zero share has no record and reads as zero (4.1; vector
        // zeroWeightLog): the next block's link stores it.
        let r = typed::get::<FeeShare, _>(&*s, &keys::fee_share(at))?;
        let share = awards::FeeShare::new(r.amount, r.total_weight, r.paid)
            .map_err(|_| ExecError::Invariant("a FeeShare that paid past its amount"))?;
        live.insert(at, share);
        if r.next_slot != 0 && r.next_slot <= at {
            return Err(ExecError::Invariant("a FeeShare linked to an earlier slot"));
        }
        at = r.next_slot;
    }
    if live.keys().next_back().copied().unwrap_or(0) != head.newest_slot {
        return Err(ExecError::Invariant("FeeShares.newestSlot is not the last live share"));
    }
    let pool = money::balance(&*s, HolderKind::System, &fee_pool(), cur)?;
    let owed = live.values().try_fold(0u128, |t, f| t.checked_add(f.unpaid()));
    if owed.and_then(|o| o.checked_add(head.unassigned)) != Some(pool) {
        return Err(ExecError::Invariant("FEE_POOL is not what the live shares owe plus FeeShares.unassigned"));
    }
    // The votes by key, each key's bucket beside it.
    let mut bucket: BTreeMap<B32, B32> = BTreeMap::new();
    for v in votes {
        if *bucket.entry(v.key_id).or_insert(v.bucket) != v.bucket {
            return Err(ExecError::Invariant("one key's votes name two buckets"));
        }
    }
    let ks: Vec<(u64, B32, u128)> = votes.iter().map(|v| (v.slot, v.key_id, v.weight)).collect();
    let end = match awards::block_end(window, &live, pool, slot, total_weight, &ks) {
        Ok(end) => end,
        // draft A: votes come in block order; a key voting twice for one
        // slot makes the block invalid.
        Err(
            e @ (chain_econ::Error::VoteOutsideWindow | chain_econ::Error::NotAscending | chain_econ::Error::VoteTwice),
        ) => return Ok(Err(e)),
        Err(e @ chain_econ::Error::WeightsAboveTotal) => return Ok(Err(e)),
        // 7.3 bounds the weights of one slot's votes by its W_s, at most
        // 2^64 - 1 (7.2): a block whose weights for one slot pass 2^128
        // breaks that bound, a verdict on the block's data. Any other sum
        // past 2^128 is state's, a broken invariant that stops the block
        // (`overflow_verdict`).
        Err(chain_econ::Error::Overflow) => return overflow_verdict(&live, &ks).map(Err),
        // 7.3: a vote for slot 0, the anchor's, makes the block
        // invalid, 0x0414 VOTE_SLOT_ZERO, as any vote the window or the
        // weights refuse does.
        Err(e @ chain_econ::Error::VoteSlotZero) => return Ok(Err(e)),
        // draft C 7.2: `W_s` is at most the roster's `W`, a uint64, which
        // section 8 gives;
        // more is a broken input that stops the block.
        Err(chain_econ::Error::SlotWeight) => {
            return Err(ExecError::Invariant("a slot's committee weight above 2^64 - 1"))
        }
        Err(chain_econ::Error::SlotOrder) => {
            return Err(ExecError::Invariant("a block's FeeShare at a slot not after the newest"))
        }
        // State alone gives the rest: PoolShort, which the check of
        // FEE_POOL above rules out, and a FeeShare record past its amount
        // (InvalidRecord), refused when the records were read.
        Err(_) => return Err(ExecError::Invariant("the fee shares' end of block")),
    };
    for (key, amount) in &end.credits {
        if *amount != 0 {
            money::debit(s, HolderKind::System, &fee_pool(), cur, *amount)?;
            money::credit(s, HolderKind::FeeAccrual, &bucket[key], cur, *amount)?;
        }
    }
    for old in live.keys().filter(|k| !end.shares.contains_key(k)) {
        records::remove(s, &keys::fee_share(*old))?;
    }
    let slots: Vec<u64> = end.shares.keys().copied().collect();
    for (i, (at, f)) in end.shares.iter().enumerate() {
        let next_slot = slots.get(i + 1).copied().unwrap_or(0);
        let r = FeeShare { amount: f.amount(), total_weight: f.total_weight(), paid: f.paid(), next_slot };
        typed::put(s, &keys::fee_share(*at), &r)?;
    }
    typed::put(s, &sk, &FeeShares { oldest_slot: slots[0], newest_slot: slot, unassigned: 0 })?;
    Ok(Ok(end.credits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::{Overlay, State};
    use chain_tx::codes::{self, Reject};

    const P: B32 = [0x71; 32];
    const X: u128 = 1_000_000_000_000_000_000;
    const NOW: u64 = 20_000 * DAY_MS + 3_600_000;

    /// A charge of `units` x 10^18, applied.
    fn charged(s: &mut State, counts: bool, units: u128, now: u64) {
        let mut o = Overlay::new(&*s);
        spend(&mut o, &P, counts, units, now).unwrap();
        let d = o.into_diff();
        s.apply(&d).unwrap();
    }

    #[test]
    fn rule_version_7_chooses_one_payer_of_an_identitys_fee() {
        // P61 6.3 from rule version 7: the principal when its balance covers
        // the whole reservation; else the signing wallet, or a session key's
        // identity's anchor; never another wallet. 6.3's own rows, principal
        // zero, a shared account and rule version 6 keep the principal's rule.
        use chain_tx::ops::{PendingClaim, ProfileReplace};
        let (r7, r6) = (Rules::row7_preview([0; 32]), Rules::row6_preview([0; 32]));
        let (anchor, other) = ([0xa1; 20], [0xa2; 20]);
        let mut s = State::new();
        let pr = Principal { kind: Principal::PERSON, status: 1, anchor, wallets: 2, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
        let profile = Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: vec![] });
        let wallet = TxHeader { principal: P, key_type: 1, key_id: address_word(&other), ..TxHeader::default() };
        let session =
            TxHeader { principal: P, key_type: 2, key_id: [0x5e; 32], auth_ref: [0x6a; 32], ..TxHeader::default() };
        let pay =
            |s: &State, r: &Rules, h: &TxHeader, op: &Op, held: u128| wallet_payer(s, r, h, op, held, 10, 0, &|| None);
        // Covered, exactly: the principal.
        assert_eq!(pay(&s, &r7, &wallet, &profile, 10), Ok(None));
        assert_eq!(pay(&s, &r7, &session, &profile, 10), Ok(None));
        // Short by one: the signing wallet, not the anchor; a session key's
        // anchor.
        assert_eq!(pay(&s, &r7, &wallet, &profile, 9), Ok(Some(other)));
        assert_eq!(pay(&s, &r7, &session, &profile, 9), Ok(Some(anchor)));
        // The pTDH row keeps it.
        assert_eq!(pay(&s, &Rules::ptdh_preview([0; 32]), &wallet, &profile, 0), Ok(Some(other)));
        // Rule version 6: the principal, short or not.
        assert_eq!(pay(&s, &r6, &wallet, &profile, 0), Ok(None));
        assert_eq!(pay(&s, &r6, &session, &profile, 0), Ok(None));
        // Principal zero, and 6.3's claim rows.
        let zero = TxHeader { principal: ZERO32, ..wallet.clone() };
        assert_eq!(pay(&s, &r7, &zero, &profile, 0), Ok(None));
        let claim = Op::PendingClaim(PendingClaim { pending_ids: vec![] });
        assert_eq!(pay(&s, &r7, &wallet, &claim, 0), Ok(None));
        let award = Op::AwardClaim(chain_tx::ops::AwardClaim { amount: 0, max_credits: 1 });
        assert_eq!(pay(&s, &r7, &wallet, &award, 0), Ok(None));
        // A shared account's members pay from the account.
        typed::put(&mut s, &keys::principal(&P), &Principal { kind: Principal::SHARED, ..pr }).unwrap();
        assert_eq!(pay(&s, &r7, &wallet, &profile, 0), Ok(None));
        // Under identity policies (the shared accounts row, P61 1.9) the
        // account pays while its balance covers the reservation, else entry
        // 0's wallet, the signing member.
        let r9 = Rules::multisig_preview([0; 32]);
        assert_eq!(pay(&s, &r9, &wallet, &profile, 10), Ok(None));
        assert_eq!(pay(&s, &r9, &wallet, &profile, 9), Ok(Some(other)));
    }

    #[test]
    fn the_anchor_tip_rule_runs_after_check_1() {
        // A KEEP or LEAVE due no fee (check 1) is never refused for a tip;
        // one that is due is.
        let r = FeeRules::v1();
        let base = r.first_base_fees();
        let terms = TxTerms::new(300, 1_000_000, u128::MAX, 1);
        let free = r.fee(&base, terms, Payer::AddressAccount, 0, Some(100_000)).unwrap();
        let due = r.fee(&base, terms, Payer::AddressAccount, u128::MAX, Some(100_000)).unwrap();
        assert!(!free.due() && due.due());
        let key = TxHeader { principal: P, key_type: 2, tip_per_ru: 1, auth_ref: [0x6a; 32], ..TxHeader::default() };
        let w = Some([0xa1; 20]);
        assert_eq!(anchor_tip_refusal(&key, w, &free), None);
        assert_eq!(anchor_tip_refusal(&key, w, &due), Some(Reject::header(codes::FEE_UNCOVERED, 15)));
        assert_eq!(anchor_tip_refusal(&key, None, &due), None, "no wallet pays");
        let no_tip = TxHeader { tip_per_ru: 0, ..key };
        assert_eq!(anchor_tip_refusal(&no_tip, w, &due), None);
    }

    #[test]
    fn rule_version_7_treats_award_delivery_set_of_an_identity_as_any_of_its_transactions() {
        // The reference's fees.py: only principal zero makes
        // AWARD_DELIVERY_SET an address account's (6.3); with a principal
        // it goes by rule version 7's rule as any other transaction.
        use chain_tx::ops::AwardDeliverySet;
        let r7 = Rules::row7_preview([0; 32]);
        let other = [0xa2; 20];
        let mut s = State::new();
        let pr = Principal { kind: Principal::PERSON, status: 1, anchor: [0xa1; 20], ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
        let set = Op::AwardDeliverySet(AwardDeliverySet { mode: 2 });
        let wallet = TxHeader { principal: P, key_type: 1, key_id: address_word(&other), ..TxHeader::default() };
        assert_eq!(wallet_payer(&s, &r7, &wallet, &set, 9, 10, 0, &|| None), Ok(Some(other)));
        assert_eq!(wallet_payer(&s, &r7, &wallet, &set, 10, 10, 0, &|| None), Ok(None));
        let zero = TxHeader { principal: ZERO32, ..wallet };
        assert_eq!(wallet_payer(&s, &r7, &zero, &set, 0, 10, 0, &|| None), Ok(None));
    }

    #[test]
    fn rule_version_7_chooses_a_wallet_only_for_a_person() {
        // The reference's fees.py: a wallet pays only a PERSON's fee. A
        // principal of another kind, or one with no record, keeps the
        // principal as the payer, short or not.
        use chain_tx::ops::ProfileReplace;
        let r7 = Rules::row7_preview([0; 32]);
        let other = [0xa2; 20];
        let profile = Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: vec![] });
        let wallet = TxHeader { principal: P, key_type: 1, key_id: address_word(&other), ..TxHeader::default() };
        let mut s = State::new();
        assert_eq!(wallet_payer(&s, &r7, &wallet, &profile, 0, 10, 0, &|| None), Ok(None), "no principal record");
        for (kind, pays) in [(0, None), (Principal::PERSON, Some(other)), (Principal::SHARED, None), (3, None)] {
            let pr = Principal { kind, status: 1, anchor: [0xa1; 20], ..Principal::default() };
            typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
            assert_eq!(wallet_payer(&s, &r7, &wallet, &profile, 0, 10, 0, &|| None), Ok(pays), "kind {kind}");
        }
    }

    #[test]
    fn a_fee_budget_counts_only_in_the_currency() {
        // 3.6: a grant's FEE budget covers fees only when it names the
        // currency: after the switch one in $fake6529 leaves nothing in
        // $6529, and a grant holding both reads its $6529 budget's left.
        use crate::typed::{Capability, GrantBudget};
        let (fake, real) = (chain_tx::ids::asset_fake6529(), chain_tx::ids::asset_6529());
        let g = [0x67; 32];
        let fee = |asset_id, limit, spent| GrantBudget { kind: budget::FEE, asset_id, limit, spent };
        let mut s = State::new();
        typed::put(
            &mut s,
            &keys::capability(&g),
            &Capability { budgets: vec![fee(fake, 10 * X, X)], ..Default::default() },
        )
        .unwrap();
        assert_eq!((fee_budget_left(&s, &g, &fake), fee_budget_left(&s, &g, &real)), (Ok(9 * X), Ok(0)));
        let both = Capability { budgets: vec![fee(fake, 10 * X, 0), fee(real, 3 * X, X)], ..Default::default() };
        typed::put(&mut s, &keys::capability(&g), &both).unwrap();
        assert_eq!(fee_budget_left(&s, &g, &real), Ok(2 * X));
        assert_eq!(fee_budget_left(&s, &[0x68; 32], &real), Ok(0), "no grant");
    }

    #[test]
    fn the_allowance_reads_the_days_spent_and_the_charge_adds_to_it() {
        // The vectors' feeAllowance log in short: policyFeePerDay 10 and a
        // charge of 3 each. A transaction is admitted while spent is below
        // 10, whatever it may cost, so spent passes 10 once.
        let r = Rules::with_later_ops([0; 32]);
        assert_eq!(r.policy_fee_per_day, 10 * X);
        let mut s = State::new();
        assert_eq!(spent_today(&s, &P, NOW), Ok(0), "no record");
        for spent in [3, 6, 9, 12] {
            assert_eq!(check(&s, &P, true, &r, NOW), Ok(()));
            charged(&mut s, true, 3 * X, NOW);
            assert_eq!(spent_today(&s, &P, NOW), Ok(spent * X));
        }
        // 12 is not below 10.
        let spent = Err(Fail::Rule(Reject::new(codes::FEE_ALLOWANCE_SPENT)));
        assert_eq!(check(&s, &P, true, &r, NOW), spent);
        // A transaction that does not count is neither checked nor written.
        assert_eq!(check(&s, &P, false, &r, NOW), Ok(()));
        let mut o = Overlay::new(&s);
        spend(&mut o, &P, false, 3 * X, NOW).unwrap();
        spend(&mut o, &P, true, 0, NOW).unwrap();
        assert!(o.diff().is_empty(), "nothing charged, nothing written");
        // The next day reads the record as 0: its first transaction passes
        // whatever it costs, and the record starts again.
        let next = (NOW / DAY_MS + 1) * DAY_MS + 3_600_000;
        assert_eq!(spent_today(&s, &P, next), Ok(0));
        assert_eq!(check(&s, &P, true, &r, next), Ok(()));
        charged(&mut s, true, 11 * X, next);
        let rec = typed::get::<FeeSpend, _>(&s, &keys::fee_spend(&P)).unwrap();
        assert_eq!(rec, FeeSpend { day: (next / DAY_MS) as u32, spent: 11 * X });
        // Exactly the allowance is not below it.
        let mut at = State::new();
        charged(&mut at, true, 10 * X, NOW);
        assert_eq!(check(&at, &P, true, &r, NOW), spent);
        let mut under = State::new();
        charged(&mut under, true, 10 * X - 1, NOW);
        assert_eq!(check(&under, &P, true, &r, NOW), Ok(()));
    }

    #[test]
    fn fee_pool_is_the_system_account_the_vectors_name() {
        // 6.4: FEE_POOL = SystemAccount("FEE_POOL") (vector "6".feePool).
        let id = fee_pool();
        assert_eq!(chain_tx::hash::hex(&id), "0x3be96b3d8f6ad45aba08da7cb4f40a23fa66a5305324d3cb58579db215f11162");
    }

    #[test]
    fn the_base_fees_read_fee_market_at_the_floors() {
        // 6.2: a resource with no record pays its floor; one below its floor
        // is raised to it.
        let r = FeeRules::v1();
        let mut s = State::new();
        assert_eq!(base_fees_of(&s, &r), Ok(r.first_base_fees()));
        typed::put(&mut s, &keys::fee_market(2), &FeeMarket { base_fee: 1 }).unwrap();
        typed::put(&mut s, &keys::fee_market(1), &FeeMarket { base_fee: 10 * X }).unwrap();
        let floors = r.first_base_fees();
        assert_eq!(base_fees_of(&s, &r), Ok(vec![(1, 10 * X), (2, floors[1].1)]));
    }

    fn window() -> VoteWindow<'static> {
        VoteWindow { inclusion_epochs: awards::INCLUSION_EPOCHS_V1, epoch: &awards::epoch_v1 }
    }

    /// FEE_POOL holding `pool`, of which `unassigned` no share holds, and
    /// the shares `(slot, amount, W, paid)` linked by slot.
    fn pool(pool: u128, unassigned: u128, shares: &[(u64, u128, u128, u128)]) -> State {
        let mut s = State::new();
        money::credit(&mut s, HolderKind::System, &fee_pool(), &chain_tx::ids::asset_fake6529(), pool).unwrap();
        for (i, (at, amount, total_weight, paid)) in shares.iter().enumerate() {
            let next_slot = shares.get(i + 1).map_or(0, |x| x.0);
            let r = FeeShare { amount: *amount, total_weight: *total_weight, paid: *paid, next_slot };
            typed::put(&mut s, &keys::fee_share(*at), &r).unwrap();
        }
        let (oldest_slot, newest_slot) = (shares.first().map_or(0, |x| x.0), shares.last().map_or(0, |x| x.0));
        typed::put(&mut s, &keys::fee_shares(), &FeeShares { oldest_slot, newest_slot, unassigned }).unwrap();
        s
    }

    fn vote(slot: u64, key: u8, weight: u128) -> Vote {
        Vote { slot, key_id: [key; 32], bucket: [key ^ 0x80; 32], weight }
    }

    #[test]
    fn a_block_end_pays_its_votes_and_opens_its_share() {
        // Slot 10's share of 100 over W 4, 30 unassigned since: the block at
        // slot 11 pays keys of weight 3 and 1, and opens its share with the
        // 30; the links run 10 -> 11.
        let s = pool(130, 30, &[(10, 100, 4, 0)]);
        let mut o = Overlay::new(&s);
        let credits = shares_at_block_end(
            &mut o,
            window(),
            11,
            5,
            &[vote(10, 1, 3), vote(10, 2, 1)],
            &chain_tx::ids::asset_fake6529(),
        );
        assert_eq!(credits, Ok(Ok(vec![([1; 32], 75), ([2; 32], 25)])));
        let d = o.into_diff();
        let mut after = s.copy_full();
        after.apply(&d).unwrap();
        let bal = |k, h: &B32| money::balance(&after, k, h, &chain_tx::ids::asset_fake6529()).unwrap();
        assert_eq!((bal(HolderKind::FeeAccrual, &[0x81; 32]), bal(HolderKind::FeeAccrual, &[0x82; 32])), (75, 25));
        assert_eq!(bal(HolderKind::System, &fee_pool()), 30);
        let share = |at| typed::get::<FeeShare, _>(&after, &keys::fee_share(at)).unwrap();
        assert_eq!(share(10), FeeShare { amount: 100, total_weight: 4, paid: 100, next_slot: 11 });
        assert_eq!(share(11), FeeShare { amount: 30, total_weight: 5, paid: 0, next_slot: 0 });
        let head = typed::get::<FeeShares, _>(&after, &keys::fee_shares()).unwrap();
        assert_eq!(head, FeeShares { oldest_slot: 10, newest_slot: 11, unassigned: 0 });
        // Slot 24, epoch 3: slot 10's and 11's shares (epoch 1) close, and
        // their unpaid 30 opens the new one, now the oldest.
        let mut o = Overlay::new(&after);
        assert_eq!(shares_at_block_end(&mut o, window(), 24, 2, &[], &chain_tx::ids::asset_fake6529()), Ok(Ok(vec![])));
        let d = o.into_diff();
        after.apply(&d).unwrap();
        assert!(!records::exists(&after, &keys::fee_share(10)).unwrap());
        assert!(!records::exists(&after, &keys::fee_share(11)).unwrap());
        let head = typed::get::<FeeShares, _>(&after, &keys::fee_shares()).unwrap();
        assert_eq!(head, FeeShares { oldest_slot: 24, newest_slot: 24, unassigned: 0 });
        assert_eq!(typed::get::<FeeShare, _>(&after, &keys::fee_share(24)).unwrap().amount, 30);
    }

    #[test]
    fn a_block_end_with_broken_records_stops() {
        let broken = |s: &State, votes: &[Vote], why: &'static str| {
            let mut o = Overlay::new(s);
            assert_eq!(
                shares_at_block_end(&mut o, window(), 11, 5, votes, &chain_tx::ids::asset_fake6529()),
                Err(ExecError::Invariant(why)),
                "{why}"
            );
        };
        // FEE_POOL short of, or above, what the shares owe plus unassigned.
        let why = "FEE_POOL is not what the live shares owe plus FeeShares.unassigned";
        broken(&pool(129, 30, &[(10, 100, 4, 0)]), &[], why);
        broken(&pool(131, 30, &[(10, 100, 4, 0)]), &[], why);
        broken(&pool(5, 0, &[]), &[], why);
        // A link to an earlier slot, and a newest slot that is not the last.
        let mut s = pool(100, 0, &[(10, 100, 4, 0)]);
        typed::put(&mut s, &keys::fee_share(10), &FeeShare { amount: 100, total_weight: 4, paid: 0, next_slot: 9 })
            .unwrap();
        broken(&s, &[], "a FeeShare linked to an earlier slot");
        let mut s = pool(100, 0, &[(10, 100, 4, 0)]);
        typed::put(&mut s, &keys::fee_shares(), &FeeShares { oldest_slot: 10, newest_slot: 9, unassigned: 0 }).unwrap();
        broken(&s, &[], "FeeShares.newestSlot is not the last live share");
        // One key's votes with two buckets.
        let s = pool(100, 0, &[(9, 50, 4, 0), (10, 50, 4, 0)]);
        let other = Vote { bucket: [7; 32], ..vote(10, 1, 1) };
        broken(&s, &[vote(9, 1, 1), other], "one key's votes name two buckets");
        // draft C 7.2: a slot's W_s is at most 2^64 - 1, which section 8
        // gives; more is a broken input.
        let mut o = Overlay::new(&s);
        let w = chain_econ::awards::MAX_SLOT_WEIGHT;
        let why = ExecError::Invariant("a slot's committee weight above 2^64 - 1");
        assert_eq!(shares_at_block_end(&mut o, window(), 11, w + 1, &[], &chain_tx::ids::asset_fake6529()), Err(why));
        assert!(shares_at_block_end(&mut o, window(), 11, w, &[], &chain_tx::ids::asset_fake6529()).unwrap().is_ok());
    }

    #[test]
    fn an_invalid_block_end_writes_nothing() {
        // A vote outside its window, a key voting twice for one slot, and
        // more weight than the slot's committees: the block is invalid,
        // and nothing is written. Votes come in block order.
        let s = pool(100, 0, &[(10, 100, 4, 0)]);
        for (slot, votes, e) in [
            (24, vec![vote(10, 1, 1)], chain_econ::Error::VoteOutsideWindow),
            (11, vec![vote(10, 2, 1), vote(10, 2, 1)], chain_econ::Error::VoteTwice),
            (11, vec![vote(10, 1, 3), vote(10, 2, 2)], chain_econ::Error::WeightsAboveTotal),
            // 7.3: a vote for slot 0, the anchor's, wherever it
            // stands in the block (0x0414), never a stop.
            (11, vec![vote(0, 1, 1)], chain_econ::Error::VoteSlotZero),
            (11, vec![vote(10, 1, 1), vote(0, 2, 1)], chain_econ::Error::VoteSlotZero),
            // 7.3 bounds one slot's votes by its W_s: weights whose sum
            // passes 2^128 break it as any sum above W_s does, never a stop.
            (11, vec![vote(10, 1, 1), vote(10, 2, u128::MAX)], chain_econ::Error::WeightsAboveTotal),
        ] {
            let mut o = Overlay::new(&s);
            assert_eq!(
                shares_at_block_end(&mut o, window(), slot, 4, &votes, &chain_tx::ids::asset_fake6529()),
                Ok(Err(e))
            );
            assert!(o.diff().is_empty());
        }
    }

    #[test]
    fn only_the_votes_weight_sum_is_an_overflow_verdict() {
        // Review (b) L2: block_end's Overflow is the votes' weight sum for
        // a slot with a live share passing 2^128, a verdict, and anything
        // else a broken invariant. Votes for a slot with no live share
        // count nothing, so their weights never overflow.
        let share = awards::FeeShare::new(100, 4, 0).unwrap();
        let live = BTreeMap::from([(10, share)]);
        let k = |i: u8| [i; 32];
        let over = [(10, k(1), 1), (10, k(2), u128::MAX)];
        assert_eq!(overflow_verdict(&live, &over), Ok(chain_econ::Error::WeightsAboveTotal));
        let elsewhere = [(9, k(1), 1), (9, k(2), u128::MAX), (10, k(3), 1)];
        let why = ExecError::Invariant("a block-end sum past 2^128 that is not the votes' weights");
        assert_eq!(overflow_verdict(&live, &elsewhere), Err(why.clone()));
        assert_eq!(overflow_verdict(&live, &[]), Err(why));
    }

    /// Private groups and 1.29's "Safety transactions are never
    /// starved": a cap-0 PRIVATE_GROUP_PAYER_SET whose group is ACTIVE, its
    /// wave OPEN, p its payer and its cap non-zero counts against neither
    /// allowance, p's nor the paying wallet W's, both spent
    /// (`FeeStep::set_safety_stop`, which `tx::run` sets after the signer
    /// and tip rules). Break any one condition and it counts and is refused
    /// 0x0214 like any transaction, as walletReserve's stopAgainCounted.
    #[test]
    fn a_groups_stop_is_never_starved() {
        use crate::typed::{PrivateGroup, Wave};
        use chain_tx::private_groups as pg;
        use chain_tx::wave_ops::wave;
        const W: [u8; 20] = [0x57; 20];
        let (g, wave_id): (B32, B32) = ([0x47; 32], [0x77; 32]);
        let mut rules = pg::preview([0; 32]);
        rules.policy_fee_per_day = 10;
        let fee_rules = FeeRules::v1();
        let block = BlockFees { fee_rules: &fee_rules, base_fees: vec![], ru_so_far: 0, proposer: ([0; 32], [0; 32]) };
        let day = day_of(NOW).unwrap();
        let world = |group: Option<PrivateGroup>, status: Option<u8>| {
            let mut s = State::new();
            for a in [P, address_word(&W)] {
                typed::put(&mut s, &keys::fee_spend(&a), &FeeSpend { day, spent: 10 }).unwrap();
            }
            if let Some(group) = group {
                typed::put(&mut s, &keys::private_group(&g), &group).unwrap();
            }
            if let Some(status) = status {
                typed::put(&mut s, &keys::wave(&wave_id), &Wave { controller: P, status, ..Wave::default() }).unwrap();
            }
            s
        };
        let live = PrivateGroup {
            wave_id,
            payer: P,
            payer_wallet: W,
            day_cap: 5,
            status: pg::ACTIVE,
            ..PrivateGroup::default()
        };
        let stop = |day_cap| Op::PrivateGroupPayerSet(pg::PrivateGroupPayerSet { g, day_cap, pay_until_ms: 0 });
        let open = Some(wave::OPEN);
        // (the case, the group, its wave's status, the operation, its
        // signer p, whether it is free)
        let cases = [
            ("free", Some(live.clone()), open, stop(0), P, true),
            ("a cap above 0", Some(live.clone()), open, stop(1), P, false),
            ("another operation", Some(live.clone()), open, Op::IdentityLeave, P, false),
            ("no group", None, open, stop(0), P, false),
            (
                "the group RESTARTED",
                Some(PrivateGroup { status: pg::RESTARTED, ..live.clone() }),
                open,
                stop(0),
                P,
                false,
            ),
            ("its wave CLOSED", Some(live.clone()), Some(wave::CLOSED), stop(0), P, false),
            ("no wave", Some(live.clone()), None, stop(0), P, false),
            ("p not the payer", Some(live.clone()), open, stop(0), [0x99; 32], false),
            ("its cap already 0", Some(PrivateGroup { day_cap: 0, ..live.clone() }), open, stop(0), P, false),
        ];
        for (name, group, status, op, p, free) in cases {
            let s = world(group, status);
            assert_eq!(crate::private_groups::safety_stop(&s, &p, &op), Ok(free), "{name}");
            let step = FeeStep::new(&block, true, &rules);
            step.wallet.set(Some(W));
            step.set_wallet_counts(true);
            if free {
                step.set_safety_stop();
            }
            assert_eq!((step.counted(), step.wallet_counted().is_some()), (!free, !free), "{name}");
            let got = check(&s, &p, step.counted(), &rules, NOW)
                .and_then(|()| step.wallet_counted().map_or(Ok(()), |a| check(&s, &a, true, &rules, NOW)));
            let want = if free { Ok(()) } else { Err(Fail::Rule(Reject::new(codes::FEE_ALLOWANCE_SPENT))) };
            assert_eq!(got, want, "{name}");
        }
    }

    #[test]
    fn the_spec_fee_allowance_vectors() {
        // vectors-passkeys.json's `feeAllowances` (lane A's train spec on;
        // the copy from draft D has no such group): an identity's fee paid
        // by its wallet W, the anchor for a session key or W itself signing.
        // Step 9 as `tx::run` orders it: the account's allowance
        // (`counted`), then W's own (`wallet_counted`), 0x0214 if either is
        // spent; then, when either counts and W has a policy, everydayReserve
        // after worst() (`wallet::check_reserve`, 0x0217 naming header field
        // 13). The charge as `pay` adds it, to both when both count.
        use serde_json::Value as J;
        let v: J = serde_json::from_str(include_str!("../../chain-tx/vectors/spec/vectors-passkeys.json")).unwrap();
        let Some(cases) = v.get("feeAllowances").and_then(J::as_array) else {
            return;
        };
        let n = |j: &J| -> u128 { j.as_str().unwrap().parse().unwrap() };
        const W: [u8; 20] = [0x57; 20];
        let at_w = address_word(&W);
        let h = TxHeader { principal: P, ..TxHeader::default() };
        let fee_rules = FeeRules::v1();
        let block = BlockFees { fee_rules: &fee_rules, base_fees: vec![], ru_so_far: 0, proposer: ([0; 32], [0; 32]) };
        let day = day_of(NOW).unwrap();
        for c in cases {
            let id = c["id"].as_str().unwrap();
            let mut rules = Rules::row7_preview([0; 32]);
            rules.policy_fee_per_day = n(&c["policyFeePerDay"]);
            rules.everyday_reserve = n(&c["everydayReserve"]);
            let mut s = State::new();
            for (account, who) in [(P, "p"), (at_w, "W")] {
                let spent = n(&c["spent"][who]);
                if spent > 0 {
                    typed::put(&mut s, &keys::fee_spend(&account), &FeeSpend { day, spent }).unwrap();
                }
            }
            // Fee coverage chose W; from its own address when it signs.
            let signer = c["payer"] == "signer";
            let (w_policy, w_counts) = (c["wPolicy"].as_bool().unwrap(), c["wCounts"].as_bool().unwrap());
            assert!(signer || w_counts, "{id}: an anchor's charge for a key counts for W whenever W has a policy");
            let step = FeeStep::new(&block, c["pCounts"].as_bool().unwrap(), &rules);
            step.wallet.set(Some(W));
            step.own_address.set(signer);
            // Step 9 sets W's count under wallet rules: W's judgement when W
            // signs, always for a key's charge the anchor W pays.
            step.set_wallet_counts(w_policy && w_counts);
            let flags = [("p", step.counted()), ("W", step.wallet_counted().is_some())];
            let checked: Vec<&str> = flags.iter().filter(|x| x.1).map(|x| x.0).collect();
            let want: Vec<&str> = c["checked"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
            assert_eq!(checked, want, "{id}: the allowances checked");
            let got = check(&s, &crate::wallet::allowance_account(&h), step.counted(), &rules, NOW)
                .and_then(|()| step.wallet_counted().map_or(Ok(()), |a| check(&s, &a, true, &rules, NOW)))
                .and_then(|()| {
                    let due = w_policy && (step.counted() || step.wallet_counted().is_some());
                    if due && n(&c["balanceW"]).saturating_sub(n(&c["worst"])) < rules.everyday_reserve {
                        return Err(Fail::Rule(Reject::header(chain_tx::wallet_rules::OVER_DAILY_LIMIT, 13)));
                    }
                    Ok(())
                });
            match &c["expect"] {
                J::String(e) if e == "admitted" => {
                    got.unwrap_or_else(|e| panic!("{id}: {e:?}"));
                    let mut o = Overlay::new(&s);
                    let charge = n(&c["charge"]);
                    spend(&mut o, &crate::wallet::allowance_account(&h), step.counted(), charge, NOW).unwrap();
                    if let Some(a) = step.wallet_counted() {
                        spend(&mut o, &a, true, charge, NOW).unwrap();
                    }
                    let d = o.into_diff();
                    s.apply(&d).unwrap();
                }
                e => {
                    let r = match got {
                        Err(Fail::Rule(r)) => r,
                        other => panic!("{id}: {other:?}"),
                    };
                    let lower = |k: &str| e[k].as_str().unwrap().to_lowercase();
                    let want = (lower("code"), lower("detail"));
                    assert_eq!((format!("0x{:04x}", r.code), format!("0x{:08x}", r.detail)), want, "{id}");
                }
            }
            for (account, who) in [(P, "p"), (at_w, "W")] {
                assert_eq!(spent_today(&s, &account, NOW).unwrap(), n(&c["after"][who]), "{id}: FeeSpend[{who}] after");
            }
        }
    }

    #[test]
    fn the_spec_zero_payment_reserve_vectors() {
        // vectors-passkeys.json's `zeroPayments` (P61 1.29, rule version
        // 11): an ESCROW_CREATE of the currency with initialAmount 0 by P
        // alone, which the wallet's judgement admits (chain-tx's
        // `the_spec_zero_payment_vectors`). Each row runs through step 9's
        // checks as a draft runs them (`sponsor::draft_checks`): W's
        // judgement and the allowance's count, the sponsor's checks, fee
        // coverage, then the money checks on the account. Whether W may pay
        // the fee is `sponsor::account_may_pay`'s answer, over an allowance
        // that pays the failure or doesn't in fee mode 1. Where W pays, the
        // charge counts against W's allowance and must leave everydayReserve
        // after worst() (`wallet::check_reserve`, 0x0217 naming header field
        // 13); where a sponsor pays whatever the outcome, nothing of W's is
        // checked. The mode 2 sponsor's address and the allowance hold the
        // row's balance too, so a reserve held to whoever pays, rather than
        // to W where W may pay, refuses the sponsored rows.
        use chain_tx::shared::{class, PolicyMember, PolicyNode, MEMBER_WALLET};
        use chain_tx::sponsor::{flags, member};
        use chain_tx::wallet_rules::{self as wr, WalletPolicy};
        use serde_json::Value as J;
        let v: J = serde_json::from_str(include_str!("../../chain-tx/vectors/spec/vectors-passkeys.json")).unwrap();
        let cases = v["zeroPayments"].as_array().expect("zeroPayments");
        assert!(!cases.is_empty());
        let n = |j: &J| -> u128 { j.as_str().unwrap().parse().unwrap() };
        // The vector's signer P is W's own key here, member 0; R is member 1.
        const W: [u8; 20] = [0x57; 20];
        const R: [u8; 20] = [0x52; 20];
        const SPONSOR: [u8; 20] = [0x5b; 20];
        const ALLOWANCE: B32 = [0x77; 32];
        // EVERYDAY by either member, MONEY and POLICY by both.
        let k_of = |k: u8| {
            vec![
                PolicyNode::new(1, vec![], vec![0]),
                PolicyNode::new(1, vec![], vec![1]),
                PolicyNode::new(4, vec![0, 1], vec![k]),
            ]
        };
        let members = [W, R].iter().map(|a| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }).collect();
        let rules_of = vec![
            (class::EVERYDAY, k_of(1)),
            (class::MONEY, k_of(2)),
            (class::POLICY, k_of(2)),
            (class::RECOVERY, k_of(1)),
        ];
        let policy = WalletPolicy::from_rules(members, rules_of, 5 * X, 7);
        let fee_rules = FeeRules::v1();
        for c in cases {
            let id = c["id"].as_str().unwrap();
            let (balance, worst, max_fee) = (n(&c["balance"]), n(&c["worst"]), n(&c["maxFee"]));
            // The wallet rules and fee sponsors' rule set, escrow open, at
            // the row's rule version.
            let mut rules = Rules::multisig_preview([0; 32]);
            let mut d = chain_tx::versions::Definition::of(&rules);
            wr::open(&mut d);
            rules.define(&d);
            let mut rules = chain_tx::escrow::opened(chain_tx::sponsor::opened(rules, true), false);
            rules.version = u32::try_from(c["ruleVersion"].as_u64().unwrap()).unwrap();
            rules.everyday_reserve = n(&c["everydayReserve"]);
            rules.sponsor_fail_strikes = 3;
            let cur = rules.currency_asset;
            // One resource unit, each resource at worst() a unit: the fee's
            // worst() is the vector's.
            let base: Vec<(u8, u128)> = (0..=u8::MAX).map(|r| (r, worst)).collect();
            let block = BlockFees {
                fee_rules: &fee_rules,
                base_fees: base.clone(),
                ru_so_far: 0,
                proposer: ([0; 32], [0; 32]),
            };
            let mode = u8::try_from(c["feeMode"].as_u64().unwrap()).unwrap();
            let mut s = State::new();
            crate::wallet::put(&mut s, &W, &crate::wallet::WalletRecord::first(policy.clone()), false).unwrap();
            money::credit(&mut s, HolderKind::Address, &address_word(&W), &cur, balance).unwrap();
            match mode {
                1 => {
                    let pays = c["allowancePaysFailure"].as_bool().unwrap();
                    let al = crate::typed::SponsorAllowance {
                        sponsor: SPONSOR,
                        asset_id: cur,
                        beneficiaries: vec![chain_tx::wave_ops::Member {
                            kind: member::ADDRESS,
                            value: address_word(&W),
                        }],
                        ops: vec![chain_tx::ops::code::ESCROW_CREATE],
                        per_action_cap: 100 * X,
                        per_beneficiary_cap: 0,
                        total_cap: 100 * X,
                        per_beneficiary_day_cap: 0,
                        per_beneficiary_day_fail_cap: if pays { 100 * X } else { 0 },
                        flags: if pays { flags::COVERS_FAILURES } else { 0 },
                        expires_at: NOW + DAY_MS,
                    };
                    typed::put(&mut s, &keys::sponsor_allowance(&ALLOWANCE), &al).unwrap();
                    money::credit(&mut s, crate::held_money::KIND, &ALLOWANCE, &cur, balance).unwrap();
                }
                2 => money::credit(&mut s, HolderKind::Address, &address_word(&SPONSOR), &cur, balance).unwrap(),
                _ => {}
            }
            let op = Op::EscrowCreate(Box::new(chain_tx::escrow::EscrowCreate {
                asset_id: cur,
                target: n(&c["body"]["target"]),
                initial_amount: n(&c["body"]["initialAmount"]),
                ..Default::default()
            }));
            let header = TxHeader {
                key_type: 1,
                key_id: address_word(&W),
                fee_mode: mode,
                sponsor_ref: match mode {
                    1 => ALLOWANCE,
                    2 => address_word(&SPONSOR),
                    _ => ZERO32,
                },
                max_fee,
                max_work: 1,
                ..TxHeader::default()
            };
            let tx = chain_tx::envelope::SignedTx {
                network_id: [0; 32],
                header,
                op_type: op.code(),
                op_version: op.version(),
                body: op.to_value(),
                signatures: vec![],
            };
            let a = Admitted { tx, op, tx_id: [9; 32], size: 0 };
            let may_pay = sponsor::account_may_pay(&s, &a, &FeeStep::new(&block, false, &rules), NOW).unwrap();
            assert_eq!(Some(may_pay), c["accountMayPay"].as_bool(), "{id}");
            assert_eq!(may_pay, n(&c["chargeToW"]) > 0, "{id}: W is charged only when it may pay");
            let fee = fee_rules
                .fee(&base, econ::TxTerms::new(0, 1, max_fee, 0), Payer::AddressAccount, balance, None)
                .unwrap();
            assert_eq!(fee.worst(), worst, "{id}");
            let got = sponsor::draft_checks(&s, &a, &block, &rules, 1, &[W], &[], NOW);
            match c["expect"].as_str().unwrap() {
                "admitted" => {
                    got.unwrap_or_else(|e| panic!("{id}: {e:?}"));
                }
                want => {
                    let Err(Fail::Rule(r)) = got else { panic!("{id}: {got:?}") };
                    assert_eq!(format!("0x{:04X}", r.code), want, "{id}");
                    assert_eq!(Some(u64::from(r.detail)), c["detail"].as_u64(), "{id}");
                }
            }
        }
    }
}

// Private V3 exercise. Only the selected authenticated record can reach
// this branch, never a relay's proposed address, budget id or declared price.
pub(crate) mod champion_payg {
    use super::*;
    use crate::handlers::champion_governance::authority::VerifiedApproval;

    use crate::handlers::champion_governance::decisions::CheckedFee;

    pub(crate) fn cover<V: StateView + ?Sized>(
        view: &V,
        h: &TxHeader,
        tx_id: &B32,
        size: usize,
        step: &FeeStep<'_>,
        proof: &VerifiedApproval,
    ) -> Result<u128, Fail> {
        let d = proof.claims();
        let r = step.rules;
        let bad = || Fail::field(chain_tx::codes::NOT_AUTHORIZED_FOR_OBJECT, 0);
        if !matches!(d.op, 0x1103 | 0x1112)
            || d.champion == ZERO32
            || d.network != r.network_id
            || d.asset != r.currency_asset
            || d.tx_id != *tx_id
            || *tx_id == ZERO32
            || h.rule_version != r.version
            || !matches!(r.joint_version(), 19 | 20)
            || !r.joint_19()
            || h.max_work == 0
            || h.max_work > r.max_tx_work
            || h.max_fee == 0
            || size == 0
            || h.fee_mode != 3
            || h.sponsor_ref != ZERO32
            || h.tip_per_ru != 0
            || d.tip_per_ru != 0
            || d.max_fee != h.max_fee
            || d.max_work != h.max_work
            || d.expires_at != h.expires_at
            || size > d.max_bytes as usize
            || d.max_bytes as usize > r.max_tx_bytes
            || step.sponsor().is_some()
            || step.wallet().is_some()
            || step.terms().is_some()
        {
            return Err(bad());
        }
        let resources = step.block.fee_rules.resources();
        if resources.len() != r.fee_resources.len()
            || resources.iter().zip(&r.fee_resources).any(|((i, x), (j, y))| {
                i != j
                    || x.kind != y.kind
                    || x.section_id != y.section_id
                    || x.target_per_slot != y.target_per_slot
                    || x.max_per_block != y.max_per_block
                    || x.min_base_fee != y.min_base_fee
                    || x.change_denominator != y.change_denominator
            })
            || base_fees_of(view, step.block.fee_rules)? != step.block.base_fees
        {
            return Err(bad());
        }
        let held = money::balance(view, HolderKind::Principal, &d.champion, &d.asset)?;
        let len = u64::try_from(size).map_err(|_| bad())?;
        let terms = TxTerms::new(len, h.max_work, h.max_fee, 0);
        let fee =
            step.block.fee_rules.fee(&step.block.base_fees, terms, Payer::Principal, held, None).map_err(arithmetic)?;
        fee.cover(None).map_err(refused)?;
        if !fee.due() || fee.reserve() == 0 {
            return Err(bad());
        }
        block_budget(step, h.max_work)?;
        step.fee.set(Some(fee));
        Ok(fee.reserve())
    }

    pub(crate) fn reserve(s: &mut dyn StateWrite, step: &FeeStep<'_>, proof: &CheckedFee) -> Result<(), ExecError> {
        let d = proof.approval().claims();
        let fee = step.terms().ok_or(ExecError::Invariant("missing Champion coverage"))?;
        if proof.reserve() != fee.reserve() {
            return Err(ExecError::Invariant("mismatched Champion reserve"));
        }
        money::debit(s, HolderKind::Principal, &d.champion, &d.asset, fee.reserve())
    }

    pub(crate) fn settle(
        s: &mut dyn StateWrite,
        step: &FeeStep<'_>,
        proof: &CheckedFee,
        ru_used: u64,
        code: u16,
    ) -> Result<Charge, ExecError> {
        let d = proof.approval().claims();
        let fee = step.terms().ok_or(ExecError::Invariant("missing Champion reserve"))?;
        let c = fee.charge(ru_used, code).map_err(arithmetic)?;
        if proof.reserve() != fee.reserve()
            || !fee.due()
            || fee.payer() != Payer::Principal
            || c.tip != 0
            || c.base != c.charge
            || c.charge.checked_add(c.refund) != Some(fee.reserve())
        {
            return Err(ExecError::Invariant("Champion fee conservation"));
        }
        if c.refund != 0 {
            money::credit(s, HolderKind::Principal, &d.champion, &d.asset, c.refund)?;
        }
        pool_add(s, &d.asset, c.base)?;
        Ok(c)
    }
}
