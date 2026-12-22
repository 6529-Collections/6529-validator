//! Co-signing through a wallet's own rules in execution (P61 "Co-signing
//! through a wallet's own rules: rule version 17";
//! chain-tx's `cosign` holds the rules that read no state).
//!
//! - **What step 9 reads** (`context`, once a transaction, for step 9's
//!   bound and its check alike): the principal's AccountPolicy as it
//!   settles at the block's time (1.9's lazy apply) and the change still
//!   pending; and the wallet record in force, with its live lock, of the
//!   keyId's wallet and of each wallet a role-8 entry names. For each
//!   role-2 key at a member's address it asks only whether a record exists
//!   there (item 3), never what the record holds. No other member's record
//!   is read. For an escrow fund, refund or cancel, the Escrow its class
//!   reads, right after the keyId's record, for each wallet with rules that
//!   may sign, priced once (`escrow_facts_of`). For a payment by the keyId's
//!   wallet whose policy has an EVERYDAY rule, its EverydaySpend, as 1.29
//!   reads it (`key_id_bucket`). CoSpend[W] is read only when step 9 counts W
//!   through EVERYDAY on a transfer (`cosign::check_reading`).
//!   IDENTITY_MERGE reads none of it: it keeps 1.32's rule and its bound.
//! - **Who this section checks** (`Context::on_path`): every transaction of a
//!   shared account, and an identity's with a policy in force on a governed
//!   operation, or with a role-8 entry, or with a role-2 key that is not one
//!   of the keyId's wallet's or is a plain member's own address. Anything
//!   else keeps its earlier path: rule version 10's member search and its
//!   read of every member's record are gone under the section
//!   (`signer::shared_by_wallets`), and an ungoverned operation the keyId's
//!   wallet with rules signs alone with its own keys keeps 1.29's.
//! - **An identity with no policy in force** refuses a role-8 entry, 0x010F
//!   naming it, but on a control change, which "Identity control rule: rule
//!   version 17" governs (`chain_tx::cosign::control_change`).
//! - **The check** is chain-tx's `cosign::check_reading`, then, for an identity,
//!   1.29's safety namespaces (p, W0, `nonce_lane`) on W0's keys alone.
//!   Each wallet with rules is checked against the class its own table
//!   gives the operation, 1.29's (`cs::w_class`, with that wallet's Escrow
//!   facts), the phone relief for a BALANCE_TRANSFER of the currency alone.
//! - **A record it can't read** refuses the transaction, free, where the
//!   check reaches it, on admission's path and the block's alike: P's, the
//!   keyId's and the keyId's EverydaySpend at signer resolution, after the
//!   gates and the identity checks and before the check's first item
//!   (`tx`); a named wallet's at item 4, at its entry
//!   (`cs::Member::Unreadable`). From rule version 18 the Escrow it reads
//!   is one of them, refused right after the keyId's record
//!   (`escrow_facts_of`, chain-tx's `escrow_record`); before 18 one that
//!   doesn't decode stops the block, as on 1.29's path.
//! - **Prices** (5.4): `Step::reads` at the meter's start, after P's policy
//!   read and the keyId's wallet's; `bound` beside step 9's bound. The
//!   Escrow read is 1.29's class read when the keyId's wallet has a record,
//!   the section's own term otherwise (`Context::escrow`). The handler of
//!   a transfer writes each CoSpend record the verdict holds, metered as its
//!   state (`write_co_spend`); a failed handler writes none.

use chain_state::keys;
use chain_state::records::{self, AccessError};
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::cosign::{self as cs, Member, MemberRules, Signed, Verdict, WClass};
use chain_tx::envelope::{self, Account, Admitted, ALLOWANCE_FREE_OPS};
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::shared::{class, Policy};
use chain_tx::wallet_rules::{self, Bucket, EscrowRead};

use crate::error::{ExecError, Fail};
use crate::policy;
use crate::signer::Signer;
use crate::typed::{self, AccountPolicy, CoSpend, Principal};
use crate::wallet::{self, WalletRecord};

/// What step 9 found for a transaction the section checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub verdict: Verdict,
    /// The class the keyId's wallet's table gives the operation
    /// (`cosign::w_class`); each other wallet's is its own.
    pub wclass: Option<WClass>,
    /// The section's reads at the meter's start (`cosign::reads`).
    pub reads: u64,
    /// Whether the principal is a shared account.
    pub shared: bool,
    /// When the member `keyId` names has rules: whether a fee that falls to
    /// it counts against its own allowance (`cosign::payer_counts`).
    pub payer_counts: Option<bool>,
}

/// What step 9 reads of state for the section, once a transaction: `recs`
/// by member index (`Read`); `lens` each record's stored length, 0 for
/// none or one only found, for the meter's price of each wallet a role-8
/// entry names; `classes` the class each wallet read in full gets from its
/// own table; `wclass` the keyId's wallet's; `bound_class` the most
/// demanding among them, for step 9's bound; and `escrow`, whether the
/// section prices the Escrow read itself.
pub struct Context {
    shared: bool,
    rec: AccountPolicy,
    recs: Vec<Read>,
    lens: Vec<usize>,
    classes: Vec<Option<WClass>>,
    key_id: [u8; 20],
    key_id_rules: Option<WalletRecord>,
    wclass: Option<WClass>,
    bound_class: Option<WClass>,
    escrow: bool,
    leaving: bool,
    t_ms: u64,
}

/// What `context` has of one member of P's policy (`cs::Member`).
enum Read {
    /// No record at its address, or a member step 9 does not read.
    Plain,
    /// A record whose existence alone step 9 checks: a role-2 key's
    /// address (item 3).
    Recorded,
    /// A wallet's record in force, read in full: the keyId's, and each
    /// wallet a role-8 entry names.
    Rules(Box<WalletRecord>),
    /// A wallet a role-8 entry names whose record step 9 can't read, and
    /// its refusal, which item 4 gives.
    Unreadable(Reject),
}

/// `CoSpend[W]`, (0, 0) when absent. Test-only: step 9 reads it through
/// `co_spend_in`.
#[cfg(any(test, feature = "test-clock"))]
pub fn co_spend<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Bucket, ExecError> {
    let r = typed::get::<CoSpend, _>(view, &keys::co_spend(&address_word(w)))?;
    Ok(Bucket { used: r.used, at_ms: r.at_ms })
}

/// Writes each CoSpend record of a verdict (`Verdict::co_spend`): through
/// the handler's metered state, after the transfer's own effects.
pub fn write_co_spend(s: &mut dyn StateWrite, writes: &[([u8; 20], Bucket)]) -> Result<(), ExecError> {
    for (w, b) in writes {
        typed::put(s, &keys::co_spend(&address_word(w)), &CoSpend { used: b.used, at_ms: b.at_ms })?;
    }
    Ok(())
}

/// The section's context for a transaction, its reads made once for step
/// 9's bound (`Context::bound`) and its check (`resolve`), or `None` when
/// no part of it applies: a rule set that doesn't open it, principal zero,
/// a session key (which signs alone, and for a shared account fails 1.4's
/// first check on its earlier path), IDENTITY_MERGE (1.32's rule and its
/// bound), or a principal with no policy in force. `role2` and `role8` are
/// the co-signers' and the WALLET_COSIGNER entries' key addresses, as step
/// 8 hands them on. P's record, the keyId's or the keyId's EverydaySpend
/// that it can't read, and from rule version 18 the Escrow it reads,
/// refuses the transaction (`Fail::Rule`, free: `principal_record`,
/// `member_refusal`, `escrow_facts_of`, `key_id_bucket`), which step 9
/// gives at signer resolution, after the identity checks (`tx`); a named
/// wallet's it keeps for item 4 (`Read::Unreadable`). Only a state that
/// can't give a value stops the block (`Fail::Stop`).
pub fn context<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    pr: &Principal,
    role2: &[[u8; 20]],
    role8: &[([u8; 20], [u8; 20])],
    t_ms: u64,
) -> Result<Option<Context>, Fail> {
    let h = &a.tx.header;
    let merge = matches!(a.op, Op::IdentityMerge(_));
    if !rules.wallet_cosign_open() || h.principal == ZERO32 || h.is_session_key() || merge {
        return Ok(None);
    }
    let shared = pr.kind == Principal::SHARED;
    // P's record first, strictly (`principal_record`): every check after
    // it reads P's policy from here. A shared account always holds one; an
    // identity with none takes no part of the section.
    let Some(rec) = principal_record(view, &h.principal)? else { return Ok(None) };
    let rec = policy::settled(rec, t_ms)?;
    let key_id = word_address(&h.key_id).ok_or(ExecError::Invariant("a wallet's keyId that is no address"))?;
    // The keyId's record, step 8's read, strict there from rule version 12.
    let (key_id_read, key_id_len) = in_force_sized(view, &key_id, t_ms)?;
    let key_id_rules = match key_id_read {
        Read::Rules(r) => Some(*r),
        Read::Unreadable(r) => return Err(Fail::Rule(r)),
        Read::Plain | Read::Recorded => None,
    };
    // The Escrow an escrow fund's, refund's or cancel's class reads, here,
    // when a wallet with rules may sign: read for each such wallet's class,
    // and priced once, as 1.29's class read when the keyId's wallet has a
    // record, else as the section's own term (`escrow`). Absent, the class
    // is MONEY. From rule version 18 one that doesn't decode refuses the
    // transaction here, at the first read, right after the keyId's record
    // (`escrow_facts_of`); before 18 it stops the block.
    let escrow_op = wallet_rules::escrow_read(&a.op).is_some();
    let reads_escrow = escrow_op && (key_id_rules.is_some() || !role8.is_empty());
    let escrow = reads_escrow && key_id_rules.is_none();
    let class_of = |w: &[u8; 20]| -> Result<Option<WClass>, Fail> {
        let facts = if reads_escrow { escrow_facts_of(view, rules, a, w)? } else { EscrowRead::NotRead };
        // Under D268 a shared cancellation is a MONEY decision.
        // The personal revoke class still applies to an identity.
        if shared && matches!(a.op, Op::PowerCancel(_)) && a.shared_account_allowed_in(rules) {
            return Ok(Some(WClass::Money));
        }
        Ok(cs::w_class(&a.op, t_ms, rules, facts))
    };
    let wclass = class_of(&key_id)?;
    if let Some(rec) = &key_id_rules {
        key_id_bucket(view, rules, a, &key_id, rec, t_ms)?;
    }
    // The members the list names, each once: the keyId's (its record
    // above) and each wallet a role-8 entry names, read in full; then each
    // role-2 key at the address of a member not read so, for whether a
    // record exists there alone. Rule version 10's read of every member's
    // record is gone.
    let n = rec.policy.members.len();
    let mut recs: Vec<Read> = (0..n).map(|_| Read::Plain).collect();
    let mut lens = vec![0usize; n];
    let mut classes: Vec<Option<WClass>> = vec![None; n];
    let mut read = vec![false; n];
    for w in std::iter::once(&key_id).chain(role8.iter().map(|(w, _)| w)) {
        let Some(j) = rec.policy.member_index(w) else { continue };
        let Some(seen) = read.get_mut(j) else { continue };
        if std::mem::replace(seen, true) {
            continue;
        }
        let (r, len) = if *w == key_id {
            (key_id_rules.clone().map_or(Read::Plain, |r| Read::Rules(Box::new(r))), key_id_len)
        } else {
            in_force_sized(view, w, t_ms)?
        };
        let class = match &r {
            Read::Rules(_) if *w == key_id => wclass,
            Read::Rules(_) => class_of(w)?,
            _ => None,
        };
        if let (Some(slot), Some(at), Some(c)) = (recs.get_mut(j), lens.get_mut(j), classes.get_mut(j)) {
            (*slot, *at, *c) = (r, len, class);
        }
    }
    for w in role2 {
        let Some(j) = rec.policy.member_index(w) else { continue };
        let Some(seen) = read.get_mut(j) else { continue };
        if std::mem::replace(seen, true) {
            continue;
        }
        if let (true, Some(slot)) = (records::exists(view, &wallet::key(w))?, recs.get_mut(j)) {
            *slot = Read::Recorded;
        }
    }
    // Under identity policies a wallet that the policy in force or its
    // pending change names removes itself only under the POLICY rule.
    let leaving = !shared && rules.identity_policies() && {
        let all = |_: &[u8; 20]| true;
        let account = Account::Identity { policy: Some(&rec.policy), bound: &all };
        envelope::self_removal_governed(a, account, rec.pending.as_ref().map(|q| &q.policy))
    };
    // Step 9's bound counts each term at its most: a transfer's class if any
    // wallet's is one, else EVERYDAY's if any wallet's is, else the keyId's.
    let pick = |want: fn(&WClass) -> bool| classes.iter().flatten().copied().find(want);
    let bound_class = pick(|c| matches!(c, WClass::Payment(_))).or_else(|| pick(|c| *c == WClass::Everyday)).or(wclass);
    Ok(Some(Context {
        shared,
        rec,
        recs,
        lens,
        classes,
        key_id,
        key_id_rules,
        wclass,
        bound_class,
        escrow,
        leaving,
        t_ms,
    }))
}

/// W's wallet record in force at `t_ms` and the length of what is stored,
/// 0 when absent: one read for both. A value step 9 can't read as W's
/// record is `Read::Unreadable` with its refusal (`member_refusal`),
/// never decoded or charged.
fn in_force_sized<V: StateView + ?Sized>(view: &V, w: &[u8; 20], t_ms: u64) -> Result<(Read, usize), Fail> {
    let Some(bytes) = view.get(&wallet::key(w)).map_err(AccessError::State)? else { return Ok((Read::Plain, 0)) };
    if let Some(r) = member_refusal(&bytes) {
        return Ok((Read::Unreadable(r), bytes.len()));
    }
    Ok((Read::Rules(Box::new(wallet::settled(wallet::decode(&bytes)?, t_ms)?)), bytes.len()))
}

// ------------------------------------------------ records step 9 can't read
//
// Each record step 9 reads for the section is read strictly, so one it
// can't read refuses the transaction, inadmissible and free, before any
// read is charged, and never stops the block: P's and the keyId's at
// signer resolution, a named wallet's at item 4. The codes and bounds are
// here alone.

/// P's record, S's for a shared account, as rule version 12's strict
/// reading has it (`policy::record_strict`; P61, 1.9
/// "A principal's record that can't be read", 5.4): over 4,022 bytes
/// (`work::POLICY_VALUE_MAX_BYTES`) 0x1009 naming header field 14, a value
/// that isn't P's record 0x0219. In S's own transaction S is the principal,
/// so its record is the first step 9 reads, at signer resolution; a role-8
/// group and the "always two members" test read P's policy after it, so
/// such a transaction never gets 0x0212 for S's record.
fn principal_record<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<Option<AccountPolicy>, Fail> {
    policy::record_strict(view, true, p)
}

/// The keyId's wallet's EverydaySpend, which step 9 reads for its payment
/// as 1.29 counts and reads it (P61 "Co-signing through a wallet's own
/// rules", Prices), under the condition 1.29 reads W's own bucket under:
/// the operation is a payment by W's class
/// (`wallet::everyday_spend_reads`) and W's policy has an EVERYDAY rule. 1.29's reader
/// (`wallet::bucket_in`): under rule version 12's strict reading a value
/// that doesn't decode refuses the transaction, 0x0219, free. Nothing of
/// W's bucket is charged here: the money is P's.
fn key_id_bucket<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    w: &[u8; 20],
    rec: &WalletRecord,
    t_ms: u64,
) -> Result<(), Fail> {
    if rec.policy.rule(class::EVERYDAY).is_none() || wallet::everyday_spend_reads(view, rules, &a.op, w, t_ms)? == 0 {
        return Ok(());
    }
    // Unlike the section's other reads, this follows rule version 12's strict reading, as 1.29's does;
    // rule version 17 opens only where that reading is on, so a lenient read can't arise on a composed chain.
    wallet::bucket_in(view, rules, w).map(|_| ())
}

/// CoSpend[W] as step 9 reads it: (0, 0) when absent; a value that doesn't
/// decode as a CoSpend record refuses the transaction 0x0219, free, as rule
/// version 12's strict reading refuses a wallet's EverydaySpend
/// (`wallet::bucket_in`); a state that can't give it stops the block.
pub(crate) fn co_spend_in<V: StateView + ?Sized>(view: &V, w: &[u8; 20]) -> Result<Bucket, Fail> {
    let Some(bytes) = view.get(&keys::co_spend(&address_word(w))).map_err(AccessError::State)? else {
        return Ok(Bucket::default());
    };
    let read = records::decode_value(<CoSpend as typed::Record>::FAMILY, &bytes)
        .ok()
        .and_then(|f| <CoSpend as typed::Record>::from_fields(&f));
    match read {
        Some(r) => Ok(Bucket { used: r.used, at_ms: r.at_ms }),
        None => Err(Fail::Rule(chain_tx::wallet_record::unreadable())),
    }
}

/// A member's wallet record step 9 can't read, as rule version 12's strict
/// reading has it (`wallet::refusal`), 1.36's step 9 today, its own text to
/// follow: over 4,020 bytes (`wallet_rules::WALLET_POLICY_VALUE_MAX_BYTES`)
/// 0x1009 naming header field 14, a value that isn't a wallet's record
/// 0x0219.
fn member_refusal(bytes: &[u8]) -> Option<Reject> {
    wallet::refusal(bytes)
}

/// A member wallet's rules at `t_ms` for chain-tx's check, with the class
/// its own table gives the operation, its CoSpend left (0, 0):
/// `Context::members`.
fn member_rules(r: &WalletRecord, class: Option<WClass>, t_ms: u64) -> MemberRules<'_> {
    MemberRules { policy: &r.policy, locked: r.locked(t_ms), co_spend: Bucket::default(), class }
}

/// A member as chain-tx's check takes it at `t_ms`: `Context::members`.
fn member_at(r: &Read, class: Option<WClass>, t_ms: u64) -> Member<'_> {
    match r {
        Read::Plain => Member::Plain,
        Read::Recorded => Member::Recorded,
        Read::Rules(r) => Member::Rules(member_rules(r, class, t_ms)),
        Read::Unreadable(r) => Member::Unreadable(*r),
    }
}

/// The Escrow facts wallet W's class reads for an escrow fund, refund or
/// cancel: 1.29's own read under the rule set (`wallet::escrow_facts_in`),
/// the same Escrow for every wallet, its `refundTo` compared with W's
/// address. From rule version 18 one that doesn't decode refuses the
/// transaction, 0x0219, free (P61 1.29, "An Escrow that can't be read"),
/// as on 1.29's path; before 18 it stops the block, as it shipped. The
/// meter's class read at its start never refuses on it
/// (`wallet::class_reads`), so admission and a block give one code.
fn escrow_facts_of<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    w: &[u8; 20],
) -> Result<EscrowRead, Fail> {
    wallet::escrow_facts_in(view, rules, &a.op, w)
}

impl Context {
    /// Each member's rules for chain-tx's check, as read. Its CoSpend is
    /// read in `check`, through `cosign::check_reading`, only where step 9
    /// counts it through EVERYDAY on a transfer; never here.
    fn members(&self) -> Vec<Member<'_>> {
        self.recs.iter().zip(&self.classes).map(|(r, c)| member_at(r, *c, self.t_ms)).collect()
    }

    fn pending(&self) -> Option<&Policy> {
        self.rec.pending.as_ref().map(|q| &q.policy)
    }

    /// Whether step 9 checks the transaction by the section
    /// (`cosign::on_path`): every one of a shared account; an identity's on a
    /// governed operation, or with a role-8 entry, or with a role-2 key that
    /// is not the keyId's wallet's or is a plain member's own address.
    pub fn on_path(&self, a: &Admitted, role2: &[[u8; 20]], role8: bool) -> bool {
        let members = self.members();
        let p =
            cs::Principal { shared: self.shared, policy: &self.rec.policy, pending: self.pending(), members: &members };
        let governed = a.policy_class().is_some() || self.leaving;
        cs::on_path(&p, governed, self.key_id_rules.as_ref().map(|r| &r.policy), role2, role8)
    }

    /// What step 9's bound adds for the section (`cosign::bound_terms`), 0
    /// off its path.
    pub fn bound(&self, a: &Admitted, rules: &Rules, role2: &[[u8; 20]], role8: &[([u8; 20], [u8; 20])]) -> u64 {
        if !self.on_path(a, role2, !role8.is_empty()) {
            return 0;
        }
        let members = self.members();
        let p =
            cs::Principal { shared: self.shared, policy: &self.rec.policy, pending: self.pending(), members: &members };
        let t = self.signed(a, [0; 20], role2, role8);
        let key_id_rules = self.key_id_rules.is_some() && self.rec.policy.member_index(&self.key_id).is_some();
        let s = u64::from(rules.state_ru_per_byte);
        cs::bound_terms(&p, &t, self.bound_class, key_id_rules, self.escrow, rules.prices(), s)
    }

    fn signed<'s>(
        &self,
        a: &Admitted,
        entry0: [u8; 20],
        role2: &'s [[u8; 20]],
        role8: &'s [([u8; 20], [u8; 20])],
    ) -> Signed<'s> {
        let h = &a.tx.header;
        Signed {
            key_id: self.key_id,
            entry0,
            role2,
            role8,
            first: envelope::first_cosigner_index(&a.tx),
            rule_version: h.rule_version,
            tip: h.tip_per_ru > 0,
        }
    }

    /// Step 9's check for a transaction on the path (`cosign::check_reading`), the
    /// shared account's five operations first (0x0205 naming header field
    /// 2), then, for an identity, 1.29's safety namespaces (p, W0,
    /// `nonce_lane`) on W0's keys alone (1.29: 0x0212 naming header field 6),
    /// and the reads it made, at the rule set's prices.
    pub fn check<V: StateView + ?Sized>(
        &self,
        view: &V,
        a: &Admitted,
        rules: &Rules,
        entry0: [u8; 20],
        role2: &[[u8; 20]],
        role8: &[([u8; 20], [u8; 20])],
    ) -> Result<Step, Fail> {
        if self.shared && !a.shared_account_allowed_in(rules) {
            return Err(Fail::Rule(Reject::header(codes::KEY_NOT_BOUND, 2)));
        }
        let members = self.members();
        let p =
            cs::Principal { shared: self.shared, policy: &self.rec.policy, pending: self.pending(), members: &members };
        let t = self.signed(a, entry0, role2, role8);
        let p_class = cs::p_class(a, self.leaving);
        let from = rules.wallet_cosign_from_rule_version;
        // CoSpend[W], read only where W counts through EVERYDAY on a transfer.
        let mut read = |_: usize, w: &[u8; 20]| co_spend_in(view, w);
        let mut verdict =
            cs::check_reading(&p, &t, p_class, self.wclass, from, self.t_ms, &mut read)?.map_err(Fail::Rule)?;
        let j0 = self.rec.policy.member_index(&self.key_id);
        let w0 = j0.and_then(|j| members.get(j)).and_then(Member::rules).copied();
        if !self.shared {
            if let Some(w0) = &w0 {
                let set = w0.policy.set_of(&verdict.payer_keys);
                wallet_rules::lane_rule(w0.policy, a, set).map_err(Fail::Rule)?;
            }
            verdict.fee_allowance &= !ALLOWANCE_FREE_OPS.contains(&a.tx.op_type);
        }
        // Each named wallet's length as `context` read it: no second read.
        let len_of = |w: &[u8; 20]| self.rec.policy.member_index(w).and_then(|j| self.lens.get(j).copied());
        let named: Vec<usize> = verdict.named.iter().map(|w| len_of(w).unwrap_or(0)).collect();
        let reads = cs::reads(&p, &t, &verdict, &named, self.escrow, rules.prices());
        let payer_counts = w0.map(|w0| cs::payer_counts(w0.policy, &verdict.payer_keys, self.wclass));
        Ok(Step { verdict, wclass: self.wclass, reads, shared: self.shared, payer_counts })
    }

    /// The signer the handler sees: the member `keyId` names, a shared
    /// account's `Member`, an identity's `Wallet`.
    pub fn signer(&self, step: &Step) -> Signer {
        match self.shared {
            true => Signer::Member { address: step.verdict.payer },
            false => Signer::Wallet { address: step.verdict.payer },
        }
    }
}

/// Step 9's signer resolution for the section, after the identity checks,
/// over `ctx`, the transaction's `context`: `None` when the transaction is
/// not on its path, which then takes its earlier one. A role-8 entry of an
/// identity with no policy in force is refused here
/// (`cosign::without_policy`). `entry0` is entry 0's key address as step 8
/// proved it; `role2` and `role8` the co-signers' and the WALLET_COSIGNER
/// entries', as `context` took them.
#[allow(clippy::too_many_arguments)]
pub fn resolve<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    pr: &Principal,
    ctx: Option<&Context>,
    entry0: Option<[u8; 20]>,
    role2: &[[u8; 20]],
    role8: &[([u8; 20], [u8; 20])],
) -> Result<Option<(Signer, Step)>, Fail> {
    let Some(ctx) = ctx else {
        let h = &a.tx.header;
        if rules.wallet_cosign_open() && h.principal != ZERO32 && pr.kind != Principal::SHARED {
            cs::without_policy(a).map_err(Fail::Rule)?;
        }
        return Ok(None);
    };
    if !ctx.on_path(a, role2, !role8.is_empty()) {
        return Ok(None);
    }
    let entry0 = entry0.ok_or(Fail::Stop(ExecError::Invariant("a wallet's entry 0 that step 8 did not prove")))?;
    let step = ctx.check(view, a, rules, entry0, role2, role8)?;
    Ok(Some((ctx.signer(&step), step)))
}
