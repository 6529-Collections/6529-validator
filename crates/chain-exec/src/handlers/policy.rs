//! An account's policy (CHAIN-SPEC 1.9): SHARED_CREATE (0x010A),
//! POLICY_SET (0x0105), RECOVERY_START (0x0106) and POLICY_CANCEL
//! (0x010B), for a shared account and for an identity's optional policy.
//!
//! Step 9 has checked the signers against the policy in force: POLICY
//! for POLICY_SET and POLICY_CANCEL, RECOVERY for RECOVERY_START; an
//! identity with no policy signs with one bound wallet. Step 6 has checked
//! the policy's limits.
//!
//! | Operation | Check, in order | On failure |
//! | --- | --- | --- |
//! | SHARED_CREATE | each new member is proven (Receivable) | 0x2206, field 2 and the member |
//! | POLICY_SET, RECOVERY_START | each member, in order: bound to the identity, for an identity; then, when new, proven, and for an identity no contract wallet (APPROVAL_SIGNER, rule version 18) | 0x220E, 0x2206; field 2 and the member |
//! | POLICY_SET, RECOVERY_START | an identity's policy holds a time or weight node | 0x2210, field 3 and the node |
//! | POLICY_SET | a weakening change while a RECOVERY waits | 0x220F |
//! | RECOVERY_START | a WEAKENING waits, not yet due | 0x2211, no detail |
//! | POLICY_CANCEL 1, 2 | nothing of that kind waits | 0x1002, field 1 |
//! | POLICY_CANCEL 3 | the proposal is not this account's; not OPEN | 0x1002, 0x2208; field 2 |
//!
//! **The record.** A successful POLICY_SET, RECOVERY_START or
//! POLICY_CANCEL of kind 1 or 2 starts from the record with a change that
//! has come due in force (`policy::settled`), with `seq + 1`, and writes
//! it with its own change; no other
//! transaction writes the record, a failed one included, since a failed
//! handler's writes are dropped. Then:
//! - SHARED_CREATE writes `Principal[account]` (kind 2 SHARED, ACTIVE, the
//!   block's height, no anchor, no handle, every count 0), its PRINCIPAL
//!   number, and the policy with no pending change and `seq` 0.
//! - POLICY_SET applies at once when it strengthens the policy in force
//!   (chain-tx's `shared::strengthening`): it becomes the policy, `seq`
//!   rises by one and a pending WEAKENING is deleted, a pending RECOVERY
//!   kept. Any other change waits as WEAKENING until the block's time plus
//!   `policyDelayMs`, replacing a pending WEAKENING. An identity's first
//!   policy comes into force at once, `seq` 0.
//! - RECOVERY_START waits as RECOVERY until the block's time plus
//!   `recoveryDelayMs`, replacing a pending RECOVERY. A WEAKENING that
//!   waits, not yet due, refuses it (0x2211 WEAKENING_PENDING), after the
//!   members and the nodes, so a RECOVERY quorum cannot erase the POLICY
//!   rule's weakening change; a due one is in force and moves in first
//!   (draft A). An identity with no policy has no RECOVERY rule, so step
//!   9 refuses it (0x0212).
//! - POLICY_CANCEL deletes the change of its kind that waits, or cancels
//!   an open proposal (`proposal::cancel`). With no record nothing waits,
//!   and no proposal is the identity's.
//! - From rule version 19 (proposed, `policy::due`) a WEAKENING or
//!   RECOVERY that waits and whose entry 0 or a co-signer is keyType 3 or
//!   24 carries bit 7 of its `kind`, with PendingTerms and its POLICY_DUE
//!   item. It waits whatever the time until the item has run, so each
//!   rule above that reads a change that waits reads it so: a cancel of
//!   its kind deletes it after `appliesAtMs` too, a strengthening keeps a
//!   flagged RECOVERY, and a flagged WEAKENING refuses RECOVERY_START.
//!
//! **Work** (CHAIN-SPEC 1.9, "Metering", and 5.4), added to `cx.meter`:
//! SHARED_CREATE's 400 RU per member, and POLICY_SET's and
//! RECOVERY_START's 400 per member the policy in force does not name
//! (every member of an identity's first policy), each before that
//! member's check, in list order, so a member that fails is the last
//! charged. POLICY_SET's subset charge, 2 x 2^members per class rule of
//! MEMBER, ALL, ANY and AT_LEAST nodes alone (chain-tx's
//! `shared::policy_set_work`), comes after the nodes' check and before
//! the strengthening comparison, in full however the comparison ends, a
//! weakening and a 0x220F included, and only while a policy is in force.
//!
//! A weakening POLICY_SET while a RECOVERY
//! waits fails 0x220F RECOVERY_PENDING; a due RECOVERY is first moved into
//! force, so the slot is free. An identity's first policy comes into force
//! at once with `seq` 0, its members bound and no time or weight node in
//! it. POLICY_CANCEL of kind 1 or 2 with nothing of that kind waiting is
//! 0x1002, field 1.
//!
//! RECOVERY_START checks its members as
//! POLICY_SET does and replaces a pending RECOVERY; a WEAKENING that
//! waits, not yet due, refuses it (0x2211, draft A). POLICY_CANCEL's kind
//! 3 writes no AccountPolicy. RECOVERY_START refuses an
//! identity's time and weight nodes as POLICY_SET does (0x2210
//! POLICY_NOT_DIRECT, field 3 and the node).

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::CHANGE_FIRST_POLICY;
use chain_tx::hash::{word_address, B32};
use chain_tx::ids;
use chain_tx::ops::{PolicyCancel, CANCEL_CONTROL, CANCEL_PROPOSAL, CANCEL_RECOVERY, CANCEL_WEAKENING};
use chain_tx::shared::Policy;

use super::{proposal, Cx};
use crate::control;
use crate::error::{ExecError, Fail};
use crate::numbers;
use crate::policy::{self, due};
use crate::signer::Signer;
use crate::typed::{self, AccountPolicy, PendingPolicy, Principal};
use crate::work;

/// SHARED_CREATE's opWork per member, and POLICY_SET's and
/// RECOVERY_START's per new member (5.4).
pub const PER_NEW_MEMBER: u64 = work::PER_MEMBER;

/// The member check, in list order, as the reference runs it: a member
/// new to the account (every member when `old`, the policy in force, is
/// `None`) adds its 400 RU before it is checked (5.4: a list's work item
/// by item). An identity's member must be bound to it (0x220E), new or
/// not; then any account's new member must be proven (0x2206), and a
/// member it already had is not read for that. Binding proves nothing
/// (1.10, draft A), so a wallet bound through its cluster that has never
/// signed is refused until it signs once. From rule version 18 (proposed,
/// `approvals`) an identity's new member whose Receivable has
/// APPROVAL_SIGNER, a contract wallet's, fails 0x2206 too: none can sign
/// for an identity yet. A shared account takes one. It reads the
/// Receivable the proven check reads, for no added price, and needs no
/// gate, since no rule writes the bit before rule version 18. From rule
/// version 19 (proposed, `wallet_delegates`) that refusal ends and an
/// identity takes one too: a contract wallet signs for its identity, by
/// its approval or its delegate. The rule set at the block decides,
/// whatever `ruleVersion` the header names. Detail field 2 and the
/// member's position. The first that fails stops the check, so no later
/// member is read: a witness need hold only what the check reads.
fn check_members(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    p: &B32,
    shared: bool,
    new: &Policy,
    old: Option<&Policy>,
) -> Result<(), Fail> {
    for (i, m) in new.members.iter().enumerate() {
        let fresh = old.is_none_or(|o| !o.members.iter().any(|x| x.id == m.id));
        // The member's reads at the rule set's prices: its Receivable when
        // new, an identity's member's binding always (`Prices::new_member`,
        // `bound_member`; rule set L's 400 and none).
        let prices = cx.params.prices();
        let receivable = if fresh { prices.new_member() } else { 0 };
        let binding = if shared { 0 } else { prices.bound_member() };
        if receivable + binding > 0 {
            cx.meter.add(receivable + binding)?;
        }
        // Step 6 has checked that every member is a WALLET address word.
        let a = word_address(&m.id).ok_or(ExecError::Invariant("a member that is no address word"))?;
        let at = i as u32 + 1;
        if !shared && policy::bound_to(s, &a)? != Some(*p) {
            return Err(Fail::Rule(Reject::field(codes::MEMBER_NOT_BOUND, 2, at)));
        }
        if fresh && !records::exists(s, &keys::receivable(&a))? {
            return Err(Fail::Rule(Reject::field(codes::MEMBER_UNPROVEN, 2, at)));
        }
        let refused = !shared && !cx.params.rules.wallet_delegates();
        if fresh && refused && crate::approvals::is_approval_signer(s, &a)? {
            return Err(Fail::Rule(Reject::field(codes::MEMBER_UNPROVEN, 2, at)));
        }
    }
    Ok(())
}

/// The account's AccountPolicy record for a transaction that writes it
/// (POLICY_SET, RECOVERY_START, POLICY_CANCEL). From rule version 11
/// (`fail_closed`), a wallet's own rules at an address account are no
/// account's policy: the transaction is refused as for a principal with no
/// account (0x0209, header field 2, as the signer's `account_with` refuses
/// it), so it neither stops the block nor writes over them. Below it,
/// `policy::record` as before, which stops on them. Step 9 refuses such a
/// principal first, so no transaction gets here.
fn record_to_write(s: &dyn StateWrite, cx: &Cx<'_>, p: &B32) -> Result<Option<AccountPolicy>, Fail> {
    // Under the strict reading (chain-tx's `wallet_record`) its own reader
    // alone: a record that can't be p's fails 0x1002, no field
    // (`policy::record_for_handler`).
    if cx.params.rules.wallet_record_strict {
        return policy::record_for_handler(s, &cx.params.rules, p);
    }
    if !cx.params.rules.fail_closed() {
        return Ok(policy::record(s, p)?);
    }
    match policy::held(s, p)? {
        policy::Held::Nothing => Ok(None),
        policy::Held::Policy(rec) => Ok(Some(rec)),
        policy::Held::WalletRules => Err(Fail::Rule(Reject::header(codes::PRINCIPAL_INACTIVE, 2))),
    }
}

/// From rule version 11 (`fail_closed`), SHARED_CREATE's new account, if
/// its txId-derived id reads as an address account's word (12 zero bytes,
/// about 2^-96) and that key holds a wallet's own rules: the account is
/// there already, so the transaction is refused 0x1003 ALREADY_EXISTS
/// (detail 0: the id is no body field) and never writes over them. Below
/// rule version 11 nothing is checked, as before. A principal id reads
/// nothing here (`policy::holds_wallet_rules`).
fn new_account_is_free(s: &dyn StateWrite, fail_closed: bool, account: &B32) -> Result<(), Fail> {
    if fail_closed && policy::holds_wallet_rules(s, account)? {
        return Err(Fail::Rule(Reject::new(codes::ALREADY_EXISTS)));
    }
    Ok(())
}

/// Who may write the account's policy: an identity's wallet (one, or its
/// policy's members) or a shared account's members.
fn account(cx: &Cx<'_>, op: &'static str) -> Result<(B32, bool), Fail> {
    match cx.signer {
        Signer::Wallet { .. } => Ok((cx.header.principal, false)),
        Signer::Member { .. } => Ok((cx.header.principal, true)),
        _ => Err(Fail::Stop(ExecError::Invariant(op))),
    }
}

pub fn shared_create(s: &mut dyn StateWrite, cx: &Cx<'_>, new: &Policy) -> Result<(), Fail> {
    if !matches!(cx.signer, Signer::Wallet { .. }) {
        return Err(Fail::Stop(ExecError::Invariant("a SHARED_CREATE by other than an identity's wallet")));
    }
    let account = ids::object_id(cx.tx_id, 0, ids::kind::PRINCIPAL);
    // The id comes from txId, so it is new. From rule version 11
    // (`fail_closed`) an account there already, a Principal or a wallet's
    // own rules, is refused 0x1003 ALREADY_EXISTS (detail 0). Below it a
    // Principal there stops the block (the ruling of 2026-11-09) and a
    // wallet's rules are not checked, as before.
    let fail_closed = cx.params.rules.fail_closed();
    if records::exists(&*s, &keys::principal(&account))? {
        if fail_closed {
            return Err(Fail::Rule(Reject::new(codes::ALREADY_EXISTS)));
        }
        return Err(Fail::Stop(ExecError::Invariant("SHARED_CREATE's new account exists already")));
    }
    new_account_is_free(&*s, fail_closed, &account)?;
    check_members(&*s, cx, &account, true, new, None)?;
    let height = cx.block.height;
    let pr = Principal {
        kind: Principal::SHARED,
        status: Principal::ACTIVE,
        created_height: height,
        ..Principal::default()
    };
    typed::put(s, &keys::principal(&account), &pr)?;
    if account[..12] == [0; 12] {
        // [L] 8.1's hook: an id that read as an address account's word no
        // longer does.
        crate::consensus::entries::binding_moved(s, &[account])?;
    }
    numbers::assign(s, numbers::kind::PRINCIPAL, &[0; 32], &account, height)?;
    policy::put(s, &account, &AccountPolicy { policy: new.clone(), pending: None, seq: 0 })?;
    Ok(())
}

/// POLICY_SET. Its checks: the members (0x2206, 0x220E), an identity's
/// nodes (0x2210), then, with a policy in force, the strengthening check
/// and a pending RECOVERY (0x220F).
pub fn policy_set(s: &mut dyn StateWrite, cx: &Cx<'_>, new: &Policy) -> Result<(), Fail> {
    let (p, shared) = account(cx, "a POLICY_SET by other than an account's wallets")?;
    let terms = due::of_signers(&cx.params.rules, cx.signed);
    policy_set_with(s, cx, &p, shared, new, terms.as_ref())
}

/// POLICY_SET of account `p`, a shared account's when `shared`, as a
/// transaction of `p` runs it and as an executed proposal runs its action.
/// A change that waits and that `terms` gives terms to (rule version 19,
/// `policy::due`) waits with bit 7 for its POLICY_DUE item.
pub(crate) fn policy_set_with(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    p: &B32,
    shared: bool,
    new: &Policy,
    terms: Option<&due::Terms>,
) -> Result<(), Fail> {
    let p = *p;
    let now = cx.block.time_ms;
    let rec = match record_to_write(&*s, cx, &p)? {
        Some(rec) => Some(policy::settled(rec, now)?),
        None => None,
    };
    check_members(&*s, cx, &p, shared, new, rec.as_ref().map(|r| &r.policy))?;
    if !shared {
        new.check_direct_only()?;
        // Rule version 9's wallet rules (proposed, B5): no wallet with its
        // own policy in an identity's (0x2212).
        crate::wallet::check_identity_members(&*s, cx, new)?;
    }
    let Some(rec) = rec else {
        // Rule version 9's wallet rules (proposed, B5): no first policy for
        // an identity one of whose wallets has its own (0x2212).
        if !shared {
            crate::wallet::check_first_identity_policy(&*s, cx, &p)?;
        }
        // An identity's first policy: no subset charge. Under the identity
        // control rule it is a control change: at once when more than half
        // of p's senior wallets sign it, else it waits (`control`).
        if !shared && cx.params.rules.control_rule() {
            let ws = control::standing_of(&*s, cx)?;
            if control::decide(&*s, cx, &ws, CHANGE_FIRST_POLICY, None)? == control::Outcome::Waits {
                return control::propose(s, cx, CHANGE_FIRST_POLICY, [0; 20], Some(new.clone()));
            }
            control::settle_lapsed(s, cx)?;
        }
        policy::put(s, &p, &AccountPolicy { policy: new.clone(), pending: None, seq: 0 })?;
        return Ok(());
    };
    // 5.4: the subset charge, fixed by the body, whether the check runs to
    // the end or stops early.
    cx.meter.add(chain_tx::shared::policy_set_work_at(new, true, cx.params.prices().subset()))?;
    let check = policy::strengthening(&rec.policy, new);
    let rec = if check.strengthens {
        let pending = rec.pending.filter(|x| x.is(PendingPolicy::RECOVERY));
        let seq = rec.seq.checked_add(1).ok_or(ExecError::Invariant("a policy's seq past 2^64"))?;
        AccountPolicy { policy: new.clone(), pending, seq }
    } else {
        if rec.pending.as_ref().is_some_and(|x| x.is(PendingPolicy::RECOVERY)) {
            return Err(Fail::field(codes::RECOVERY_PENDING, 0));
        }
        let mut waiting = policy::pending(PendingPolicy::WEAKENING, new.clone(), now, cx.params.policy_delay_ms)?;
        if let Some(t) = terms {
            waiting.kind = due::write(s, cx, &p, waiting.kind, waiting.applies_at_ms, t)?;
        }
        AccountPolicy { pending: Some(waiting), ..rec }
    };
    policy::put(s, &p, &rec)?;
    Ok(())
}

/// RECOVERY_START. Its checks: the members (0x220E, 0x2206), an
/// identity's nodes (0x2210), then a WEAKENING not yet due (0x2211).
pub fn recovery_start(s: &mut dyn StateWrite, cx: &Cx<'_>, new: &Policy) -> Result<(), Fail> {
    let (p, shared) = account(cx, "a RECOVERY_START by other than an account's wallets")?;
    let terms = due::of_signers(&cx.params.rules, cx.signed);
    recovery_start_with(s, cx, &p, shared, new, terms.as_ref())
}

/// RECOVERY_START of account `p`, a shared account's when `shared`, as a
/// transaction of `p` runs it and as an executed proposal runs its action.
/// With `terms` (rule version 19, `policy::due`) the recovery waits with
/// bit 7 for its POLICY_DUE item.
pub(crate) fn recovery_start_with(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    p: &B32,
    shared: bool,
    new: &Policy,
    terms: Option<&due::Terms>,
) -> Result<(), Fail> {
    let p = *p;
    let now = cx.block.time_ms;
    // Step 9 has found a RECOVERY rule, so the account has a policy.
    let rec = record_to_write(&*s, cx, &p)?.ok_or(ExecError::Invariant("a RECOVERY_START with no policy"))?;
    let rec = policy::settled(rec, now)?;
    check_members(&*s, cx, &p, shared, new, Some(&rec.policy))?;
    if !shared {
        new.check_direct_only()?;
        crate::wallet::check_identity_members(&*s, cx, new)?;
    }
    // A due WEAKENING has moved in (`settled`); one still pending refuses
    // the RECOVERY.
    if rec.pending.as_ref().is_some_and(|x| x.is(PendingPolicy::WEAKENING)) {
        return Err(Fail::field(codes::WEAKENING_PENDING, 0));
    }
    let mut waiting = policy::pending(PendingPolicy::RECOVERY, new.clone(), now, cx.params.recovery_delay_ms)?;
    if let Some(t) = terms {
        waiting.kind = due::write(s, cx, &p, waiting.kind, waiting.applies_at_ms, t)?;
    }
    policy::put(s, &p, &AccountPolicy { pending: Some(waiting), ..rec })?;
    Ok(())
}

pub fn policy_cancel(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PolicyCancel) -> Result<(), Fail> {
    let (p, _) = account(cx, "a POLICY_CANCEL by other than an account's wallets")?;
    let kind = match o.kind {
        CANCEL_WEAKENING => PendingPolicy::WEAKENING,
        CANCEL_RECOVERY => PendingPolicy::RECOVERY,
        // Kind 3 does not write the
        // record, a change that has come due included.
        CANCEL_PROPOSAL => return proposal::cancel(s, &p, &o.proposal_id),
        // The identity control rule: a pending control change (step 6
        // takes kind 4 only under it).
        CANCEL_CONTROL => return control::cancel(s, cx, &o.proposal_id),
        _ => return Err(Fail::Stop(ExecError::Invariant("a POLICY_CANCEL kind step 6 refuses"))),
    };
    cancel_kind(s, cx, &p, kind)
}

/// POLICY_CANCEL of kind 1 or 2 of account `p` as an executed proposal of
/// a shared account runs its action (rule version 15, proposed,
/// `proposal_actions::execute3`): the waiting change of its kind goes,
/// else 0x1002.
pub(crate) fn cancel_change_for(s: &mut dyn StateWrite, cx: &Cx<'_>, p: &B32, cancel: u8) -> Result<(), Fail> {
    let kind = match cancel {
        CANCEL_WEAKENING => PendingPolicy::WEAKENING,
        CANCEL_RECOVERY => PendingPolicy::RECOVERY,
        _ => return Err(Fail::Stop(ExecError::Invariant("a cancel action of a kind step 6 refuses"))),
    };
    cancel_kind(s, cx, p, kind)
}

/// The waiting change of `kind` in `p`'s record goes, a due change first in
/// force; else 0x1002, field 1.
fn cancel_kind(s: &mut dyn StateWrite, cx: &Cx<'_>, p: &B32, kind: u8) -> Result<(), Fail> {
    let (p, now) = (*p, cx.block.time_ms);
    let rec = match record_to_write(&*s, cx, &p)? {
        Some(rec) => Some(policy::settled(rec, now)?),
        // An identity with no policy: nothing waits, and no proposal is
        // its own.
        None => None,
    };
    match rec {
        Some(rec) if rec.pending.as_ref().is_some_and(|x| x.is(kind)) => {
            policy::put(s, &p, &AccountPolicy { pending: None, ..rec })?;
            Ok(())
        }
        _ => Err(Fail::field(codes::NOT_FOUND, 1)),
    }
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use crate::params::{Block, Params};
    use crate::typed::AddressBinding;
    use chain_state::{Overlay, State};
    use chain_tx::codes::Reject;
    use chain_tx::hash::address_word;
    use chain_tx::header::TxHeader;
    use chain_tx::shared::{PolicyMember, PolicyNode};

    const S: B32 = [0x5e; 32];
    const W2: [u8; 20] = [0xa2; 20];
    const W3: [u8; 20] = [0xa3; 20];

    fn m(i: u8) -> PolicyNode {
        PolicyNode::new(1, vec![], vec![i])
    }

    fn k_of(k: u8, n: u8) -> Vec<PolicyNode> {
        let mut v: Vec<PolicyNode> = (0..n).map(m).collect();
        v.push(PolicyNode::new(4, (0..n).collect(), vec![k]));
        v
    }

    /// Members `ws`; MONEY and POLICY each k of all of them; RECOVERY too
    /// when `recovery`.
    fn policy(ws: &[[u8; 20]], k: u8, recovery: bool) -> Policy {
        let n = ws.len() as u8;
        let mut rules = vec![(1, k_of(k, n)), (2, k_of(k, n))];
        if recovery {
            rules.push((3, k_of(1, n)));
        }
        Policy::from_rules(ws.iter().map(|a| PolicyMember { kind: 1, id: address_word(a) }).collect(), rules)
    }

    /// P with wallets ADDR, W2 and W3 bound; shared account S whose
    /// members are proven.
    fn world() -> State {
        let mut s = state();
        for w in [W2, W3] {
            let b = AddressBinding { principal_id: P, via: 2, ..Default::default() };
            typed::put(&mut s, &keys::address_binding(&w), &b).unwrap();
        }
        for w in [ADDR, W2, W3] {
            records::write(&mut s, &keys::receivable(&w), vec![]).unwrap();
        }
        let pr = Principal { kind: Principal::SHARED, status: 1, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&S), &pr).unwrap();
        policy::put(&mut s, &S, &AccountPolicy { policy: policy(&[ADDR, W2, W3], 2, true), pending: None, seq: 0 })
            .unwrap();
        s
    }

    fn at(t: u64) -> Block {
        Block { height: 3, time_ms: t }
    }

    /// Runs `f` as the account's signer at block time `t`; on success, the
    /// opWork it added beyond the base.
    fn as_account(
        s: &mut dyn StateWrite,
        who: B32,
        t: u64,
        f: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
    ) -> Result<u64, Fail> {
        as_account_in(s, who, t, &Params::with_later_ops(), f)
    }

    /// As `as_account`, under `p`.
    fn as_account_in(
        s: &mut dyn StateWrite,
        who: B32,
        t: u64,
        p: &Params,
        f: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
    ) -> Result<u64, Fail> {
        let h = TxHeader { principal: who, ..wallet_header() };
        let signer = if who == S { Signer::Member { address: ADDR } } else { wallet() };
        let (block, m) = (at(t), crate::meter::Meter::unlimited());
        let c = Cx { block: &block, meter: &m, ..cx(&h, &signer, p) };
        f(s, &c).map(|()| m.op_work())
    }

    fn rec(s: &dyn StateWrite, a: &B32) -> AccountPolicy {
        policy::record(s, a).unwrap().unwrap()
    }

    /// As `as_account`, in an overlay on `s` that is dropped: the outcome
    /// and the opWork added beyond the base, whether it passed or failed.
    fn charged(
        s: &State,
        who: B32,
        t: u64,
        f: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
    ) -> (Result<(), Fail>, u64) {
        charged_in(s, who, t, &Params::with_later_ops(), f)
    }

    /// As `charged`, under `p`.
    fn charged_in(
        s: &State,
        who: B32,
        t: u64,
        p: &Params,
        f: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
    ) -> (Result<(), Fail>, u64) {
        let mut o = Overlay::new(s);
        let h = TxHeader { principal: who, ..wallet_header() };
        let signer = if who == S { Signer::Member { address: ADDR } } else { wallet() };
        let (block, m) = (at(t), crate::meter::Meter::unlimited());
        let c = Cx { block: &block, meter: &m, ..cx(&h, &signer, p) };
        let r = f(&mut o, &c);
        (r, m.op_work())
    }

    #[test]
    fn each_policy_handler_charges_as_5_4_meters() {
        // 5.4: 400 RU per member new to the account, each added before its
        // check, so a failure is charged up to and including the member
        // that fails; and, with a policy in force, POLICY_SET's subset
        // charge, 2 x 2^members per plain class rule, fixed by the body
        // and charged on a weakening and on a 0x220F failure as on a
        // strengthening. A failed op's work is charged (5.4).
        let (w4, w5) = ([0xa4; 20], [0xa5; 20]);
        let mut s = world();
        records::write(&mut s, &keys::receivable(&w4), vec![]).unwrap();
        let t = BLOCK.time_ms;
        let ok = |w| (Ok(()), w);
        let fail = |code, i, w| (Err(Fail::Rule(Reject::field(code, 2, i))), w);
        // SHARED_CREATE: every member is new.
        let three = policy(&[ADDR, W2, w4], 2, false);
        assert_eq!(charged(&s, P, t, |s, c| shared_create(s, c, &three)), ok(3 * 400));
        // Member 2 of 3 unproven: two charged, the third never reached.
        let stray = policy(&[ADDR, w5, W2], 2, false);
        assert_eq!(charged(&s, P, t, |s, c| shared_create(s, c, &stray)), fail(codes::MEMBER_UNPROVEN, 2, 2 * 400));
        // An identity's first policy: every member new, no subset charge;
        // member 2 not bound stops it at 800.
        let first = policy(&[ADDR, W2, W3], 2, false);
        assert_eq!(charged(&s, P, t, |s, c| policy_set(s, c, &first)), ok(3 * 400));
        let unbound = policy(&[ADDR, w4, W2], 2, false);
        assert_eq!(charged(&s, P, t, |s, c| policy_set(s, c, &unbound)), fail(codes::MEMBER_NOT_BOUND, 2, 2 * 400));
        // S's weakening, no new member: the subset charge alone, three
        // plain rules over three members, 3 x 10 x 2^3 (5.4).
        let weaker = policy(&[ADDR, W2, W3], 1, true);
        assert_eq!(chain_tx::shared::policy_set_work(&weaker, true), 240);
        assert_eq!(charged(&s, S, t, |s, c| policy_set(s, c, &weaker)), ok(240));
        // S adds W4 (proven) and then W5 (not): 800, and no subset charge,
        // since the member check fails before it.
        let wider = policy(&[ADDR, W2, W3, w4, w5], 2, true);
        assert_eq!(charged(&s, S, t, |s, c| policy_set(s, c, &wider)), fail(codes::MEMBER_UNPROVEN, 5, 2 * 400));
        // RECOVERY_START to W2, W3 and W4: W4 alone is new.
        let rescue = policy(&[W2, W3, w4], 1, true);
        assert_eq!(charged(&s, S, t, |s, c| recovery_start(s, c, &rescue)), ok(400));
        // With the RECOVERY pending, a weakening fails 0x220F after its
        // subset charge.
        as_account(&mut s, S, t, |s, c| recovery_start(s, c, &rescue)).unwrap();
        let r = charged(&s, S, t + 1, |s, c| policy_set(s, c, &weaker));
        assert_eq!(r, (Err(Fail::field(codes::RECOVERY_PENDING, 0)), 240));
    }

    #[test]
    fn the_member_check_reads_only_what_it_judges() {
        // The reference's order: a shared account's member it
        // already had is not read, and the first member that fails stops
        // the check, so no later member is read.
        let w4 = [0xa4; 20];
        let mut s = world();
        // S adds W4, proven; ADDR, W2 and W3 it already has.
        records::write(&mut s, &keys::receivable(&w4), vec![]).unwrap();
        let rec_s = chain_state::Recorder::new(&s);
        let mut o = Overlay::new(&rec_s);
        let wider = policy(&[ADDR, W2, W3, w4], 2, true);
        as_account(&mut o, S, 5, |s, c| policy_set(s, c, &wider)).unwrap();
        let read = rec_s.keys();
        assert!(read.contains(&keys::receivable(&w4)), "the new member");
        for w in [ADDR, W2, W3] {
            assert!(!read.contains(&keys::receivable(&w)), "a member S already had");
        }
        // P's first policy over ADDR, W4 (bound to no one) and W2: 0x220E
        // at member 2, and W2's binding is never read.
        let rec_p = chain_state::Recorder::new(&s);
        let mut o = Overlay::new(&rec_p);
        let mixed = policy(&[ADDR, w4, W2], 2, false);
        let got = as_account(&mut o, P, 5, |s, c| policy_set(s, c, &mixed));
        assert_eq!(got, Err(Fail::Rule(Reject::field(codes::MEMBER_NOT_BOUND, 2, 2))));
        let read = rec_p.keys();
        assert!(read.contains(&keys::address_binding(&w4)));
        assert!(!read.contains(&keys::address_binding(&W2)), "past the first failure");
    }

    #[test]
    fn shared_create_writes_the_account_its_number_and_its_policy() {
        let s = world();
        let mut o = Overlay::new(&s);
        let new = policy(&[ADDR, W2], 2, false);
        as_account(&mut o, P, BLOCK.time_ms, |s, c| shared_create(s, c, &new)).unwrap();
        let id = ids::object_id(&TX_ID, 0, ids::kind::PRINCIPAL);
        let pr = typed::get::<Principal, _>(&o, &keys::principal(&id)).unwrap();
        assert_eq!(pr, Principal { kind: 2, status: 1, created_height: 3, ..Principal::default() });
        assert_eq!(numbers::number_of(&o, numbers::kind::PRINCIPAL, &[0; 32], &id), Ok(Some(1)));
        assert_eq!(rec(&o, &id), AccountPolicy { policy: new, pending: None, seq: 0 });
        // A member never seen on the chain: 0x2206 at its position.
        let mut o = Overlay::new(&s);
        let stray = policy(&[ADDR, [0xee; 20]], 1, false);
        let r = as_account(&mut o, P, BLOCK.time_ms, |s, c| shared_create(s, c, &stray));
        assert_eq!(r, Err(Fail::Rule(Reject::field(codes::MEMBER_UNPROVEN, 2, 2))));
    }

    #[test]
    fn a_strengthening_change_applies_at_once() {
        let mut s = world();
        // A WEAKENING waits; a strengthening POLICY_SET applies at once,
        // raises seq and deletes it.
        let weaker = policy(&[ADDR, W2, W3], 1, true);
        let t = BLOCK.time_ms;
        as_account(&mut s, S, t, |s, c| policy_set(s, c, &weaker)).unwrap();
        assert_eq!(rec(&s, &S).pending.unwrap().kind, PendingPolicy::WEAKENING);
        let stronger = policy(&[ADDR, W2, W3], 3, true);
        let extra = as_account(&mut s, S, t, |s, c| policy_set(s, c, &stronger)).unwrap();
        assert_eq!(rec(&s, &S), AccountPolicy { policy: stronger.clone(), pending: None, seq: 1 });
        // No new member; the subset charge, 10 x 2^3 per class rule (5.4).
        assert_eq!(extra, chain_tx::shared::policy_set_work(&stronger, true));
        assert_eq!(extra, 3 * 10 * 8);
        // A RECOVERY waiting stays when a strengthening change applies.
        let mut s = world();
        let rescue = policy(&[W2, W3], 1, true);
        as_account(&mut s, S, t, |s, c| recovery_start(s, c, &rescue)).unwrap();
        as_account(&mut s, S, t, |s, c| policy_set(s, c, &stronger)).unwrap();
        let r = rec(&s, &S);
        assert_eq!((r.policy, r.seq, r.pending.unwrap().kind), (stronger, 1, PendingPolicy::RECOVERY));
    }

    #[test]
    fn a_weakening_change_waits_and_refuses_a_recovery_until_due() {
        let mut s = world();
        let t = BLOCK.time_ms;
        let p = Params::with_later_ops();
        let weaker = policy(&[ADDR, W2, W3], 1, true);
        as_account(&mut s, S, t, |s, c| policy_set(s, c, &weaker)).unwrap();
        let w = rec(&s, &S).pending.unwrap();
        assert_eq!((w.kind, w.applies_at_ms), (PendingPolicy::WEAKENING, t + p.policy_delay_ms));
        // draft A: while it waits, not yet due, a RECOVERY_START fails
        // 0x2211 with no detail and writes nothing, so a RECOVERY quorum
        // cannot erase the POLICY rule's change.
        let rescue = policy(&[W2, W3], 1, true);
        let wdue = t + p.policy_delay_ms;
        let mut o = Overlay::new(&s);
        let r = as_account(&mut o, S, wdue - 1, |s, c| recovery_start(s, c, &rescue));
        assert_eq!(r, Err(Fail::field(codes::WEAKENING_PENDING, 0)));
        // At its appliesAtMs the weakening is in force: it moves in first
        // (seq 1), and the RECOVERY waits.
        let mut o = Overlay::new(&s);
        as_account(&mut o, S, wdue, |s, c| recovery_start(s, c, &rescue)).unwrap();
        let r = rec(&o, &S);
        assert_eq!((&r.policy, r.seq), (&weaker, 1));
        assert_eq!(r.pending.unwrap().applies_at_ms, wdue + p.recovery_delay_ms);
        // Cancelled, the weakening no longer stands in the way.
        let cancel = PolicyCancel { kind: CANCEL_WEAKENING, proposal_id: [0; 32] };
        as_account(&mut s, S, t, |s, c| policy_cancel(s, c, &cancel)).unwrap();
        let extra = as_account(&mut s, S, t, |s, c| recovery_start(s, c, &rescue)).unwrap();
        assert_eq!(extra, 0, "no new member");
        let r = rec(&s, &S).pending.unwrap();
        assert_eq!((r.kind, r.applies_at_ms), (PendingPolicy::RECOVERY, t + p.recovery_delay_ms));
        // A second RECOVERY_START replaces the pending RECOVERY.
        let other = policy(&[ADDR, W3], 1, true);
        let mut o = Overlay::new(&s);
        as_account(&mut o, S, t + 1, |s, c| recovery_start(s, c, &other)).unwrap();
        let r = rec(&o, &S).pending.unwrap();
        assert_eq!((r.kind, r.policy, r.applies_at_ms), (PendingPolicy::RECOVERY, other, t + 1 + p.recovery_delay_ms));
        // A weakening POLICY_SET while it
        // waits fails 0x220F, and writes nothing.
        let mut o = Overlay::new(&s);
        let r = as_account(&mut o, S, t + 1, |s, c| policy_set(s, c, &weaker));
        assert_eq!(r, Err(Fail::field(codes::RECOVERY_PENDING, 0)));
        // Once due, the recovery is the policy in force; the next write
        // moves it into `policy` (seq 1), and the weakening then waits.
        let due = t + p.recovery_delay_ms;
        let in_force = policy::in_force(&s, &S, due).unwrap().unwrap();
        assert_eq!(in_force, policy::InForce { policy: rescue.clone(), seq: 1 });
        let back = policy(&[W2, W3, ADDR], 1, true);
        as_account(&mut s, S, due, |s, c| policy_set(s, c, &back)).unwrap();
        let r = rec(&s, &S);
        assert_eq!((r.policy, r.seq), (rescue, 1));
        assert_eq!(r.pending.unwrap().kind, PendingPolicy::WEAKENING);
    }

    /// The three transactions that write an account's policy, handed an
    /// address account whose key holds its wallet's own rules. From rule
    /// version 11 (`fail_closed`) each is refused 0x0209 naming header field
    /// 2, as the signer's `account_with` refuses such a principal: never a
    /// stop, nothing added before the refusal, and nothing written, so the
    /// wallet's rules stay byte for byte. Below it each stops, as before. No
    /// transaction reaches this: step 9 refuses the principal first, and an
    /// address account's POLICY_SET and RECOVERY_START at opVersion 2 go to
    /// the wallet rules' handler.
    #[test]
    fn the_policy_writers_refuse_an_address_account_with_a_wallets_rules_from_rule_version_11() {
        use crate::wallet::{self, WalletRecord};
        use chain_state::state::StateView;
        use chain_tx::ops::PolicyCancel;
        use chain_tx::wallet_rules::WalletPolicy;
        let mut s = world();
        let w = [0x5d; 20];
        let wp = WalletPolicy::from_rules(
            vec![PolicyMember { kind: 1, id: address_word(&ADDR) }],
            vec![(1, vec![m(0)]), (2, vec![m(0)])],
            0,
            7,
        );
        wallet::put(&mut s, &w, &WalletRecord::first(wp), false).unwrap();
        let before = s.get(&wallet::key(&w)).unwrap();
        let refused = Err(Fail::Rule(Reject::header(codes::PRINCIPAL_INACTIVE, 2)));
        let first = policy(&[ADDR, W2], 2, false);
        let t = BLOCK.time_ms;
        let cancel = |kind| PolicyCancel { kind, proposal_id: [0; 32] };
        let ten = Params::with_later_ops();
        let eleven = Params::new(ten.rules.clone().with_fail_closed());
        let a = address_word(&w);
        for (on, p) in [(false, &ten), (true, &eleven)] {
            for (name, (r, extra)) in [
                ("POLICY_SET", charged_in(&s, a, t, p, |s, c| policy_set(s, c, &first))),
                ("RECOVERY_START", charged_in(&s, a, t, p, |s, c| recovery_start(s, c, &first))),
                ("POLICY_CANCEL 1", charged_in(&s, a, t, p, |s, c| policy_cancel(s, c, &cancel(CANCEL_WEAKENING)))),
                ("POLICY_CANCEL 2", charged_in(&s, a, t, p, |s, c| policy_cancel(s, c, &cancel(CANCEL_RECOVERY)))),
            ] {
                if on {
                    assert_eq!(r, refused, "{name} from rule version 11");
                } else {
                    assert!(matches!(r, Err(Fail::Stop(_))), "{name} below rule version 11 stops, as before: {r:?}");
                }
                assert_eq!(extra, 0, "{name}: nothing added before");
            }
        }
        // and straight on the state: the refusal writes nothing
        let r = as_account_in(&mut s, a, t, &eleven, |s, c| policy_set(s, c, &first));
        assert_eq!(r.map(|_| ()), refused);
        assert_eq!(s.get(&wallet::key(&w)).unwrap(), before, "the wallet's rules as they were");
        // SHARED_CREATE's new account at that word: from rule version 11
        // there already, refused; below it not checked, as before; a
        // principal id, or an address word with no record, is free
        assert_eq!(new_account_is_free(&s, true, &a), Err(Fail::Rule(Reject::new(codes::ALREADY_EXISTS))));
        assert_eq!(new_account_is_free(&s, false, &a), Ok(()));
        for on in [false, true] {
            assert_eq!(new_account_is_free(&s, on, &S), Ok(()));
            assert_eq!(new_account_is_free(&s, on, &address_word(&[0x5e; 20])), Ok(()));
        }
        // a system step that can't refuse keeps its stop
        // (bindings::rule's the_merges_policy_copy_never_replaces_a_wallets_own_rules)
    }

    /// SHARED_CREATE whose txId-derived account is there already, a
    /// Principal: from rule version 11 refused 0x1003 ALREADY_EXISTS
    /// (detail 0); below it the block stops, as the ruling of 2026-11-09
    /// had it. A txId's id can't collide, so neither is reached.
    #[test]
    fn a_shared_create_over_an_existing_account_is_refused_from_rule_version_11() {
        let mut s = world();
        let account = ids::object_id(&TX_ID, 0, ids::kind::PRINCIPAL);
        let pr = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&account), &pr).unwrap();
        let new = policy(&[ADDR, W2], 2, false);
        let t = BLOCK.time_ms;
        let ten = Params::with_later_ops();
        let eleven = Params::new(ten.rules.clone().with_fail_closed());
        let (r, _) = charged_in(&s, P, t, &ten, |s, c| shared_create(s, c, &new));
        assert_eq!(r, Err(Fail::Stop(ExecError::Invariant("SHARED_CREATE's new account exists already"))));
        let (r, _) = charged_in(&s, P, t, &eleven, |s, c| shared_create(s, c, &new));
        assert_eq!(r, Err(Fail::Rule(Reject::new(codes::ALREADY_EXISTS))));
    }

    /// The table's own rule sets, each composed from the rows and entries
    /// before it, as a chain runs them: POLICY_SET for an address account
    /// whose key holds its wallet's own rules stops below rule version 11,
    /// as in 0.31.1, and is refused 0x0209 naming header field 2 from it,
    /// adding nothing first. The rows stop at rule version 10 today; the
    /// refusal runs on the table's own row 11 as soon as it is composed,
    /// and fails here if that row lacks `fail_closed::open`.
    #[test]
    fn the_tables_own_rows_fail_closed_from_rule_version_11() {
        use crate::wallet::{self, WalletRecord};
        use chain_tx::fail_closed::RULE_VERSION;
        use chain_tx::versions::{definition, entry_params, FIRST_CHAIN};
        use chain_tx::wallet_rules::WalletPolicy;
        let mut s = world();
        let w = [0x5d; 20];
        let wp = WalletPolicy::from_rules(
            vec![PolicyMember { kind: 1, id: address_word(&ADDR) }],
            vec![(1, vec![m(0)]), (2, vec![m(0)])],
            0,
            7,
        );
        wallet::put(&mut s, &w, &WalletRecord::first(wp), false).unwrap();
        let (a, first, t) = (address_word(&w), policy(&[ADDR, W2], 2, false), BLOCK.time_ms);
        let refused = Err(Fail::Rule(Reject::header(codes::PRINCIPAL_INACTIVE, 2)));
        let mut r = chain_tx::rules::Rules::v1([1; 32]);
        for v in 1..=FIRST_CHAIN.len() as u32 {
            r.version = v;
            r.define(definition(v).unwrap());
            if let Some(p) = entry_params(v) {
                r.apply_params(&p).unwrap_or_else(|e| panic!("rule version {v}'s entry: {e:?}"));
            }
            assert_eq!(r.fail_closed(), v >= RULE_VERSION, "rule version {v}");
            let (got, extra) = charged_in(&s, a, t, &Params::new(r.clone()), |s, c| policy_set(s, c, &first));
            if r.wallet_record_strict {
                // From rule version 12 the strict record reads (chain-tx's
                // `wallet_record`) find the wallet's record no account's
                // policy: 0x1002, no field (`policy::record_for_handler`).
                assert_eq!(got, Err(Fail::Rule(Reject::new(codes::NOT_FOUND))), "rule version {v}");
            } else if v >= RULE_VERSION {
                assert_eq!(got, refused, "rule version {v}");
            } else {
                assert!(matches!(got, Err(Fail::Stop(_))), "rule version {v} stops, as before: {got:?}");
            }
            assert_eq!(extra, 0, "rule version {v}: nothing added first");
        }
    }

    #[test]
    fn an_identitys_first_policy_comes_into_force_at_once() {
        let s = world();
        let mut o = Overlay::new(&s);
        let first = policy(&[ADDR, W2], 2, false);
        let extra = as_account(&mut o, P, BLOCK.time_ms, |s, c| policy_set(s, c, &first)).unwrap();
        assert_eq!(rec(&o, &P), AccountPolicy { policy: first.clone(), pending: None, seq: 0 });
        assert_eq!(extra, 2 * PER_NEW_MEMBER);
        // A member not bound to the identity: 0x220E at its position, even
        // when proven elsewhere.
        let mut o = Overlay::new(&s);
        let stray = policy(&[ADDR, [0xee; 20]], 1, false);
        let r = as_account(&mut o, P, BLOCK.time_ms, |s, c| policy_set(s, c, &stray));
        assert_eq!(r, Err(Fail::Rule(Reject::field(codes::MEMBER_NOT_BOUND, 2, 2))));
        // draft A: binding proves nothing, so a new member bound to the
        // identity that has never signed is 0x2206, after the binding
        // check; with its Receivable it passes.
        let mut s2 = s.copy_full();
        records::remove(&mut s2, &keys::receivable(&W2)).unwrap();
        let mut o = Overlay::new(&s2);
        let r = as_account(&mut o, P, BLOCK.time_ms, |s, c| policy_set(s, c, &first));
        assert_eq!(r, Err(Fail::Rule(Reject::field(codes::MEMBER_UNPROVEN, 2, 2))));
        // Unbound and unproven: the binding check comes first.
        let unbound = policy(&[ADDR, [0xef; 20]], 1, false);
        let r = as_account(&mut o, P, BLOCK.time_ms, |s, c| policy_set(s, c, &unbound));
        assert_eq!(r, Err(Fail::Rule(Reject::field(codes::MEMBER_NOT_BOUND, 2, 2))));
        let mut o = Overlay::new(&s);
        // No time or weight node: 0x2210 POLICY_NOT_DIRECT at the node's
        // place in the list, MONEY's two nodes first.
        let mut timed = policy(&[ADDR], 1, false);
        let at = timed.nodes.iter().position(|n| n.class == 2).unwrap();
        timed.nodes.insert(at, PolicyNode { class: 2, op: 5, inputs: vec![], arg: vec![0; 8] });
        let r = as_account(&mut o, P, BLOCK.time_ms, |s, c| policy_set(s, c, &timed));
        assert_eq!(r, Err(Fail::Rule(Reject::field(codes::POLICY_NOT_DIRECT, 3, 3))));
    }

    /// Rule version 18 (proposed): a new member whose Receivable has
    /// APPROVAL_SIGNER, a contract wallet's, fails an identity's POLICY_SET
    /// and RECOVERY_START with 0x2206 at its position, after the binding
    /// check; a shared account takes it.
    #[test]
    fn an_identitys_new_member_is_no_contract_wallet() {
        let mut s = world();
        records::remove(&mut s, &keys::receivable(&W2)).unwrap();
        crate::approvals::prove_signer(&mut s, &W2).unwrap();
        let t = BLOCK.time_ms;
        let unproven = Fail::Rule(Reject::field(codes::MEMBER_UNPROVEN, 2, 2));
        let first = policy(&[ADDR, W2], 2, false);
        let mut o = Overlay::new(&s);
        assert_eq!(as_account(&mut o, P, t, |s, c| policy_set(s, c, &first)).unwrap_err(), unproven);
        // Unbound, the binding check comes first.
        let unbound = [0xe1; 20];
        crate::approvals::prove_signer(&mut s, &unbound).unwrap();
        let stray = policy(&[ADDR, unbound], 1, false);
        let mut o = Overlay::new(&s);
        let r = as_account(&mut o, P, t, |s, c| policy_set(s, c, &stray));
        assert_eq!(r.unwrap_err(), Fail::Rule(Reject::field(codes::MEMBER_NOT_BOUND, 2, 2)));
        // P with a policy over ADDR and W3: a RECOVERY to ADDR and W2.
        let held = AccountPolicy { policy: policy(&[ADDR, W3], 1, true), pending: None, seq: 0 };
        policy::put(&mut s, &P, &held).unwrap();
        let rescue = policy(&[ADDR, W2], 1, true);
        let mut o = Overlay::new(&s);
        assert_eq!(as_account(&mut o, P, t, |s, c| recovery_start(s, c, &rescue)).unwrap_err(), unproven);
        // S adds a contract wallet, proven: it passes.
        let w4 = [0xa4; 20];
        crate::approvals::prove_signer(&mut s, &w4).unwrap();
        let wider = policy(&[ADDR, W2, W3, w4], 2, true);
        let mut o = Overlay::new(&s);
        assert!(as_account(&mut o, S, t, |s, c| policy_set(s, c, &wider)).is_ok());
    }

    #[test]
    fn policy_cancel_deletes_only_what_waits() {
        let mut s = world();
        let t = BLOCK.time_ms;
        let cancel = |kind| PolicyCancel { kind, proposal_id: [0; 32] };
        let none = Err(Fail::field(codes::NOT_FOUND, 1));
        // Nothing waits.
        let mut o = Overlay::new(&s);
        assert_eq!(as_account(&mut o, S, t, |s, c| policy_cancel(s, c, &cancel(CANCEL_WEAKENING))), none);
        // A WEAKENING waits: kind 2 finds nothing, kind 1 deletes it.
        let weaker = policy(&[ADDR, W2, W3], 1, true);
        as_account(&mut s, S, t, |s, c| policy_set(s, c, &weaker)).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(as_account(&mut o, S, t, |s, c| policy_cancel(s, c, &cancel(CANCEL_RECOVERY))), none);
        as_account(&mut o, S, t, |s, c| policy_cancel(s, c, &cancel(CANCEL_WEAKENING))).unwrap();
        assert_eq!(rec(&o, &S).pending, None);
        // Once due it is the policy, not a change that waits.
        let due = t + Params::with_later_ops().policy_delay_ms;
        let mut o = Overlay::new(&s);
        assert_eq!(as_account(&mut o, S, due, |s, c| policy_cancel(s, c, &cancel(CANCEL_WEAKENING))), none);
        // An identity with no policy: nothing waits, no proposal is its.
        let mut o = Overlay::new(&s);
        assert_eq!(as_account(&mut o, P, t, |s, c| policy_cancel(s, c, &cancel(CANCEL_RECOVERY))), none);
        let other = PolicyCancel { kind: CANCEL_PROPOSAL, proposal_id: [9; 32] };
        let r = as_account(&mut o, P, t, |s, c| policy_cancel(s, c, &other));
        assert_eq!(r, Err(Fail::field(codes::NOT_FOUND, 2)));
        assert!(o.diff().is_empty());
    }

    #[test]
    fn a_proposal_cancel_writes_no_policy_record() {
        // Kind 3 leaves a due change where
        // it is; every reader sees it in force.
        let mut s = world();
        let t = BLOCK.time_ms;
        let weaker = policy(&[ADDR, W2, W3], 1, true);
        as_account(&mut s, S, t, |s, c| policy_set(s, c, &weaker)).unwrap();
        let id = [0x99; 32];
        let open = crate::typed::Proposal { account: S, status: crate::typed::Proposal::OPEN, ..Default::default() };
        typed::put(&mut s, &keys::proposal(&id), &open).unwrap();
        let counted = crate::typed::ProposalCount { open: 1 };
        typed::put(&mut s, &keys::proposal_count(&S, &[0; 32], &[0; 32]), &counted).unwrap();
        let due = t + Params::with_later_ops().policy_delay_ms;
        let before = rec(&s, &S);
        let mut o = Overlay::new(&s);
        let cancel = PolicyCancel { kind: CANCEL_PROPOSAL, proposal_id: id };
        as_account(&mut o, S, due, |s, c| policy_cancel(s, c, &cancel)).unwrap();
        assert_eq!(rec(&o, &S), before, "the record unwritten");
        assert_eq!(policy::in_force(&o, &S, due).unwrap().unwrap().seq, 1, "the due change in force");
        // Kind 1 writes it: nothing of its kind waits once it is in force,
        // and the handler fails, so a transaction keeps no write.
        let r = as_account(&mut o, S, due, |s, c| policy_cancel(s, c, &PolicyCancel { kind: 1, proposal_id: [0; 32] }));
        assert_eq!(r, Err(Fail::field(codes::NOT_FOUND, 1)));
    }

    #[test]
    fn a_recovery_start_replaces_a_waiting_recovery() {
        let mut s = world();
        let t = BLOCK.time_ms;
        let first = policy(&[W2, W3], 1, true);
        as_account(&mut s, S, t, |s, c| recovery_start(s, c, &first)).unwrap();
        let second = policy(&[ADDR, W3], 1, true);
        as_account(&mut s, S, t + 5, |s, c| recovery_start(s, c, &second)).unwrap();
        let r = rec(&s, &S).pending.unwrap();
        assert_eq!(
            (r.kind, r.policy, r.applies_at_ms),
            (PendingPolicy::RECOVERY, second, t + 5 + Params::with_later_ops().recovery_delay_ms)
        );
        // Its new members must be proven, as a POLICY_SET's.
        let stray = policy(&[ADDR, [0xee; 20]], 1, true);
        let r = as_account(&mut s, S, t, |s, c| recovery_start(s, c, &stray));
        assert_eq!(r, Err(Fail::Rule(Reject::field(codes::MEMBER_UNPROVEN, 2, 2))));
    }

    #[test]
    fn a_session_key_never_writes_a_policy() {
        let mut s = world();
        let (h, k, p) = (session_header(), session(live_grant()), Params::with_later_ops());
        let r = policy_set(&mut s, &cx(&h, &k, &p), &policy(&[ADDR], 1, false));
        assert!(matches!(r, Err(Fail::Stop(_))));
    }
}
