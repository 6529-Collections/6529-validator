//! Account policies (CHAIN-SPEC 1.9): a shared account's policy, or an
//! identity's optional one, in `AccountPolicy[account]`, and step 9's
//! check of who signs an operation the policy governs.
//!
//! This is where execution meets chain-tx's `shared::Policy`: reading a
//! class's rule, a member's index, the strengthening check and the policy
//! hash. Every handler goes through these functions, so a change in the
//! policy's shape stays here.
//!
//! - **The policy in force.** The record's `pending` change once its
//!   `appliesAtMs` has come, with `seq + 1`; else its `policy` and `seq`.
//!   A due change applies lazily: step 9 and every handler read it as the
//!   policy in force, and every write of the record first moves it to
//!   `policy` (`settled`): POLICY_SET, RECOVERY_START and POLICY_CANCEL of
//!   the account, and 1.9's unbinding rule when 5.7 unbinds a member. A
//!   merge gives p q's policy in force at its block's time (5.7). From
//!   rule version 19 a change with bit 7 of its `kind` is not due by the
//!   clock: it waits for its POLICY_DUE item (`due`).
//! - **Classes.** MONEY governs BALANCE_TRANSFER and PAYOUT_SET; POLICY
//!   governs POLICY_SET, POLICY_CANCEL and NONCE_SKIP; RECOVERY governs
//!   RECOVERY_START.
//! - **Step 9's signer check** is chain-tx's (`chain_tx::envelope::resolve`
//!   and `check_signers`), over the policy in force and the bindings this
//!   module reads (`signer::with_account`).
//! - **A record that can't be read** (chain-tx's `wallet_record`): under the
//!   strict reading a value at an account's key that isn't an account's
//!   record (a wallet's own schemaVersion 2 record among them) refuses the
//!   account's transaction at steps 8 and 9, 0x0219, free (`record_in`),
//!   0x1009 when it is longer than an account's record can be, and fails a
//!   handler that reads it, 0x1002 (`record_for_handler`).
//!   Rule versions 9 to 11 read it as they shipped (`record`).
//! - **A wallet's own rules.** From rule version 9 an address account's key
//!   holds its wallet's rules at schemaVersion 2 (`crate::wallet`), which
//!   are no account's policy. `record` reads every value as a policy, so
//!   one stops it, as ever. From rule version 11 (`Rules::fail_closed`) a
//!   transaction refuses instead: `held` tells the cases apart,
//!   `in_force_to_check` finds no policy there for a check that only
//!   refuses, and `refuse_wallet_rules` refuses the principal (0x0209).
//!   Below rule version 11 every path is as before, stops included.

use chain_state::keys;
use chain_state::records::{self, AccessError};
use chain_state::state::StateView;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SHARED_ACCOUNT_OPS;
use chain_tx::hash::{word_address, B32};
use chain_tx::rules::Rules;
use chain_tx::shared::{self, node, Policy, PolicyNode, Strengthening};

use crate::error::{ExecError, Fail};
use crate::typed::{self, AccountPolicy, AddressBinding, PendingPolicy};

pub mod due;

/// The class of an operation an account's policy governs (1.9), by its
/// type alone, as rule set L reads it. Under identity policies the class
/// also reads the body and, for a wallet leaving, the policy
/// (`Admitted::policy_class`, `envelope::self_removal_governed`).
pub fn governed_class(op_type: u16) -> Option<u8> {
    shared::class_of(op_type)
}

/// Whether a shared account signs this operation.
pub fn shared_account_signs(op_type: u16) -> bool {
    SHARED_ACCOUNT_OPS.contains(&op_type)
}

/// What an account's AccountPolicy key holds: nothing; an identity's or a
/// shared account's policy (schemaVersion 1); or, at an address account,
/// its wallet's own rules (rule version 9's wallet rules, schemaVersion 2,
/// `crate::wallet`), which this module never decodes as a policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Held {
    Nothing,
    Policy(AccountPolicy),
    WalletRules,
}

/// Whether `account`'s AccountPolicy key holds its wallet's own rules: an
/// address account (12 zero bytes, then the address) whose value is at
/// schemaVersion 2. It reads the value's header alone, and no key but an
/// address account's.
pub fn holds_wallet_rules<V: StateView + ?Sized>(view: &V, account: &B32) -> Result<bool, ExecError> {
    if word_address(account).is_none() {
        return Ok(false);
    }
    let v = view.get(&keys::account_policy(account)).map_err(records::AccessError::State)?;
    Ok(v.is_some_and(|v| records::schema_version_of(&v) == Some(crate::wallet::SCHEMA_VERSION)))
}

/// What `account`'s AccountPolicy key holds (`Held`). Any value but a
/// wallet's own rules at an address account decodes as a policy, or stops.
pub fn held<V: StateView + ?Sized>(view: &V, account: &B32) -> Result<Held, ExecError> {
    if holds_wallet_rules(view, account)? {
        return Ok(Held::WalletRules);
    }
    let k = keys::account_policy(account);
    if !records::exists(view, &k)? {
        return Ok(Held::Nothing);
    }
    Ok(Held::Policy(typed::get::<AccountPolicy, _>(view, &k)?))
}

/// `AccountPolicy[account]`, if the account has one. Every value decodes
/// as a policy, so a wallet's own rules (schemaVersion 2) stop it, under
/// every rule version: never read as no policy, so no write replaces them.
/// From rule version 11 a transaction refuses before it gets here
/// (`refuse_wallet_rules`, `handlers::policy`'s `record_to_write`).
pub fn record<V: StateView + ?Sized>(view: &V, account: &B32) -> Result<Option<AccountPolicy>, ExecError> {
    let k = keys::account_policy(account);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<AccountPolicy, _>(view, &k)?))
}

/// What the strict reading (chain-tx's `wallet_record`) makes of the value
/// at an account's AccountPolicy key: `None` for an identity's or a shared
/// account's record (schemaVersion 1, its fields fitting, `seq` below
/// 2^64 - 1, which no change can follow); 0x1009 naming header field 14
/// for one longer than `work::POLICY_VALUE_MAX_BYTES`, checked first, as
/// step 9's bound counts the record at its most; 0x0219 for any other
/// value, a wallet's own schemaVersion 2 record among them.
pub fn refusal(bytes: &[u8]) -> Option<Reject> {
    if bytes.len() as u64 > chain_tx::work::POLICY_VALUE_MAX_BYTES {
        return Some(chain_tx::wallet_record::oversized());
    }
    let fits = records::decode_value(keys::family::ACCOUNT_POLICY, bytes)
        .ok()
        .and_then(|f| <AccountPolicy as typed::Record>::from_fields(&f))
        .is_some_and(|r| r.seq < u64::MAX);
    (!fits).then(chain_tx::wallet_record::unreadable)
}

/// `record` as steps 8 and 9 read it under `rules`: from the strict reading
/// (`Rules::wallet_record_strict`) a value that can't be the account's
/// record refuses the transaction, free (`refusal`); otherwise as
/// `record`, whose failures stop the block, as they do under rule versions
/// 9 to 11. A state that can't give the value stops it under either.
pub fn record_in<V: StateView + ?Sized>(view: &V, rules: &Rules, account: &B32) -> Result<Option<AccountPolicy>, Fail> {
    record_strict(view, rules.wallet_record_strict, account)
}

/// `record_in` with the strict reading given as `strict`.
pub(crate) fn record_strict<V: StateView + ?Sized>(
    view: &V,
    strict: bool,
    account: &B32,
) -> Result<Option<AccountPolicy>, Fail> {
    if strict {
        if let Some(bytes) = view.get(&keys::account_policy(account)).map_err(AccessError::State)? {
            if let Some(r) = refusal(&bytes) {
                return Err(Fail::Rule(r));
            }
        }
    }
    Ok(record(view, account)?)
}

/// `record_in` as a handler reads it: a value that can't be the account's
/// record fails the operation with 0x1002, no field, charged, as a record
/// the operation needs and can't find.
pub fn record_for_handler<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    account: &B32,
) -> Result<Option<AccountPolicy>, Fail> {
    record_in(view, rules, account).map_err(|f| for_handler(f, 0))
}

/// `in_force` as a handler reads it under `rules`: from the strict reading
/// a value that can't be the account's record fails the operation with
/// 0x1002 naming body field `field`, 0 for none (`record_for_handler`);
/// otherwise as `in_force`. An absent record is no failure: `None`, as
/// `in_force` gives it.
pub fn in_force_for_handler<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    account: &B32,
    now_ms: u64,
    field: u32,
) -> Result<Option<InForce>, Fail> {
    in_force_strict(view, rules.wallet_record_strict, account, now_ms).map_err(|f| for_handler(f, field))
}

/// A strict refusal as a handler's failure: 0x1002 naming body field
/// `field`, 0 for none.
fn for_handler(f: Fail, field: u32) -> Fail {
    match f {
        Fail::Rule(_) => Fail::field(codes::NOT_FOUND, field),
        stop => stop,
    }
}

/// From rule version 11 (`fail_closed`), a transaction whose principal's
/// AccountPolicy key holds a wallet's own rules is refused, 0x0209 naming
/// header field 2, as step 9 refuses a principal with no record; below it,
/// nothing here, and the reader that follows stops as before. Reads
/// nothing for a principal id.
pub fn refuse_wallet_rules<V: StateView + ?Sized>(view: &V, fail_closed: bool, p: &B32) -> Result<(), Fail> {
    if fail_closed && holds_wallet_rules(view, p)? {
        return Err(Fail::Rule(chain_tx::codes::Reject::header(chain_tx::codes::PRINCIPAL_INACTIVE, 2)));
    }
    Ok(())
}

/// Whether rule version 11's checks for a wallet's own rules at an
/// account's key run (`refuse_wallet_rules`, and each caller's
/// `holds_wallet_rules` check): from `Rules::fail_closed`, and not under
/// the strict reading (chain-tx's `wallet_record`), whose own readers
/// refuse such a value first, 0x0219, 0x1009 or 0x1002.
pub fn fail_closed_only(rules: &Rules) -> bool {
    rules.fail_closed() && !rules.wallet_record_strict
}

/// The policy in force and its number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InForce {
    pub policy: Policy,
    pub seq: u64,
}

/// The record with a change due at `now_ms` moved into force: what a write
/// of the record starts from, and whose `policy` and `seq` are the policy
/// in force. A change with bit 7 (rule version 19) is never due here,
/// whatever the time: it waits for its POLICY_DUE item
/// (`PendingPolicy::waits_at`).
pub fn settled(rec: AccountPolicy, now_ms: u64) -> Result<AccountPolicy, ExecError> {
    match rec.pending {
        Some(p) if !p.waits_at(now_ms) => Ok(AccountPolicy {
            policy: p.policy,
            pending: None,
            seq: rec.seq.checked_add(1).ok_or(ExecError::Invariant("a policy's seq past 2^64"))?,
        }),
        _ => Ok(rec),
    }
}

/// The policy in force for `account` at `now_ms`, if it has a policy.
pub fn in_force<V: StateView + ?Sized>(view: &V, account: &B32, now_ms: u64) -> Result<Option<InForce>, ExecError> {
    Ok(match record(view, account)? {
        None => None,
        Some(r) => {
            let r = settled(r, now_ms)?;
            Some(InForce { policy: r.policy, seq: r.seq })
        }
    })
}

/// `in_force` as steps 8 and 9 read it, with the strict reading given as
/// `strict` (`record_strict`). A record the strict reading takes has `seq`
/// below 2^64 - 1, so `settled` never stops on it.
pub(crate) fn in_force_strict<V: StateView + ?Sized>(
    view: &V,
    strict: bool,
    account: &B32,
    now_ms: u64,
) -> Result<Option<InForce>, Fail> {
    Ok(match record_strict(view, strict, account)? {
        None => None,
        Some(r) => {
            let r = settled(r, now_ms)?;
            Some(InForce { policy: r.policy, seq: r.seq })
        }
    })
}

/// The policy in force for `account` at `now_ms`, for a reader that only
/// refuses on it and writes nothing after: PROPOSAL_CREATE's check 1, and
/// APPROVE's and EXECUTE's policyHash check. From rule version 11
/// (`fail_closed`), `None` with no record and for a wallet's own rules at
/// an address account, which are no identity's or shared account's
/// policy; below it, `in_force` as before, which stops on them.
pub fn in_force_to_check<V: StateView + ?Sized>(
    view: &V,
    fail_closed: bool,
    account: &B32,
    now_ms: u64,
) -> Result<Option<InForce>, ExecError> {
    if !fail_closed {
        return in_force(view, account, now_ms);
    }
    Ok(match held(view, account)? {
        Held::Policy(rec) => {
            let rec = settled(rec, now_ms)?;
            Some(InForce { policy: rec.policy, seq: rec.seq })
        }
        Held::Nothing | Held::WalletRules => None,
    })
}

/// A class's rule: its nodes, the last the root.
pub fn rule(policy: &Policy, class: u8) -> Option<&[PolicyNode]> {
    policy.rule(class).map(|r| r.nodes)
}

/// The number of members, and of class rules.
pub fn member_count(policy: &Policy) -> usize {
    policy.members.len()
}

pub fn rule_count(policy: &Policy) -> usize {
    policy.rules().len()
}

/// The members' addresses, in member order.
pub fn members(policy: &Policy) -> Vec<[u8; 20]> {
    policy.members.iter().filter_map(|m| word_address(&m.id)).collect()
}

/// The index of the member at `address`.
pub fn member_index(policy: &Policy, address: &[u8; 20]) -> Option<usize> {
    policy.member_index(address)
}

/// The members of `new` that are not members of `old`, matched by address.
pub fn new_members(old: Option<&Policy>, new: &Policy) -> u64 {
    members(new).iter().filter(|a| old.is_none_or(|o| member_index(o, a).is_none())).count() as u64
}

/// Whether a POLICY_SET from `old` to `new` strengthens the policy, and
/// the subsets the check visits.
pub fn strengthening(old: &Policy, new: &Policy) -> Strengthening {
    shared::strengthening(old, new)
}

/// `policyHash` (1.12) of the policy in force.
pub fn hash(p: &InForce) -> Result<B32, ExecError> {
    shared::policy_hash(&p.policy, p.seq).map_err(|_| ExecError::Invariant("a stored policy past a CE maximum"))
}

/// Whether a rule is a proposal-mode rule: it holds a time or weight node.
pub fn is_proposal_rule(nodes: &[PolicyNode]) -> bool {
    nodes.iter().any(|n| node::is_proposal_only(n.op))
}

/// The index, in the policy's node list, of its first time or
/// weight node (CHAIN-SPEC 1.12's ops 5, 6 and 16-20), if any.
pub fn first_proposal_node(policy: &Policy) -> Option<usize> {
    policy.nodes.iter().position(|n| node::is_proposal_only(n.op))
}

/// The indexes of a rule's TDH nodes, in node order: `sums[j]` of a
/// proposal belongs to the j-th of them.
pub fn tdh_nodes(nodes: &[PolicyNode]) -> Vec<usize> {
    nodes.iter().enumerate().filter(|(_, n)| node::TDH.contains(&n.op)).map(|(i, _)| i).collect()
}

/// The principal a wallet is bound to, if any.
pub fn bound_to<V: StateView + ?Sized>(view: &V, a: &[u8; 20]) -> Result<Option<B32>, ExecError> {
    let k = keys::address_binding(a);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<AddressBinding, _>(view, &k)?.principal_id))
}

/// Writes the record.
pub fn put(s: &mut dyn chain_state::state::StateWrite, account: &B32, rec: &AccountPolicy) -> Result<(), ExecError> {
    typed::put(s, &keys::account_policy(account), rec)
}

/// A pending change of `kind` for `policy` from `now_ms` plus `delay_ms`.
pub fn pending(kind: u8, policy: Policy, now_ms: u64, delay_ms: u64) -> Result<PendingPolicy, ExecError> {
    let applies_at_ms = now_ms.checked_add(delay_ms).ok_or(ExecError::Invariant("a policy change past 2^64 ms"))?;
    Ok(PendingPolicy { kind, policy, applies_at_ms })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::Principal;
    use chain_state::State;
    use chain_tx::codes::{self, Reject};
    use chain_tx::hash::address_word;
    use chain_tx::ops::code;
    use chain_tx::shared::PolicyMember;

    const P: B32 = [0x71; 32];
    const S: B32 = [0x72; 32];
    const A: [u8; 20] = [0xa1; 20];
    const B: [u8; 20] = [0xa2; 20];
    const C: [u8; 20] = [0xa3; 20];
    const D: [u8; 20] = [0xa4; 20];

    fn m(i: u8) -> PolicyNode {
        PolicyNode::new(1, vec![], vec![i])
    }

    /// The vectors' identity policy over A, B and C: MONEY 2 of 3, POLICY
    /// all three.
    fn abc() -> Policy {
        let k = |k: u8| vec![m(0), m(1), m(2), PolicyNode::new(4, vec![0, 1, 2], vec![k])];
        let members = [A, B, C].iter().map(|a| PolicyMember { kind: 1, id: address_word(a) }).collect();
        Policy::from_rules(members, vec![(1, k(2)), (2, k(3))])
    }

    fn bind(s: &mut State, a: &[u8; 20], p: &B32) {
        let b = AddressBinding { principal_id: *p, via: 1, ..Default::default() };
        typed::put(s, &keys::address_binding(a), &b).unwrap();
    }

    /// Identity P with A, B and C bound, its policy `abc` when `with`;
    /// shared account S with the same policy.
    fn world(with: bool) -> State {
        let mut s = State::new();
        for a in [A, B, C] {
            bind(&mut s, &a, &P);
        }
        typed::put(&mut s, &keys::principal(&P), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        typed::put(&mut s, &keys::principal(&S), &Principal { kind: 2, status: 1, ..Principal::default() }).unwrap();
        if with {
            put(&mut s, &P, &AccountPolicy { policy: abc(), pending: None, seq: 0 }).unwrap();
        }
        put(&mut s, &S, &AccountPolicy { policy: abc(), pending: None, seq: 0 }).unwrap();
        s
    }

    /// Step 9's signer check at `now_ms`, chain-tx's `resolve` over what
    /// this module reads: 0, or the refusal.
    fn check_at(s: &State, who: &B32, op: u16, signers: &[[u8; 20]], now_ms: u64) -> Result<(), Reject> {
        let pr = typed::get::<Principal, _>(s, &keys::principal(who)).unwrap();
        let a = crate::handlers::testkit::admitted_by(who, op, &signers[0]);
        match crate::signer::with_account(s, who, &pr, now_ms, |account| {
            chain_tx::envelope::resolve(&a, &signers[1..], account)
        }) {
            Ok(_) => Ok(()),
            Err(crate::Fail::Rule(r)) => Err(r),
            Err(crate::Fail::Stop(e)) => panic!("{e}"),
        }
    }

    fn check(s: &State, who: &B32, op: u16, signers: &[[u8; 20]]) -> u16 {
        check_at(s, who, op, signers, 1_000).err().map_or(0, |r| r.code)
    }

    #[test]
    fn a_co_signed_operation_no_rule_governs_is_held_to_money() {
        // draft A: co-signers may stand behind any wallet's operation; with
        // a policy in force they meet MONEY by a minimal set, every one a
        // member bound to p. One wallet alone still needs only its binding,
        // and with no policy co-signers are 0x010F.
        let s = world(true);
        assert_eq!(check(&s, &P, code::PROFILE_REPLACE, &[A]), 0, "one wallet");
        assert_eq!(check(&s, &P, code::PROFILE_REPLACE, &[A, B]), 0, "MONEY 2 of 3");
        assert_eq!(check(&s, &P, code::PENDING_CLAIM, &[A, B]), 0);
        assert_eq!(check(&s, &P, code::CAPABILITY_REVOKE, &[A, B, C]), codes::SIGNER_THRESHOLD, "not minimal");
        assert_eq!(check(&s, &P, code::PROFILE_REPLACE, &[A, D]), codes::KEY_NOT_BOUND, "D is no member");
        let s = world(false);
        assert_eq!(check(&s, &P, code::PROFILE_REPLACE, &[A, B]), codes::SIGNATURE_LIST);
        assert_eq!(check(&s, &P, code::PROFILE_REPLACE, &[A]), 0);
    }

    #[test]
    fn the_vectors_identity_policy_cases() {
        // CHAIN-SPEC 1.9's `identityPolicy` cases (vectors).
        let s = world(true);
        assert_eq!(check(&s, &P, code::BALANCE_TRANSFER, &[A]), codes::SIGNER_THRESHOLD);
        assert_eq!(check(&s, &P, code::BALANCE_TRANSFER, &[A, B]), 0);
        assert_eq!(check(&s, &P, code::PAYOUT_SET, &[A, B]), 0);
        assert_eq!(check(&s, &P, code::BALANCE_TRANSFER, &[A, D]), codes::KEY_NOT_BOUND);
        assert_eq!(check(&s, &P, code::PROFILE_REPLACE, &[A]), 0, "no policy class: one wallet");
        assert_eq!(check(&s, &P, code::POLICY_SET, &[A, B]), codes::SIGNER_THRESHOLD);
        let s = world(false);
        assert_eq!(check(&s, &P, code::BALANCE_TRANSFER, &[A]), 0);
        assert_eq!(check(&s, &P, code::BALANCE_TRANSFER, &[A, B]), codes::SIGNATURE_LIST);
    }

    #[test]
    fn a_member_whose_binding_went_signs_no_more() {
        let mut s = world(true);
        bind(&mut s, &B, &[0x99; 32]);
        assert_eq!(check(&s, &P, code::BALANCE_TRANSFER, &[A, B]), codes::KEY_NOT_BOUND);
        assert_eq!(check(&s, &P, code::BALANCE_TRANSFER, &[A, C]), 0);
    }

    #[test]
    fn no_policy_no_recovery_and_one_bound_wallet() {
        // An identity with no policy has no
        // RECOVERY rule.
        let s = world(false);
        assert_eq!(check(&s, &P, code::RECOVERY_START, &[A]), codes::SIGNER_THRESHOLD);
        // The one-wallet rule and the binding come first (the reference's
        // order, and chain-tx's).
        assert_eq!(check(&s, &P, code::RECOVERY_START, &[A, B]), codes::SIGNATURE_LIST);
        assert_eq!(check(&s, &P, code::RECOVERY_START, &[D]), codes::KEY_NOT_BOUND);
        assert_eq!(check(&s, &P, code::POLICY_SET, &[A]), 0, "its first policy, by one wallet");
        assert_eq!(check(&s, &P, code::BALANCE_TRANSFER, &[D]), codes::KEY_NOT_BOUND);
        // With a policy and no RECOVERY rule: 0x0212 too.
        let s = world(true);
        assert_eq!(check(&s, &P, code::RECOVERY_START, &[A, B, C]), codes::SIGNER_THRESHOLD);
    }

    #[test]
    fn a_shared_account_signs_its_operations_by_its_members() {
        let s = world(true);
        // Members sign without a binding.
        assert_eq!(check(&s, &S, code::BALANCE_TRANSFER, &[A, B]), 0);
        assert_eq!(check(&s, &S, code::NONCE_SKIP, &[A, B, C]), 0);
        assert_eq!(check(&s, &S, code::BALANCE_TRANSFER, &[A, D]), codes::KEY_NOT_BOUND);
        // Every other operation is refused, naming the principal: PAYOUT_SET
        // and PROPOSAL_CREATE included.
        for op in [code::PAYOUT_SET, code::PROPOSAL_CREATE, code::PROFILE_REPLACE, code::RATING_SET] {
            let r = check_at(&s, &S, op, &[A, B], 1_000);
            assert_eq!(r, Err(Reject::header(codes::KEY_NOT_BOUND, 2)), "0x{op:04X}");
        }
    }

    /// abc with MONEY 1 of 3.
    fn weaker_again() -> Policy {
        let mut weaker = abc();
        weaker.nodes[3].arg = vec![1];
        weaker
    }

    #[test]
    fn a_change_that_waits_is_in_force_from_its_time() {
        let mut s = world(true);
        let weaker = weaker_again();
        let waiting = PendingPolicy { kind: PendingPolicy::WEAKENING, policy: weaker.clone(), applies_at_ms: 500 };
        put(&mut s, &P, &AccountPolicy { policy: abc(), pending: Some(waiting), seq: 4 }).unwrap();
        assert_eq!(in_force(&s, &P, 499).unwrap().unwrap(), InForce { policy: abc(), seq: 4 });
        assert_eq!(in_force(&s, &P, 500).unwrap().unwrap(), InForce { policy: weaker, seq: 5 });
        // Step 9 reads it: A alone meets MONEY 1 of 3 from then.
        assert!(check_at(&s, &P, code::BALANCE_TRANSFER, &[A], 499).is_err());
        assert!(check_at(&s, &P, code::BALANCE_TRANSFER, &[A], 500).is_ok());
        // Reading writes nothing; a write starts from the settled record.
        let rec = record(&s, &P).unwrap().unwrap();
        assert!(rec.pending.is_some());
        assert_eq!(settled(rec.clone(), 499).unwrap(), rec);
        let now = settled(rec, 500).unwrap();
        assert_eq!((now.seq, now.pending, now.policy), (5, None, weaker_again()));
    }

    /// An address account's key holding its wallet's own rules (schemaVersion
    /// 2) is `Held::WalletRules`: `record` stops on it, so no writer reads it
    /// as no policy, and a reader that only refuses reads no policy in force.
    /// A policy at an address account (a shared account's id that reads as
    /// one) and at a principal id decodes as ever; a version-2 value
    /// anywhere else is no wallet's and stops.
    #[test]
    fn a_wallets_own_rules_are_no_accounts_policy() {
        use crate::wallet::{self, WalletRecord};
        use chain_tx::wallet_rules::WalletPolicy;
        let one = || vec![PolicyNode::new(1, vec![], vec![0])];
        let wp = WalletPolicy::from_rules(
            vec![PolicyMember { kind: 1, id: address_word(&A) }],
            vec![(1, one()), (2, one())],
            0,
            7,
        );
        let mut s = world(true);
        wallet::put(&mut s, &D, &WalletRecord::first(wp), false).unwrap();
        let w = address_word(&D);
        assert!(holds_wallet_rules(&s, &w).unwrap());
        assert_eq!(held(&s, &w).unwrap(), Held::WalletRules);
        // under every rule version the record reader stops on it, as ever
        assert!(record(&s, &w).is_err() && in_force(&s, &w, 0).is_err());
        // below rule version 11, the checks that refuse stop as before; from
        // it, they find no policy and the principal is refused 0x0209
        assert!(in_force_to_check(&s, false, &w, 0).is_err());
        assert_eq!(in_force_to_check(&s, true, &w, 0).unwrap(), None);
        assert_eq!(refuse_wallet_rules(&s, false, &w), Ok(()));
        let refused = Err(Fail::Rule(chain_tx::codes::Reject::header(chain_tx::codes::PRINCIPAL_INACTIVE, 2)));
        assert_eq!(refuse_wallet_rules(&s, true, &w), refused);
        // nothing, and a policy at a principal id: as before, either way
        let none = address_word(&[0x9e; 20]);
        assert!(!holds_wallet_rules(&s, &none).unwrap());
        assert_eq!((held(&s, &none).unwrap(), record(&s, &none).unwrap()), (Held::Nothing, None));
        for on in [false, true] {
            assert_eq!(in_force_to_check(&s, on, &none, 0).unwrap(), None);
            assert_eq!(in_force_to_check(&s, on, &P, 0).unwrap(), in_force(&s, &P, 0).unwrap());
            assert_eq!(refuse_wallet_rules(&s, on, &P), Ok(()));
        }
        assert!(!holds_wallet_rules(&s, &P).unwrap());
        assert_eq!(held(&s, &P).unwrap(), Held::Policy(record(&s, &P).unwrap().unwrap()));
        assert!(in_force(&s, &P, 0).unwrap().is_some());
        // a policy at an address account decodes as one
        let shared_word = address_word(&[0x5c; 20]);
        put(&mut s, &shared_word, &AccountPolicy { policy: abc(), pending: None, seq: 2 }).unwrap();
        assert!(!holds_wallet_rules(&s, &shared_word).unwrap());
        let found = Some(InForce { policy: abc(), seq: 2 });
        assert_eq!(in_force_to_check(&s, true, &shared_word, 0).unwrap(), found);
        // a version-2 value at a principal id is no wallet's: it stops
        let bytes = chain_state::state::StateView::get(&s, &keys::account_policy(&w)).unwrap().unwrap();
        chain_state::state::StateWrite::set(&mut s, &keys::account_policy(&P), bytes).unwrap();
        assert!(!holds_wallet_rules(&s, &P).unwrap());
        assert!(held(&s, &P).is_err() && record(&s, &P).is_err() && in_force_to_check(&s, true, &P, 0).is_err());
    }

    #[test]
    fn the_first_time_or_weight_node_by_its_place_in_the_list() {
        let mut p = abc();
        assert_eq!(first_proposal_node(&p), None);
        p.nodes[5] = PolicyNode { class: 2, op: 6, inputs: vec![], arg: vec![0; 4] };
        assert_eq!(first_proposal_node(&p), Some(5), "MONEY's four nodes, then POLICY's second");
        assert_eq!(new_members(None, &p), 3);
        let mut q = abc();
        q.members[2].id = address_word(&D);
        assert_eq!(new_members(Some(&p), &q), 1);
    }
    /// The strict reading of an account's record (chain-tx's
    /// `wallet_record`): a record `put` wrote reads as before; a wallet's
    /// schemaVersion 2 record at p's key refuses at steps 8 and 9 (0x0219)
    /// and fails a handler (0x1002), where the old read stops the block; so
    /// does a record whose seq no change can follow.
    #[test]
    fn the_strict_reading_of_an_accounts_record() {
        use chain_state::state::StateWrite;
        let plain = chain_tx::rules::Rules::row9_preview([7; 32]);
        let strict = chain_tx::wallet_record::opened(plain.clone());
        let unreadable = Fail::Rule(chain_tx::wallet_record::unreadable());
        let mut s = State::new();
        put(&mut s, &P, &AccountPolicy { policy: abc(), pending: None, seq: 0 }).unwrap();
        for r in [&strict, &plain] {
            assert_eq!(record_in(&s, r, &P).unwrap(), record(&s, &P).unwrap());
            assert_eq!(in_force_strict(&s, r.wallet_record_strict, &P, 5).unwrap(), in_force(&s, &P, 5).unwrap());
            assert_eq!(record_in(&State::new(), r, &P).unwrap(), None);
        }
        let mut w = State::new();
        let own = chain_tx::wallet_rules::WalletPolicy::from_rules(abc().members, vec![], 0, 7);
        crate::wallet::put(&mut w, &A, &crate::wallet::WalletRecord::first(own), false).unwrap();
        let v2 = w.get(&crate::wallet::key(&A)).unwrap().unwrap();
        assert_eq!(refusal(&v2), Some(chain_tx::wallet_record::unreadable()));
        let mut bad = State::new();
        bad.set(&keys::account_policy(&P), v2).unwrap();
        assert_eq!(record_in(&bad, &strict, &P), Err(unreadable.clone()));
        assert_eq!(in_force_strict(&bad, true, &P, 5), Err(unreadable.clone()));
        assert_eq!(record_for_handler(&bad, &strict, &P), Err(Fail::field(codes::NOT_FOUND, 0)));
        // A handler names the field its record comes from (PROPOSAL_CREATE's
        // account, field 1); an absent record is no failure.
        assert_eq!(in_force_for_handler(&bad, &strict, &P, 5, 1), Err(Fail::field(codes::NOT_FOUND, 1)));
        assert_eq!(in_force_for_handler(&State::new(), &strict, &P, 5, 1), Ok(None));
        assert_eq!(in_force_for_handler(&s, &strict, &P, 5, 1).unwrap(), in_force(&s, &P, 5).unwrap());
        assert!(matches!(record(&bad, &P), Err(ExecError::State(AccessError::Record(_)))));
        assert_eq!(record_in(&bad, &plain, &P), Err(Fail::Stop(record(&bad, &P).unwrap_err())));
        let mut last = State::new();
        put(&mut last, &P, &AccountPolicy { policy: abc(), pending: None, seq: u64::MAX }).unwrap();
        assert_eq!(record_in(&last, &strict, &P), Err(unreadable));
        assert_eq!(record_in(&last, &plain, &P).unwrap().map(|r| r.seq), Some(u64::MAX));
    }
}
