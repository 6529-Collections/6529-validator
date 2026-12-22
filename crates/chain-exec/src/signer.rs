//! Who signs (CHAIN-SPEC §1.3-§1.5, P40 §2.4, P31 §2.5): the session key
//! step 8 verifies against, and step 9's signer resolution.
//!
//! - **Principal zero**: a wallet before its identity exists. Steps 1-7
//!   have refused it for every operation but IDENTITY_CREATE and
//!   PENDING_CLAIM; nothing here reads state for it.
//! - **First, 5.7's checks** (`bindings::held::gate`): a MERGED principal
//!   fails 0x210C, a MERGING one 0x020A, one the binding pass under way
//!   has marked 0x020A, and a HELD one 0x2109 for any operation but
//!   IDENTITY_KEEP and IDENTITY_LEAVE. A HELD principal then counts as
//!   ACTIVE.
//! - **A wallet** (keyType 1, no authRef): the principal must be ACTIVE
//!   (0x0209) and `AddressBinding[address]` must name it (0x0205); then
//!   KEEP's and LEAVE's own checks (`bindings::held::keep_leave`).
//! - **A session key** (keyType 1 or 2, authRef its grant): the principal
//!   must be ACTIVE (0x0209); `SessionKey[p, keyId]` ACTIVE, of the
//!   header's key type and under the grant authRef names (0x0206); that
//!   grant live, the principal's, and a KEY grant to this key (0x0207); and
//!   the operation one the grant lists (0x0208), in 1.4's order
//!   (`chain_tx::envelope::check_session_key`). A NONCE_SKIP needs no
//!   listing, since step 6 holds a key to its own namespaces (0x020E), and
//!   nor does CAPABILITY_REVOKE of the key's own grant, nor (messaging
//!   devices, rule version 18, proposed) MLS_DEVICE_REMOVE of the key's own
//!   device record, which step 6 holds it to as well.
//!
//! - **A wallet's signers** (CHAIN-SPEC 1.9) are chain-tx's to check
//!   (`chain_tx::envelope::resolve`, `check_signers`), over what step 8
//!   recovered and what state says of the account (`with_account`): for
//!   a governed operation of an account with a policy in force, every
//!   signer a member, bound to the identity for an identity, and the
//!   class's rule met by the minimal-set rule; with no policy, one wallet
//!   bound to the identity.
//! - **A shared account** signs only its operations, through its members:
//!   the signer is `Member`, role 0's wallet. From rule version 10
//!   (`shared_by_wallets`) a member that holds a wallet policy counts by its
//!   own rule over the keys that signed (`check_shared`), its record read
//!   at step 9 and priced (`member_wallets_read`).
//! - **IDENTITY_MERGE** (P61, rule version 10) is signed by two identities'
//!   wallets in one list (`merge_signers`): entry 0 and the role-2 entries
//!   bound to p, the role-5 entries bound to the body's `from`, each side's
//!   wallets all signing when it holds no identity policy (the F2/F3 lead's
//!   ruling, 0x2115), its POLICY rule when it holds one in a rule version
//!   with identity policies (`merge_policy_side`).
//! - **A group's epoch key** (key type 4, P61 "Private groups") signs
//!   KEY_EPOCH_COMMIT and KEY_EPOCH_PROPOSAL of its group alone, its
//!   principal the group handle: `EpochKey`. Step 8 has checked it against
//!   the group's `commitKey` (`private_groups::epoch_key`); it has no
//!   signer resolution, no Principal, no policy and no grant.

use std::cell::RefCell;

use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{Account, Admitted, Signers};
use chain_tx::hash::{word_address, B32, ZERO32};
use chain_tx::header::{TxHeader, ROLE_MERGE_SOURCE};
use chain_tx::ops::{Op, GRANTEE_KEY};
use chain_tx::rules::Rules;
use chain_tx::shared::Policy;

use crate::error::{ExecError, Fail};
use crate::policy;
use crate::typed::{self, Capability, Principal, SessionKey};

/// The signer step 9 resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signer {
    /// A wallet before its identity exists: principal zero.
    PreIdentity { address: [u8; 20] },
    /// A wallet bound to the principal: role 0, and with the identity's
    /// policy (1.9) its co-signers too.
    Wallet { address: [u8; 20] },
    /// A member of a shared account signing role 0, its co-signers members
    /// too, who together meet the account's policy (1.9).
    Member { address: [u8; 20] },
    /// A session key, with the grant it signs under.
    SessionKey { key_id: B32, grant_id: B32, grant: Box<Capability> },
    /// A private group's epoch key (key type 4, P61 "Private groups"): the
    /// group handle its header names.
    EpochKey { group: B32 },
}

/// The address a keyType-1 keyId names. Header rule 4 has checked it.
fn address(h: &TxHeader) -> Result<[u8; 20], Fail> {
    word_address(&h.key_id).filter(|_| h.key_id != ZERO32).ok_or(Fail::Rule(Reject::header(codes::HEADER_RULE, 4)))
}

/// Step 8's public key for a keyType-2 signer: `SessionKey[p, keyId]`
/// ACTIVE, of key type 2 and under the header's authRef. `None` means no
/// such key, which chain-tx's `verify_signature` refuses with 0x0206. A
/// key-type-4 signer's key is its group's (`private_groups::epoch_key`),
/// which tells an absent group (0x2510) from a wrong key (0x0206).
pub fn signing_key<V: StateView + ?Sized>(view: &V, h: &TxHeader) -> Result<Option<[u8; 32]>, ExecError> {
    if h.key_type != 2 || h.principal == ZERO32 {
        return Ok(None);
    }
    let k = typed::get::<SessionKey, _>(view, &keys::session_key(&h.principal, &h.key_id))?;
    if k.status != SessionKey::ACTIVE || k.key_type != 2 || k.grant_id != h.auth_ref {
        return Ok(None);
    }
    Ok(k.public_key.as_slice().try_into().ok())
}

/// What step 9 reads of principal `p` for chain-tx's signer checks, handed
/// to `check` as an `Account`: the policy in force, and for an identity
/// whether an address is bound to it now. A read that cannot be answered
/// stops the block, once the check has returned. Rule set L's reading,
/// with no identity policies, for tests and tools only (`test-clock`):
/// step 9 takes the rule set in force (`with_account_in`).
#[cfg(any(test, feature = "test-clock"))]
pub fn with_account<V: StateView + ?Sized, T>(
    view: &V,
    p: &B32,
    pr: &Principal,
    time_ms: u64,
    check: impl FnOnce(Account<'_>) -> Result<T, Reject>,
) -> Result<T, Fail> {
    account_with(view, Gates::default(), p, pr, time_ms, |account, _| check(account))
}

/// The rule-set gates `account_with` reads: identity policies
/// (`Rules::identity_policies`), the identity control rule
/// (`Rules::control_rule`), failing closed (`Rules::fail_closed`) and the
/// strict reading of an account's record (`Rules::wallet_record_strict`).
#[derive(Clone, Copy, Debug, Default)]
struct Gates {
    identity_policies: bool,
    control: bool,
    fail_closed: bool,
    strict: bool,
}

impl Gates {
    fn of(rules: &Rules) -> Gates {
        Gates {
            identity_policies: rules.identity_policies(),
            control: rules.control_rule(),
            fail_closed: rules.fail_closed(),
            strict: rules.wallet_record_strict,
        }
    }
}

/// `with_account` under the rule set `rules`: under identity policies
/// (`Rules::identity_policies`, P61 1.9 under native membership) an
/// identity with no policy in force is `Account::NoPolicy`, with its
/// `Principal.wallets`, so its first POLICY_SET needs every bound wallet;
/// under the identity control rule (`Rules::control_rule`) its control
/// changes take bound co-signers instead. Under any other rule set,
/// `with_account`'s. `check` also gets the pending change's policy, if one
/// waits, for an IDENTITY_REMOVE of its own signer (chain-tx's
/// `self_removal_governed`). Under the strict reading (chain-tx's
/// `wallet_record`) an AccountPolicy that can't be p's refuses the
/// transaction, 0x0219, free (`policy::record_in`).
pub fn with_account_in<V: StateView + ?Sized, T>(
    view: &V,
    rules: &Rules,
    p: &B32,
    pr: &Principal,
    time_ms: u64,
    check: impl FnOnce(Account<'_>, Option<&Policy>) -> Result<T, Reject>,
) -> Result<T, Fail> {
    account_with(view, Gates::of(rules), p, pr, time_ms, check)
}

fn account_with<V: StateView + ?Sized, T>(
    view: &V,
    gates: Gates,
    p: &B32,
    pr: &Principal,
    time_ms: u64,
    check: impl FnOnce(Account<'_>, Option<&Policy>) -> Result<T, Reject>,
) -> Result<T, Fail> {
    // From rule version 11 (`fail_closed`), an address account's key that
    // holds its wallet's own rules, no account's policy, refuses the
    // principal (0x0209), as `identity_checks` refuses one with no record;
    // below it the read below stops, as before. No Principal sits at an
    // address word, so neither is reached. Under the strict reading
    // (chain-tx's `wallet_record`) its own reader alone refuses such a
    // value, 0x0219 or 0x1009 (`policy::in_force_strict`).
    policy::refuse_wallet_rules(view, gates.fail_closed && !gates.strict, p)?;
    let in_force = policy::in_force_strict(view, gates.strict, p, time_ms)?;
    if pr.kind == Principal::SHARED {
        let pol = in_force.ok_or(ExecError::Invariant("a shared account with no policy"))?;
        return check(Account::Shared(&pol.policy), None).map_err(Fail::Rule);
    }
    let stop = RefCell::new(None);
    let bound = |x: &[u8; 20]| match policy::bound_to(view, x) {
        Ok(b) => b == Some(*p),
        Err(e) => {
            stop.borrow_mut().get_or_insert(e);
            false
        }
    };
    let account = match &in_force {
        None if gates.identity_policies => {
            Account::NoPolicy { bound: &bound, wallets: pr.wallets, control: gates.control }
        }
        _ => Account::Identity { policy: in_force.as_ref().map(|f| &f.policy), bound: &bound },
    };
    // The change waiting on the policy, if any: under identity policies a
    // wallet it names removes itself only under the POLICY rule.
    let record = if gates.identity_policies && in_force.is_some() {
        policy::record_strict(view, gates.strict, p)?
    } else {
        None
    };
    let waiting = match record {
        Some(r) => policy::settled(r, time_ms)?.pending.map(|q| q.policy),
        None => None,
    };
    let checked = check(account, waiting.as_ref());
    if let Some(e) = stop.into_inner() {
        return Err(Fail::Stop(e));
    }
    checked.map_err(Fail::Rule)
}

/// Whether rule version 10's shared-account signer check applies to
/// principal `pr`: a shared account under a definition that has it
/// (`Rules::shared_signers_by_wallet_rules`), whose members that hold a
/// wallet policy count by their own rule (chain-tx's
/// `check_shared_signers`). From rule version 17 the section's check
/// replaces it, its member search and its read of every member's record
/// (`Rules::wallet_cosign_open`, `crate::cosign`).
pub fn shared_by_wallets(rules: &Rules, pr: &Principal) -> bool {
    shared_by_wallet_rules(rules) && pr.kind == Principal::SHARED
}

/// Rule version 10's shared-account check, where rule version 17's has not
/// replaced it.
fn shared_by_wallet_rules(rules: &Rules) -> bool {
    rules.shared_signers_by_wallet_rules() && !rules.wallet_cosign_open()
}

/// `shared_by_wallets` for principal `p` as state holds it: false for
/// principal zero and before the switch.
pub fn shared_by_wallets_at<V: StateView + ?Sized>(view: &V, rules: &Rules, p: &B32) -> Result<bool, ExecError> {
    if *p == ZERO32 || !shared_by_wallet_rules(rules) {
        return Ok(false);
    }
    Ok(shared_by_wallets(rules, &typed::get::<Principal, _>(view, &keys::principal(p))?))
}

/// Each member of a shared account's `policy`, in its order, with its
/// wallet's record in force at `time_ms` (`AccountPolicy[ADDRESS W]`, the
/// wallet rules'), `None` for a wallet with none.
///
/// Under the strict reading (chain-tx's `wallet_record`) a member's record
/// that can't be a wallet's refuses the account's transaction, free: 0x1009
/// past its most, 0x0219 otherwise (`wallet::in_force_in`); without it the
/// read stops, as shipped.
pub fn member_wallets<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    policy: &Policy,
    time_ms: u64,
) -> Result<Vec<Option<crate::wallet::WalletRecord>>, Fail> {
    policy
        .members
        .iter()
        .map(|m| match word_address(&m.id) {
            Some(w) => crate::wallet::in_force_in(view, rules, &w, time_ms),
            None => Ok(None),
        })
        .collect()
}

/// The work of step 9's reads of a shared account's members' wallet
/// records when `shared_by_wallets` applies (5.4): 12 RU a byte of each
/// record present (`work::policy_read`), the rule set's absent-read price
/// for each member with none, over the members of the policy in force at
/// `time_ms`; 0 otherwise. Step 9's bound and the meter both count it.
pub fn member_wallets_read<V: StateView + ?Sized>(view: &V, rules: &Rules, p: &B32, time_ms: u64) -> Result<u64, Fail> {
    if !shared_by_wallets_at(view, rules, p)? {
        return Ok(0);
    }
    // From rule version 11, a shared account whose key holds a wallet's own
    // rules reads no member here: its signer check refuses it (0x0209,
    // `check_shared`). Below it the read stops, as before.
    if policy::fail_closed_only(rules) && policy::holds_wallet_rules(view, p)? {
        return Ok(0);
    }
    // Under the strict reading (chain-tx's `wallet_record`) the account's
    // record and each member's are read as step 9 reads them, before any of
    // it is metered: one that can't be read refuses the transaction, free,
    // 0x1009 past its most, 0x0219 otherwise.
    let strict = rules.wallet_record_strict;
    let Some(pol) = policy::in_force_strict(view, strict, p, time_ms)? else { return Ok(0) };
    let mut work = 0u64;
    for m in &pol.policy.members {
        if let (true, Some(w)) = (strict, word_address(&m.id)) {
            crate::wallet::record_in(view, rules, &w)?;
        }
        let read = match word_address(&m.id) {
            Some(w) => match crate::wallet::record_bytes(view, &w)? {
                Some(bytes) => chain_tx::work::policy_read(bytes),
                None => rules.prices().absent(),
            },
            None => 0,
        };
        work = work.saturating_add(read);
    }
    Ok(work)
}

/// A shared account's policy in force at `time_ms` and its members' wallet
/// records (`member_wallets`).
///
/// Each is read as step 9 reads it under `rules`: under the strict reading
/// one that can't be read refuses the transaction, free (0x0219, 0x1009).
fn shared_state<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    p: &B32,
    time_ms: u64,
) -> Result<(Policy, Vec<Option<crate::wallet::WalletRecord>>), Fail> {
    let rec = shared_record(view, rules, p, time_ms)?;
    Ok((rec.policy, rec.members))
}

/// What step 9 reads of a shared account at `time_ms`: its policy in force;
/// the kind of the change waiting, not yet due, in its record (1 a
/// weakening, 2 a recovery, `None` with nothing waiting); and each member's
/// wallet record, in the policy's order.
struct SharedRecord {
    policy: Policy,
    waiting: Option<u8>,
    members: Vec<Option<crate::wallet::WalletRecord>>,
}

/// `shared_state` with the kind of the change waiting: the record
/// `policy::in_force_strict` reads under `rules`, settled as it settles it,
/// so the same reads.
fn shared_record<V: StateView + ?Sized>(view: &V, rules: &Rules, p: &B32, time_ms: u64) -> Result<SharedRecord, Fail> {
    let rec = policy::record_strict(view, rules.wallet_record_strict, p)?
        .ok_or(ExecError::Invariant("a shared account with no policy"))?;
    let rec = policy::settled(rec, time_ms)?;
    let waiting = rec.pending.as_ref().map(|c| typed::PendingPolicy::base(c.kind));
    let members = member_wallets(view, rules, &rec.policy, time_ms)?;
    Ok(SharedRecord { policy: rec.policy, waiting, members })
}

/// chain-tx's view of the members' records.
fn as_members(recs: &[Option<crate::wallet::WalletRecord>], time_ms: u64) -> Vec<chain_tx::envelope::MemberWallet<'_>> {
    use chain_tx::envelope::MemberWallet;
    recs.iter()
        .map(|r| match r {
            None => MemberWallet::Plain,
            Some(rec) => MemberWallet::Ruled { policy: &rec.policy, locked: rec.locked(time_ms) },
        })
        .collect()
}

/// Rule version 10's step 9 signer check for a shared account
/// (`shared_by_wallets`), every transaction of it, a wallet with a policy
/// named by `keyId` included: the policy in force, each member's wallet
/// record, and chain-tx's `check_shared_signers` over the key addresses
/// step 8 proved, entry 0's (`role0`: `Recovered::signer`, or
/// `wallet_rules::derived_signers` in execution) and the co-signers'. From
/// rule version 13 a cancel the keys so admit then takes the account's
/// cancel rule (chain-tx's `shared_cancel_waits`), over the kind of the
/// change waiting in the record just read.
pub fn check_shared<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    role0: Option<[u8; 20]>,
    time_ms: u64,
    cosigners: &[[u8; 20]],
) -> Result<(chain_tx::envelope::Signers, [u8; 20]), Fail> {
    // From rule version 11, a shared account whose key holds a wallet's
    // own rules is refused (0x0209); below it `shared_record` stops, as
    // before. Neither is reached: no Principal sits at an address word.
    policy::refuse_wallet_rules(view, policy::fail_closed_only(rules), &a.tx.header.principal)?;
    let rec = shared_record(view, rules, &a.tx.header.principal, time_ms)?;
    let members = as_members(&rec.members, time_ms);
    let found = chain_tx::envelope::check_shared_signers(a, role0, cosigners, &rec.policy, &members, time_ms, rules)
        .map_err(Fail::Rule)?;
    let keys: Vec<[u8; 20]> = role0.into_iter().chain(cosigners.iter().copied()).collect();
    chain_tx::envelope::shared_cancel_waits(a, &keys, &rec.policy, &members, rec.waiting, rules).map_err(Fail::Rule)?;
    Ok(found)
}

/// From rule version 10, the member wallet a shared account's fee falls
/// back to (`fees::wallet_payer`): the member entry 0's key, as step 8
/// proved it (`entry0`), counts for (chain-tx's `shared_key_members`),
/// which step 9 binds to the member `keyId` names, if any
/// (`envelope::check_shared_signers`), so a wallet pays only for what its
/// own keys signed; `None` when it counts for none. Under the strict
/// reading a record it reads that can't be read refuses, 0x0219 or 0x1009,
/// whatever path reaches it first (`shared_state`). A member's contact
/// never counts from rule version 13 (`Rules::helpers_never_count_for_members`).
pub fn shared_fee_wallet<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    p: &B32,
    entry0: Option<[u8; 20]>,
    op_type: u16,
    time_ms: u64,
) -> Result<Option<[u8; 20]>, Fail> {
    let (pol, recs) = shared_state(view, rules, p, time_ms)?;
    let Some(key) = entry0 else { return Ok(None) };
    let members = as_members(&recs, time_ms);
    let j = chain_tx::envelope::shared_key_members(&pol, &members, &[key], op_type, rules)[0];
    Ok(j.and_then(|j| pol.members.get(j)).and_then(|m| word_address(&m.id)))
}

/// From rule version 10, a key that counts for `member` of shared account
/// `p` (chain-tx's `shared_key_members`): the member's own address when it
/// holds no wallet policy, else the first key of its wallet policy that
/// counts for it. `None` when the switch is off, when `member` is no member
/// of the policy in force, and when no key counts for this member (each of
/// its keys counts for an earlier member, or for none on this operation):
/// not an error, and the member is still there. The API reads a short
/// account's fee payer through it when `keyId` names a member, since step 9
/// binds entry 0's key to that member (`envelope::check_shared_signers`).
pub fn shared_key_for_member<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    p: &B32,
    member: &[u8; 20],
    op_type: u16,
    time_ms: u64,
) -> Result<Option<[u8; 20]>, Fail> {
    if !shared_by_wallets_at(view, rules, p)? {
        return Ok(None);
    }
    let (pol, recs) = shared_state(view, rules, p, time_ms)?;
    let Some(j) = pol.members.iter().position(|m| word_address(&m.id) == Some(*member)) else { return Ok(None) };
    let keys: Vec<[u8; 20]> = match recs.get(j) {
        Some(Some(rec)) => rec.policy.policy.members.iter().filter_map(|m| word_address(&m.id)).collect(),
        _ => vec![*member],
    };
    let members = as_members(&recs, time_ms);
    Ok(keys
        .into_iter()
        .find(|k| chain_tx::envelope::shared_key_members(&pol, &members, &[*k], op_type, rules)[0] == Some(j)))
}

/// From rule version 10, when a shared account's fee falls back to member
/// wallet `w` and `w` holds a wallet policy, whether the charge counts
/// against `w`'s own allowance by its rule (chain-tx's
/// `shared_wallet_counts`); `None` otherwise, and the fee step keeps its
/// own reading.
pub fn shared_fee_counts<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    cosigners: &[[u8; 20]],
    time_ms: u64,
    w: &[u8; 20],
) -> Result<Option<bool>, Fail> {
    let p = &a.tx.header.principal;
    if !shared_by_wallets_at(view, rules, p)? {
        return Ok(None);
    }
    let (pol, recs) = shared_state(view, rules, p, time_ms)?;
    let Some(j) = pol.members.iter().position(|m| word_address(&m.id) == Some(*w)) else { return Ok(None) };
    if !matches!(recs.get(j), Some(Some(_))) {
        return Ok(None);
    }
    let members = as_members(&recs, time_ms);
    let role0 = chain_tx::wallet_rules::derived_signers(a).0;
    let keys: Vec<[u8; 20]> = role0.into_iter().chain(cosigners.iter().copied()).collect();
    Ok(Some(chain_tx::envelope::shared_wallet_counts(a, &keys, &pol, &members, j, time_ms, rules)))
}

/// Step 9's signer resolution at block time `time_ms` for a transaction
/// with no co-signer, under rule set L's reading (`with_account`): tests
/// and tools only.
#[cfg(any(test, feature = "test-clock"))]
pub fn resolve<V: StateView + ?Sized>(view: &V, a: &Admitted, time_ms: u64) -> Result<Signer, Fail> {
    resolve_signed(view, a, time_ms, &[])
}

/// Step 9's identity checks, the first part of its one order (CHAIN-SPEC
/// 5.7): p's status (`held::gate`: MERGED 0x210C, MERGING or marked
/// 0x020A, HELD 0x2109), an absent or inactive principal (0x0209), and,
/// for a wallet signer, KEEP's and LEAVE's own checks. Signer resolution
/// and the tip rule come after them, so `tx::admit_signed_at` runs these
/// before chain-tx's signer checks.
pub fn identity_checks<V: StateView + ?Sized>(
    view: &V,
    h: &TxHeader,
    op: &Op,
    p: &Principal,
    time_ms: u64,
) -> Result<(), Fail> {
    let op_type = op.code();
    // PAYOUT_SET's late settle comes after the mark, before HELD.
    let late = || match op {
        Op::PayoutSet(o) => crate::handlers::payout::late_settle(view, &h.principal, o, time_ms),
        _ => Ok(()),
    };
    crate::bindings::held::gate_late(view, p, op_type, &late)?;
    if !p.counts_as_active() {
        return Err(Fail::Rule(Reject::header(codes::PRINCIPAL_INACTIVE, 2)));
    }
    if h.auth_ref == ZERO32 {
        crate::bindings::held::keep_leave(view, &h.principal, p, op_type, &address(h)?)?;
    }
    Ok(())
}

/// Step 9's signer resolution, with the co-signers' addresses step 8
/// recovered, in list order: the identity checks, then a wallet's signers
/// by chain-tx's `resolve`, or a session key's own checks. Rule set L's
/// reading (`with_account`), for tests and tools only: step 9 takes the
/// rule set in force (`resolve_signed_in`).
#[cfg(any(test, feature = "test-clock"))]
pub fn resolve_signed<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    time_ms: u64,
    cosigners: &[[u8; 20]],
) -> Result<Signer, Fail> {
    resolve_with(view, None, a, time_ms, cosigners)
}

/// `resolve_signed` under the rule set `rules`, whose identity policies
/// (`with_account_in`) it reads: step 9's (`tx`).
pub fn resolve_signed_in<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    a: &Admitted,
    time_ms: u64,
    cosigners: &[[u8; 20]],
) -> Result<Signer, Fail> {
    resolve_with(view, Some(rules), a, time_ms, cosigners)
}

/// Step 9's signer resolution under `rules`, or rule set L's reading with
/// none (`resolve_signed`).
fn resolve_with<V: StateView + ?Sized>(
    view: &V,
    rules: Option<&Rules>,
    a: &Admitted,
    time_ms: u64,
    cosigners: &[[u8; 20]],
) -> Result<Signer, Fail> {
    let gates = rules.map_or(Gates::default(), Gates::of);
    let (h, op) = (&a.tx.header, &a.op);
    let alone = |s: Signer| match cosigners {
        [] => Ok(s),
        _ => Err(Fail::Stop(ExecError::Invariant("co-signers where step 5 refuses them"))),
    };
    // P61 "Private groups": the key-epoch envelope has no signer resolution;
    // step 8 checked the group's key, and its step 9 is its own
    // (`private_groups::run_epoch`).
    if h.is_epoch_key() {
        return alone(Signer::EpochKey { group: h.principal });
    }
    if h.principal == ZERO32 {
        return alone(Signer::PreIdentity { address: address(h)? });
    }
    let p = typed::get::<Principal, _>(view, &keys::principal(&h.principal))?;
    // 5.7's order: the identity checks, KEEP's and LEAVE's included, then
    // the signers.
    identity_checks(view, h, op, &p, time_ms)?;
    // P61, rule version 10: IDENTITY_MERGE's two sides.
    if let Op::IdentityMerge(o) = op {
        merge_signers(view, a, &o.from, &p, time_ms, cosigners, rules)?;
        return Ok(Signer::Wallet { address: address(h)? });
    }
    if h.auth_ref == ZERO32 {
        let w = address(h)?;
        if let Some(rules) = rules.filter(|r| shared_by_wallets(r, &p)) {
            // The member entry 0's key counts for signs.
            let role0 = chain_tx::wallet_rules::derived_signers(a).0;
            let (_, member) = check_shared(view, rules, a, role0, time_ms, cosigners)?;
            return Ok(Signer::Member { address: member });
        }
        account_with(view, gates, &h.principal, &p, time_ms, |account, pending| {
            let leaving = gates.identity_policies && chain_tx::envelope::self_removal_governed(a, account, pending);
            let ptdh_classes = rules.is_some_and(Rules::ptdh_classes);
            chain_tx::envelope::resolve_governed_in(a, cosigners, account, leaving, ptdh_classes)
        })?;
        return Ok(if p.kind == Principal::SHARED {
            Signer::Member { address: w }
        } else {
            Signer::Wallet { address: w }
        });
    }
    if !cosigners.is_empty() {
        return Err(Fail::Stop(ExecError::Invariant("co-signers beside a session key, which step 5 refuses")));
    }
    session_key(view, a, time_ms)
}

/// IDENTITY_MERGE's step 9 part 2 and the tip rule (P61, "Identity merges:
/// rule version 10", "Who signs a merge"), after the identity checks, over
/// the addresses step 8 recovered for the entries after entry 0 (`later`,
/// in list order, roles 2 and 5 alike; the list's roles say which side
/// each is). `pr` is p's Principal, `from` the body's q.
/// 1. In list order: entry 0's wallet bound to p, else 0x0205, item 1; each
///    role-2 entry's wallet bound to p, and each role-5 entry's bound to
///    `from`, else 0x0205, its item. A wallet is bound only to an ACTIVE
///    identity, and a MERGING or MERGED one has none, so this also tests
///    that q exists and can merge.
/// 2. In list order, each entry of a side with an identity policy in force
///    a member of it (0x0205, its item); then each side, p's first
///    (`chain_tx::merges::sides_signed`): with no policy, every wallet bound
///    to it signed, else 0x2115 MERGE_NOT_ALL_SIGNED naming the signature
///    list; with one, its POLICY rule met by its entries under the
///    minimal-set rule (0x0212 naming the list). The policy in force is
///    `merge_policy_side`'s, under `identity_policies` alone.
/// 3. The tip rule (1.9) under p's policy, over p's entries: with none, a
///    tip passes.
///
/// Under wallet rules (`Rules::wallet_policies`, rule version 9), between 1
/// and 2, each entry's wallet held to its own rule with that entry's one
/// key (B5),
/// each entry whose wallet has a policy, in list order, by 1.29's "Step 9
/// for a wallet with a policy" in its order (`merges::entry_wallet_test`,
/// whose items share the line's `wallet_rules::judge`'s checks): entry 0's
/// wallet W, the keyId's, by entry 0's key alone, K, which step 8 proved
/// (`WalletPolicy::Present`): K a member and no HELPER (0x0205, item 1), the
/// lanes' rule (0x0212, header field 6), the participation test, K meeting
/// W's POLICY rule (0x2212, item 1), and a tip only when K meets W's MONEY
/// rule (0x0213, header field 15); each later entry by its wallet's own
/// key: a member and no HELPER (0x0205, its item), and the participation
/// test (0x2212, its item): an entry is one signature, and the rule may
/// need more, as IDENTITY_JOIN's joiner. With no policy, a wallet takes
/// part by its own key (step 8).
///
/// W's balance puts down the reserve and pays the fee under the merge's
/// POLICY class: the reserve pays for the merge's own work, as a fee does.
///
/// No fee allowance counts it (1.9): with no policy for p there is none,
/// and with one p's entries have met its POLICY rule by the minimal-set
/// rule, which the allowance never counts. q's AccountPolicy read is the
/// work bound's and the meter's (`tx`). The signers handed on are every
/// address after entry 0, whose Receivable the envelope writes when it has
/// none.
pub fn merge_signers<V: StateView + ?Sized>(
    view: &V,
    a: &Admitted,
    from: &B32,
    pr: &Principal,
    time_ms: u64,
    later: &[[u8; 20]],
    rules: Option<&Rules>,
) -> Result<Signers, Fail> {
    let h = &a.tx.header;
    let p = h.principal;
    let entry0 = address(h)?;
    if a.tx.signatures.len() != later.len() + 1 {
        return Err(Fail::Stop(ExecError::Invariant("a merge's entries step 8 did not recover")));
    }
    if policy::bound_to(view, &entry0)? != Some(p) {
        return Err(Fail::Rule(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    }
    for (i, (s, w)) in a.tx.signatures.iter().skip(1).zip(later).enumerate() {
        let side = if s.role == ROLE_MERGE_SOURCE { *from } else { p };
        if policy::bound_to(view, w)? != Some(side) {
            return Err(Fail::Rule(Reject::signatures(codes::KEY_NOT_BOUND, i as u32 + 2)));
        }
    }
    if let Some(r) = rules.filter(|r| r.wallet_policies()) {
        let test = |rec: &crate::wallet::WalletRecord, entry: usize, key: &[u8; 20]| {
            chain_tx::merges::entry_wallet_test(&rec.policy, rec.locked(time_ms), a, entry, key).map_err(Fail::Rule)
        };
        if let Some((_, rec)) = crate::wallet::of_tx(view, r, a, time_ms)? {
            let invariant = Fail::Stop(ExecError::Invariant("a merge's entry 0 whose key does not derive"));
            let key0 = chain_tx::wallet_rules::derived_signers(a).0.ok_or(invariant)?;
            test(&rec, 0, &key0)?;
        }
        // Each later entry's wallet record as step 9 reads it: under the
        // strict reading (chain-tx's `wallet_record`) one that can't be read
        // refuses the merge, free, 0x0219 or 0x1009 (`wallet::in_force_in`).
        for (i, w) in later.iter().enumerate() {
            if let Some(rec) = crate::wallet::in_force_in(view, r, w, time_ms)? {
                test(&rec, i + 1, w)?;
            }
        }
    }
    let (p_side, q_side) = chain_tx::merges::sides(&a.tx.signatures, &entry0, later);
    let q = typed::get::<Principal, _>(view, &keys::principal(from))?;
    let identity_policies = rules.is_some_and(Rules::identity_policies);
    let strict = rules.is_some_and(|r| r.wallet_record_strict);
    let p_policy = merge_policy_side(view, &p, time_ms, identity_policies, strict)?;
    let q_policy = merge_policy_side(view, from, time_ms, identity_policies, strict)?;
    // Every entry's membership in list order, then p's side, then q's.
    chain_tx::merges::sides_signed(&p_side, &q_side, (pr.wallets, q.wallets), (p_policy.as_ref(), q_policy.as_ref()))
        .map_err(Fail::Rule)?;
    let none = |_: &[u8; 20]| true;
    let account = Account::Identity { policy: p_policy.as_ref(), bound: &none };
    let p_cosigners: Vec<[u8; 20]> = p_side[1..].iter().map(|(_, w)| *w).collect();
    chain_tx::envelope::tip_rule(a, &p_cosigners, account).map_err(Fail::Rule)?;
    Ok(Signers { cosigners: later.to_vec(), fee_allowance: false })
}

/// The identity policy in force for one side of a merge (P61, "Who signs a
/// merge": in a rule version with identity policies, a side that holds one
/// signs by its POLICY rule): `policy::in_force` at the block's time, a
/// pending change already due being the policy in force. `None` in a rule
/// version without identity policies (`Rules::identity_policies`), which
/// reads no AccountPolicy for it.
///
/// Under the strict reading (chain-tx's `wallet_record`) a side's record
/// that can't be read refuses the merge, free, 0x0219 or 0x1009
/// (`policy::in_force_strict`); without it the read stops, as shipped.
pub fn merge_policy_side<V: StateView + ?Sized>(
    view: &V,
    side: &B32,
    time_ms: u64,
    identity_policies: bool,
    strict: bool,
) -> Result<Option<Policy>, Fail> {
    if !identity_policies {
        return Ok(None);
    }
    Ok(policy::in_force_strict(view, strict, side, time_ms)?.map(|f| f.policy))
}

/// A session key's part of step 9's signer resolution (P40 §2.3), before
/// the tip rule: its SessionKey ACTIVE under the header's key type and
/// grant (0x0206, header field 4), the grant the principal's to this key
/// and live at `time_ms` (0x0207, header field 5), and the operation one
/// the grant lists or the key's own right (0x0208, header field 5).
pub fn session_key<V: StateView + ?Sized>(view: &V, a: &Admitted, time_ms: u64) -> Result<Signer, Fail> {
    use chain_tx::envelope::{check_session_key, GrantState, SessionKeyState};
    let h = &a.tx.header;
    // Assumption: a key enrolled under another key type is no key for this
    // header (0x0206), and a grant that is not the principal's KEY grant to
    // this key is not ACTIVE for it (0x0207). 1.4 names the codes for an
    // inactive key and grant only. An absent record reads as all zero:
    // neither ACTIVE nor the principal's.
    let k = typed::get::<SessionKey, _>(view, &keys::session_key(&h.principal, &h.key_id))?;
    let key =
        SessionKeyState { active: k.status == SessionKey::ACTIVE && k.key_type == h.key_type, grant_id: k.grant_id };
    let g = typed::get::<Capability, _>(view, &keys::capability(&h.auth_ref))?;
    let ours = g.grantor == h.principal && g.grantee_kind == GRANTEE_KEY && g.grantee == h.key_id;
    let grant = GrantState {
        active: ours && g.status == Capability::ACTIVE,
        not_before: g.not_before,
        expires_at: g.expires_at,
        ops: &g.ops,
    };
    // 1.4's three checks in its order, chain-tx's.
    check_session_key(a, Some(&key), Some(&grant), time_ms).map_err(Fail::Rule)?;
    Ok(Signer::SessionKey { key_id: h.key_id, grant_id: h.auth_ref, grant: Box::new(g) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::{put, AddressBinding};

    /// Step 9's signer resolution of header `h` and operation `op`, signed
    /// by role 0 alone.
    fn resolve<V: StateView + ?Sized>(view: &V, h: &TxHeader, op: &Op, time_ms: u64) -> Result<Signer, Fail> {
        resolve_signed(view, h, op, time_ms, &[])
    }

    /// The same with the co-signers step 8 recovered.
    fn resolve_signed<V: StateView + ?Sized>(
        view: &V,
        h: &TxHeader,
        op: &Op,
        time_ms: u64,
        cosigners: &[[u8; 20]],
    ) -> Result<Signer, Fail> {
        super::resolve_signed(view, &crate::handlers::testkit::admitted(h, op), time_ms, cosigners)
    }
    use chain_state::State;
    use chain_tx::hash::address_word;
    use chain_tx::ops::{code, CapabilityRevoke, HandleClaim, NonceSkip, ProfileReplace};

    const P: B32 = [0xa1; 32];
    const ADDR: [u8; 20] = [0xa1; 20];
    const KEY: B32 = [0x5a; 32];
    const GRANT: B32 = [0x6a; 32];

    fn state() -> State {
        let mut s = State::new();
        put(&mut s, &keys::principal(&P), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        put(&mut s, &keys::address_binding(&ADDR), &AddressBinding { principal_id: P, via: 1, ..Default::default() })
            .unwrap();
        let sk = SessionKey {
            key_type: 2,
            public_key: vec![7; 32],
            grant_id: GRANT,
            status: SessionKey::ACTIVE,
            ..SessionKey::default()
        };
        put(&mut s, &keys::session_key(&P, &KEY), &sk).unwrap();
        let g = Capability {
            version: 1,
            grantor: P,
            grantee_kind: GRANTEE_KEY,
            grantee: KEY,
            ops: vec![code::PROFILE_REPLACE, code::RATING_SET],
            not_before: 100,
            expires_at: 200,
            accept_mode: 1,
            status: Capability::ACTIVE,
            ..Capability::default()
        };
        put(&mut s, &keys::capability(&GRANT), &g).unwrap();
        s
    }

    fn wallet() -> TxHeader {
        TxHeader { principal: P, key_type: 1, key_id: address_word(&ADDR), ..TxHeader::default() }
    }

    /// A principal at an address account whose key holds its wallet's own
    /// rules has no account policy to sign under. From rule version 11
    /// (`fail_closed`) it is refused 0x0209, as `identity_checks` refuses a
    /// principal with no record first, never a stop; below it the read
    /// stops, as before. No Principal sits at an address word, so no
    /// transaction gets here.
    #[test]
    fn an_address_account_with_a_wallets_rules_is_no_principal_here() {
        use crate::wallet::{self, WalletRecord};
        use chain_tx::shared::{PolicyMember, PolicyNode};
        use chain_tx::wallet_rules::WalletPolicy;
        let mut s = state();
        let one = || vec![PolicyNode::new(1, vec![], vec![0])];
        let wp = WalletPolicy::from_rules(
            vec![PolicyMember { kind: 1, id: address_word(&ADDR) }],
            vec![(1, one()), (2, one())],
            0,
            7,
        );
        let w = [0x5d; 20];
        wallet::put(&mut s, &w, &WalletRecord::first(wp), false).unwrap();
        let pr = Principal { kind: 1, status: 1, ..Principal::default() };
        let a = address_word(&w);
        // below rule version 11, as before: the read stops
        let r = with_account(&s, &a, &pr, 0, |_| Ok(()));
        assert!(matches!(r, Err(Fail::Stop(_))), "{r:?}");
        let ten = Rules::with_later_ops([1; 32]);
        let r = with_account_in(&s, &ten, &a, &pr, 0, |_, _| Ok(()));
        assert!(matches!(r, Err(Fail::Stop(_))), "{r:?}");
        // from it, refused
        let eleven = ten.clone().with_fail_closed();
        let r = with_account_in(&s, &eleven, &a, &pr, 0, |_, _| Ok(()));
        assert_eq!(r, Err(Fail::Rule(Reject::header(codes::PRINCIPAL_INACTIVE, 2))));
        // P, an identity with no policy, as before either way
        assert_eq!(with_account(&s, &P, &pr, 0, |_| Ok(())), Ok(()));
        assert_eq!(with_account_in(&s, &eleven, &P, &pr, 0, |_, _| Ok(())), Ok(()));
    }

    fn session() -> TxHeader {
        TxHeader { principal: P, key_type: 2, key_id: KEY, auth_ref: GRANT, ..TxHeader::default() }
    }

    fn profile() -> Op {
        Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: vec![] })
    }

    fn code_of(r: Result<Signer, Fail>) -> u16 {
        match r {
            Err(Fail::Rule(r)) => r.code,
            other => panic!("not a rule failure: {other:?}"),
        }
    }

    #[test]
    fn a_bound_wallet() {
        let s = state();
        assert_eq!(resolve(&s, &wallet(), &profile(), 150), Ok(Signer::Wallet { address: ADDR }));
        // Bound to another principal, or not at all.
        let other = TxHeader { key_id: address_word(&[0xb1; 20]), ..wallet() };
        assert_eq!(code_of(resolve(&s, &other, &profile(), 150)), codes::KEY_NOT_BOUND);
        // A principal that is not ACTIVE comes first.
        let none = TxHeader { principal: [0xee; 32], ..wallet() };
        assert_eq!(code_of(resolve(&s, &none, &profile(), 150)), codes::PRINCIPAL_INACTIVE);
    }

    #[test]
    fn step_9s_identity_checks_come_first_in_5_7s_order() {
        use crate::typed::{BindingScan, Hold};
        let held = |st: u8, reconcile_day: u32| {
            let mut s = state();
            let pr = Principal { kind: 1, status: st, reconcile_day, ..Principal::default() };
            put(&mut s, &keys::principal(&P), &pr).unwrap();
            let hold = Hold { senior_at_hold: 1, seniors: vec![ADDR], ..Hold::default() };
            put(&mut s, &keys::hold(&P), &hold).unwrap();
            s
        };
        let keep = Op::IdentityKeep;
        let leave = Op::IdentityLeave;
        // 1. MERGED, then MERGING, for every operation and signer.
        for op in [profile(), keep.clone()] {
            assert_eq!(code_of(resolve(&held(Principal::MERGED, 0), &wallet(), &op, 150)), codes::MERGED);
            assert_eq!(
                code_of(resolve(&held(Principal::MERGING, 0), &wallet(), &op, 150)),
                codes::PRINCIPAL_RECONCILING
            );
        }
        // 2. A mark of the pass under way, and only of that pass.
        let mut s = held(Principal::ACTIVE, 7);
        assert!(resolve(&s, &wallet(), &profile(), 150).is_ok(), "no pass runs: the mark is stale");
        put(&mut s, &keys::binding_scan(), &BindingScan { scan_day: 7, phase: 1, ..BindingScan::default() }).unwrap();
        assert_eq!(code_of(resolve(&s, &wallet(), &profile(), 150)), codes::PRINCIPAL_RECONCILING);
        assert_eq!(code_of(resolve(&s, &session(), &profile(), 150)), codes::PRINCIPAL_RECONCILING);
        put(&mut s, &keys::binding_scan(), &BindingScan { scan_day: 8, phase: 1, ..BindingScan::default() }).unwrap();
        assert!(resolve(&s, &wallet(), &profile(), 150).is_ok(), "another pass's mark");
        // 3. HELD: everything but KEEP and LEAVE, session keys included.
        let s = held(Principal::HELD, 0);
        assert_eq!(code_of(resolve(&s, &wallet(), &profile(), 150)), codes::IDENTITY_HELD);
        assert_eq!(code_of(resolve(&s, &session(), &profile(), 150)), codes::IDENTITY_HELD);
        assert_eq!(resolve(&s, &wallet(), &keep, 150), Ok(Signer::Wallet { address: ADDR }));
        assert_eq!(resolve(&s, &wallet(), &leave, 150), Ok(Signer::Wallet { address: ADDR }));
        // KEEP's own checks before the binding (5.7's order): a
        // wallet not bound to p and no senior is 0x210B for KEEP, and
        // 0x0205 for LEAVE, which has no check of its own.
        let other = TxHeader { key_id: address_word(&[0xb1; 20]), ..wallet() };
        assert_eq!(code_of(resolve(&s, &other, &keep, 150)), codes::KEEP_CLOSED);
        assert_eq!(code_of(resolve(&s, &other, &leave, 150)), codes::KEY_NOT_BOUND);
        // 5. KEEP and LEAVE need a HELD p; KEEP a senior wallet, no Keep
        // record yet and no contest.
        let active = held(Principal::ACTIVE, 0);
        assert_eq!(code_of(resolve(&active, &wallet(), &keep, 150)), codes::IDENTITY_HELD);
        assert_eq!(code_of(resolve(&active, &wallet(), &leave, 150)), codes::IDENTITY_HELD);
        let mut s = held(Principal::HELD, 0);
        put(&mut s, &keys::hold(&P), &Hold { senior_at_hold: 1, seniors: vec![[0xb1; 20]], ..Hold::default() })
            .unwrap();
        assert_eq!(code_of(resolve(&s, &wallet(), &keep, 150)), codes::KEEP_CLOSED, "not a senior wallet");
        assert!(resolve(&s, &wallet(), &leave, 150).is_ok(), "LEAVE needs no seniority");
        let mut s = held(Principal::HELD, 0);
        put(&mut s, &keys::hold(&P), &Hold { contested: 1, senior_at_hold: 1, seniors: vec![ADDR], ..Hold::default() })
            .unwrap();
        assert_eq!(code_of(resolve(&s, &wallet(), &keep, 150)), codes::KEEP_CLOSED, "contested");
        let mut s = held(Principal::HELD, 0);
        chain_state::records::write(&mut s, &keys::keep(&P, &ADDR), vec![]).unwrap();
        assert_eq!(code_of(resolve(&s, &wallet(), &keep, 150)), codes::KEEP_CLOSED, "a second KEEP");
        // Each is free and carries no detail.
        let r = resolve(&held(Principal::HELD, 0), &wallet(), &profile(), 150);
        assert_eq!(r, Err(Fail::Rule(Reject::new(codes::IDENTITY_HELD))));
    }

    #[test]
    fn principal_zero_reads_nothing() {
        let s = State::new();
        let h = TxHeader { principal: ZERO32, ..wallet() };
        assert_eq!(resolve(&s, &h, &profile(), 0), Ok(Signer::PreIdentity { address: ADDR }));
        let bad = TxHeader { key_id: [9; 32], ..h };
        assert_eq!(code_of(resolve(&s, &bad, &profile(), 0)), codes::HEADER_RULE);
    }

    #[test]
    fn a_session_key_under_its_live_grant() {
        let s = state();
        let ok = resolve(&s, &session(), &profile(), 150).unwrap();
        assert!(matches!(ok, Signer::SessionKey { key_id: KEY, grant_id: GRANT, .. }));
        // The grant's window: notBefore inclusive, expiresAt exclusive.
        assert!(resolve(&s, &session(), &profile(), 100).is_ok());
        assert_eq!(code_of(resolve(&s, &session(), &profile(), 99)), codes::GRANT_INACTIVE);
        assert_eq!(code_of(resolve(&s, &session(), &profile(), 200)), codes::GRANT_INACTIVE);
        // Another grant named in authRef, another key type, an unknown key.
        let h = TxHeader { auth_ref: [0x6b; 32], ..session() };
        assert_eq!(code_of(resolve(&s, &h, &profile(), 150)), codes::KEY_REVOKED);
        let h = TxHeader { key_type: 1, ..session() };
        assert_eq!(code_of(resolve(&s, &h, &profile(), 150)), codes::KEY_REVOKED);
        let h = TxHeader { key_id: [0x5f; 32], ..session() };
        assert_eq!(code_of(resolve(&s, &h, &profile(), 150)), codes::KEY_REVOKED);
    }

    #[test]
    fn a_session_key_whose_record_or_grant_changed() {
        // REVOKED key.
        let mut s = state();
        let mut k = typed::get::<SessionKey, _>(&s, &keys::session_key(&P, &KEY)).unwrap();
        k.status = SessionKey::REVOKED;
        put(&mut s, &keys::session_key(&P, &KEY), &k).unwrap();
        assert_eq!(code_of(resolve(&s, &session(), &profile(), 150)), codes::KEY_REVOKED);
        // A revoked grant, a grant of another grantor, and none at all.
        for change in 0..3 {
            let mut s = state();
            let gk = keys::capability(&GRANT);
            let mut g = typed::get::<Capability, _>(&s, &gk).unwrap();
            match change {
                0 => g.status = Capability::REVOKED,
                1 => g.grantor = [0xb1; 32],
                _ => g = Capability::default(),
            }
            put(&mut s, &gk, &g).unwrap();
            assert_eq!(code_of(resolve(&s, &session(), &profile(), 150)), codes::GRANT_INACTIVE, "{change}");
        }
    }

    #[test]
    fn a_session_key_signs_what_its_grant_lists_and_its_implicit_rights() {
        let s = state();
        let claim = Op::HandleClaim(HandleClaim { handle: "abc".into(), expected_current: String::new() });
        assert_eq!(code_of(resolve(&s, &session(), &claim, 150)), codes::OP_NOT_GRANTED);
        let own_skip = Op::NonceSkip(NonceSkip { key_id: KEY, lane: 3, new_next: 9 });
        assert!(resolve(&s, &session(), &own_skip, 150).is_ok());
        // 1.4: a key's NONCE_SKIP needs no listing; step 6 holds
        // it to its own namespaces (0x020E), so one of another key's never
        // reaches signer resolution.
        let other_skip = Op::NonceSkip(NonceSkip { key_id: [1; 32], lane: 3, new_next: 9 });
        assert!(resolve(&s, &session(), &other_skip, 150).is_ok());
        let own_revoke =
            Op::CapabilityRevoke(CapabilityRevoke { grant_id: GRANT, expected_version: 1, p2p_seq_cutoff: 0 });
        assert!(resolve(&s, &session(), &own_revoke, 150).is_ok());
        let other_revoke =
            Op::CapabilityRevoke(CapabilityRevoke { grant_id: [1; 32], expected_version: 1, p2p_seq_cutoff: 0 });
        assert_eq!(code_of(resolve(&s, &session(), &other_revoke, 150)), codes::OP_NOT_GRANTED);
        // Messaging devices: a key's MLS_DEVICE_REMOVE of its own device
        // record needs no listing; another key's (which step 6 refuses,
        // 0x020E) would need one.
        let device =
            |key_id| Op::MlsDeviceRemove(chain_tx::mls_devices::MlsDeviceRemove { key_id, expected_version: 1 });
        assert!(resolve(&s, &session(), &device(KEY), 150).is_ok());
        assert_eq!(code_of(resolve(&s, &session(), &device([1; 32]), 150)), codes::OP_NOT_GRANTED);
    }

    #[test]
    fn the_key_step_8_verifies_against() {
        let s = state();
        assert_eq!(signing_key(&s, &session()), Ok(Some([7; 32])));
        assert_eq!(signing_key(&s, &TxHeader { auth_ref: [1; 32], ..session() }), Ok(None));
        assert_eq!(signing_key(&s, &wallet()), Ok(None), "a wallet signs with its address");
    }

    #[test]
    fn a_shared_account_signs_only_its_operations() {
        let mut s = state();
        put(&mut s, &keys::principal(&P), &Principal { kind: Principal::SHARED, status: 1, ..Principal::default() })
            .unwrap();
        // A shared account always holds a policy.
        let member = chain_tx::shared::PolicyMember { kind: 1, id: address_word(&[0xa1; 20]) };
        let one = vec![chain_tx::shared::PolicyNode::new(1, vec![], vec![0])];
        let pol = chain_tx::shared::Policy::from_rules(vec![member], vec![(1, one.clone()), (2, one)]);
        let rec = crate::typed::AccountPolicy { policy: pol, pending: None, seq: 0 };
        crate::policy::put(&mut s, &P, &rec).unwrap();
        // PROFILE_REPLACE is no shared account's: refused, naming the
        // principal.
        assert_eq!(resolve(&s, &wallet(), &profile(), 150), Err(Fail::Rule(Reject::header(codes::KEY_NOT_BOUND, 2))));
        // Co-signers where step 5 refuses them stop the block.
        let h = TxHeader { principal: ZERO32, ..wallet() };
        let r = resolve_signed(&s, &h, &profile(), 150, &[[1; 20]]);
        assert!(matches!(r, Err(Fail::Stop(ExecError::Invariant(_)))));
    }
}
