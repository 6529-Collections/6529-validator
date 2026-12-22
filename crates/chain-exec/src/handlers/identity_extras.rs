//! Rule version 10's identity extras (chain-tx `identity_extras`; the network
//! the transaction catalog, part IG and P24's identity row). All five are
//! wallet-only, one signature, and pay their fee by the general path:
//! principal zero's from the signing wallet's address account, a
//! principal's from the identity.
//!
//! **HANDLE_RELEASE** (0x0130): a bound wallet of p gives up p's handle.
//!
//! | # | Check | On failure |
//! | ---: | --- | --- |
//! | 1 | `Principal[p].handle` equals `expectedCurrent` | 0x1001, field 1 |
//! | 2 | the cooldown's end within 2^64 - 1, as HANDLE_CLAIM's | 0x1008, 0 |
//!
//! Effects: `Handle[old] = (p, RESERVED, since tau, reservedUntil tau +
//! handleCooldownMs)`, held for the releasing identity (safety row E7),
//! `HandleTakeBack[p] = (old)` (E15), but while p's take-back record is
//! live (its handle RESERVED for p past tau) `Handle[old]`'s holder is
//! zero and the record stays (`give_up`), a
//! HANDLE_COOLDOWN_END item (0x0F32, `objectRef` zero, `data` the handle)
//! due at `reservedUntil`, and `Principal.handle` empty. No money moves.
//! Until `reservedUntil` HANDLE_CLAIM refuses the name to anyone but p
//! (0x2104), and p takes it back while it is the name HandleTakeBack names
//! (`handle::claim`); the item deletes the record if it is still RESERVED
//! then, whatever its holder, and the holder's HandleTakeBack naming it.
//!
//! **IDENTITY_EXIT** (0x0112): wallet a, principal zero, leaves `from`.
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | `AddressBinding[a]` exists and names `from` | 0x2111, field 1 |
//! | 2 | `Principal[from].wallets` at least 2 | 0x2110, detail 0 |
//! | 3 | under identity policies, neither `from`'s policy in force nor its pending change lists a as a member | 0x2212, detail 0 |
//!
//! From rule version 11 (`fail_closed`), check 3 first refuses a `from`
//! whose key holds a wallet's own rules, 0x0209 naming field 1, before it
//! reads that key as a policy.
//!
//! From rule version 19 (P61 "A contract wallet's delegate: rule version
//! 19", "A contract wallet's own way out", proposed) check 3's refusal does
//! not run when entry 0 is keyType 3 (`own_way_out`): a contract wallet
//! that approves its own exit on Ethereum leaves, whatever the identity's
//! rules say (D260). The policy is still read and charged, as the
//! unbinding rule reads it. A keyType-24 entry 0, the wallet's delegate,
//! is held as a key is (D242): a thief who takes the delegate's key signs
//! with it.
//!
//! Effects, IDENTITY_REMOVE's for `wallet` = a (`membership::leave`): a
//! unbound, an UNBIND in the membership log, `LeftAt[a] = (tau, from)`, and
//! the anchor moved when a held it. Under identity policies they include
//! 1.9's unbinding rule, which has work to do only after a contract
//! wallet's own way out: a policy in force that lists a becomes ALL over
//! its members still bound, `seq` + 1, its pending change deleted, or the
//! record goes with its last member; a pending change alone that lists a
//! goes. The validator seat is read and, where its account is a or the
//! policy went, deleted (rule version 12). Rule version 10 opens no signer
//! mark (no IDENTITY_SIGNER_SET and no IdentitySigner family), so there is
//! none to delete. No money moves.
//!
//! **DELEGATION_MANAGER_SET** (0x0122) and **DELEGATION_MANAGER_REVOKE**
//! (0x0123): manager m, the signing wallet, with principal zero or the
//! principal it is bound to; the right is m's own either way.
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | m holds an appointment: `Delegation[(scope, holder, c, m, 998, 1, zero)]` set on the chain (an imported one, `source` 1, never appoints) with an expiry not 0, after the block's time and at most 366 days after it (safety row A4), for c `collection` or, when that does not appoint and `collection` is not every collection, every collection; with scope 1, once one is found, `Principal[holder]` an ACTIVE PERSON; and the holder not protected: no `AccountPolicy[holder]` record, in force or pending, nor with scope 2 one for the identity `AddressBinding[holder]` names (existence tests) | 0x2122, field 2 |
//! | 2 | SET only: `expiry` a term (`identity_extras::term_ok`), and at most the appointment's expiry | 0x2123, field 8 |
//! | 2 | REVOKE only: the record exists | 0x2120, detail 0 |
//!
//! SET writes the record as DELEGATION_SET does, `source` 2 SET and
//! `setBy` m, replacing one with the same key (whose index records stay);
//! REVOKE deletes the record and its two index records. The opWork counts
//! both 998 reads and the Principal's in every case.
//!
//! **DELEGATION_SET** (0x0120, rule version 6's) under the identity
//! extras' rules (`Rules::identity_extras`, safety row A2, before its
//! write): a record of use case 997 needs no term, but scope 1 and a
//! `delegate` bound to the holder identity at the block, else 0x2124 field
//! 2 (one read of the delegate's AddressBinding, at the present or absent
//! price); any other needs `expiry` a term, else 0x2123 field 6. Imported
//! records keep theirs.
//!
//! **DELEGATION_RENOUNCE** (0x0124): delegate d, the signing wallet (step 6
//! ties the body's `delegate` to the key), deletes a record that names it.
//!
//! | # | Check | On failure |
//! | ---: | --- | --- |
//! | 1 | the record exists | 0x2120, detail 0 |
//!
//! Effects: the record and its two index records deleted. A renounced 998
//! record ends the manager's right.

use chain_state::keys;
use chain_state::queue;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes;
use chain_tx::hash::{word_address, B32, ZERO32};
use chain_tx::identity_extras::{term_ok, DelegationManagerSet, HandleRelease, IdentityExit};
use chain_tx::ops::{use_case, DelegationRevoke, DelegationSet, ALL_COLLECTIONS, SCOPE_ADDRESS, SCOPE_IDENTITY};

use super::handle::handle_key;
use super::Cx;
use crate::delegations::{self, DelegationKey};
use crate::error::{ExecError, Fail};
use crate::items;
use crate::membership;
use crate::signer::Signer;
use crate::typed::{self, Delegation, Handle, HandleTakeBack, Principal};

/// HANDLE_RELEASE's handler.
pub fn release(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &HandleRelease) -> Result<(), Fail> {
    let p = &cx.header.principal;
    let tau = cx.block.time_ms;
    let pk = keys::principal(p);
    let mut principal = typed::get::<Principal, _>(&*s, &pk)?;
    // 1. Step 6 holds `expectedCurrent` to a handle, so an identity with no
    // handle fails here.
    if principal.handle != o.expected_current {
        return Err(Fail::field(codes::STALE_VERSION, 1));
    }
    // 2. The 0x1008 below cannot be reached: 3.2 holds handleCooldownMs
    // to at most 365 days and block times are far below u64's limit; the
    // checked sum stays as the arithmetic's guard.
    let until = tau.checked_add(cx.params.handle_cooldown_ms).ok_or(Fail::field(codes::ARITHMETIC, 0))?;
    // E7, E15: held for p, its one name to take back, unless p's
    // take-back record is live.
    give_up(s, p, &principal.handle, tau, until)?;
    queue::add(s, queue::EXPIRY, tau, items::cooldown_end(&principal.handle, until))?;
    principal.handle = String::new();
    typed::put(s, &pk, &principal)?;
    Ok(())
}

/// E15: whether p's take-back record is live: `HandleTakeBack[p]` names a
/// handle still RESERVED with holder p after `tau`.
pub(crate) fn take_back_live<V: StateView + ?Sized>(view: &V, p: &B32, tau: u64) -> Result<bool, Fail> {
    let named = typed::get::<HandleTakeBack, _>(view, &keys::handle_take_back(p))?.handle;
    if named.is_empty() {
        return Ok(false);
    }
    let held = typed::get::<Handle, _>(view, &handle_key(&named)?)?;
    Ok(held.status == Handle::RESERVED && held.reserved_until > tau && held.principal_id == *p)
}

/// The handle `old` that p gives up at `tau` by a HANDLE_RELEASE or, under
/// the identity extras' rules, a rename that is no take-back, RESERVED
/// until `until`. While p's take-back record is live it goes to the public
/// cooldown, holder zero, and the record stays (E15): a thief who renames
/// X to Y and releases Y leaves the owner X to take back. Otherwise it is
/// held for p (E7) and becomes the one name p may take back (E15).
pub(crate) fn give_up(s: &mut dyn StateWrite, p: &B32, old: &str, tau: u64, until: u64) -> Result<(), Fail> {
    let live = take_back_live(&*s, p, tau)?;
    let holder = if live { ZERO32 } else { *p };
    let held = Handle { principal_id: holder, status: Handle::RESERVED, since: tau, reserved_until: until };
    typed::put(s, &handle_key(old)?, &held)?;
    if !live {
        typed::put(s, &keys::handle_take_back(p), &HandleTakeBack { handle: old.to_string() })?;
    }
    Ok(())
}

/// HANDLE_CLAIM's take-back under the identity extras' rules (E7, E15):
/// `held`, the handle `h`, is RESERVED past `tau` with holder p, the
/// claiming identity, and is the one name p may take back,
/// `HandleTakeBack[p]`: the latest p gave up by a HANDLE_RELEASE or an
/// ordinary rename. An older reservation held for p waits out its own
/// cooldown. The caller checks the flag (`handle::claim_checks_at`):
/// before the identity extras no RESERVED record names a holder and no
/// HandleTakeBack exists.
pub(crate) fn takes_back<V: StateView + ?Sized>(
    view: &V,
    p: &B32,
    h: &str,
    held: &Handle,
    tau: u64,
) -> Result<bool, Fail> {
    if held.status != Handle::RESERVED || held.reserved_until <= tau || held.principal_id != *p {
        return Ok(false);
    }
    Ok(typed::get::<HandleTakeBack, _>(view, &keys::handle_take_back(p))?.handle == h)
}

/// IDENTITY_EXIT's handler.
pub fn exit(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &IdentityExit) -> Result<(), Fail> {
    // Principal zero alone (step 5), so step 9 resolved the signer to the
    // leaving wallet's address account.
    let Signer::PreIdentity { address: a } = *cx.signer else {
        return Err(Fail::Stop(ExecError::Invariant("an exit signed by no address account past step 9")));
    };
    let from = o.from;
    // 1.
    if crate::bindings::binding_of(&*s, &a)?.is_none_or(|b| b.principal_id != from) {
        return Err(Fail::field(codes::NOT_IN_IDENTITY, 1));
    }
    // 2. A wallet is bound only to an ACTIVE PERSON, so `from` is one.
    let pr = membership::principal(&*s, &from)?;
    if pr.wallets < 2 {
        return Err(Fail::field(codes::LAST_WALLET, 0));
    }
    // 3. Under identity policies (P61 1.9; "Shared accounts and identity
    // policies"): `from`'s AccountPolicy, read as IDENTITY_REMOVE's handler
    // reads it and charged as made, refused or not. A wallet that the
    // policy in force or its pending change lists as a member leaves only
    // by the leaving rule (D242): an IDENTITY_REMOVE with principal `from`,
    // which step 9 holds to the POLICY rule. An exit has principal zero, so
    // no step 9 checks it, and it fails here, 0x2212 POLICY_ON_MEMBER,
    // detail 0. A wallet neither lists leaves alone. From rule version 19
    // a contract wallet's own approval, a keyType-3 entry 0, leaves
    // whatever the policy lists (`own_way_out`). 1.9's unbinding rule in
    // the effects then rewrites the policy or drops its pending change.
    if cx.params.rules.identity_policies() {
        let bytes = crate::tx::policy_read_bytes(&*s, &from)?;
        cx.meter.add(bytes.map_or(cx.params.prices().absent(), chain_tx::work::policy_read))?;
        // From rule version 11 (`fail_closed`), a `from` whose key holds a
        // wallet's own rules is refused before that read takes it for a
        // policy, 0x0209 naming field 1, `from`, as the exit is signed at
        // principal zero; below it the read stops, as before. Neither is
        // reached: no Principal sits at an address word.
        // Under the strict reading (chain-tx's `wallet_record`) its own
        // reader alone: a record that can't be `from`'s fails 0x1002, no
        // field (`policy::record_for_handler`).
        if crate::policy::fail_closed_only(&cx.params.rules) && crate::policy::holds_wallet_rules(&*s, &from)? {
            return Err(Fail::field(codes::PRINCIPAL_INACTIVE, 1));
        }
        let held = !own_way_out(&cx.params.rules, cx.header.key_type);
        if let Some(rec) = crate::policy::record_for_handler(&*s, &cx.params.rules, &from)? {
            // "Lists as a member" as the leaving rule (D242) reads it for
            // IDENTITY_REMOVE at step 9 (chain-tx
            // `envelope::self_removal_governed`): `Policy::member_index` over
            // the policy in force and its pending change, a change due by
            // the block's time in force (`policy::settled`).
            let rec = crate::policy::settled(rec, cx.block.time_ms)?;
            let names = |pol: &chain_tx::shared::Policy| pol.member_index(&a).is_some();
            if held && (names(&rec.policy) || rec.pending.as_ref().is_some_and(|x| names(&x.policy))) {
                return Err(Fail::Rule(chain_tx::codes::Reject::new(codes::POLICY_ON_MEMBER)));
            }
        }
    }
    super::membership::leave(s, cx, &from, &a)
}

/// Whether an exit whose entry 0 is of `key_type` skips check 3's refusal
/// (P61 "A contract wallet's delegate: rule version 19", "A contract
/// wallet's own way out", proposed): from rule version 19, a contract
/// wallet's own approval, keyType 3. Its delegate's keyType 24 and every
/// key's run check 3, and below rule version 19 a keyType-3 exit is held
/// as a key's is.
pub(crate) fn own_way_out(rules: &chain_tx::rules::Rules, key_type: u8) -> bool {
    rules.wallet_delegates() && key_type == chain_tx::approvals::KEY_TYPE_CONTRACT
}

/// The signing wallet of a delegation operation: principal zero's address
/// account, or a wallet bound to the principal. Step 5 lets no other
/// signer sign these operations.
fn signing_wallet(cx: &Cx<'_>) -> Result<[u8; 20], Fail> {
    match *cx.signer {
        Signer::PreIdentity { address } => Ok(address),
        Signer::Wallet { address } if cx.header.principal != ZERO32 => Ok(address),
        _ => Err(Fail::Stop(ExecError::Invariant("a delegation signed by no wallet past step 9"))),
    }
}

/// The manager test, check 1 of DELEGATION_MANAGER_SET and _REVOKE, at
/// block time `time_ms`: the appointment's expiry when wallet `m` is a
/// manager of (`scope`, `holder`) for `collection`, else `None` (0x2122,
/// field 2, in the handlers). In order:
/// 1. the 998 record for `collection`, then, only when it does not appoint
///    and `collection` is not every collection, the one for every
///    collection: it appoints when it is for all tokens, set on the chain
///    (an imported one never appoints) and its expiry is a term
///    (`identity_extras::term_ok`);
/// 2. with scope 1, once one appoints, the holder's Principal, an ACTIVE
///    PERSON;
/// 3. then whether the holder is protected: an AccountPolicy record, in
///    force or pending, on the holder's account (the identity's policy for
///    scope 1, the wallet's own rules on its ADDRESS account for scope 2)
///    or, with scope 2, on the identity the holder wallet's AddressBinding
///    names.
///
/// The test reads, in that order and no further than its answer needs,
/// the families `rv9Protection`'s vectors list.
pub fn manager_until<V: StateView + ?Sized>(
    s: &V,
    m: &[u8; 20],
    scope: u8,
    holder: &B32,
    collection: &[u8; 20],
    time_ms: u64,
) -> Result<Option<u64>, Fail> {
    let appointed = |c: [u8; 20]| -> Result<Option<u64>, Fail> {
        let k = DelegationKey {
            scope,
            holder: *holder,
            collection: c,
            delegate: *m,
            use_case: use_case::SUB_DELEGATION,
            all_tokens: 1,
            token_id: ZERO32,
        };
        Ok(delegations::get(s, &k)?
            .filter(|d| d.source != Delegation::IMPORTED)
            .map(|d| d.expiry)
            .filter(|e| term_ok(*e, time_ms)))
    };
    let mut until = appointed(*collection)?;
    if until.is_none() && *collection != ALL_COLLECTIONS {
        until = appointed(ALL_COLLECTIONS)?;
    }
    let Some(until) = until else { return Ok(None) };
    if scope == SCOPE_IDENTITY {
        let pr = typed::get::<Principal, _>(s, &keys::principal(holder))?;
        if pr.kind != Principal::PERSON || pr.status != Principal::ACTIVE {
            return Ok(None);
        }
    }
    // A protected holder: one with signing rules, an AccountPolicy record
    // on the holder's account (the identity's for scope 1, the wallet's own
    // ADDRESS account's for scope 2), in force or pending, or with scope 2
    // on the identity the holder wallet is bound to, since 1.14's readers
    // fold a bound wallet's own records into its identity's answer. No
    // manager acts for it, an appointment a thief made before the rules
    // came in included; it writes its delegations under its own rules.
    // Existence tests, nothing decoded, two at most, each counted in the
    // opWork at 5.4's size step for the record at its largest whether or
    // not it is read (`identity_extras::MANAGER_PROTECTION_TEST`); the
    // binding read takes the place of scope 1's Principal read.
    if records::exists(s, &keys::account_policy(holder))? {
        return Ok(None);
    }
    let bound = match (scope, word_address(holder)) {
        (SCOPE_ADDRESS, Some(w)) => crate::bindings::binding_of(s, &w)?,
        _ => None,
    };
    if let Some(b) = bound {
        if records::exists(s, &keys::account_policy(&b.principal_id))? {
            return Ok(None);
        }
    }
    Ok(Some(until))
}

/// Check 1 of the manager's two operations: the manager test
/// (`manager_until`) at the block's time, else 0x2122, field 2, the holder.
/// Returns the appointment's expiry.
fn check_manager(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    m: &[u8; 20],
    scope: u8,
    holder: &B32,
    collection: &[u8; 20],
) -> Result<u64, Fail> {
    manager_until(s, m, scope, holder, collection, cx.block.time_ms)?.ok_or(Fail::field(codes::NOT_MANAGER, 2))
}

/// DELEGATION_MANAGER_SET's handler.
pub fn manager_set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DelegationManagerSet) -> Result<(), Fail> {
    let m = signing_wallet(cx)?;
    let until = check_manager(&*s, cx, &m, o.scope, &o.holder, &o.collection)?;
    // 2. A4: the record's term, within the appointment's.
    if !term_ok(o.expiry, cx.block.time_ms) || o.expiry > until {
        return Err(Fail::field(codes::DELEGATION_TERM, 8));
    }
    let k = delegations::set_key(o.scope, o.holder, &o.record());
    let d = Delegation {
        expiry: o.expiry,
        source: Delegation::SET,
        set_height: cx.block.height,
        eth_block: 0,
        log_index: 0,
        set_by: m,
    };
    delegations::put(s, &k, &d)?;
    Ok(())
}

/// DELEGATION_MANAGER_REVOKE's handler.
pub fn manager_revoke(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DelegationRevoke) -> Result<(), Fail> {
    let m = signing_wallet(cx)?;
    check_manager(&*s, cx, &m, o.scope, &o.holder, &o.collection)?;
    remove_present(s, &delegations::revoke_key(o))
}

/// DELEGATION_RENOUNCE's handler.
pub fn renounce(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DelegationRevoke) -> Result<(), Fail> {
    let d = signing_wallet(cx)?;
    if d != o.delegate {
        return Err(Fail::Stop(ExecError::Invariant("a renounce by another than its delegate past step 6")));
    }
    remove_present(s, &delegations::revoke_key(o))
}

/// DELEGATION_SET's rules under the identity extras (A2), before its
/// write: `scope` and `holder` the record's (the signing wallet's, or the
/// identity's). A 997 needs scope 1 and `delegate` bound to `holder` at the
/// block (one read, metered as made), else 0x2124 field 2; any other use
/// case `expiry` a term, else 0x2123 field 6.
pub(crate) fn delegation_set_rules(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    scope: u8,
    holder: &B32,
    o: &DelegationSet,
) -> Result<(), Fail> {
    if o.use_case != use_case::PRIMARY_ADDRESS {
        if !term_ok(o.expiry, cx.block.time_ms) {
            return Err(Fail::field(codes::DELEGATION_TERM, 6));
        }
        return Ok(());
    }
    if scope != SCOPE_IDENTITY {
        return Err(Fail::field(codes::PRIMARY_NOT_BOUND, 2));
    }
    let b = crate::bindings::binding_of(s, &o.delegate)?;
    let p = cx.params.prices();
    cx.meter.add(if b.is_some() { p.read() } else { p.absent() })?;
    if b.is_none_or(|b| b.principal_id != *holder) {
        return Err(Fail::field(codes::PRIMARY_NOT_BOUND, 2));
    }
    Ok(())
}

/// The record at `k` and its two index records deleted, else 0x2120,
/// detail 0.
fn remove_present(s: &mut dyn StateWrite, k: &DelegationKey) -> Result<(), Fail> {
    if !records::exists(&*s, &k.record())? {
        return Err(Fail::field(codes::DELEGATION_ABSENT, 0));
    }
    delegations::remove(s, k)?;
    Ok(())
}

#[cfg(test)]
mod tests;
