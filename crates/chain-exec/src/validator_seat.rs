//! The identity's validator seat (rule version 12; P61 "Identity
//! validator seat: rule version 12"; chain-tx's `validator_seat`): an
//! identity with a policy names the account that may hold its cluster's
//! seat at the roster fix.
//!
//! - `set`: VALIDATOR_SEAT_SET's handler. Its checks, in order: p a PERSON
//!   with an AccountPolicy record (0x2213 SEAT_NEEDS_POLICY, field 0); a
//!   named account bound to p (0x2111 NOT_IN_IDENTITY, field 1); a request
//!   that changes the seat (0x100C NO_CHANGE, field 1). Step 9 has judged
//!   its signers by p's POLICY rule, the policy in force (an identity's
//!   AccountPolicy always holds one: a first policy comes into force at
//!   once, and under the identity control rule a first policy that waits
//!   writes no record until it applies). Step 9 has refused a p that is
//!   not ACTIVE. Its reads are its opWork's (`work::seat_op_work`).
//! - `unbound`: native membership's unbinding of w from p deletes
//!   ValidatorSeat[p] when its account is w, or when 1.9's unbinding rule
//!   has just deleted p's AccountPolicy (`membership::unbind_under`,
//!   IDENTITY_REMOVE at once and at its CONTROL_DUE alike). So a seat is
//!   only ever named for a wallet bound to p under a policy.
//! - `gone`: a merge's step 3 deletes q's seat with q's AccountPolicy
//!   (5.7, `bindings::merge`).
//! - `of`: the record, for the roster fix and the API.
//!
//! The roster fix's seat from rule version 12 (8.1's step 3) is
//! `consensus::roster::cid_verdict`, the one copy of the rule, which the fix
//! (`cid_seats_named`) and the API's reasons (`seat_reason`) share; it reads
//! this record through `seat_identity`.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes;
use chain_tx::hash::{address_word, B32};
use chain_tx::validator_seat::ValidatorSeatSet;

use crate::error::{ExecError, Fail};
use crate::handlers::Cx;
use crate::typed::{self, Principal, ValidatorSeat};

/// `ValidatorSeat[p]`, if p names one.
pub fn of<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<Option<ValidatorSeat>, ExecError> {
    let k = keys::validator_seat(p);
    records::exists(view, &k)?.then(|| typed::get::<ValidatorSeat, _>(view, &k)).transpose()
}

/// VALIDATOR_SEAT_SET (0x0141): the module's checks, then `ValidatorSeat[p]
/// = (account, the block's height)`, or its deletion for zero.
pub fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ValidatorSeatSet) -> Result<(), Fail> {
    let p = cx.header.principal;
    // 1. A PERSON with a policy: one wallet alone can't name a seat.
    let pk = keys::principal(&p);
    let person = records::exists(&*s, &pk)? && typed::get::<Principal, _>(&*s, &pk)?.kind == Principal::PERSON;
    if !person || !records::exists(&*s, &keys::account_policy(&p))? {
        return Err(Fail::field(codes::SEAT_NEEDS_POLICY, 0));
    }
    // 2. The named account is a wallet bound to p.
    if !o.clears() {
        let w = o.wallet().ok_or(ExecError::Invariant("a VALIDATOR_SEAT_SET account step 6 let through"))?;
        if crate::bindings::binding_of(&*s, &w)?.is_none_or(|b| b.principal_id != p) {
            return Err(Fail::field(codes::NOT_IN_IDENTITY, 1));
        }
    }
    // 3. A change.
    let k = keys::validator_seat(&p);
    let now = of(&*s, &p)?;
    if now.as_ref().map(|v| v.account) == (!o.clears()).then_some(o.account) {
        return Err(Fail::field(codes::NO_CHANGE, 1));
    }
    if o.clears() {
        records::remove(s, &k)?;
    } else {
        typed::put(s, &k, &ValidatorSeat { account: o.account, set_height: cx.block.height })?;
    }
    Ok(())
}

/// Native membership's unbinding of `w` from `p` under the validator seat:
/// reads ValidatorSeat[p] and deletes it when its account is w or when
/// `policy_gone`, 1.9's unbinding rule having just deleted p's
/// AccountPolicy. Returns the reads it made (`work::SEAT_UNBIND_READS`),
/// which the caller charges at the read price.
pub fn unbound(s: &mut dyn StateWrite, p: &B32, w: &[u8; 20], policy_gone: bool) -> Result<u64, ExecError> {
    if let Some(seat) = of(&*s, p)? {
        if policy_gone || seat.account == address_word(w) {
            records::remove(s, &keys::validator_seat(p))?;
        }
    }
    Ok(chain_tx::work::SEAT_UNBIND_READS)
}

/// A merge's step 3 (5.7): q's seat goes with q's AccountPolicy, since q no
/// longer acts. No rule set before the validator seat's writes the record,
/// so there it finds none. Returns whether it deleted one, which the unit
/// prices (`merge::work::SEAT_DELETE`).
pub fn gone(s: &mut dyn StateWrite, q: &B32) -> Result<bool, ExecError> {
    let k = keys::validator_seat(q);
    let had = records::exists(&*s, &k)?;
    if had {
        records::remove(s, &k)?;
    }
    Ok(had)
}
