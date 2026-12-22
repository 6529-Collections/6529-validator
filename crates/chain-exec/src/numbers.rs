//! Append-only numbers (CHAIN-SPEC §1.6, hook 5): a short name for an
//! object, assigned once per (kind, scope) in execution order, so a later
//! compact encoding can carry it in place of a 32-byte id.
//!
//! ```text
//! NumberCounter[kind, scope]       = (uint64 next)
//! NumberToId[kind, scope, number]  = (bytes32 id, uint64 assignedHeight)
//! IdToNumber[kind, scope, id]      = (uint64 number, uint64 assignedHeight)
//! ```
//!
//! The first number of each (kind, scope) is 1; 0 means none. A number is
//! for good: the three records are never deleted, and an id that has a
//! number keeps it, so a session key enrolled again keeps its number.

use chain_state::keys;
use chain_state::records::{self, read, uint, write};
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;
use chain_tx::schema::Value;

use crate::error::ExecError;

/// Number kinds of rule version 1 that this crate assigns.
pub mod kind {
    /// Scope zero. IDENTITY_CREATE creates the principal.
    pub const PRINCIPAL: u8 = 1;
    /// Scope zero. Genesis numbers $fake6529 1; the switch numbers $6529
    /// (3.6 step 5).
    pub const ASSET: u8 = 2;
    /// Scope zero, the id an address word. An address with no binding is
    /// first credited (CHAIN-SPEC 1.10: a proven address; a pending credit
    /// assigns none).
    pub const ADDRESS: u8 = 3;
    /// Scope zero. RATING_SET creates the REP category.
    pub const REP_CATEGORY: u8 = 4;
    /// Scope: the principal. An address binds to it: IDENTITY_CREATE's
    /// signing wallet first, then its other wallets ascending, later
    /// bindings in execution order.
    pub const BOUND_ADDRESS: u8 = 5;
    /// Scope: the principal. A grant enrolls the key.
    pub const SESSION_KEY: u8 = 6;
    /// Scope: the grantor. CAPABILITY_GRANT creates the grant.
    pub const GRANT: u8 = 7;
    /// Scope zero, rule version 7 (P61 1.15, 1.16): WAVE_CREATE,
    /// DECISION_CREATE and SUBMISSION_CREATE create them, and from rule
    /// version 17 SUBMISSION_EDIT's new entry; the waves import numbers its
    /// objects in the file's order.
    pub const WAVE: u8 = chain_tx::numbers::KIND_WAVE;
    pub const DECISION: u8 = chain_tx::numbers::KIND_DECISION;
    pub const ENTRY: u8 = chain_tx::numbers::KIND_ENTRY;
    /// Scope zero, the AI row (P61 1.17): PROVIDER_REGISTER
    /// numbers a provider's address word.
    pub const PROVIDER: u8 = chain_tx::numbers::KIND_PROVIDER;
    /// Scope zero, the model list (6529 AI's part A): an entry's first
    /// MODEL_REGISTER numbers its ID; listed again, it keeps its number.
    pub const MODEL: u8 = chain_tx::numbers::KIND_MODEL;
}

fn to_u64(v: u128) -> Result<u64, ExecError> {
    u64::try_from(v).map_err(|_| ExecError::Invariant("a number over 64 bits"))
}

/// The number `id` holds in (kind, scope), if any.
pub fn number_of<V: StateView + ?Sized>(view: &V, kind: u8, scope: &B32, id: &B32) -> Result<Option<u64>, ExecError> {
    let f = read(view, &keys::id_to_number(kind, scope, id))?;
    let n = to_u64(uint(keys::family::ID_TO_NUMBER, &f, "number").map_err(records::AccessError::Record)?)?;
    Ok((n != 0).then_some(n))
}

/// The number (kind, scope) gives next: 1 before the first.
pub fn next<V: StateView + ?Sized>(view: &V, kind: u8, scope: &B32) -> Result<u64, ExecError> {
    let f = read(view, &keys::number_counter(kind, scope))?;
    Ok(to_u64(uint(keys::family::NUMBER_COUNTER, &f, "next").map_err(records::AccessError::Record)?)?.max(1))
}

/// The id number `n` of (kind, scope) names; a number below `next` always
/// names one.
pub fn id_of<V: StateView + ?Sized>(view: &V, kind: u8, scope: &B32, n: u64) -> Result<B32, ExecError> {
    let f = read(view, &keys::number_to_id(kind, scope, n))?;
    records::field(keys::family::NUMBER_TO_ID, &f, "id")
        .map_err(records::AccessError::Record)?
        .as_b32()
        .ok_or(ExecError::Invariant("a number's id not 32 bytes"))
}

/// Gives `id` the next number of (kind, scope) at `height`, unless it has
/// one already; returns its number either way.
pub fn assign(s: &mut dyn StateWrite, kind: u8, scope: &B32, id: &B32, height: u64) -> Result<u64, ExecError> {
    if let Some(n) = number_of(&*s, kind, scope, id)? {
        return Ok(n);
    }
    let counter = keys::number_counter(kind, scope);
    let n = next(&*s, kind, scope)?;
    let after = n.checked_add(1).ok_or(ExecError::Invariant("a number counter past 2^64"))?;
    write(s, &keys::number_to_id(kind, scope, n), vec![Value::b32(id), Value::Uint(height.into())])?;
    write(s, &keys::id_to_number(kind, scope, id), vec![Value::Uint(n.into()), Value::Uint(height.into())])?;
    write(s, &counter, vec![Value::Uint(after.into())])?;
    Ok(n)
}

/// The records of number `n` of (kind, scope) for `id` at `height`,
/// written with no read: `NumberToId` and `IdToNumber`, not the counter.
/// The identity import's (1.14), whose gate guarantees both absent and
/// which writes each counter once a block itself.
pub fn write_blind(
    s: &mut dyn StateWrite,
    kind: u8,
    scope: &B32,
    id: &B32,
    n: u64,
    height: u64,
) -> Result<(), ExecError> {
    write(s, &keys::number_to_id(kind, scope, n), vec![Value::b32(id), Value::Uint(height.into())])?;
    write(s, &keys::id_to_number(kind, scope, id), vec![Value::Uint(n.into()), Value::Uint(height.into())])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;

    #[test]
    fn numbers_start_at_one_and_are_kept_for_good() {
        let mut s = State::new();
        let p = [1; 32];
        assert_eq!(number_of(&s, kind::GRANT, &p, &[9; 32]), Ok(None));
        assert_eq!(assign(&mut s, kind::GRANT, &p, &[9; 32], 5), Ok(1));
        assert_eq!(assign(&mut s, kind::GRANT, &p, &[8; 32], 6), Ok(2));
        // Again: the same number, nothing written.
        let before = s.roots();
        assert_eq!(assign(&mut s, kind::GRANT, &p, &[9; 32], 7), Ok(1));
        assert_eq!(s.roots(), before);
        // Another scope or kind counts on its own.
        assert_eq!(assign(&mut s, kind::GRANT, &[2; 32], &[9; 32], 7), Ok(1));
        assert_eq!(assign(&mut s, kind::SESSION_KEY, &p, &[9; 32], 7), Ok(1));
        // The records: both directions and the counter.
        let f = read(&s, &keys::number_to_id(kind::GRANT, &p, 2)).unwrap();
        assert_eq!(f, vec![Value::b32(&[8; 32]), Value::Uint(6)]);
        let f = read(&s, &keys::id_to_number(kind::GRANT, &p, &[9; 32])).unwrap();
        assert_eq!(f, vec![Value::Uint(1), Value::Uint(5)]);
        let f = read(&s, &keys::number_counter(kind::GRANT, &p)).unwrap();
        assert_eq!(f, vec![Value::Uint(3)]);
        assert_eq!(next(&s, kind::GRANT, &p), Ok(3));
        assert_eq!(next(&s, kind::BOUND_ADDRESS, &p), Ok(1), "none yet");
        assert_eq!(id_of(&s, kind::GRANT, &p, 2), Ok([8; 32]));
    }
}
