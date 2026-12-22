//! Nonces (CHAIN-SPEC §1.7, P31 §3).
//!
//! - A namespace is (principal, keyId, lane), lanes 0 to 15. Before an
//!   identity exists, a wallet's namespace is (zero, its address word,
//!   lane).
//! - Its next nonce is its Nonce record, or the principal's `nonceFloor`
//!   when there is none (zero for a new principal and for principal zero).
//! - A transaction is admissible only with that nonce (0x0301). Execution,
//!   success or failure, sets next to nonce + 1; an inadmissible
//!   transaction uses nothing. Header rule 7 refuses nonce 2^64 - 1, so
//!   next always fits.
//! - NONCE_SKIP moves next forward by 1 to 2^20, compared as exact
//!   integers; a skip to 2^64 - 1 closes the namespace for good. Ruling
//!   (spec lane, 2026-11-08): that skip keeps the 2^20 range too, so it is
//!   open only to a namespace whose next is within 2^20 of the top.
//! - The mempool holds `next <= nonce < next + nonceWindow`: 16 nonces,
//!   next included (Ruling (spec lane, 2026-11-08)). A nonce below
//!   next is 0x0301; one at `next + 16` or past it 0x0381. That is never a
//!   block verdict.
//!
//! A session key's record keeps a bit per lane that has a Nonce record
//! (`lanesUsed`), so its namespaces can be folded into the principal's
//! floor once it is revoked (NAMESPACE_CLEANUP).

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::Admitted;
use chain_tx::hash::{B32, ZERO32};

use crate::error::{ExecError, Fail};
use crate::typed::{self, Nonce, Principal, SessionKey};

/// Lanes per key.
pub const LANES: u32 = 16;

/// The furthest NONCE_SKIP moves next: 2^20.
pub const SKIP_MAX: u64 = 1 << 20;

/// The namespace's next nonce: its record, or the principal's floor.
pub fn expected<V: StateView + ?Sized>(view: &V, principal: &B32, key_id: &B32, lane: u32) -> Result<u64, ExecError> {
    let k = keys::nonce(principal, key_id, lane);
    if records::exists(view, &k)? {
        return Ok(typed::get::<Nonce, _>(view, &k)?.next);
    }
    if *principal == ZERO32 {
        return Ok(0);
    }
    Ok(typed::get::<Principal, _>(view, &keys::principal(principal))?.nonce_floor)
}

/// The namespace `a` spends (CHAIN-SPEC 1.7): chain-tx's
/// `Admitted::nonce_namespace`, (account, 0, lane) for a shared account,
/// whoever signs first, and (principal, entry 0's keyId, lane) otherwise.
pub fn namespace<V: StateView + ?Sized>(view: &V, a: &Admitted) -> Result<(B32, B32, u32), ExecError> {
    let p = a.tx.header.principal;
    let shared = p != ZERO32 && typed::get::<Principal, _>(view, &keys::principal(&p))?.kind == Principal::SHARED;
    Ok(a.nonce_namespace(shared))
}

/// Step 9's nonce check: the header's nonce is its namespace's next
/// (0x0301, naming header field 7).
pub fn check<V: StateView + ?Sized>(view: &V, a: &Admitted) -> Result<(), Fail> {
    let (p, key_id, lane) = namespace(view, a)?;
    check_in(view, &p, &key_id, lane, a.tx.header.nonce)
}

/// The nonce check in namespace (principal, key_id, lane): a shared
/// account's is (account, 0, lane) whoever signs first (CHAIN-SPEC 1.9).
pub fn check_in<V: StateView + ?Sized>(
    view: &V,
    principal: &B32,
    key_id: &B32,
    lane: u32,
    nonce: u64,
) -> Result<(), Fail> {
    if nonce != expected(view, principal, key_id, lane)? {
        return Err(Fail::Rule(Reject::header(codes::NONCE, 7)));
    }
    Ok(())
}

/// Sets a namespace's next. When `SessionKey[p, keyId]` exists, the
/// lane's bit is set in its `lanesUsed`, so the record is found again when
/// the key's namespaces are folded. Setting the bit never adds state
/// bytes: `lanesUsed` is a fixed-width field of a record that already
/// exists.
///
/// Ruling (spec lane, 2026-11-08): every Nonce write in (p, keyId, lane),
/// where keyId is a SessionKey of p, sets the lane's bit: the envelope's,
/// and a NONCE_SKIP's whoever signs it. CAPABILITY_GRANT refuses a
/// keyType-1 key at an address bound to p, so a new session key never
/// shares a bound wallet's namespaces. 5.7 can bind the key's address to
/// p later, and the wallet then signs in the key's namespaces (CHAIN-SPEC
/// 5.5, "A session key whose address binds later"): its writes set the
/// key's bits as the key's own do, so the key's GRANT_END or
/// NAMESPACE_CLEANUP deletes them and raises `nonceFloor` to their `next`
/// (5.8). The wallet's next nonce is then `nonceFloor`, never below its
/// last, so no nonce is used twice (the vectors' `handlers`, from "5.7
/// binds K2's address to P").
pub fn set_next(s: &mut dyn StateWrite, principal: &B32, key_id: &B32, lane: u32, next: u64) -> Result<(), ExecError> {
    if lane >= LANES {
        return Err(ExecError::Invariant("a nonce lane above 15"));
    }
    typed::put(s, &keys::nonce(principal, key_id, lane), &Nonce { next })?;
    if *principal == ZERO32 {
        return Ok(());
    }
    let sk = keys::session_key(principal, key_id);
    if records::exists(&*s, &sk)? {
        let mut k = typed::get::<SessionKey, _>(&*s, &sk)?;
        let bit = 1u16 << lane;
        if k.lanes_used & bit == 0 {
            k.lanes_used |= bit;
            typed::put(s, &sk, &k)?;
        }
    }
    Ok(())
}

/// The envelope's use of the nonce: next = nonce + 1, in `a`'s namespace.
pub fn consume(s: &mut dyn StateWrite, a: &Admitted) -> Result<(), ExecError> {
    let (p, key_id, lane) = namespace(&*s, a)?;
    consume_in(s, &p, &key_id, lane, a.tx.header.nonce)
}

/// Uses `nonce` in namespace (principal, key_id, lane).
pub fn consume_in(
    s: &mut dyn StateWrite,
    principal: &B32,
    key_id: &B32,
    lane: u32,
    nonce: u64,
) -> Result<(), ExecError> {
    let next = nonce.checked_add(1).ok_or(ExecError::Invariant("nonce 2^64 - 1 past header rule 7"))?;
    set_next(s, principal, key_id, lane, next)
}

/// NONCE_SKIP's range: `next < new_next <= next + 2^20`, exactly, so a
/// skip near the top of the range neither wraps nor fails. A skip to
/// 2^64 - 1 is no exception (Ruling (spec lane, 2026-11-08)).
pub fn skip_in_range(next: u64, new_next: u64) -> bool {
    next < new_next && u128::from(new_next) <= u128::from(next) + u128::from(SKIP_MAX)
}

/// The mempool's window: `next` to `next + window - 1`, compared exactly.
pub fn mempool_window(next: u64, nonce: u64, window: u16) -> Result<(), Reject> {
    if nonce < next {
        return Err(Reject::header(codes::NONCE, 7));
    }
    if u128::from(nonce) >= u128::from(next) + u128::from(window) {
        return Err(Reject::header(codes::NONCE_WINDOW, 7));
    }
    Ok(())
}

/// The mempool's nonce check against the state a transaction would run
/// on, in `a`'s namespace. Not consensus: a node's own choice of what to
/// hold.
pub fn mempool_check<V: StateView + ?Sized>(view: &V, a: &Admitted, window: u16) -> Result<(), Fail> {
    let (p, key_id, lane) = namespace(view, a)?;
    let next = expected(view, &p, &key_id, lane)?;
    Ok(mempool_window(next, a.tx.header.nonce, window)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::{Overlay, State};

    const P: B32 = [0xa1; 32];
    const K: B32 = [0x5a; 32];

    fn with_floor(floor: u64) -> State {
        let mut s = State::new();
        let p = Principal { kind: 1, status: 1, nonce_floor: floor, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &p).unwrap();
        s
    }

    /// An admitted transaction of `principal` signed by `key_id`, its
    /// nonce `nonce` on `lane`.
    fn header(principal: B32, key_id: B32, lane: u32, nonce: u64) -> Admitted {
        use chain_tx::ops::Op;
        let h = chain_tx::header::TxHeader { principal, key_id, nonce_lane: lane, nonce, ..Default::default() };
        let op = Op::IdentityKeep;
        let body = op.to_value();
        let tx = chain_tx::envelope::SignedTx {
            network_id: [0; 32],
            header: h,
            op_type: op.code(),
            op_version: 1,
            body,
            signatures: vec![],
        };
        Admitted { tx, op, tx_id: [0; 32], size: 0 }
    }

    #[test]
    fn a_shared_accounts_namespace_is_its_own_whoever_signs() {
        // CHAIN-SPEC 1.7 and 1.9: (account, 0, lane) for a shared account,
        // whichever member signs first; (principal, keyId, lane) for an
        // identity.
        let mut s = with_floor(0);
        let sa: B32 = [0x5a; 32];
        let acct = Principal { kind: Principal::SHARED, status: 1, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&sa), &acct).unwrap();
        let (m1, m2): (B32, B32) = ([0x11; 32], [0x22; 32]);
        assert_eq!(namespace(&s, &header(sa, m1, 2, 0)), Ok((sa, ZERO32, 2)));
        assert_eq!(namespace(&s, &header(P, m1, 2, 0)), Ok((P, m1, 2)));
        let mut o = Overlay::new(&s);
        consume(&mut o, &header(sa, m1, 2, 0)).unwrap();
        assert_eq!(o.diff().keys().cloned().collect::<Vec<_>>(), vec![keys::nonce(&sa, &ZERO32, 2)]);
        // The other member's next is the account's.
        assert_eq!(check(&o, &header(sa, m2, 2, 1)), Ok(()));
        assert_eq!(check(&o, &header(sa, m2, 2, 0)), Err(Fail::Rule(Reject::header(codes::NONCE, 7))));
        assert_eq!(mempool_check(&o, &header(sa, m2, 2, 1), 16), Ok(()));
        assert_eq!(mempool_check(&o, &header(sa, m2, 2, 0), 16), Err(Fail::Rule(Reject::header(codes::NONCE, 7))));
    }

    #[test]
    fn an_absent_record_reads_as_the_floor() {
        let mut s = with_floor(7);
        assert_eq!(expected(&s, &P, &K, 3), Ok(7));
        assert_eq!(expected(&s, &[0xb1; 32], &K, 3), Ok(0), "a principal with no record");
        assert_eq!(expected(&s, &ZERO32, &K, 3), Ok(0), "principal zero");
        // A record wins over the floor, below it too.
        typed::put(&mut s, &keys::nonce(&P, &K, 3), &Nonce { next: 2 }).unwrap();
        assert_eq!(expected(&s, &P, &K, 3), Ok(2));
        assert_eq!(expected(&s, &P, &K, 4), Ok(7), "lanes are separate");
    }

    #[test]
    fn only_the_next_nonce_is_admitted() {
        let s = with_floor(5);
        assert_eq!(check(&s, &header(P, K, 0, 5)), Ok(()));
        for n in [4, 6, u64::MAX] {
            assert_eq!(check(&s, &header(P, K, 0, n)), Err(Fail::Rule(Reject::header(codes::NONCE, 7))), "{n}");
        }
    }

    #[test]
    fn consuming_sets_next_and_marks_a_session_keys_lane() {
        let mut s = with_floor(0);
        let sk = SessionKey { key_type: 2, status: SessionKey::ACTIVE, grant_id: [6; 32], ..SessionKey::default() };
        typed::put(&mut s, &keys::session_key(&P, &K), &sk).unwrap();
        let mut o = Overlay::new(&s);
        consume(&mut o, &header(P, K, 3, 0)).unwrap();
        consume(&mut o, &header(P, K, 15, 0)).unwrap();
        assert_eq!(expected(&o, &P, &K, 3), Ok(1));
        let after = typed::get::<SessionKey, _>(&o, &keys::session_key(&P, &K)).unwrap();
        assert_eq!(after.lanes_used, (1 << 3) | (1 << 15));
        // A wallet has no SessionKey record: only its Nonce is written.
        let w: B32 = chain_tx::hash::address_word(&[0xa1; 20]);
        let mut o = Overlay::new(&s);
        consume(&mut o, &header(P, w, 0, 0)).unwrap();
        assert_eq!(o.diff().len(), 1);
        // Principal zero: only the Nonce record.
        let mut o = Overlay::new(&s);
        consume(&mut o, &header(ZERO32, w, 2, 0)).unwrap();
        assert_eq!(o.diff().keys().cloned().collect::<Vec<_>>(), vec![keys::nonce(&ZERO32, &w, 2)]);
        // The last usable nonce leaves the namespace at 2^64 - 1.
        let mut o = Overlay::new(&s);
        consume(&mut o, &header(P, w, 0, u64::MAX - 1)).unwrap();
        assert_eq!(expected(&o, &P, &w, 0), Ok(u64::MAX));
        assert!(consume(&mut o, &header(P, w, 0, u64::MAX)).is_err());
        assert!(set_next(&mut o, &P, &w, 16, 1).is_err(), "no lane 16");
    }

    #[test]
    fn skips_compare_exactly() {
        assert!(!skip_in_range(20, 20));
        assert!(skip_in_range(20, 21));
        assert!(skip_in_range(20, 20 + SKIP_MAX));
        assert!(!skip_in_range(20, 21 + SKIP_MAX));
        assert!(!skip_in_range(20, 5));
        // Near the top: next + 2^20 passes 2^64 - 1, and the skip to the
        // top still passes.
        let top = u64::MAX;
        assert!(skip_in_range(top - 5, top));
        assert!(!skip_in_range(top, top), "a closed namespace stays closed");
        // Ruling (spec lane, 2026-11-08): closing takes the 2^20 range too.
        assert!(skip_in_range(top - SKIP_MAX, top));
        assert!(!skip_in_range(top - SKIP_MAX - 1, top));
    }

    #[test]
    fn the_window_is_16_nonces_from_next() {
        // Ruling (spec lane, 2026-11-08): next + 15 is held, next + 16 is 0x0381.
        assert_eq!(mempool_window(100, 115, 16), Ok(()));
        assert_eq!(mempool_window(100, 116, 16), Err(Reject::header(codes::NONCE_WINDOW, 7)));
        assert_eq!(mempool_window(100, 100, 16), Ok(()), "next itself is one of the 16");
    }

    #[test]
    fn the_mempool_window() {
        assert_eq!(mempool_window(5, 4, 16), Err(Reject::header(codes::NONCE, 7)));
        assert_eq!(mempool_window(5, 5, 16), Ok(()));
        assert_eq!(mempool_window(5, 20, 16), Ok(()));
        assert_eq!(mempool_window(5, 21, 16), Err(Reject::header(codes::NONCE_WINDOW, 7)));
        // Near the top the window passes 2^64 - 1 without wrapping.
        assert_eq!(mempool_window(u64::MAX - 3, u64::MAX - 1, 16), Ok(()));
        let s = with_floor(9);
        assert_eq!(mempool_check(&s, &header(P, K, 1, 24), 16), Ok(()));
        assert_eq!(
            mempool_check(&s, &header(P, K, 1, 25), 16),
            Err(Fail::Rule(Reject::header(codes::NONCE_WINDOW, 7)))
        );
    }
}
