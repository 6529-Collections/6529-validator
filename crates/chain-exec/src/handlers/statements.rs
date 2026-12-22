//! PROFILE_STATEMENT_SET (0x0131) and PROFILE_STATEMENT_REMOVE (0x0132):
//! the profile statements (D192; chain-tx's `statements`).
//!
//! Signed by a bound wallet, or by a session key whose grant lists the
//! operation. A slot holds one statement, `Statement[(p, statementId)]`,
//! `statementId` the slot's `DerivedId(p, slot, 0x0106)`; a stored one has
//! version 1 or more, so an empty slot reads as version 0. Types 0x8000 to
//! 0xFFFF are the wallet-only class: a session key neither sets one (step
//! 6's check 2.1) nor overwrites or removes a slot that holds one (check
//! 4.1 here).
//!
//! PROFILE_STATEMENT_SET:
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 4.1 | a session key signs, and the slot's stored `type` is of the wallet-only class | 0x1004, field 1 |
//! | 4 | the slot's version, 0 if empty, equals `expectedVersion` | 0x1001, field 2 |
//! | 4 | `type` or `contentHash` differs from the stored one | 0x100C, field 4 |
//!
//! Effect: `Statement[(p, statementId)] = (type, expectedVersion + 1,
//! contentHash, setBy)`, `setBy` 1 when a bound wallet signed and 2 when a
//! session key did. Each SET writes it anew, so it names the signer of the
//! version the slot holds; a client shows a statement a key set as the
//! device's, not the wallet's. A SET that changes neither `type` nor
//! `contentHash` is NO_CHANGE whoever signs it: the signer alone is no
//! change.
//!
//! PROFILE_STATEMENT_REMOVE:
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 4 | the slot holds a statement | 0x1002, field 1 |
//! | 4.1 | a session key signs, and the stored `type` is of the wallet-only class | 0x1004, field 1 |
//! | 4 | its version equals `expectedVersion` | 0x1001, field 2 |
//!
//! Effect: the record is deleted; the transaction in history is the
//! tombstone. A later SET of the slot starts again at version 1, and the
//! nonce stops an old signed SET from being replayed.
//!
//! No money moves. Neither checks a grant's scopes: the catalogue gives
//! them no 0x1005, and a key's grant lists them for its principal's own
//! profile.

use chain_state::keys;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::statements::{is_wallet_only, statement_id, ProfileStatementRemove, ProfileStatementSet};

use super::Cx;
use crate::error::{ExecError, Fail};
use crate::typed::{self, Statement};

/// The key of p's statement in `slot`.
fn key(cx: &Cx<'_>, slot: u8) -> Vec<u8> {
    let p = &cx.header.principal;
    keys::statement(p, &statement_id(p, slot))
}

/// Check 4.1: a session key (an `authRef` present) over a statement of
/// the wallet-only class fails 0x1004, field 1. A limited key cannot
/// overwrite or remove a statement only a wallet could set.
fn check_limited_key(cx: &Cx<'_>, stored: &Statement) -> Result<(), Fail> {
    if cx.header.is_session_key() && is_wallet_only(stored.statement_type) {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    Ok(())
}

pub fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProfileStatementSet) -> Result<(), Fail> {
    let k = key(cx, o.slot);
    let old = typed::get::<Statement, _>(&*s, &k)?;
    check_limited_key(cx, &old)?;
    if old.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    // An empty slot reads type zero, which step 6 refuses as a new type,
    // so its first statement always differs.
    if (old.statement_type, old.content_hash) == (o.statement_type, o.content_hash) {
        return Err(Fail::field(codes::NO_CHANGE, 4));
    }
    // Step 6 holds expectedVersion to 2^32 - 2, so the next version exists.
    let version = o.expected_version.checked_add(1).ok_or(ExecError::Invariant("a statement version past 2^32 - 1"))?;
    let new = Statement { statement_type: o.statement_type, version, content_hash: o.content_hash, set_by: set_by(cx) };
    typed::put(s, &k, &new)?;
    Ok(())
}

/// `setBy` for the SET's signer: 2 for a session key (an `authRef`
/// present, keyType 1 or 2), 1 for a bound wallet, the only other signer
/// step 9 lets through.
fn set_by(cx: &Cx<'_>) -> u8 {
    if cx.header.is_session_key() {
        Statement::BY_SESSION_KEY
    } else {
        Statement::BY_WALLET
    }
}

pub fn remove(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProfileStatementRemove) -> Result<(), Fail> {
    let k = key(cx, o.slot);
    let old = typed::get::<Statement, _>(&*s, &k)?;
    if old.version == 0 {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    check_limited_key(cx, &old)?;
    if old.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    // An all-zero record is deleted (`typed::put`).
    typed::put(s, &k, &Statement::default())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::Params;
    use crate::signer::Signer;
    use crate::typed::Capability;
    use chain_state::state::StateView;
    use chain_state::{records, Overlay, State};
    use chain_tx::hash::B32;
    use chain_tx::header::TxHeader;
    use chain_tx::ops::code;
    use chain_tx::statements::MAX_EXPECTED_VERSION;

    const H1: B32 = [0xc1; 32];
    const H2: B32 = [0xc2; 32];
    /// A profile type and a wallet-only one.
    const BIO: u16 = 0x0001;
    const VERIFIED: u16 = 0x8001;
    /// setBy's two values.
    const W: u8 = Statement::BY_WALLET;
    const K: u8 = Statement::BY_SESSION_KEY;

    fn st(slot: u8, expected_version: u32, statement_type: u16, content_hash: B32) -> ProfileStatementSet {
        ProfileStatementSet { slot, expected_version, statement_type, content_hash }
    }

    fn rm(slot: u8, expected_version: u32) -> ProfileStatementRemove {
        ProfileStatementRemove { slot, expected_version }
    }

    /// A stored record.
    fn rec(statement_type: u16, version: u32, content_hash: B32, set_by: u8) -> Statement {
        Statement { statement_type, version, content_hash, set_by }
    }

    fn stored(s: &dyn StateView, p: &B32, slot: u8) -> Statement {
        typed::get::<Statement, _>(s, &keys::statement(p, &statement_id(p, slot))).unwrap()
    }

    /// The testkit's state with P's statements in the slots given.
    fn state_with(slots: &[(u8, Statement)]) -> State {
        let mut s = state();
        for (slot, r) in slots {
            typed::put(&mut s, &keys::statement(&P, &statement_id(&P, *slot)), r).unwrap();
        }
        s
    }

    fn params() -> Params {
        Params::with_later_ops()
    }

    /// A session key whose grant lists both operations.
    fn listed() -> Signer {
        session(Capability { ops: vec![code::PROFILE_STATEMENT_SET, code::PROFILE_STATEMENT_REMOVE], ..live_grant() })
    }

    #[test]
    fn a_first_statement_then_its_revisions() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), params());
        let mut o = Overlay::new(&s);
        set(&mut o, &cx(&h, &w, &p), &st(5, 0, BIO, H1)).unwrap();
        assert_eq!(stored(&o, &P, 5), rec(BIO, 1, H1, W));
        // Its key: (p, DerivedId(p, 5, 0x0106)).
        let k = keys::statement(&P, &chain_tx::ids::derived_id(&P, 5, 0x0106));
        assert!(records::exists(&o, &k).unwrap());
        // A new document, then a new type with the same document: each a
        // change.
        set(&mut o, &cx(&h, &w, &p), &st(5, 1, BIO, H2)).unwrap();
        set(&mut o, &cx(&h, &w, &p), &st(5, 2, VERIFIED, H2)).unwrap();
        assert_eq!(stored(&o, &P, 5), rec(VERIFIED, 3, H2, W));
        // Other slots and other principals are apart.
        assert_eq!(stored(&o, &P, 4), Statement::default());
        assert_eq!(stored(&o, &[0xa2; 32], 5), Statement::default());
        set(&mut o, &cx(&h, &w, &p), &st(64, 0, BIO, H1)).unwrap();
        assert_eq!((stored(&o, &P, 64).version, stored(&o, &P, 5).version), (1, 3));
    }

    #[test]
    fn set_checks_in_order() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), params());
        let mut o = Overlay::new(&s);
        // 4: the version, 0 for an empty slot.
        assert_eq!(set(&mut o, &cx(&h, &w, &p), &st(1, 1, BIO, H1)), Err(Fail::field(codes::STALE_VERSION, 2)));
        set(&mut o, &cx(&h, &w, &p), &st(1, 0, BIO, H1)).unwrap();
        // A stale version, even with an unchanged statement: the version
        // first.
        assert_eq!(set(&mut o, &cx(&h, &w, &p), &st(1, 0, BIO, H1)), Err(Fail::field(codes::STALE_VERSION, 2)));
        assert_eq!(set(&mut o, &cx(&h, &w, &p), &st(1, 2, BIO, H2)), Err(Fail::field(codes::STALE_VERSION, 2)));
        // 4: no change, naming field 4.
        assert_eq!(set(&mut o, &cx(&h, &w, &p), &st(1, 1, BIO, H1)), Err(Fail::field(codes::NO_CHANGE, 4)));
        assert_eq!(stored(&o, &P, 1), rec(BIO, 1, H1, W));
    }

    /// setBy names the signer of the version the slot holds: 1 for a bound
    /// wallet, 2 for a session key of either key type, written anew by each
    /// SET. The signer alone is no change.
    #[test]
    fn set_by_names_each_versions_signer() {
        let s = state();
        let p = params();
        let (h, w) = (wallet_header(), wallet());
        let (sh, k) = (session_header(), listed());
        let mut o = Overlay::new(&s);
        set(&mut o, &cx(&sh, &k, &p), &st(1, 0, BIO, H1)).unwrap();
        assert_eq!(stored(&o, &P, 1), rec(BIO, 1, H1, K), "a session key's first statement");
        set(&mut o, &cx(&h, &w, &p), &st(1, 1, BIO, H2)).unwrap();
        assert_eq!(stored(&o, &P, 1), rec(BIO, 2, H2, W), "the wallet's revision rewrites it");
        set(&mut o, &cx(&sh, &k, &p), &st(1, 2, BIO, H1)).unwrap();
        assert_eq!(stored(&o, &P, 1), rec(BIO, 3, H1, K), "and the key's again");
        // The same type and commitment under the other signer: NO_CHANGE,
        // and setBy stays.
        assert_eq!(set(&mut o, &cx(&h, &w, &p), &st(1, 3, BIO, H1)), Err(Fail::field(codes::NO_CHANGE, 4)));
        assert_eq!(stored(&o, &P, 1).set_by, K);
        // A secp256k1 session key (keyType 1 with an authRef) is a key too.
        let secp = TxHeader { key_type: 1, auth_ref: GRANT, ..wallet_header() };
        set(&mut o, &cx(&secp, &k, &p), &st(2, 0, BIO, H1)).unwrap();
        assert_eq!(stored(&o, &P, 2), rec(BIO, 1, H1, K));
        // A wallet-only statement is always the wallet's.
        set(&mut o, &cx(&h, &w, &p), &st(3, 0, VERIFIED, H1)).unwrap();
        assert_eq!(stored(&o, &P, 3), rec(VERIFIED, 1, H1, W));
    }

    #[test]
    fn the_last_version() {
        let top = MAX_EXPECTED_VERSION;
        let s = state_with(&[(2, rec(BIO, top, H1, K))]);
        let (h, w, p) = (wallet_header(), wallet(), params());
        let mut o = Overlay::new(&s);
        set(&mut o, &cx(&h, &w, &p), &st(2, top, BIO, H2)).unwrap();
        assert_eq!(stored(&o, &P, 2), rec(BIO, u32::MAX, H2, W));
        // Step 6 refuses any SET of it now; REMOVE still takes it.
        remove(&mut o, &cx(&h, &w, &p), &rm(2, u32::MAX)).unwrap();
        assert_eq!(stored(&o, &P, 2), Statement::default());
    }

    #[test]
    fn a_session_key_over_a_wallet_only_slot() {
        let s = state_with(&[(3, rec(VERIFIED, 2, H1, W)), (4, rec(BIO, 2, H1, W))]);
        let (sh, k, p) = (session_header(), listed(), params());
        let mut o = Overlay::new(&s);
        let limited = Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
        // SET: 4.1 before the version and the no-change test, whatever the
        // new type's class.
        assert_eq!(set(&mut o, &cx(&sh, &k, &p), &st(3, 2, BIO, H2)), limited);
        assert_eq!(set(&mut o, &cx(&sh, &k, &p), &st(3, 9, BIO, H2)), limited, "before the version");
        assert_eq!(set(&mut o, &cx(&sh, &k, &p), &st(3, 2, VERIFIED, H1)), limited, "before no change");
        // REMOVE: after the record is found, before the version.
        assert_eq!(remove(&mut o, &cx(&sh, &k, &p), &rm(3, 2)), limited);
        assert_eq!(remove(&mut o, &cx(&sh, &k, &p), &rm(3, 9)), limited, "before the version");
        assert_eq!(stored(&o, &P, 3), rec(VERIFIED, 2, H1, W), "untouched");
        // A profile-class slot is the key's to revise and remove.
        set(&mut o, &cx(&sh, &k, &p), &st(4, 2, BIO, H2)).unwrap();
        assert_eq!(stored(&o, &P, 4), rec(BIO, 3, H2, K));
        remove(&mut o, &cx(&sh, &k, &p), &rm(4, 3)).unwrap();
        assert_eq!(stored(&o, &P, 4), Statement::default());
        // An empty slot holds no wallet-only type: the key sets profile
        // content there (step 6 keeps it from a wallet-only type).
        set(&mut o, &cx(&sh, &k, &p), &st(7, 0, BIO, H1)).unwrap();
        // A secp256k1 session key (keyType 1 with an authRef) is one too.
        let secp = TxHeader { key_type: 1, auth_ref: GRANT, ..wallet_header() };
        assert_eq!(remove(&mut o, &cx(&secp, &k, &p), &rm(3, 2)), limited);
        // The wallet revises and removes the wallet-only slot.
        let (h, w) = (wallet_header(), wallet());
        set(&mut o, &cx(&h, &w, &p), &st(3, 2, VERIFIED, H2)).unwrap();
        remove(&mut o, &cx(&h, &w, &p), &rm(3, 3)).unwrap();
        assert_eq!(stored(&o, &P, 3), Statement::default());
    }

    #[test]
    fn remove_checks_in_order() {
        let s = state_with(&[(9, rec(BIO, 4, H1, K))]);
        let (h, w, p) = (wallet_header(), wallet(), params());
        let mut o = Overlay::new(&s);
        // 4: not found, before anything else, for a wallet or a key.
        assert_eq!(remove(&mut o, &cx(&h, &w, &p), &rm(8, 1)), Err(Fail::field(codes::NOT_FOUND, 1)));
        let (sh, k) = (session_header(), listed());
        assert_eq!(remove(&mut o, &cx(&sh, &k, &p), &rm(8, 1)), Err(Fail::field(codes::NOT_FOUND, 1)));
        // 4: the version.
        assert_eq!(remove(&mut o, &cx(&h, &w, &p), &rm(9, 3)), Err(Fail::field(codes::STALE_VERSION, 2)));
        assert_eq!(remove(&mut o, &cx(&h, &w, &p), &rm(9, 5)), Err(Fail::field(codes::STALE_VERSION, 2)));
        remove(&mut o, &cx(&h, &w, &p), &rm(9, 4)).unwrap();
        assert!(!records::exists(&o, &keys::statement(&P, &statement_id(&P, 9))).unwrap(), "deleted");
        // Gone: a second removal finds nothing.
        assert_eq!(remove(&mut o, &cx(&h, &w, &p), &rm(9, 4)), Err(Fail::field(codes::NOT_FOUND, 1)));
    }

    #[test]
    fn a_remove_then_a_set_starts_again_at_version_1() {
        let s = state_with(&[(6, rec(BIO, 7, H1, K))]);
        let (h, w, p) = (wallet_header(), wallet(), params());
        let mut o = Overlay::new(&s);
        remove(&mut o, &cx(&h, &w, &p), &rm(6, 7)).unwrap();
        // The old version no longer counts: the slot is empty.
        assert_eq!(set(&mut o, &cx(&h, &w, &p), &st(6, 7, BIO, H2)), Err(Fail::field(codes::STALE_VERSION, 2)));
        // The same statement as before is a change from an empty slot.
        set(&mut o, &cx(&h, &w, &p), &st(6, 0, BIO, H1)).unwrap();
        assert_eq!(stored(&o, &P, 6), rec(BIO, 1, H1, W));
    }

    #[test]
    fn one_record_and_no_money() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), params());
        let mut o = Overlay::new(&s);
        set(&mut o, &cx(&h, &w, &p), &st(1, 0, BIO, H1)).unwrap();
        let diff = o.into_diff();
        assert_eq!(diff.len(), 1, "the Statement alone");
        let (k, v) = diff.iter().next().unwrap();
        assert_eq!(keys::family_of(k), Some(keys::family::STATEMENT));
        // Its size: key 66 and value 43 (uint16 type, uint32 version,
        // bytes32 contentHash, uint8 setBy): with its leaf's 64, a first
        // statement's 173 bytes of new state.
        assert_eq!((k.len(), v.as_ref().map(Vec::len)), (66, Some(43)));
        assert_eq!(k.len() + v.as_ref().map_or(0, Vec::len) + 64, 173);
    }
}
