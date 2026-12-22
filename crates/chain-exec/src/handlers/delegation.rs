//! DELEGATION_SET (0x0120) and DELEGATION_REVOKE (0x0121), P61 1.14, rule
//! version 6: NFTDelegation's records on the chain (`crate::delegations`).
//!
//! Both are wallet-only and carry one signature. With principal zero the
//! record is the signing wallet's (scope 2 ADDRESS, holder its address
//! word), bound or not; with principal p, signed by a wallet bound to p,
//! the identity's (scope 1 IDENTITY, holder p). Step 6 has checked the
//! fields (chain-tx's `ops`), and for DELEGATION_REVOKE that principal
//! zero names its own wallet's record and principal p, as scope 1, itself.
//!
//! DELEGATION_SET's handler has no check. It writes `Delegation[key] =
//! (expiry, 2 SET, h, 0, 0, the signing wallet)`, replacing a record with
//! the same key, whose index records stay; a new record writes its two
//! index records.
//!
//! DELEGATION_REVOKE's checks, in order:
//!
//! | # | Check | On failure |
//! | ---: | --- | --- |
//! | 1 | principal p and scope 2: `holder` is the word of a wallet bound to p | 0x2121 NOT_DELEGATOR, field 2 |
//! | 2 | the record exists | 0x2120 DELEGATION_ABSENT, detail 0 |
//!
//! Then it deletes the record and its two index records. So an identity
//! revokes its own records and the wallet records of every wallet bound
//! to it, imported or set; a wallet its own records, bound or not.
//!
//! Use cases 997 and 998 are records only in rule version 6: a 997 record
//! moves no `Principal.anchor` and a 998 manager signs for no one. An
//! expired record stays until revoked; an expiry of 0 never expires
//! (`Delegation::expired_at`).

use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::ops::{DelegationRevoke, DelegationSet, SCOPE_ADDRESS, SCOPE_IDENTITY};

use super::Cx;
use crate::delegations;
use crate::error::{ExecError, Fail};
use crate::policy;
use crate::signer::Signer;
use crate::typed::Delegation;

/// The scope and holder a transaction's records take, and the wallet that
/// signed it: principal zero's wallet (scope 2), or principal p's bound
/// wallet (scope 1). Step 5 lets no other signer sign these operations.
fn holder_of(cx: &Cx<'_>) -> Result<(u8, B32, [u8; 20]), Fail> {
    match *cx.signer {
        Signer::PreIdentity { address } => Ok((SCOPE_ADDRESS, address_word(&address), address)),
        Signer::Wallet { address } if cx.header.principal != ZERO32 => {
            Ok((SCOPE_IDENTITY, cx.header.principal, address))
        }
        _ => Err(Fail::Stop(ExecError::Invariant("a delegation signed by no wallet past step 9"))),
    }
}

/// DELEGATION_SET's handler (P61 1.14).
pub fn set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DelegationSet) -> Result<(), Fail> {
    let (scope, holder, wallet) = holder_of(cx)?;
    // The identity extras' term and primary-address rules (A2), where the
    // definition holds them.
    if cx.params.rules.identity_extras {
        super::identity_extras::delegation_set_rules(&*s, cx, scope, &holder, o)?;
    }
    let k = delegations::set_key(scope, holder, o);
    let d = Delegation {
        expiry: o.expiry,
        source: Delegation::SET,
        set_height: cx.block.height,
        eth_block: 0,
        log_index: 0,
        set_by: wallet,
    };
    delegations::put(s, &k, &d)?;
    Ok(())
}

/// DELEGATION_REVOKE's handler (P61 1.14).
pub fn revoke(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DelegationRevoke) -> Result<(), Fail> {
    holder_of(cx)?;
    let (p, k) = (&cx.header.principal, delegations::revoke_key(o));
    if *p != ZERO32 && o.scope == SCOPE_ADDRESS {
        let bound = match delegations::holder_wallet(&k) {
            Some(a) => policy::bound_to(&*s, &a)?,
            None => None,
        };
        if bound.as_ref() != Some(p) {
            return Err(Fail::field(codes::NOT_DELEGATOR, 2));
        }
    }
    if !records::exists(&*s, &k.record())? {
        return Err(Fail::field(codes::DELEGATION_ABSENT, 0));
    }
    delegations::remove(s, &k)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegations::query::{self, Filter, Holder};
    use crate::delegations::DelegationKey;
    use crate::delegations::{imported, write_new, ImportedDelegation, ALL_COLLECTIONS};
    use crate::handlers::testkit::*;
    use crate::params::Params;
    use crate::typed::{self, AddressBinding};
    use chain_state::{keys, Overlay, State};
    use chain_tx::header::TxHeader;

    /// A wallet bound to no identity.
    const LONE: [u8; 20] = [0xb2; 20];
    /// A second wallet of P, besides testkit's ADDR.
    const ADDR2: [u8; 20] = [0xa2; 20];
    /// Another identity, with its own wallet.
    const Q: B32 = [0xc1; 32];
    const QADDR: [u8; 20] = [0xc1; 20];
    const DELEGATE: [u8; 20] = [0xde; 20];

    fn world() -> State {
        let mut s = state();
        let bind = |s: &mut State, a: &[u8; 20], p: B32| {
            typed::put(s, &keys::address_binding(a), &AddressBinding { principal_id: p, via: 7, ..Default::default() })
                .unwrap()
        };
        bind(&mut s, &ADDR2, P);
        bind(&mut s, &QADDR, Q);
        s
    }

    fn set_op(use_case: u16, expiry: u64) -> DelegationSet {
        DelegationSet {
            collection: ALL_COLLECTIONS,
            delegate: DELEGATE,
            use_case,
            all_tokens: 1,
            token_id: [0; 32],
            expiry,
        }
    }

    fn revoke_of(k: &DelegationKey) -> DelegationRevoke {
        DelegationRevoke {
            scope: k.scope,
            holder: k.holder,
            collection: k.collection,
            delegate: k.delegate,
            use_case: k.use_case,
            all_tokens: k.all_tokens,
            token_id: k.token_id,
        }
    }

    /// Principal zero, signed by wallet `a`.
    fn pre(a: &[u8; 20]) -> (TxHeader, Signer) {
        (
            TxHeader { principal: ZERO32, key_type: 1, key_id: address_word(a), ..TxHeader::default() },
            Signer::PreIdentity { address: *a },
        )
    }

    /// Principal `p`, signed by its bound wallet `a`.
    fn of(p: B32, a: &[u8; 20]) -> (TxHeader, Signer) {
        (
            TxHeader { principal: p, key_type: 1, key_id: address_word(a), ..TxHeader::default() },
            Signer::Wallet { address: *a },
        )
    }

    fn run_set(s: &mut Overlay<'_, State>, hs: &(TxHeader, Signer), o: &DelegationSet) -> Result<(), Fail> {
        let p = Params::with_later_ops();
        set(s, &cx(&hs.0, &hs.1, &p), o)
    }

    fn run_revoke(s: &mut Overlay<'_, State>, hs: &(TxHeader, Signer), o: &DelegationRevoke) -> Result<(), Fail> {
        let p = Params::with_later_ops();
        revoke(s, &cx(&hs.0, &hs.1, &p), o)
    }

    #[test]
    fn principal_zero_sets_its_wallets_record_bound_or_not() {
        let s = world();
        for a in [LONE, ADDR] {
            let mut o = Overlay::new(&s);
            run_set(&mut o, &pre(&a), &set_op(2, 1_900_000_000)).unwrap();
            let k = delegations::wallet_key(&a, ALL_COLLECTIONS, DELEGATE, 2, 1, [0; 32]);
            let d = delegations::get(&o, &k).unwrap().unwrap();
            assert_eq!(
                d,
                Delegation {
                    expiry: 1_900_000_000,
                    source: Delegation::SET,
                    set_height: BLOCK.height,
                    eth_block: 0,
                    log_index: 0,
                    set_by: a
                }
            );
            // Three records: the delegation and its two indexes.
            assert_eq!(o.diff().len(), 3);
            assert_eq!(query::check_indexes(&o), Ok(1));
        }
    }

    #[test]
    fn principal_p_sets_the_identitys_record() {
        let s = world();
        let mut o = Overlay::new(&s);
        run_set(&mut o, &of(P, &ADDR2), &set_op(997, u64::MAX)).unwrap();
        let k = DelegationKey {
            scope: SCOPE_IDENTITY,
            holder: P,
            collection: ALL_COLLECTIONS,
            delegate: DELEGATE,
            use_case: 997,
            all_tokens: 1,
            token_id: [0; 32],
        };
        let d = delegations::get(&o, &k).unwrap().unwrap();
        assert_eq!((d.source, d.set_by, d.expiry), (Delegation::SET, ADDR2, u64::MAX));
        // A 997 record moves no anchor.
        let pr: crate::typed::Principal = typed::get(&o, &keys::principal(&P)).unwrap();
        assert_eq!(pr, principal());
        let mine = query::by_holder(&o, Holder::Identity(P), &Filter::default(), None, 10).unwrap();
        assert_eq!(mine.records, vec![(k, d)]);
    }

    #[test]
    fn a_set_replaces_the_record_and_keeps_its_indexes() {
        let mut s = world();
        let (h, w) = pre(&LONE);
        let p = Params::with_later_ops();
        let mut o = Overlay::new(&s);
        set(&mut o, &cx(&h, &w, &p), &set_op(3, 100)).unwrap();
        let diff = o.into_diff();
        s.apply(&diff).unwrap();
        let later =
            Cx { block: &crate::params::Block { height: BLOCK.height + 5, time_ms: BLOCK.time_ms }, ..cx(&h, &w, &p) };
        let mut o = Overlay::new(&s);
        set(&mut o, &later, &set_op(3, 200)).unwrap();
        assert_eq!(o.diff().len(), 1, "only the record changes");
        let k = delegations::wallet_key(&LONE, ALL_COLLECTIONS, DELEGATE, 3, 1, [0; 32]);
        let d = delegations::get(&o, &k).unwrap().unwrap();
        assert_eq!((d.expiry, d.set_height), (200, BLOCK.height + 5));
        assert_eq!(query::check_indexes(&o), Ok(1));
    }

    #[test]
    fn revoke_by_the_wallet_and_by_its_identity() {
        let mut s = world();
        // ADDR's imported record (wallet scope), and one ADDR set itself.
        let e = ImportedDelegation {
            delegator: ADDR,
            collection: [0x0c; 20],
            delegate: DELEGATE,
            use_case: 5,
            expiry: 1,
            all_tokens: 0,
            token_id: [9; 32],
            eth_block: 17_200_000,
            log_index: 3,
        };
        let (ki, di) = imported(&e, 2);
        write_new(&mut s, &ki, &di).unwrap();
        let mut o = Overlay::new(&s);
        run_set(&mut o, &pre(&ADDR), &set_op(1, 0)).unwrap();
        let diff = o.into_diff();
        s.apply(&diff).unwrap();
        let ks = delegations::wallet_key(&ADDR, ALL_COLLECTIONS, DELEGATE, 1, 1, [0; 32]);
        assert_eq!(query::check_indexes(&s), Ok(2));
        // A SET with expiry 0 never expires.
        assert!(!delegations::get(&s, &ks).unwrap().unwrap().expired_at(BLOCK.time_ms));
        // The wallet, principal zero, revokes its own; the identity it is
        // bound to, through another of its wallets, the imported one.
        for (hs, k) in [(pre(&ADDR), ks), (of(P, &ADDR2), ki)] {
            let mut o = Overlay::new(&s);
            run_revoke(&mut o, &hs, &revoke_of(&k)).unwrap();
            assert_eq!(delegations::get(&o, &k), Ok(None));
            assert_eq!(query::check_indexes(&o), Ok(1));
        }
        // An expired record is still there to revoke.
        assert!(di.expired_at(BLOCK.time_ms));
    }

    #[test]
    fn revoke_refusals_in_order() {
        let mut s = world();
        let mut o = Overlay::new(&s);
        run_set(&mut o, &pre(&QADDR), &set_op(2, 0)).unwrap();
        run_set(&mut o, &pre(&LONE), &set_op(2, 0)).unwrap();
        let diff = o.into_diff();
        s.apply(&diff).unwrap();
        let q_wallet = delegations::wallet_key(&QADDR, ALL_COLLECTIONS, DELEGATE, 2, 1, [0; 32]);
        let lone = delegations::wallet_key(&LONE, ALL_COLLECTIONS, DELEGATE, 2, 1, [0; 32]);
        let fail = |hs: (TxHeader, Signer), k: &DelegationKey| {
            let mut o = Overlay::new(&s);
            let r = run_revoke(&mut o, &hs, &revoke_of(k));
            assert!(o.diff().is_empty(), "a refusal writes nothing");
            r
        };
        // 1: P revoking a wallet record of a wallet bound to Q, of an
        // unbound wallet, or of a holder word that is no address: 0x2121,
        // field 2, before the record is looked for.
        assert_eq!(fail(of(P, &ADDR), &q_wallet), Err(Fail::field(codes::NOT_DELEGATOR, 2)));
        assert_eq!(fail(of(P, &ADDR), &lone), Err(Fail::field(codes::NOT_DELEGATOR, 2)));
        let no_address = DelegationKey { holder: [0xff; 32], ..lone };
        assert_eq!(fail(of(P, &ADDR), &no_address), Err(Fail::field(codes::NOT_DELEGATOR, 2)));
        let absent_of_q = DelegationKey { use_case: 3, ..q_wallet };
        assert_eq!(fail(of(P, &ADDR), &absent_of_q), Err(Fail::field(codes::NOT_DELEGATOR, 2)));
        // 2: no such record: 0x2120, detail 0.
        let mine_absent = delegations::wallet_key(&ADDR2, ALL_COLLECTIONS, DELEGATE, 2, 1, [0; 32]);
        assert_eq!(fail(of(P, &ADDR), &mine_absent), Err(Fail::field(codes::DELEGATION_ABSENT, 0)));
        let identity_absent = DelegationKey { scope: SCOPE_IDENTITY, holder: P, ..lone };
        assert_eq!(fail(of(P, &ADDR), &identity_absent), Err(Fail::field(codes::DELEGATION_ABSENT, 0)));
        assert_eq!(
            fail(pre(&LONE), &DelegationKey { use_case: 3, ..lone }),
            Err(Fail::field(codes::DELEGATION_ABSENT, 0))
        );
        // Q's identity revokes its wallet's record.
        let mut o = Overlay::new(&s);
        run_revoke(&mut o, &of(Q, &QADDR), &revoke_of(&q_wallet)).unwrap();
        assert_eq!(delegations::get(&o, &q_wallet), Ok(None));
    }

    #[test]
    fn a_session_key_never_reaches_these_handlers() {
        let s = world();
        let (h, p) = (session_header(), Params::with_later_ops());
        let g = session(live_grant());
        let mut o = Overlay::new(&s);
        assert!(matches!(set(&mut o, &cx(&h, &g, &p), &set_op(2, 0)), Err(Fail::Stop(ExecError::Invariant(_)))));
        assert!(o.diff().is_empty());
    }
}
