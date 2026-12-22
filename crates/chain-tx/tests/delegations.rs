//! DELEGATION_SET (0x0120) and DELEGATION_REVOKE (0x0121), P61 1.14, at
//! admission: their bodies' CE and EIP-712 forms, step 1 under a rule set
//! that doesn't run them, step 5's signers, and step 6's rules in field
//! order, each refusal with its code and field.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{admit, SignedTx};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::ops::{
    code, use_case, DelegationRevoke, DelegationSet, Op, ALL_COLLECTIONS, SCOPE_ADDRESS, SCOPE_IDENTITY,
};
use chain_tx::schema::{registry, Ty};
use chain_tx::{Rules, TxHeader};

mod common;

use common::v1::*;

/// Rule version 6's rule set (`Rules::row6_preview`), which opens the two
/// delegations (`delegations::open`): either principal, wallets only.
fn row6() -> Rules {
    Rules::row6_preview(NETWORK_ID_VALIDATOR_2)
}

fn set() -> DelegationSet {
    DelegationSet {
        collection: ALL_COLLECTIONS,
        delegate: [0xde; 20],
        use_case: use_case::MINTING,
        all_tokens: 1,
        token_id: ZERO32,
        expiry: 1_900_000_000,
    }
}

fn revoke_mine() -> DelegationRevoke {
    DelegationRevoke {
        scope: SCOPE_ADDRESS,
        holder: wallet().key_id(),
        collection: ALL_COLLECTIONS,
        delegate: [0xde; 20],
        use_case: use_case::MINTING,
        all_tokens: 1,
        token_id: ZERO32,
    }
}

/// Principal zero, the test wallet signing.
fn zero() -> TxHeader {
    TxHeader { principal: ZERO32, ..wallet_header() }
}

fn admit_set(h: TxHeader, o: DelegationSet) -> Result<(), Reject> {
    admit(&signed(h, &Op::DelegationSet(o)), &row6()).map(|_| ())
}

fn admit_revoke(h: TxHeader, o: DelegationRevoke) -> Result<(), Reject> {
    admit(&signed(h, &Op::DelegationRevoke(o)), &row6()).map(|_| ())
}

#[test]
fn bodies_round_trip_and_type_as_p61_writes_them() {
    let r = registry();
    assert_eq!(
        r.encode_type("DelegationSetBody"),
        "DelegationSetBody(address collection,address delegate,uint16 useCase,uint8 allTokens,bytes32 tokenId,uint64 expiry)"
    );
    assert_eq!(
        r.encode_type("DelegationRevokeBody"),
        "DelegationRevokeBody(uint8 scope,bytes32 holder,address collection,address delegate,uint16 useCase,uint8 allTokens,\
         bytes32 tokenId)"
    );
    assert_eq!(r.primary_type(code::DELEGATION_SET, 1), Some("DelegationSet"));
    assert_eq!(r.primary_type(code::DELEGATION_REVOKE, 1), Some("DelegationRevoke"));
    for op in [Op::DelegationSet(set()), Op::DelegationRevoke(revoke_mine())] {
        assert_eq!(Op::from_value(op.code(), &op.to_value()), Some(op.clone()));
        // The zero body types too.
        let body = format!("{}Body", r.primary_type(op.code(), 1).unwrap());
        let name = r.struct_names().find(|n| *n == body).unwrap();
        let z = r.zero(&Ty::Struct(name));
        assert_eq!(Op::from_value(op.code(), &z).map(|o| o.to_value()), Some(z));
        // Admitted, the bytes decode to the same body.
        let h = if op.code() == code::DELEGATION_SET { wallet_header() } else { zero() };
        let a = admit(&signed(h, &op), &row6()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.op, op);
        assert_eq!(SignedTx::decode(&signed(a.tx.header.clone(), &op)).unwrap().body, op.to_value());
    }
}

#[test]
fn step_1_a_rule_set_that_runs_neither_refuses_both() {
    // Defined by P61 and not run: 0x0107 before the body, under rule set L
    // and rule version 1.
    for r in [rules(), gated()] {
        for op in [Op::DelegationSet(set()), Op::DelegationRevoke(revoke_mine())] {
            assert_eq!(admit(&signed(zero(), &op), &r).map(|_| ()), Err(Reject::new(codes::UNKNOWN_VERSION)));
        }
    }
}

#[test]
fn step_5_either_principal_and_wallets_only() {
    assert_eq!(admit_set(zero(), set()), Ok(()));
    assert_eq!(admit_set(wallet_header(), set()), Ok(()));
    let p = principal();
    let mine = DelegationRevoke { scope: SCOPE_IDENTITY, holder: p, ..revoke_mine() };
    assert_eq!(admit_revoke(wallet_header(), mine), Ok(()));
    // A session key signs neither.
    assert_eq!(admit_set(session_header(), set()), Err(Reject::header(codes::WALLET_ONLY_OP, 3)));
    assert_eq!(admit_revoke(session_header(), mine), Err(Reject::header(codes::WALLET_ONLY_OP, 3)));
}

#[test]
fn step_6_set_in_field_order() {
    let field = |c, f| Err(Reject::field(c, f, 0));
    // 1: collection non-zero, before the delegate.
    let none = DelegationSet { collection: [0; 20], delegate: [0; 20], ..set() };
    assert_eq!(admit_set(zero(), none), field(codes::FIELD_RULE, 1));
    // 2: delegate non-zero, before the use case.
    assert_eq!(
        admit_set(zero(), DelegationSet { delegate: [0; 20], use_case: 0, ..set() }),
        field(codes::FIELD_RULE, 2)
    );
    // 3: use cases 1 to 17, 997 and 998.
    for u in [0u16, 18, 100, 996, 999, 1_000, u16::MAX] {
        let o = DelegationSet { use_case: u, all_tokens: 9, ..set() };
        assert_eq!(admit_set(zero(), o), field(codes::BAD_ENUM, 3), "use case {u}");
    }
    for u in (1u16..=17).chain([997, 998]) {
        assert_eq!(admit_set(zero(), DelegationSet { use_case: u, ..set() }), Ok(()), "use case {u}");
    }
    // 4: allTokens 0 or 1.
    let two = DelegationSet { all_tokens: 2, token_id: [1; 32], ..set() };
    assert_eq!(admit_set(zero(), two), field(codes::BAD_ENUM, 4));
    // 5: tokenId zero with allTokens 1; any tokenId with 0, zero included.
    assert_eq!(admit_set(zero(), DelegationSet { token_id: [1; 32], ..set() }), field(codes::FIELD_RULE, 5));
    for t in [ZERO32, [1; 32], [0xff; 32]] {
        assert_eq!(admit_set(zero(), DelegationSet { all_tokens: 0, token_id: t, ..set() }), Ok(()));
    }
    // Any expiry, past and never alike.
    for e in [0, 1, u64::MAX] {
        assert_eq!(admit_set(zero(), DelegationSet { expiry: e, ..set() }), Ok(()), "expiry {e}");
    }
    // A contract collection, and a delegate that is the wallet itself.
    let own = DelegationSet { collection: [0x33; 20], delegate: wallet().address(), ..set() };
    assert_eq!(admit_set(zero(), own), Ok(()));
}

#[test]
fn step_6_revoke_in_field_order() {
    let field = |c, f| Err(Reject::field(c, f, 0));
    let p = principal();
    let other: B32 = address_word(&[0x77; 20]);
    // 1: scope 1 or 2, before anything else.
    for s in [0u8, 3, 255] {
        let o = DelegationRevoke { scope: s, holder: ZERO32, collection: [0; 20], ..revoke_mine() };
        assert_eq!(admit_revoke(zero(), o), field(codes::BAD_ENUM, 1), "scope {s}");
    }
    // 1: principal zero revokes only its own wallet's records.
    let identity = DelegationRevoke { scope: SCOPE_IDENTITY, holder: p, ..revoke_mine() };
    assert_eq!(admit_revoke(zero(), identity), field(codes::FIELD_RULE, 1));
    assert_eq!(admit_revoke(zero(), DelegationRevoke { holder: other, ..revoke_mine() }), field(codes::FIELD_RULE, 1));
    assert_eq!(admit_revoke(zero(), DelegationRevoke { holder: ZERO32, ..revoke_mine() }), field(codes::FIELD_RULE, 1));
    assert_eq!(admit_revoke(zero(), revoke_mine()), Ok(()));
    // 2: with principal p, a holder non-zero, and p for scope 1.
    let h = wallet_header();
    assert_eq!(
        admit_revoke(h.clone(), DelegationRevoke { holder: ZERO32, ..revoke_mine() }),
        field(codes::FIELD_RULE, 2)
    );
    let not_p = DelegationRevoke { scope: SCOPE_IDENTITY, holder: [0x42; 32], ..revoke_mine() };
    assert_eq!(admit_revoke(h.clone(), not_p), field(codes::FIELD_RULE, 2));
    assert_eq!(admit_revoke(h.clone(), identity), Ok(()));
    // Any wallet's record: whether it is p's is the handler's (0x2121).
    assert_eq!(admit_revoke(h.clone(), DelegationRevoke { holder: other, ..revoke_mine() }), Ok(()));
    assert_eq!(admit_revoke(h.clone(), DelegationRevoke { holder: [0xff; 32], ..revoke_mine() }), Ok(()));
    // 3, 4: collection and delegate non-zero.
    let no_collection = DelegationRevoke { collection: [0; 20], delegate: [0; 20], ..revoke_mine() };
    assert_eq!(admit_revoke(zero(), no_collection), field(codes::FIELD_RULE, 3));
    assert_eq!(
        admit_revoke(zero(), DelegationRevoke { delegate: [0; 20], ..revoke_mine() }),
        field(codes::FIELD_RULE, 4)
    );
    // 5: use cases 1 to 998, so every imported record can go.
    for u in [0u16, 999, 1_000, u16::MAX] {
        let o = DelegationRevoke { use_case: u, all_tokens: 7, ..revoke_mine() };
        assert_eq!(admit_revoke(zero(), o), field(codes::BAD_ENUM, 5), "use case {u}");
    }
    for u in [1u16, 17, 18, 500, 996, 997, 998] {
        assert_eq!(admit_revoke(zero(), DelegationRevoke { use_case: u, ..revoke_mine() }), Ok(()), "use case {u}");
    }
    // 6, 7: allTokens 0 or 1, and tokenId zero with 1.
    let two = DelegationRevoke { all_tokens: 2, token_id: [1; 32], ..revoke_mine() };
    assert_eq!(admit_revoke(zero(), two), field(codes::BAD_ENUM, 6));
    assert_eq!(
        admit_revoke(zero(), DelegationRevoke { token_id: [1; 32], ..revoke_mine() }),
        field(codes::FIELD_RULE, 7)
    );
    assert_eq!(admit_revoke(zero(), DelegationRevoke { all_tokens: 0, token_id: [1; 32], ..revoke_mine() }), Ok(()));
}

#[test]
fn the_use_case_sets() {
    let settable: Vec<u16> = (0..=1_000).filter(|u| use_case::settable(*u)).collect();
    assert_eq!(settable, (1..=17).chain([997, 998]).collect::<Vec<u16>>());
    let revocable: Vec<u16> = (0..=1_000).filter(|u| use_case::revocable(*u)).collect();
    assert_eq!(revocable, (1..=998).collect::<Vec<u16>>());
    assert_eq!(ALL_COLLECTIONS, [0x88; 20]);
}
