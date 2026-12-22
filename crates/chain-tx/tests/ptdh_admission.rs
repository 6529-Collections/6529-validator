//! The pTDH row's operations at admission (P65 sections 1 and 10), under
//! its rule set as the tests see it (`Rules::ptdh_preview`): step 1 under
//! the rule sets that don't run them, step 5's signers (PTDH_GRANT and
//! PTDH_END_SET wallet-only, session keys for PTDH_REVOKE and PTDH_RATE,
//! principal zero for the three a wallet grantee signs), the grant codes
//! the row adds with PTDH_RATE's REP or NIC budget, the lists' CE maxima
//! at step 1, and the bodies' round trip.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::admit;
use chain_tx::hash::{address_word, ZERO32};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::ops::{budget, code, BudgetLimit, CapabilityGrant, Op, RatingSet};
use chain_tx::ptdh_ops as po;
use chain_tx::{Rules, TxHeader};

mod common;

use common::v1::*;

fn ptdh() -> Rules {
    Rules::ptdh_preview(NETWORK_ID_VALIDATOR_2)
}

fn row7() -> Rules {
    Rules::row7_preview(NETWORK_ID_VALIDATOR_2)
}

fn header() -> TxHeader {
    TxHeader { max_work: 1_000_000, ..wallet_header() }
}

/// One valid body of each pTDH operation (P65's step 6 passes each).
fn bodies() -> Vec<Op> {
    let id = |b: u8| [b; 32];
    vec![
        Op::PtdhGrant(Box::new(po::PtdhGrant {
            scope: po::GrantScope { flags: po::scope::NIC, waves: vec![id(4)], ..po::GrantScope::default() },
            end_day: 0,
            grantees: vec![
                po::PtdhGrantee { kind: po::grantee::PRINCIPAL, id: id(3) },
                po::PtdhGrantee { kind: po::grantee::ADDRESS, id: address_word(&[9; 20]) },
            ],
            amounts: vec![5],
        })),
        Op::PtdhRevoke(po::PtdhRevoke { grant_ids: vec![id(1), id(2)] }),
        Op::PtdhEndSet(po::PtdhEndSet { grant_id: id(1), end_day: 0 }),
        Op::PtdhRate(po::PtdhRate {
            rating: RatingSet {
                matter: 1,
                target_kind: 1,
                target: id(3),
                category: chain_tx::ids::category_id("Art"),
                category_name: "Art".into(),
                value: 1,
                prior_version: 0,
            },
            grant_id: id(1),
        }),
    ]
}

#[test]
fn the_row_runs_its_operations_and_no_earlier_rule_set_does() {
    for op in bodies() {
        let c = op.code();
        let a = admit(&signed(header(), &op), &ptdh()).unwrap_or_else(|r| panic!("0x{c:04X}: {r}"));
        assert_eq!(a.op, op, "0x{c:04X} decodes as signed");
        // Step 1: defined, not run, before the body.
        for r in [row7(), rules(), gated()] {
            assert_eq!(admit(&signed(header(), &op), &r).map(|_| ()), Err(Reject::new(codes::UNKNOWN_VERSION)));
        }
    }
}

/// P65 1's signer table: a session key signs PTDH_REVOKE and PTDH_RATE
/// (whether its grant lists them is step 9's), never PTDH_GRANT or
/// PTDH_END_SET; a wallet grantee signs PTDH_REVOKE, PTDH_END_SET and
/// PTDH_RATE with principal zero (header row 2), never PTDH_GRANT.
#[test]
fn step_5_wallets_session_keys_and_principal_zero() {
    let r = ptdh();
    for op in bodies() {
        let c = op.code();
        let session = admit(&signed(TxHeader { max_work: 1_000_000, ..session_header() }, &op), &r).map(|_| ());
        if matches!(c, code::PTDH_REVOKE | code::PTDH_RATE) {
            assert_eq!(session, Ok(()), "0x{c:04X}: a session key signs it");
        } else {
            assert_eq!(session, Err(Reject::header(codes::WALLET_ONLY_OP, 3)), "0x{c:04X}: wallet-only");
        }
        let zero = admit(&signed(TxHeader { principal: ZERO32, ..header() }, &op), &r).map(|_| ());
        if c == code::PTDH_GRANT {
            assert_eq!(zero.map_err(|e| e.code), Err(codes::PRE_IDENTITY_OP), "0x{c:04X}: a grantor signs it");
        } else {
            assert_eq!(zero, Ok(()), "0x{c:04X}: a wallet grantee sends it as itself");
        }
    }
}

/// P65 1: a session key's grant may list PTDH_REVOKE and PTDH_RATE from
/// the pTDH row, and one listing PTDH_RATE carries a REP or NIC budget, as
/// one listing RATING_SET does. PTDH_GRANT and PTDH_END_SET stay out.
#[test]
fn a_grant_may_list_revoke_and_rate_from_the_row() {
    let fee = BudgetLimit { kind: budget::FEE, asset_id: chain_tx::ids::asset_fake6529(), limit: 10u128.pow(18) };
    let rep = BudgetLimit { kind: budget::REP, asset_id: ZERO32, limit: 1_000 };
    let with =
        |ops: Vec<u16>, budgets: Vec<BudgetLimit>| Op::CapabilityGrant(CapabilityGrant { ops, budgets, ..grant() });
    let go = |g: &Op, r: &Rules| admit(&signed(header(), g), r).map(|_| ());
    let revoke = with(vec![code::PTDH_REVOKE], vec![fee]);
    assert_eq!(go(&revoke, &ptdh()), Ok(()), "a FEE budget alone");
    assert!(go(&revoke, &row7()).is_err(), "not before the pTDH row");
    let rate = with(vec![code::PTDH_RATE], vec![fee]);
    assert_eq!(go(&rate, &ptdh()), Err(Reject::field(codes::FIELD_RULE, 8, 0)), "no REP or NIC budget");
    let rate = with(vec![code::PTDH_RATE], vec![rep, fee]);
    assert_eq!(go(&rate, &ptdh()), Ok(()));
    let both = with(vec![code::PTDH_REVOKE, code::PTDH_RATE], vec![rep, fee]);
    assert_eq!(go(&both, &ptdh()), Ok(()));
    for c in [code::PTDH_GRANT, code::PTDH_END_SET] {
        assert!(go(&with(vec![c], vec![fee]), &ptdh()).is_err(), "0x{c:04X} is never a session key's");
    }
}

/// P65 10's CE maxima (`ptdhLists`) at their edge: 8 items in each scope
/// list, 128 grantees and amounts and 16 grant ids decode, and step 6 then
/// holds them to the keys in force. One more fails decoding at step 1
/// (`ptdh_ops`' own tests, which can build bytes no signer encodes). Bytes
/// are not what this tests, so the rule set's transaction size is lifted.
#[test]
fn the_lists_ce_maxima() {
    let r = Rules { max_tx_bytes: 1 << 20, ..ptdh() };
    let h = TxHeader { max_work: 6_000_000, ..header() };
    let id = |i: u32| {
        let mut b = [0x10; 32];
        b[28..].copy_from_slice(&(i + 1).to_be_bytes());
        b
    };
    let scope = |categories: u32, waves: u32| po::GrantScope {
        categories: (0..categories).map(id).collect(),
        waves: (categories..categories + waves).map(id).collect(),
        ..po::GrantScope::default()
    };
    let grant = |sc: po::GrantScope, grantees: u32, amounts: usize| {
        let to = (0..grantees).map(|i| po::PtdhGrantee { kind: po::grantee::PRINCIPAL, id: id(i) }).collect();
        Op::PtdhGrant(Box::new(po::PtdhGrant { scope: sc, end_day: 0, grantees: to, amounts: vec![1; amounts] }))
    };
    let go = |op: &Op, r: &Rules| admit(&signed(h.clone(), op), r).map(|_| ());
    // A list of 8 decodes. maxScopeItems (8) holds the lists together at
    // step 6, naming the first item past it: `ptdhScope`'s 5 categories
    // and 4 waves fail at item 9.
    assert_eq!(go(&grant(scope(8, 0), 1, 1), &r), Ok(()));
    assert_eq!(go(&grant(scope(5, 4), 1, 1), &r), Err(Reject::field(codes::FIELD_BOUND, 1, 9)));
    let wide = Rules { max_grantees_per_tx: 128, ..r.clone() };
    assert_eq!(go(&grant(scope(1, 0), 128, 128), &wide), Ok(()));
    assert_eq!(go(&grant(scope(1, 0), 128, 1), &r), Err(Reject::field(codes::FIELD_BOUND, 3, 0)));
    let revoke = |n: u32| Op::PtdhRevoke(po::PtdhRevoke { grant_ids: (0..n).map(id).collect() });
    assert_eq!(go(&revoke(16), &r), Ok(()));
    let fewer = Rules { max_revokes_per_tx: 15, ..r.clone() };
    assert_eq!(go(&revoke(16), &fewer), Err(Reject::field(codes::FIELD_BOUND, 1, 0)));
}
