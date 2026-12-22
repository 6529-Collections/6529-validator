//! Rule version 7's operations at admission (P61 1.15, 1.16), under row 7's
//! rule set as the tests see it before the first chain's table holds it
//! (`Rules::row7_preview`): step 1 under the rule sets that don't run them,
//! step 5's signers (wallet-only, session keys for VOTE_SET and
//! POLL_BALLOT_SET, principal zero for SETTLEMENT_REQUEST and
//! VOTE_RELEASE), the grant codes row 7 adds, and the bodies' round trip.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::admit;
use chain_tx::hash::{address_word, ZERO32};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::ops::{code, BudgetLimit, CapabilityGrant, Op, RatingSet, TARGET_WAVE};
use chain_tx::wave_ops as wo;
use chain_tx::{Rules, TxHeader};

mod common;

use common::v1::*;

fn row7() -> Rules {
    Rules::row7_preview(NETWORK_ID_VALIDATOR_2)
}

fn row6() -> Rules {
    Rules::row6_preview(NETWORK_ID_VALIDATOR_2)
}

fn header() -> TxHeader {
    TxHeader { max_work: 1_000_000, ..wallet_header() }
}

/// One valid body of each row-7 operation (P61's step 6 passes each).
fn bodies() -> Vec<Op> {
    let id = |b: u8| [b; 32];
    let g = wo::GroupRef { group_id: id(1), version: 0 };
    vec![
        Op::GroupCreate(wo::GroupCreate {
            visibility: 1,
            predicate_mode: 1,
            includes: vec![wo::Member { kind: 2, value: address_word(&[9; 20]) }],
            ..Default::default()
        }),
        Op::GroupReplace(wo::GroupReplace {
            group_id: id(1),
            expected_version: 1,
            predicate_mode: 2,
            ..Default::default()
        }),
        Op::RoleGrant(wo::RoleGrant { scope_id: id(2), role: 2, member: id(3), expires_at: 0, expected_version: 0 }),
        Op::RoleRevoke(wo::RoleRevoke { scope_id: id(2), role: 2, member: id(3), expected_version: 1 }),
        Op::WaveCreate(wo::WaveCreate { wave_type: 1, read_group: g, ..Default::default() }),
        Op::WavePolicyReplace(Box::new(wo::WavePolicyReplace {
            wave_id: id(2),
            expected_version: 1,
            post_group: g,
            ..Default::default()
        })),
        Op::WaveClose(wo::WaveClose { wave_id: id(2), expected_version: 1, disposition: 1 }),
        Op::ModerationDecide(wo::ModerationDecide {
            wave_id: id(2),
            policy_version: 1,
            action: 1,
            subjects: vec![wo::SubjectRef { subject_id: id(4), version: 1 }],
            reason_hash: id(5),
            until: 0,
        }),
        Op::VoteSet(wo::VoteSet {
            decision_id: id(6),
            expected_config_version: 1,
            entry_id: id(4),
            amount: 1,
            prior_vote_version: 0,
            budget_scope: 1,
        }),
        Op::PollBallotSet(wo::PollBallotSet { poll_id: id(7), selection: 1, prior_version: 0, wallet: [9; 20] }),
        Op::SettlementRequest(wo::SettlementRequest { decision_id: id(6), occurrence: 0, max_entries: 1 }),
        Op::VoteRelease(wo::VoteRelease { decision_id: id(6), voter: id(3) }),
    ]
}

#[test]
fn row_7_runs_its_operations_and_no_earlier_rule_set_does() {
    for op in bodies() {
        let c = op.code();
        let a = admit(&signed(header(), &op), &row7()).unwrap_or_else(|r| panic!("0x{c:04X}: {r}"));
        assert_eq!(a.op, op, "0x{c:04X} decodes as signed");
        // Step 1: defined, not run, before the body.
        for r in [row6(), rules(), gated()] {
            assert_eq!(admit(&signed(header(), &op), &r).map(|_| ()), Err(Reject::new(codes::UNKNOWN_VERSION)));
        }
    }
}

#[test]
fn step_5_wallets_session_keys_and_principal_zero() {
    let r = row7();
    for op in bodies() {
        let c = op.code();
        let session = admit(&signed(TxHeader { max_work: 1_000_000, ..session_header() }, &op), &r).map(|_| ());
        if matches!(c, code::VOTE_SET | code::POLL_BALLOT_SET) {
            assert_eq!(session, Ok(()), "0x{c:04X}: a session key signs it");
        } else {
            assert_eq!(session, Err(Reject::header(codes::WALLET_ONLY_OP, 3)), "0x{c:04X}: wallet-only");
        }
        let zero = admit(&signed(TxHeader { principal: ZERO32, ..header() }, &op), &r).map(|_| ());
        if matches!(c, code::SETTLEMENT_REQUEST | code::VOTE_RELEASE) {
            assert_eq!(zero, Ok(()), "0x{c:04X}: an address account sends it");
        } else {
            assert_eq!(zero.map_err(|e| e.code), Err(codes::PRE_IDENTITY_OP), "0x{c:04X}: needs a principal");
        }
    }
}

#[test]
fn a_grant_may_list_votes_and_ballots_from_row_7() {
    let fee_only = |ops: Vec<u16>| {
        Op::CapabilityGrant(CapabilityGrant {
            ops,
            budgets: vec![BudgetLimit { kind: 4, asset_id: chain_tx::ids::asset_fake6529(), limit: 10u128.pow(18) }],
            ..grant()
        })
    };
    for ops in [vec![code::VOTE_SET], vec![code::POLL_BALLOT_SET], vec![code::VOTE_SET, code::POLL_BALLOT_SET]] {
        let g = fee_only(ops.clone());
        assert_eq!(admit(&signed(header(), &g), &row7()).map(|_| ()), Ok(()), "{ops:?}: a FEE budget alone");
        assert!(admit(&signed(header(), &g), &row6()).is_err(), "{ops:?}: not before row 7");
    }
    // Every other row-7 code stays out of a grant.
    for c in [code::GROUP_CREATE, code::SUBMISSION_CREATE, code::SETTLEMENT_REQUEST] {
        assert!(admit(&signed(header(), &fee_only(vec![c])), &row7()).is_err(), "0x{c:04X}");
    }
}

#[test]
fn rating_a_wave_needs_waves_and_rep() {
    let wave = RatingSet {
        matter: 1,
        target_kind: TARGET_WAVE,
        target: [0x0c; 32],
        category: ZERO32,
        category_name: String::new(),
        value: 5,
        prior_version: 0,
    };
    let go = |o: RatingSet, r: &Rules| admit(&signed(header(), &Op::RatingSet(o)), r).map(|_| ());
    assert_eq!(go(wave.clone(), &row7()), Ok(()));
    assert_eq!(go(wave.clone(), &row6()), Err(Reject::field(codes::FIELD_RULE, 2, 0)), "no waves");
    assert_eq!(go(wave.clone(), &rules()), Err(Reject::field(codes::FIELD_RULE, 2, 0)), "rule set L");
    assert_eq!(go(RatingSet { matter: 2, ..wave.clone() }, &row7()), Err(Reject::field(codes::FIELD_RULE, 2, 0)));
    // A wave's id may be p's own bytes: only a principal target is checked
    // against p.
    assert_eq!(go(RatingSet { target: principal(), ..wave.clone() }, &row7()), Ok(()));
    let named = RatingSet { category: chain_tx::ids::category_id("Memes"), category_name: "Memes".into(), ..wave };
    assert_eq!(go(named, &row7()), Ok(()));
}
