//! Rule version 18's bridge operations at admission (P61 1.26, "Bridge"), under its rule set as the tests see it
//! (`Rules::bridge_preview`): step 1 under every rule set that does not run
//! them (0x0107, before the body), step 5's signers (wallet-only;
//! BRIDGE_LOCK and BRIDGE_BURN at principal zero alone, BRIDGE_REFUND at
//! principal zero or p) and step 6 through admission. Step 9's bound,
//! which reads state, is chain-exec's.

use chain_tx::bridge_ops::{BridgeBurn, BridgeLock, BridgeRefund};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::admit;
use chain_tx::hash::{address_word, ZERO32};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::ops::Op;
use chain_tx::rules::EthStart;
use chain_tx::{Rules, TxHeader};

mod common;

use common::v1::*;

fn bridge() -> Rules {
    Rules::bridge_preview(NETWORK_ID_VALIDATOR_2, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 })
}

fn header() -> TxHeader {
    TxHeader { max_work: 2_000_000, ..wallet_header() }
}

fn zero_header() -> TxHeader {
    TxHeader { principal: ZERO32, ..header() }
}

fn lock() -> Op {
    Op::BridgeLock(BridgeLock { line_id: [1; 32], amount: 25, recipient: address_word(&[5; 20]) })
}

fn burn() -> Op {
    Op::BridgeBurn(BridgeBurn { line_id: [1; 32], amount: 25, recipient: address_word(&[5; 20]) })
}

fn refund() -> Op {
    Op::BridgeRefund(BridgeRefund { n: 3 })
}

/// The bridge's rule set runs the three, the rule sets it is built over
/// don't, and row 18 of the table runs them first (P61 1.26, rule version
/// 18), the switch after it too.
#[test]
fn the_bridge_runs_them_and_row_18_first() {
    for op in [lock(), burn(), refund()] {
        let c = op.code();
        let a = admit(&signed(zero_header(), &op), &bridge()).unwrap_or_else(|r| panic!("0x{c:04X}: {r}"));
        assert_eq!(a.op, op, "0x{c:04X} decodes as signed");
        for r in [
            gated(),
            rules(),
            Rules::ptdh_preview(NETWORK_ID_VALIDATOR_2),
            Rules::eth_input_preview(NETWORK_ID_VALIDATOR_2, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 }),
            Rules::eth_lines_preview(NETWORK_ID_VALIDATOR_2, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 }),
        ] {
            assert_eq!(
                admit(&signed(zero_header(), &op), &r).map(|_| ()),
                Err(Reject::new(codes::UNKNOWN_VERSION)),
                "0x{c:04X}"
            );
        }
    }
    // Every row of the table, the switch included: rows 1 to 17 run none,
    // row 18 and the switch all three.
    for v in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = chain_tx::versions::definition(v).unwrap();
        let open = v >= 18;
        assert!([0x1301, 0x1302, 0x1304].iter().all(|c| d.runs(*c, 1) == open), "rule version {v}");
    }
}

/// The signer table: the wallet; a lock and a burn at principal zero alone
/// (0x020C, header field 2), so a session key, which signs for a
/// principal, fails there first; a refund at principal zero or p, never by
/// a session key (0x020D, header field 3). At p an identity's policy
/// classes a refund POLICY; at principal zero no policy governs any of the
/// three.
#[test]
fn step_5_the_signers() {
    let r = bridge();
    let session = TxHeader { max_work: 2_000_000, ..session_header() };
    for op in [lock(), burn(), refund()] {
        let c = op.code();
        let a = admit(&signed(zero_header(), &op), &r).unwrap_or_else(|e| panic!("0x{c:04X}: {e}"));
        assert_eq!(a.policy_class(), None, "0x{c:04X}: the wallet as itself");
    }
    for op in [lock(), burn()] {
        let c = op.code();
        let zero_only = Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
        assert_eq!(admit(&signed(header(), &op), &r).map(|_| ()), zero_only, "0x{c:04X}: principal zero alone");
        assert_eq!(admit(&signed(session.clone(), &op), &r).map(|_| ()), zero_only, "0x{c:04X}: a session key");
    }
    let a = admit(&signed(header(), &refund()), &r).expect("a refund by a bound wallet with p");
    assert_eq!(a.policy_class(), Some(chain_tx::shared::class::POLICY), "a refund at p");
    assert_eq!(
        admit(&signed(session, &refund()), &r).map(|_| ()),
        Err(Reject::header(codes::WALLET_ONLY_OP, 3)),
        "a refund by a session key"
    );
}

/// Step 6 through admission, in field order.
#[test]
fn step_6_at_admission() {
    let r = bridge();
    let go = |op: Op| admit(&signed(zero_header(), &op), &r).map(|_| ());
    let l = BridgeLock { line_id: [1; 32], amount: 25, recipient: address_word(&[5; 20]) };
    assert_eq!(
        go(Op::BridgeLock(BridgeLock { line_id: ZERO32, ..l.clone() })),
        Err(Reject::field(codes::FIELD_RULE, 1, 0))
    );
    assert_eq!(go(Op::BridgeLock(BridgeLock { amount: 0, ..l.clone() })), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
    assert_eq!(
        go(Op::BridgeLock(BridgeLock { recipient: [1; 32], ..l.clone() })),
        Err(Reject::field(codes::FIELD_RULE, 3, 0))
    );
    assert_eq!(go(Op::BridgeRefund(BridgeRefund { n: 0 })), Err(Reject::field(codes::FIELD_BOUND, 1, 0)));
}
