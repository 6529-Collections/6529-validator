//! Rule version 13's two operations at admission (P61 "Reading Ethereum by
//! proof: rule version 13"), under its rule set as the tests see it
//! (`Rules::eth_input_preview`): step 1 under every rule set that does not
//! run them (0x0107, before the body; the [NEXT] v1Refusals cases), step
//! 5's signers (wallet-only, principal zero or p) and step 6 through
//! admission. Step 9's bound, which reads state, is chain-exec's.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::admit;
use chain_tx::eth_ops::{ExternalCheckpointSubmit, ExternalInputSubmit};
use chain_tx::eth_proof::trie;
use chain_tx::hash::ZERO32;
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::ops::Op;
use chain_tx::rules::EthStart;
use chain_tx::{Rules, TxHeader};

mod common;

use common::v1::*;

fn eth() -> Rules {
    Rules::eth_input_preview(NETWORK_ID_VALIDATOR_2, EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 })
}

fn header() -> TxHeader {
    TxHeader { max_work: 1_000_000, ..wallet_header() }
}

/// A header of 21 items (Prague's layout), its numbers small.
fn header_rlp(number: u8) -> Vec<u8> {
    let mut items: Vec<u8> = Vec::new();
    for i in 0..21 {
        match i {
            0 | 3 | 5 => {
                items.push(0xA0);
                items.extend([i as u8 + 1; 32]);
            }
            8 => items.push(number),
            11 => items.push(0x05),
            _ => items.push(0x80),
        }
    }
    let mut out = chain_tx::eth_proof::list_header(items.len());
    out.extend(items);
    out
}

/// One valid body of each.
fn bodies() -> Vec<Op> {
    vec![
        Op::ExternalCheckpointSubmit(ExternalCheckpointSubmit {
            header: header_rlp(9),
            via: 1,
            child: header_rlp(10),
            anchor: 0,
        }),
        Op::ExternalInputSubmit(ExternalInputSubmit {
            trie: trie::STATE,
            number: 9,
            account: [7; 20],
            nodes: vec![vec![0xC0; 40]],
            ..ExternalInputSubmit::default()
        }),
    ]
}

#[test]
fn the_rule_version_runs_them_and_no_earlier_rule_set_does() {
    for op in bodies() {
        let c = op.code();
        let a = admit(&signed(header(), &op), &eth()).unwrap_or_else(|r| panic!("0x{c:04X}: {r}"));
        assert_eq!(a.op, op, "0x{c:04X} decodes as signed");
        // Step 1: defined, not run, before the body: rule version 1, rule
        // set L, rows 6, 7 and 8 (before the input in any table).
        for r in [
            gated(),
            rules(),
            Rules::row6_preview(NETWORK_ID_VALIDATOR_2),
            Rules::row7_preview(NETWORK_ID_VALIDATOR_2),
            Rules::handles_preview(NETWORK_ID_VALIDATOR_2),
        ] {
            assert_eq!(admit(&signed(header(), &op), &r).map(|_| ()), Err(Reject::new(codes::UNKNOWN_VERSION)));
        }
    }
    // And every rule version of the table, as its row defines it: none
    // before the row that registers ethStart, each from it on (the switch
    // included), whatever its number.
    let row = chain_tx::versions::FIRST_CHAIN
        .iter()
        .position(|r| r.keys_added.contains(&chain_tx::params::ETH_START))
        .map(|i| i as u32 + 1);
    for v in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = chain_tx::versions::definition(v).unwrap();
        let open = row.is_some_and(|r| v >= r);
        assert_eq!((d.runs(0x0D01, 1), d.runs(0x0D02, 1)), (open, open), "rule version {v}");
    }
}

/// The signer table: the wallet with principal zero, or a bound wallet
/// with p; never a session key (0x020D, header field 3).
#[test]
fn step_5_the_wallet_or_a_bound_wallet() {
    let r = eth();
    for op in bodies() {
        let c = op.code();
        let session = admit(&signed(TxHeader { max_work: 1_000_000, ..session_header() }, &op), &r).map(|_| ());
        assert_eq!(session, Err(Reject::header(codes::WALLET_ONLY_OP, 3)), "0x{c:04X}: wallet-only");
        let zero = admit(&signed(TxHeader { principal: ZERO32, ..header() }, &op), &r).map(|_| ());
        assert_eq!(zero, Ok(()), "0x{c:04X}: the wallet as itself");
        assert_eq!(admit(&signed(header(), &op), &r).map(|_| ()), Ok(()), "0x{c:04X}: a bound wallet with p");
    }
}

/// Step 6 through admission: one refusal of each body, with its field.
#[test]
fn step_6_at_admission() {
    let r = eth();
    let go = |op: &Op| admit(&signed(header(), op), &r).map(|_| ());
    let mut cp = match &bodies()[0] {
        Op::ExternalCheckpointSubmit(c) => c.clone(),
        _ => unreachable!(),
    };
    cp.via = 3;
    assert_eq!(go(&Op::ExternalCheckpointSubmit(cp.clone())), Err(Reject::field(codes::BAD_ENUM, 2, 0)));
    cp.via = 2;
    assert_eq!(go(&Op::ExternalCheckpointSubmit(cp.clone())), Err(Reject::field(codes::FIELD_RULE, 3, 0)));
    cp.child = vec![];
    assert_eq!(go(&Op::ExternalCheckpointSubmit(cp.clone())), Err(Reject::field(codes::FIELD_RULE, 4, 0)));
    cp.anchor = 100;
    assert_eq!(go(&Op::ExternalCheckpointSubmit(cp)), Ok(()), "HISTORY from an anchor");
    let input = ExternalInputSubmit {
        trie: trie::STATE,
        number: 9,
        account: [7; 20],
        nodes: vec![vec![0xC0; 3_600], vec![1]],
        ..ExternalInputSubmit::default()
    };
    assert_eq!(go(&Op::ExternalInputSubmit(input)), Err(Reject::field(codes::FIELD_BOUND, 6, 2)));
}
