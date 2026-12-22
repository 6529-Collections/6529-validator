//! The 6529 NFT's content changes at admission (rule version 18,
//! `content`), under a rule set built with `content::opened`, never a
//! rule-version number: step 1 where they aren't open, step 5's signers
//! (all four wallet-only; CONTENT_ACCEPT at principal zero alone, the other
//! three for an identity), step 6 through the envelope, and the classes an
//! identity's policy and a wallet's own rules give them.

use chain_tx::codes::{self, Reject};
use chain_tx::content_ops::{self as co, act, object_kind, slot, HOLDER_PATH};
use chain_tx::envelope::admit;
use chain_tx::hash::ZERO32;
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::market_ops::{self, side};
use chain_tx::ops::{code, Op};
use chain_tx::shared::class;
use chain_tx::wallet_rules::{wallet_op, WalletOp};
use chain_tx::{Rules, TxHeader};

mod common;

use common::v1::*;

fn market() -> Rules {
    Rules::market_preview(NETWORK_ID_VALIDATOR_2)
}

fn content() -> Rules {
    chain_tx::content::opened(market())
}

fn header() -> TxHeader {
    TxHeader { max_work: 1_000_000, ..wallet_header() }
}

fn zero() -> TxHeader {
    TxHeader { principal: ZERO32, ..header() }
}

fn renounce() -> co::PowerRenounce {
    co::PowerRenounce { object_kind: object_kind::WORK, object_id: [9; 32], power: 4, creator: HOLDER_PATH }
}

fn offer() -> co::ContentSet {
    co::ContentSet {
        work_id: [9; 32],
        act: act::OFFER,
        manifest_hash: [6; 32],
        content_root: [5; 32],
        content_cid: cid(),
        note_hash: ZERO32,
    }
}

fn cancel() -> co::PowerCancel {
    co::PowerCancel {
        object_kind: object_kind::WORK,
        object_id: [9; 32],
        slot: slot::MODE_FREEZE,
        index: 0,
        creator: HOLDER_PATH,
    }
}

fn accept() -> co::ContentAccept {
    co::ContentAccept { work_id: [9; 32], class_index: 1, serial: 0, version: 2 }
}

/// One valid body of each, with the header that signs it: the holding
/// wallet at principal zero for an acceptance, an identity's wallet for the
/// rest.
fn bodies() -> Vec<(Op, TxHeader)> {
    vec![
        (Op::PowerRenounce(renounce()), header()),
        (Op::ContentSet(offer()), header()),
        (Op::PowerCancel(cancel()), header()),
        (Op::ContentAccept(accept()), zero()),
    ]
}

#[test]
fn they_run_where_opened_and_nowhere_before() {
    for (op, h) in bodies() {
        let c = op.code();
        let a = admit(&signed(h.clone(), &op), &content()).unwrap_or_else(|r| panic!("0x{c:04X}: {r}"));
        assert_eq!(a.op, op, "0x{c:04X} decodes as signed");
        // Step 1: defined, not run, before the body, under the rule sets
        // that don't open them.
        for r in [market(), Rules::nft_held_preview(NETWORK_ID_VALIDATOR_2), rules(), gated()] {
            assert_eq!(admit(&signed(h.clone(), &op), &r).map(|_| ()), Err(Reject::new(codes::UNKNOWN_VERSION)));
        }
    }
}

#[test]
fn step_5_wallets_only_and_the_principal_each_takes() {
    let r = content();
    let pre = Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
    for (op, h) in bodies() {
        let c = op.code();
        let zero_only = c == code::CONTENT_ACCEPT;
        assert_eq!(r.principal_zero_only_ops.contains(&c), zero_only, "0x{c:04X}");
        assert_eq!(r.principal_zero_ops.contains(&c), zero_only, "0x{c:04X}");
        assert!(r.wallet_only_ops.contains(&c), "0x{c:04X}");
        if zero_only {
            // The holding wallet accepts as itself; for an identity, 0x020C.
            assert_eq!(admit(&signed(header(), &op), &r).map(|_| ()), pre, "0x{c:04X}: for an identity");
        } else {
            let session = admit(&signed(TxHeader { max_work: 1_000_000, ..session_header() }, &op), &r).map(|_| ());
            assert_eq!(session, Err(Reject::header(codes::WALLET_ONLY_OP, 3)), "0x{c:04X}: wallet-only");
            assert_eq!(admit(&signed(zero(), &op), &r).map(|_| ()), pre, "0x{c:04X}: an identity's");
        }
        assert_eq!(admit(&signed(h, &op), &r).map(|_| ()), Ok(()), "0x{c:04X}");
    }
}

#[test]
fn step_6_through_the_envelope() {
    let r = content();
    let go = |op: Op, h: TxHeader| admit(&signed(h, &op), &r).map(|_| ());
    let freeze = co::ContentSet {
        act: act::FREEZE,
        manifest_hash: ZERO32,
        content_root: ZERO32,
        content_cid: vec![],
        ..offer()
    };
    assert_eq!(go(Op::ContentSet(freeze.clone()), header()), Ok(()));
    let three = co::ContentSet { act: 3, ..offer() };
    assert_eq!(go(Op::ContentSet(three), header()), Err(Reject::field(codes::BAD_ENUM, 2, 0)));
    assert_eq!(
        go(Op::ContentSet(co::ContentSet { note_hash: [1; 32], ..freeze }), header()),
        Err(Reject::field(codes::FIELD_RULE, 6, 0))
    );
    let royalty = co::PowerRenounce { power: 7, ..renounce() };
    assert_eq!(go(Op::PowerRenounce(royalty), header()), Err(Reject::field(codes::BAD_ENUM, 3, 0)));
    let close = co::PowerCancel { slot: slot::CLASS_CLOSE, index: 1, ..cancel() };
    assert_eq!(go(Op::PowerCancel(close), header()), Err(Reject::field(codes::BAD_ENUM, 3, 0)));
    let early = co::ContentAccept { version: 1, ..accept() };
    assert_eq!(go(Op::ContentAccept(early), zero()), Err(Reject::field(codes::FIELD_BOUND, 4, 0)));
}

/// An identity's policy governs the offer, the freeze and the renounce
/// under MONEY (1.30), and not the cancel, which one bound wallet other
/// than the act's signs; the acceptance, at principal zero, takes none. A
/// wallet's own rules (1.29) class the cancel a revoke, which passes while
/// the wallet is locked, and the rest MONEY.
#[test]
fn the_classes() {
    let r = content();
    let currency = r.currency_asset;
    let want = [
        (code::POWER_RENOUNCE, Some(class::MONEY), WalletOp::Money),
        (code::CONTENT_SET, Some(class::MONEY), WalletOp::Money),
        (code::POWER_CANCEL, None, WalletOp::Revoke),
        (code::CONTENT_ACCEPT, None, WalletOp::Money),
    ];
    for (op, h) in bodies() {
        let c = op.code();
        let &(_, policy, wallet) = want.iter().find(|w| w.0 == c).unwrap();
        let a = admit(&signed(h, &op), &r).unwrap();
        assert_eq!(a.policy_class(), policy, "0x{c:04X}");
        assert_eq!(chain_tx::shared::class_of(c), policy, "0x{c:04X}");
        assert_eq!(wallet_op(&op, T0, &currency), Some(wallet), "0x{c:04X}");
    }
    // A freeze is the same type, and the same class.
    let freeze = Op::ContentSet(co::ContentSet { act: act::FREEZE, ..co::ContentSet::default() });
    assert_eq!(wallet_op(&freeze, T0, &currency), Some(WalletOp::Money));
    // A shared account signs none of them (1.9's list has no NFT operation).
    for (op, _) in bodies() {
        assert!(!chain_tx::envelope::SHARED_ACCOUNT_OPS.contains(&op.code()), "0x{:04X}", op.code());
    }
}

/// The content changes open nothing of the market: BUY orders and the
/// fill's serial stay shut where the PROPOSE mode is open.
#[test]
fn the_market_stays_as_rule_version_14_opened_it() {
    let r = content();
    assert_eq!(*market_ops::Open::of(&r), market_ops::Open::RV14);
    assert!(!market_ops::Open::of(&r).sides.contains(&side::BUY));
    assert!(!market_ops::Open::of(&r).fill_serial);
    assert_eq!(*chain_tx::nft_ops::Open::of(&r), chain_tx::nft_ops::Open::RV18);
}
