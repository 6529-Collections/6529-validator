//! Fee modes 1 and 2 for the AI row's three operations and the model
//! list's two (P61 1.34, fee sponsors, from rule version 11): rule version
//! 10's composition, the AI row over row 9, refuses them at step 5
//! (0x0309, header field 11); with rule version 11's sponsors over it
//! (`sponsor::opened`, as `Rules::ai_sponsors_preview` and the model
//! list's rule set have them) the five take them, since 1.34's refusals
//! (`sponsor::mode_refused`: `NO_SPONSOR`, and `NO_MODE2` for mode 2)
//! don't list them; and a header of mode 1 or 2 with no sponsorRef fails
//! 0x010E naming field 12. Each rule reads the definition, never a rule
//! version number.

use chain_tx::ai_models::ModelWithdraw;
use chain_tx::ai_ops::{ProviderRegister, ProviderUpdate, ServingGrant, ServingGrantPost};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{check_header, SignedTx};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, Op};
use chain_tx::rules::Rules;
use chain_tx::sponsor::{mode_refused, NO_MODE2, NO_SPONSOR};

const NET: B32 = [0x7d; 32];
const T0: u64 = 1_800_000_000_000;

/// The AI row's three, then the model list's two.
fn ops() -> [Op; 5] {
    [
        Op::ProviderRegister(ProviderRegister::default()),
        Op::ProviderUpdate(ProviderUpdate::default()),
        Op::ServingGrant(ServingGrant::Post(ServingGrantPost::default())),
        Op::ModelRegister(Box::default()),
        Op::ModelWithdraw(ModelWithdraw::default()),
    ]
}

/// A wallet's header at principal zero in fee mode `mode`, with
/// `sponsor_ref` (a sponsor's address word, as mode 2 takes it).
fn header(mode: u8, sponsor_ref: B32) -> TxHeader {
    TxHeader {
        rule_version: 1,
        principal: ZERO32,
        key_type: 1,
        key_id: address_word(&[0x42; 20]),
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: mode,
        sponsor_ref,
        max_fee: 10u128.pow(19),
        max_work: 3_000_000,
        ..TxHeader::default()
    }
}

fn tx(op: &Op, h: TxHeader) -> SignedTx {
    SignedTx {
        network_id: NET,
        header: h,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    }
}

fn sponsor() -> B32 {
    address_word(&[0x55; 20])
}

/// Rule version 10's composition takes fee mode 3 alone for the three:
/// modes 1 and 2 fail 0x0309 naming header field 11.
#[test]
fn rule_version_10_refuses_modes_1_and_2() {
    let r = Rules::ai_preview(NET);
    assert_eq!((r.fee_modes.clone(), r.pre_identity_fee_modes.clone()), (vec![3], vec![3]));
    for op in &ops()[..3] {
        assert_eq!(check_header(&tx(op, header(3, ZERO32)), &r), Ok(()), "0x{:04X}", op.code());
        for mode in [1, 2] {
            let got = check_header(&tx(op, header(mode, sponsor())), &r);
            assert_eq!(got, Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11)), "0x{:04X} mode {mode}", op.code());
        }
    }
}

/// With rule version 11's sponsors over the definition, the AI row's
/// three (`Rules::ai_sponsors_preview`) and with them the model list's two
/// (`Rules::ai_models_preview`, rule version 12's) take modes 1 and 2:
/// none is among the operations 1.34 refuses. Mode 1 or 2 with no
/// sponsorRef fails 0x010E naming header field 12, and mode 3 with one,
/// the same.
#[test]
fn with_sponsors_the_five_take_modes_1_and_2() {
    for (r, n) in [(Rules::ai_sponsors_preview(NET), 3), (Rules::ai_models_preview(NET), 5)] {
        assert_eq!((r.fee_modes.clone(), r.pre_identity_fee_modes.clone()), (vec![1, 2, 3], vec![1, 2, 3]));
        for op in &ops()[..n] {
            let c = op.code();
            for mode in [1, 2] {
                assert!(!mode_refused(c, mode), "0x{c:04X}");
                assert_eq!(check_header(&tx(op, header(mode, sponsor())), &r), Ok(()), "0x{c:04X} mode {mode}");
                let bare = check_header(&tx(op, header(mode, ZERO32)), &r);
                assert_eq!(bare, Err(Reject::header(codes::HEADER_RULE, 12)), "0x{c:04X} mode {mode}");
            }
            let stray = check_header(&tx(op, header(3, sponsor())), &r);
            assert_eq!(stray, Err(Reject::header(codes::HEADER_RULE, 12)), "0x{c:04X}");
        }
    }
    // 1.34's refusals, which hold for any operation they list and none of
    // the five.
    for c in NO_SPONSOR {
        assert!(mode_refused(c, 1) && mode_refused(c, 2));
    }
    assert_eq!(NO_MODE2, [code::IDENTITY_JOIN]);
    assert!(!mode_refused(code::IDENTITY_JOIN, 1) && mode_refused(code::IDENTITY_JOIN, 2));
}
