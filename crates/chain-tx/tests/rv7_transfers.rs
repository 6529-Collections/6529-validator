//! Rule version 7 refuses transfers into an identity (P61 1.15, 6.3): its
//! definition takes an ADDRESS recipient alone, so step 6 refuses a
//! BALANCE_TRANSFER to a PRINCIPAL with 0x010A naming field 3. The check
//! is stateless, so a draft and a submit refuse it alike, before any fee
//! or nonce. Rule version 6 takes both kinds. Transfers out stay open: an
//! identity sends to an address, and an address account (principal zero)
//! sends its own balance.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{admit, SignedTx};
use chain_tx::hash::{address_word, keccak256, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL};
use chain_tx::rules::Rules;
use chain_tx::testing::Wallet;
use chain_tx::versions;

const NET: [u8; 32] = [0x6e; 32];
const P: [u8; 32] = [0x51; 32];
const ONE: u128 = 1_000_000_000_000_000_000;

fn row(v: u32) -> Rules {
    match v {
        6 => Rules::row6_preview(NET),
        7 => Rules::row7_preview(NET),
        _ => Rules::ptdh_preview(NET),
    }
}

fn wallet() -> Wallet {
    Wallet::from_seed(b"rv7 transfers wallet")
}

/// A transfer of one coin to `recipient` of kind `kind`.
fn transfer(kind: u8, recipient: [u8; 32]) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: ids::asset_fake6529(),
        amount: ONE,
        recipient_kind: kind,
        recipient,
        memo: ZERO32,
    })
}

/// `op` at rule version `v`, for `principal`, signed by `wallet()`.
fn signed(v: u32, principal: [u8; 32], op: &Op) -> Vec<u8> {
    let w = wallet();
    let header = TxHeader {
        rule_version: v,
        principal,
        key_type: 1,
        key_id: w.key_id(),
        not_before: 0,
        expires_at: 3_600_000,
        fee_mode: 3,
        max_fee: ONE,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NET,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

fn friend() -> [u8; 32] {
    keccak256(b"rv7 friend principal")
}

fn an_address() -> [u8; 32] {
    address_word(&[0xa7; 20])
}

#[test]
fn row_7_takes_an_address_recipient_alone() {
    let six = versions::definition(6).unwrap();
    let seven = versions::definition(7).unwrap();
    assert_eq!(six.transfer_recipient_kinds, [RECIPIENT_PRINCIPAL, RECIPIENT_ADDRESS]);
    assert_eq!(seven.transfer_recipient_kinds, [RECIPIENT_ADDRESS]);
    // Row 8 keeps it; row 9's shared accounts put PRINCIPAL back (a
    // transfer may name a shared account, 1.9), and the pTDH row and the
    // switch keep that.
    for v in 8..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let want = if v >= 9 { vec![RECIPIENT_PRINCIPAL, RECIPIENT_ADDRESS] } else { vec![RECIPIENT_ADDRESS] };
        assert_eq!(versions::definition(v).unwrap().transfer_recipient_kinds, want, "{v}");
    }
    assert_eq!(row(7).transfer_recipient_kinds, [RECIPIENT_ADDRESS]);
    // Row 7 changes nothing else of row 6's transfer: it stays open, from
    // a principal and from principal zero, with no memo and no pending
    // credit.
    assert!(seven.runs(chain_tx::ops::code::BALANCE_TRANSFER, 1));
    assert!(seven.principal_zero_ops.contains(&chain_tx::ops::code::BALANCE_TRANSFER));
    assert!(!seven.principal_zero_only_ops.contains(&chain_tx::ops::code::BALANCE_TRANSFER));
    assert_eq!((seven.transfer_memo, seven.pending_credits), (six.transfer_memo, six.pending_credits));
}

#[test]
fn row_7_refuses_a_principal_recipient_at_step_6() {
    let bad_enum = Err(Reject::field(codes::BAD_ENUM, 3, 0));
    let into = transfer(RECIPIENT_PRINCIPAL, friend());
    // Row 6 admits it, from an identity and from an address account.
    for p in [P, ZERO32] {
        assert_eq!(admit(&signed(6, p, &into), &row(6)).map(|_| ()), Ok(()), "row 6, principal {:02x}", p[0]);
    }
    // Row 7 and the pTDH row refuse it, from either: 0x010A naming field
    // 3, the recipient's kind. Admission runs no state, so the draft and
    // the submit say the same, and no fee is due and no nonce used.
    for v in [7, 8] {
        for p in [P, ZERO32] {
            assert_eq!(admit(&signed(v, p, &into), &row(v)).map(|_| ()), bad_enum, "row {v}, principal {:02x}", p[0]);
        }
    }
    // Step 6 alone says the same.
    let h = TxHeader { principal: P, ..TxHeader::default() };
    assert_eq!(into.check(&h, &row(7)), bad_enum);
    assert_eq!(into.check(&h, &row(6)), Ok(()));
}

#[test]
fn row_7_keeps_transfers_out() {
    let out = transfer(RECIPIENT_ADDRESS, an_address());
    // An identity sends its leftover to an address; a bound wallet sends
    // its own balance at principal zero.
    for v in [6, 7, 8] {
        for p in [P, ZERO32] {
            assert_eq!(admit(&signed(v, p, &out), &row(v)).map(|_| ()), Ok(()), "row {v}, principal {:02x}", p[0]);
        }
    }
    // An unknown kind stays 0x010A at either row.
    let unknown = transfer(3, an_address());
    for v in [6, 7] {
        assert_eq!(admit(&signed(v, P, &unknown), &row(v)).map(|_| ()), Err(Reject::field(codes::BAD_ENUM, 3, 0)));
    }
}
