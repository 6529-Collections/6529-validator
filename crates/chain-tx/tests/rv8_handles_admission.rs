//! Rule version 8's handle limits at admission (P61, handle claims
//! limited by TDH): the keys row 8 registers, step 6's refusal of an
//! IDENTITY_CREATE that carries a handle, and the work the limits add to
//! HANDLE_CLAIM and IDENTITY_CREATE. Rule version 7 is unchanged.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{admit, SignedTx};
use chain_tx::hash::ZERO32;
use chain_tx::header::TxHeader;
use chain_tx::ops::{HandleClaim, IdentityCreate, Op};
use chain_tx::params::{registered_keys, KEYS_HANDLES};
use chain_tx::rules::Rules;
use chain_tx::testing::Wallet;
use chain_tx::work::admission_op_work;

const NET: [u8; 32] = [0x6e; 32];

/// The handle limits over row 7, as P61's rv8 vectors run them.
fn rv8() -> Rules {
    Rules::handles_preview(NET)
}

fn rv7() -> Rules {
    Rules::row7_preview(NET)
}

fn create(handle: &str) -> Op {
    Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: handle.into(), profile_doc_cid: vec![] })
}

fn signed(op: &Op) -> Vec<u8> {
    let w = Wallet::from_seed(b"rv8 handles admission wallet");
    let header = TxHeader {
        rule_version: 1,
        principal: ZERO32,
        key_type: 1,
        key_id: w.key_id(),
        not_before: 0,
        expires_at: 3_600_000,
        fee_mode: 3,
        max_fee: 10u128.pow(18),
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

#[test]
fn rule_version_8_registers_the_handle_keys() {
    // Over row 7: row 7's keys and the three, and no pTDH row.
    let r = rv8();
    assert!(r.handle_limits() && !rv7().handle_limits() && !r.ptdh());
    assert_eq!(r.version, 8);
    assert_eq!(r.keys_in_force().len(), registered_keys(7).len() + KEYS_HANDLES.len());
    assert!(registered_keys(7).iter().all(|k| r.keys_in_force().contains(k)));
    for k in KEYS_HANDLES {
        assert!(r.keys_in_force().contains(&k) && !registered_keys(7).contains(&k), "0x{k:04X}");
        assert!(!registered_keys(1).contains(&k), "0x{k:04X}: no rule version before 8");
    }
    let r = rv8();
    assert_eq!((r.handle_min_tdh, r.handle_claim_wait_ms, r.handle_season_days), (1_000, 2_592_000_000, 30));
    for (k, want) in chain_tx::handles::entry_params() {
        assert_eq!(r.param(k), Some(want), "0x{k:04X}");
    }
}

#[test]
fn rule_version_8_refuses_a_create_that_carries_a_handle() {
    // Step 6, 0x010D naming field 2; a malformed handle is 0x010B first;
    // an empty one is admitted.
    let field_rule = Err(Reject::field(codes::FIELD_RULE, 2, 0));
    assert_eq!(admit(&signed(&create("carol_3")), &rv8()).map(|_| ()), field_rule);
    assert_eq!(admit(&signed(&create("Carol 3")), &rv8()).map(|_| ()), Err(Reject::field(codes::BAD_TEXT, 2, 0)));
    assert_eq!(admit(&signed(&create("")), &rv8()).map(|_| ()), Ok(()));
    // Rule version 7 takes it.
    assert_eq!(admit(&signed(&create("carol_3")), &rv7()).map(|_| ()), Ok(()));
}

#[test]
fn the_limits_add_their_reads_to_the_opwork() {
    // HANDLE_CLAIM: rule version 6's 43,800 and three reads at 3,700, then 16
    // wallets at 7,400 each: 173,300.
    let claim = Op::HandleClaim(HandleClaim { handle: "alice_2".into(), expected_current: String::new() });
    assert_eq!(chain_tx::work::base_op_work_in(claim.code(), &rv8()), Some(54_900));
    assert_eq!(chain_tx::work::base_op_work_in(claim.code(), &rv7()), Some(43_800));
    assert_eq!(admission_op_work(&claim, &rv8()), Some(173_300));
    // The start's three reads are counted once: the admission is the start
    // and the 16 wallets, no more.
    assert_eq!(admission_op_work(&claim, &rv8()).unwrap() - 54_900, 16 * 7_400);
    assert_eq!(admission_op_work(&claim, &rv7()), Some(43_800));
    // IDENTITY_CREATE: one more read, Meta, for its anchor's boundCycle:
    // rule version 7's 61,300 and 3,700.
    let c = create("");
    assert_eq!(chain_tx::work::base_op_work_in(c.code(), &rv8()), Some(65_000));
    assert_eq!(chain_tx::work::base_op_work_in(c.code(), &rv7()), Some(61_300));
    let (with, without) = (admission_op_work(&c, &rv8()).unwrap(), admission_op_work(&c, &rv7()).unwrap());
    assert_eq!(with - without, 3_700);
    // IDENTITY_JOIN and IDENTITY_REMOVE: unchanged.
    let join = Op::IdentityJoin(chain_tx::ops::IdentityJoin { wallet: [1; 20] });
    let remove = Op::IdentityRemove(chain_tx::ops::IdentityRemove { wallet: [1; 20] });
    for op in [join, remove] {
        assert_eq!(admission_op_work(&op, &rv8()), admission_op_work(&op, &rv7()));
    }
}
