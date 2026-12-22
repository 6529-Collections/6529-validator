//! Exercise the wallet authority rules together on the combined preview.
//! No key material or live approvals are needed here.
use chain_tx::approvals::{self as ap, KEY_TYPE_CONTRACT};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{SignedTx, SCHEMA_SIGNED_TX, SCHEMA_VERSION};
use chain_tx::header::TxHeader;
use chain_tx::ops::code;
use chain_tx::rules::Rules;
use chain_tx::wallet_delegates::{self as wd, KEY_TYPE_DELEGATE, WALLET_DELEGATE_RENOUNCE, WALLET_DELEGATE_SET};

fn prefix(r: &Rules, op: u16) -> Vec<u8> {
    let mut wire = Vec::new();
    wire.extend_from_slice(&SCHEMA_SIGNED_TX.to_be_bytes());
    wire.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
    wire.extend_from_slice(&r.network_id);
    TxHeader { rule_version: r.version, ..Default::default() }.encode(&mut wire);
    wire.extend_from_slice(&op.to_be_bytes());
    wire.extend_from_slice(&1u16.to_be_bytes());
    wire
}

#[test]
fn no_identity_signer_mark_or_approval_opt_in_is_admitted() {
    check_withdrawn(Rules::rule19_preview([6; 32]));
    check_withdrawn(Rules::rule19_devnet([6; 32]));
}

fn check_withdrawn(mut r: Rules) {
    assert_eq!(r.approvals_contract, [0; 20]);
    assert_eq!(codes::BAD_CID, 0x0111);
    assert_eq!((WALLET_DELEGATE_SET, WALLET_DELEGATE_RENOUNCE, ap::APPROVAL_PROVE), (0x0126, 0x0127, 0x0128));
    assert_eq!(
        SignedTx::decode_admitted(&prefix(&r, ap::APPROVAL_PROVE), &r),
        Err(Reject::new(codes::UNKNOWN_VERSION))
    );
    let denied = Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    let h = TxHeader { key_type: KEY_TYPE_CONTRACT, ..Default::default() };
    assert_eq!(ap::check_key_type(&h, WALLET_DELEGATE_SET, &r), denied);
    for contract in [[0; 20], [4; 20]] {
        r.approvals_contract = contract;
        for withdrawn in [0x0111, 0x0125] {
            assert!(!r.runs(withdrawn, 1));
            assert_eq!(SignedTx::decode_admitted(&prefix(&r, withdrawn), &r), Err(Reject::new(codes::UNKNOWN_OP)));
        }
    }
}

#[test]
fn members_share_identity_rights_but_only_the_safe_can_appoint_a_delegate() {
    check_roles(Rules::rule19_preview([6; 32]));
    check_roles(Rules::rule19_devnet([6; 32]));
    use chain_tx::schedule::{decode_schedule_file, Schedule};
    let bytes = include_bytes!("../../chain-node/release/schedule.bin");
    let s = Schedule::new(decode_schedule_file(bytes).unwrap(), chain_tx::ids::NETWORK_ID_CHAIN_1);
    assert!(s.check().is_empty());
    let r = s.rules((wd::RULE_VERSION - 1) as usize).unwrap();
    assert!(r.joint_19());
    check_roles(r.clone());
}

fn check_roles(mut r: Rules) {
    // A nonzero address alone cannot supply the delegate proof authority.
    for contract in [[0; 20], [4; 20]] {
        r.approvals_contract = contract;
        assert!(!wd::signs(&r));
        assert!(!ap::prove_open(&r));
        let h = TxHeader { key_type: KEY_TYPE_DELEGATE, ..Default::default() };
        assert_eq!(wd::check_key_type(&h, &r), Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)));
    }
    r.approvals_contract = ap::APPROVALS_CONTRACT;
    assert!(wd::signs(&r) && ap::prove_open(&r));
    let denied = Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    for key_type in [KEY_TYPE_CONTRACT, KEY_TYPE_DELEGATE] {
        let h = TxHeader { principal: [3; 32], key_type, ..Default::default() };
        for op in [code::IDENTITY_JOIN, code::IDENTITY_EXIT, code::PROFILE_REPLACE, code::BALANCE_TRANSFER] {
            assert!(wd::wallet_signer(key_type, op, &r));
            assert_eq!(wd::check_exceptions(&h, op, &r), Ok(()));
        }
        assert_eq!(wd::check_exceptions(&h, WALLET_DELEGATE_RENOUNCE, &r), denied);
        assert_eq!(wd::check_exceptions(&h, ap::APPROVAL_PROVE, &r), denied);
        let own = TxHeader { principal: [0; 32], nonce_lane: 15, ..h };
        assert_eq!(
            wd::check_exceptions(&own, WALLET_DELEGATE_SET, &r),
            if key_type == KEY_TYPE_CONTRACT { Ok(()) } else { denied }
        );
    }
    let resign = TxHeader { key_type: 1, ..Default::default() };
    assert_eq!(wd::check_exceptions(&resign, WALLET_DELEGATE_SET, &r), denied);
    assert_eq!(wd::check_exceptions(&resign, WALLET_DELEGATE_RENOUNCE, &r), Ok(()));
}
