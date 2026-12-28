//! A contract wallet's authorization comes from a proven approval.
//! The test starts from a synthetic Ethereum head. The approvals
//! parameter is set only on the fixture, leaving the calendar intact.
use super::*;
use chain_exec::{
    typed::{EthApprovalProven, EthHeader, EthSlot},
    wallet_delegates,
};
use chain_tx::{
    approvals::{self as ap, ApprovalProve, ListEntry, KEY_TYPE_CONTRACT},
    wallet_delegates::{self as wd, WalletDelegateRenounce, WalletDelegateSet},
};

#[path = "approval_facts.rs"]
mod facts;

const SAFE: [u8; 20] = [0xc0; 20];
const H: u64 = 12_310_560;
const B: u64 = H;
const G: u64 = B - 1;
const FACTS: u64 = 2_875_228_256;

// The wallet has no EOA signature. Its intent commits to the signer list,
// the reserved approval nonce lane and this exact appointment.
fn appoint(x: &Run, delegate: [u8; 20]) -> (SignedTx, B32, B32) {
    let op = Op::WalletDelegateSet(WalletDelegateSet { delegate });
    let key_id = address_word(&SAFE);
    let header = TxHeader {
        rule_version: x.p.rules.version,
        principal: ZERO32,
        key_type: KEY_TYPE_CONTRACT,
        key_id,
        nonce_lane: ap::KEPT_LANE,
        nonce: nonce::expected(&x.s, &ZERO32, &key_id, ap::KEPT_LANE).unwrap(),
        not_before: x.now - 1000,
        expires_at: x.now + 60_000,
        fee_mode: 3,
        max_fee: 20_000_000_000_000_000_000,
        max_work: x.p.rules.max_tx_work,
        ..Default::default()
    };
    let t = SignedTx {
        network_id: x.p.rules.network_id,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![SigEntry { role: 0, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: vec![] }],
    };
    let list = ap::signers_hash(&[ListEntry::new(0, KEY_TYPE_CONTRACT, SAFE)]);
    let id = ap::approval_id(&t.tx_id().unwrap(), &list);
    (t, id, ap::change_id(1, &id))
}

fn prove(id: B32) -> Op {
    Op::ApprovalProve(ApprovalProve { wallet: SAFE, kind: 1, id, number: H, code_at: G })
}

pub(crate) fn prepare_appointment(x: &mut Run, delegate: [u8; 20]) -> [u8; 20] {
    assert_ne!(delegate, [0; 20]);
    attempt_appointment(x, delegate, 0);
    let installed = wallet_delegates::record(&x.s, &SAFE).unwrap().unwrap();
    assert_eq!((installed.delegate, installed.seq), (delegate, 1));
    SAFE
}

fn attempt_appointment(x: &mut Run, target: [u8; 20], want: u16) {
    assert!(ap::prove_open(&x.p.rules) && wd::signs(&x.p.rules));
    if x.p.rules.version == 19 {
        // The inherited NETWORK actions also run before the rehearsal switch.
        assert!(x.p.rules.joint_19());
    } else {
        assert!(actions::active(&x.p.rules));
    }
    money::credit(&mut x.s, HolderKind::Address, &address_word(&SAFE), &x.p.currency_asset, BAL).unwrap();
    let missing = Reject::signatures(codes::CONTRACT_PROOF_INVALID, 1);
    let (t, id, change) = appoint(x, target);
    let k = keys::eth_approval_proven(&SAFE, &change);
    x.submit_signed(0, t.clone(), Expected::Uncharged(missing), None, missing);
    let request = prove(id);
    x.address_op(1, &request, codes::STALE_REFERENCE);
    assert!(!records::exists(&x.s, &k).unwrap());
    facts::submit(x, change);
    x.address_op(1, &request, 0);
    let proof = typed::get::<EthApprovalProven, _>(&x.s, &k).unwrap();
    assert_eq!(
        proof,
        EthApprovalProven {
            number: H,
            eth_block: B,
            code_at: G,
            facts: FACTS,
            expires_ms: x.now + x.p.rules.eth_approval_lifetime_ms
        }
    );
    let (other, _, _) =
        appoint(x, if target == wallet(3).address() { wallet(4).address() } else { wallet(3).address() });
    x.submit_signed(0, other, Expected::Uncharged(missing), None, missing);
    assert_eq!(typed::get::<EthApprovalProven, _>(&x.s, &k).unwrap(), proof);
    x.submit_signed(0, t, Some(want), None, missing);
    assert!(!records::exists(&x.s, &k).unwrap());
}

fn funded_wallet_after_fees(x: &Run) -> u128 {
    // Slot zero in the fee ledger belongs to SAFE for this test.
    money::balance(&x.s, HolderKind::Address, &address_word(&SAFE), &x.cur()).unwrap() + x.paid[0]
}

#[test]
fn an_approved_end_without_a_delegate_still_consumes_its_approval() {
    let mut x = Run::new();
    x.p.rules.approvals_contract = ap::APPROVALS_CONTRACT;
    attempt_appointment(&mut x, [0; 20], codes::NO_DELEGATE);
    assert!(wallet_delegates::record(&x.s, &SAFE).unwrap().is_none());
    assert_eq!(funded_wallet_after_fees(&x), BAL);
    assert_eq!(x.cash(1), BAL);
}

#[test]
fn only_the_proven_contract_intent_can_appoint_a_delegate() {
    let mut x = Run::new();
    assert!(!ap::prove_open(&x.p.rules));
    let (candidate, id, _) = appoint(&x, wallet(2).address());
    let approval = prove(id);
    x.uncharged(
        1,
        ZERO32,
        (approval.code(), approval.version()),
        approval.to_value(),
        Reject::new(codes::UNKNOWN_VERSION),
    );
    x.submit_signed(
        0,
        candidate,
        Expected::Uncharged(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)),
        None,
        Reject::header(codes::NONCE, 7),
    );
    x.p.rules.approvals_contract = ap::APPROVALS_CONTRACT;
    let delegate = wallet(2).address();
    assert_eq!(super::prepare_appointment(&mut x, delegate), SAFE);
    let read = |x: &Run| wallet_delegates::record(&x.s, &SAFE).unwrap().unwrap();
    let resign = Op::WalletDelegateRenounce(WalletDelegateRenounce { wallet: SAFE });
    x.address_op(3, &resign, codes::NOT_DELEGATE);
    assert_eq!((read(&x).delegate, read(&x).seq), (delegate, 1));
    x.address_op(2, &resign, 0);
    x.address_op(2, &resign, codes::NOT_DELEGATE);
    assert_eq!((read(&x).delegate, read(&x).seq), ([0; 20], 2));
    assert_eq!(funded_wallet_after_fees(&x), BAL);
    for i in 1..=3 {
        assert_eq!(x.cash(i), BAL);
    }
}
