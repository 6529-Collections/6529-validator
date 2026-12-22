//! Rule version 6's membership operations at admission (CHAIN-SPEC 1.14):
//! IDENTITY_JOIN's two signatures (step 5's list, step 8's joiner),
//! IDENTITY_REMOVE's one, their step-6 rule, and both refused at step 1 by
//! a rule version that doesn't accept them. Rule version 6's rule set is
//! `Rules::row6_preview` until the first chain's table holds row 6.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{admit, verify_signature, SignedTx};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_JOINER};
use chain_tx::ops::{IdentityJoin, IdentityRemove, Op};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::work::{sig_work, signatures_work};

const NET: [u8; 32] = [0x6e; 32];
const P: [u8; 32] = [0x51; 32];

fn rules() -> Rules {
    Rules::row6_preview(NET)
}

fn signer() -> Wallet {
    Wallet::from_seed(b"membership bound wallet")
}

fn joiner() -> Wallet {
    Wallet::from_seed(b"membership joining wallet")
}

/// `op` signed for P by `signer()`, then `rest(txId)`'s entries.
fn signed(op: &Op, rest: impl Fn(&[u8; 32]) -> Vec<SigEntry>) -> Vec<u8> {
    let w = signer();
    let header = TxHeader {
        rule_version: 6,
        principal: P,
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
    tx.signatures = [vec![w.entry(&id)], rest(&id)].concat();
    tx.encode().unwrap()
}

fn join(wallet: [u8; 20]) -> Op {
    Op::IdentityJoin(IdentityJoin { wallet })
}

fn joiner_entry(w: &Wallet, id: &[u8; 32]) -> SigEntry {
    SigEntry { role: ROLE_JOINER, ..w.entry(id) }
}

#[test]
fn a_join_carries_the_joiners_signature_as_entry_1() {
    let j = joiner();
    let bytes = signed(&join(j.address()), |id| vec![joiner_entry(&j, id)]);
    let a = admit(&bytes, &rules()).unwrap();
    let rec = verify_signature(&a, None, &Native).unwrap();
    assert!(rec.cosigners().is_empty(), "the joiner is no co-signer");
    // Its sigWork is a secp256k1 signature's, as a co-signer's.
    assert_eq!(signatures_work(&a.tx.signatures), Some(2 * sig_work(1).unwrap()));
}

#[test]
fn a_joins_signature_list() {
    let j = joiner();
    let list = |i| Err(Reject::signatures(codes::SIGNATURE_LIST, i));
    // One entry: item 0 of field 0x200.
    assert_eq!(admit(&signed(&join(j.address()), |_| vec![]), &rules()).map(|_| ()), list(0));
    // A wrong second entry: a co-signer's role, another key type, a short
    // signature or a proof, each item 2.
    let wrong: [fn(SigEntry) -> SigEntry; 4] = [
        |e| SigEntry { role: ROLE_COSIGNER, ..e },
        |e| SigEntry { key_type: 2, ..e },
        |e| SigEntry { sig: e.sig[..64].to_vec(), ..e },
        |e| SigEntry { proof: vec![1], ..e },
    ];
    for (i, f) in wrong.iter().enumerate() {
        let bytes = signed(&join(j.address()), |id| vec![f(joiner_entry(&j, id))]);
        assert_eq!(admit(&bytes, &rules()).map(|_| ()), list(2), "case {i}");
    }
    // A third entry: item 3.
    let bytes = signed(&join(j.address()), |id| vec![joiner_entry(&j, id), joiner_entry(&j, id)]);
    assert_eq!(admit(&bytes, &rules()).map(|_| ()), list(3));
}

#[test]
fn the_joiners_signature_must_recover_to_the_wallet() {
    // Step 8: entry 1 signed by another wallet fails 0x0201, detail
    // 0x200 << 16 | 2.
    let (j, other) = (joiner(), Wallet::from_seed(b"membership other wallet"));
    let a = admit(&signed(&join(j.address()), |id| vec![joiner_entry(&other, id)]), &rules()).unwrap();
    let r = verify_signature(&a, None, &Native).unwrap_err();
    assert_eq!(r, Reject::signatures(codes::BAD_SIGNATURE, 2));
    assert_eq!(r.detail, 0x200 << 16 | 2);
}

#[test]
fn a_joiner_entry_on_any_other_operation_fails() {
    // IDENTITY_REMOVE carries one signature: a JOINER entry is entry 2,
    // refused 0x010F naming it.
    let j = joiner();
    let remove = Op::IdentityRemove(IdentityRemove { wallet: j.address() });
    assert_eq!(admit(&signed(&remove, |_| vec![]), &rules()).map(|_| ()), Ok(()));
    let bytes = signed(&remove, |id| vec![joiner_entry(&j, id)]);
    assert_eq!(admit(&bytes, &rules()).map(|_| ()), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
}

#[test]
fn a_zero_wallet_fails_step_6() {
    let j = joiner();
    for op in [join([0; 20]), Op::IdentityRemove(IdentityRemove { wallet: [0; 20] })] {
        let bytes = signed(&op, |id| match op {
            Op::IdentityJoin(_) => vec![joiner_entry(&j, id)],
            _ => vec![],
        });
        assert_eq!(admit(&bytes, &rules()).map(|_| ()), Err(Reject::field(codes::FIELD_RULE, 1, 0)), "{op:?}");
    }
}

#[test]
fn rule_versions_1_to_5_refuse_them_at_step_1() {
    // Defined operations no earlier rule version accepts: 0x0107.
    let j = joiner();
    let mut v1 = Rules::v1(NET);
    v1.version = 6;
    for op in [join(j.address()), Op::IdentityRemove(IdentityRemove { wallet: j.address() })] {
        let bytes = signed(&op, |id| vec![joiner_entry(&j, id)]);
        assert_eq!(admit(&bytes, &v1).map(|_| ()), Err(Reject::new(codes::UNKNOWN_VERSION)), "{op:?}");
    }
}
