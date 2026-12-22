//! The shared accounts and identity policies row at admission (P61 1.9
//! under native membership, `chain_tx::multisig::open`), under
//! `Rules::multisig_preview`, and the same bytes under the pTDH row, which
//! has no `open`:
//! - IDENTITY_JOIN's co-signers after its joiner (step 5's list, step 8's
//!   recovery, which never counts the joiner);
//! - the classes that read the body (`Admitted::policy_class`), and a
//!   wallet's removal of itself, governed when a rule names it
//!   (`self_removal_governed`);
//! - an identity's first POLICY_SET, which every bound wallet signs
//!   (`Account::NoPolicy`), against rule set L's one wallet.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{
    admit, resolve, resolve_governed, self_removal_governed, verify_signature, Account, Admitted, SignedTx,
};
use chain_tx::header::{SigEntry, TxHeader, ROLE_JOINER};
use chain_tx::ops::{use_case, DelegationRevoke, DelegationSet, IdentityJoin, IdentityRemove, Op, ALL_COLLECTIONS};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, Policy, PolicyMember, PolicyNode};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::work::{sig_work, signatures_work};

const NET: [u8; 32] = [0x6f; 32];
const P: [u8; 32] = [0x52; 32];

fn w(name: &str) -> Wallet {
    Wallet::from_seed(format!("rv9 admission wallet {name}").as_bytes())
}

fn multisig() -> Rules {
    Rules::multisig_preview(NET)
}

/// `op` for P signed by `by`, then `rest(txId)`'s entries.
fn signed(op: &Op, by: &Wallet, rest: impl Fn(&[u8; 32]) -> Vec<SigEntry>) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal: P,
        key_type: 1,
        key_id: by.key_id(),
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
    tx.signatures = [vec![by.entry(&id)], rest(&id)].concat();
    tx.encode().unwrap()
}

fn join(wallet: [u8; 20]) -> Op {
    Op::IdentityJoin(IdentityJoin { wallet })
}

/// Two co-signers in ascending address order.
fn pair() -> (Wallet, Wallet) {
    let (x, y) = (w("B"), w("C"));
    if x.address() < y.address() {
        (x, y)
    } else {
        (y, x)
    }
}

#[test]
fn a_join_carries_cosigners_after_its_joiner() {
    let (a, j) = (w("A"), w("J"));
    let (b, c) = pair();
    let rest =
        |id: &[u8; 32]| vec![SigEntry { role: ROLE_JOINER, ..j.entry(id) }, b.cosigner_entry(id), c.cosigner_entry(id)];
    let bytes = signed(&join(j.address()), &a, rest);
    let adm = admit(&bytes, &multisig()).unwrap();
    let rec = verify_signature(&adm, None, &Native).unwrap();
    assert_eq!(rec.cosigners(), [b.address(), c.address()], "the joiner is no co-signer");
    assert_eq!(rec.count(), 3);
    assert_eq!(signatures_work(&adm.tx.signatures), Some(4 * sig_work(1).unwrap()));
    // The pTDH row has no `open`: max_cosigners 0, a third entry item 3.
    let r = admit(&bytes, &Rules::ptdh_preview(NET)).map(|_| ());
    assert_eq!(r, Err(Reject::signatures(codes::SIGNATURE_LIST, 3)));
    // Out of order: 0x010F naming the second co-signer, entry 4.
    let swapped =
        |id: &[u8; 32]| vec![SigEntry { role: ROLE_JOINER, ..j.entry(id) }, c.cosigner_entry(id), b.cosigner_entry(id)];
    let adm = admit(&signed(&join(j.address()), &a, swapped), &multisig()).unwrap();
    assert_eq!(verify_signature(&adm, None, &Native), Err(Reject::signatures(codes::SIGNATURE_LIST, 4)));
    // Entry 0 again as a co-signer: 0x010F at its entry.
    let again = |id: &[u8; 32]| vec![SigEntry { role: ROLE_JOINER, ..j.entry(id) }, a.cosigner_entry(id)];
    let adm = admit(&signed(&join(j.address()), &a, again), &multisig()).unwrap();
    assert_eq!(verify_signature(&adm, None, &Native), Err(Reject::signatures(codes::SIGNATURE_LIST, 3)));
    // A co-signer entry of another role: its own item.
    let role = |id: &[u8; 32]| {
        vec![SigEntry { role: ROLE_JOINER, ..j.entry(id) }, SigEntry { role: ROLE_JOINER, ..b.entry(id) }]
    };
    let r = admit(&signed(&join(j.address()), &a, role), &multisig()).map(|_| ());
    assert_eq!(r, Err(Reject::signatures(codes::SIGNATURE_LIST, 3)));
    // The joiner's own signature is still checked first: 0x0201, entry 2.
    let other = |id: &[u8; 32]| vec![SigEntry { role: ROLE_JOINER, ..b.entry(id) }, c.cosigner_entry(id)];
    let adm = admit(&signed(&join(j.address()), &a, other), &multisig()).unwrap();
    assert_eq!(verify_signature(&adm, None, &Native), Err(Reject::signatures(codes::BAD_SIGNATURE, 2)));
}

/// `op` for P signed by `by` alone, as step 9 takes it: the classes and the
/// signer rules read the header and the operation.
fn admitted(op: Op, by: &Wallet) -> Admitted {
    let tx = SignedTx::decode(&signed(&op, by, |_| vec![])).unwrap();
    let tx_id = tx.tx_id().unwrap();
    Admitted { tx, op, tx_id, size: 0 }
}

#[test]
fn the_classes_read_the_body() {
    let (a, b) = (w("A"), w("B"));
    assert_eq!(admitted(join(b.address()), &a).policy_class(), Some(class::POLICY));
    let remove = |x: &Wallet| Op::IdentityRemove(IdentityRemove { wallet: x.address() });
    assert_eq!(admitted(remove(&b), &a).policy_class(), Some(class::POLICY), "another wallet");
    assert_eq!(admitted(remove(&a), &a).policy_class(), None, "leaving");
    let delegation = |u| {
        Op::DelegationSet(DelegationSet {
            collection: ALL_COLLECTIONS,
            delegate: [0xde; 20],
            use_case: u,
            all_tokens: 1,
            token_id: [0; 32],
            expiry: u64::MAX,
        })
    };
    // DELEGATION_REVOKE of the same use cases is MONEY too: a revoke of
    // use case 1, 2, 3 or 997 changes where the identity's value goes.
    let revoke = |u| {
        Op::DelegationRevoke(DelegationRevoke {
            scope: 1,
            holder: P,
            collection: ALL_COLLECTIONS,
            delegate: [0xde; 20],
            use_case: u,
            all_tokens: 1,
            token_id: [0; 32],
        })
    };
    for (u, want) in [
        (use_case::ALL, Some(class::MONEY)),
        (use_case::MINTING, Some(class::MONEY)),
        (use_case::AIRDROPS, Some(class::MONEY)),
        (use_case::LAST_NAMED, None),
        (use_case::PRIMARY_ADDRESS, Some(class::MONEY)),
        (use_case::SUB_DELEGATION, None),
    ] {
        assert_eq!(admitted(delegation(u), &a).policy_class(), want, "use case {u}");
        assert_eq!(admitted(revoke(u), &a).policy_class(), want, "revoke, use case {u}");
    }
}

/// A wallet's removal of itself under identity policies (the rule
/// version 9 section): a POLICY operation when the policy in force or its
/// pending change names the wallet, else one wallet leaving alone.
#[test]
fn leaving_is_governed_when_a_rule_names_the_wallet() {
    let (a, b, c) = (w("A"), w("B"), w("C"));
    let bound = |_: &[u8; 20]| true;
    let ab = policy(&[&a, &b], 2);
    let account = Account::Identity { policy: Some(&ab), bound: &bound };
    let leave = |x: &Wallet| admitted(Op::IdentityRemove(IdentityRemove { wallet: x.address() }), x);
    assert!(self_removal_governed(&leave(&a), account, None), "A is named");
    assert!(!self_removal_governed(&leave(&c), account, None), "no rule names C");
    let abc = policy(&[&a, &b, &c], 2);
    assert!(self_removal_governed(&leave(&c), account, Some(&abc)), "the pending change names C");
    // Named by the pending change alone, C is no member of the policy in
    // force, so it cannot be entry 0 of its own removal: 0x0205, item 1.
    // The POLICY rule's members remove it.
    assert_eq!(
        resolve_governed(&leave(&c), &[], account, true).map(|_| ()),
        Err(Reject::signatures(codes::KEY_NOT_BOUND, 1))
    );
    let remove_b = admitted(Op::IdentityRemove(IdentityRemove { wallet: b.address() }), &a);
    assert!(!self_removal_governed(&remove_b, account, None), "another wallet's, governed by its class");
    let none = Account::Identity { policy: None, bound: &bound };
    assert!(!self_removal_governed(&leave(&a), none, None), "no policy in force");
    // A alone leaving "both of A and B": 0x0212; with B it passes. C, which
    // no rule names, leaves alone.
    let threshold = Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    assert_eq!(resolve_governed(&leave(&a), &[], account, true).map(|_| ()), threshold);
    assert!(resolve_governed(&leave(&a), &[b.address()], account, true).is_ok());
    assert!(resolve_governed(&leave(&c), &[], account, false).is_ok());
    // Ungoverned, as rule set L and rule versions 6 to 8 have it, A leaves
    // alone.
    assert!(resolve(&leave(&a), &[], account).is_ok());
}

/// Step 9 names a co-signer's own entry: IDENTITY_JOIN's co-signers start
/// after its joiner, so a bad first co-signer there is item 3, and on any
/// other operation item 2.
#[test]
fn step_9_names_a_cosigners_own_entry() {
    let (a, b, j, thief) = (w("A"), w("B"), w("J"), w("thief"));
    let ab = policy(&[&a, &b], 2);
    let ours = [a.address(), b.address()];
    let bound = |x: &[u8; 20]| ours.contains(x);
    let account = Account::Identity { policy: Some(&ab), bound: &bound };
    let joining = admitted(join(j.address()), &a);
    let run = |adm: &Admitted, cos: &[[u8; 20]]| resolve(adm, cos, account).map(|_| ());
    assert_eq!(run(&joining, &[thief.address()]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 3)));
    // A co-signer that recovers to the joiner's own address is no member.
    assert_eq!(run(&joining, &[j.address()]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 3)));
    assert_eq!(run(&joining, &[b.address(), b.address()]), Err(Reject::signatures(codes::SIGNATURE_LIST, 4)));
    assert_eq!(run(&joining, &[b.address()]), Ok(()));
    let remove = admitted(Op::IdentityRemove(IdentityRemove { wallet: b.address() }), &a);
    assert_eq!(run(&remove, &[thief.address()]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)));
    assert_eq!(run(&remove, &[b.address(), b.address()]), Err(Reject::signatures(codes::SIGNATURE_LIST, 3)));
}

fn policy(ws: &[&Wallet], k: u8) -> Policy {
    let n = ws.len() as u8;
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, (0..n).collect(), vec![k]));
        nodes
    };
    let members = ws.iter().map(|x| PolicyMember { kind: 1, id: x.key_id() }).collect();
    Policy::from_rules(members, vec![(class::MONEY, rule()), (class::POLICY, rule())])
}

#[test]
fn a_first_policy_is_signed_by_every_bound_wallet() {
    let (a, d) = (w("A"), w("D"));
    let (b, c) = pair();
    let set = admitted(Op::PolicySet(policy(&[&a, &b, &c], 2)), &a);
    let ours = [a.address(), b.address(), c.address()];
    let bound = |x: &[u8; 20]| ours.contains(x);
    let first = |wallets: u8| Account::NoPolicy { bound: &bound, wallets, control: false };
    let run = |cos: &[[u8; 20]], account| resolve(&set, cos, account).map(|s| s.cosigners);
    let threshold = Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    assert_eq!(run(&[], first(3)), threshold);
    assert_eq!(run(&[b.address()], first(3)), threshold);
    assert_eq!(run(&[b.address(), c.address()], first(3)), Ok(vec![b.address(), c.address()]));
    // An unbound signer names its entry; one listed twice 0x010F.
    assert_eq!(run(&[b.address(), d.address()], first(3)), Err(Reject::signatures(codes::KEY_NOT_BOUND, 3)));
    assert_eq!(run(&[b.address(), b.address()], first(3)), Err(Reject::signatures(codes::SIGNATURE_LIST, 3)));
    // More signers than wallets: 0x0212 too.
    assert_eq!(run(&[b.address(), c.address()], first(2)), threshold);
    // One wallet, one signature.
    assert_eq!(run(&[], first(1)), Ok(vec![]));
    // Rule set L's identity with no policy: one wallet, co-signers 0x010F.
    let l = Account::Identity { policy: None, bound: &bound };
    assert_eq!(run(&[], l), Ok(vec![]));
    assert_eq!(run(&[b.address()], l), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    // Any other operation of an identity with no policy keeps one signer.
    let profile = admitted(
        Op::ProfileReplace(chain_tx::ops::ProfileReplace { expected_version: 0, doc_cid: vec![1, 0x55, 0x12, 0x20] }),
        &a,
    );
    assert!(resolve(&profile, &[], first(3)).is_ok());
    assert_eq!(
        resolve(&profile, &[b.address()], first(3)).map(|_| ()),
        Err(Reject::signatures(codes::SIGNATURE_LIST, 2))
    );
    // A removal of another wallet with no policy is one wallet's at step 9;
    // its handler refuses it (0x2112).
    let remove = admitted(Op::IdentityRemove(IdentityRemove { wallet: b.address() }), &a);
    assert!(resolve(&remove, &[], first(3)).is_ok());
    // With a policy in force it is the POLICY rule's: "2 of 3" by A alone
    // fails, A and B pass.
    let p = policy(&[&a, &b, &c], 2);
    let with = Account::Identity { policy: Some(&p), bound: &bound };
    assert_eq!(resolve(&remove, &[], with).map(|_| ()), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
    assert!(resolve(&remove, &[c.address()], with).is_ok());
}
