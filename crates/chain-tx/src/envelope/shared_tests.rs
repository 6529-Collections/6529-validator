//! A shared account's signer check and fee allowance from rule version 10:
//! - for an operation a member's own wallet table gives no class
//!   (`wallet_op`'s `None`). No operation a shared account runs lacks a
//!   class today, so these tests hand the class to the checks' inner
//!   forms, as `check_shared_signers` and `shared_wallet_counts` compute
//!   it;
//! - for a member wallet's contact (a HELPER of its own rules) before rule
//!   version 13 and from it (`member_helpers`), through the step 9 check,
//!   the count every reader shares, and the fee's fallback.

use super::*;
use crate::hash::address_word;
use crate::ops::BalanceTransfer;
use crate::shared::{class, node, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use crate::wallet_rules::{WalletOp, WalletPolicy};

/// The shared account.
const S: B32 = [0x5A; 32];
/// Member X, a wallet with a policy: P its everyday key, B its backup, R
/// a HELPER.
const X: [u8; 20] = [0x71; 20];
const P: [u8; 20] = [0x11; 20];
const B: [u8; 20] = [0x22; 20];
const R: [u8; 20] = [0x33; 20];
/// Member A, a plain wallet.
const A: [u8; 20] = [0x72; 20];
const ONE: u128 = 1_000_000_000_000_000_000;

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}
fn all(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ALL, inputs.to_vec(), vec![])
}
fn any(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ANY, inputs.to_vec(), vec![])
}
fn member(a: [u8; 20], kind: u8) -> PolicyMember {
    PolicyMember { kind, id: address_word(&a) }
}

/// X's wallet policy, the wallet rules' default personal wallet: EVERYDAY
/// P; MONEY ALL [P, B]; POLICY ALL [P, ANY [B, R]]; RECOVERY ANY [B, R];
/// STOP ANY [B, ALL [P, R]].
fn x_wallet() -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![member(P, MEMBER_WALLET), member(B, MEMBER_WALLET), member(R, MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, vec![m(1), m(0), m(2), all(&[1, 2]), any(&[0, 3])]),
        ],
        100 * ONE,
        7,
    )
}

/// The account's policy: members X and A, MONEY, POLICY and RECOVERY each
/// ANY [X, A].
fn account() -> Policy {
    let either = || vec![m(0), m(1), any(&[0, 1])];
    Policy::from_rules(
        vec![member(X, MEMBER_WALLET), member(A, MEMBER_WALLET)],
        vec![(class::MONEY, either()), (class::POLICY, either()), (class::RECOVERY, either())],
    )
}

/// A payment of the account's money, `keyId` naming `key_id`.
fn pay(key_id: [u8; 20]) -> Admitted {
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: [1; 32],
        amount: 5,
        recipient_kind: crate::ops::RECIPIENT_ADDRESS,
        recipient: address_word(&[0x99; 20]),
        memo: ZERO32,
    });
    let header = TxHeader {
        rule_version: 10,
        principal: S,
        key_type: 1,
        key_id: address_word(&key_id),
        expires_at: 1,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: [1; 32],
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    Admitted { tx, op, tx_id: [9; 32], size: 0 }
}

#[test]
fn a_member_with_a_wallet_policy_never_signs_an_operation_its_table_gives_no_class() {
    let wp = x_wallet();
    let members = [MemberWallet::Ruled { policy: &wp, locked: false }, MemberWallet::Plain];
    let a = pay(X);
    // X's P and B meet X's MONEY rule: the payment passes with its class.
    let paid = Some(WalletOp::Payment { amount: 5, field: 2 });
    let (signers, signer) = shared_signers(&a, Some(P), &[B], &account(), &members, paid, false).unwrap();
    assert_eq!((signers.cosigners, signer), (vec![B], X));
    // With no class the same keys meet nothing: 0x0212 naming no field,
    // as the wallet rules' judgement refuses it, never read as POLICY.
    let none = shared_signers(&a, Some(P), &[B], &account(), &members, None, false);
    assert_eq!(none, Err(Reject::new(codes::SIGNER_THRESHOLD)));
    // P alone meets X's EVERYDAY rule, so an EVERYDAY operation passes;
    // with no class it fares no better.
    assert!(shared_signers(&a, Some(P), &[], &account(), &members, Some(WalletOp::Everyday), false).is_ok());
    let none = shared_signers(&a, Some(P), &[], &account(), &members, None, false);
    assert_eq!(none, Err(Reject::new(codes::SIGNER_THRESHOLD)));
    // A plain member that signs alone reads no wallet table: A's own
    // address counts for A, the class or none.
    let a = pay(A);
    for wop in [Some(WalletOp::Payment { amount: 5, field: 2 }), None] {
        let (signers, signer) = shared_signers(&a, Some(A), &[], &account(), &members, wop, false).unwrap();
        assert_eq!((signers.cosigners, signer), (vec![], A), "{wop:?}");
    }
}

#[test]
fn an_operation_a_members_table_gives_no_class_is_never_exempt_from_its_allowance() {
    let wp = x_wallet();
    let members = [MemberWallet::Ruled { policy: &wp, locked: false }, MemberWallet::Plain];
    let a = pay(X);
    // P alone meets neither X's MONEY rule nor its POLICY rule, so the
    // charge counts against X's allowance unless X's own table exempts the
    // operation, as its RECOVERY and STOP classes do.
    let counts = |wclass| wallet_counts(&a, &[P], &account(), &members, 0, wclass, CountRules::default());
    assert!(!counts(Some(class::RECOVERY)));
    assert!(!counts(Some(class::STOP)));
    assert!(counts(Some(class::MONEY)));
    assert!(counts(Some(class::POLICY)));
    assert!(counts(None), "an operation with no class is not exempt");
    // Keys that meet X's MONEY rule still keep the charge off it.
    assert!(!wallet_counts(&a, &[P, B], &account(), &members, 0, None, CountRules::default()));
}

/// `op` for the shared account, `keyId` naming `key_id`.
fn admitted(op: Op, key_id: [u8; 20]) -> Admitted {
    let header = TxHeader {
        rule_version: 13,
        principal: S,
        key_type: 1,
        key_id: address_word(&key_id),
        expires_at: 1,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: [1; 32],
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    Admitted { tx, op, tx_id: [9; 32], size: 0 }
}

/// The account's policy for the contact cases: members X and A, MONEY,
/// POLICY and RECOVERY each ALL [X, A], so X counts or the account is
/// short.
fn both() -> Policy {
    let both = || vec![m(0), m(1), all(&[0, 1])];
    Policy::from_rules(
        vec![member(X, MEMBER_WALLET), member(A, MEMBER_WALLET)],
        vec![(class::MONEY, both()), (class::POLICY, both()), (class::RECOVERY, both())],
    )
}

/// The rule set before rule version 13's helper rule and with it.
fn rules_at(helpers_never: bool) -> Rules {
    let r = Rules::row7_preview([1; 32]);
    if helpers_never {
        r.with_helpers_never_count()
    } else {
        r
    }
}

/// A member wallet's contact (R, a HELPER of X's rules) counts for X on
/// the four operations it may sign for X before rule version 13, and never
/// from it: then R counts for no member, so its entry is refused 0x0205
/// naming it, as any key no member counts. X's own keys still count.
/// - S's RECOVERY_START, A at entry 0 and R for X: before, R meets X's
///   RECOVERY (B or R) and X counts, so ALL [X, A] holds; from 13, 0x0205
///   at R's entry (item 2), and B in R's place counts.
/// - S's POLICY_CANCEL, A at entry 0, P and R for X: before, P and R meet
///   X's STOP (B, or P and R); from 13, 0x0205 at R's entry (item 3).
/// - On a BALANCE_TRANSFER, no contact's operation, R never counted; on
///   each of the four it may sign for X, as on these two.
#[test]
fn a_contact_counts_for_its_member_before_rule_version_13_and_never_from_it() {
    let wp = x_wallet();
    let members = [MemberWallet::Ruled { policy: &wp, locked: false }, MemberWallet::Plain];
    let new = both();
    let recovery = admitted(Op::RecoveryStart(new.clone()), A);
    let cancel = admitted(
        Op::PolicyCancel(crate::ops::PolicyCancel { kind: crate::ops::CANCEL_WEAKENING, proposal_id: ZERO32 }),
        A,
    );
    for helpers_never in [false, true] {
        let r = rules_at(helpers_never);
        assert_eq!(r.helpers_never_count_for_members(), helpers_never);
        let check = |a: &Admitted, cos: &[[u8; 20]]| check_shared_signers(a, Some(A), cos, &both(), &members, 0, &r);
        // R for X on S's RECOVERY_START.
        let got = check(&recovery, &[R]);
        match helpers_never {
            false => assert_eq!(got.map(|(s, w)| (s.cosigners, w)), Ok((vec![R], A))),
            true => assert_eq!(got.map(|_| ()), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2))),
        }
        // X's own B counts on both sides of the row.
        assert_eq!(check(&recovery, &[B]).map(|(s, _)| s.cosigners), Ok(vec![B]), "B, helpers_never {helpers_never}");
        // P and R for X on S's POLICY_CANCEL, X's STOP.
        let got = check(&cancel, &[P, R]);
        match helpers_never {
            false => assert!(got.is_ok(), "{got:?}"),
            true => assert_eq!(got.map(|_| ()), Err(Reject::signatures(codes::KEY_NOT_BOUND, 3))),
        }
        // The one count every reader shares.
        let counted = |a: &Admitted, k: [u8; 20]| shared_key_members(&both(), &members, &[k], a.tx.op_type, &r)[0];
        assert_eq!(counted(&recovery, R), (!helpers_never).then_some(0));
        assert_eq!(counted(&cancel, R), (!helpers_never).then_some(0));
        assert_eq!(counted(&pay(A), R), None, "no contact's operation");
        // Each operation a contact may sign for its wallet alike.
        for op_type in crate::wallet_rules::HELPER_OPS {
            let got = shared_key_members(&both(), &members, &[R], op_type, &r)[0];
            assert_eq!(got, (!helpers_never).then_some(0), "{op_type:#06x}, helpers_never {helpers_never}");
        }
        assert_eq!(counted(&recovery, B), Some(0));
    }
}

/// The fee's fallback reads the same count (`shared_wallet_counts`): on S's
/// POLICY_SET, P and R meet X's POLICY rule (P, and B or R) before rule
/// version 13, so a charge that falls to X doesn't count against X's own
/// allowance; from 13 R counts for no one, P alone meets nothing, and the
/// charge counts.
#[test]
fn the_fee_fallback_reads_the_same_count_of_a_contact() {
    let wp = x_wallet();
    let members = [MemberWallet::Ruled { policy: &wp, locked: false }, MemberWallet::Plain];
    let set = admitted(Op::PolicySet(both()), X);
    assert!(!shared_wallet_counts(&set, &[P, R], &both(), &members, 0, 0, &rules_at(false)), "P and R meet X's POLICY");
    assert!(shared_wallet_counts(&set, &[P, R], &both(), &members, 0, 0, &rules_at(true)), "P alone meets nothing");
    assert!(!shared_wallet_counts(&set, &[P, B], &both(), &members, 0, 0, &rules_at(true)), "P and B still do");
}

/// The rule set before rule version 13's shared cancel rule and with it.
fn cancel_rules(on: bool) -> Rules {
    let r = Rules::row7_preview([1; 32]);
    if on {
        r.with_shared_cancels_waiting()
    } else {
        r
    }
}

/// S's POLICY_CANCEL of `kind`, `keyId` naming A: the proposal or control
/// change it names for kinds 3 and 4, zero for the others.
fn cancel(kind: u8) -> Admitted {
    let proposal_id = if kind >= crate::ops::CANCEL_PROPOSAL { [kind; 32] } else { ZERO32 };
    admitted(Op::PolicyCancel(crate::ops::PolicyCancel { kind, proposal_id }), A)
}

/// A cancel of kind 1 or 2 that counts X through X's STOP rule (B alone,
/// beside A at entry 0, on S's ALL [X, A]): its keys are admitted under
/// both rule sets, and before rule version 13 the cancel is too, whatever
/// waits. From 13 it needs a change of its own kind waiting, not yet due,
/// in S's record: with nothing waiting, or the other kind, 0x1002 naming
/// field 1.
#[test]
fn a_cancel_through_a_members_stop_rule_needs_its_kind_waiting_from_rule_version_13() {
    let wp = x_wallet();
    let members = [MemberWallet::Ruled { policy: &wp, locked: false }, MemberWallet::Plain];
    let nothing = Reject::field(codes::NOT_FOUND, 1, 0);
    // Each kind with the record's kind it finds and the other one.
    use crate::shared_cancels::{WAITING_RECOVERY, WAITING_WEAKENING};
    let kinds = [
        (crate::ops::CANCEL_WEAKENING, WAITING_WEAKENING, WAITING_RECOVERY),
        (crate::ops::CANCEL_RECOVERY, WAITING_RECOVERY, WAITING_WEAKENING),
    ];
    for (kind, own, other) in kinds {
        let a = cancel(kind);
        for on in [false, true] {
            let r = cancel_rules(on);
            assert_eq!(r.shared_cancels_need_waiting(), on);
            let signed = check_shared_signers(&a, Some(A), &[B], &both(), &members, 0, &r);
            assert_eq!(signed.map(|(s, w)| (s.cosigners, w)), Ok((vec![B], A)), "kind {kind}, the keys");
            let waits = |w: Option<u8>| shared_cancel_waits(&a, &[A, B], &both(), &members, w, &r);
            let refused = if on { Err(nothing) } else { Ok(()) };
            assert_eq!(waits(Some(own)), Ok(()), "kind {kind}, its change waiting, rule {on}");
            assert_eq!(waits(None), refused, "kind {kind}, nothing waiting, rule {on}");
            assert_eq!(waits(Some(other)), refused, "kind {kind}, the other change waiting, rule {on}");
        }
    }
}

/// A cancel whose counted members are all plain wallets (A alone, on S's
/// ANY [X, A]) is left as rule version 10 shipped it, from rule version 13
/// too: admitted with nothing waiting, its handler's to refuse, charged.
#[test]
fn a_cancel_by_plain_members_alone_is_left_as_shipped() {
    let wp = x_wallet();
    let members = [MemberWallet::Ruled { policy: &wp, locked: false }, MemberWallet::Plain];
    for kind in [crate::ops::CANCEL_WEAKENING, crate::ops::CANCEL_RECOVERY] {
        let a = cancel(kind);
        let r = cancel_rules(true);
        assert!(check_shared_signers(&a, Some(A), &[], &account(), &members, 0, &r).is_ok(), "kind {kind}");
        assert_eq!(shared_cancel_waits(&a, &[A], &account(), &members, None, &r), Ok(()), "kind {kind}");
    }
}

/// Kind 3, a proposal of S's, may find one: from rule version 13 it is
/// admitted with nothing waiting, as before, but a charge that falls back
/// to X counts against X's own allowance, where before X's STOP exempted
/// it. A kind 1 cancel so admitted stays exempt.
#[test]
fn a_proposal_cancel_stays_admitted_and_counts_for_the_fallback_member_from_rule_version_13() {
    let wp = x_wallet();
    let members = [MemberWallet::Ruled { policy: &wp, locked: false }, MemberWallet::Plain];
    let proposal = cancel(crate::ops::CANCEL_PROPOSAL);
    let weakening = cancel(crate::ops::CANCEL_WEAKENING);
    for on in [false, true] {
        let r = cancel_rules(on);
        assert_eq!(shared_cancel_waits(&proposal, &[A, B], &both(), &members, None, &r), Ok(()), "rule {on}");
        let counts = |a: &Admitted| shared_wallet_counts(a, &[A, B], &both(), &members, 0, 0, &r);
        assert_eq!(counts(&proposal), on, "kind 3, rule {on}");
        assert!(!counts(&weakening), "kind 1, rule {on}");
    }
}

/// Kind 4, a control change, which a shared account never holds: from rule
/// version 13 refused 0x1002 naming field 2, whoever signs, X through its
/// STOP (B beside A on ALL [X, A]) or A alone (on ANY [X, A]); before it,
/// nothing here, its handler refusing it, charged.
#[test]
fn a_control_change_cancel_on_a_shared_account_is_refused_from_rule_version_13_whoever_signs() {
    let wp = x_wallet();
    let members = [MemberWallet::Ruled { policy: &wp, locked: false }, MemberWallet::Plain];
    let control = cancel(crate::ops::CANCEL_CONTROL);
    for on in [false, true] {
        let r = cancel_rules(on);
        let refused = if on { Err(Reject::field(codes::NOT_FOUND, 2, 0)) } else { Ok(()) };
        let by_stop = shared_cancel_waits(&control, &[A, B], &both(), &members, None, &r);
        let plain = shared_cancel_waits(&control, &[A], &account(), &members, None, &r);
        assert_eq!((by_stop, plain), (refused, refused), "rule {on}");
    }
}

/// Every operation a shared account may run, at every opVersion a row of
/// the first chain's table admits, the switch included, or the proposals
/// row's definition does (`Rules::proposals_preview`), has a class in a
/// member's wallet table, so the checks above fail closed only on an
/// operation a later row opens without naming one.
#[test]
fn every_operation_a_shared_account_runs_has_a_wallet_class() {
    let rows = (1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)
        .map(|v| crate::versions::definition(v).unwrap_or_else(|| panic!("rule version {v}")).clone());
    let proposals = crate::versions::Definition::of(&Rules::proposals_preview([1; 32]));
    let cur = [1; 32];
    let mut seen: Vec<(u16, u16)> = Vec::new();
    for d in rows.chain([proposals]) {
        for &(c, ver) in d.ops.iter().filter(|(c, _)| SHARED_ACCOUNT_OPS.contains(c)) {
            if seen.contains(&(c, ver)) {
                continue;
            }
            let p = registry().primary_type(c, ver).unwrap_or_else(|| panic!("0x{c:04X} v{ver}: no schema"));
            let body = format!("{p}Body");
            let name = registry().struct_names().find(|n| *n == body).unwrap_or_else(|| panic!("0x{c:04X}: no {body}"));
            let op = Op::from_value(c, &registry().zero(&Ty::Struct(name))).expect("a typed body");
            assert!(wallet_class(&op, 1_000, &cur).is_some(), "0x{c:04X} v{ver}");
            seen.push((c, ver));
        }
    }
    for c in SHARED_ACCOUNT_OPS {
        assert!(seen.iter().any(|(s, _)| *s == c), "0x{c:04X}: no row runs it");
    }
}

#[test]
fn shared_allowances_are_limited_to_the_asset_preview() {
    use crate::r19_assets::{CONFIGURE, REVOKE, SET, TRANSFER};
    let switch = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    for code in [SET, REVOKE, TRANSFER, CONFIGURE, crate::nft_works::BLOB_PUT] {
        assert!(!SHARED_ACCOUNT_OPS.contains(&code));
        assert!(crate::schema::registry().op(code).is_none());
        let body = format!("{}Body", registry().primary_type(code, 1).unwrap());
        let name = registry().struct_names().find(|n| *n == body).unwrap();
        let op = Op::from_value(code, &registry().zero(&Ty::Struct(name))).unwrap();
        let mut a = admitted(op, X);
        for v in [18, 19, switch, switch + 1] {
            a.tx.header.rule_version = v;
            let expected = matches!(crate::rules::joint_version(v), 19 | 20) && code != crate::nft_works::BLOB_PUT;
            assert_eq!(a.shared_account_allowed(), expected, "0x{code:04x} under {v}");
            if expected {
                assert_eq!(a.policy_class(), Some(class::MONEY));
            }
        }
    }
}
