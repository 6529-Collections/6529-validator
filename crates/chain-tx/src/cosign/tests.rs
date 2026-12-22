//! The row's own parts: the flag, the key and its entry, 3.2's [17] floor,
//! the message, the "needs two members" test, CoSpend and step 9's check on
//! small principals. The signatures (steps 5 and 8) are tests/cosign.rs's;
//! the reference's vectors are tests/cosign_vectors.rs's.

use super::*;
use crate::shared::{node, PolicyMember, MEMBER_HELPER};
use crate::versions::{self, FIRST_CHAIN};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn the_type_hash_is_the_spec_s() {
    assert_eq!(type_hash(), TYPE_HASH);
    assert_eq!(hex(&TYPE_HASH), "d65299f1a13a0bd4aa8b600ebba72944b47637eb8d1f79ad0473b07648f15eb8");
}

#[test]
fn open_sets_the_one_field_and_twice_is_once() {
    let before = versions::definition(10).expect("rule version 10's row").clone();
    assert!(!before.wallet_cosign, "rule version 10 never opens it");
    let mut d = before.clone();
    open(&mut d);
    assert!(d.wallet_cosign);
    assert_eq!(Definition { wallet_cosign: false, ..d.clone() }, before, "nothing else moves");
    let mut again = d.clone();
    open(&mut again);
    assert_eq!(again, d);
    assert_ne!(d.digest(), before.digest(), "a row that opens it hashes otherwise");
}

#[test]
fn no_row_moves_its_digest_and_flag_and_key_go_together() {
    // A row's digest with the flag at rest is the digest without the field:
    // it is written only when set. Row 17 is the first row of this table
    // that opens the section, the switch after it keeps it, and the row
    // that does registers walletCosignFromRuleVersion with it.
    for v in 1..=FIRST_CHAIN.len() as u32 + 1 {
        let d = versions::definition(v).expect("a row");
        let at_rest = Definition { wallet_cosign: false, ..d.clone() };
        assert_eq!(d.digest() == at_rest.digest(), !d.wallet_cosign, "rule version {v}");
        let registers = crate::params::registered_keys(v).contains(&WALLET_COSIGN_FROM_RULE_VERSION);
        assert_eq!(d.wallet_cosign, registers, "rule version {v}: the flag and the key together");
        assert_eq!(d.wallet_cosign, v >= FROM_RULE_VERSION, "rule version {v}: opened at rule version 17");
    }
    let mut want = versions::definition(16).expect("row 16").clone();
    crate::submission_edit::open(&mut want);
    crate::holds::open(&mut want);
    crate::champions::open(&mut want);
    open(&mut want);
    assert_eq!(versions::definition(17), Some(&want), "row 17 opens it last, over row 16's and its own three");
    assert_eq!(versions::entry_params(17).unwrap().last(), entry_params_at(FROM_RULE_VERSION).first());
    assert!(!Definition::later().wallet_cosign, "rule set L runs none of it");
    assert!(!crate::params::registered_keys_l(1).contains(&WALLET_COSIGN_FROM_RULE_VERSION));
}

#[test]
fn define_puts_it_in_force() {
    let mut r = Rules::with_later_ops([3; 32]);
    assert!(!r.wallet_cosign_open());
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    assert!(r.wallet_cosign_open());
    assert_eq!(Definition::of(&r), d);
}

#[test]
fn the_entry_sets_the_key_to_the_row() {
    assert_eq!(entry_params_at(17), vec![(0x0694, vec![0, 0, 0, 17])]);
    assert_eq!(crate::params::KEYS_COSIGN, [0x0694]);
    assert!(entry_params_at(17).iter().map(|(k, _)| *k).eq(crate::params::KEYS_COSIGN), "the row's keys");
    assert_eq!(key_type(0x0694), Some(crate::params::Ce::U32));
}

#[test]
fn the_floor_and_the_key_s_bounds() {
    assert_eq!((floor(0), floor(50), floor(51), floor(52)), (5_990_000, 5_990_000, 5_990_000, 5_990_000));
    assert_eq!(floor(60), 5_890_804 + 1_659 * 60);
    // [16]'s formula at 50 and 51, under the flat part.
    assert_eq!(FLOOR_BASE + FLOOR_PER_BYTE * 50, 5_973_754);
    assert_eq!(FLOOR_BASE + FLOOR_PER_BYTE * 51, 5_975_413);
    let base = Rules { version: 17, ..Rules::v1([3; 32]) };
    let none = |_: u16| false;
    let has = |k: u16| k == WALLET_COSIGN_FROM_RULE_VERSION;
    assert!(key_faults(&base, &none).is_empty(), "a rule set without the section has none of its faults");
    let r = opened(base.clone(), 17);
    // The key and the flag go together: either alone is a fault.
    assert_eq!(key_faults(&r, &none), [ONE_GATE_FAULT], "the flag without the key");
    assert_eq!(key_faults(&Rules { wallet_cosign_from_rule_version: 17, ..base.clone() }, &has), [ONE_GATE_FAULT]);
    let faults = |r: &Rules| key_faults(r, &has);
    assert!(faults(&Rules { max_tx_work: 6_000_000, state_ru_per_byte: 50, ..r.clone() }).is_empty());
    assert!(faults(&Rules { max_tx_work: 5_990_000, state_ru_per_byte: 51, ..r.clone() }).is_empty());
    assert_eq!(faults(&Rules { max_tx_work: 5_989_999, state_ru_per_byte: 50, ..r.clone() }), [FLOOR_FAULT]);
    assert_eq!(faults(&Rules { max_tx_work: 5_980_000, state_ru_per_byte: 51, ..r.clone() }), [FLOOR_FAULT]);
    assert_eq!(faults(&Rules { max_tx_work: 5_990_000, state_ru_per_byte: 52, ..r.clone() }), [STATE_RU_FAULT]);
    let key = "walletCosignFromRuleVersion from 1 to the entry's own rule version (co-signing)";
    assert_eq!(faults(&Rules { wallet_cosign_from_rule_version: 0, ..r.clone() }), [key]);
    assert_eq!(faults(&Rules { wallet_cosign_from_rule_version: 18, ..r.clone() }), [key]);
    // Where the rule set registers the key without the flag, the same rules
    // beside the one-gate fault.
    assert_eq!(key_faults(&Rules { wallet_cosign_from_rule_version: 0, ..base.clone() }, &has), [ONE_GATE_FAULT, key]);
    // `Rules::faults` runs them, where the rule set registers the key: from
    // rule version 17 on the first chain's table, so a rule set without the
    // section is one at rule version 16 (3.2's [17]).
    let low = Rules { max_tx_work: 5_989_999, ..r.clone() };
    assert!(low.faults().iter().any(|f| f == FLOOR_FAULT));
    assert!(!Rules { max_tx_work: 5_989_999, version: 16, ..base }.faults().iter().any(|f| f == FLOOR_FAULT));
}

#[test]
fn a_bit_past_15_is_none_and_a_short_proof_names_no_wallet() {
    // Sets of at most 16 members or keys: bit 16 and on is 0, never a
    // panic; a 0 bit counts no one.
    assert_eq!((bit(0), bit(15)), (1, 1 << 15));
    assert_eq!((bit(16), bit(usize::MAX)), (0, 0));
    // A set never drops one: an index of 16 or more is no set at all.
    assert_eq!(set_of([0, 3, 15]), Some(1 | 1 << 3 | 1 << 15));
    assert_eq!(set_of([0, 16]), None);
    assert_eq!(set_of([usize::MAX]), None);
    assert_eq!(set_of([]), Some(0));
    // A proof under 20 bytes names no wallet: step 8 refuses the entry,
    // 0x010F naming it, as step 5 does first.
    assert_eq!(split_proof(&[7; 19]), None);
    assert_eq!(split_proof(&[7; 20]), Some(([7; 20], &[][..])));
    let short = SigEntry { role: ROLE, key_type: 1, sig: vec![0; 65], proof: vec![7; 19] };
    let got = verify_entry(&crate::sig::Native, &[1; 32], &[2; 32], &short, 3).map(|_| ());
    assert_eq!(got, Err(Reject::signatures(codes::SIGNATURE_LIST, 3)));
}

#[test]
fn the_message_binds_the_wallet_and_the_chain() {
    let tx = [7u8; 32];
    let (a, b) = ([0xa1; 20], [0xb2; 20]);
    let m = message(&tx, &a, &[1; 32]);
    assert_ne!(m, message(&tx, &b, &[1; 32]), "one message per wallet");
    assert_ne!(m, message(&tx, &a, &[2; 32]), "one per chain");
    assert_ne!(m, tx, "never the txId");
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&a);
    assert_eq!(struct_hash(&tx, &a), keccak256(&[&TYPE_HASH[..], &tx, &word].concat()));
    let p = proof(&a, &[9, 9]);
    assert_eq!(p.len(), 22);
    assert_eq!(split_proof(&p), Some((a, &[9u8, 9][..])));
    assert_eq!(split_proof(&p[..19]), None);
}

/// A rule of MEMBER, ALL, ANY and AT_LEAST nodes, written as nested specs.
#[derive(Clone)]
enum Spec {
    M(u8),
    All(Vec<Spec>),
    Any(Vec<Spec>),
    K(u8, Vec<Spec>),
}

fn nodes(s: &Spec) -> Vec<PolicyNode> {
    fn put(s: &Spec, out: &mut Vec<PolicyNode>) -> u8 {
        let (op, kids, arg) = match s {
            Spec::M(i) => (node::MEMBER, vec![], vec![*i]),
            Spec::All(k) => (node::ALL, k.clone(), vec![]),
            Spec::Any(k) => (node::ANY, k.clone(), vec![]),
            Spec::K(n, k) => (node::AT_LEAST, k.clone(), vec![*n]),
        };
        let inputs: Vec<u8> = kids.iter().map(|k| put(k, out)).collect();
        out.push(PolicyNode::new(op, inputs, arg));
        (out.len() - 1) as u8
    }
    let mut out = Vec::new();
    put(s, &mut out);
    out
}

use Spec::{All, Any, K, M};

#[test]
fn always_two_members() {
    for (rule, two, made) in [
        (All(vec![M(0), M(1)]), true, 4),
        (K(2, vec![M(0), M(1), M(2)]), true, 4),
        (Any(vec![All(vec![M(0), M(1)]), All(vec![M(2), M(3)])]), true, 4),
        (Any(vec![M(0), M(1)]), false, 1),
        (Any(vec![All(vec![M(0), M(1)]), M(2)]), false, 3),
        (M(0), false, 1),
    ] {
        assert_eq!(needs_two(&nodes(&rule), 4), (two, made));
    }
    // A weight node reads false in direct mode.
    let mut n = nodes(&All(vec![M(0), M(1)]));
    n.push(PolicyNode::new(node::TDH_SHARE, vec![], vec![0; 12]));
    n.push(PolicyNode::new(node::ANY, vec![2, 3], vec![]));
    assert_eq!(needs_two(&n, 4), (true, 4));
}

#[test]
fn co_spend_is_the_everyday_arithmetic_with_no_reserve() {
    let x = 1_000_000_000_000_000_000u128;
    let day = 86_400_000u64;
    let at = Bucket { used: 60 * x, at_ms: 1_000 };
    assert_eq!(co_spend(100 * x, at, 1_000, 40 * x), Some(Bucket { used: 100 * x, at_ms: 1_000 }));
    assert_eq!(co_spend(100 * x, at, 1_000, 40 * x + 1), None);
    assert_eq!(co_spend(100 * x, at, 1_000 + day / 2, 90 * x), Some(Bucket { used: 100 * x, at_ms: 1_000 + day / 2 }));
    assert_eq!(co_spend(100 * x, at, 1_000 + day, 100 * x), Some(Bucket { used: 100 * x, at_ms: 1_000 + day }));
    assert_eq!(co_spend(100 * x, Bucket::default(), 5, u128::MAX), None, "no overflow");
    assert_eq!(CO_SPEND_BYTES, 126);
}

// ------------------------------------------------------- step 9 by hand

const X: u128 = 1_000_000_000_000_000_000;
const T0: u64 = 1_797_033_600_000;

fn member(a: [u8; 20], kind: u8) -> PolicyMember {
    PolicyMember { kind, id: address_word(&a) }
}

/// A default wallet whose address is its phone P's: EVERYDAY P, MONEY ALL
/// [P, B], POLICY ANY [ALL [P, B], ALL [P, R]], RECOVERY ANY [B, R], STOP
/// ANY [B, ALL [P, R]], R a helper.
fn wallet(tag: u8, limit: u128) -> ([u8; 20], [u8; 20], [u8; 20], WalletPolicy) {
    let (p, b, r) = ([tag; 20], [tag + 1; 20], [tag + 2; 20]);
    let pol = WalletPolicy::from_rules(
        vec![member(p, MEMBER_WALLET), member(b, MEMBER_WALLET), member(r, MEMBER_HELPER)],
        vec![
            (class::MONEY, nodes(&All(vec![M(0), M(1)]))),
            (class::POLICY, nodes(&Any(vec![All(vec![M(0), M(1)]), All(vec![M(0), M(2)])]))),
            (class::RECOVERY, nodes(&Any(vec![M(1), M(2)]))),
            (class::EVERYDAY, nodes(&M(0))),
            (class::STOP, nodes(&Any(vec![M(1), All(vec![M(0), M(2)])]))),
        ],
        limit,
        7,
    );
    (p, b, r, pol)
}

/// P over A, B, C (plain) and D, MONEY `money`, POLICY ALL [A, B].
fn principal_policy(money: Spec) -> Policy {
    let ids = [[0x10; 20], [0x20; 20], [0x30; 20], [0x40; 20]];
    Policy::from_rules(
        ids.iter().map(|a| member(*a, MEMBER_WALLET)).collect(),
        vec![(class::MONEY, nodes(&money)), (class::POLICY, nodes(&All(vec![M(0), M(1)])))],
    )
}

#[test]
fn step_9_by_hand() {
    let (a, ab, _, ap) = wallet(0x10, 100 * X);
    let (b, _, br, bp) = wallet(0x20, 100 * X);
    let c = [0x30; 20];
    let (d, _, _, dp) = wallet(0x40, 50 * X);
    let rules = |locked: bool| {
        [
            Member::Rules(MemberRules { policy: &ap, locked, co_spend: Bucket::default(), class: None }),
            Member::Rules(MemberRules { policy: &bp, locked: false, co_spend: Bucket::default(), class: None }),
            Member::Plain,
            Member::Rules(MemberRules { policy: &dp, locked: false, co_spend: Bucket::default(), class: None }),
        ]
    };
    let ws = rules(false);
    let all_ac = principal_policy(All(vec![M(0), M(2)]));
    let p = Principal { shared: true, policy: &all_ac, pending: None, members: &ws };
    let signed = |key_id, entry0, role2: &'static [[u8; 20]], role8: &'static [([u8; 20], [u8; 20])]| Signed {
        key_id,
        entry0,
        role2,
        role8,
        first: 1,
        rule_version: 17,
        tip: false,
    };
    let pay = Some(WClass::Payment(60 * X));
    // The phone beside a plain co-signer: A through EVERYDAY, C its own,
    // CoSpend[A] written.
    const C: [[u8; 20]; 1] = [[0x30; 20]];
    let v = check(&p, &signed(a, a, &C, &[]), class::MONEY, pay, 17, T0).unwrap();
    assert_eq!(v.how, vec![(0, How::Everyday), (2, How::Own)]);
    assert_eq!(v.co_spend, vec![(a, Bucket { used: 60 * X, at_ms: T0 })]);
    assert_eq!((v.evaluations, v.payer, v.payer_keys.clone()), (4, a, vec![a]));
    // Locked: 0x0212 naming the signature list.
    let locked = rules(true);
    let pl = Principal { members: &locked, ..p };
    let refused = Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    assert_eq!(check(&pl, &signed(a, a, &C, &[]), class::MONEY, pay, 17, T0), refused);
    // The old shape: a plain entry 0 with A's phone as a co-signer.
    const PA: [[u8; 20]; 1] = [[0x10; 20]];
    assert_eq!(
        check(&p, &signed(c, c, &PA, &[]), class::MONEY, pay, 17, T0),
        Err(Reject::signatures(codes::KEY_NOT_BOUND, 2))
    );
    // Signed for a rule version below the row, with a wallet with rules.
    let old = Signed { rule_version: 16, ..signed(a, a, &C, &[]) };
    assert_eq!(check(&p, &old, class::MONEY, pay, 17, T0), Err(Reject::header(codes::KEY_NOT_BOUND, 1)));
    // A role-8 entry naming entry 0's wallet: 0x010F naming it.
    const AB: [([u8; 20], [u8; 20]); 1] = [([0x10; 20], [0x11; 20])];
    assert_eq!(
        check(&p, &signed(a, a, &[], &AB), class::MONEY, pay, 17, T0),
        Err(Reject::signatures(codes::SIGNATURE_LIST, 2))
    );
    let _ = (ab, b, br, d);
    // A helper key through role 8: 0x0205 naming it.
    const BR: [([u8; 20], [u8; 20]); 1] = [([0x20; 20], [0x22; 20])];
    let all_ab = principal_policy(All(vec![M(0), M(1)]));
    let pab = Principal { policy: &all_ab, ..p };
    assert_eq!(
        check(&pab, &signed(a, a, &[], &BR), class::POLICY, Some(WClass::Policy), 17, T0),
        Err(Reject::signatures(codes::KEY_NOT_BOUND, 2))
    );
}

#[test]
fn an_identity_s_revoke_through_a_member_wallet_is_1_29_s_revoke_path() {
    // An identity's revoke through a member wallet with rules is 1.29's
    // revoke path: exactly one key of it, locked or not, or its MONEY. A
    // shared account signs none: 0x0205 naming header field 2.
    use crate::ops::{CapabilityRevoke, DelegationRevoke};
    let rules = Rules::with_later_ops([3; 32]);
    let cap = Op::CapabilityRevoke(CapabilityRevoke { grant_id: [1; 32], expected_version: 1, p2p_seq_cutoff: 0 });
    let del = Op::DelegationRevoke(DelegationRevoke {
        scope: 1,
        holder: [4; 32],
        collection: [2; 20],
        delegate: [3; 20],
        use_case: 2,
        all_tokens: 1,
        token_id: [0; 32],
    });
    for op in [&cap, &del] {
        assert_eq!(w_class(op, 0, &rules, EscrowRead::NotRead), Some(WClass::Revoke), "{}", op.code());
    }
    // PTDH_REVOKE under rule version 12's proxy TDH classes, opened here by
    // hand: its table row there is a revoke (`CLASSES_ROW12` on that line),
    // which maps to the same path; below rule version 12 it stays POLICY.
    use crate::ptdh_ops::PtdhRevoke;
    let ptdh = Op::PtdhRevoke(PtdhRevoke { grant_ids: vec![[6; 32]] });
    assert_eq!(wallet_rules::wallet_op(&ptdh, 0, &rules.currency_asset), Some(WalletOp::Policy));
    assert_eq!(w_class(&ptdh, 0, &rules, EscrowRead::NotRead), Some(WClass::Policy), "rule version 10's row");
    assert_eq!(class_of(WalletOp::Revoke, &ptdh, &rules.currency_asset), WClass::Revoke, "rule version 12's row");
    let (a, ab, _, ap) = wallet(0x10, 100 * X);
    let (_, _, _, dp) = wallet(0x40, 50 * X);
    // p's policy names A and D; MONEY and POLICY ALL [A, D].
    let ids = [[0x10; 20], [0x40; 20]];
    let pp = Policy::from_rules(
        ids.iter().map(|x| member(*x, MEMBER_WALLET)).collect(),
        vec![(class::MONEY, nodes(&All(vec![M(0), M(1)]))), (class::POLICY, nodes(&All(vec![M(0), M(1)])))],
    );
    for locked in [false, true] {
        let ws = [
            Member::Rules(MemberRules { policy: &ap, locked, co_spend: Bucket::default(), class: None }),
            Member::Rules(MemberRules { policy: &dp, locked: false, co_spend: Bucket::default(), class: None }),
        ];
        let p = Principal { shared: false, policy: &pp, pending: None, members: &ws };
        // A's backup alone and D's phone through role 8: both one key, a
        // revoke each; p's MONEY rule, a co-signed operation no rule
        // governs, met by both.
        const D8: [([u8; 20], [u8; 20]); 1] = [([0x40; 20], [0x40; 20])];
        let t = Signed { key_id: a, entry0: ab, role2: &[], role8: &D8, first: 1, rule_version: 17, tip: false };
        let v = check(&p, &t, class::MONEY, Some(WClass::Revoke), 17, T0).unwrap();
        assert_eq!(v.how, vec![(0, How::Revoke), (1, How::Revoke)], "locked {locked}");
        // Read as POLICY, as rule version 10's map has it, the backup alone
        // would fail: ANY [ALL [P, B], ALL [P, R]].
        assert_eq!(
            check(&p, &t, class::MONEY, Some(WClass::Policy), 17, T0),
            Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0))
        );
        // The same principal as a shared account: no revoke, before any
        // signer check.
        let s = Principal { shared: true, ..p };
        assert_eq!(
            check(&s, &t, class::MONEY, Some(WClass::Revoke), 17, T0),
            Err(Reject::header(codes::KEY_NOT_BOUND, 2))
        );
    }
    // An operation W's table gives no class fails closed, 0x0212 naming no
    // field.
    let ws = [
        Member::Rules(MemberRules { policy: &ap, locked: false, co_spend: Bucket::default(), class: None }),
        Member::Rules(MemberRules { policy: &dp, locked: false, co_spend: Bucket::default(), class: None }),
    ];
    let p = Principal { shared: false, policy: &pp, pending: None, members: &ws };
    let t = Signed { key_id: a, entry0: ab, role2: &[], role8: &[], first: 1, rule_version: 17, tip: false };
    assert_eq!(check(&p, &t, class::MONEY, None, 17, T0), Err(Reject::new(codes::SIGNER_THRESHOLD)));
}

#[test]
fn the_section_classes_escrow_and_the_airdrop_delegation_by_1_29_s_table_and_rule_version_10_keeps_its_own() {
    // Rule version 17's item 5 reads 1.29's table (`w_class`, through
    // `wallet_op_in`), the phone relief for a BALANCE_TRANSFER of the
    // currency alone: an escrow's create or fund in the currency, a payment
    // there, is MONEY here, as in another asset or with its Escrow absent;
    // a release MONEY; a refund or cancel EVERYDAY for the wallet `refundTo`
    // names, MONEY for any other or with its Escrow absent; the airdrop
    // delegation MONEY from rule version 11, POLICY below. A fund, refund
    // or cancel whose Escrow wasn't read has no class. Rule version 10's
    // member check (`envelope::wallet_class`, over `wallet_op`) keeps the
    // classes it shipped with: none for an escrow operation, POLICY for the
    // airdrop delegation.
    use crate::escrow::{EscrowCancel, EscrowCreate, EscrowFund, EscrowRefund, EscrowRelease};
    use crate::ops::{use_case, BalanceTransfer, DelegationSet, RECIPIENT_ADDRESS};
    use crate::wallet_rules::EscrowFacts;
    let mut r = Rules::with_later_ops([3; 32]);
    let cur = r.currency_asset;
    let other = [0xee; 32];
    let body = EscrowCreate { asset_id: cur, initial_amount: 5 * X, ..Default::default() };
    let create = Op::EscrowCreate(Box::new(body.clone()));
    let create_other = Op::EscrowCreate(Box::new(EscrowCreate { asset_id: other, ..body }));
    let id = [9; 32];
    let fund = Op::EscrowFund(EscrowFund { escrow_id: id, amount: 2 * X });
    let release = Op::EscrowRelease(EscrowRelease { escrow_id: id });
    let refund = Op::EscrowRefund(EscrowRefund { escrow_id: id });
    let cancel = Op::EscrowCancel(EscrowCancel { escrow_id: id });
    let found = |asset, own| EscrowRead::Found(EscrowFacts { asset_id: asset, refund_to_wallet: own });
    let none = EscrowRead::NotRead;
    let transfer = Op::BalanceTransfer(BalanceTransfer {
        asset_id: cur,
        amount: 3 * X,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: [7; 32],
        memo: [0; 32],
    });
    assert_eq!(w_class(&transfer, 0, &r, none), Some(WClass::Payment(3 * X)), "the transfer keeps the relief");
    assert_eq!(w_class(&create, 0, &r, none), Some(WClass::Money));
    assert_eq!(w_class(&create_other, 0, &r, none), Some(WClass::Money));
    assert_eq!(w_class(&fund, 0, &r, found(cur, false)), Some(WClass::Money));
    assert_eq!(w_class(&fund, 0, &r, found(other, false)), Some(WClass::Money));
    assert_eq!(w_class(&fund, 0, &r, EscrowRead::Absent), Some(WClass::Money));
    assert_eq!(w_class(&release, 0, &r, none), Some(WClass::Money));
    for op in [&fund, &refund, &cancel] {
        assert_eq!(w_class(op, 0, &r, none), None, "0x{:04X}: its Escrow not read", op.code());
    }
    for op in [&refund, &cancel] {
        assert_eq!(w_class(op, 0, &r, found(cur, true)), Some(WClass::Everyday), "0x{:04X}", op.code());
        assert_eq!(w_class(op, 0, &r, found(cur, false)), Some(WClass::Money), "0x{:04X}", op.code());
        assert_eq!(w_class(op, 0, &r, EscrowRead::Absent), Some(WClass::Money), "0x{:04X}", op.code());
    }
    let airdrop = Op::DelegationSet(DelegationSet {
        collection: [2; 20],
        delegate: [3; 20],
        use_case: use_case::AIRDROPS,
        all_tokens: 1,
        token_id: [0; 32],
        expiry: 0,
    });
    r.version = 10;
    assert_eq!(w_class(&airdrop, 0, &r, none), Some(WClass::Policy), "below rule version 11");
    r.version = 11;
    assert_eq!(w_class(&airdrop, 0, &r, none), Some(WClass::Money), "from rule version 11");
    for op in [&create, &fund, &release, &refund, &cancel] {
        assert_eq!(envelope::wallet_class(op, 0, &cur), None, "0x{:04X}", op.code());
    }
    assert_eq!(envelope::wallet_class(&airdrop, 0, &cur), Some(class::POLICY));
    assert_eq!(envelope::wallet_class(&transfer, 0, &cur), Some(class::MONEY));
}
