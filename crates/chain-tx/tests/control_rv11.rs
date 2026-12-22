//! The identity control row at admission (`chain_tx::control::open` over
//! `multisig::open`), under `Rules::control_preview`, and the same bytes
//! under the shared accounts row, which has no control rule:
//! - the control changes (`Admitted::control_change`) and step 9's signers
//!   for an identity with no policy (`Account::NoPolicy` with `control`):
//!   bound co-signers, none twice, as many as sign;
//! - POLICY_CANCEL's kind 4 at step 6;
//! - the schedule's start of the rule (`Rules::control_since_ms`);
//! - the row's prices at admission.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{
    admit, resolve, Account, Admitted, SignedTx, CHANGE_FIRST_POLICY, CHANGE_JOIN, CHANGE_REMOVE,
};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_JOINER};
use chain_tx::ops::{IdentityJoin, IdentityRemove, Op, PolicyCancel, CANCEL_CONTROL, CANCEL_PROPOSAL};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::shared::{class, Policy, PolicyMember, PolicyNode};
use chain_tx::testing::Wallet;
use chain_tx::work;

const NET: [u8; 32] = [0x6e; 32];
const P: [u8; 32] = [0x53; 32];

fn w(name: &str) -> Wallet {
    Wallet::from_seed(format!("rv11 admission wallet {name}").as_bytes())
}

fn control() -> Rules {
    Rules::control_preview(NET, 20_000 * DAY_MS)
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

fn admitted(op: Op, by: &Wallet) -> Admitted {
    let tx = SignedTx::decode(&signed(&op, by, |_| vec![])).unwrap();
    let tx_id = tx.tx_id().unwrap();
    Admitted { tx, op, tx_id, size: 0 }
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
fn the_control_changes() {
    let (a, b) = (w("A"), w("B"));
    let remove = |x: &Wallet| Op::IdentityRemove(IdentityRemove { wallet: x.address() });
    assert_eq!(
        admitted(Op::IdentityJoin(IdentityJoin { wallet: b.address() }), &a).control_change(),
        Some(CHANGE_JOIN)
    );
    assert_eq!(admitted(remove(&b), &a).control_change(), Some(CHANGE_REMOVE));
    assert_eq!(admitted(remove(&a), &a).control_change(), None, "leaving");
    assert_eq!(admitted(Op::PolicySet(policy(&[&a, &b], 2)), &a).control_change(), Some(CHANGE_FIRST_POLICY));
    let cancel = Op::PolicyCancel(PolicyCancel { kind: CANCEL_CONTROL, proposal_id: [1; 32] });
    assert_eq!(admitted(cancel, &a).control_change(), None);
}

#[test]
fn a_control_change_takes_bound_cosigners_with_no_policy() {
    let (a, b, c, d) = (w("A"), w("B"), w("C"), w("D"));
    let ours = [a.address(), b.address(), c.address()];
    let bound = |x: &[u8; 20]| ours.contains(x);
    let ctl = Account::NoPolicy { bound: &bound, wallets: 3, control: true };
    let before = Account::NoPolicy { bound: &bound, wallets: 3, control: false };
    let run = |adm: &Admitted, cos: &[[u8; 20]], account| resolve(adm, cos, account).map(|s| s.cosigners);
    // A removal of another wallet: one signer, or more, each bound.
    let remove = admitted(Op::IdentityRemove(IdentityRemove { wallet: c.address() }), &a);
    assert_eq!(run(&remove, &[], ctl), Ok(vec![]));
    assert_eq!(run(&remove, &[b.address()], ctl), Ok(vec![b.address()]));
    assert_eq!(run(&remove, &[d.address()], ctl), Err(Reject::signatures(codes::KEY_NOT_BOUND, 2)));
    assert_eq!(run(&remove, &[b.address(), b.address()], ctl), Err(Reject::signatures(codes::SIGNATURE_LIST, 3)));
    // Before the control rule a co-signer on it is 0x010F.
    assert_eq!(run(&remove, &[b.address()], before), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    // A first policy no longer needs every wallet: one or two of three
    // reach the handler, which decides by the senior ones.
    let set = admitted(Op::PolicySet(policy(&[&a, &b, &c], 2)), &a);
    assert_eq!(run(&set, &[], ctl), Ok(vec![]));
    assert_eq!(run(&set, &[], before), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
    // A join's co-signers follow its joiner: an unbound one names its item,
    // 3 + j.
    let join = admitted(Op::IdentityJoin(IdentityJoin { wallet: d.address() }), &a);
    assert_eq!(run(&join, &[b.address()], ctl), Ok(vec![b.address()]));
    let mut co = [b.address(), d.address()];
    co.sort_unstable();
    let at = co.iter().position(|x| *x == d.address()).unwrap() as u32 + 3;
    assert_eq!(run(&join, &co, ctl), Err(Reject::signatures(codes::KEY_NOT_BOUND, at)));
    // An unbound entry 0 names item 1.
    let by_d = admitted(Op::IdentityRemove(IdentityRemove { wallet: c.address() }), &d);
    assert_eq!(run(&by_d, &[], ctl), Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    // Leaving, and any other operation, keep one signer.
    let leave = admitted(Op::IdentityRemove(IdentityRemove { wallet: a.address() }), &a);
    assert_eq!(run(&leave, &[], ctl), Ok(vec![]));
    assert_eq!(run(&leave, &[b.address()], ctl), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    let cancel = admitted(Op::PolicyCancel(PolicyCancel { kind: CANCEL_CONTROL, proposal_id: [1; 32] }), &a);
    assert_eq!(run(&cancel, &[], ctl), Ok(vec![]));
    assert_eq!(run(&cancel, &[b.address()], ctl), Err(Reject::signatures(codes::SIGNATURE_LIST, 2)));
    // With a policy in force the POLICY rule decides, as under rule
    // version 9.
    let p = policy(&[&a, &b, &c], 2);
    let with = Account::Identity { policy: Some(&p), bound: &bound };
    assert_eq!(resolve(&remove, &[], with).map(|_| ()), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
    assert!(resolve(&remove, &[b.address()], with).is_ok());
}

#[test]
fn kind_4_is_the_control_rules_alone() {
    let a = w("A");
    let cancel = |kind, id| Op::PolicyCancel(PolicyCancel { kind, proposal_id: id });
    let field_1 = Err(Reject::field(codes::FIELD_RULE, 1, 0));
    let ok = |op: &Op, r: &Rules| admit(&signed(op, &a, |_| vec![]), r).map(|_| ());
    assert_eq!(ok(&cancel(CANCEL_CONTROL, [1; 32]), &control()), Ok(()));
    // Kind 4 names a change: zero fails, as kind 3's zero does.
    assert_eq!(ok(&cancel(CANCEL_CONTROL, [0; 32]), &control()), field_1);
    assert_eq!(ok(&cancel(CANCEL_PROPOSAL, [0; 32]), &control()), field_1);
    // Without the control rule kind 4 is no kind.
    assert_eq!(ok(&cancel(CANCEL_CONTROL, [1; 32]), &Rules::multisig_preview(NET)), field_1);
    assert_eq!(ok(&cancel(5, [1; 32]), &control()), field_1);
}

#[test]
fn the_joins_cosigners_pass_step_5_under_the_row() {
    let (a, b, j) = (w("A"), w("B"), w("J"));
    let rest = |id: &[u8; 32]| vec![SigEntry { role: ROLE_JOINER, ..j.entry(id) }, b.cosigner_entry(id)];
    let bytes = signed(&Op::IdentityJoin(IdentityJoin { wallet: j.address() }), &a, rest);
    let adm = admit(&bytes, &control()).unwrap();
    assert_eq!(adm.tx.signatures.iter().filter(|s| s.role == ROLE_COSIGNER).count(), 1);
}

#[test]
fn the_rows_prices_at_admission() {
    let (ctl, ms) = (control(), Rules::multisig_preview(NET));
    let p = ctl.prices();
    let most = work::control_change_most(p);
    // Meta and 16 wallets' BoundAt and binding; 15 co-signers' wallet
    // records at their most; ControlPending, the queue's head and bucket
    // present, the new ControlChange absent; and the CONTROL_DUE item's 84
    // reads, 32 of them wallet records by 5.4's size step, and compute,
    // prepaid.
    assert_eq!(most, 33 * 3_700 + 15 * 48_240 + 3 * 3_700 + 2_400 + (52 * 3_700 + 32 * 5_600 + 5_000));
    assert_eq!(most, 1_235_800);
    // The size step: the read price at 151 bytes, the vest read's at 3,248,
    // and 5,600 at a wallet record's 4,020.
    assert_eq!(
        (work::read_ru_of_size(151), work::read_ru_of_size(3_248), work::read_ru_of_size(4_020)),
        (3_700, 5_200, 5_600)
    );
    assert_eq!(
        work::CONTROL_DUE_READS,
        work::CONTROL_DUE_COMMON_READS + work::CONTROL_DUE_WALLET_RULE_READS + work::CONTROL_DUE_FIRST_POLICY_READS
    );
    assert_eq!((work::CONTROL_DUE_REMOVE_READS, work::CONTROL_DUE_FIRST_POLICY_READS), (21, 48));
    let (a, b) = (w("A"), w("B"));
    let sig = [SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
    let rpb = u64::from(ctl.state_ru_per_byte);
    let bound = |op: &Op, r: &Rules| work::admission_bound(op, &sig, r, false).unwrap();
    let join = Op::IdentityJoin(IdentityJoin { wallet: b.address() });
    // A join reads p's AccountPolicy too, at its CE maximum.
    assert_eq!(
        bound(&join, &ctl) - bound(&join, &ms),
        most + work::POLICY_READ_MAX + work::CONTROL_CHANGE_STATE_BYTES * rpb
    );
    let remove = Op::IdentityRemove(IdentityRemove { wallet: b.address() });
    let growth = work::CONTROL_CHANGE_STATE_BYTES - work::POLICY_REWRITE_GROWTH_BYTES;
    assert_eq!(bound(&remove, &ctl) - bound(&remove, &ms), most + growth * rpb);
    let pol = policy(&[&a, &b], 2);
    let set = Op::PolicySet(pol.clone());
    let bytes = pol.encode().unwrap().len() as u64;
    // A first POLICY_SET's state is rule version 9's AccountPolicy at its
    // most, above a pending change holding its policy.
    assert!(work::CONTROL_CHANGE_STATE_BYTES + bytes < work::POLICY_RECORD_MOST_BYTES);
    assert_eq!(bound(&set, &ctl) - bound(&set, &ms), most);
    let cancel = Op::PolicyCancel(PolicyCancel { kind: CANCEL_CONTROL, proposal_id: [1; 32] });
    assert_eq!(work::admission_op_work(&cancel, &ctl), Some(43_800 + 4 * 3_700 + work::POLICY_READ_MAX));
    // A cancel of another kind, and any other operation, as before.
    let three = Op::PolicyCancel(PolicyCancel { kind: CANCEL_PROPOSAL, proposal_id: [1; 32] });
    assert_eq!(work::admission_op_work(&three, &ctl), work::admission_op_work(&three, &ms));
}

/// The composed table: row 11 opens the control rule, its entry's
/// activation starts the rule, and a later entry keeps it.
#[test]
fn the_schedule_marks_where_the_rule_begins() {
    use chain_tx::schedule::{Entry, Schedule};
    use chain_tx::versions;
    // Entry 0 on rule version 1's issuance start day, then each row's entry
    // a day apart through row 11.
    let n0 = 20_769u64;
    let mut es = vec![Entry::new(1, Rules::v1(NET).params(), 0, n0 * DAY_MS)];
    let slots_a_day = DAY_MS / 30_000;
    for v in 2..=11u32 {
        let params = versions::entry_params(v).unwrap();
        let day = n0 + u64::from(v) - 1;
        es.push(Entry::new(v, params, (day - n0) * slots_a_day, day * DAY_MS));
    }
    let start = n0 + 11 - 1;
    let later = vec![(0x0604, 20u16.to_be_bytes().to_vec())];
    es.push(Entry::new(11, later, (start + 1 - n0) * slots_a_day, (start + 1) * DAY_MS));
    let n = es.len();
    let sched = Schedule::new(es, NET);
    let at = |i: usize| sched.rules(i).unwrap();
    for i in 0..n - 2 {
        assert!(!at(i).control_rule(), "entry {i}");
        assert_eq!(at(i).control_since_ms, 0, "entry {i}");
    }
    assert!(at(n - 2).control_rule() && at(n - 1).control_rule());
    assert_eq!(at(n - 2).control_since_ms, start * DAY_MS);
    assert_eq!(at(n - 1).control_since_ms, start * DAY_MS, "a later entry keeps it");
}

/// The worst control change at admission: an identity's first policy of 16
/// members and three plain class rules, signed by entry 0 and 15
/// co-signers, fits maxTxWork 6,000,000 with room to spare, within the
/// bound `Rules::control_min_max_tx_work` holds maxTxWork to.
#[test]
fn the_worst_control_change_fits_max_tx_work() {
    let r = control();
    let ws: Vec<Wallet> = (0..16).map(|i| w(&format!("worst {i}"))).collect();
    let n = ws.len() as u8;
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, (0..n).collect(), vec![n]));
        nodes
    };
    let members = ws.iter().map(|x| PolicyMember { kind: 1, id: x.key_id() }).collect();
    let pol =
        Policy::from_rules(members, vec![(class::MONEY, rule()), (class::POLICY, rule()), (class::RECOVERY, rule())]);
    assert!(pol.check(&r).is_ok(), "a policy step 6 takes");
    let set = Op::PolicySet(pol.clone());
    let mut sigs = vec![SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
    sigs.extend((0..15).map(|_| SigEntry { role: ROLE_COSIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] }));
    let bound = work::admission_bound(&set, &sigs, &r, false).unwrap();
    let most = r.control_min_max_tx_work();
    assert!(bound <= most, "{bound} within the floor's {most}");
    // The floor counts the handler's state at rule version 9's AccountPolicy
    // record at its most, whatever the policy's size: the bound is the floor.
    assert_eq!(bound, most);
    assert_eq!(r.max_tx_work, 6_000_000);
    assert!(most <= r.max_tx_work, "{most}");
    assert_eq!(most, 5_908_212);
}

/// Step 9 and the control rule's handler name a co-signer by one rule
/// (`envelope::cosigner_item`): after the joiner on IDENTITY_JOIN, after
/// the sponsor under fee mode 2.
#[test]
fn a_cosigners_item_is_step_9s() {
    use chain_tx::envelope::cosigner_item;
    use chain_tx::ops::code;
    let h = |fee_mode: u8| TxHeader { fee_mode, ..TxHeader::default() };
    assert_eq!(cosigner_item(code::IDENTITY_REMOVE, &h(3), 0), 2);
    assert_eq!(cosigner_item(code::POLICY_SET, &h(3), 4), 6);
    assert_eq!(cosigner_item(code::IDENTITY_JOIN, &h(3), 0), 3);
    assert_eq!(cosigner_item(code::IDENTITY_REMOVE, &h(2), 0), 3);
    assert_eq!(cosigner_item(code::POLICY_SET, &h(2), 1), 4);
    assert_eq!(cosigner_item(code::IDENTITY_JOIN, &h(2), 0), 3);
}

/// Only a principal with no AccountPolicy record makes a control change,
/// so step 9's bound counts the change's reads only for one: a shared
/// account, which always holds a record, and an identity with a policy
/// count none on POLICY_SET, IDENTITY_JOIN or IDENTITY_REMOVE. The worst
/// shared POLICY_SET (16 members, three rules of any 8 of 16, entry 0 and
/// 15 co-signers) keeps the shared accounts row's bound, and with rule
/// version 10's 16 members' wallet records still fits maxTxWork, which the
/// change's reads would take it past. An identity with no record keeps the
/// full addition.
#[test]
fn a_principal_with_a_policy_counts_no_control_change() {
    let (ctl, ms) = (control(), Rules::multisig_preview(NET));
    let most = work::control_change_most(ctl.prices());
    let ws: Vec<Wallet> = (0..16).map(|i| w(&format!("held {i}"))).collect();
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..16).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, (0..16).collect(), vec![8]));
        nodes
    };
    let members = ws.iter().map(|x| PolicyMember { kind: 1, id: x.key_id() }).collect();
    let pol =
        Policy::from_rules(members, vec![(class::MONEY, rule()), (class::POLICY, rule()), (class::RECOVERY, rule())]);
    let set = Op::PolicySet(pol);
    let sig = |role| SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
    let sigs: Vec<SigEntry> = std::iter::once(sig(0)).chain((0..15).map(|_| sig(ROLE_COSIGNER))).collect();
    let bound = |op: &Op, sigs: &[SigEntry], r: &Rules, held: bool| work::admission_bound(op, sigs, r, held).unwrap();
    let shared = bound(&set, &sigs, &ctl, true);
    assert_eq!(shared, bound(&set, &sigs, &ms, true), "the shared accounts row's bound");
    assert_eq!(shared, 4_720_676);
    let members_read = 16 * chain_tx::wallet_rules::WALLET_POLICY_READ_MAX;
    assert_eq!(members_read, 771_840);
    assert!(shared + members_read <= ctl.max_tx_work, "{} with the members' records", shared + members_read);
    assert!(shared + members_read + most > ctl.max_tx_work, "the change's reads would not fit");
    // An identity with no record: the first policy's change, in full.
    assert_eq!(bound(&set, &sigs, &ctl, false) - bound(&set, &sigs, &ms, false), most);
    // IDENTITY_JOIN and IDENTITY_REMOVE: with a record, no change's reads;
    // a join's handler still reads p's AccountPolicy under the rule, and
    // the state each may write is as before.
    let one = [sig(0)];
    let rpb = u64::from(ctl.state_ru_per_byte);
    let join = Op::IdentityJoin(IdentityJoin { wallet: w("joiner").address() });
    let join_state = work::POLICY_READ_MAX + work::CONTROL_CHANGE_STATE_BYTES * rpb;
    assert_eq!(bound(&join, &one, &ctl, true) - bound(&join, &one, &ms, true), join_state);
    assert_eq!(bound(&join, &one, &ctl, false) - bound(&join, &one, &ms, false), most + join_state);
    let remove = Op::IdentityRemove(IdentityRemove { wallet: w("leaver").address() });
    let growth = (work::CONTROL_CHANGE_STATE_BYTES - work::POLICY_REWRITE_GROWTH_BYTES) * rpb;
    assert_eq!(bound(&remove, &one, &ctl, true) - bound(&remove, &one, &ms, true), growth);
    assert_eq!(bound(&remove, &one, &ctl, false) - bound(&remove, &one, &ms, false), most + growth);
    // The admission opWork alone, read with no state, is still the most.
    assert_eq!(work::admission_op_work(&set, &ctl).unwrap() - work::admission_op_work(&set, &ms).unwrap(), most);
}
