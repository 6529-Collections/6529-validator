//! Check wallet and identity cancellations against their distinct records.
use super::*;
use chain_tx::ops::Op;
// The execution witness contains what the executor read. Cancellation
// by an identity does not read the entry wallet's binding. A signature
// collector checks it anyway and must withhold a positive answer.
pub(super) fn cancel(v: &Views, a: &envelope::Admitted, result: TxOutcome, reviewed: &J) {
    let tx = &a.tx;
    let p = tx.header.principal;
    let r = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
    let s = &v.head.state;
    let slot = v.head.at.slot + 1;
    let now = v.schedule.slot_start_ms(slot).unwrap();
    let w = word_address(&tx.header.key_id).unwrap();
    let Op::PolicyCancel(c) = &a.op else { panic!("cancel") };
    if c.kind != chain_tx::ops::CANCEL_RECOVERY {
        return;
    }
    let expected = if p == ZERO32 {
        let rec = chain_exec::wallet::in_force_in(s, r, &w, now).unwrap().unwrap();
        let pending = rec.recovery_pending(now);
        assert_eq!(reviewed["effect"]["fails"].is_null(), pending);
        if result.code == 0 {
            assert_eq!(reviewed["ready"], true);
        }
        pending
    } else {
        let binding = chain_exec::policy::bound_to(s, &w).unwrap();
        assert_eq!(reviewed["complete"], binding == Some(p));
        chain_exec::policy::record(s, &p)
            .unwrap()
            .unwrap()
            .pending
            .is_some_and(|change| change.is(typed::PendingPolicy::RECOVERY))
    };
    assert_eq!(expected, result.code == 0);
    let block = chain_exec::Block { height: v.head.at.height + 1, time_ms: v.made_ms };
    let (_, out) = submission::execute(s, block, r, &tx.encode().unwrap());
    assert_eq!(
        (out.code, out.detail, out.ru_used, out.fee.unwrap().charge),
        (result.code, result.detail, result.ru_used, result.fee_paid)
    );
    println!(
        "CANCEL_WALLET|{}|{:04X}|{}|{}|{}|{}|{}",
        p == ZERO32,
        result.code,
        reviewed["complete"],
        reviewed["ready"],
        reviewed["effect"]["fails"]["code"],
        reviewed["rule"]["kind"],
        reviewed["rule"]["entry0Member"]
    );
}

fn member(i: u8) -> chain_tx::shared::PolicyMember {
    chain_tx::shared::PolicyMember { kind: chain_tx::shared::MEMBER_WALLET, id: opening::addr(i) }
}
fn required() -> Vec<chain_tx::shared::PolicyNode> {
    vec![chain_tx::shared::PolicyNode::new(chain_tx::shared::node::MEMBER, vec![], vec![0])]
}

fn wallet_policy(i: u8) -> chain_tx::wallet_rules::WalletPolicy {
    use chain_tx::{shared::class, wallet_rules::WalletPolicy};
    WalletPolicy::from_rules(
        vec![member(i)],
        vec![
            (class::MONEY, required()),
            (class::POLICY, required()),
            (class::RECOVERY, required()),
            (class::EVERYDAY, required()),
            (class::STOP, required()),
        ],
        10u128.pow(18),
        7,
    )
}

fn recovery_cancel() -> Op {
    Op::PolicyCancel(chain_tx::ops::PolicyCancel { kind: chain_tx::ops::CANCEL_RECOVERY, proposal_id: ZERO32 })
}

fn rule_row(version: u32) -> u64 {
    match version {
        19 => calendar().entries().last().unwrap().activation_slot - 100,
        20 => calendar().slot_at_ms(samples::NOW).unwrap(),
        _ => unreachable!(),
    }
}

fn apply_control(v: &mut Views, p: B32, op: &Op) {
    let limit = v.schedule.rules_at(v.head.at.slot + 1).unwrap().max_tx_work;
    let t = fixture::sign(v, 1, p, op, limit);
    fixture::apply(v, &t);
}

#[test]
fn stopping_a_wallet_recovery_checks_its_own_record_until_the_deadline() {
    use chain_tx::wallet_rules::RecoveryStart2;
    for version in [19, 20] {
        let slot = rule_row(version);
        let r = calendar().rules_at(slot).unwrap();
        assert_eq!(r.version, version);
        let mut v = fixture::view(slot);
        let w = opening::wallet(1).address();
        let cancel = |v: &Views| fixture::sign(v, 1, ZERO32, &recovery_cancel(), r.max_tx_work);
        apply_control(&mut v, ZERO32, &Op::PolicySet2(wallet_policy(1)));
        let absent = fixture::describe(&v, &cancel(&v)).unwrap();
        assert_eq!(absent["ready"], false);
        apply_control(&mut v, ZERO32, &Op::RecoveryStart2(RecoveryStart2 { policy: wallet_policy(2), starters: 1 }));
        let rec = chain_exec::wallet::record(&v.head.state, &w).unwrap().unwrap();
        assert!(rec.recovery_pending(v.made_ms));
        let deadline = rec.pending.unwrap().applies_at_ms;
        let signed = cancel(&v);
        let j = fixture::describe(&v, &signed).unwrap();
        assert_eq!(j["walletPolicy"], true);
        assert_eq!(j["complete"], true);
        assert_eq!(j["ready"], version == 20);
        if version == 19 {
            assert_eq!(j["effect"]["fails"]["code"], "0x1002");
            continue;
        }
        assert_eq!(j["effect"]["fails"], J::Null);
        let when = calendar().slot_at_ms(deadline).unwrap();
        let due = when + u64::from(calendar().slot_start_ms(when).unwrap() < deadline);
        fixture::set_slot(&mut v, due - 1);
        assert_eq!(fixture::describe(&v, &cancel(&v)).unwrap()["ready"], true);
        fixture::set_slot(&mut v, due);
        let late = fixture::describe(&v, &cancel(&v)).unwrap();
        assert_eq!(late["ready"], false);
        assert_eq!(late["effect"]["fails"]["code"], "0x1002");
        fixture::set_slot(&mut v, slot);
        fixture::apply(&mut v, &signed);
        assert!(!chain_exec::wallet::record(&v.head.state, &w).unwrap().unwrap().recovery_pending(v.made_ms));
        assert_eq!(fixture::describe(&v, &signed).unwrap()["ready"], false);
        let gone = fixture::describe(&v, &cancel(&v)).unwrap();
        assert_eq!(gone["ready"], false);
        assert_eq!(gone["effect"]["fails"]["code"], "0x1002");
    }
}

#[test]
fn identity_recovery_requires_the_wallet_binding_even_with_a_valid_signature() {
    use chain_exec::tdh::{lone_cid, HeldLists, TdhLeaf};
    use chain_tx::shared::{class, Policy};
    let slot = rule_row(20);
    let mut v = fixture::view(slot);
    let r = calendar().rules_at(slot).unwrap();
    let p = opening::person(1);
    let policy = Policy::from_rules(
        vec![member(1)],
        vec![(class::MONEY, required()), (class::POLICY, required()), (class::RECOVERY, required())],
    );
    let first = Op::PolicySet(policy.clone());
    // The founding identity member must qualify from a completed day.
    let block = |v: &Views| chain_exec::Block { height: v.head.at.height + 1, time_ms: v.made_ms };
    let t = fixture::sign(&v, 1, p, &first, r.max_tx_work);
    let (_, denied) = submission::execute(&v.head.state, block(&v), r, &t.encode().unwrap());
    assert_eq!(denied.code, chain_tx::codes::NOT_SENIOR);
    let day = (v.made_ms / 86_400_000 - 1) as u32;
    let a = opening::wallet(1).address();
    let leaf = TdhLeaf { wallet: a, cid: lone_cid(&a), identity_tdh: 10_000, wallet_tdh: 10_000, wallet_count: 1 };
    let mut lists = HeldLists::new();
    let (wallet_root, changes_root) = lists.insert(day, vec![leaf], vec![]).unwrap();
    let record = typed::TdhDay { wallet_count: 1, wallet_root, changes_root, ..Default::default() };
    typed::put(&mut v.head.state, &keys::tdh_day(day), &record).unwrap();
    typed::put(&mut v.head.state, &keys::meta(), &typed::Meta { tdh_cycle_current: day }).unwrap();
    for op in [first, Op::RecoveryStart(policy)] {
        let t = fixture::sign(&v, 1, p, &op, r.max_tx_work);
        let (_, paid) = submission::run_paid(&v.head.state, block(&v), r, &t.encode().unwrap(), &lists);
        assert_eq!(paid.code, 0);
        v.head.state.apply(&paid.diff).unwrap();
        v.head.at.height += 1;
    }
    let signed = fixture::sign(&v, 1, p, &recovery_cancel(), calendar().rules_at(slot).unwrap().max_tx_work);
    let j = fixture::describe(&v, &signed).unwrap();
    assert_eq!(j["complete"], true);
    assert_eq!(j["ready"], true);
    let full = v.head.state.fork();
    v.head.state.delete(&keys::address_binding(&opening::wallet(1).address())).unwrap();
    let sparse = fixture::describe(&v, &signed).unwrap();
    assert_eq!(sparse["rule"]["entry0Member"], false);
    assert_eq!(sparse["complete"], false);
    assert_eq!(sparse["ready"], false);
    v.head.state = full;
    fixture::apply(&mut v, &signed);
    assert!(chain_exec::policy::record(&v.head.state, &p).unwrap().unwrap().pending.is_none());
}
