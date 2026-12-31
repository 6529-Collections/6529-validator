//! A real payout to one of the synthetic validators. The first six
//! days establish voting and attestations under the original calendar.
use super::*;
use chain_exec::delivery as income;
use chain_tx::testing::Wallet;

const SLOTS: u64 = 2880;
const LAST_DAY: u64 = 6 * SLOTS;

fn account(life: &Story<'_>, w: &Wallet) -> (u128, u128, u8) {
    let s = &life.chain.state;
    let a = &w.key_id();
    let d = income::get(s, a, &life.cur()).unwrap();
    let cash = balances::balance(s, HolderKind::Address, a, &life.cur()).unwrap();
    (cash, d.claimable, d.mode)
}

fn signed(life: &Story<'_>, w: &Wallet, op: Op) -> Order {
    by_wallet(&life.chain, life.next(), (0, w), ZERO32, (op.code(), op.version()), op.to_value(), 0)
}

fn mode(life: &mut Story<'_>, w: &Wallet, mode: u8) {
    let (cash, held, _) = account(life, w);
    let order = signed(life, w, Op::AwardDeliverySet(ops::AwardDeliverySet { mode }));
    let fee = with_fee(life, order);
    assert_eq!(account(life, w), (cash - fee, held, mode));
}

pub(super) fn accrue(life: &mut Story<'_>) -> Wallet {
    life.voting_prefix(LAST_DAY);
    assert_eq!(life.chain.sched.rules_at(life.next()).unwrap().version, 6);
    let w = (0..6).map(validator).max_by_key(|w| account(life, w).0).unwrap();
    let (cash, held, how) = account(life, &w);
    assert_eq!((held, how), (0, ops::MODE_AUTO));
    assert!(cash > ONE, "validator income {cash}");
    mode(life, &w, ops::MODE_CLAIM);

    life.before(LAST_DAY + 300);
    let day = (life.time() / DAY) as u32;
    let d = tdh_day_with(&mut life.chain, day, delivery::voter_lists());
    assert_eq!(d, tdh_day_with(&mut life.other, day, delivery::voter_lists()));
    let mut a = attest_all(&life.chain, &d, day);
    let keys: Vec<_> = life.chain.list(day).iter().map(|e| (&e.pubkey, 1)).collect();
    a.aggregate = chain_block::testing::sign(&a.digest(&actions::NET), &keys);
    life.frame(life.next(), None, Body { system: vec![a.system_item(), d.system_item()], ..Default::default() });
    let meta: typed::Meta = typed::get(&life.chain.state, &keys::meta()).unwrap();
    assert_eq!(meta.tdh_cycle_current, day);
    w
}

pub(super) fn claim(life: &mut Story<'_>, w: &Wallet) {
    let (cash, held, how) = account(life, w);
    assert_eq!(how, ops::MODE_CLAIM);
    let set = Op::AwardDeliverySet(ops::AwardDeliverySet { mode: ops::MODE_CLAIM });
    life.reject_signed(sign_wallet(life, 12, &set, 0), codes::FEE_UNCOVERED);
    assert_eq!(super::cash(life, 12), 0);
    let amount = held / 2;
    assert!(amount > 0, "no payout since the change of mode");
    let ask = |amount| Op::AwardClaim(ops::AwardClaim { amount, max_credits: 1 });
    life.reject_signed(signed(life, w, ask(held + 1)), codes::INSUFFICIENT_BALANCE);
    let order = signed(life, w, ask(amount));
    let reserve = reservation(life, &order);
    fee_boundary(life, w, reserve);
    let fee = with_fee(life, order);
    assert!(amount > reserve && reserve > fee);
    let refund = reserve - fee;
    assert_eq!(account(life, w), (cash + amount - reserve, held - amount + refund, how));
    println!("MONEY_AWARD|{held}|{amount}|{reserve}|{fee}|{refund}");
    mode(life, w, ops::MODE_AUTO);
    mode(life, w, ops::MODE_CLAIM);
    remainder(life, w);
}

fn remainder(life: &mut Story<'_>, w: &Wallet) {
    let (cash, held, how) = account(life, w);
    let all = Op::AwardClaim(ops::AwardClaim { amount: 0, max_credits: 0 });
    let set = Op::AwardDeliverySet(ops::AwardDeliverySet { mode: ops::MODE_CLAIM });
    for op in [&all, &set] {
        let form = (op.code(), op.version());
        let named = transaction(&life.chain, life.next(), 1, person(1), form, op.to_value(), 0);
        life.reject_signed(named, codes::PRE_IDENTITY_OP);
    }
    let small = Op::AwardClaim(ops::AwardClaim { amount: 1, max_credits: 0 });
    life.reject_signed(signed(life, w, small), codes::FEE_UNCOVERED);
    let order = signed(life, w, all);
    let reserve = reservation(life, &order);
    let fee = with_fee(life, order);
    assert!(held > reserve && reserve > fee);
    assert_eq!(account(life, w), (cash + held - reserve, reserve - fee, how));
    println!("MONEY_ALL|{held}|{reserve}|{fee}|{}", reserve - fee);
}

// Run three alternatives on the same earned claimable balance and nonce.
// Only the original partial claim enters the history.
fn fee_boundary(life: &Story<'_>, w: &Wallet, reserve: u128) {
    use chain_block::frame::{judge::NextSlot, slot_step, Invalid};
    use chain_state::Overlay;

    let (c, slot) = (&life.chain, life.next());
    let (parent, inputs) = (c.parent(), c.inputs());
    let step = slot_step(&parent, slot, &inputs).unwrap();
    let check = NextSlot::new(&parent, &step, &inputs).unwrap().unwrap();
    let mut prefix = c.state.fork();
    prefix.apply(check.state(&parent).unwrap().diff()).unwrap();
    let (a, cur) = (&w.key_id(), &life.cur());
    let balances = |s: &dyn StateView| {
        let cash = balances::balance(s, HolderKind::Address, a, cur).unwrap();
        let held = income::get(s, a, cur).unwrap().claimable;
        let next = nonce::expected(s, &ZERO32, a, 0).unwrap();
        (cash, held, next)
    };
    let (cash, held, next) = balances(&prefix);
    assert!(held > reserve && reserve > 1);

    let probe = |amount| {
        let order = signed(life, w, Op::AwardClaim(ops::AwardClaim { amount, max_credits: 0 }));
        assert_eq!(reservation(life, &order), reserve);
        let (diff, (outcome, work), _, _) = receipt::replay(&prefix, |view| {
            let mut writes = Overlay::new(view);
            let mut work = 0;
            let outcome = check.tx(&mut writes, &parent, &inputs, &order.bytes, false, &mut work).unwrap();
            (writes.into_diff(), (outcome, work))
        });
        let proposed = c.draft(slot, Body { txs: vec![order.bytes], ..Body::default() });
        if amount < reserve {
            let Invalid::Tx { reject, .. } = invalid_of(c.run_draft(&proposed)) else {
                panic!("expected uncovered fee")
            };
            assert_eq!(reject, codes::Reject::new(codes::FEE_UNCOVERED));
            assert_eq!(outcome, Err(reject));
            assert!(diff.is_empty());
            assert_eq!(work, 0);
            return (work, 0);
        }
        outcome.unwrap();
        let applied = verdict(c.run_draft(&proposed));
        let [r] = &applied.results[..] else { panic!("missing award receipt") };
        assert_eq!((r.tx_id, r.code, r.ru_used), (order.id, codes::OK, work));
        assert!(r.fee_paid > 0 && r.fee_paid < reserve);
        let mut after = prefix.fork();
        after.apply(&diff).unwrap();
        let credit = amount - reserve;
        assert_eq!(balances(&after), (cash + credit, held - credit - r.fee_paid, next + 1));
        (work, r.fee_paid)
    };
    assert_eq!(probe(reserve - 1), (0, 0));
    let (equal, fee) = probe(reserve);
    let (above, plus) = probe(reserve + 1);
    assert_eq!(above - equal, check.rules().prices().credit());
    assert!(plus > fee);
    assert_eq!(balances(&prefix), (cash, held, next));
    println!("AWARD_BOUNDARY|{slot}|{reserve}|{equal}|{fee}|{above}|{plus}");
}
