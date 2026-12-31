//! Which side of fee admission a signed refusal reaches.
use super::*;
use chain_exec::consensus::ffg::Finality;
use chain_tx::{
    codes::{self, Reject},
    ops::{self, Op},
    r19_bridge as lock,
};

const ONE: u128 = 1_000_000_000_000_000_000;

#[test]
fn refund_waits_for_finality_and_only_the_sender_recovers_the_lock() {
    refund(Reservation::Regular, false);
}

#[test]
fn a_currency_refund_reserves_the_price_of_the_stored_lock() {
    for empty in [false, true] {
        let prior = refund(Reservation::Prior, empty);
        let active = refund(Reservation::Active, empty);
        assert_eq!(prior, active, "a larger reservation must not increase the charge");
    }
}

enum Reservation {
    Regular,
    Prior,
    Active,
}

fn refund(case: Reservation, empty: bool) -> u128 {
    let mut x = if matches!(case, Reservation::Prior) {
        let clock = actions::calendar(&chain_tx::Rules::v1(actions::NET));
        let slot = clock.entries()[18].activation_slot + 1;
        let mut before = Run::with_rules(10, clock.rules_at(slot).unwrap().clone());
        assert_eq!(before.p.rules.version, 19);
        before.now = clock.slot_start_ms(slot).unwrap();
        before.height = slot;
        before
    } else {
        Run::new()
    };
    let amount = 40 * ONE;
    let timeout = x.now + lock::MIN_MS;
    let secret = if matches!(case, Reservation::Regular) { [57; 32] } else { [58; 32] };
    let create = S(vec![b(x.cur()), N(amount), b(addr(2)), b(lock::secret_hash(&secret)), N(timeout.into())]);
    let id = ids::object_id(&x.request(1, ZERO32, (lock::CREATE, 1), create, 0), 0, keys::family::HASH_LOCK);
    let held = |x: &Run| held_money::held(&x.s, &id, &x.cur()).unwrap();
    let refund = S(vec![b(id)]);
    let pair = (lock::REFUND, 1);

    // Simulate adjacent finalized checkpoints inside the grace interval.
    // The timeout's preceding millisecond must be in an earlier epoch.
    x.now = timeout + lock::GRACE_MS / 2;
    let mut f = Finality::default();
    f.finalized.epoch = x.p.epochs.epoch_at(timeout - 1);
    f.finalized.root = [91; 32];
    typed::put(&mut x.s, &keys::finality(), &f).unwrap();
    x.request(3, ZERO32, pair, refund.clone(), 0x2b0b);
    assert_eq!(x.last_detail, Reject::field(0x2b0b, 1, 0).detail);
    assert_eq!((held(&x), x.cash(1), x.cash(3)), (amount, BAL - amount, BAL));

    f.finalized.epoch += 1;
    f.finalized.root = [92; 32];
    typed::put(&mut x.s, &keys::finality(), &f).unwrap();
    x.uncharged(2, ZERO32, (lock::CLAIM, 1), S(vec![b(id), b(secret)]), Reject::field(0x2b09, 1, 0));
    // The sender can have spent the remaining balance before the refund.
    // Simulate that state without adding any money to the test.
    let spent = if empty {
        let cur = x.cur();
        let rest = money::balance(&x.s, HolderKind::Address, &addr(1), &cur).unwrap();
        money::debit(&mut x.s, HolderKind::Address, &addr(1), &cur, rest).unwrap();
        money::credit(&mut x.s, HolderKind::Address, &addr(4), &cur, rest).unwrap();
        rest
    } else {
        0
    };
    let old = 131_950;
    let payer = x.paid[3];
    let retry = Reject::header(codes::NONCE, 7);
    let short = Reject::header(codes::WORK_EXHAUSTED, 14);
    if !matches!(case, Reservation::Regular) {
        let roots = x.s.roots();
        let low = x.signed_with_work(3, ZERO32, pair, refund.clone(), old - 1);
        x.submit_signed(3, low, Expected::Uncharged(short), None, retry);
        assert_eq!(x.s.roots(), roots);
        let original = x.signed_with_work(3, ZERO32, pair, refund.clone(), old);
        if matches!(case, Reservation::Prior) {
            x.submit_signed(3, original, Expected::Exhausted(old), None, retry);
            assert_eq!(x.paid[3] - payer, 2_578_400_000_000_000);
        } else {
            x.submit_signed(3, original, Expected::Uncharged(short), None, retry);
            assert_eq!(x.s.roots(), roots);
            assert_eq!(x.paid[3], payer);
        }
        assert_eq!((held(&x), x.cash(1)), (amount, BAL - amount - spent));
    }
    let before = x.paid[3];
    // Any wallet may pay for the refund. It cannot redirect the balance.
    if matches!(case, Reservation::Active) {
        let bytes = boundary(&mut x, 3, ZERO32, lock::REFUND, refund.clone(), retry);
        assert_eq!(bytes, if empty { chain_tx::work::TRANSFER_HANDLER_STATE_BYTES } else { 413 });
    } else {
        x.request(3, ZERO32, pair, refund.clone(), 0);
    }
    let fee = x.paid[3] - before;
    assert_eq!(fee, if empty { 2_720_000_000_000_000 } else { 2_599_200_000_000_000 });
    println!("REFUND-PRICE|{}|{empty}|{old}|{}|{fee}", x.p.rules.version, before - payer);
    assert_eq!(held(&x), 0);
    assert!(!records::exists(&x.s, &keys::hash_lock(&id)).unwrap());
    x.request(3, ZERO32, pair, refund, 0x1002);
    assert_eq!(x.last_detail, Reject::field(0x1002, 1, 0).detail);
    assert_eq!((x.cash(1), x.cash(2), x.cash(3)), (BAL - spent, BAL, BAL));
    fee
}

// Vary only maxWork and the resulting signature, keeping the same pre-state.
// The least admitted work must cover the entire successful operation. One
// unit below it must be free, including after reopening the state.
fn boundary(x: &mut Run, i: u8, principal: B32, code: u16, body: Value, replay: Reject) -> u64 {
    let pair = (code, 1);
    let r = &x.p.rules;
    let pricing = x.pricing();
    let block = Block { height: x.height, time_ms: x.now };
    let fees = BlockFees {
        fee_rules: &pricing,
        base_fees: fees::base_fees_of(&x.s, &pricing).unwrap(),
        ru_so_far: 0,
        proposer: (ZERO32, ZERO32),
    };
    let short = Reject::header(codes::WORK_EXHAUSTED, 14);
    let probe = |limit| {
        let tx = x.signed_with_work(i, principal, pair, body.clone(), limit);
        let env = Env { params: &x.p, block, tdh: &x.lists, entry_ordinal: &EntryOrdinal::new() };
        let (a, s) = match tx::admit_signed_at(&x.s, &tx.encode().unwrap(), r, &block, &Native) {
            Ok(pair) => pair,
            Err(chain_exec::Fail::Rule(e)) if e == short => return None,
            Err(e) => panic!("{code:04X} at {limit}: {e:?}"),
        };
        let step = FeeStep::new(&fees, s.fee_allowance, r)
            .at_slot(chain_tx::private_groups::RefSlots::uniform(block.height, u64::from(r.slot_ms)));
        match tx::execute_charged(&x.s, &env, &a, &s.cosigners, &step)
            .unwrap_or_else(|e| panic!("{code:04X} at {limit}: {e:?}"))
        {
            TxOutcome::Inadmissible(e) if e == short => None,
            TxOutcome::Executed(out) if out.code == 0 => {
                Some((out.ru_used, out.handler_bytes, out.fee.unwrap().charge))
            }
            other => panic!("{code:04X} at {limit}: {other:?}"),
        }
    };
    let mut hi = r.max_tx_work;
    let baseline = probe(hi).unwrap();
    let (used, bytes, charge) = baseline;
    let mut lo = used - 1;
    assert_eq!(probe(lo), None);
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        match probe(mid) {
            Some(work) => {
                assert_eq!(work, baseline);
                hi = mid;
            }
            None => lo = mid,
        }
    }
    let before = x.s.roots();
    let low = x.signed_with_work(i, principal, pair, body.clone(), lo);
    let good = x.signed_with_work(i, principal, pair, body, hi);
    let refused = x.submit_signed(i, low, Expected::Uncharged(short), None, replay);
    assert_eq!(x.s.roots(), before);
    println!("REFUSED|{code:04X}|1|{:04X}|{}|{}", short.code, short.detail, chain_tx::hash::hex(&refused));
    let accepted = x.submit_signed(i, good, Some(0), None, replay);
    println!(
        "WORK-BOUND|{code:04X}|{lo}|{hi}|{used}|{bytes}|{charge}|{}|{}",
        chain_tx::hash::hex(&refused),
        chain_tx::hash::hex(&accepted)
    );
    bytes
}

#[test]
fn a_currency_claim_must_cover_its_own_reservation() {
    let mut x = Run::new();
    let secret = [42; 32];
    let create = S(vec![b(x.cur()), N(40 * ONE), b(addr(2)), b(lock::secret_hash(&secret)), N((T + DAY).into())]);
    let id = ids::object_id(&x.request(1, ZERO32, (lock::CREATE, 1), create, 0), 0, keys::family::HASH_LOCK);
    let body = S(vec![b(id), b(secret)]);
    boundary(&mut x, 2, ZERO32, lock::CLAIM, body, Reject::header(codes::NONCE, 7));
    assert_eq!(x.cash(2), BAL + 40 * ONE);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
}

#[test]
fn wallet_lock_and_hold_refuse_short_work_before_charging() {
    use chain_tx::{
        holds as h,
        shared::{class, node, PolicyMember, PolicyNode, MEMBER_WALLET},
        wallet_rules as wr,
    };
    let mut x = Run::new();
    let policy = Op::PolicySet2(wr::WalletPolicy::from_rules(
        vec![PolicyMember { kind: MEMBER_WALLET, id: addr(1) }],
        [class::MONEY, class::POLICY, class::RECOVERY, class::EVERYDAY, class::STOP]
            .into_iter()
            .map(|c| (c, vec![PolicyNode::new(node::MEMBER, vec![], vec![0])]))
            .collect(),
        ONE,
        7,
    ));
    x.request(1, ZERO32, (policy.code(), policy.version()), policy.to_value(), 0);
    let pay = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: x.cur(),
        amount: 100 * ONE,
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: addr(2),
        memo: ZERO32,
    });
    let raw = x.signed_request(1, ZERO32, (pay.code(), pay.version()), pay.to_value()).body_bytes().unwrap();
    let hold = Op::PaymentHold(h::PaymentHold {
        action: h::HOLD,
        op_type: pay.code(),
        op_version: pay.version().try_into().unwrap(),
        body: raw,
        hold_id: ZERO32,
    });
    boundary(&mut x, 1, ZERO32, hold.code(), hold.to_value(), Reject::new(codes::HOLD_EXISTS));
    let lock = Op::WalletLock(wr::WalletLock { action: wr::LOCK });
    boundary(&mut x, 1, ZERO32, lock.code(), lock.to_value(), Reject::field(codes::LOCK_REFUSED, 1, 0));
    assert!(chain_exec::wallet::record(&x.s, &wallet(1).address()).unwrap().unwrap().locked(x.now));
    assert_eq!(chain_exec::holds::held(&x.s, &wallet(1).address()).unwrap().unwrap().holds.len(), 1);
    assert_eq!((x.cash(1), x.cash(2)), (BAL, BAL));
}

#[test]
fn a_standing_claim_needs_net_credit_before_charging() {
    standing_credit(false);
    standing_credit(true);
}

fn standing_credit(fresh: bool) {
    use chain_tx::{schema::Value::Bytes as B, standing as st};
    let mut x = Run::new();
    let cur = x.cur();
    if fresh {
        // No prior wallet balance. The principal still covers joining.
        money::debit(&mut x.s, HolderKind::Address, &addr(2), &cur, BAL).unwrap();
    }
    // The list has one eligible identity. Its inclusion path has no siblings.
    let leaf = st::sha(&[&[0][..], &person(2)].concat());
    let size = 1u32.to_be_bytes();
    let root = st::sha(&[&[2][..], &size, &leaf].concat());
    let node = S(vec![N(38), L(vec![]), B([&root[..], &size].concat())]);
    let rate = 25 * ONE;
    let pay =
        S(vec![b(x.cur()), N(rate), N(1), N(1), N(10 * rate), z(), B(vec![]), N(0), L(vec![node]), L(vec![]), z()]);
    let id = ids::object_id(&x.request(1, person(1), (st::OPEN, 1), pay, 0), 0, keys::family::STANDING_PAY);
    let entry = [&size[..], &[0, 0], &8u32.to_be_bytes(), &[0; 8]].concat();
    let join = S(vec![b(id), N(1), N(0), z(), N(0), z(), B(vec![]), B(entry)]);
    x.request(2, person(2), (st::JOIN, 1), join, 0);
    let body = S(vec![L(vec![S(vec![b(id), N(0)])]), B(vec![])]);
    let no_credit = Reject::new(codes::FEE_UNCOVERED);
    x.uncharged(2, person(2), (st::CLAIM, 1), body.clone(), no_credit);
    x.now += 2 * DAY;
    x.height += 2 * DAY / u64::from(x.p.slot_ms);
    let tx = x.signed_request(2, person(2), (st::CLAIM, 1), body.clone());
    let block = Block { height: x.height, time_ms: x.now };
    let (a, _) = tx::admit_signed_at(&x.s, &tx.encode().unwrap(), &x.p.rules, &block, &Native).unwrap();
    let clock = actions::calendar(&chain_tx::Rules::v1(actions::NET));
    for row in clock.entries() {
        let rules = clock.rules_at(row.activation_slot).unwrap();
        let bytes = chain_tx::work::handler_bound_bytes_under(&a.op, rules);
        let expected =
            if row.rule_version == x.p.rules.version { chain_tx::work::CLAIM_HANDLER_STATE_BYTES } else { 151 };
        assert_eq!(bytes, expected, "rule {}", row.rule_version);
    }
    let balance = x.cash(2);
    assert_eq!(balance, if fresh { 0 } else { BAL });
    let paid = x.person_paid[2];
    let bytes = boundary(&mut x, 2, person(2), st::CLAIM, body.clone(), Reject::header(codes::NONCE, 7));
    assert_eq!(bytes, if fresh { chain_tx::work::CLAIM_HANDLER_STATE_BYTES } else { 413 });
    x.uncharged(2, person(2), (st::CLAIM, 1), body, no_credit);
    assert_eq!(x.cash(2) + (x.person_paid[2] - paid), balance + rate);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 9 * rate);
}
