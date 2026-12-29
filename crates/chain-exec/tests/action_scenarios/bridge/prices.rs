//! The wallet limit and the price paid by an ordinary signed request.
use super::*;
use chain_state::queue::{self, EXPIRY};
use chain_tx::{codes, work};

pub(super) fn priced(x: &mut Run, who: u8, code: u16, body: Value, result: u16, expected: u64) {
    let p = person(who);
    let pair = (code, 1);
    let block = Block { height: x.height, time_ms: x.now };
    let r = &x.p.rules;
    let probe = x.signed_request(who, p, pair, body.clone());
    let (a, signer) = tx::admit_signed_at(&x.s, &probe.encode().unwrap(), r, &block, &Native).unwrap();
    let stored = tx::stored_for_admission(&x.s, &a.op, &p).unwrap();
    let bound = work::admission_bound_for_header(&a.op, &probe.signatures, r, false, &stored, &probe.header).unwrap();
    assert!(bound <= r.max_tx_work);
    let env = Env { params: &x.p, block, tdh: &x.lists, entry_ordinal: &EntryOrdinal::new() };
    let pricing = x.pricing();
    let fees = BlockFees {
        fee_rules: &pricing,
        base_fees: fees::base_fees_of(&x.s, &pricing).unwrap(),
        ru_so_far: 0,
        proposer: (ZERO32, ZERO32),
    };
    let step = FeeStep::new(&fees, signer.fee_allowance, r)
        .at_slot(chain_tx::private_groups::RefSlots::uniform(block.height, u64::from(r.slot_ms)));
    let TxOutcome::Executed(record) = tx::execute_charged(&x.s, &env, &a, &signer.cosigners, &step).unwrap() else {
        panic!("expected a charged request");
    };
    assert_eq!((record.code, record.op_work), (result, expected));
    assert!(record.ru_used <= bound);
    let short = x.signed_with_work(who, p, pair, body.clone(), bound - 1);
    let exact = x.signed_with_work(who, p, pair, body, bound);
    let retry = codes::Reject::header(codes::NONCE, 7);
    let roots = x.s.roots();
    x.submit_signed(who, short, Expected::Uncharged(codes::Reject::header(codes::WORK_EXHAUSTED, 14)), None, retry);
    assert_eq!(x.s.roots(), roots);
    let id = x.submit_signed(who, exact, Some(result), None, retry);
    println!("MIRROR|{code:04X}|{result:04X}|{expected}|{bound}|{}|{}", record.ru_used, chain_tx::hash::hex(&id));
}

fn send(work: B32, serial: u64) -> Value {
    S(vec![N(1), b(work), N(1), N(serial.into()), N(1), b(addr(3))])
}

#[test]
fn only_an_append_prepays_the_scheduled_number_of_expiry_checks() {
    for (tries, prepay) in [(0, 0), (1, 988_000), (6, 3_038_000)] {
        let mut x = open_with_limit(tries == 1);
        if tries != 1 {
            next_day(&mut x, &calendar(true), vec![(params::OUTBOX_END_TRIES, vec![tries])]);
        }
        assert_eq!(x.p.rules.outbox_end_tries, tries);
        let work = publish(&mut x, 0, 1);
        // Three earlier 0D02 submissions have their own expiry items.
        let prior = queue::head(&x.s, EXPIRY).unwrap().pending;
        assert_eq!(prior, 3);
        priced(&mut x, 2, op::EXPORT, send(work, 0), 0, 28_000 + 1_500 + 14_300 + prepay);
        priced(&mut x, 2, op::EXPORT, send(work, 0), 0x3405, 28_000 + 1_500);
        assert_eq!(chain_exec::outbox::count(&x.s).unwrap(), 1);
        let pending = queue::head(&x.s, EXPIRY).unwrap().pending;
        assert_eq!(pending, prior + u64::from(tries != 0));
    }
}

#[test]
fn a_free_return_counts_only_the_pooled_history_read() {
    for serial in [1, 0] {
        let mut x = open();
        let work = publish(&mut x, serial, 1);
        let pooled = u64::from(serial == 0) * 1_500;
        priced(&mut x, 2, op::EXPORT, send(work, serial), 0, 28_000 + pooled + 14_300 + 988_000);
        let e = typed::get::<OutboxEntry, _>(&x.s, &keys::outbox_entry(0)).unwrap();
        // The first committed head passes the point where the mirror went live.
        next_head(&mut x, e.not_before + 1, &[]);
        let mint = mint_log(&x, &e);
        next_head(&mut x, e.not_before + 2, &[mint]);
        let id = if serial == 0 { market::class_id(&work, 1) } else { market::unit_id(&work, 1, serial) };
        let burn = burn_log(&x, &e, id, 1, 1);
        x.now += 3000;
        next_head(&mut x, e.not_before + 3, &[burn]);
        x.now += WAIT;
        let form = arrival(work, serial, 1, person(2));
        let S(mut fields) = form.clone() else { unreachable!() };
        fields[8] = N(1);
        priced(&mut x, 3, op::RETURN, S(fields), 0x3417, 18_000 + pooled);
        priced(&mut x, 3, op::RETURN, form, 0, 18_000 + pooled);
        assert_eq!((x.principal_cash(3), x.cash(1)), (BAL, BAL));
        assert_eq!(x.holding(work, 3).quantity, 1);
    }
}

#[test]
fn reclaim_pays_for_settlement_only_while_the_entry_is_outbound() {
    use chain_exec::outbox;
    for serial in [1, 0] {
        let (mut x, work, e) = leave(serial, 1);
        let base = 17_000 + u64::from(serial == 0) * 1_500;
        let request = || S(vec![N(1), N(1)]);
        x.now = e.expires_at * 1000;
        priced(&mut x, 2, op::RECLAIM, request(), 0x34b4, base + 1_000);
        next_head(&mut x, e.expires_at, &[]);
        let extra = if serial == 0 {
            // This export paid for a CHECK. Let both real queue entries
            // run before the owner reclaims it.
            let due = x.now + chain_tx::outbox::END_LAG_MS;
            let check = outbox::check_item(0, due, 1);
            let end = outbox::end_item(0, due);
            for (item, expected) in [(check, "case 3: END added"), (end, "S5")] {
                x.now += queue::BUCKET_MS * 2;
                replay(&mut x.s, |s| {
                    let mut v = Overlay::new(s);
                    let (bucket, seq, it) = queue::next_due(&mut v, EXPIRY, x.now).unwrap().unwrap();
                    assert_eq!(it, item);
                    let ran = outbox::run_end(&mut v, &it, x.now, x.height).unwrap();
                    assert_eq!(ran, expected);
                    queue::take(&mut v, EXPIRY, bucket, seq).unwrap();
                    (ran, v.into_diff())
                });
            }
            assert_eq!(queue::head(&x.s, EXPIRY).unwrap().pending, 3);
            0
        } else {
            1_000 + 6_400 + 14_000
        };
        priced(&mut x, 2, op::RECLAIM, request(), 0, base + extra);
        assert_eq!(x.holding(work, 2).quantity, 1);
    }
}
