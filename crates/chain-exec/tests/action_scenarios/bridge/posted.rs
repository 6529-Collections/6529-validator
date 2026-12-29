//! The switch walks old escrow without consuming the timer. The expiry
//! queue can also reach the timer first (1.31, 3.6 and 4.4).
use super::*;
use crate::earlier::jobs::{quote, system};
use chain_exec::{items, jobs};
use chain_state::queue::{self, Item, EXPIRY};
use chain_tx::{
    codes,
    delivery_ops::{job_id, DecisionExport, DeliveryFeeClaim, DeliveryJobFund, DeliveryJobSettle},
    work::delivery as cost,
};

const MAX: u128 = 4_000_000_000_000_000_000;

fn offer() -> Op {
    Op::DeliveryJobFund(DeliveryJobFund { index: 0, start_amount: MAX / 2, max_amount: MAX, rise_sec: 100 })
}

fn fund() -> (Run, OutboxEntry, B32) {
    let (mut x, _, entry) = leave(0, 1);
    let id = job_id(0, &wallet(4).address());
    let ask = offer();
    let send = |x: &mut Run, want| x.request(4, ZERO32, (ask.code(), ask.version()), ask.to_value(), want);
    let first = send(&mut x, 0);
    let fee = x.paid[4];
    assert!(fee > 0);
    assert_ne!(send(&mut x, codes::JOB_EXISTS), first);
    assert!(x.paid[4] > fee);
    assert_eq!(x.cash(4), BAL - MAX);
    assert_eq!(jobs::entry_jobs(&x.s, 0).unwrap(), Some(vec![id]));
    let j = jobs::job(&x.s, &id).unwrap().unwrap();
    assert_eq!((j.status, j.asset), (jobs::OPEN, ids::asset_fake6529()));
    assert_eq!(jobs::escrow(&x.s, &id, &j).unwrap(), MAX);
    (x, entry, id)
}

fn burned(x: &Run) -> u128 {
    typed::get::<Asset, _>(&x.s, &keys::asset(&ids::asset_fake6529())).unwrap().burned
}

fn closed(x: &Run, id: &B32) {
    // These four registered types still decode, but the switch does
    // not run a signed request, charge it, or grant any new right.
    for ask in [
        Op::DecisionExport(DecisionExport { decision_id: [1; 32], d: x.now }),
        offer(),
        Op::DeliveryFeeClaim(DeliveryFeeClaim { job_id: *id }),
        Op::DeliveryJobSettle(DeliveryJobSettle { job_id: *id }),
    ] {
        assert!(x.p.rules.runs(ask.code(), ask.version()));
        assert_eq!(
            quote(x, 4, &ask, x.p.rules.max_tx_work, 3),
            Err(chain_exec::Fail::Stop(chain_exec::ExecError::unsupported_op(ask.code())))
        );
    }
    assert!(jobs::job(&x.s, id).unwrap().is_none());
    for currency in [x.cur(), ids::asset_fake6529()] {
        assert_eq!(money::balance(&x.s, HolderKind::Escrow, id, &currency).unwrap(), 0);
        assert_eq!(money::balance(&x.s, HolderKind::Address, &addr(4), &currency).unwrap(), 0);
    }
    assert_eq!(burned(x), 8 * BAL);
}

// Drain earlier register work, then run the exact posted item from a
// full tree, its read witness and a reopened file store.
fn due(x: &mut Run, expected: Item, price: u64) {
    let bucket = expected.due_time / DAY;
    let key = (0..queue::bucket_count(&x.s, EXPIRY, bucket).unwrap())
        .find(|&seq| queue::item(&x.s, EXPIRY, bucket, seq).unwrap() == expected)
        .unwrap();
    let ordinal = EntryOrdinal::new();
    let env = |time_ms| Env {
        params: &x.p,
        block: Block { time_ms, height: x.height },
        tdh: &x.lists,
        entry_ordinal: &ordinal,
    };
    let roots = x.s.roots();
    let too_soon = items::run_item_at(&mut x.s, &expected, &env(expected.due_time - 1));
    assert!(matches!(too_soon, Err(chain_exec::ExecError::Invariant(_))), "{too_soon:?}");
    for alter in [
        |r: &mut chain_tx::Rules| r.network_id = ZERO32,
        |r: &mut chain_tx::Rules| r.min_tx_rule_version = 20,
        |r: &mut chain_tx::Rules| r.currency_asset = ids::asset_fake6529(),
        |r: &mut chain_tx::Rules| r.ops.retain(|p| p.0 != offer().code()),
    ] {
        let mut wrong = x.p.rules.clone();
        alter(&mut wrong);
        let p = Params::lone(wrong);
        let other = Env { params: &p, ..env(expected.due_time) };
        assert!(matches!(
            items::run_item_at(&mut x.s, &expected, &other),
            Err(chain_exec::ExecError::Unsupported { code: queue::DELIVERY_JOB_END, .. })
        ));
        assert_ne!(items::ItemCosts::of(&p).cost(&expected), price);
    }
    assert_eq!(x.s.roots(), roots);
    x.now = (bucket + 1) * DAY;
    let run = |v: &dyn StateView| {
        let mut o = Overlay::new(v);
        let result = items::run_queue(&mut o, &env(x.now), 1, x.p.rules.system_work_ru()).unwrap();
        (result, o.into_diff())
    };
    let before = burned(x);
    for _ in 0..x.p.rules.system_chunk_items {
        let result = system(&mut x.s, x.height, run);
        assert_eq!(result.ran.len(), 1);
        if result.ran[0] == (bucket, key) {
            assert_eq!(result.work, price);
            break;
        }
    }
    assert!(!records::exists(&x.s, &keys::queue_item(EXPIRY, bucket, key)).unwrap());
    assert_eq!(
        items::run_queue(&mut x.s, &env(x.now), 1, x.p.rules.system_work_ru()).unwrap(),
        items::QueueRun::default()
    );
    println!("POSTED|0F79|{}|{bucket}|{key}|{price}|{}|{}", expected.data[0], x.now, burned(x) - before);
    x.height += 1;
}

#[test]
fn jobs_run_once_for_an_expired_entry_on_either_side_of_the_walk() {
    for early in [false, true] {
        let (mut x, e, id) = fund();
        let expire = |x: &mut Run| {
            assert_eq!(jobs::entry_jobs(&x.s, 0).unwrap(), Some(vec![id]));
            x.now = e.expires_at * 1000;
            next_head(x, e.expires_at, &[]);
            let before = burned(x);
            due(x, jobs::jobs_item(0, e.expires_at), cost::JOBS_ITEM);
            assert_eq!(burned(x) - before, if early { MAX } else { 0 });
            assert!(jobs::entry_jobs(&x.s, 0).unwrap().is_none());
            assert!(!records::exists(&x.s, &keys::outbox_entry(0)).unwrap());
        };
        retire(&mut x, |x| {
            assert_eq!(jobs::jobs_to(&x.s).unwrap(), Some(1));
            if early {
                expire(x);
            }
        });
        if !early {
            closed(&x, &id);
            expire(&mut x);
        }
        closed(&x, &id);
    }
}

#[test]
fn claim_end_runs_once_for_earned_escrow_on_either_side_of_the_walk() {
    for early in [false, true] {
        let (mut x, e, id) = fund();
        let mut event = mint_log(&x, &e);
        event.data[96..].copy_from_slice(&addr(11));
        x.now += 2000;
        let t = x.now / 1000;
        assert_eq!(next_head(&mut x, t, &[event]).unwrap().handled, [(REGISTER, "executed")]);
        assert!(jobs::entry_jobs(&x.s, 0).unwrap().is_none());
        let j = jobs::job(&x.s, &id).unwrap().unwrap();
        assert_eq!((j.status, j.relayer), (jobs::EARNED, wallet(11).address()));
        assert_eq!(jobs::escrow(&x.s, &id, &j).unwrap(), j.pay);
        assert!(j.pay > 0);
        let expire = |x: &mut Run| {
            if early {
                // Even before phase 5, an earned amount in the old asset
                // cannot cover a claim. Check the claim rule itself.
                let claim = DeliveryFeeClaim { job_id: id };
                let op = Op::DeliveryFeeClaim(claim.clone());
                let signed = x.signed_request(11, ZERO32, (op.code(), op.version()), op.to_value());
                assert!(x.now < j.claim_end_ms);
                assert_eq!(
                    jobs::check_claim(&x.s, &signed.header, &claim, x.now, &x.cur()),
                    Err(chain_exec::Fail::field(codes::JOB_STATE, 1))
                );
            }
            let before = burned(x);
            due(x, jobs::jobs_item(0, e.expires_at), cost::JOBS_ITEM);
            assert_eq!(burned(x), before);
            due(x, jobs::claim_end_item(&id, j.claim_end_ms), cost::CLAIM_END_ITEM);
            assert_eq!(burned(x) - before, if early { j.pay } else { 0 });
        };
        retire(&mut x, |x| {
            if early {
                expire(x);
            }
        });
        if !early {
            closed(&x, &id);
            expire(&mut x);
        }
        closed(&x, &id);
        assert_eq!(x.cash(11), 0);
    }
}
