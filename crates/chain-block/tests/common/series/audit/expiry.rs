//! Both fault records last 400 days. The queue processes them together
//! when their UTC day ends. Their IDs still prevent a second payment.
use super::*;
use chain_exec::{items, Block, EntryOrdinal, Env, EpochClock};
use chain_state::{queue, Overlay};

const SLOTS: u64 = 2880;
const FIRST: u64 = 23068 + 400 * SLOTS;
const SECOND: u64 = FIRST + 3;
const CLOSE: u64 = (SECOND / SLOTS + 1) * SLOTS;

pub(super) const CASE: Case = Case {
    name: "AUDIT_EXPIRY",
    volatile: &[23068, 23071, FIRST - 1, SECOND - 1, CLOSE - 1, CLOSE + 1],
    durable: &[69121, FIRST, SECOND, CLOSE, CLOSE + 2],
    blocks: 1210,
    requests: run,
    ..super::CASE
};

pub(super) const LISTED: Case = Case {
    name: "MODEL_EXPIRY",
    blocks: CASE.blocks - super::CASE.blocks + listing::CASE.blocks,
    requests: after_listing,
    calendar: listing::CASE.calendar,
    anchor: listing::CASE.anchor,
    ..CASE
};

pub(super) struct Fault {
    pub(super) seq: u64,
    pub(super) item: queue::Item,
    pub(super) body: Value,
}

impl Fault {
    fn check(&self, state: &dyn StateView, spent: bool) {
        let key = [&[0x12, 0x0a][..], &self.item.object_ref].concat();
        let mut value = vec![0x12, 0x0a, 0, 1];
        let bucket = self.item.due_time / DAY;
        if spent {
            let item = keys::queue_item(queue::EXPIRY, bucket, self.seq);
            assert_eq!(state.get(&item).unwrap(), None);
        } else {
            value.extend(addr(1));
            value.extend(self.item.due_time.to_be_bytes());
            assert_eq!(queue::item(state, queue::EXPIRY, bucket, self.seq).unwrap(), self.item);
        }
        assert_eq!(state.get(&key).unwrap(), Some(value));
    }
}

// Replay the queue, including its head and bucket writes, from only
// the keys it reads. Compare it to system work in the actual block.
fn process(life: &mut Story<'_>, slot: u64, reports: &[Fault; 2], expected: &[(u64, u64)]) {
    let c = &life.chain;
    let params = Params {
        rules: c.sched.rules_at(slot).unwrap().clone(),
        activation_day: u32::try_from(c.sched.slot_start_ms(0).unwrap() / DAY).unwrap(),
        epochs: EpochClock::of(&c.sched).unwrap(),
    };
    let block = Block { height: c.height + 1, time_ms: c.sched.slot_start_ms(slot).unwrap() };
    let draft = verdict(c.run_draft(&c.draft(slot, Body::default())));
    let system = &draft.system;
    // Reserving every other step's work leaves enough for both items.
    let room = params.system_work_ru().saturating_sub(system.used() - system.queue.work);
    let cost = 500_000 * expected.len() as u64;
    assert!(room >= cost);
    let (diff, work, keys, size) = receipt::replay(&c.state, |view| {
        for report in reports {
            report.check(view, false);
        }
        let before = queue::head(view, queue::EXPIRY).unwrap();
        let mut writes = Overlay::new(view);
        let env = Env { params: &params, block, tdh: &c.tdh, entry_ordinal: &EntryOrdinal::new() };
        let work = items::run_queue(&mut writes, &env, params.system_chunk_items.into(), room).unwrap();
        let after = queue::head(&writes, queue::EXPIRY).unwrap();
        assert_eq!(after.pending + expected.len() as u64, before.pending);
        for report in reports {
            report.check(&writes, !expected.is_empty());
        }
        (writes.into_diff(), work)
    });
    assert_eq!(work, system.queue);
    assert_eq!(work.ran, expected);
    assert_eq!(work.work, cost);
    for (key, value) in &diff {
        assert_eq!(draft.prepared.diff().get(key), Some(value));
    }
    life.block(slot, None);
    for (key, value) in diff {
        assert_eq!(life.chain.state.get(&key).unwrap(), value);
    }
    for report in reports {
        report.check(&life.chain.state, !expected.is_empty());
    }
    println!("{}_QUEUE|{slot}|{}|{}|{keys}|{size}", life.label, work.ran.len(), work.work);
}

fn run(life: &mut Story<'_>, cut: u64) {
    let reports = through_exit(life, cut);
    assert_eq!(life.chain.height as usize, super::CASE.blocks);
    expire(life, cut, reports);
}

fn after_listing(life: &mut Story<'_>, cut: u64) {
    let reports = listing::through_exit(life, cut);
    assert_eq!(life.chain.height as usize, listing::CASE.blocks);
    expire(life, cut, reports);
}

fn expire(life: &mut Story<'_>, cut: u64, reports: [Fault; 2]) {
    let bucket = reports[0].item.due_time / DAY;
    let expected = reports.each_ref().map(|r| (bucket, r.seq));
    for (fault, offset) in reports.iter().zip([FIRST, SECOND]) {
        assert_eq!(life.chain.sched.slot_start_ms(cut + offset), Some(fault.item.due_time));
        assert_eq!(fault.item.due_time / DAY, bucket);
    }
    assert_eq!(life.chain.sched.slot_start_ms(cut + CLOSE), Some((bucket + 1) * DAY));
    assert!(expected[0].1 < expected[1].1);
    let retained = provider(life);
    let paid = cash(life, 2);

    // Keep one ordinary block each day. Its slot step processes all
    // missed slots, including each change of the daily roster.
    while life.chain.slot + SLOTS < cut + FIRST - 1 {
        life.block(life.chain.slot + SLOTS, None);
    }
    for offset in [FIRST - 1, FIRST, SECOND - 1, SECOND, CLOSE - 1] {
        process(life, cut + offset, &reports, &[]);
    }
    process(life, cut + CLOSE, &reports, &expected);
    let head = queue::head(&life.chain.state, queue::EXPIRY).unwrap();
    // The report has the same evidence and a fresh transaction nonce.
    for report in &reports {
        apply(life, 3, actions::FAULT, report.body.clone(), 0x304c, (0, 0));
        for item in &reports {
            item.check(&life.chain.state, true);
        }
        assert_eq!(provider(life), retained);
        assert_eq!(cash(life, 2), paid);
        assert_eq!(queue::head(&life.chain.state, queue::EXPIRY).unwrap(), head);
    }
}
