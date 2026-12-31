//! Recompute the exact queue entry from a compact witness. Only the block
//! can change either live reader or remove the entry from the queue.
use super::*;
use chain_exec::{items, Block, EntryOrdinal, Env};
use chain_state::{queue, records, state::StateView, Overlay};

pub(super) fn pending(life: &Story<'_>, id: B32, at: u64, round: u8) -> (u64, queue::Item) {
    let bucket = at / DAY;
    let c = &life.chain;
    let q = queue::EXPIRY;
    let request =
        queue::Item { kind: 0x0f39, due_time: at, object_ref: id, data: [&[round][..], &life.cur()].concat() };
    let count = queue::bucket_count(&c.state, q, bucket).unwrap();
    let found: Vec<_> = (0..count).filter(|&i| queue::item(&c.state, q, bucket, i).unwrap() == request).collect();
    let [i] = found[..] else { panic!("expected one audit deadline") };
    (i, request)
}

pub(super) fn due(life: &mut Story<'_>, id: B32, at: u64, round: u8) {
    let bucket = at / DAY;
    let slot = life.chain.sched.slot_at_ms((bucket + 1) * DAY).unwrap();
    life.before(slot);
    let (i, request) = pending(life, id, at, round);
    let c = &life.chain;
    let q = queue::EXPIRY;
    let params = Params::lone(c.sched.rules_at(slot).unwrap().clone());
    let block = Block { height: c.height + 1, time_ms: life.time() };
    assert_eq!(block.time_ms, (bucket + 1) * DAY);
    let (diff, (), count, size) = receipt::replay(&c.state, |view| {
        let mut out = Overlay::new(view);
        let env = Env { params: &params, block, tdh: &c.tdh, entry_ordinal: &EntryOrdinal::new() };
        let timer = queue::item(view, q, bucket, i).unwrap();
        assert_eq!(timer, request);
        items::run_item_at(&mut out, &timer, &env).unwrap();
        (out.into_diff(), ())
    });
    assert!(!diff.is_empty());
    life.block(slot, None);
    for (k, expected) in diff {
        assert_eq!(life.chain.state.get(&k).unwrap(), expected);
    }
    assert!(!records::exists(&life.chain.state, &keys::queue_item(q, bucket, i)).unwrap());
    println!("{}_DUE|{slot}|0F39|{round}|{count}|{size}", life.label);
}
