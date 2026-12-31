//! The queue (CHAIN-SPEC §4.4): items keyed so that every step names its
//! key, so a witness can carry exactly what a block touches.
//!
//! ```text
//! Queue[queueId]                  = (uint64 headBucket, uint64 headSeq, uint64 pending)
//! QueueBucket[queueId, bucket]    = (uint64 count)
//! QueueItem[queueId, bucket, seq] = (uint16 kind, uint64 dueTime, bytes32 objectRef, bytes data)
//! an item's bucket                = max(floor(dueTime / bucketMs), headBucket)
//! ```
//!
//! - Adding (`add`): if nothing is pending, the head first moves to the
//!   bucket of the block's time, `headSeq` 0. The item takes `seq` = its
//!   bucket's count; the count and `pending` grow by one.
//! - Running (`run`, in slot processing): while something is pending and
//!   the head bucket has ended (`(headBucket + 1) * bucketMs <= time`), the
//!   item at the head runs if the bucket has one left, and only then is
//!   deleted, with `headSeq` and `pending` moving past it; otherwise the
//!   bucket's record is deleted and the head moves to the next bucket,
//!   which is free. So an item the running item adds sees `pending` above
//!   0 and lands in its own bucket or the head's, never the block-time
//!   bucket a queue with nothing pending would give it. Only items run
//!   count: at most `systemChunkItems` of them, each costing its kind's
//!   work from the system work budget. The first item of a block's run
//!   always runs, so an item costlier than the budget never stalls the
//!   queue; after it the run ends before an item that would exceed the
//!   work budget, with the head on that item (moved past any empty buckets
//!   on the way to it, as the reference's run moves it), and at once when
//!   `systemChunkItems` items have run, without moving the head further.
//!   When `pending` reaches 0, the head bucket's record goes and Queue is
//!   all zero, so it is absent.
//!
//! Every item from the head on, up to its bucket's count, exists: an item
//! leaves only when `take` moves the head past it. A missing one, or a
//! `take` of a seq past its bucket's count, is a broken invariant
//! (`AccessError::Invariant`), never an all-zero item.
//!
//! `next_due` and `take` are `run`'s two halves, for a caller that drives
//! the loop itself: it runs the item `next_due` gives, then `take`s it.

use chain_tx::hash::B32;
use chain_tx::schema::Value;

use crate::keys::{self, family};
use crate::records::{exists, field, read, uint, write, AccessError, RecordError};
use crate::state::{StateView, StateWrite};

/// Rule version 1's one queue, EXPIRY, with day buckets.
pub const EXPIRY: u8 = 1;
/// Rule version 14's MARKET queue, with day buckets: the market's ORDER_END
/// items, run last of system work from what every other step leaves of the
/// system budget, so they can delay only each other.
pub const MARKET: u8 = 4;
/// Private Rule 19 live-day channel reclaim queue. Never a wall-time queue.
pub const AI_RECLAIM: u8 = 16;
pub const BUCKET_MS: u64 = 86_400_000;
pub const AI_DECIDING: u8 = 2;
fn bucket_ms(queue_id: u8) -> u64 {
    if queue_id == AI_DECIDING {
        3_600_000
    } else {
        BUCKET_MS
    }
}

/// Item kinds of rule version 1 (CHAIN-SPEC 4.4 and 5.8): P40's GRANT_END,
/// HANDLE_COOLDOWN_END and NAMESPACE_CLEANUP, and P61's PENDING_EXPIRE
/// (0x0F3C), PROPOSAL_END (0x0F3D), PROPOSAL_PURGE (0x0F3E) and KEEP_DUE.
/// chain-exec names the three P61 kinds its handlers run. 6529 AI's paid
/// channels take 0x0F38 in this queue (`AI_CHANNEL_SETTLE`); 0x0F39-0x0F3B
/// come with the queue a later rule version adds.
pub const GRANT_END: u16 = 0x0F31;
pub const HANDLE_COOLDOWN_END: u16 = 0x0F32;
pub const NAMESPACE_CLEANUP: u16 = 0x0F33;
/// SPONSOR_END (P61 "Fee sponsors: rule version 11"): `objectRef` a fee
/// allowance, `data` empty; due at its `expiresAt`, it ends the allowance
/// if it still exists.
pub const SPONSOR_END: u16 = 0x0F34;
/// KEEP_DUE (CHAIN-SPEC 5.7): `objectRef` a HELD identity, `data` empty;
/// it ends the identity's KEEP round.
pub const KEEP_DUE: u16 = 0x0F3F;
/// ESCROW_END (P61 "Escrow: rule version 11"): `objectRef` an escrow,
/// `data` its class, one byte, 1 CONTROLLED or 2 DECISION_PRIZE; due at the
/// escrow's deadline, then one day after each postponement.
pub const ESCROW_END: u16 = 0x0F40;
/// A pending change whose signers must still count when it takes effect.
pub const ALLOWANCE_END: u16 = 0x0F46;
pub const POLICY_DUE: u16 = 0x0F47;
/// AI_CHANNEL_SETTLE (6529 AI's paid channels, rule version 15, proposed):
/// in EXPIRY, `objectRef` a channel, `data` empty; due at the channel's
/// `settleAt`, it returns `deposited - paid` to the buyer and deletes the
/// channel and its Balance, if the channel is still there.
pub const AI_CHANNEL_SETTLE: u16 = 0x0F38;
/// ETH_PROOF_END (P61 "Reading Ethereum by proof", rule version 13):
/// `objectRef` zero, `data` the stateKey of a record of reading by proof;
/// it deletes the record once its keep time has run.
pub const ETH_PROOF_END: u16 = 0x0F80;
/// ORDER_END (rule version 14, the 6529 NFT market): `objectRef` a stored
/// order, `data` empty; due at the order's `expiresMs`, it releases what the
/// order still locks if the order is there.
pub const ORDER_END: u16 = 0x0F87;
/// OUTBOX_END (P61 1.25, "Outbox", rule version 18): `objectRef` an outbox
/// entry's index as a word, `data` the class byte, and for class 1 CHECK
/// the tries left; it ends an expired value entry with no transaction.
pub const OUTBOX_END: u16 = 0x0F78;
/// DELIVERY_JOB_END (P61 1.31, "Decision export and delivery jobs", rule
/// version 18): on queue 1, `data` the class byte; class 1 JOBS,
/// `objectRef` an outbox entry's index as a word, returns the jobs of an
/// entry that ended EXPIRED; class 2 CLAIM_END, `objectRef` a jobId,
/// returns an earned bounty nobody claimed. Nobody signs it and it pays no
/// fee (chain-tx's `delivery`).
pub const DELIVERY_JOB_END: u16 = 0x0F79;

/// A queue's head: the bucket and seq of the next item to run, and how
/// many items wait.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Head {
    pub bucket: u64,
    pub seq: u64,
    pub pending: u64,
}

/// One item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub kind: u16,
    pub due_time: u64,
    pub object_ref: B32,
    pub data: Vec<u8>,
}

fn to_u64(v: u128) -> Result<u64, AccessError> {
    u64::try_from(v).map_err(|_| AccessError::Record(RecordError::Schema("over 64 bits".into())))
}

/// The queue's head (all zero when Queue is absent).
pub fn head<S: StateView + ?Sized>(s: &S, queue_id: u8) -> Result<Head, AccessError> {
    let f = read(s, &keys::queue(queue_id))?;
    let g = |name| -> Result<u64, AccessError> { to_u64(uint(family::QUEUE, &f, name)?) };
    Ok(Head { bucket: g("headBucket")?, seq: g("headSeq")?, pending: g("pending")? })
}

fn set_head<S: StateWrite + ?Sized>(s: &mut S, queue_id: u8, h: Head) -> Result<(), AccessError> {
    let v = vec![Value::Uint(h.bucket.into()), Value::Uint(h.seq.into()), Value::Uint(h.pending.into())];
    write(s, &keys::queue(queue_id), v)
}

/// A bucket's count of items ever added to it (0 when absent).
pub fn bucket_count<S: StateView + ?Sized>(s: &S, queue_id: u8, bucket: u64) -> Result<u64, AccessError> {
    let f = read(s, &keys::queue_bucket(queue_id, bucket))?;
    to_u64(uint(family::QUEUE_BUCKET, &f, "count")?)
}

fn set_bucket_count<S: StateWrite + ?Sized>(s: &mut S, queue_id: u8, bucket: u64, n: u64) -> Result<(), AccessError> {
    write(s, &keys::queue_bucket(queue_id, bucket), vec![Value::Uint(n.into())])
}

/// An item by its key. A missing item is a broken invariant: every item
/// from the head on, up to its bucket's count, exists.
pub fn item<S: StateView + ?Sized>(s: &S, queue_id: u8, bucket: u64, seq: u64) -> Result<Item, AccessError> {
    let id = family::QUEUE_ITEM;
    let key = keys::queue_item(queue_id, bucket, seq);
    if !exists(s, &key)? {
        return Err(AccessError::Invariant("a queue item below its bucket's count is missing"));
    }
    let f = read(s, &key)?;
    let kind = u16::try_from(uint(id, &f, "kind")?).map_err(|_| AccessError::Invariant("an item kind over 16 bits"))?;
    let object_ref = field(id, &f, "objectRef")?.as_b32().ok_or(AccessError::Invariant("objectRef not 32 bytes"))?;
    let data = field(id, &f, "data")?.as_bytes().ok_or(AccessError::Invariant("data not bytes"))?.to_vec();
    Ok(Item { kind, due_time: to_u64(uint(id, &f, "dueTime")?)?, object_ref, data })
}

/// Adds an item at time `now` (the block's time); returns its bucket and
/// seq.
pub fn add<S: StateWrite + ?Sized>(s: &mut S, queue_id: u8, now: u64, it: Item) -> Result<(u64, u64), AccessError> {
    let ms = bucket_ms(queue_id);
    add_in(s, queue_id, now / ms, it.due_time / ms, it)
}

/// The same append for a clock whose bucket width depends on the active
/// rules. The record retains the original due time in milliseconds.
pub fn add_in<S: StateWrite + ?Sized>(
    s: &mut S,
    queue_id: u8,
    current_bucket: u64,
    due_bucket: u64,
    it: Item,
) -> Result<(u64, u64), AccessError> {
    let mut h = head(s, queue_id)?;
    if h.pending == 0 {
        h = Head { bucket: current_bucket, seq: 0, pending: 0 };
    }
    let bucket = due_bucket.max(h.bucket);
    let seq = bucket_count(s, queue_id, bucket)?;
    let count = seq.checked_add(1).ok_or(AccessError::Invariant("a bucket's count past 2^64"))?;
    set_bucket_count(s, queue_id, bucket, count)?;
    let v = vec![
        Value::Uint(it.kind.into()),
        Value::Uint(it.due_time.into()),
        Value::Bytes(it.object_ref.to_vec()),
        Value::Bytes(it.data),
    ];
    write(s, &keys::queue_item(queue_id, bucket, seq), v)?;
    h.pending = h.pending.checked_add(1).ok_or(AccessError::Invariant("a queue's pending past 2^64"))?;
    set_head(s, queue_id, h)?;
    Ok((bucket, seq))
}

/// The next item due at time `now`, as `(bucket, seq, item)`, moving the
/// head past finished or empty buckets on the way. `None` when nothing is
/// pending or the head bucket hasn't ended.
pub fn next_due<S: StateWrite + ?Sized>(
    s: &mut S,
    queue_id: u8,
    now: u64,
) -> Result<Option<(u64, u64, Item)>, AccessError> {
    next_ended(s, queue_id, |bucket| (bucket + 1).saturating_mul(bucket_ms(queue_id)) <= now)
}

/// As `next_due`, with the caller supplying the rule for ended buckets.
pub fn next_ended<S: StateWrite + ?Sized>(
    s: &mut S,
    queue_id: u8,
    ended: impl Fn(u64) -> bool,
) -> Result<Option<(u64, u64, Item)>, AccessError> {
    walk_ended(s, queue_id, ended, true)
}

/// Queue 3 proves each bucket it walks. Its sparse walk deletes a
/// finished bucket only when the count record exists.
pub fn next_ended_sparse<S: StateWrite + ?Sized>(
    s: &mut S,
    queue_id: u8,
    ended: impl Fn(u64) -> bool,
) -> Result<Option<(u64, u64, Item)>, AccessError> {
    walk_ended(s, queue_id, ended, false)
}

fn walk_ended<S: StateWrite + ?Sized>(
    s: &mut S,
    queue_id: u8,
    ended: impl Fn(u64) -> bool,
    clear_absent: bool,
) -> Result<Option<(u64, u64, Item)>, AccessError> {
    let mut h = head(s, queue_id)?;
    let mut moved = false;
    while h.pending > 0 && ended(h.bucket) {
        let count = bucket_count(s, queue_id, h.bucket)?;
        if h.seq < count {
            if moved {
                set_head(s, queue_id, h)?;
            }
            return Ok(Some((h.bucket, h.seq, item(s, queue_id, h.bucket, h.seq)?)));
        }
        if clear_absent || count != 0 {
            set_bucket_count(s, queue_id, h.bucket, 0)?;
        }
        h = Head { bucket: h.bucket + 1, seq: 0, ..h };
        moved = true;
    }
    if moved {
        set_head(s, queue_id, h)?;
    }
    Ok(None)
}

/// Removes the item at the head once the caller runs it: the head moves
/// past it and `pending` falls by one; at zero the head bucket's record
/// goes and Queue is absent. Refused unless `(bucket, seq)` is the head
/// and an item: the head bucket holds a seq that far (`next_due` gave it).
pub fn take<S: StateWrite + ?Sized>(s: &mut S, queue_id: u8, bucket: u64, seq: u64) -> Result<(), AccessError> {
    let mut h = head(s, queue_id)?;
    if (h.bucket, h.seq) != (bucket, seq) || h.pending == 0 {
        return Err(AccessError::Invariant("not the item at the queue's head"));
    }
    if seq >= bucket_count(s, queue_id, bucket)? {
        return Err(AccessError::Invariant("no item at the queue's head: its bucket ends before it"));
    }
    s.delete(&keys::queue_item(queue_id, bucket, seq))?;
    h.seq += 1;
    h.pending -= 1;
    if h.pending == 0 {
        set_bucket_count(s, queue_id, h.bucket, 0)?;
        h = Head::default();
    }
    set_head(s, queue_id, h)
}

/// A block's run at time `now`: at most `max_items` items (systemChunkItems)
/// and `work_budget` of work, each item costing `cost(item)`; the first
/// always runs. Each item is handed to `run_item`, then taken off the
/// queue (CHAIN-SPEC 4.4's order). Returns the `(bucket, seq)` of the items
/// run.
pub fn run<S, E>(
    s: &mut S,
    queue_id: u8,
    now: u64,
    max_items: u64,
    work_budget: u64,
    cost: impl Fn(&Item) -> u64,
    mut run_item: impl FnMut(&mut S, Item) -> Result<(), E>,
) -> Result<Vec<(u64, u64)>, E>
where
    S: StateWrite + ?Sized,
    E: From<AccessError>,
{
    let mut ran = Vec::new();
    let mut work: u64 = 0;
    while (ran.len() as u64) < max_items {
        let Some((bucket, seq, it)) = next_due(s, queue_id, now)? else { break };
        let c = cost(&it);
        if !ran.is_empty() && work.saturating_add(c) > work_budget {
            break;
        }
        work = work.saturating_add(c);
        run_item(s, it)?;
        take(s, queue_id, bucket, seq)?;
        ran.push((bucket, seq));
    }
    Ok(ran)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{State, StateView};

    fn it(kind: u16, due_time: u64) -> Item {
        Item { kind, due_time, object_ref: [kind as u8; 32], data: vec![1, 2, 3] }
    }

    #[test]
    fn take_refuses_a_head_past_its_bucket() {
        // The one item is due in day 3, added in day 0: the head is (0, 0)
        // and bucket 0 holds nothing. Taking (0, 0) before next_due moves
        // the head would count an item that never ran.
        let mut s = State::new();
        assert_eq!(add(&mut s, EXPIRY, 0, it(GRANT_END, 3 * BUCKET_MS)).unwrap(), (3, 0));
        assert_eq!(head(&s, EXPIRY).unwrap(), Head { bucket: 0, seq: 0, pending: 1 });
        assert_eq!(
            take(&mut s, EXPIRY, 0, 0),
            Err(AccessError::Invariant("no item at the queue's head: its bucket ends before it"))
        );
        assert_eq!(head(&s, EXPIRY).unwrap(), Head { bucket: 0, seq: 0, pending: 1 }, "nothing changed");
        assert_eq!(next_due(&mut s, EXPIRY, 4 * BUCKET_MS).unwrap().map(|(b, q, _)| (b, q)), Some((3, 0)));
        take(&mut s, EXPIRY, 3, 0).unwrap();
        assert_eq!(head(&s, EXPIRY).unwrap(), Head::default());
    }

    #[test]
    fn a_missing_item_is_an_invariant_not_a_zero_item() {
        let mut s = State::new();
        add(&mut s, EXPIRY, 0, it(GRANT_END, 5)).unwrap();
        s.delete(&keys::queue_item(EXPIRY, 0, 0)).unwrap();
        let missing = AccessError::Invariant("a queue item below its bucket's count is missing");
        assert_eq!(item(&s, EXPIRY, 0, 0), Err(missing.clone()));
        assert_eq!(next_due(&mut s, EXPIRY, BUCKET_MS), Err(missing));
    }

    #[test]
    fn pending_past_2_to_the_64_is_refused() {
        let mut s = State::new();
        set_head(&mut s, EXPIRY, Head { bucket: 0, seq: 0, pending: u64::MAX }).unwrap();
        assert_eq!(
            add(&mut s, EXPIRY, 0, it(GRANT_END, 5)),
            Err(AccessError::Invariant("a queue's pending past 2^64"))
        );
    }

    #[test]
    fn a_sparse_walk_clears_the_finished_bucket_and_keeps_the_same_next_item() {
        use crate::state::Overlay;
        let mut s = State::new();
        let q = 3;
        add(&mut s, q, 0, it(0x0f23, 0)).unwrap();
        add(&mut s, q, 0, it(0x0f23, 3 * BUCKET_MS)).unwrap();
        take(&mut s, q, 0, 0).unwrap();
        let mut day = Overlay::new(&s);
        let mut sparse = Overlay::new(&s);
        let next = next_due(&mut day, q, 4 * BUCKET_MS).unwrap();
        assert_eq!(next, Some((3, 0, it(0x0f23, 3 * BUCKET_MS))));
        assert_eq!(next_ended_sparse(&mut sparse, q, |b| b < 4).unwrap(), next);
        let before = s.prepare(day.into_diff()).unwrap();
        let after = s.prepare(sparse.into_diff()).unwrap();
        assert_eq!(before.roots(), after.roots());
        let mut expected = before.into_diff();
        for b in [1, 2] {
            assert_eq!(expected.remove(&keys::queue_bucket(q, b)), Some(None));
        }
        assert_eq!(after.diff(), &expected);
        assert_eq!(after.diff()[&keys::queue_bucket(q, 0)], None);
    }

    #[test]
    fn the_work_budget_ends_a_run_after_the_head_moved_past_empty_buckets() {
        // Two items, due in days 0 and 3, costing 5 each; the run is in
        // day 10 with a work budget of 6. The first runs; the head moves
        // past day 0's end and the empty days 1 and 2 to the second, which
        // would make 10, so the run ends there. The head stays moved, with
        // day 0's count gone, as the reference's run leaves it.
        let mut s = State::new();
        add(&mut s, EXPIRY, 0, it(GRANT_END, 1)).unwrap();
        add(&mut s, EXPIRY, 0, it(HANDLE_COOLDOWN_END, 3 * BUCKET_MS)).unwrap();
        let now = 10 * BUCKET_MS;
        let ran = run(&mut s, EXPIRY, now, 8, 6, |_| 5, |_, _| Ok::<(), AccessError>(())).unwrap();
        assert_eq!(ran, vec![(0, 0)]);
        assert_eq!(head(&s, EXPIRY).unwrap(), Head { bucket: 3, seq: 0, pending: 1 });
        assert!(s.get(&keys::queue_bucket(EXPIRY, 0)).unwrap().is_none(), "day 0's count is gone");
        // The next block's run starts at the second item.
        let ran = run(
            &mut s,
            EXPIRY,
            now,
            8,
            6,
            |_| 5,
            |_, i| {
                assert_eq!(i.kind, HANDLE_COOLDOWN_END);
                Ok::<(), AccessError>(())
            },
        )
        .unwrap();
        assert_eq!(ran, vec![(3, 0)]);
        assert_eq!(head(&s, EXPIRY).unwrap(), Head::default());
    }

    #[test]
    fn take_only_the_head() {
        let mut s = State::new();
        add(&mut s, EXPIRY, 0, it(GRANT_END, 5)).unwrap();
        add(&mut s, EXPIRY, 0, it(GRANT_END, 6)).unwrap();
        assert_eq!(take(&mut s, EXPIRY, 0, 1), Err(AccessError::Invariant("not the item at the queue's head")));
        assert_eq!(take(&mut s, EXPIRY, 1, 0), Err(AccessError::Invariant("not the item at the queue's head")));
        take(&mut s, EXPIRY, 0, 0).unwrap();
        assert_eq!(head(&s, EXPIRY).unwrap(), Head { bucket: 0, seq: 1, pending: 1 });
    }

    #[test]
    fn run_limits() {
        // Three items due in day 0, costing 5, 1 and 1; run at day 1.
        let new = || {
            let mut s = State::new();
            for (k, due) in [(GRANT_END, 1), (HANDLE_COOLDOWN_END, 2), (NAMESPACE_CLEANUP, 3)] {
                add(&mut s, EXPIRY, 0, it(k, due)).unwrap();
            }
            s
        };
        let cost = |i: &Item| if i.kind == GRANT_END { 5 } else { 1 };
        let go = |s: &mut State, items, work| {
            run(s, EXPIRY, BUCKET_MS, items, work, cost, |_, i| {
                assert_eq!(i.data, vec![1, 2, 3]);
                Ok::<(), AccessError>(())
            })
            .unwrap()
        };
        // The first item runs even over the work budget; the next waits.
        let mut s = new();
        assert_eq!(go(&mut s, 8, 2), vec![(0, 0)]);
        // Within the budget: 5 + 1 = 6, the third would make 7.
        let mut s = new();
        assert_eq!(go(&mut s, 8, 6), vec![(0, 0), (0, 1)]);
        // At the item limit the head stays where the run ended.
        let mut s = new();
        assert_eq!(go(&mut s, 3, 100), vec![(0, 0), (0, 1), (0, 2)]);
        assert_eq!(head(&s, EXPIRY).unwrap(), Head::default(), "all ran: the queue is empty");
        let mut s = new();
        assert_eq!(go(&mut s, 2, 100), vec![(0, 0), (0, 1)]);
        assert_eq!(head(&s, EXPIRY).unwrap(), Head { bucket: 0, seq: 2, pending: 1 });
        // Nothing before the bucket ends.
        let mut s = new();
        assert_eq!(run(&mut s, EXPIRY, BUCKET_MS - 1, 8, 100, cost, |_, _| Ok::<(), AccessError>(())), Ok(vec![]));
    }
    #[test]
    fn an_item_queued_by_the_running_item_lands_in_the_head_bucket() {
        // CHAIN-SPEC 4.4: an item runs, then is deleted and the head moves
        // past it. One item, the only one pending, due in day 2; the block
        // runs in day 9 and the item queues another due in day 3. Run first,
        // `pending` is still 1 when it adds, so the new item takes bucket 3
        // and runs in the same block. Taken first, `pending` would reach 0,
        // the head would move to day 9 and the item would wait there.
        let mut s = State::new();
        add(&mut s, EXPIRY, 0, it(GRANT_END, 2 * BUCKET_MS)).unwrap();
        let now = 9 * BUCKET_MS + 5;
        let ran = run(
            &mut s,
            EXPIRY,
            now,
            8,
            100,
            |_| 1,
            |s, i| {
                if i.kind == GRANT_END {
                    assert_eq!(head(s, EXPIRY)?.pending, 1, "the running item is still pending");
                    assert_eq!(add(s, EXPIRY, now, it(HANDLE_COOLDOWN_END, 3 * BUCKET_MS))?, (3, 0));
                }
                Ok::<(), AccessError>(())
            },
        )
        .unwrap();
        assert_eq!(ran, vec![(2, 0), (3, 0)]);
        assert_eq!(head(&s, EXPIRY).unwrap(), Head::default(), "both ran: the queue is empty");
        assert_eq!(bucket_count(&s, EXPIRY, 9).unwrap(), 0, "nothing landed in the block's bucket");
    }
}
