//! The driver's inboxes (ENGINE.md 2): bounded, the newest dropped and
//! counted when full, the blocks' inbox at most 8 from one peer, the sync
//! inbox at most 24 MiB of answers, closed when nothing reads them, and a
//! push wakes the driver.

use std::sync::Arc;
use std::time::{Duration, Instant};

use chain_node::driver::inbox::{
    Caps, Inbox, Inboxes, Peer, Pushed, Received, SyncAnswer, SyncFailure, SyncResult, TxList, VotePiece, Wake,
    LARGEST_ANSWER_BYTES, SYNC_BYTES,
};

fn peer(n: u32) -> Peer {
    Peer::Net(format!("peer-{n}"))
}

fn piece() -> VotePiece {
    VotePiece { bytes: vec![1], ticket: None }
}

fn block(n: u8) -> Received {
    Received { bytes: vec![n], received_ms: u64::from(n), ticket: Some(u64::from(n)) }
}

/// Pushes `n` items, each from its own peer: how many were queued.
fn fill<T>(q: &Inbox<T>, n: u32, item: impl Fn() -> T) -> usize {
    (0..n).filter(|i| q.push(peer(*i), item()) == Pushed::Queued).count()
}

#[test]
fn a_full_inbox_drops_the_newest_and_counts() {
    let q: Inbox<u32> = Inbox::new(3, None, Arc::new(Wake::default()));
    let pushed: Vec<Pushed> = (0..5).map(|i| q.push(peer(i), i)).collect();
    assert_eq!(pushed, [Pushed::Queued, Pushed::Queued, Pushed::Queued, Pushed::Dropped, Pushed::Dropped]);
    assert_eq!((q.len(), q.dropped()), (3, 2));
    // The oldest stay, in order.
    let taken: Vec<u32> = q.take().into_iter().map(|(_, i)| i).collect();
    assert_eq!(taken, [0, 1, 2]);
    // Taking makes room; the drops stay counted.
    assert_eq!(q.push(peer(9), 9), Pushed::Queued);
    assert_eq!((q.len(), q.dropped()), (1, 2));
}

#[test]
fn the_engine_md_bounds() {
    let c = Caps::default();
    assert_eq!((c.blocks, c.blocks_per_peer, c.votes, c.txs, c.sync, c.api), (64, 8, 1_024, 256, 1_024, 64));
    let ib: Inboxes<()> = Inboxes::new(c);
    assert_eq!(fill(&ib.votes, 1_029, piece), 1_024);
    assert_eq!(fill(&ib.txs, 261, || TxList { chosen: true, ticket: None, bytes: vec![] }), 256);
    assert_eq!(fill(&ib.sync, 1_029, || SyncAnswer { id: 7, result: SyncResult::Failed(SyncFailure::Timeout) }), 1_024);
    assert_eq!((ib.votes.dropped(), ib.txs.dropped(), ib.sync.dropped()), (5, 5, 5));
}

#[test]
fn one_peer_holds_at_most_eight_blocks() {
    let ib: Inboxes<()> = Inboxes::new(Caps::default());
    let a: Vec<Pushed> = (0..10).map(|i| ib.blocks.push(peer(1), block(i))).collect();
    assert_eq!(a.iter().filter(|p| **p == Pushed::Queued).count(), 8);
    assert_eq!(a[8..], [Pushed::Dropped, Pushed::Dropped]);
    // Another peer still has its share.
    assert_eq!(ib.blocks.push(peer(2), block(0)), Pushed::Queued);
    assert_eq!(ib.blocks.dropped(), 2);
    // Once the pass takes them, the peer's share is free again.
    let taken = ib.blocks.take();
    assert_eq!(taken.len(), 9);
    assert_eq!(taken[0], (peer(1), block(0)));
    assert_eq!(ib.blocks.push(peer(1), block(10)), Pushed::Queued);
}

#[test]
fn the_blocks_inbox_holds_64_across_peers() {
    let ib: Inboxes<()> = Inboxes::new(Caps::default());
    for p in 0..8 {
        for i in 0..8 {
            assert_eq!(ib.blocks.push(peer(p), block(i)), Pushed::Queued);
        }
    }
    assert_eq!(ib.blocks.len(), 64);
    assert_eq!(ib.blocks.push(peer(8), block(0)), Pushed::Dropped);
    assert_eq!(ib.blocks.dropped(), 1);
}

/// The largest honest answer (P61 3.5): a chain-blocks answer of 64 blocks
/// at the block cap, each buffer its own size, as the bridge copies them.
fn largest(id: u64) -> SyncAnswer {
    SyncAnswer { id, result: SyncResult::Blocks((0..64).map(|_| vec![0; 16_384]).collect()) }
}

/// A lists chunk at its cap, 22,371 bytes.
fn chunk(id: u64) -> SyncAnswer {
    SyncAnswer { id, result: SyncResult::Chunk(vec![0; 22_371]) }
}

fn no_room(id: u64) -> SyncAnswer {
    SyncAnswer { id, result: SyncResult::Failed(SyncFailure::NoRoom) }
}

#[test]
fn the_sync_byte_bound() {
    assert_eq!(Caps::default().sync_bytes, SYNC_BYTES);
    assert_eq!(SYNC_BYTES, 24 << 20);
    assert_eq!(LARGEST_ANSWER_BYTES, 1_050_112);
    assert_eq!(largest(0).heap_bytes(), LARGEST_ANSWER_BYTES, "64 blocks of 16 KiB and the list's 64 buffers");
    assert_eq!(chunk(0).heap_bytes(), 22_371);
    assert_eq!(SyncAnswer { id: 0, result: SyncResult::Status(vec![0; 98]) }.heap_bytes(), 98);
    assert_eq!(no_room(0).heap_bytes(), 0, "a failure holds no bytes; the count bounds it");
    // A buffer counts what it holds room for, not just what it uses.
    let mut wide = Vec::with_capacity(4_096);
    wide.push(1);
    assert_eq!(SyncAnswer { id: 0, result: SyncResult::Status(wide) }.heap_bytes(), 4_096);
    assert_eq!(SYNC_BYTES / LARGEST_ANSWER_BYTES, 23);
}

#[test]
fn a_burst_of_the_largest_answers_stays_under_the_byte_bound() {
    let c = Caps::default();
    let ib: Inboxes<()> = Inboxes::new(c);
    // A whole inbox's count of the largest answers, each from its own peer:
    // 1,024 MiB by the count alone.
    let pushed: Vec<Pushed> = (0..1_024u32)
        .map(|i| {
            let p = ib.sync.push(peer(i), largest(u64::from(i)));
            assert!(ib.sync.bytes() <= c.sync_bytes, "answer {i}: {} bytes held", ib.sync.bytes());
            p
        })
        .collect();
    assert!(pushed[..23].iter().all(|p| *p == Pushed::Queued));
    assert!(pushed[23..].iter().all(|p| *p == Pushed::Dropped));
    assert_eq!(ib.sync.bytes(), 23 * LARGEST_ANSWER_BYTES);
    assert_eq!((ib.sync.len(), ib.sync.dropped()), (1_024, 1_001));
    // Every request still gets its one answer, from its peer under its id:
    // the first 23 whole, the rest a NoRoom failure, not the peer's.
    let taken = ib.sync.take();
    assert_eq!(taken.len(), 1_024);
    for (i, (from, a)) in taken.into_iter().enumerate() {
        assert_eq!(from, peer(i as u32));
        if i < 23 {
            assert_eq!(a, largest(i as u64));
        } else {
            assert_eq!(a, no_room(i as u64));
        }
    }
    // Taking lets the bytes go: the next largest answer is held whole.
    assert_eq!(ib.sync.bytes(), 0);
    assert_eq!(ib.sync.push(peer(0), largest(2_000)), Pushed::Queued);
    assert_eq!(ib.sync.bytes(), LARGEST_ANSWER_BYTES);
}

#[test]
fn a_small_answer_fits_where_a_large_one_did_not() {
    let ib: Inboxes<()> = Inboxes::new(Caps::default());
    for i in 0..23 {
        assert_eq!(ib.sync.push(peer(i), largest(u64::from(i))), Pushed::Queued);
    }
    let left = SYNC_BYTES - 23 * LARGEST_ANSWER_BYTES;
    assert_eq!(left, 1_013_248);
    // Too big for what is left: its stand-in goes in.
    assert_eq!(ib.sync.push(peer(23), largest(23)), Pushed::Dropped);
    // A status and lists chunks still fit, whole, until they don't.
    let status = SyncAnswer { id: 24, result: SyncResult::Status(vec![0; 98]) };
    assert_eq!(ib.sync.push(peer(24), status.clone()), Pushed::Queued);
    let chunks = (left - 98) / 22_371;
    assert_eq!(chunks, 45);
    for i in 0..chunks as u64 {
        assert_eq!(ib.sync.push(peer(25), chunk(25 + i)), Pushed::Queued);
    }
    assert_eq!(ib.sync.push(peer(25), chunk(99)), Pushed::Dropped);
    assert_eq!(ib.sync.bytes(), 23 * LARGEST_ANSWER_BYTES + 98 + chunks * 22_371);
    assert!(ib.sync.bytes() <= SYNC_BYTES);
    let taken: Vec<SyncAnswer> = ib.sync.take().into_iter().map(|(_, a)| a).collect();
    assert_eq!(taken[23], no_room(23));
    assert_eq!(taken[24], status);
    assert_eq!(taken.last(), Some(&no_room(99)));
    assert_eq!(ib.sync.dropped(), 2);
}

#[test]
fn an_answer_that_fills_exactly_the_bytes_left_is_held_whole() {
    let ib: Inboxes<()> = Inboxes::new(Caps::default());
    for i in 0..23 {
        assert_eq!(ib.sync.push(peer(i), largest(u64::from(i))), Pushed::Queued);
    }
    let left = SYNC_BYTES - ib.sync.bytes();
    let exact = SyncAnswer { id: 23, result: SyncResult::Chunk(vec![0; left]) };
    assert_eq!(ib.sync.push(peer(23), exact.clone()), Pushed::Queued);
    assert_eq!(ib.sync.bytes(), SYNC_BYTES, "full to the byte");
    // A failure holds no bytes and still fits; one byte more doesn't.
    let failed = SyncAnswer { id: 24, result: SyncResult::Failed(SyncFailure::Timeout) };
    assert_eq!(ib.sync.push(peer(24), failed.clone()), Pushed::Queued);
    let one = SyncAnswer { id: 25, result: SyncResult::Status(vec![0; 1]) };
    assert_eq!(ib.sync.push(peer(25), one), Pushed::Dropped);
    let taken: Vec<SyncAnswer> = ib.sync.take().into_iter().map(|(_, a)| a).collect();
    assert_eq!(taken[23..], [exact, failed, no_room(25)]);
}

#[test]
fn room_a_buffer_holds_beyond_its_bytes_is_not_counted() {
    let ib: Inboxes<()> = Inboxes::new(Caps::default());
    // A status read into a 2 MiB buffer: 98 bytes.
    let mut wide = Vec::with_capacity(2 << 20);
    wide.extend_from_slice(&[0; 98]);
    assert_eq!(ib.sync.push(peer(0), SyncAnswer { id: 0, result: SyncResult::Status(wide) }), Pushed::Queued);
    assert_eq!(ib.sync.bytes(), 98);
    // The largest answer in buffers of twice its size: counted as itself.
    let mut blocks = Vec::with_capacity(128);
    for _ in 0..64 {
        let mut b = Vec::with_capacity(32_768);
        b.extend_from_slice(&[0; 16_384]);
        blocks.push(b);
    }
    assert_eq!(ib.sync.push(peer(1), SyncAnswer { id: 1, result: SyncResult::Blocks(blocks) }), Pushed::Queued);
    assert_eq!(ib.sync.bytes(), 98 + LARGEST_ANSWER_BYTES);
    // With it, 23 answers of that size fit whole, as with no spare room.
    for i in 2..24 {
        assert_eq!(ib.sync.push(peer(i), largest(u64::from(i))), Pushed::Queued, "{i}");
    }
    assert_eq!(ib.sync.push(peer(24), largest(24)), Pushed::Dropped);
}

#[test]
fn past_the_count_an_answer_gets_no_stand_in() {
    let ib: Inboxes<()> = Inboxes::new(Caps::default());
    let failed = || SyncAnswer { id: 7, result: SyncResult::Failed(SyncFailure::Timeout) };
    assert_eq!(fill(&ib.sync, 1_024, failed), 1_024);
    assert_eq!(ib.sync.bytes(), 0);
    // The count is full: dropped with nothing in its place.
    assert_eq!(ib.sync.push(peer(0), largest(1)), Pushed::Dropped);
    assert_eq!((ib.sync.len(), ib.sync.dropped()), (1_024, 1));
    assert!(ib.sync.take().iter().all(|(_, a)| *a == failed()));
}

#[test]
fn a_closed_sync_inbox_holds_no_bytes() {
    let ib: Inboxes<()> = Inboxes::new(Caps::default());
    assert_eq!(ib.sync.push(peer(0), largest(0)), Pushed::Queued);
    ib.sync.close();
    assert_eq!((ib.sync.len(), ib.sync.bytes()), (0, 0));
    assert_eq!(ib.sync.push(peer(1), largest(1)), Pushed::Closed);
    assert_eq!((ib.sync.len(), ib.sync.dropped()), (0, 0), "no stand-in, no drop");
}

#[test]
fn a_closed_inbox_takes_nothing() {
    let q: Inbox<u32> = Inbox::new(4, None, Arc::new(Wake::default()));
    q.push(Peer::Own, 1);
    q.close();
    assert!(!q.is_open());
    assert!(q.is_empty(), "closing lets go what it held");
    assert_eq!(q.push(Peer::Own, 2), Pushed::Closed);
    assert_eq!(q.dropped(), 0, "a closed inbox's refusals are not drops");
}

#[test]
fn a_push_wakes_the_driver() {
    let ib: Arc<Inboxes<()>> = Arc::new(Inboxes::new(Caps::default()));
    let wake = ib.wake().clone();
    let waiter = std::thread::spawn(move || {
        let t = Instant::now();
        wake.wait(Duration::from_secs(30));
        t.elapsed()
    });
    std::thread::sleep(Duration::from_millis(50));
    ib.votes.push(peer(1), piece());
    let waited = waiter.join().unwrap();
    assert!(waited < Duration::from_secs(10), "woken by the push, not the timeout: {waited:?}");
    // A wake before the wait ends the wait at once.
    ib.tdh_ready();
    let t = Instant::now();
    ib.wake().wait(Duration::from_secs(30));
    assert!(t.elapsed() < Duration::from_secs(10));
}
