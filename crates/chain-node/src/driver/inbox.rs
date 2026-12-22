//! The driver's bounded inboxes (ENGINE.md 2). Each drops the newest item
//! when full and counts the drops, so a flood costs its sender its own
//! items, never the driver's memory or its older work. The blocks' inbox
//! also holds at most [`Caps::blocks_per_peer`] from one peer, P61 2.8's
//! buffer. The sync inbox is bounded in bytes as well
//! ([`Caps::sync_bytes`]): an answer of up to 1 MiB times 1,024 would be a
//! gigabyte.
//!
//! A push wakes the driver, so a pass runs sooner than its 100 ms when an
//! item arrives.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use super::ports::Command;

/// Who sent an item: this node, or a peer under the network's ID for it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Peer {
    Own,
    Net(String),
}

/// The network's handle for a gossip message, which it takes back with
/// the message's verdict ([`super::ports::NetPort::verdict`]).
pub type Ticket = u64;

/// The bounds. [`Caps::default`] is ENGINE.md 2's. Sync's holds 1,024
/// answers: a node coming up asks every peer's status, and each peer can
/// have a status, a range, a by-root and a chunk request open at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub blocks: usize,
    pub blocks_per_peer: usize,
    pub votes: usize,
    pub txs: usize,
    pub sync: usize,
    /// The bytes the sync inbox's answers hold together, as
    /// [`SyncAnswer::heap_bytes`] counts them: [`SYNC_BYTES`] by default.
    pub sync_bytes: usize,
    pub api: usize,
    /// TDH attestations from `chain-tdh-attest` (rule version 5), one key
    /// each, and at most [`Caps::attests_per_peer`] from one peer.
    pub attests: usize,
    pub attests_per_peer: usize,
}

impl Default for Caps {
    fn default() -> Caps {
        Caps {
            blocks: 64,
            blocks_per_peer: 8,
            votes: 1_024,
            txs: 256,
            sync: 1_024,
            sync_bytes: SYNC_BYTES,
            api: 64,
            attests: ATTESTS,
            attests_per_peer: ATTESTS / 4,
        }
    }
}

/// The attestations inbox's bound (rule version 5): a pass takes them all,
/// and a pass runs at least every 100 ms, so 4,096 a pass is about 40,000
/// a second, past the burst at a round's start, when every roster key of
/// up to 13,796 signs each pending day within a few slots.
pub const ATTESTS: usize = 4_096;

/// The largest honest sync answer as [`SyncAnswer::heap_bytes`] counts it:
/// a chain-blocks answer of 64 blocks and 1 MiB of them (P61 3.5), and the
/// list that holds them. A status is at most 255 bytes and a lists chunk
/// 22,371.
pub const LARGEST_ANSWER_BYTES: usize = (1 << 20) + 64 * size_of::<Vec<u8>>();

/// The sync inbox's bound in bytes: 24 MiB, 23 of the largest answers.
///
/// What honest peers can answer at once, at the sync machines' defaults:
/// every range sync holds and its relink (4 of each, 64 blocks and 1 MiB
/// apiece: 8 MiB), its by-root wants (128 roots of 16 KiB: 2 MiB), the
/// release walk's answer (1 MiB), a status from each of 256 peers
/// (64 KiB) and a lists chunk from each (256 of 22,371 bytes: 5.5 MiB).
/// That is 16.5 MiB if every one landed in the same pass, so honest
/// answers fit with room. The figures are the answers' bytes: the inbox
/// trims each answer's buffers to them before weighing it
/// ([`SyncAnswer::trim`]), so a buffer with room to spare costs nothing. A flood fits no more: the queue holds at most
/// this and a pass works through at most this, 48 MiB together, where the
/// count alone let 1,024 answers of 1 MiB hold a gigabyte.
///
/// An answer that doesn't fit what is left is dropped and counted, and a
/// [`SyncFailure::NoRoom`] answer under its id takes its place, so sync
/// learns at once that the request got nothing and asks again. The
/// sender isn't charged: it answered what this node asked, within the
/// protocol's caps, which p2p enforces and charges on its own.
pub const SYNC_BYTES: usize = 24 << 20;

const _: () = assert!(SYNC_BYTES >= 16 * LARGEST_ANSWER_BYTES);

/// What became of a pushed item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pushed {
    Queued,
    /// The inbox, or the sender's share of it, was full: the item was
    /// dropped and counted.
    Dropped,
    /// The inbox takes nothing: nothing on this node reads it (its
    /// extension point isn't wired), or the engine is off.
    Closed,
}

/// The driver's wake-up: a push or a stop ends its wait early.
#[derive(Debug, Default)]
pub struct Wake {
    woken: Mutex<bool>,
    cv: Condvar,
}

impl Wake {
    pub fn notify(&self) {
        *lock(&self.woken) = true;
        self.cv.notify_one();
    }

    /// Waits until a notify or `timeout`, whichever is first. A notify
    /// that came before the wait ends it at once.
    pub fn wait(&self, timeout: Duration) {
        let g = lock(&self.woken);
        let (mut g, _) = self.cv.wait_timeout_while(g, timeout, |woken| !*woken).unwrap_or_else(|p| p.into_inner());
        *g = false;
    }
}

/// A lock that a panic while it was held doesn't keep: every inbox's state
/// is whole between two of its calls.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

struct Queue<T> {
    items: VecDeque<(Peer, T)>,
    /// Each sender's queued items, kept only with a share per peer.
    per_peer: BTreeMap<Peer, usize>,
    /// The queued items' bytes, kept only with a byte bound. At most its
    /// cap.
    bytes: usize,
}

/// An inbox's bound in bytes ([`Inbox::with_bytes`]).
struct ByteBound<T> {
    cap: usize,
    trim: fn(&mut T),
    weigh: fn(&T) -> usize,
    stand_in: fn(&T) -> Option<T>,
}

/// One bounded inbox.
pub struct Inbox<T> {
    cap: usize,
    per_peer: Option<usize>,
    bytes: Option<ByteBound<T>>,
    open: AtomicBool,
    q: Mutex<Queue<T>>,
    dropped: AtomicU64,
    wake: Arc<Wake>,
}

impl<T> Inbox<T> {
    /// An open inbox of `cap` items, at most `per_peer` from one sender.
    pub fn new(cap: usize, per_peer: Option<usize>, wake: Arc<Wake>) -> Inbox<T> {
        Inbox {
            cap,
            per_peer,
            bytes: None,
            open: AtomicBool::new(true),
            q: Mutex::new(Queue { items: VecDeque::new(), per_peer: BTreeMap::new(), bytes: 0 }),
            dropped: AtomicU64::new(0),
            wake,
        }
    }

    /// The inbox, holding at most `cap` bytes of items as `weigh` counts
    /// them as well, each item first given to `trim`, on the pushing
    /// thread, to let go what it holds beyond its bytes. An item that
    /// doesn't fit the bytes left is dropped and counted, as one past the
    /// count is; `stand_in` gives what is queued in its place, if
    /// anything, when the count has room and the stand-in fits.
    pub fn with_bytes(
        mut self,
        cap: usize,
        trim: fn(&mut T),
        weigh: fn(&T) -> usize,
        stand_in: fn(&T) -> Option<T>,
    ) -> Inbox<T> {
        self.bytes = Some(ByteBound { cap, trim, weigh, stand_in });
        self
    }

    /// Queues `item` from `from` and wakes the driver, or drops it when
    /// the inbox or the sender's share is full. With a byte bound, an item
    /// whose bytes don't fit is dropped too, and its stand-in queued: the
    /// push says `Dropped`, and the driver is woken to read the stand-in.
    pub fn push(&self, from: Peer, mut item: T) -> Pushed {
        if let Some(b) = &self.bytes {
            (b.trim)(&mut item);
        }
        let mut q = lock(&self.q);
        // Under the lock, so nothing queues once close has returned.
        if !self.is_open() {
            return Pushed::Closed;
        }
        let theirs = q.per_peer.get(&from).copied().unwrap_or(0);
        if q.items.len() >= self.cap || self.per_peer.is_some_and(|n| theirs >= n) {
            drop(q);
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return Pushed::Dropped;
        }
        let (item, pushed) = match &self.bytes {
            None => (item, Pushed::Queued),
            Some(b) => {
                let left = b.cap.saturating_sub(q.bytes);
                let w = (b.weigh)(&item);
                if w <= left {
                    q.bytes += w;
                    (item, Pushed::Queued)
                } else {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    let stand_in = (b.stand_in)(&item).map(|s| ((b.weigh)(&s), s));
                    match stand_in {
                        Some((w, s)) if w <= left => {
                            q.bytes += w;
                            (s, Pushed::Dropped)
                        }
                        _ => {
                            drop(q);
                            return Pushed::Dropped;
                        }
                    }
                }
            }
        };
        if self.per_peer.is_some() {
            *q.per_peer.entry(from.clone()).or_default() += 1;
        }
        q.items.push_back((from, item));
        drop(q);
        self.wake.notify();
        pushed
    }

    /// Items dropped since the inbox was made.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Items queued now.
    pub fn len(&self) -> usize {
        lock(&self.q).items.len()
    }

    /// The queued items' bytes as the byte bound counts them; 0 without
    /// one.
    pub fn bytes(&self) -> usize {
        lock(&self.q).bytes
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    /// Takes nothing more and lets go what it holds.
    pub fn close(&self) {
        let mut q = lock(&self.q);
        self.open.store(false, Ordering::Release);
        q.items.clear();
        q.per_peer.clear();
        q.bytes = 0;
    }

    /// Every queued item, oldest first: what one step of a pass takes.
    /// Items pushed while the step runs wait for the next pass.
    pub fn take(&self) -> Vec<(Peer, T)> {
        let mut q = lock(&self.q);
        q.per_peer.clear();
        q.bytes = 0;
        q.items.drain(..).collect()
    }
}

/// A block from the network, as the inbox holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Received {
    pub bytes: Vec<u8>,
    /// When the network received it.
    pub received_ms: u64,
    /// The network's handle for its verdict; `None` for a block it doesn't
    /// wait on a verdict for, as one fetched by request.
    pub ticket: Option<Ticket>,
}

/// An answer to one of sync's requests, the inbox giving its peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncAnswer {
    /// The id the network gave the request when sync asked it.
    pub id: u64,
    pub result: SyncResult,
}

impl SyncAnswer {
    /// Lets go the room its buffers hold beyond their bytes: the sync
    /// inbox trims each answer before weighing it, so the room a bridge's
    /// buffers happen to have isn't counted against honest answers. A
    /// buffer with no such room is left as it is, at no cost.
    pub fn trim(&mut self) {
        match &mut self.result {
            SyncResult::Blocks(blocks) => {
                blocks.iter_mut().for_each(Vec::shrink_to_fit);
                blocks.shrink_to_fit();
            }
            SyncResult::Status(bytes) | SyncResult::Chunk(bytes) => bytes.shrink_to_fit(),
            SyncResult::Failed(_) => {}
        }
    }

    /// The bytes the answer holds on the heap, which the sync inbox's
    /// bound counts ([`Caps::sync_bytes`]): what its buffers hold room
    /// for, and a block list's own. A failure holds none. Each answer's
    /// fixed size and its peer's name are bounded by the count.
    pub fn heap_bytes(&self) -> usize {
        match &self.result {
            SyncResult::Blocks(blocks) => {
                blocks.capacity() * size_of::<Vec<u8>>() + blocks.iter().map(Vec::capacity).sum::<usize>()
            }
            SyncResult::Status(bytes) | SyncResult::Chunk(bytes) => bytes.capacity(),
            SyncResult::Failed(_) => 0,
        }
    }

    /// What the sync inbox queues in place of an answer it had no room
    /// for: the request failed, under the same id.
    fn no_room(&self) -> Option<SyncAnswer> {
        Some(SyncAnswer { id: self.id, result: SyncResult::Failed(SyncFailure::NoRoom) })
    }
}

/// What a request got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncResult {
    /// The blocks' bytes, in the answer's order.
    Blocks(Vec<Vec<u8>>),
    /// A status answer's bytes.
    Status(Vec<u8>),
    /// A chain-tdh-lists answer's chunk.
    Chunk(Vec<u8>),
    Failed(SyncFailure),
}

/// Why a request got nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncFailure {
    Timeout,
    /// The peer refused it, its stream closed unanswered: a node whose
    /// chain is still opening refuses every request. No failure of the
    /// peer's.
    Refused,
    /// The peer answered with bytes that broke this release's cap on the
    /// answer, or its frame. Counted as a failure, not charged: a later
    /// release may raise a cap.
    BadAnswer,
    /// The connection dropped it.
    Dropped,
    /// This node's sync inbox had no room for the answer's bytes
    /// ([`Caps::sync_bytes`]) and let it go. The peer answered: this is
    /// not its failure.
    NoRoom,
}

/// A pool list from the network (6.5), as the inbox holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxList {
    /// From a peer this node chose, outbound or a session: only such a
    /// copy starts 6.5's hold clock. The network side marks it.
    pub chosen: bool,
    /// The network's handle for its verdict.
    pub ticket: Option<Ticket>,
    pub bytes: Vec<u8>,
}

/// A vote piece from the network, as the inbox holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VotePiece {
    pub bytes: Vec<u8>,
    /// The network's handle for its verdict.
    pub ticket: Option<Ticket>,
}

/// A TDH attestation from the network (`chain-tdh-attest`, rule version
/// 5), as the inbox holds it: one key's, with the day's item beside it
/// (`super::attest::AttestMsg`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestIn {
    pub bytes: Vec<u8>,
    /// The network's handle for its verdict.
    pub ticket: Option<Ticket>,
}

/// The driver's inboxes, in a pass's order after duties.
pub struct Inboxes<C> {
    /// Blocks from the network (step 2).
    pub blocks: Inbox<Received>,
    /// Vote pieces, as the network received them (step 3).
    pub votes: Inbox<VotePiece>,
    /// TDH attestations, as the network received them (step 3, after the
    /// votes).
    pub attests: Inbox<AttestIn>,
    /// Answers to sync's requests (step 4).
    pub sync: Inbox<SyncAnswer>,
    /// Transaction lists, as the network received them (step 5).
    pub txs: Inbox<TxList>,
    /// The API's commands (step 6).
    pub api: Inbox<Command<C>>,
    /// The daily path computed a TDH day, which blocks may wait on.
    tdh: AtomicBool,
    /// The node read each own key's chain record.
    floor: AtomicBool,
    wake: Arc<Wake>,
}

impl<C> Inboxes<C> {
    pub fn new(caps: Caps) -> Inboxes<C> {
        let wake = Arc::new(Wake::default());
        let w = || wake.clone();
        Inboxes {
            blocks: Inbox::new(caps.blocks, Some(caps.blocks_per_peer), w()),
            votes: Inbox::new(caps.votes, None, w()),
            attests: Inbox::new(caps.attests, Some(caps.attests_per_peer), w()),
            sync: Inbox::new(caps.sync, None, w()).with_bytes(
                caps.sync_bytes,
                SyncAnswer::trim,
                SyncAnswer::heap_bytes,
                SyncAnswer::no_room,
            ),
            txs: Inbox::new(caps.txs, None, w()),
            api: Inbox::new(caps.api, None, w()),
            tdh: AtomicBool::new(false),
            floor: AtomicBool::new(false),
            wake,
        }
    }

    /// Tells the driver the daily path computed a TDH day: blocks waiting
    /// on it are judged in the next pass.
    pub fn tdh_ready(&self) {
        self.tdh.store(true, Ordering::Release);
        self.wake.notify();
    }

    /// [`Inboxes::tdh_ready`] for what writes this node's TDH days
    /// (`OwnDays::set_on_written`), holding the inboxes weakly: a day
    /// written once the driver is gone wakes nothing.
    pub fn tdh_waker(self: &Arc<Self>) -> impl Fn(u32) + Send + Sync + 'static
    where
        Self: Send + Sync + 'static,
    {
        let inboxes = Arc::downgrade(self);
        move |_day| {
            if let Some(i) = inboxes.upgrade() {
                i.tdh_ready();
            }
        }
    }

    /// Tells the driver the node read each own key's chain record, once at
    /// start: no duty runs before. The start floor, where a record is
    /// missing or older than the chain shows, is the duties' own
    /// (`super::start_floor`), written before any duty signs with the key.
    pub fn floor_loaded(&self) {
        self.floor.store(true, Ordering::Release);
        self.wake.notify();
    }

    pub(crate) fn is_floor_loaded(&self) -> bool {
        self.floor.load(Ordering::Acquire)
    }

    pub(crate) fn take_tdh(&self) -> bool {
        self.tdh.swap(false, Ordering::AcqRel)
    }

    pub fn wake(&self) -> &Arc<Wake> {
        &self.wake
    }

    /// Closes every inbox: the engine is off.
    pub(crate) fn close(&self) {
        self.blocks.close();
        self.votes.close();
        self.attests.close();
        self.sync.close();
        self.txs.close();
        self.api.close();
    }
}
