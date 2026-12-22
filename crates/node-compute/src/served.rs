//! `sync/history` for a joining node (D130, `docs/node/ARCHITECTURE.md`
//! §3.5): the pages of a history this node holds, from the bundle whose
//! leaves hash to the agreed `historyRoot`.
//!
//! - [`Pages`]: a bundle in `eth::HistoryBundle`'s encoding, indexed by
//!   leaf. A page is whole leaves from `from_leaf`: at most
//!   `HISTORY_PAGE_LEAVES_MAX`, and no more bytes than one answer carries.
//!   The page at leaf 0 starts with the bundle's header; no page carries the
//!   trailing hash, which the joiner computes over the pages it put together
//!   (node-net's `BundleAssembler`).
//! - [`bundle_from_store`]: a history as a store of the mainnet format holds
//!   it (eth's [`Store`], `ingest.log`): every stored log from A_N's history
//!   start through the cutoff of a cycle whose leaves number `historyCount`
//!   and hash to `historyRoot`. A store that holds another count or another
//!   root through every cutoff it holds is refused, with the reason.
//! - [`HistoryServer`]: the pages of the histories last asked for (at most
//!   [`BUILT_KEPT`]), kept for the pages that follow and dropped once none
//!   was asked for in [`IDLE`]; one build at a time (another request
//!   meanwhile is told to ask again); the histories refused, remembered
//!   until the store holds another cycle.
//!
//! [`crate::EthSource`] serves from its own store, whose cutoffs are the
//! store's boundaries; a devnet's replay with `serve_history_from_store`
//! ([`crate::ReplaySource`]) writes what it replays into a store of the same
//! format and serves through the same code (scenario S17), so the devnets
//! test the path mainnet serves with.

use eth::canonical::history_root;
use eth::contracts::HISTORY_START;
use eth::history::HistoryBundle;
use eth::{SegmentSink, Store};
use ethverify::B256;
use node_api::sync::HISTORY_PAGE_LEAVES_MAX;
use node_api::PortError;
use protocol::messages::History;
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

/// Bytes of a bundle's encoding before its first leaf: magic, start,
/// hash(start - 1), through, hash(through), ts(through), the count.
pub const BUNDLE_HEADER_LEN: usize = 8 + 8 + 32 + 8 + 32 + 8 + 8;
/// Its trailing keccak256.
pub const BUNDLE_HASH_LEN: usize = 32;
/// The most entry bytes one `sync/history` answer carries (the answer's own
/// fields take the rest of `ANSWER_MAX_BYTES`).
pub const PAGE_ENTRIES_MAX: usize = node_api::sync::ANSWER_MAX_BYTES - 64;
/// Built pages no page was asked of for this long are dropped (a mainnet
/// bundle is about 130 MB).
pub const IDLE: Duration = Duration::from_secs(15 * 60);
/// How long a request waits for the store while the node's own work holds
/// it (a poll's scan of the new blocks, a cycle's input) before it is told
/// to ask again.
pub const STORE_WAIT: Duration = Duration::from_secs(20);
/// Histories whose pages are kept at once: two joiners can be taking two
/// days' histories (one began before the newest cycle was final, one
/// after), and each would otherwise rebuild the other's on every page.
pub const BUILT_KEPT: usize = 2;
/// Refused histories remembered.
const REFUSED_KEPT: usize = 8;

/// A cutoff whose history a store holds: B_N of cycle `day`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldCutoff {
    /// The cycle.
    pub day: u32,
    /// B_N.
    pub number: u64,
    /// hash(B_N).
    pub hash: B256,
    /// ts(B_N).
    pub timestamp: u64,
}

/// A bundle encoded for `sync/history`, indexed by leaf.
pub struct Pages {
    history: History,
    day: u32,
    bytes: Arc<Vec<u8>>,
    /// The offset of each leaf's length word, then of the trailing hash.
    offsets: Vec<usize>,
}

/// Checks a request's numbers before anything is read.
///
/// # Errors
///
/// [`PortError::Invalid`] for an empty history, a leaf past its end, or no
/// leaves asked for.
pub fn check_request(history: &History, from_leaf: u64, max_leaves: u32) -> Result<(), PortError> {
    if history.count == 0 || from_leaf >= history.count || max_leaves == 0 {
        return Err(PortError::Invalid("no such page".into()));
    }
    Ok(())
}

impl Pages {
    /// `bundle`, the history of cycle `day`, encoded and indexed.
    ///
    /// # Errors
    ///
    /// [`PortError::Invalid`] when its leaves are not `history.count`.
    pub fn of_bundle(bundle: &HistoryBundle, history: History, day: u32) -> Result<Pages, PortError> {
        let bytes = bundle.encode();
        let end = bytes.len() - BUNDLE_HASH_LEN;
        let mut offsets = Vec::with_capacity(bundle.logs.len() + 1);
        let mut at = BUNDLE_HEADER_LEN;
        while at < end {
            offsets.push(at);
            let len = u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4 bytes")) as usize;
            at += 4 + len;
        }
        offsets.push(end);
        if offsets.len() as u64 != history.count + 1 || at != end {
            return Err(PortError::Invalid("the bundle's leaves are not the history's".into()));
        }
        Ok(Pages { history, day, bytes: Arc::new(bytes), offsets })
    }

    /// The history.
    pub fn history(&self) -> History {
        self.history
    }

    /// The cycle whose cutoff ends it.
    pub fn day(&self) -> u32 {
        self.day
    }

    /// The bundle's bytes, its trailing hash included.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Never: a bundle has at least its header and its hash.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// At most `max_leaves` whole leaves from `from_leaf` (and no more than
    /// [`HISTORY_PAGE_LEAVES_MAX`]), no more than [`PAGE_ENTRIES_MAX`]
    /// bytes, and whether more follow.
    ///
    /// # Errors
    ///
    /// [`PortError::Invalid`] for a page that does not exist;
    /// [`PortError::Unavailable`] for a leaf larger than one answer.
    pub fn page(&self, from_leaf: u64, max_leaves: u32) -> Result<(Vec<u8>, bool), PortError> {
        check_request(&self.history, from_leaf, max_leaves)?;
        let first = usize::try_from(from_leaf).map_err(|_| PortError::Invalid("from_leaf".into()))?;
        let start = if first == 0 { 0 } else { self.offsets[first] };
        let count = self.offsets.len() - 1;
        let max = max_leaves.min(HISTORY_PAGE_LEAVES_MAX) as usize;
        let last_max = first.saturating_add(max).min(count);
        let mut last = first;
        while last < last_max && self.offsets[last + 1] - start <= PAGE_ENTRIES_MAX {
            last += 1;
        }
        if last == first {
            return Err(PortError::Unavailable("a leaf larger than one answer".into()));
        }
        Ok((self.bytes[start..self.offsets[last]].to_vec(), last < count))
    }
}

/// The bundle of `history` as `store` holds it: every stored log through
/// the newest of `cutoffs` whose logs number `history.count`, if those
/// hash to `history.root`, with that cutoff's B_N and the store's first
/// block and its parent hash. Reads the store's logs once.
///
/// Every log of the store is on its chain (checked, or taken from a bundle
/// that hashed to the network's agreement, or the unchecked mode's), and the
/// leaves are compared with the root asked for before anything is served:
/// a node serves a history only when its own logs are that history.
///
/// # Errors
///
/// [`PortError::Refused`], with the reason, when the store does not start
/// at A_N's history start, holds no cutoff, holds no cycle whose history
/// has `history.count` leaves, or holds that many leaves with another root;
/// [`PortError::Io`] when the store cannot be read.
pub fn bundle_from_store(
    store: &Store,
    cutoffs: &[HeldCutoff],
    history: &History,
) -> Result<(HeldCutoff, HistoryBundle), PortError> {
    let (cutoff, bundle) = read_bundle(store, cutoffs, history)?;
    check_root(&cutoff, &bundle, history)?;
    Ok((cutoff, bundle))
}

/// [`bundle_from_store`] before its leaves are hashed: the stored logs
/// through the newest cutoff whose logs number `history.count`.
fn read_bundle(
    store: &Store,
    cutoffs: &[HeldCutoff],
    history: &History,
) -> Result<(HeldCutoff, HistoryBundle), PortError> {
    let refuse = |why: String| Err(PortError::Refused(why));
    let count = history.count;
    if store.first_block().is_none_or(|b| b > HISTORY_START) {
        return refuse("the store does not hold the history from A_N's first block".into());
    }
    let through = store.last_commit().map_or(0, eth::store::Commit::to);
    let mut held: Vec<HeldCutoff> = cutoffs.iter().copied().filter(|c| c.number <= through).collect();
    held.sort_by_key(|c| (c.number, c.day));
    let Some(newest) = held.last().copied() else {
        return refuse("the store holds no cycle's cutoff yet".into());
    };
    if store.log_count() < count {
        return refuse(format!(
            "the history asked for has {count} leaves; this node's store holds {} logs in all",
            store.log_count()
        ));
    }
    let mut logs = store.logs(0, newest.number).map_err(|e| PortError::Io(e.to_string()))?;
    let leaves_through = |c: &HeldCutoff| logs.partition_point(|l| l.block_number <= c.number) as u64;
    let Some(cutoff) = held.iter().rev().find(|c| leaves_through(c) == count).copied() else {
        return refuse(format!(
            "no cycle this node holds has a history of {count} leaves (its newest, cycle {}, has {})",
            newest.day,
            leaves_through(&newest)
        ));
    };
    logs.truncate(usize::try_from(count).map_err(|_| PortError::Invalid("historyCount".into()))?);
    let first = store.commits().first().ok_or(PortError::Refused("the store is empty".into()))?;
    let bundle = HistoryBundle {
        start: first.from(),
        start_parent_hash: first.from_parent_hash(),
        through: cutoff.number,
        through_hash: cutoff.hash,
        through_timestamp: cutoff.timestamp,
        logs,
    };
    Ok((cutoff, bundle))
}

/// Whether the bundle's leaves hash to the history asked for.
fn check_root(cutoff: &HeldCutoff, bundle: &HistoryBundle, history: &History) -> Result<(), PortError> {
    let own = history_root(&bundle.logs).map_err(|e| PortError::Io(format!("a stored log: {e}")))?;
    if own.root.0 != history.root {
        return Err(PortError::Refused(format!(
            "this node's history of {} leaves (through cycle {}) has root {}, not {}",
            own.count,
            cutoff.day,
            node_api::hex::h32(&own.root.0),
            node_api::hex::h32(&history.root)
        )));
    }
    Ok(())
}

/// What a refusal was judged on: the cutoffs held and the store's start.
/// A history refused is refused again while these are unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mark {
    cutoffs: usize,
    newest: Option<u64>,
    first: Option<(u64, u64, B256)>,
}

fn mark(store: &Store, cutoffs: &[HeldCutoff]) -> Mark {
    let through = store.last_commit().map_or(0, eth::store::Commit::to);
    let held = cutoffs.iter().filter(|c| c.number <= through);
    Mark {
        cutoffs: held.clone().count(),
        newest: held.map(|c| c.number).max(),
        first: store.commits().first().map(|c| (c.from(), c.to(), c.from_parent_hash())),
    }
}

struct Built {
    pages: Arc<Pages>,
    last_used: Instant,
}

/// What [`HistoryServer::read_store`] took from a store under its lock, for
/// [`HistoryServer::finish`] to check and encode without it.
pub struct StoreRead {
    mark: Mark,
    read: Read,
}

enum Read {
    Bundle(HeldCutoff, HistoryBundle),
    Refused(String),
    /// A refusal remembered: not remembered again.
    Remembered(String),
    Failed(PortError),
}

/// The pages of the histories last asked for, and the histories refused.
#[derive(Default)]
pub struct HistoryServer {
    /// The most recently used last.
    built: Mutex<Vec<Built>>,
    building: Mutex<()>,
    refused: Mutex<Vec<(History, Mark, String)>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `m`'s lock, waiting at most `wait` while another holds it.
///
/// # Errors
///
/// [`PortError::Unavailable`] when it is still held after `wait`.
pub fn lock_within<'a, T>(m: &'a Mutex<T>, wait: Duration, what: &str) -> Result<MutexGuard<'a, T>, PortError> {
    let end = Instant::now() + wait;
    loop {
        match m.try_lock() {
            Ok(g) => return Ok(g),
            Err(TryLockError::Poisoned(p)) => return Ok(p.into_inner()),
            Err(TryLockError::WouldBlock) if Instant::now() < end => std::thread::sleep(Duration::from_millis(25)),
            Err(TryLockError::WouldBlock) => {
                return Err(PortError::Unavailable(format!("{what} is busy with the node's own work; ask again")))
            }
        }
    }
}

impl HistoryServer {
    /// Nothing built, nothing refused.
    pub fn new() -> Self {
        Self::default()
    }

    /// The built pages of `history`, if they are held.
    pub fn cached(&self, history: &History) -> Option<Arc<Pages>> {
        let mut b = lock(&self.built);
        let at = b.iter().position(|b| b.pages.history == *history)?;
        let mut built = b.remove(at);
        built.last_used = Instant::now();
        let pages = built.pages.clone();
        b.push(built);
        Some(pages)
    }

    /// The history whose pages were used last: it, its cycle and its bytes.
    pub fn held(&self) -> Option<(History, u32, usize)> {
        lock(&self.built).last().map(|b| (b.pages.history, b.pages.day, b.pages.len()))
    }

    /// How many histories' pages are held.
    pub fn held_count(&self) -> usize {
        lock(&self.built).len()
    }

    /// Drops pages no page was asked of in `idle`.
    pub fn drop_idle(&self, idle: Duration) {
        lock(&self.built).retain(|b| b.last_used.elapsed() < idle);
    }

    /// Drops everything held and remembered: the store was replaced.
    pub fn forget(&self) {
        lock(&self.built).clear();
        lock(&self.refused).clear();
    }

    /// A page of `history`: from the pages held, or once `build` made them.
    /// `build` runs one at a time; a request that comes while another
    /// builds is told to ask again.
    ///
    /// # Errors
    ///
    /// [`check_request`]'s; [`PortError::Unavailable`] while another build
    /// runs; `build`'s; [`Pages::page`]'s.
    pub fn page(
        &self,
        history: &History,
        from_leaf: u64,
        max_leaves: u32,
        build: impl FnOnce(&HistoryServer) -> Result<Arc<Pages>, PortError>,
    ) -> Result<(Vec<u8>, bool), PortError> {
        check_request(history, from_leaf, max_leaves)?;
        if let Some(p) = self.cached(history) {
            return p.page(from_leaf, max_leaves);
        }
        let _turn = match self.building.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err(PortError::Unavailable("this node is preparing the pages of a history; ask again".into()))
            }
        };
        // Another request may have built them while this one waited.
        if let Some(p) = self.cached(history) {
            return p.page(from_leaf, max_leaves);
        }
        build(self)?.page(from_leaf, max_leaves)
    }

    /// The first half of a build, with the store's lock held: the stored
    /// logs of `history` through one of `cutoffs` (one read of the store),
    /// or the refusal remembered while the store holds the same cycles.
    pub fn read_store(&self, store: &Store, cutoffs: &[HeldCutoff], history: &History) -> StoreRead {
        let mark = mark(store, cutoffs);
        if let Some((_, _, why)) = lock(&self.refused).iter().find(|(h, k, _)| h == history && *k == mark) {
            return StoreRead { mark, read: Read::Remembered(why.clone()) };
        }
        let read = match read_bundle(store, cutoffs, history) {
            Ok((c, b)) => Read::Bundle(c, b),
            Err(PortError::Refused(why)) => Read::Refused(why),
            Err(e) => Read::Failed(e),
        };
        StoreRead { mark, read }
    }

    /// The second half, without the store's lock: the leaves hashed and
    /// compared with `history`, the bundle encoded, and the pages kept for
    /// the pages that follow (in place of the least recently used, past
    /// [`BUILT_KEPT`]); or the refusal, kept until the store holds another
    /// cycle.
    ///
    /// # Errors
    ///
    /// [`bundle_from_store`]'s.
    pub fn finish(&self, read: StoreRead, history: &History) -> Result<Arc<Pages>, PortError> {
        let built = match read.read {
            Read::Bundle(cutoff, bundle) => {
                check_root(&cutoff, &bundle, history).and_then(|()| Pages::of_bundle(&bundle, *history, cutoff.day))
            }
            Read::Refused(why) => Err(PortError::Refused(why)),
            Read::Remembered(why) => return Err(PortError::Refused(why)),
            Read::Failed(e) => return Err(e),
        };
        match built {
            Ok(p) => {
                let p = Arc::new(p);
                let mut b = lock(&self.built);
                b.retain(|b| b.pages.history != *history);
                if b.len() >= BUILT_KEPT {
                    b.remove(0);
                }
                b.push(Built { pages: p.clone(), last_used: Instant::now() });
                Ok(p)
            }
            Err(PortError::Refused(why)) => {
                let mut r = lock(&self.refused);
                r.retain(|(h, _, _)| h != history);
                if r.len() >= REFUSED_KEPT {
                    r.remove(0);
                }
                r.push((*history, read.mark, why.clone()));
                Err(PortError::Refused(why))
            }
            Err(e) => Err(e),
        }
    }

    /// [`HistoryServer::read_store`] then [`HistoryServer::finish`], the
    /// store's lock held throughout.
    ///
    /// # Errors
    ///
    /// [`bundle_from_store`]'s.
    pub fn build_from_store(
        &self,
        store: &Store,
        cutoffs: &[HeldCutoff],
        history: &History,
    ) -> Result<Arc<Pages>, PortError> {
        let read = self.read_store(store, cutoffs, history);
        self.finish(read, history)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eth::store::Segment;
    use eth::IngestedLog;
    use ethverify::alloy_primitives::keccak256;
    use ethverify::{Bytes, B256};

    /// A log of Memes in block `n`, one per block, with its own transaction.
    pub(crate) fn log(n: u64, data_len: usize) -> IngestedLog {
        IngestedLog {
            block_number: n,
            block_hash: keccak256(n.to_be_bytes()),
            block_timestamp: 1_635_000_000 + 12 * (n - HISTORY_START),
            tx_index: 0,
            tx_hash: keccak256([b"tx".as_slice(), &n.to_be_bytes()].concat()),
            log_index: 0,
            address: eth::contracts::MEMES.address,
            topics: vec![B256::repeat_byte(1), B256::repeat_byte(2), B256::repeat_byte(3), B256::repeat_byte(4)],
            data: Bytes::from(vec![7u8; data_len]),
        }
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("node-compute-served-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// A store of `days` unchecked segments of `per_day` logs each from A_N's
    /// start, each ending at a cutoff; and those cutoffs (days 20,700 on).
    fn store(dir: &std::path::Path, days: u64, per_day: u64) -> (Store, Vec<HeldCutoff>) {
        let mut s = Store::open(dir).unwrap();
        let mut from = HISTORY_START;
        let mut parent = eth::contracts::CHAIN_START.1;
        let mut cutoffs = Vec::new();
        for d in 0..days {
            let to = from + per_day * 10;
            let logs: Vec<IngestedLog> = (0..per_day).map(|i| log(from + i * 10, 64)).collect();
            let hash = keccak256(to.to_be_bytes());
            let ts = 1_635_000_000 + 12 * (to - HISTORY_START);
            let seg = Segment::unchecked((from, to), parent, (hash, ts), &eth::contracts::address_set(), logs).unwrap();
            s.commit(seg).unwrap();
            cutoffs.push(HeldCutoff { day: 20_700 + d as u32, number: to, hash, timestamp: ts });
            from = to + 1;
            parent = hash;
        }
        (s, cutoffs)
    }

    fn history_through(s: &Store, c: &HeldCutoff) -> History {
        let h = s.history_commitment(c.number).unwrap();
        History { root: h.root.0, count: h.count }
    }

    /// The pages put together as node-net's assembler does: whole leaves, the
    /// header first, the trailing hash added.
    pub(crate) fn assemble(h: &History, mut page: impl FnMut(u64) -> (Vec<u8>, bool)) -> (Vec<u8>, usize) {
        let mut bytes = Vec::new();
        let (mut leaf, mut pages) = (0u64, 0usize);
        loop {
            let (entries, more) = page(leaf);
            assert!(entries.len() <= PAGE_ENTRIES_MAX);
            let mut at = if leaf == 0 { BUNDLE_HEADER_LEN } else { 0 };
            while at < entries.len() {
                at += 4 + u32::from_be_bytes(entries[at..at + 4].try_into().unwrap()) as usize;
                leaf += 1;
            }
            assert_eq!(at, entries.len(), "whole leaves only");
            bytes.extend_from_slice(&entries);
            pages += 1;
            if !more {
                break;
            }
        }
        assert_eq!(leaf, h.count);
        let hash = keccak256(&bytes);
        bytes.extend_from_slice(hash.as_slice());
        (bytes, pages)
    }

    #[test]
    fn a_store_serves_each_cycles_history_and_nothing_else() {
        let dir = tmp("cycles");
        let (s, cutoffs) = store(&dir, 3, 50);
        let server = HistoryServer::new();
        for c in &cutoffs {
            let h = history_through(&s, c);
            let (bytes, pages) =
                assemble(&h, |leaf| server.page(&h, leaf, 7, |srv| srv.build_from_store(&s, &cutoffs, &h)).unwrap());
            assert!(pages > 1);
            let b = HistoryBundle::decode(&bytes).unwrap();
            assert_eq!((b.through, b.through_hash, b.through_timestamp), (c.number, c.hash, c.timestamp));
            assert_eq!((b.start, b.start_parent_hash), (HISTORY_START, eth::contracts::CHAIN_START.1));
            assert_eq!(b.logs, s.logs(0, c.number).unwrap());
            assert_eq!(server.held().map(|(x, d, _)| (x, d)), Some((h, c.day)));
        }
        // The last two histories asked for are kept; the first was dropped.
        assert_eq!(server.held_count(), BUILT_KEPT);
        assert!(server.cached(&history_through(&s, &cutoffs[0])).is_none());
        assert!(server.cached(&history_through(&s, &cutoffs[1])).is_some());
        let h = history_through(&s, &cutoffs[1]);
        let refused = |x: History| server.page(&x, 0, 10, |srv| srv.build_from_store(&s, &cutoffs, &x));
        // The count of no cycle, another root, a page past the end.
        assert!(matches!(refused(History { count: h.count + 1, ..h }), Err(PortError::Refused(_))));
        let Err(PortError::Refused(why)) = refused(History { root: [9; 32], ..h }) else { panic!() };
        assert!(why.contains("has root"), "{why}");
        assert!(matches!(refused(History { count: 0, ..h }), Err(PortError::Invalid(_))));
        assert!(matches!(server.page(&h, h.count, 1, |_| unreachable!()), Err(PortError::Invalid(_))));
        // A cutoff the store does not reach yet is not held (the first
        // cycle's history, no longer kept, is built again and refused).
        let ahead = HeldCutoff { day: 20_800, number: 1 << 40, hash: B256::ZERO, timestamp: 0 };
        let none = [ahead];
        let h0 = history_through(&s, &cutoffs[0]);
        let Err(PortError::Refused(why)) = server.page(&h0, 0, 1, |srv| srv.build_from_store(&s, &none, &h0)) else {
            panic!()
        };
        assert!(why.contains("no cycle's cutoff"), "{why}");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_refused_history_is_not_read_again_until_the_store_holds_another_cycle() {
        let dir = tmp("refused");
        let (s, cutoffs) = store(&dir, 2, 20);
        let server = HistoryServer::new();
        let other = History { root: [5; 32], count: 20 };
        let reads = std::cell::Cell::new(0);
        let ask = |c: &[HeldCutoff]| {
            server.page(&other, 0, 1, |srv| {
                reads.set(reads.get() + 1);
                srv.build_from_store(&s, c, &other)
            })
        };
        assert!(ask(&cutoffs[..1]).is_err());
        assert!(ask(&cutoffs[..1]).is_err());
        assert_eq!(reads.get(), 2, "the build is asked, and answers from memory");
        let first = server.refused.lock().unwrap().len();
        assert_eq!(first, 1);
        assert!(ask(&cutoffs).is_err(), "another cycle held: judged again");
        assert_eq!(server.refused.lock().unwrap().len(), 1, "one entry per history");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn idle_pages_are_dropped_and_one_build_runs_at_a_time() {
        let dir = tmp("idle");
        let (s, cutoffs) = store(&dir, 1, 10);
        let server = HistoryServer::new();
        let h = history_through(&s, &cutoffs[0]);
        server.page(&h, 0, 10, |srv| srv.build_from_store(&s, &cutoffs, &h)).unwrap();
        server.drop_idle(Duration::from_secs(60));
        assert!(server.held().is_some());
        server.drop_idle(Duration::ZERO);
        assert!(server.held().is_none());
        // While a build runs, another request is told to ask again.
        let turn = server.building.lock().unwrap();
        assert!(matches!(server.page(&h, 0, 10, |_| unreachable!()), Err(PortError::Unavailable(_))));
        drop(turn);
        // A store that does not start at A_N's first block holds no history.
        let late = tmp("late");
        let mut t = Store::open(&late).unwrap();
        let seg = Segment::unchecked(
            (HISTORY_START + 1, HISTORY_START + 5),
            B256::ZERO,
            (B256::repeat_byte(1), 1),
            &eth::contracts::address_set(),
            vec![],
        )
        .unwrap();
        t.commit(seg).unwrap();
        let c = [HeldCutoff { day: 1, number: HISTORY_START + 5, hash: B256::repeat_byte(1), timestamp: 1 }];
        let Err(PortError::Refused(why)) = bundle_from_store(&t, &c, &h) else { panic!() };
        assert!(why.contains("first block"), "{why}");
        drop((s, t));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&late);
    }

    #[test]
    fn a_page_is_whole_leaves_within_one_answer() {
        // Leaves of about 300 KB: thirteen fit one answer.
        let logs: Vec<IngestedLog> = (0..40).map(|i| log(HISTORY_START + i, 300_000)).collect();
        let last = logs.last().unwrap().clone();
        let bundle = HistoryBundle {
            start: HISTORY_START,
            start_parent_hash: B256::ZERO,
            through: last.block_number,
            through_hash: last.block_hash,
            through_timestamp: last.block_timestamp,
            logs,
        };
        let c = bundle.commitment().unwrap();
        let h = History { root: c.root.0, count: c.count };
        let p = Pages::of_bundle(&bundle, h, 1).unwrap();
        let (bytes, pages) = assemble(&h, |leaf| p.page(leaf, 8_192).unwrap());
        assert_eq!(HistoryBundle::decode(&bytes).unwrap(), bundle);
        assert!(pages >= 3, "{pages} pages");
        assert!(Pages::of_bundle(&bundle, History { count: 39, ..h }, 1).is_err());
        // No more than HISTORY_PAGE_LEAVES_MAX leaves, whatever is asked.
        let small: Vec<IngestedLog> = (0..9_000).map(|i| log(HISTORY_START + i, 0)).collect();
        let last = small.last().unwrap().clone();
        let b = HistoryBundle {
            logs: small,
            through: last.block_number,
            through_hash: last.block_hash,
            through_timestamp: last.block_timestamp,
            ..bundle
        };
        let c = b.commitment().unwrap();
        let h = History { root: c.root.0, count: c.count };
        let p = Pages::of_bundle(&b, h, 1).unwrap();
        let (entries, more) = p.page(0, u32::MAX).unwrap();
        assert!(more);
        assert_eq!(entries.len(), p.offsets[HISTORY_PAGE_LEAVES_MAX as usize]);
    }
}
