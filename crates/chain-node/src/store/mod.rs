//! The engine's store: what the block tree, import, finalization and
//! restart read and write, and the promise each call keeps across a crash.
//!
//! [`Store`] is the interface. [`mem::MemStore`] keeps everything in memory
//! for the engine's tests; the disk store keeps it under
//! `<data>/chain/<tag>/`, `<tag>` being the first 8 bytes of the anchor's
//! `chainActivationId` as hex, so another anchor never mixes with this one.
//!
//! **On disk** (PLAN.md 1.5, ENGINE.md 9):
//!
//! | Path | Holds | Calls |
//! | --- | --- | --- |
//! | `node.lock` | locked while the store is open | open, drop |
//! | `anchor.bin` | the anchor's record | [`Store::put_anchor`] |
//! | `state/` | chain-state's `FileStore`: the finalized state | [`Store::commit_finalized`] |
//! | `finalized.bin` | the finalized block's height, root and parent, and its Beside and its parent's, written before each commit of `state/`, which keeps heights but not roots | [`Store::commit_finalized`] |
//! | `blocks/<day>.seg`, `blocks/index.log` | each block's record and bytes, or invalid root's record, in its UTC day's segment, and the day's seal; the index, a cache of the segments' records less the bytes, rebuilt from them when lost or damaged | [`Store::put_block`], [`Store::put_invalid`], [`Store::seal`] |
//! | `lists/roster/<day>-<root>` | a roster list kept beside state | [`Store::put_roster`] |
//! | `lists/tdh/<day>-<root>.log`, `lists/tdh/<day>-<root>.retired` | a TDH day's four lists in chunks, and the marker of a day retired, read from disk by chunk | [`Store::put_tdh`], [`Store::retire_tdh`] |
//! | `certs/<epoch>.ce` | checkpoint certificates | [`Store::put_cert`] |
//! | `forkchoice/saved.bin`, `forkchoice/marks-<hash>.bin` | fork choice's last write, and its marks in the file `saved.bin` names by hash, written only when the marks change | [`Store::put_saved`] |
//! | `evidence/holding.bin`, `evidence/bundles/<chunkRoot>` | the bundles' holding, and each held bundle's bytes | [`Store::put_blob`] |
//! | `evidence/votes/<day>.log` | the vote store's day logs | [`Store::append`] |
//!
//! Roots, chunkRoots and hashes are 64 lowercase hex digits, days and
//! epochs decimal. A delete moves its file to a temporary name, makes the
//! move durable, then removes it, so a deleted file never comes back after
//! a power loss; open removes a temporary file a crash left. `index/` holds
//! the API's indexes ([`index`], their own type, written by the driver),
//! and `mempool/own.log` the holder's own transactions; neither holds
//! anything a restart of the chain needs.
//!
//! **The promise every write keeps.** A write that returns `Ok` is durable:
//! it survives a crash or a power loss from then on. A write is atomic:
//! after a crash during it, the store holds what it held before the call or
//! what it holds after, never part of it. Writes become durable in the
//! order the engine makes them, across files. The engine relies on that
//! order: fork choice's [`Saved`] is written no later than the block whose
//! event produced it (8.8), and a block's roster and TDH lists before the
//! block. A write that returns `Err` wrote nothing; one that leaves the
//! store unable to keep these promises poisons it, and every later write
//! returns [`StoreError::Poisoned`].
//!
//! **Open** takes `node.lock`, so a second engine on the folder gets
//! [`StoreError::Locked`]. It then repairs what a crash during a write can
//! leave: a torn tail of a segment, of the index, of the state log or of a
//! day log is cut back to the last whole record, and a temporary file of a
//! write that never finished is removed. A lost or damaged index is rebuilt
//! from the segments, which hold every block's record and verdict, invalid
//! ones included, so a rebuild loses nothing. [`Store::opened`] says what
//! open repaired. Dropping the store closes it and releases the lock; every
//! write that returned is already durable.
//!
//! **Damage.** Bodies stay on disk for good, so open checks in full only
//! what a restart replays: each segment of a day not yet sealed, which holds
//! every block above the finalized one ([`Store::seal`]), the state store,
//! the lists, the certificates and fork choice's file. Damage there, a bad
//! record with a good one after it, or a file that fails its checksum, fails
//! the open ([`StoreError::Damaged`]). A sealed day carries its seal, its
//! length and hash, and doesn't fail the open: each of its records is
//! checked against its checksum on every read, and a damaged one is refused
//! ([`StoreError::Damaged`] from [`Store::block_bytes`]), a store fault, and
//! never served. A sealed day whose seal itself fails at open is listed in
//! [`OpenReport::damaged_days`], and its reads and scrub return
//! [`StoreError::Damaged`]. [`Store::scrub`] checks a sealed day in full,
//! in the background. A damaged day log is refused alone
//! ([`Store::read_log`]), so one bad log doesn't stop the chain.
//!
//! **Retired TDH lists.** A full node keeps each applied day's TDH lists
//! as long as the body of the block that applies the day, and serves them
//! on `chain-tdh-lists` (P61 3.5, 5.2): about 21.6 MB a day at 100,000
//! wallets. Once no held state reads a day, the engine retires its lists
//! ([`Store::retire_tdh`]): out of memory, read from disk by chunk
//! ([`Store::tdh_chunk`]) or whole ([`Store::tdh_read`]), never loaded at
//! open.
//!
//! **What open doesn't prove.** The lists the store returns were proved
//! when they first came in, but a file can be replaced while the node is
//! down. A restart proves each roster list it loads against its day's
//! Roster record (`roster::verify_list`) before execution reads it, and
//! each TDH day's lists against that day's roots.

#[cfg(test)]
pub(crate) mod contract;
pub mod disk;
pub(crate) mod file;
pub mod index;
pub mod mem;

use chain_block::frame::Beside;
use chain_block::tdh_chunks;
use chain_exec::consensus::RosterEntry;
use chain_exec::tdh::{Actor, Lists, TdhLeaf};
use chain_state::state::Diff;
use chain_state::State;
use chain_tx::codes::Reject;
use chain_tx::hash::B32;

use crate::sm::forkchoice::Saved;

/// The roster lists a store holds by their tops (rule version 19): `(day,
/// top)` to the root a list is kept under, so a NETWORK proposal's
/// snapshot list is found by the top it keeps and a read hashes nothing.
/// Each list's top is hashed once, as it comes in. The top binds every
/// entry, and with them X and F, so a day's lists of one top are one list.
#[derive(Clone, Debug, Default)]
pub struct Tops(std::collections::BTreeMap<(u32, B32), B32>, std::collections::BTreeMap<(u32, B32), ActiveWeights>);

/// Cumulative X in the committed key order. Inactive and first-day
/// entries repeat the previous end and own no points. Build once on
/// installation or restore. An unavailable index cannot authorize a draw.
#[derive(Clone, Debug)]
pub(crate) struct ActiveWeights(Box<[u64]>);

impl ActiveWeights {
    pub(crate) fn verified(day: u32, root: &B32, top: &B32, entries: &[RosterEntry]) -> Option<Self> {
        let (mut w, mut x, mut f) = (0u64, 0u64, 0u64);
        let mut ends = Vec::with_capacity(entries.len());
        let mut previous = None;
        for e in entries {
            if previous.is_some_and(|p| p >= e.key_id) || chain_tx::consensus::validator_key_id(&e.pubkey) != e.key_id {
                return None;
            }
            previous = Some(e.key_id);
            w = w.checked_add(e.weight)?;
            if e.active {
                if e.first || e.weight == 0 || e.key_id == [0; 32] {
                    return None;
                }
                x = x.checked_add(e.weight)?;
            } else if e.first {
                f = f.checked_add(e.weight)?;
            }
            ends.push(x);
        }
        let n = u32::try_from(entries.len()).ok()?;
        (chain_exec::consensus::roster::root(day, n, top, w, x, f) == *root).then(|| Self(ends.into_boxed_slice()))
    }

    pub(crate) fn index(&self, point: u64) -> Option<usize> {
        let i = self.0.partition_point(|&end| end <= point);
        (i < self.0.len()).then_some(i)
    }
}

impl Tops {
    /// Notes day `day`'s list `entries`, kept under `root`.
    pub fn note(&mut self, day: u32, root: &B32, entries: &[RosterEntry]) {
        if let Ok(top) = chain_exec::consensus::roster::top_of(entries) {
            self.0.insert((day, top), *root);
            if let Some(index) = ActiveWeights::verified(day, root, &top, entries) {
                self.1.insert((day, *root), index);
            }
        }
    }

    /// Forgets day `day`'s list kept under `root`.
    pub fn forget(&mut self, day: u32, root: &B32) {
        self.0.retain(|(d, _), r| !(*d == day && r == root));
        self.1.remove(&(day, *root));
    }

    fn weighted(&self, day: u32, root: &B32, point: u64) -> Option<usize> {
        self.1.get(&(day, *root))?.index(point)
    }

    /// The root of day `day`'s list whose top is `top`.
    pub fn root(&self, day: u32, top: &B32) -> Option<B32> {
        self.0.get(&(day, *top)).copied()
    }
}

/// The anchor a store holds (2.7): written once, when the store is made,
/// and checked against the release's genesis files at each start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorRecord {
    pub chain_activation_id: B32,
    /// The anchor block's root.
    pub root: B32,
    /// The root over the genesis files it was built from.
    pub genesis_files_root: B32,
}

/// A valid block as the store keeps it beside its bytes: what the tree, a
/// restart's replay and the next block's `Parent` read without decoding it.
/// The store holds its [`BlockInfo`] in memory for the chain's life; its
/// Beside is the store's to keep in memory or read from disk
/// ([`Store::beside`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRecord {
    pub root: B32,
    pub parent: B32,
    pub slot: u64,
    pub height: u64,
    /// The UTC day of its slot: its segment.
    pub day: u32,
    /// The lists kept beside its post-state (`Applied::beside`).
    pub beside: Beside,
}

impl BlockRecord {
    /// What the store keeps of the block in memory for the chain's life.
    pub fn info(&self) -> BlockInfo {
        BlockInfo { root: self.root, parent: self.parent, slot: self.slot, height: self.height, day: self.day }
    }
}

/// A valid block as the store keeps it in memory for the chain's life:
/// [`BlockRecord`] less its Beside.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockInfo {
    pub root: B32,
    pub parent: B32,
    pub slot: u64,
    pub height: u64,
    /// The UTC day of its slot: its segment.
    pub day: u32,
}

/// A block 2.8 made invalid, kept by root without its bytes: by copy step
/// 4's slot rule (0x0415), which comes before the signature, or by
/// validity after the copy check passed. A bad copy is never recorded: it
/// never marks its root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidRecord {
    pub root: B32,
    pub parent: B32,
    pub slot: u64,
    pub day: u32,
    /// P61's code, where it gives one (`Invalid::reject`).
    pub reject: Option<Reject>,
}

impl InvalidRecord {
    /// Whether the verdict is header field 2's, a rule version not the one
    /// in force at the block's slot (0x0416 field 2): a verdict of the
    /// schedule of the release that judged it, not of the chain. A later
    /// release whose schedule holds the entry may store the block as valid
    /// over it ([`Store::put_block`]). This release never writes one
    /// (`engine::import`); a store an older release kept past an entry it
    /// lacked can hold one.
    pub fn is_rule_version(&self) -> bool {
        self.reject == chain_block::validity::Invalid::RuleVersion.reject()
    }

    /// Whether this release judges the block again over the verdict: the
    /// rule version's ([`Self::is_rule_version`]), and one with no P61
    /// code, which 2.8 step 7's is (a TDH item unlike the node's own day).
    /// An older release's own day may have been wrong: one computed with
    /// no B_(N-1) gave an actor list from block 0, and its verdict shut the
    /// node out of the chain for good. Judged again, a block such a verdict
    /// marked goes in if it is valid now; one that is still invalid is
    /// marked again. A later valid record takes the verdict's place
    /// ([`Store::put_block`]).
    pub fn judged_again(&self) -> bool {
        self.is_rule_version() || self.reject.is_none()
    }
}

/// What the store knows of a root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Known {
    Valid(BlockInfo),
    Invalid(InvalidRecord),
}

/// The finalized block whose post-state the state store holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finalized {
    pub height: u64,
    pub root: B32,
}

/// An opaque file of the bundles' holding (`sm::bundles::store`), or of
/// the release fork choice took, written whole each time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Blob {
    /// `evidence/holding.bin`: the day unions, records and held roots.
    Holding,
    /// `evidence/bundles/<chunkRoot>`: a held bundle's bytes.
    Bundle(B32),
    /// `forkchoice/release.bin`: the release checkpoint and its chain that
    /// fork choice took from sync's walk (2.7, hook 9;
    /// `driver::choice::stored_release`), so a restart before the store
    /// holds the checkpoint's block takes it again.
    Release,
}

/// An append-only log of opaque records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Log {
    /// `evidence/votes/<day>.log`: the vote store's records of one day.
    Votes(u32),
}

/// A log as open left it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogRead {
    /// Each whole record, in the order appended.
    pub records: Vec<Vec<u8>>,
    /// Bytes of a torn last record that open cut away.
    pub cut_bytes: u64,
}

/// One of a TDH day's four lists, numbered as `chain-tdh-lists` numbers
/// them (P61 3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TdhList {
    Wallets = 1,
    Changes = 2,
    Pairs = 3,
    Actors = 4,
}

impl TdhList {
    /// The four, in their order on the wire and on disk.
    pub const ALL: [TdhList; 4] = [TdhList::Wallets, TdhList::Changes, TdhList::Pairs, TdhList::Actors];

    /// The list a request's `list` byte names.
    pub fn of(byte: u8) -> Option<TdhList> {
        TdhList::ALL.into_iter().find(|l| *l as u8 == byte)
    }

    /// Entries a chunk ([`tdh_chunks`]).
    pub fn chunk(self) -> u32 {
        match self {
            TdhList::Wallets => tdh_chunks::WALLETS,
            TdhList::Changes => tdh_chunks::CHANGES,
            TdhList::Pairs => tdh_chunks::PAIRS,
            TdhList::Actors => tdh_chunks::ACTORS,
        }
    }

    /// The list's length in `lists`.
    pub fn len_in(self, lists: &Lists) -> usize {
        match self {
            TdhList::Wallets => lists.leaves.len(),
            TdhList::Changes => lists.changes.len(),
            TdhList::Pairs => lists.pairs.len(),
            TdhList::Actors => lists.actors.len(),
        }
    }

    /// The four lengths of `lists`, in [`TdhList::ALL`]'s order; `None`
    /// when one passes a day's uint32 counts (5.3), which the store refuses.
    pub fn lens(lists: &Lists) -> Option<[u32; 4]> {
        let mut lens = [0; 4];
        for (n, l) in lens.iter_mut().zip(TdhList::ALL) {
            *n = u32::try_from(l.len_in(lists)).ok()?;
        }
        Some(lens)
    }
}

/// A chunk of one TDH list: chunk `i` holds the list's entries from `i`
/// times its size, the size of them or what is left of the list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TdhChunk {
    Wallets(Vec<TdhLeaf>),
    Changes(Vec<[u8; 20]>),
    Pairs(Vec<([u8; 20], [u8; 20])>),
    Actors(Vec<Actor>),
}

impl TdhChunk {
    /// Chunk `i` of `list` in `lists`: `None` past the list's end, so for
    /// every chunk of an empty list.
    pub fn of(lists: &Lists, list: TdhList, i: u32) -> Option<TdhChunk> {
        fn part<T: Clone>(v: &[T], from: usize, size: usize) -> Option<Vec<T>> {
            (from < v.len()).then(|| v[from..v.len().min(from + size)].to_vec())
        }
        let size = list.chunk() as usize;
        let from = (i as usize).checked_mul(size)?;
        Some(match list {
            TdhList::Wallets => TdhChunk::Wallets(part(&lists.leaves, from, size)?),
            TdhList::Changes => TdhChunk::Changes(part(&lists.changes, from, size)?),
            TdhList::Pairs => TdhChunk::Pairs(part(&lists.pairs, from, size)?),
            TdhList::Actors => TdhChunk::Actors(part(&lists.actors, from, size)?),
        })
    }

    /// Its entries.
    pub fn len(&self) -> usize {
        match self {
            TdhChunk::Wallets(v) => v.len(),
            TdhChunk::Changes(v) => v.len(),
            TdhChunk::Pairs(v) => v.len(),
            TdhChunk::Actors(v) => v.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What open found and repaired.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenReport {
    /// Each file whose torn tail open cut, with the bytes cut.
    pub cut: Vec<(String, u64)>,
    /// Temporary files of unfinished writes that open removed.
    pub removed: Vec<String>,
    /// The index was lost or damaged and was rebuilt from the segments.
    pub index_rebuilt: bool,
    /// Day logs refused for damage before their end.
    pub damaged_logs: Vec<Log>,
    /// Sealed days whose seal failed at open: a segment that doesn't end in
    /// a good seal, or whose length isn't the seal's. Their blocks are
    /// never served ([`Store::block_bytes`]).
    pub damaged_days: Vec<u32>,
    /// Files in a list folder whose names the store doesn't read, such as
    /// an older layout's: left as they are, their lists not loaded.
    pub ignored: Vec<String>,
}

/// Why the store can't open or write.
#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    /// Another engine holds the folder (`node.lock`).
    Locked,
    /// Damage a crash can't explain, which open doesn't cut: the file and
    /// the offset of the first bad byte.
    Damaged {
        file: String,
        offset: u64,
    },
    /// chain-state's state store refused or failed.
    State(chain_state::store::StoreError),
    /// A block or an invalid record for a sealed day ([`Store::seal`]).
    Sealed(u32),
    /// A write the store refuses before writing anything, and why.
    Refused(&'static str),
    /// An earlier write failed and could not be undone: the store takes no
    /// more writes until it is opened again.
    Poisoned,
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> StoreError {
        StoreError::Io(e)
    }
}

impl From<chain_state::store::StoreError> for StoreError {
    fn from(e: chain_state::store::StoreError) -> StoreError {
        StoreError::State(e)
    }
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "the chain store's files: {e}"),
            StoreError::Locked => f.write_str("another engine has the chain store open"),
            StoreError::Damaged { file, offset } => write!(f, "the chain store's {file} is damaged at byte {offset}"),
            StoreError::State(e) => write!(f, "the chain's state store: {e:?}"),
            StoreError::Sealed(day) => write!(f, "the chain store has sealed day {day}"),
            StoreError::Refused(why) => write!(f, "the chain store refused a write: {why}"),
            StoreError::Poisoned => f.write_str("the chain store failed a write it could not undo"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Read-only handles for one selected path. A local reader uses these
/// off the driver thread, with its own deadline and a total byte budget.
pub trait Retained: Send {
    fn block(&self, info: &BlockInfo, budget: usize) -> Result<Option<(BlockRecord, Vec<u8>)>, StoreError>;
    fn journal(&self, root: &B32, budget: usize) -> Result<Option<Vec<u8>>, StoreError>;
    fn list(&self, day: u32, root: &B32) -> Result<Option<Vec<RosterEntry>>, StoreError>;
}

/// The chain's store, as the engine uses it. Every write keeps the promise
/// in the module doc: durable on return, atomic, and durable in call order.
/// The reads answer from what the store holds now, which after an open is
/// what every write that returned left, less what open cut.
pub trait Store {
    /// Capture the locations of an accepted branch without reading its
    /// files. Stores with no separate reader decline historical exports.
    fn retained(
        &self,
        _path: &[BlockInfo],
        _day: Option<u32>,
        _until: std::time::Instant,
    ) -> Option<Box<dyn Retained>> {
        None
    }

    /// A roster retired from the live set, for proof against the accepted
    /// historical record at this exact day and root.
    fn put_history_roster(&mut self, _day: u32, _root: &B32, _entries: &[RosterEntry]) -> Result<(), StoreError> {
        Err(StoreError::Refused("this store cannot retain an old roster"))
    }

    fn history_roster(&self, _day: u32, _root: &B32) -> Result<Option<Vec<RosterEntry>>, StoreError> {
        Ok(None)
    }

    /// History needed by Rule 19. A finalized record may be written before
    /// the matching state commit, so a reader must start at the actual
    /// finalized root and follow the authenticated ancestry from there.
    fn put_history(&mut self, _root: &B32, _bytes: &[u8]) -> Result<(), StoreError> {
        Err(StoreError::Refused("this store cannot retain history"))
    }

    fn history(&self, _root: &B32) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(None)
    }

    /// What open repaired.
    fn opened(&self) -> &OpenReport;

    /// The anchor, once written.
    fn anchor(&self) -> Option<AnchorRecord>;

    /// Writes the anchor's record, once. The same record again returns
    /// `Ok`; another is [`StoreError::Refused`].
    fn put_anchor(&mut self, anchor: AnchorRecord) -> Result<(), StoreError>;

    // ------------------------------------------------------------ blocks

    /// Keeps a valid block: its record and its bytes, appended to its
    /// day's segment and indexed. The same root again with the same bytes
    /// returns `Ok`, writing nothing; other bytes, or a root the store holds
    /// as invalid, are refused, and a sealed day is [`StoreError::Sealed`].
    /// The one exception: a verdict this release judges again
    /// ([`InvalidRecord::judged_again`]: header field 2's alone, an older
    /// release's under a schedule that lacked an entry, or 2.8 step 7's
    /// against an older release's own TDH day) takes the valid record in
    /// its place, now and at every open after.
    /// Atomic: after a crash during it the store holds the block whole or
    /// not at all, and an index rebuilt from the segments holds it too.
    fn put_block(&mut self, record: &BlockRecord, bytes: &[u8]) -> Result<(), StoreError>;

    /// Marks a root invalid, a record in its day's segment without the
    /// block's bytes. The same record again returns `Ok`; a root held as
    /// valid is refused, and a sealed day is [`StoreError::Sealed`]. Durable
    /// like [`Store::put_block`], and an index rebuilt from the segments
    /// holds it too.
    fn put_invalid(&mut self, record: &InvalidRecord) -> Result<(), StoreError>;

    /// What the store knows of `root`.
    fn known(&self, root: &B32) -> Option<Known>;

    /// A valid block's bytes, checked against their checksum on every read.
    /// `Err` is a read that failed, or [`StoreError::Damaged`]: bytes that
    /// no longer match, a store fault the caller reports and never serves
    /// (sync's serving path refuses that block). A block of a sealed day,
    /// at or below finality, can be damaged after the open checked
    /// everything above it, so every caller handles it.
    fn block_bytes(&self, root: &B32) -> Result<Option<Vec<u8>>, StoreError>;

    /// Like `block_bytes` but with a budget checked before reading the
    /// payload. Stores without bounded reads decline the request.
    fn bounded_block(&self, _root: &B32, _budget: usize) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(None)
    }

    /// The Beside kept beside a valid block's post-state. The finalized
    /// block's is always answered, from a copy the store keeps apart from
    /// its record. Another block's may be read from its record and checked
    /// against its checksum, a fallible read like [`Store::block_bytes`]:
    /// [`StoreError::Damaged`] for a record that no longer matches. The disk
    /// store keeps in memory the Beside of each block at or above the
    /// finalized height in a day not sealed, and reads any other's. A
    /// restart's replay reads the finalized block's here, and each replayed
    /// block's comes from its execution.
    fn beside(&self, root: &B32) -> Result<Option<Beside>, StoreError>;

    /// The valid blocks at `slot`, by root.
    fn roots_at(&self, slot: u64) -> Vec<B32>;

    /// The valid blocks of UTC day `day`, by (slot, root).
    fn roots_of_day(&self, day: u32) -> Vec<B32>;

    /// Every valid block above `slot`, in (slot, root) order: a restart's
    /// replay above the finalized block.
    fn valid_above(&self, slot: u64) -> Vec<BlockInfo>;

    // ----------------------------------------------------------- state

    /// The block whose post-state [`Store::finalized_state`] is; `None`
    /// before the anchor's commit.
    fn finalized(&self) -> Option<Finalized>;

    /// The finalized block's post-state.
    fn finalized_state(&self) -> &State;

    /// Commits a newly finalized block's diff over the finalized state: the
    /// anchor's whole state at height 0 first, then each finalized block in
    /// order. `root` must be a valid block the store holds at `height`, and
    /// the child of [`Store::finalized`] (any root at height 0 for the
    /// anchor's commit); anything else is refused before a write. Atomic:
    /// after a crash, the state and [`Store::finalized`] are both the
    /// block's or both its parent's.
    fn commit_finalized(&mut self, root: &B32, height: u64, diff: &Diff) -> Result<(), StoreError>;

    /// Seals UTC day `day`: no block can come for a day whose last slot is
    /// at or below the finalized block's slot, so the engine seals each such
    /// day at each finalization. The seal records the day's segment length
    /// and hash; nothing is appended to a sealed day, and a block or an
    /// invalid record for one is refused ([`StoreError::Sealed`]). Sealing a
    /// sealed day is `Ok`. A crash during it leaves the day unsealed: the
    /// next open checks the day in full and the engine seals it again later.
    fn seal(&mut self, day: u32) -> Result<(), StoreError>;

    /// Whether `day` is sealed.
    fn is_sealed(&self, day: u32) -> bool;

    /// Checks sealed day `day` in full against its seal and each record's
    /// checksum, as a background scrub: `Ok`, or [`StoreError::Damaged`]
    /// for a store fault the engine reports. A day not sealed is
    /// [`StoreError::Refused`]: open checks it whole.
    fn scrub(&self, day: u32) -> Result<(), StoreError>;

    // ------------------------------------------------------------ lists

    /// Keeps day `day`'s roster list under its Roster record's `root`
    /// (8.1), entries ascending by keyId. The same list again returns `Ok`;
    /// another under the same key is refused. Atomic.
    fn put_roster(&mut self, day: u32, root: &B32, entries: &[RosterEntry]) -> Result<(), StoreError>;

    /// The roster list under `(day, root)`.
    fn roster(&self, day: u32, root: &B32) -> Option<&[RosterEntry]>;

    /// Drops the list under `(day, root)`; one the store doesn't hold is
    /// `Ok`. Atomic: after a crash the list is whole or gone.
    fn drop_roster(&mut self, day: u32, root: &B32) -> Result<(), StoreError>;

    /// Every `(day, root)` the store holds a roster list under, ascending.
    fn rosters(&self) -> Vec<(u32, B32)>;

    /// The root of day `day`'s roster list whose LT-sum top is `top`, if
    /// the store holds one: a NETWORK proposal names its snapshot's list by
    /// day and top (rule version 19), and reads it after 8.1's retention
    /// deletes the Roster record that named its root. A list's top is taken
    /// once, as the list comes in ([`Tops`]).
    fn roster_at(&self, day: u32, top: &B32) -> Option<B32>;

    /// Select the entry whose active-weight interval contains point.
    fn roster_weighted(&self, day: u32, root: &B32, point: u64) -> Option<RosterEntry> {
        let _ = (day, root, point);
        None
    }

    /// Keeps TDH day `day`'s four lists under `root`, the keccak256 of the
    /// day's TDH_DAILY_APPLY body, which binds all four lists' roots and
    /// counts (the cycle root leaves three of them out), held in memory.
    /// The same lists again return `Ok`, and lists already retired stay
    /// retired; others under the same key are refused, as is a list longer
    /// than a day's uint32 count. Atomic.
    fn put_tdh(&mut self, day: u32, root: &B32, lists: &Lists) -> Result<(), StoreError>;

    /// The TDH lists held in memory under `(day, root)`: not retired ones.
    fn tdh(&self, day: u32, root: &B32) -> Option<&Lists>;

    /// Drops the TDH lists under `(day, root)`, held or retired; ones the
    /// store doesn't keep are `Ok`. Atomic.
    fn drop_tdh(&mut self, day: u32, root: &B32) -> Result<(), StoreError>;

    /// Every `(day, root)` the store holds TDH lists under in memory,
    /// ascending.
    fn tdh_days(&self) -> Vec<(u32, B32)>;

    /// Retires the TDH lists under `(day, root)`: out of memory, kept on
    /// disk until [`Store::drop_tdh`], read by chunk or whole. They stay
    /// retired after a restart, and open never loads them. `true` when the
    /// store keeps lists under the key, now retired, those already retired
    /// included; `false` when it keeps none, which the engine never asks
    /// for, so it can tell a slip of its own. Atomic.
    fn retire_tdh(&mut self, day: u32, root: &B32) -> Result<bool, StoreError>;

    /// The four lengths of the TDH lists under `(day, root)`, held or
    /// retired, in [`TdhList::ALL`]'s order; `None` for lists the store
    /// doesn't keep.
    fn tdh_lens(&self, day: u32, root: &B32) -> Result<Option<[u32; 4]>, StoreError>;

    /// Chunk `i` of `list` under `(day, root)`, held or retired
    /// ([`TdhChunk::of`]); of a retired day, one checked read. `None` past
    /// the list's end and for lists the store doesn't keep. A damaged chunk
    /// is refused ([`StoreError::Damaged`]), never served.
    fn tdh_chunk(&self, day: u32, root: &B32, list: TdhList, i: u32) -> Result<Option<TdhChunk>, StoreError>;

    /// The whole TDH lists under `(day, root)`, held or retired: of a
    /// retired day, read from disk with every chunk checked, for a replay
    /// that reads the day. `None` for lists the store doesn't keep.
    fn tdh_read(&self, day: u32, root: &B32) -> Result<Option<Lists>, StoreError>;

    /// Every `(day, root)` the store keeps TDH lists under, held or
    /// retired, ascending.
    fn tdh_kept(&self) -> Vec<(u32, B32)>;

    // ------------------------------------------------------------ certs

    /// Keeps the checkpoint certificate of a finalized epoch (8.4), its
    /// encoding opaque here. The same bytes again return `Ok`; other bytes
    /// for the epoch are refused. Atomic.
    fn put_cert(&mut self, epoch: u64, bytes: &[u8]) -> Result<(), StoreError>;

    /// The certificate of `epoch`.
    fn cert(&self, epoch: u64) -> Option<Vec<u8>>;

    /// Every epoch with a certificate, ascending.
    fn certs(&self) -> Vec<u64>;

    // ------------------------------------------------------ fork choice

    /// Writes fork choice's [`Saved`], merged as it says: a write with
    /// `marks: None` keeps the marks of the last write that carried them.
    /// Atomic and durable on return, so a block written after it is never
    /// durable without it.
    fn put_saved(&mut self, saved: &Saved) -> Result<(), StoreError>;

    /// The merged last write; `None` before the first.
    fn saved(&self) -> Option<Saved>;

    // ---------------------------------------------- the bundles' files

    /// Replaces `blob` with `bytes`. Atomic: after a crash it holds the old
    /// bytes whole or the new.
    fn put_blob(&mut self, blob: Blob, bytes: &[u8]) -> Result<(), StoreError>;

    /// `blob`'s bytes.
    fn blob(&self, blob: Blob) -> Result<Option<Vec<u8>>, StoreError>;

    /// Removes `blob`; one the store doesn't hold is `Ok`. Atomic.
    fn delete_blob(&mut self, blob: Blob) -> Result<(), StoreError>;

    /// Every blob the store holds, ascending.
    fn blobs(&self) -> Vec<Blob>;

    /// Appends one record to `log`, made if absent. Durable on return;
    /// after a crash during it the log ends at the record before or at
    /// this one, whole.
    fn append(&mut self, log: Log, record: &[u8]) -> Result<(), StoreError>;

    /// `log`'s records. A log damaged before its end is refused whole
    /// ([`StoreError::Damaged`]); other logs read on. A log the store
    /// doesn't hold reads as empty.
    fn read_log(&self, log: Log) -> Result<LogRead, StoreError>;

    /// Deletes `log`; one the store doesn't hold is `Ok`. Atomic.
    fn delete_log(&mut self, log: Log) -> Result<(), StoreError>;

    /// Every log the store holds, ascending.
    fn logs(&self) -> Vec<Log>;
}
