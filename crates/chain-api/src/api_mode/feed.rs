//! The change feed by finalized height, and the membership at each day's
//! cutoff height (INTERFACES 9.3).
//!
//! **What it holds.** For each finalized block, every state record the
//! block wrote or deleted in the feed's families ([`in_feed`]): the
//! identity group 0x01 (principals, bindings, profiles, handles, legacy
//! IDs, the membership log and days, the import's cursor, and the three
//! delegation families), session keys (0x0201), grants (0x0301) and
//! the rating group 0x07. A reader decodes each record through the
//! family table (`/v1/feed/families`), so a later rule version's families
//! (waves and decisions) join by one line in [`in_feed`], with no new
//! route.
//!
//! **Families added later** ([`LATER_FAMILIES`]): the registration tree's
//! ValidatorAuth (0x0C12), each account's authorization, and KeyAuthAt
//! (0x0C14), the keys it names. A log an older release wrote holds none of
//! their records, so the feed says from which height it carries each
//! ([`Feed::families_from`], `familiesFrom` in `/v1/status` and in every
//! `/v1/feed` answer), and a read filtered to one from below it is 410:
//! read the records whole, then follow from there. No route lists either
//! family whole; through `/v1/state/{key}`, RosterScan's `candidates`
//! counts the CandidateAt records from index 0, each naming an account,
//! and each account's ValidatorAuth and KeyAuthAt records follow by key.
//! An account off the candidate list is reached by its wallet
//! (`/v1/wallets/{a}/validators`).
//!
//! **ValidatorAuth only when it changes**: a counted vote rewrites its
//! account's ValidatorAuth with a new lastVoteMs, about once an epoch per
//! account, and the feed leaves out a write whose only change is that
//! ([`only_vote_time`]). A registration that appears, goes or changes in
//! any other field is carried, its value whole. So a ValidatorAuth value
//! in the feed has the lastVoteMs of its last carried write, which is not
//! the current one; `/v1/state` and the validator routes give that.
//!
//! **On disk**, `<dir>/feed.log`, append only:
//!
//! ```text
//! record = uint8 kind || uint64 height || uint32 len || payload[len]
//! kind 1 BLOCK   payload = uint64 slot, bytes32 root, uint64 timeMs, uint32 n,
//!                          n x (uint16 keyLen, key, uint8 present, uint32 valueLen, value)
//! kind 2 COVERED payload = uint64 from, uint64 to   (every finalized height from..to is in the log,
//!                                                    as a BLOCK when it wrote a record in the families)
//! ```
//!
//! A torn last record (a crash in an append) is cut away at open. The
//! writer writes the open range as a COVERED record each time its queue
//! is empty, and a drop waits for it to write every message sent. A
//! finalized block the node didn't hold above the finalized one (a start
//! from a checkpoint, a crash between the store's finalization and the
//! feed's write) is a gap: the feed says which heights it holds, and a
//! reader that asks inside a gap gets 410 and reads the lists whole.
//!
//! **Membership by day.** The writer keeps the finalized membership (each
//! bound wallet's principal) from a scan at start, then from each
//! finalized block's AddressBinding writes. When a block writes
//! `MembershipDay[N]`, whose `height` is the block's parent's, it saves the
//! membership as it stood after that parent, before the block's own
//! changes, to `<dir>/membership/<N>.bin`, with the record's head, change
//! count and wallet count to check against. The newest
//! [`MEMBERSHIP_DAYS_KEPT`] days are kept.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};

use chain_exec::typed::{self, AddressBinding, IdentityImport, MembershipDay, Record, ValidatorAuth};
use chain_state::keys::{family, family_of};
use chain_state::records;
use chain_state::state::StateScan;
use chain_state::State;
use chain_tx::hash::B32;

/// Whether family `f`'s records go in the feed.
pub fn in_feed(f: u16) -> bool {
    match f >> 8 {
        // Identities, bindings, profiles, handles, legacy IDs, membership,
        // the import, delegations; not the number counters (0x00).
        0x01 => true,
        // Ratings, their totals, budgets, categories and the reduction's
        // lists and cursors (wave REP's RaterCount 0x070A among them).
        0x07 => true,
        // Rule version 7: groups, their definitions, roles and stored
        // members (0x04); waves, their policies, moderation and the waves
        // import's cursor, and curations and their entries (P61
        // "Curation") (0x05); decisions, pauses, entries and their
        // history, votes, budgets, results, polls, ballots, the index
        // lists and the vote scan (0x06).
        0x04..=0x06 => true,
        // The AI row (P61 1.17): 6529 AI's providers, their
        // serving keys and the keys' owners.
        0x12 => true,
        // The registration tree: each account's authorization
        // (ValidatorAuth, less its vote-time rewrites: [`only_vote_time`])
        // and the keys it names (KeyAuthAt), both [`LATER_FAMILIES`].
        0x0C => f == family::VALIDATOR_AUTH || f == family::KEY_AUTH_AT,
        _ => f == family::SESSION_KEY || f == family::CAPABILITY,
    }
}

/// The families [`in_feed`] took on after the feed began. A log written by
/// an older release holds none of their records, so the feed keeps, beside
/// its log, the first height it carries each from
/// ([`Feed::families_from`]).
pub const LATER_FAMILIES: &[u16] = &[family::VALIDATOR_AUTH, family::KEY_AUTH_AT];

/// Whether a write of a ValidatorAuth record, `was` before it and `now`
/// after (`None` absent), changes nothing but lastVoteMs: a counted vote's
/// rewrite, which the feed leaves out. A record that appears or goes, or a
/// value that doesn't decode, is a change.
pub fn only_vote_time(was: Option<&[u8]>, now: Option<&[u8]>) -> bool {
    let aside = |v: Option<&[u8]>| {
        let a = typed::from_value::<ValidatorAuth>(v?).ok()?;
        Some(ValidatorAuth { last_vote_ms: 0, ..a })
    };
    matches!((aside(was), aside(now)), (Some(a), Some(b)) if a == b)
}

/// The file beside the log that says from which height the log carries
/// each of [`LATER_FAMILIES`], and the log's end when this release last
/// wrote it: a line `end 76262`, then a line such as `0x0c14 76263` each.
const FAMILIES_FROM: &str = "families-from";

/// Whether state key `k`'s family goes in the feed: what API mode keeps
/// of each transaction's writes (`chain_block::frame::keep_tx_writes`).
pub fn in_feed_key(k: &[u8]) -> bool {
    family_of(k).is_some_and(in_feed)
}

/// Membership days kept on disk.
pub const MEMBERSHIP_DAYS_KEPT: usize = 14;
/// A COVERED record is written at least every this many empty blocks,
/// also while the writer's queue never empties (a catch-up).
const COVERED_EVERY: u64 = 64;

const KIND_BLOCK: u8 = 1;
const KIND_COVERED: u8 = 2;

/// One finalized block's records in the feed's families, in key order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FeedBlock {
    pub height: u64,
    pub slot: u64,
    pub root: B32,
    pub time_ms: u64,
    pub entries: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    /// A transaction of the block succeeded: its records may mix the
    /// import's writes with a transaction's ([`import_writes`]).
    pub mixed: bool,
    /// Each entry's last writer when a transaction: (txId, opType), in
    /// `entries`' order; `None` for a record system work wrote last. Empty
    /// for a block recorded before writers were kept.
    pub writers: Vec<Option<(B32, u16)>>,
}

/// A block above the finalized one on the head's branch, as the head feed
/// (`/v1/feed?at=head`) serves it: its records as a finalized block's, and
/// its parent's root. Held in memory only, never in `feed.log`; a later
/// head can drop it for another block at its height.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeadBlock {
    pub block: FeedBlock,
    pub parent: B32,
}

/// The families the identity import writes (INTERFACES 7.3): principals,
/// bindings, profiles, handles, legacy ids, the membership log, its own
/// cursor, the delegations and the ratings. A record of another family
/// in an import block is system work's, never the import's.
pub fn import_family(f: u16) -> bool {
    matches!(
        f,
        family::PRINCIPAL
            | family::ADDRESS_BINDING
            | family::PRINCIPAL_ADDRESS
            | family::PROFILE
            | family::HANDLE
            | family::LEGACY_ID
            | family::BOUND_AT
            | family::IDENTITY_IMPORT
            | family::MEMBERSHIP_LOG
            | family::DELEGATION
            | family::DELEGATION_BY_DELEGATE
            | family::DELEGATION_BY_COLLECTION
            | family::RATING
            | family::RATING_BY_TARGET
            | family::RATER_BUDGET
            | family::RATING_TOTAL
            | family::CATEGORY
            | family::RATING_AT
            | family::RATER_AT
    )
}

/// What a block says of the identity import: its IdentityImport record as
/// the block left it, when the block wrote it.
pub fn import_of(b: &FeedBlock) -> Option<IdentityImport> {
    let (_, v) = b.entries.iter().find(|(k, _)| family_of(k) == Some(family::IDENTITY_IMPORT))?;
    let f = records::decode_value(family::IDENTITY_IMPORT, v.as_ref()?).ok()?;
    IdentityImport::from_fields(&f)
}

/// Whether each of `b`'s records is the import's write: `Some(true)` for a
/// record of an import family in a block the import ran in, before the
/// block that completed it (no transaction of an identity runs while the
/// import runs, 0x210D); in the completing block too when no transaction
/// of it succeeded; `None` (can't tell from the block) in a completing block
/// with transactions; `Some(false)` otherwise.
pub fn import_writes(b: &FeedBlock) -> Vec<Option<bool>> {
    let run = import_of(b);
    b.entries
        .iter()
        .enumerate()
        .map(|(i, (k, _))| match &run {
            Some(r) if family_of(k).is_some_and(import_family) => {
                if r.done_height == b.height && b.mixed {
                    // A transaction may have written it after the import:
                    // its last writer says, when the block kept writers.
                    b.writers.get(i).map(Option::is_none)
                } else {
                    Some(true)
                }
            }
            _ => Some(false),
        })
        .collect()
}

/// What the taps hand the writer, in order.
#[derive(Debug)]
pub enum FeedMsg {
    /// The engine's finalized state at the taps' first call, and its
    /// height: the membership's scan starts there, and the feed goes on
    /// from the next height.
    Start { state: Box<State>, height: u64 },
    /// A finalized block, empty or not, in height order.
    Block(FeedBlock),
    /// A finalized block the taps didn't hold: the feed has a gap there.
    Gap { height: u64 },
}

/// A day's membership as saved: the MembershipDay record and every bound
/// wallet with its principal, ascending by wallet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DayMembers {
    pub day: u32,
    pub record: MembershipDay,
    pub members: Vec<([u8; 20], B32)>,
}

/// A page of the feed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Page {
    pub blocks: Vec<FeedBlock>,
    /// The height the next call asks from.
    pub next: u64,
    /// The last height this page answers for: every finalized height from
    /// the asked one to here is in it, empty ones left out.
    pub through: u64,
}

/// Why a feed read has no page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FeedError {
    /// The feed doesn't hold that height: before its first, or in a gap.
    /// The ranges it holds.
    Gone(Vec<(u64, u64)>),
    Io(String),
}

struct Inner {
    path: PathBuf,
    dir: PathBuf,
    file: Option<File>,
    /// BLOCK records: (height, offset of the record).
    index: Vec<(u64, u64)>,
    /// Covered ranges, ascending and disjoint; the last one may be open
    /// (not yet written as a COVERED record past `written_to`).
    ranges: Vec<(u64, u64)>,
    written_to: u64,
    /// The finalized membership after height `members_at`, when known.
    members: Option<BTreeMap<[u8; 20], B32>>,
    members_at: u64,
    /// The last day read, kept for the next page.
    day_cache: Option<Arc<DayMembers>>,
    /// Each wallet's binding changes the feed holds: (height, principal
    /// bound from that height, or none once unbound), ascending.
    history: BTreeMap<[u8; 20], Vec<(u64, Option<B32>)>>,
    /// The first height the feed holds an IdentityImport write at: the
    /// import's first block, when this node held it.
    import_start: Option<u64>,
    /// Each of [`LATER_FAMILIES`] with the first height the log carries it
    /// from; empty for an off feed.
    families_from: BTreeMap<u16, u64>,
}

/// The feed: its writer thread and its readers' side.
pub struct Feed {
    inner: Arc<Mutex<Inner>>,
    tx: Mutex<Option<mpsc::Sender<FeedMsg>>>,
    /// The writer thread, waited for at the drop.
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for Feed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Feed").finish_non_exhaustive()
    }
}

fn io_err(e: io::Error) -> FeedError {
    FeedError::Io(e.to_string())
}

impl Feed {
    /// Opens (or makes) `<dir>/feed.log` and `<dir>/membership/`, and starts
    /// the writer thread.
    ///
    /// # Errors
    ///
    /// The folder or the log can't be opened, or the thread can't start.
    pub fn open(dir: &Path) -> io::Result<Feed> {
        fs::create_dir_all(dir.join("membership"))?;
        let path = dir.join("feed.log");
        let (index, ranges, good, history, import_start) = scan(&path)?;
        let file = OpenOptions::new().create(true).read(true).append(true).open(&path)?;
        // A torn last record goes: the next append starts after the last
        // whole one.
        if file.metadata()?.len() > good {
            file.set_len(good)?;
        }
        let written_to = ranges.last().map_or(0, |r| r.1);
        let families_from = families_from(dir, written_to)?;
        let inner = Arc::new(Mutex::new(Inner {
            path,
            dir: dir.to_path_buf(),
            file: Some(file),
            index,
            ranges,
            written_to,
            members: None,
            members_at: 0,
            day_cache: None,
            history,
            import_start,
            families_from,
        }));
        let (tx, rx) = mpsc::channel::<FeedMsg>();
        let w = inner.clone();
        let writer = std::thread::Builder::new().name("api-mode feed".into()).spawn(move || write_loop(&w, &rx))?;
        Ok(Feed { inner, tx: Mutex::new(Some(tx)), writer: Mutex::new(Some(writer)) })
    }

    /// A feed that holds nothing and writes nothing (a node's own hub,
    /// `Hub::local`): every read finds no block and no day.
    pub fn off() -> Feed {
        let inner = Arc::new(Mutex::new(Inner {
            path: PathBuf::new(),
            dir: PathBuf::new(),
            file: None,
            index: Vec::new(),
            ranges: Vec::new(),
            written_to: 0,
            members: None,
            members_at: 0,
            day_cache: None,
            history: BTreeMap::new(),
            import_start: None,
            families_from: BTreeMap::new(),
        }));
        Feed { inner, tx: Mutex::new(None), writer: Mutex::new(None) }
    }

    /// Whether this feed is [`Feed::off`]'s: a node's own hub, which serves
    /// no feed.
    pub fn is_off(&self) -> bool {
        self.lock().dir.as_os_str().is_empty()
    }

    /// Hands `msg` to the writer thread; never blocks.
    pub fn push(&self, msg: FeedMsg) {
        if let Some(tx) = self.tx.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            let _ = tx.send(msg);
        }
    }

    /// Applies `msg` on the caller's thread (tests).
    pub fn apply(&self, msg: FeedMsg) {
        apply_locked(&self.inner, msg);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The heights the feed holds, as ranges.
    pub fn ranges(&self) -> Vec<(u64, u64)> {
        self.lock().ranges.clone()
    }

    /// The time (`timeMs`, its slot's start) of the finalized block at
    /// `height`, from its BLOCK record: `None` where the log holds none
    /// (a gap, a height before its first range or past its last, a block
    /// that wrote nothing in the families, an off feed), a time of 0, or a
    /// record it can't read or whose height isn't `height` (an index that
    /// drifted from the log). A block that wrote a Principal has one
    /// wherever the log covers its height.
    pub fn block_time(&self, height: u64) -> Option<u64> {
        let (path, off) = {
            let g = self.lock();
            let i = g.index.binary_search_by_key(&height, |&(h, _)| h).ok()?;
            (g.path.clone(), g.index.get(i)?.1)
        };
        let mut f = File::open(path).ok()?;
        f.seek(SeekFrom::Start(off)).ok()?;
        // The record's head, then the payload's slot, root and timeMs.
        let mut b = [0u8; 13 + 48];
        f.read_exact(&mut b).ok()?;
        let at = u64::from_be_bytes(b[1..9].try_into().ok()?);
        let len = u32::from_be_bytes(b[9..13].try_into().ok()?);
        if b[0] != KIND_BLOCK || at != height || len < 48 {
            return None;
        }
        let t = u64::from_be_bytes(b[13 + 40..13 + 48].try_into().ok()?);
        (t != 0).then_some(t)
    }

    /// The days whose membership is saved, ascending.
    pub fn days(&self) -> Vec<u32> {
        if self.is_off() {
            return Vec::new();
        }
        let dir = self.lock().dir.join("membership");
        let mut out: Vec<u32> = fs::read_dir(dir)
            .map(|rd| rd.filter_map(|e| e.ok()?.file_name().to_str()?.strip_suffix(".bin")?.parse().ok()).collect())
            .unwrap_or_default();
        out.sort_unstable();
        out
    }

    /// The blocks from height `from`, at most `limit` blocks with records,
    /// within one covered range.
    ///
    /// # Errors
    ///
    /// `Gone` when the feed doesn't hold `from`; `Io` when the log can't be
    /// read.
    pub fn read(&self, from: u64, limit: usize) -> Result<Page, FeedError> {
        let (path, offsets, through) = {
            let g = self.lock();
            let Some(&(_, hi)) = g.ranges.iter().find(|(lo, hi)| *lo <= from && from <= *hi) else {
                // Past the last range's end, not finalized yet: an empty
                // page, `through` below the height asked.
                let last = g.ranges.last().map_or(0, |r| r.1);
                if from > last {
                    return Ok(Page { blocks: Vec::new(), next: from, through: last });
                }
                return Err(FeedError::Gone(g.ranges.clone()));
            };
            let start = g.index.partition_point(|(h, _)| *h < from);
            let picked: Vec<(u64, u64)> =
                g.index[start..].iter().take_while(|(h, _)| *h <= hi).take(limit.max(1)).copied().collect();
            let through = if picked.len() == limit.max(1) { picked.last().map_or(hi, |p| p.0) } else { hi };
            (g.path.clone(), picked, through)
        };
        let mut f = File::open(path).map_err(io_err)?;
        let mut blocks = Vec::with_capacity(offsets.len());
        for (_, off) in offsets {
            f.seek(SeekFrom::Start(off)).map_err(io_err)?;
            match read_record(&mut f).map_err(io_err)? {
                Some((KIND_BLOCK, height, payload)) => {
                    blocks.push(decode_block(height, &payload).ok_or(FeedError::Io("a broken record".into()))?)
                }
                _ => return Err(FeedError::Io("an index past the log".into())),
            }
        }
        Ok(Page { blocks, next: through + 1, through })
    }

    /// Day `day`'s membership as saved; `None` when this node didn't save
    /// it (it started after that day's height, or the day is past the
    /// kept ones).
    pub fn day(&self, day: u32) -> Option<Arc<DayMembers>> {
        if self.is_off() {
            return None;
        }
        let path = {
            let g = self.lock();
            if let Some(c) = g.day_cache.as_ref().filter(|c| c.day == day) {
                return Some(c.clone());
            }
            g.dir.join("membership").join(format!("{day}.bin"))
        };
        let bytes = fs::read(path).ok()?;
        let d = Arc::new(decode_day(&bytes)?);
        self.lock().day_cache = Some(d.clone());
        Some(d)
    }

    /// Wallet `a`'s binding changes the feed holds: (height, the principal
    /// it is bound to from that height, or none once unbound).
    pub fn wallet_history(&self, a: &[u8; 20]) -> Vec<(u64, Option<B32>)> {
        self.lock().history.get(a).cloned().unwrap_or_default()
    }

    /// The import's first block, when the feed holds it.
    pub fn import_start(&self) -> Option<u64> {
        self.lock().import_start
    }

    /// Each of [`LATER_FAMILIES`] with the first finalized height this log
    /// carries its records from: below it the log holds none of them.
    /// Empty for an off feed.
    pub fn families_from(&self) -> BTreeMap<u16, u64> {
        self.lock().families_from.clone()
    }

    /// The membership the writer holds now and the height it is at (tests).
    pub fn members_now(&self) -> Option<(u64, usize)> {
        let g = self.lock();
        g.members.as_ref().map(|m| (g.members_at, m.len()))
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        // The channel closes, and the writer writes every message sent
        // before it ends: a stop loses nothing the taps handed over. Then
        // the open range.
        self.tx.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(writer) = self.writer.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = writer.join();
        }
        let mut g = self.lock();
        let _ = write_covered(&mut g);
    }
}

/// The writer thread: each message in order, and the open range written
/// each time the queue is empty. A process that ends without dropping the
/// feed loses only what was queued or being written then: the log covers
/// every height the feed held when its queue last emptied.
fn write_loop(inner: &Mutex<Inner>, rx: &mpsc::Receiver<FeedMsg>) {
    while let Ok(msg) = rx.recv() {
        apply_locked(inner, msg);
        while let Ok(more) = rx.try_recv() {
            apply_locked(inner, more);
        }
        let mut g = inner.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = write_covered(&mut g);
    }
}

fn apply_locked(inner: &Mutex<Inner>, msg: FeedMsg) {
    let mut g = inner.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = apply(&mut g, msg);
}

fn apply(g: &mut Inner, msg: FeedMsg) -> io::Result<()> {
    match msg {
        FeedMsg::Start { state, height } => {
            g.members = scan_members(&state).ok();
            g.members_at = height;
            // The feed goes on from `height + 1`: contiguous with what it
            // holds when its last range ends at `height`.
            Ok(())
        }
        FeedMsg::Gap { height } => {
            write_covered(g)?;
            g.members = None;
            g.members_at = height;
            Ok(())
        }
        FeedMsg::Block(b) => block(g, b),
    }
}

fn block(g: &mut Inner, b: FeedBlock) -> io::Result<()> {
    let last_to = g.ranges.last().map(|r| r.1);
    if last_to.is_some_and(|t| b.height <= t) {
        // Held already (a restart's first blocks).
        g.members_at = g.members_at.max(b.height);
        return Ok(());
    }
    // Membership first: a MembershipDay record names the parent's height,
    // where the membership stood before this block's changes.
    if g.members.is_some() && g.members_at + 1 == b.height {
        for (k, v) in &b.entries {
            if family_of(k) != Some(family::MEMBERSHIP_DAY) {
                continue;
            }
            let (Some(v), Some(day)) = (v, day_of_key(k)) else { continue };
            let Some(rec) =
                records::decode_value(family::MEMBERSHIP_DAY, v).ok().and_then(|f| MembershipDay::from_fields(&f))
            else {
                continue;
            };
            if rec.height == g.members_at {
                if let Some(m) = &g.members {
                    let members: Vec<([u8; 20], B32)> = m.iter().map(|(w, p)| (*w, *p)).collect();
                    save_day(&g.dir, &DayMembers { day, record: rec, members })?;
                }
            }
        }
        if let Some(m) = g.members.as_mut() {
            for (k, v) in &b.entries {
                if family_of(k) != Some(family::ADDRESS_BINDING) {
                    continue;
                }
                let Some(w) = k.get(2..22).and_then(|s| <[u8; 20]>::try_from(s).ok()) else { continue };
                match v.as_ref().and_then(|v| records::decode_value(family::ADDRESS_BINDING, v).ok()) {
                    Some(f) => {
                        if let Some(ab) = AddressBinding::from_fields(&f) {
                            m.insert(w, ab.principal_id);
                        }
                    }
                    None => {
                        m.remove(&w);
                    }
                }
            }
        }
    } else {
        g.members = None;
    }
    g.members_at = b.height;
    note(&mut g.history, &mut g.import_start, &b);
    // The block's records, when it wrote any in the families.
    if !b.entries.is_empty() {
        let off = append(g, KIND_BLOCK, b.height, &encode_block(&b))?;
        g.index.push((b.height, off));
    }
    match g.ranges.last_mut() {
        Some(r) if r.1 + 1 == b.height => r.1 = b.height,
        _ => {
            write_covered(g)?;
            g.ranges.push((b.height, b.height));
        }
    }
    let to = g.ranges.last().map_or(0, |r| r.1);
    if !b.entries.is_empty() || to >= g.written_to + COVERED_EVERY {
        write_covered(g)?;
    }
    Ok(())
}

/// Each binding change of `b` into `history`, and its height as the
/// import's start when it is the first IdentityImport write held.
fn note(history: &mut BTreeMap<[u8; 20], Vec<(u64, Option<B32>)>>, import_start: &mut Option<u64>, b: &FeedBlock) {
    for (k, v) in &b.entries {
        match family_of(k) {
            Some(family::ADDRESS_BINDING) => {
                let Some(w) = k.get(2..22).and_then(|s| <[u8; 20]>::try_from(s).ok()) else { continue };
                let p = v
                    .as_ref()
                    .and_then(|v| records::decode_value(family::ADDRESS_BINDING, v).ok())
                    .and_then(|f| AddressBinding::from_fields(&f))
                    .map(|ab| ab.principal_id);
                let h = history.entry(w).or_default();
                if h.last().is_none_or(|(at, was)| *at < b.height && *was != p) {
                    h.push((b.height, p));
                }
            }
            Some(family::IDENTITY_IMPORT) if import_start.is_none_or(|s| b.height < s) => {
                *import_start = Some(b.height);
            }
            _ => {}
        }
    }
}

/// Writes the last range as a COVERED record when it grew since.
fn write_covered(g: &mut Inner) -> io::Result<()> {
    let Some(&(from, to)) = g.ranges.last() else { return Ok(()) };
    if to <= g.written_to && g.written_to != 0 {
        return Ok(());
    }
    let mut p = Vec::with_capacity(16);
    p.extend_from_slice(&from.to_be_bytes());
    p.extend_from_slice(&to.to_be_bytes());
    append(g, KIND_COVERED, to, &p)?;
    g.written_to = to;
    // The log's new end beside it; a failed write leaves the file behind
    // the log, and the next start carries each later family from there.
    if !g.families_from.is_empty() {
        let _ = save_families(&g.dir, &g.families_from, to);
    }
    Ok(())
}

/// Each of [`LATER_FAMILIES`] with the first height the log in `dir`,
/// whose last height is `end`, carries it from; the file
/// ([`FAMILIES_FROM`]) written again with them.
///
/// While the file's `end` is the log's, its heights hold, and a family it
/// doesn't name yet (this release added it) is carried from `end + 1`:
/// every block this writer adds is past `end`, filtered by this release's
/// [`in_feed`]. When the log has moved past the file's `end` (an older
/// release wrote it after this one, or a stop came before the file caught
/// up), or there is no file, every family is carried from `end + 1`: never
/// from a height whose blocks may lack it.
fn families_from(dir: &Path, end: u64) -> io::Result<BTreeMap<u16, u64>> {
    let mut from = BTreeMap::new();
    let mut saved_end = None;
    match fs::read_to_string(dir.join(FAMILIES_FROM)) {
        Ok(text) => {
            for line in text.lines() {
                let Some((name, h)) = line.split_once(' ') else { continue };
                let Ok(h) = h.trim().parse::<u64>() else { continue };
                if name == "end" {
                    saved_end = Some(h);
                } else if let Some(f) = name.strip_prefix("0x").and_then(|x| u16::from_str_radix(x, 16).ok()) {
                    from.insert(f, h);
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    if saved_end != Some(end) {
        from.clear();
    }
    from.retain(|f, _| LATER_FAMILIES.contains(f));
    for &f in LATER_FAMILIES {
        from.entry(f).or_insert(end + 1);
    }
    save_families(dir, &from, end)?;
    Ok(from)
}

/// Writes [`FAMILIES_FROM`] whole beside the log, then moves it into place:
/// the log's end, then each family's first height.
fn save_families(dir: &Path, from: &BTreeMap<u16, u64>, end: u64) -> io::Result<()> {
    let mut text = format!("end {end}\n");
    for (f, h) in from {
        text.push_str(&format!("0x{f:04x} {h}\n"));
    }
    let tmp = dir.join(format!("{FAMILIES_FROM}.new"));
    fs::write(&tmp, text)?;
    fs::rename(&tmp, dir.join(FAMILIES_FROM))
}

fn append(g: &mut Inner, kind: u8, height: u64, payload: &[u8]) -> io::Result<u64> {
    let f = g.file.as_mut().ok_or_else(|| io::Error::other("the feed's log is closed"))?;
    let off = f.seek(SeekFrom::End(0))?;
    let len = u32::try_from(payload.len()).map_err(|_| io::Error::other("a feed record over 4 GiB"))?;
    let mut rec = Vec::with_capacity(13 + payload.len());
    rec.push(kind);
    rec.extend_from_slice(&height.to_be_bytes());
    rec.extend_from_slice(&len.to_be_bytes());
    rec.extend_from_slice(payload);
    f.write_all(&rec)?;
    Ok(off)
}

/// Reads one record at the reader's place: `None` at the end or a torn
/// record.
fn read_record(f: &mut impl Read) -> io::Result<Option<(u8, u64, Vec<u8>)>> {
    let mut head = [0u8; 13];
    match f.read_exact(&mut head) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let kind = head[0];
    let height = u64::from_be_bytes(head[1..9].try_into().unwrap_or_default());
    let len = u32::from_be_bytes(head[9..13].try_into().unwrap_or_default()) as usize;
    let mut payload = vec![0u8; len];
    match f.read_exact(&mut payload) {
        Ok(()) => Ok(Some((kind, height, payload))),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

type Scanned = (Vec<(u64, u64)>, Vec<(u64, u64)>, u64, BTreeMap<[u8; 20], Vec<(u64, Option<B32>)>>, Option<u64>);

/// The log's BLOCK index, its covered ranges and the end of its last whole
/// record.
fn scan(path: &Path) -> io::Result<Scanned> {
    let mut index = Vec::new();
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut history = BTreeMap::new();
    let mut import_start = None;
    let Ok(f) = File::open(path) else { return Ok((index, ranges, 0, history, import_start)) };
    let mut r = io::BufReader::new(f);
    let mut off = 0u64;
    while let Some((kind, height, payload)) = read_record(&mut r)? {
        match kind {
            KIND_BLOCK => {
                index.push((height, off));
                if let Some(b) = decode_block(height, &payload) {
                    note(&mut history, &mut import_start, &b);
                }
            }
            KIND_COVERED if payload.len() == 16 => {
                let from = u64::from_be_bytes(payload[..8].try_into().unwrap_or_default());
                let to = u64::from_be_bytes(payload[8..].try_into().unwrap_or_default());
                add_range(&mut ranges, from, to);
            }
            _ => {}
        }
        off += 13 + payload.len() as u64;
    }
    // A BLOCK past the last COVERED record is held too.
    for &(h, _) in &index {
        if !ranges.iter().any(|(lo, hi)| *lo <= h && h <= *hi) {
            add_range(&mut ranges, h, h);
        }
    }
    Ok((index, ranges, off, history, import_start))
}

/// Adds `[from, to]` to sorted disjoint ranges, merging what touches.
fn add_range(ranges: &mut Vec<(u64, u64)>, from: u64, to: u64) {
    ranges.push((from, to));
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for &(lo, hi) in ranges.iter() {
        match out.last_mut() {
            Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
            _ => out.push((lo, hi)),
        }
    }
    *ranges = out;
}

fn encode_block(b: &FeedBlock) -> Vec<u8> {
    let mut p = Vec::with_capacity(
        64 + b.entries.iter().map(|(k, v)| k.len() + v.as_ref().map_or(0, Vec::len) + 8).sum::<usize>(),
    );
    p.extend_from_slice(&b.slot.to_be_bytes());
    p.extend_from_slice(&b.root);
    p.extend_from_slice(&b.time_ms.to_be_bytes());
    p.extend_from_slice(&(b.entries.len() as u32).to_be_bytes());
    for (k, v) in &b.entries {
        p.extend_from_slice(&(k.len() as u16).to_be_bytes());
        p.extend_from_slice(k);
        match v {
            Some(v) => {
                p.push(1);
                p.extend_from_slice(&(v.len() as u32).to_be_bytes());
                p.extend_from_slice(v);
            }
            None => p.push(0),
        }
    }
    p.push(u8::from(b.mixed));
    // Each entry's writer: 1 then txId and opType for a transaction, 0 for
    // system work; none at all for a block recorded without them.
    if b.writers.len() == b.entries.len() {
        for w in &b.writers {
            match w {
                Some((id, op)) => {
                    p.push(1);
                    p.extend_from_slice(id);
                    p.extend_from_slice(&op.to_be_bytes());
                }
                None => p.push(0),
            }
        }
    }
    p
}

struct Cur<'a>(&'a [u8]);

impl Cur<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn b32(&mut self) -> Option<B32> {
        self.take(32)?.try_into().ok()
    }
}

fn decode_block(height: u64, p: &[u8]) -> Option<FeedBlock> {
    let mut c = Cur(p);
    let slot = c.u64()?;
    let root = c.b32()?;
    let time_ms = c.u64()?;
    let n = c.u32()?;
    let mut entries = Vec::with_capacity(n.min(65_536) as usize);
    for _ in 0..n {
        let kl = c.u16()? as usize;
        let k = c.take(kl)?.to_vec();
        let v = match c.u8()? {
            1 => {
                let vl = c.u32()? as usize;
                Some(c.take(vl)?.to_vec())
            }
            _ => None,
        };
        entries.push((k, v));
    }
    // A flags byte after the entries; none in a record written before it.
    let mixed = c.u8().is_some_and(|f| f & 1 == 1);
    // Then each entry's writer, in a record written since writers were kept.
    let mut writers = Vec::new();
    if !c.0.is_empty() {
        for _ in 0..entries.len() {
            writers.push(match c.u8()? {
                1 => Some((c.b32()?, c.u16()?)),
                _ => None,
            });
        }
    }
    Some(FeedBlock { height, slot, root, time_ms, entries, mixed, writers })
}

/// `MembershipDay[day]`'s day, from its key.
fn day_of_key(k: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(k.get(2..6)?.try_into().ok()?))
}

/// Every bound wallet's principal in `s`.
pub fn scan_members(s: &State) -> Result<BTreeMap<[u8; 20], B32>, String> {
    let prefix = family::ADDRESS_BINDING.to_be_bytes();
    let mut out = BTreeMap::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let batch = s.range(&prefix, after.as_deref(), 4_096).map_err(|e| e.to_string())?;
        let done = batch.len() < 4_096;
        for (k, v) in batch {
            let w: [u8; 20] = k.get(2..22).and_then(|s| s.try_into().ok()).ok_or("an AddressBinding key")?;
            let f = records::decode_value(family::ADDRESS_BINDING, &v).map_err(|e| e.to_string())?;
            let ab = AddressBinding::from_fields(&f).ok_or("an AddressBinding value")?;
            out.insert(w, ab.principal_id);
            after = Some(k);
        }
        if done {
            return Ok(out);
        }
    }
}

const DAY_MAGIC: &[u8; 8] = b"6529MD1\0";

fn save_day(dir: &Path, d: &DayMembers) -> io::Result<()> {
    let folder = dir.join("membership");
    let mut b = Vec::with_capacity(96 + d.members.len() * 52);
    b.extend_from_slice(DAY_MAGIC);
    b.extend_from_slice(&d.day.to_be_bytes());
    b.extend_from_slice(&d.record.height.to_be_bytes());
    b.extend_from_slice(&d.record.head);
    b.extend_from_slice(&d.record.changes.to_be_bytes());
    b.extend_from_slice(&d.record.wallets.to_be_bytes());
    b.extend_from_slice(&(d.members.len() as u32).to_be_bytes());
    for (w, p) in &d.members {
        b.extend_from_slice(w);
        b.extend_from_slice(p);
    }
    let tmp = folder.join(format!("{}.tmp", d.day));
    fs::write(&tmp, &b)?;
    fs::rename(&tmp, folder.join(format!("{}.bin", d.day)))?;
    // The newest days only.
    let mut days: Vec<u32> = fs::read_dir(&folder)?
        .filter_map(|e| e.ok()?.file_name().to_str()?.strip_suffix(".bin")?.parse().ok())
        .collect();
    days.sort_unstable();
    while days.len() > MEMBERSHIP_DAYS_KEPT {
        let old = days.remove(0);
        let _ = fs::remove_file(folder.join(format!("{old}.bin")));
    }
    Ok(())
}

fn decode_day(b: &[u8]) -> Option<DayMembers> {
    let mut c = Cur(b);
    if c.take(8)? != DAY_MAGIC {
        return None;
    }
    let day = c.u32()?;
    let height = c.u64()?;
    let head = c.b32()?;
    let changes = c.u64()?;
    let wallets = c.u32()?;
    let n = c.u32()?;
    let mut members = Vec::with_capacity(n.min(1 << 22) as usize);
    for _ in 0..n {
        let w: [u8; 20] = c.take(20)?.try_into().ok()?;
        members.push((w, c.b32()?));
    }
    Some(DayMembers { day, record: MembershipDay { height, head, changes, wallets }, members })
}
