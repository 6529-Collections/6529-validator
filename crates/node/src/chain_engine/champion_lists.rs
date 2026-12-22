//! The CHAMPION_LIST records a devnet's champion signing service reads,
//! kept as the chain finalizes them.
//!
//! A node reads a record only from a finalized block, and only one the
//! chain admitted: its block holds it with result code 0 (P61 "Key
//! creation on the chain", proposed). A block's results are not in the
//! block, only their root, and the engine holds them only for the blocks
//! above the finalized one (`Held::applied`); the store keeps none. So the
//! one place to read them is the index port's `finalizing` call, made
//! while the tree still holds every block about to be finalized.
//! [`ListsIndex`] reads them there and appends them to `lists.bin` in the
//! service's folder, synced, before it hands the call on and the engine
//! commits the finalize.
//!
//! The file outlives a restart and an update, so a node that ran from
//! before a term's start reads the term's records again after a restart.
//! Each entry after the first is a span, one finalize's blocks: the
//! finalized block it starts from, then each block after it through the
//! block it finalizes to, with the block's slot and root and its records,
//! each with its place among the block's transactions. A block whose
//! records weren't read is kept unread, and so is every later block of
//! its span; a read ends at the block before the first unread one
//! ([`Covered::stop`]).
//!
//! The reader ([`records_of`]) keeps, of a block's transactions, each
//! CHAMPION_LIST (0x1136) of opVersion 1 that names the file's champion
//! and ran with result code 0: its body as the chain encodes it, with its
//! place among the block's transactions. A block whose transactions and
//! results don't pair, or that holds a CHAMPION_LIST the reader can't
//! read, is kept unread. A block is never kept as read with no record when
//! nothing looked, so a record the chain admitted is never vouched for as
//! absent.
//!
//! The service is given two reads of the records, each mapped to the
//! crate's records: those of the finalized blocks after the last block it
//! took, or from the term's start slot while it took none, through the
//! finalized block ([`Lists::final_lists`]); and those landed above the
//! finalized block through the head, all of them at each reading
//! ([`Landed`]). Each is of whole blocks and holds at most
//! [`MOST_RECORDS`].
//!
//! A crash after a span is on disk and before the engine commits leaves
//! the span, and the restart may finalize to other blocks of the same
//! chain: to one between, then to the first target or past it. Its spans
//! overlap the first, and a block in two spans is the same in both, so
//! nothing differs; an account that read a block's records fills one that
//! didn't. A span from the same block to the same block, each of its
//! blocks held the same, is not written again.
//!
//! Coverage is checked, never assumed ([`Lists::chain`]): from the
//! finalized block every block must be held, each linked to the one
//! before it as its span gives it, back to one below the term's start
//! slot, every entry's checksum holding. No file, a bad checksum, a gap,
//! or two accounts of a block on the way that differ are no coverage: the
//! service is to take no part in a draw it can't read, rather than act on
//! a partial read. Two accounts that differ end only the reads that pass
//! that block, after a restart too; the way back for those is a new file,
//! made by removing `lists.bin` while the node is stopped, which covers
//! from the next draw that starts after it.
//!
//! A write that fails, or a span over [`MAX_ENTRY`], leaves its span
//! unkept and the file cut back to its last whole entry, at once or else
//! before the next write: a read over those blocks finds a gap, and a
//! term that starts after them is covered again.
//!
//! Syncs: at most one `sync_data` a finalize, none for no new block or a
//! span held the same, on the driver's thread within the finalize's time;
//! an entry is at most [`MAX_ENTRY`]. A failed write adds a cut back, one
//! `set_len` and `sync_all`. A cut back that fails is tried again before
//! the next write, so a finalize makes at most two.
//!
//! The file is a run of entries, each a big-endian u32 length and then
//! the entry sealed with its SHA-256 (`crate::store::seal`). The first is
//! the head, naming the file's form, the chain and the champion. Reading
//! stops at the first entry that doesn't read, and the file is cut there;
//! one whose head names another form, chain or champion, or doesn't read,
//! is set aside whole as `lists.bin.aside`, in place of any set aside
//! before.
//!
//! The head's form, `VERSION`, covers what the reader keeps too. The file
//! trusts each block's account as it was read: a block read again
//! differently is two accounts that differ, and one never read again keeps
//! the records an older reader kept. So a change to which records the
//! reader keeps, or to how it keeps them, takes the next form, and a file
//! of the form before is set aside. Form 1 was written with no reader,
//! every block unread.
//!
//! Growth: the file, the block map and the span set grow with every
//! finalized block and are not pruned yet. An open holds the file, its
//! entries and the decoded spans at once, about three times the file.
//! The landed read keeps what it read of the head's branch above the
//! finalized block, so it grows and shrinks with the engine's tree.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chain_block::codec::SEC_TXS;
use chain_block::roots::TxResult;
use chain_node::driver::ports::IndexPort;
use chain_node::engine::finalize::Finalization;
use chain_node::store::Store;
use chain_tx::champion_keys::ChampionList;
use chain_tx::envelope::{decode_body_bytes, SignedTx};
use chain_tx::hash::{hex, B32};
use chain_tx::ops::{code, Op};
use champion_keys::lists::{ListBody, ListRecord, ListRecords, Step};
use champion_keys::store::make_dir;

use super::run::DiskChain;
use crate::store::{seal, unseal};

/// The file, in the service's folder.
const FILE: &str = "lists.bin";
/// Where a file of another form, chain or champion is set aside.
const ASIDE: &str = "lists.bin.aside";
/// An entry's first byte: the head, or a span.
const HEAD: u8 = 0;
const SPAN: u8 = 1;
/// The file's form, in its head: a later release reads this one or sets
/// it aside. It covers what the reader keeps too, so a change to that
/// takes the next form; 2 is the first with a reader ([`records_of`]).
const VERSION: u8 = 2;
/// No entry is larger: far more than a span of a long stall holds.
pub const MAX_ENTRY: usize = 64 << 20;
/// The most records one read the service is given holds
/// ([`Lists::final_lists`], [`Landed::snapshot`]).
pub const MOST_RECORDS: usize = 256;
/// The CHAMPION_LIST opVersion the reader reads.
const LIST_VERSION: u16 = 1;

/// A record as the file keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Captured {
    /// Its place among its block's transactions (the TXS items).
    pub index: u32,
    /// Its body, as the chain encodes it.
    pub body: Vec<u8>,
}

/// A finalized block as the file keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub slot: u64,
    pub root: B32,
    /// The block before it, as (slot, root).
    pub parent: (u64, B32),
    /// Its records, in the order of its transactions; `None` when they
    /// weren't read: with no reader, at a block whose records can't be
    /// read, and at every later block of its span.
    pub records: Option<Vec<Captured>>,
}

/// What the file covers of a term: its blocks read, and where the read
/// ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Covered<'a> {
    /// The blocks from the first at or after the term's start slot, in
    /// chain order, each read, through the one before `stop`.
    pub blocks: Vec<&'a Block>,
    /// The first block whose records weren't read, as (slot, root): the
    /// read ends before it. `None` when every block through the finalized
    /// one was read.
    pub stop: Option<(u64, B32)>,
}

/// Why the file can't serve a read from a term's start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoCoverage {
    /// The file holds no block here: the capture missed it, a write of it
    /// failed, or the file was cut, set aside or started after it.
    Gap((u64, B32)),
    /// Two accounts of this block, on the read's way, differ.
    Differs(B32),
}

impl std::fmt::Display for NoCoverage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoCoverage::Gap((slot, root)) => write!(f, "no block held at slot {slot}, {}", short(root)),
            NoCoverage::Differs(root) => write!(f, "two accounts of block {} differ", short(root)),
        }
    }
}

/// A block's records from its bytes and its results, in the order of its
/// transactions, given its slot and root; `Err` says why they can't be
/// read.
pub type Extract = Box<dyn Fn(u64, &B32, &[u8], &[TxResult]) -> Result<Vec<Captured>, String> + Send>;

/// A read the service is given, and why it stops short, where it says.
pub type Given = (ListRecords, Option<String>);

/// The file and the blocks read from it and written to it.
pub struct Lists {
    path: PathBuf,
    file: File,
    /// The file's length through its last whole entry.
    whole: u64,
    /// Whether a write failed and the file isn't cut back to `whole` yet.
    torn: bool,
    /// No larger entry is written: [`MAX_ENTRY`], less in a test.
    max_entry: usize,
    /// Every block a span holds, by root.
    blocks: HashMap<B32, Block>,
    /// Every span held, as the roots it starts from and ends at.
    spans: HashSet<(B32, B32)>,
    /// The blocks two accounts differ on.
    differs: HashSet<B32>,
    /// The champion whose records the file keeps, as its head names it.
    champion: B32,
}

impl Lists {
    /// The file in `dir` for the chain `network_id` and the champion
    /// `champion`, made if missing, read back if there. The folder is made
    /// where missing.
    pub fn open(dir: &Path, network_id: &B32, champion: &B32) -> Result<Lists, String> {
        make_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = dir.join(FILE);
        let said = |e: std::io::Error| format!("{}: {e}", path.display());
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(said(e)),
        };
        let head = head(network_id, champion);
        let entries = entries(&bytes);
        let (ours, rest, mut whole) = match entries.split_first() {
            Some(((e, end), rest)) if *e == head.as_slice() => (true, rest, *end),
            _ => (false, Default::default(), 0),
        };
        let mut spans = Vec::new();
        if ours {
            // Each span up to the first entry that doesn't read; the file
            // is whole up to `whole`.
            for (e, end) in rest {
                let Some(span) = decode_span(e) else { break };
                spans.push(span);
                whole = *end;
            }
            if whole < bytes.len() {
                let f = OpenOptions::new().write(true).open(&path).map_err(said)?;
                f.set_len(whole as u64).and_then(|()| f.sync_all()).map_err(said)?;
                tracing::warn!(
                    "champion keys: {} cut at byte {whole} of {}: the entry there doesn't read, so no read passes it",
                    path.display(),
                    bytes.len()
                );
            }
        } else if !bytes.is_empty() {
            let aside = dir.join(ASIDE);
            fs::rename(&path, &aside).map_err(said)?;
            tracing::warn!(
                "champion keys: {} names another form, chain or champion, or its head doesn't read: set aside as {}",
                path.display(),
                aside.display()
            );
        }
        let mut file = OpenOptions::new().create(true).append(true).open(&path).map_err(said)?;
        if !ours {
            let framed = frame(&head);
            file.write_all(&framed).and_then(|()| file.sync_all()).map_err(said)?;
            sync_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            whole = framed.len();
        }
        let mut lists = Lists {
            path,
            file,
            whole: whole as u64,
            torn: false,
            max_entry: MAX_ENTRY,
            blocks: HashMap::new(),
            spans: HashSet::new(),
            differs: HashSet::new(),
            champion: *champion,
        };
        for span in spans {
            // A block two accounts differ on is kept in `differs`.
            let _ = lists.keep(span);
        }
        Ok(lists)
    }

    /// Appends the span `blocks`, one finalize's blocks in chain order,
    /// and syncs it, then keeps it. Nothing is written for none, or for a
    /// span from the same block to the same block as one held whose
    /// blocks are each held the same. One that gives a block held already
    /// with other records is written too, so that a restart sees both,
    /// and from then on no read past that block is served. One over
    /// [`MAX_ENTRY`], or whose write fails, is not kept: `Err`, and the
    /// file is cut back to its last whole entry.
    pub fn append(&mut self, blocks: Vec<Block>) -> Result<(), String> {
        if blocks.is_empty() {
            return Ok(());
        }
        let Some((from, to)) = ends(&blocks) else {
            return Err("a span whose blocks don't link".to_string());
        };
        if self.spans.contains(&(from.1, to.1)) && blocks.iter().all(|b| self.blocks.get(&b.root) == Some(b)) {
            return Ok(());
        }
        let entry = encode_span(from, &blocks);
        if entry.len() > self.max_entry {
            return Err(format!("a span of {} bytes, over {}, isn't kept", entry.len(), self.max_entry));
        }
        self.cut_back()?;
        let framed = frame(&entry);
        if let Err(e) = self.file.write_all(&framed).and_then(|()| self.file.sync_data()) {
            self.torn = true;
            let why = format!("{}: {e}: the span isn't kept", self.path.display());
            return Err(match self.cut_back() {
                Ok(()) => why,
                Err(cut) => format!("{why}; {cut}"),
            });
        }
        self.whole += framed.len() as u64;
        self.keep(blocks).map_err(|root| format!("two accounts of block {} differ", short(&root)))
    }

    /// Cuts the file back to its last whole entry, and syncs it, after a
    /// write that failed; nothing while none has.
    fn cut_back(&mut self) -> Result<(), String> {
        if !self.torn {
            return Ok(());
        }
        OpenOptions::new()
            .write(true)
            .open(&self.path)
            .and_then(|f| f.set_len(self.whole).and_then(|()| f.sync_all()))
            .map_err(|e| format!("{} not cut back to byte {}: {e}", self.path.display(), self.whole))?;
        self.torn = false;
        Ok(())
    }

    /// Keeps the span `blocks`, read or written: a block not held is
    /// added, and one held already with its records unread takes this
    /// account's. `Err` names the first block this account gives with
    /// another slot, parent or records than the one held, which from then
    /// on ends every read that passes it.
    fn keep(&mut self, blocks: Vec<Block>) -> Result<(), B32> {
        if let Some((from, to)) = ends(&blocks) {
            self.spans.insert((from.1, to.1));
        }
        let mut first = None;
        for b in blocks {
            let root = b.root;
            let same = match self.blocks.entry(root) {
                Entry::Vacant(v) => {
                    v.insert(b);
                    true
                }
                Entry::Occupied(mut o) => {
                    let held = o.get_mut();
                    (held.slot, held.parent) == (b.slot, b.parent)
                        && match b.records {
                            None => true,
                            Some(r) if held.records.is_none() => {
                                held.records = Some(r);
                                true
                            }
                            Some(r) => held.records.as_ref() == Some(&r),
                        }
                }
            };
            if !same {
                self.differs.insert(root);
                first.get_or_insert(root);
            }
        }
        match first {
            None => Ok(()),
            Some(root) => Err(root),
        }
    }

    /// What the file covers from slot `s0` through the finalized block
    /// `base`, as (slot, root): every block from the first at or after
    /// `s0` must be held, each the child of the one before it, the first
    /// the child of a block below `s0`, and no two accounts of one differ.
    /// The blocks are cut at the first whose records weren't read
    /// ([`Covered::stop`]). Empty while `base` is below `s0`. Anything less
    /// is no coverage, and says why.
    pub fn chain(&self, base: (u64, B32), s0: u64) -> Result<Covered<'_>, NoCoverage> {
        let (blocks, _) = self.walk(base, s0)?;
        Ok(read_part(blocks))
    }

    /// What the service is given of the finalized chain through `base`, the
    /// finalized block, as (slot, root): the records of the blocks after
    /// `after`, the last block it took, each mapped to the crate's record,
    /// in chain order and each block's in the order of its transactions.
    /// With `after` none, as at the service's start and after a restart,
    /// from the first block at or after `s0`, the term's start slot, the
    /// file's coverage from there checked as [`Lists::chain`] checks it;
    /// else back to `after` itself, which must be on the way. A block the
    /// file doesn't hold on the way gives no read at all, so the service
    /// reads from the same `after` again, and past it once the file holds
    /// the block. Whole blocks only, and at most [`MOST_RECORDS`] records:
    /// `through` is `base`, or the block before the first that would pass
    /// that many, wasn't read or holds a record that doesn't map
    /// ([`list_body`]). With no block given `through` is none, which the
    /// service takes as nothing read. The second part says why it stops
    /// short of `base`, but for the count.
    pub fn final_lists(&self, base: (u64, B32), s0: u64, after: Option<(u64, B32)>) -> Given {
        let walked = match after {
            None => self.walk(base, s0).map(|(blocks, _)| blocks).map_err(|e| e.to_string()),
            Some(mark) => match self.walk(base, mark.0.saturating_add(1)) {
                Ok((blocks, end)) if end == mark => Ok(blocks),
                Ok(_) => Err(format!("the block last taken, at slot {}, isn't on the way", mark.0)),
                Err(e) => Err(e.to_string()),
            },
        };
        let mut given = ListRecords { after, through: None, records: Vec::new() };
        let blocks = match walked {
            Ok(blocks) => blocks,
            Err(why) => return (given, Some(why)),
        };
        let Covered { blocks, stop } = read_part(blocks);
        for b in blocks {
            let records = b.records.as_deref().unwrap_or_default();
            if given.records.len() + records.len() > MOST_RECORDS {
                let why = given.through.is_none().then(|| over(b.slot, &b.root, records.len()));
                return (given, why);
            }
            match records_at(b.slot, records) {
                Ok(mapped) => given.records.extend(mapped),
                Err(e) => return (given, Some(format!("the block at slot {}, {}: {e}", b.slot, short(&b.root)))),
            }
            given.through = Some((b.slot, b.root));
        }
        (given, stop.map(|(slot, root)| format!("the block at slot {slot}, {}, isn't read", short(&root))))
    }

    /// The blocks from the first at or after slot `from` through `base`, in
    /// chain order, each held at its slot, the child of the one before it
    /// and none of them one two accounts differ on; and where the walk
    /// ended: the first one's parent, below `from`, or `base` itself while
    /// it is below `from`. Slot 0 is the anchor's, which holds no
    /// transaction.
    fn walk(&self, base: (u64, B32), from: u64) -> Result<(Vec<&Block>, (u64, B32)), NoCoverage> {
        let mut blocks = Vec::new();
        let mut at = base;
        while at.0 >= from.max(1) {
            if self.differs.contains(&at.1) {
                return Err(NoCoverage::Differs(at.1));
            }
            let block =
                self.blocks.get(&at.1).filter(|b| b.slot == at.0 && b.parent.0 < b.slot).ok_or(NoCoverage::Gap(at))?;
            blocks.push(block);
            at = block.parent;
        }
        blocks.reverse();
        Ok((blocks, at))
    }
}

/// `blocks` cut at the first whose records weren't read, and that block,
/// as (slot, root), where there is one.
fn read_part(mut blocks: Vec<&Block>) -> Covered<'_> {
    let unread = blocks.iter().position(|b| b.records.is_none());
    let stop = unread.and_then(|i| blocks.get(i)).map(|b| (b.slot, b.root));
    if let Some(i) = unread {
        blocks.truncate(i);
    }
    Covered { blocks, stop }
}

/// A span's first block's parent and its last block, as (slot, root),
/// when its blocks link: each the child of the one before it, at a later
/// slot. `None` for none, or for blocks that don't link.
fn ends(blocks: &[Block]) -> Option<((u64, B32), (u64, B32))> {
    let (first, last) = (blocks.first()?, blocks.last()?);
    let linked = blocks.iter().all(|b| b.parent.0 < b.slot)
        && blocks.windows(2).all(|w| matches!(w, [a, b] if b.parent == (a.slot, a.root)));
    linked.then_some((first.parent, (last.slot, last.root)))
}

/// The first 8 bytes of `root`, in hex.
fn short(root: &B32) -> String {
    root.get(..8).map(hex).unwrap_or_default()
}

/// The index port with the capture around it: each finalize's blocks are
/// read and kept before `inner` hears of it, and every call is handed on.
pub struct ListsIndex {
    inner: Box<dyn IndexPort<DiskChain>>,
    lists: Arc<Mutex<Lists>>,
    /// The record reader; with none, every block is kept unread.
    extract: Option<Extract>,
    /// Said once each for each new reason: why a block's records last
    /// couldn't be read, and why a finalize's span last wasn't kept.
    said_unread: Option<String>,
    said_kept: Option<String>,
}

impl ListsIndex {
    pub fn new(inner: Box<dyn IndexPort<DiskChain>>, lists: Arc<Mutex<Lists>>, extract: Option<Extract>) -> ListsIndex {
        ListsIndex { inner, lists, extract, said_unread: None, said_kept: None }
    }

    /// Reads the blocks from the finalized one's child to `to` and appends
    /// their span. Why a block's records can't be read, and why a span
    /// isn't kept, are each said once for each new reason of its kind; it
    /// gives how many lines it said.
    fn capture(&mut self, chain: &DiskChain, to: &B32) -> u32 {
        let mut said = 0;
        let kept = span_of(chain, to, self.extract.as_ref()).and_then(|(blocks, unread)| {
            if let Some((slot, why)) = unread {
                let line = format!(
                    "champion keys: the block at slot {slot} ends what is read of CHAMPION_LIST, its records \
                     and every later block's in the span kept unread: {why}"
                );
                said += u32::from(say(&mut self.said_unread, why, line));
            }
            self.lists.lock().unwrap_or_else(|e| e.into_inner()).append(blocks)
        });
        if let Err(why) = kept {
            let line = format!("champion keys: a finalize's CHAMPION_LIST records aren't kept: {why}");
            said += u32::from(say(&mut self.said_kept, why, line));
        }
        said
    }
}

impl IndexPort<DiskChain> for ListsIndex {
    fn kept(&mut self, chain: &DiskChain, root: &B32) {
        self.inner.kept(chain, root);
    }

    /// The span kept on disk first: the engine commits the finalize only
    /// after this returns.
    fn finalizing(&mut self, chain: &DiskChain, to: &B32) {
        self.capture(chain, to);
        self.inner.finalizing(chain, to);
    }

    fn finalized(&mut self, chain: &DiskChain, f: &Finalization) {
        self.inner.finalized(chain, f);
    }

    fn ran(&mut self, from_ms: u64, to_ms: u64) {
        self.inner.ran(from_ms, to_ms);
    }
}

/// Says `line` unless `key` was the last thing said of its kind, kept in
/// `said`; whether it said it.
fn say(said: &mut Option<String>, key: String, line: String) -> bool {
    if said.as_deref() == Some(key.as_str()) {
        return false;
    }
    tracing::warn!("{line}");
    *said = Some(key);
    true
}

/// The index port a node runs while its champion service does: `inner`
/// with the capture around it, each block read by the reader of the file's
/// champion ([`records_of`]).
pub fn index(inner: Box<dyn IndexPort<DiskChain>>, lists: Arc<Mutex<Lists>>) -> Box<dyn IndexPort<DiskChain>> {
    let champion = lists.lock().unwrap_or_else(|e| e.into_inner()).champion;
    Box::new(ListsIndex::new(inner, lists, Some(reader(champion))))
}

/// A finalize's span as [`span_of`] reads it: its blocks, and the slot of
/// the first one whose records can't be read, with why.
type Span = (Vec<Block>, Option<(u64, String)>);

/// The span the finalize to `to` makes: each block from the finalized
/// one's child through `to`, its records read by `extract` from its bytes
/// in the store and its results in the tree. Empty when `to` is the
/// finalized block. With no `extract` no block is read. From the first
/// block whose records can't be read no block's are; that block's slot
/// and why come back with the span.
fn span_of(chain: &DiskChain, to: &B32, extract: Option<&Extract>) -> Result<Span, String> {
    let tree = chain.tree();
    let base = tree.base();
    let path = tree.branch(to).map_err(|e| format!("the blocks to {}: {e:?}", short(to)))?;
    let mut parent = (base.slot, base.root);
    let mut unread = None;
    let mut out = Vec::with_capacity(path.len());
    for root in path {
        let Some(held) = tree.get(&root) else {
            return Err(format!("block {} on the way isn't held", short(&root)));
        };
        let slot = held.record.slot;
        let records = match extract.filter(|_| unread.is_none()) {
            Some(extract) => match read_block(chain, &root, slot, &held.applied.results, extract) {
                Ok(found) => Some(found),
                Err(why) => {
                    unread = Some((slot, why));
                    None
                }
            },
            None => None,
        };
        out.push(Block { slot, root, parent, records });
        parent = (slot, root);
    }
    Ok((out, unread))
}

/// The records `extract` reads of the block `root` at `slot`, from its
/// bytes in the store and its `results` in the tree.
fn read_block(
    chain: &DiskChain,
    root: &B32,
    slot: u64,
    results: &[TxResult],
    extract: &Extract,
) -> Result<Vec<Captured>, String> {
    match chain.store().block_bytes(root) {
        Ok(Some(bytes)) => extract(slot, root, &bytes, results),
        Ok(None) => Err("the store holds no bytes for it".to_string()),
        Err(e) => Err(format!("the store: {e:?}")),
    }
}

/// The record reader for the champion `champion` ([`records_of`]).
pub fn reader(champion: B32) -> Extract {
    Box::new(move |_, _, bytes, results| records_of(&champion, bytes, results))
}

/// The champion `champion`'s records in a block, from its bytes and its
/// results, in the order of its transactions: of each CHAMPION_LIST of
/// opVersion 1 that names the champion and ran with result code 0, its
/// place among the block's TXS items and its body's bytes. Another
/// operation, another champion's list and a list the chain refused (any
/// other code) are passed over. `Err` says why the block can't be read:
/// its bytes aren't a block, its TXS items and its results differ in
/// number, an item doesn't decode, a CHAMPION_LIST is of another
/// opVersion or its body doesn't read, or one of the champion's lists has
/// another transaction ID than its result or doesn't map to the crate's
/// body (`list_of`).
pub fn records_of(champion: &B32, bytes: &[u8], results: &[TxResult]) -> Result<Vec<Captured>, String> {
    let block = chain_block::codec::Block::decode(bytes).map_err(|e| format!("its bytes aren't a block: {e:?}"))?;
    let items = block.body.section(SEC_TXS).map(|s| s.items.as_slice()).unwrap_or_default();
    if items.len() != results.len() {
        return Err(format!("{} transactions and {} results", items.len(), results.len()));
    }
    let mut out = Vec::new();
    for (i, (item, result)) in items.iter().zip(results).enumerate() {
        let tx = SignedTx::decode(item).map_err(|e| format!("transaction {i} doesn't decode: {e}"))?;
        if tx.op_type != code::CHAMPION_LIST {
            continue;
        }
        if tx.op_version != LIST_VERSION {
            return Err(format!("transaction {i} is a CHAMPION_LIST of opVersion {}", tx.op_version));
        }
        let Some(Op::ChampionList(list)) = Op::from_value(tx.op_type, &tx.body) else {
            return Err(format!("transaction {i}'s CHAMPION_LIST body doesn't read"));
        };
        if list.champion != *champion {
            continue;
        }
        let id = tx.tx_id().map_err(|e| format!("transaction {i}'s ID: {e}"))?;
        if id != result.tx_id {
            return Err(format!("transaction {i}'s ID isn't its result's"));
        }
        if result.code != 0 {
            continue;
        }
        list_of(&list).map_err(|e| format!("transaction {i}: {e}"))?;
        let body = tx.body_bytes().map_err(|e| format!("transaction {i}'s body: {e}"))?;
        let index = u32::try_from(i).map_err(|_| format!("transaction {i} is past u32"))?;
        out.push(Captured { index, body });
    }
    Ok(out)
}

/// The crate's body of a kept record's `bytes`, the chain's CHAMPION_LIST
/// body of opVersion 1 (`list_of`); `Err` for bytes that don't decode as
/// one, or don't map.
pub fn list_body(bytes: &[u8]) -> Result<ListBody, String> {
    let decoded = decode_body_bytes(code::CHAMPION_LIST, LIST_VERSION, bytes);
    let value = decoded.map_err(|c| format!("its body doesn't decode: 0x{c:04X}"))?;
    match Op::from_value(code::CHAMPION_LIST, &value) {
        Some(Op::ChampionList(list)) => list_of(&list),
        _ => Err("its body isn't a CHAMPION_LIST's".to_string()),
    }
}

/// The crate's body of the chain's list `o`: every field but `senderDay`
/// and `senderIndex`, which name its sender; `Err` for a step other than 1
/// or 2 ([`Step::from_code`]) or a signature of other than 96 bytes, which
/// the chain's step 6 refuses.
fn list_of(o: &ChampionList) -> Result<ListBody, String> {
    let step = Step::from_code(o.step).ok_or_else(|| format!("step {} is neither 1 nor 2", o.step))?;
    let n = o.signature.len();
    let signature = <[u8; 96]>::try_from(o.signature.as_slice()).map_err(|_| format!("a signature of {n} bytes"))?;
    Ok(ListBody {
        champion: o.champion,
        term: o.term,
        seat_table: o.seat_table,
        attempt: o.attempt,
        step,
        turn: o.turn,
        digest: o.digest,
        mark: o.mark,
        seats: o.seats.clone(),
        out: o.out.clone(),
        endorsers: o.endorsers.clone(),
        signature,
    })
}

/// The chain's list of the crate's `body`, whose sender is the entry
/// `sender_index` of day `sender_day`'s roster: `list_of`'s inverse, every
/// field, with the step as its code and the signature as the chain's bytes.
pub fn chain_list(body: &ListBody, sender_day: u32, sender_index: u32) -> ChampionList {
    ChampionList {
        champion: body.champion,
        term: body.term,
        seat_table: body.seat_table,
        attempt: body.attempt,
        step: body.step.code(),
        turn: body.turn,
        digest: body.digest,
        mark: body.mark,
        sender_day,
        sender_index,
        seats: body.seats.clone(),
        out: body.out.clone(),
        endorsers: body.endorsers.clone(),
        signature: body.signature.to_vec(),
    }
}

/// The crate's records of a block's `records` at `slot`, in order; `Err`
/// for the first whose body doesn't map ([`list_body`]).
fn records_at(slot: u64, records: &[Captured]) -> Result<Vec<ListRecord>, String> {
    records.iter().map(|c| list_body(&c.body).map(|body| ListRecord { slot, index: c.index, body })).collect()
}

/// Why a read ends before the block at `slot`, `root`: its `n` records
/// would take it past [`MOST_RECORDS`].
fn over(slot: u64, root: &B32, n: usize) -> String {
    format!("the block at slot {slot}, {}, holds {n} records, over {MOST_RECORDS}", short(root))
}

/// The champion's records landed above the finalized block, read from the
/// engine's tree at each reading ([`Landed::snapshot`]). What it read of a
/// block is kept while the block stays on the head's branch, so each block
/// there is read once.
pub struct Landed {
    /// The record reader.
    extract: Extract,
    /// What it read of the head's branch at the last snapshot, by root.
    read: HashMap<B32, Vec<Captured>>,
}

impl Landed {
    pub fn new(extract: Extract) -> Landed {
        Landed { extract, read: HashMap::new() }
    }

    /// The records of the blocks after the finalized one through `head`,
    /// all of them each time, in chain order and each block's in the order
    /// of its transactions: `after` the finalized block, and `through` the
    /// last block given, the finalized one with none above it. Whole blocks
    /// only, and at most [`MOST_RECORDS`] records: it ends before a block
    /// that would pass that many, isn't held, can't be read or holds a
    /// record that doesn't map, and the second part says why, but for the
    /// count after a first block.
    pub fn snapshot(&mut self, chain: &DiskChain, head: &B32) -> Given {
        let tree = chain.tree();
        let finalized = (tree.base().slot, tree.base().root);
        let mut out = ListRecords { after: Some(finalized), through: Some(finalized), records: Vec::new() };
        let path = match tree.branch(head) {
            Ok(path) => path,
            Err(e) => return (out, Some(format!("the blocks to the head {}: {e:?}", short(head)))),
        };
        let mut kept = HashMap::with_capacity(path.len());
        let mut why = None;
        for root in path {
            let Some(held) = tree.get(&root) else {
                why = Some(format!("block {} on the way isn't held", short(&root)));
                break;
            };
            let slot = held.record.slot;
            let read = match self.read.remove(&root) {
                Some(read) => read,
                None => match read_block(chain, &root, slot, &held.applied.results, &self.extract) {
                    Ok(read) => read,
                    Err(e) => {
                        why = Some(format!("the block at slot {slot}, {}, isn't read: {e}", short(&root)));
                        break;
                    }
                },
            };
            let records = match records_at(slot, &read) {
                Ok(records) => records,
                Err(e) => {
                    why = Some(format!("the block at slot {slot}, {}: {e}", short(&root)));
                    break;
                }
            };
            kept.insert(root, read);
            if out.records.len() + records.len() > MOST_RECORDS {
                why = (out.through == Some(finalized)).then(|| over(slot, &root, records.len()));
                break;
            }
            out.records.extend(records);
            out.through = Some((slot, root));
        }
        self.read = kept;
        (out, why)
    }
}

/// The head entry: the file's form, and the chain's and the champion's
/// IDs.
fn head(network_id: &B32, champion: &B32) -> Vec<u8> {
    let mut out = Vec::with_capacity(66);
    out.push(HEAD);
    out.push(VERSION);
    out.extend_from_slice(network_id);
    out.extend_from_slice(champion);
    out
}

/// An entry as written: its sealed length, then it sealed.
fn frame(entry: &[u8]) -> Vec<u8> {
    let sealed = seal(entry);
    let mut out = Vec::with_capacity(4 + sealed.len());
    out.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
    out.extend_from_slice(&sealed);
    out
}

/// The entries of `bytes` that read, in order, each with the offset just
/// past it, up to the first that doesn't: one cut short, too long, or
/// whose checksum fails.
fn entries(bytes: &[u8]) -> Vec<(&[u8], usize)> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(len) = bytes.get(at..at + 4) {
        let Ok(len) = <[u8; 4]>::try_from(len) else { break };
        let n = u32::from_be_bytes(len) as usize;
        if n > MAX_ENTRY + 32 {
            break;
        }
        let Some(sealed) = bytes.get(at + 4..at + 4 + n) else { break };
        let Some(entry) = unseal(sealed) else { break };
        at += 4 + n;
        out.push((entry, at));
    }
    out
}

/// A span's entry: the block it starts from, then each block's slot and
/// root, and its records, or a zero byte for none read.
fn encode_span(from: (u64, B32), blocks: &[Block]) -> Vec<u8> {
    let mut out = vec![SPAN];
    let point = |out: &mut Vec<u8>, (slot, root): (u64, B32)| {
        out.extend_from_slice(&slot.to_be_bytes());
        out.extend_from_slice(&root);
    };
    point(&mut out, from);
    out.extend_from_slice(&(blocks.len() as u32).to_be_bytes());
    for b in blocks {
        point(&mut out, (b.slot, b.root));
        match &b.records {
            None => out.push(0),
            Some(records) => {
                out.push(1);
                out.extend_from_slice(&(records.len() as u32).to_be_bytes());
                for r in records {
                    out.extend_from_slice(&r.index.to_be_bytes());
                    out.extend_from_slice(&(r.body.len() as u32).to_be_bytes());
                    out.extend_from_slice(&r.body);
                }
            }
        }
    }
    out
}

/// The span `entry` holds, its blocks linked, or `None` for anything
/// else.
fn decode_span(entry: &[u8]) -> Option<Vec<Block>> {
    let mut r = Reader(entry);
    if r.u8()? != SPAN {
        return None;
    }
    let mut parent = r.point()?;
    let n = r.u32()?;
    if n == 0 {
        return None;
    }
    let mut blocks = Vec::new();
    for _ in 0..n {
        let (slot, root) = r.point()?;
        if slot <= parent.0 {
            return None;
        }
        let records = match r.u8()? {
            0 => None,
            1 => {
                let count = r.u32()?;
                let mut records = Vec::new();
                for _ in 0..count {
                    let index = r.u32()?;
                    let len = r.u32()? as usize;
                    records.push(Captured { index, body: r.take(len)?.to_vec() });
                }
                Some(records)
            }
            _ => return None,
        };
        blocks.push(Block { slot, root, parent, records });
        parent = (slot, root);
    }
    r.0.is_empty().then_some(blocks)
}

/// Big-endian reads over an entry.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4).and_then(|b| b.try_into().ok()).map(u32::from_be_bytes)
    }

    fn point(&mut self) -> Option<(u64, B32)> {
        let slot = self.take(8).and_then(|b| b.try_into().ok()).map(u64::from_be_bytes)?;
        let root = self.take(32).and_then(|b| b.try_into().ok())?;
        Some((slot, root))
    }
}

/// Syncs a folder, so a file's new name in it survives a power cut. On
/// Unix only: the standard library opens no folder for syncing elsewhere.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_block::testing::{genesis, list_tx, sched, Body, Chain as TestChain, Keyed, Owned, LIST_CHAMPION};
    use chain_node::driver::clock::Time;
    use chain_node::driver::inbox::{Caps, Peer, Received};
    use chain_node::driver::run::Pass;
    use chain_node::driver::{Core, Open, Ports, ScheduleClock};
    use chain_node::engine::daily::GivenDays;
    use chain_node::engine::Engine;
    use chain_node::sm::forkchoice::SlotClock;
    use chain_node::store::disk::DiskStore;
    use chain_tx::champion_keys::ChampionRelease;
    use chain_tx::header::TxHeader;

    const NET: B32 = [7; 32];
    const CHAMPION: B32 = [5; 32];

    /// A folder of its own for each test, empty.
    fn fresh(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("node-champion-lists-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    /// The test spans' block at slot `n`.
    fn r(n: u64) -> B32 {
        let mut b = [1; 32];
        b[..8].copy_from_slice(&n.to_be_bytes());
        b
    }

    fn rec(slot: u64) -> Captured {
        Captured { index: 0, body: slot.to_be_bytes().to_vec() }
    }

    /// The span of the blocks at `slots`, in order, the first the child of
    /// the block at `from`, each with a record.
    fn run(from: u64, slots: &[u64]) -> Vec<Block> {
        let mut parent = (from, r(from));
        let mut out = Vec::new();
        for &slot in slots {
            out.push(Block { slot, root: r(slot), parent, records: Some(vec![rec(slot)]) });
            parent = (slot, r(slot));
        }
        out
    }

    /// The span of the one block at `to`, the child of the one at `from`.
    fn span(from: u64, to: u64) -> Vec<Block> {
        run(from, &[to])
    }

    fn open(dir: &Path) -> Lists {
        Lists::open(dir, &NET, &CHAMPION).unwrap()
    }

    /// The slots of the blocks covered, which must be.
    fn slots(chain: Result<Covered<'_>, NoCoverage>) -> Vec<u64> {
        chain.unwrap().blocks.iter().map(|b| b.slot).collect()
    }

    /// The spans the file holds, read as they are, the head left out.
    fn spans_in(dir: &Path) -> Vec<Vec<Block>> {
        let bytes = fs::read(dir.join(FILE)).unwrap_or_default();
        entries(&bytes).iter().skip(1).filter_map(|(e, _)| decode_span(e)).collect()
    }

    fn spans_in_aside(dir: &Path) -> Vec<Vec<Block>> {
        let bytes = fs::read(dir.join(ASIDE)).unwrap_or_default();
        entries(&bytes).iter().skip(1).filter_map(|(e, _)| decode_span(e)).collect()
    }

    /// The bytes of the chain's list `list`'s body, as the reader keeps
    /// them.
    fn bytes_of(list: ChampionList) -> Vec<u8> {
        let body = Op::ChampionList(Box::new(list)).to_value();
        let tx = SignedTx {
            network_id: NET,
            header: TxHeader::default(),
            op_type: code::CHAMPION_LIST,
            op_version: 1,
            body,
            signatures: Vec::new(),
        };
        tx.body_bytes().unwrap()
    }

    /// The bytes of a CHAMPION_LIST body of the champion, a first list in
    /// turn `turn`, as the reader keeps them.
    fn list_bytes(turn: u32) -> Vec<u8> {
        bytes_of(ChampionList {
            champion: CHAMPION,
            term: 1,
            seat_table: [2; 32],
            step: 1,
            turn,
            digest: [3; 32],
            sender_day: 9,
            sender_index: 4,
            seats: vec![1],
            out: vec![1],
            endorsers: vec![1],
            signature: vec![6; 96],
            ..ChampionList::default()
        })
    }

    /// The turn of the list `i` of the block at `slot`.
    fn turn_at(slot: u64, i: u32) -> u32 {
        slot as u32 * 1_000 + i
    }

    /// The `n` lists of the block at `slot`, as the reader keeps them.
    fn lists_of(slot: u64, n: u32) -> Vec<Captured> {
        (0..n).map(|i| Captured { index: i, body: list_bytes(turn_at(slot, i)) }).collect()
    }

    /// The span of the blocks at `slots`, in order, the first the child of
    /// the block at `from`, each with `n` lists.
    fn listed(from: u64, slots: &[u64], n: u32) -> Vec<Block> {
        let mut blocks = run(from, slots);
        for b in &mut blocks {
            b.records = Some(lists_of(b.slot, n));
        }
        blocks
    }

    /// The crate's records of `listed`'s blocks at `slots`, `n` each.
    fn want(slots: &[u64], n: u32) -> Vec<ListRecord> {
        let mut out = Vec::new();
        for &slot in slots {
            for c in lists_of(slot, n) {
                out.push(ListRecord { slot, index: c.index, body: list_body(&c.body).unwrap() });
            }
        }
        out
    }

    /// The spans written survive a restart: reopened mid-term, the file
    /// still holds every block from the term's start, and the service
    /// takes part. Must-fail: keep a span in memory only, and the
    /// reopened file has a gap.
    #[test]
    fn a_capture_reopened_mid_term_still_covers_the_term() {
        let dir = fresh("reopen");
        {
            let mut l = open(&dir);
            for (a, b) in [(0, 10), (10, 20), (20, 30)] {
                l.append(span(a, b)).unwrap();
            }
        }
        let l = open(&dir);
        assert_eq!(slots(l.chain((30, r(30)), 15)), vec![20, 30], "from the first block at or after slot 15");
        assert_eq!(slots(l.chain((30, r(30)), 5)), vec![10, 20, 30]);
        let chain = l.chain((30, r(30)), 5).unwrap();
        assert_eq!(
            chain.blocks.iter().map(|b| b.records.clone()).collect::<Vec<_>>(),
            vec![Some(vec![rec(10)]), Some(vec![rec(20)]), Some(vec![rec(30)])]
        );
        assert_eq!(chain.stop, None);
        assert_eq!(
            l.chain((3, r(3)), 5),
            Ok(Covered { blocks: vec![], stop: None }),
            "the finalized block before the term's start: nothing yet"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A crash after a finalize's span is on disk and before the engine
    /// commits it: the restart may finalize to a block between, then to
    /// the first target or past it. Its spans overlap the first, each
    /// block in two the same, so the file covers the term, then and after
    /// a restart. Must-fail: count a block held already as differing even
    /// when the same, or keep spans by their last block alone with a
    /// second one from another block as differing; either way the
    /// restart's spans end reads.
    #[test]
    fn a_restart_that_finalizes_to_other_blocks_still_covers_the_term() {
        let dir = fresh("replay");
        // The span to 30 on disk; the engine never commits it.
        open(&dir).append(run(0, &[10, 20, 30])).unwrap();
        let mut l = open(&dir);
        // The restart finalizes from 0 again: to 20, then to 30.
        l.append(run(0, &[10, 20])).unwrap();
        l.append(run(20, &[30])).unwrap();
        assert_eq!(slots(l.chain((30, r(30)), 5)), vec![10, 20, 30]);
        // Another crash, after the span to 50: the next restart finalizes
        // to 40, then past 50.
        l.append(run(30, &[40, 50])).unwrap();
        drop(l);
        let mut l = open(&dir);
        l.append(run(30, &[40])).unwrap();
        l.append(run(40, &[50, 60])).unwrap();
        assert_eq!(slots(l.chain((60, r(60)), 5)), vec![10, 20, 30, 40, 50, 60]);
        drop(l);
        let l = open(&dir);
        assert_eq!(slots(l.chain((60, r(60)), 5)), vec![10, 20, 30, 40, 50, 60], "after a restart");
        assert_eq!(spans_in(&dir).len(), 6, "each finalize's span, once");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A write a crash tore is cut off at the reopen, the entries before
    /// it kept, and the next write goes after them.
    #[test]
    fn a_torn_last_entry_is_cut_and_the_rest_kept() {
        let dir = fresh("torn");
        {
            let mut l = open(&dir);
            l.append(span(0, 10)).unwrap();
            l.append(span(10, 20)).unwrap();
        }
        let path = dir.join(FILE);
        let len = fs::metadata(&path).unwrap().len();
        let torn = frame(&encode_span((20, r(20)), &span(20, 30)));
        OpenOptions::new().append(true).open(&path).unwrap().write_all(&torn[..torn.len() / 2]).unwrap();
        let mut l = open(&dir);
        assert_eq!(fs::metadata(&path).unwrap().len(), len, "cut back to the last whole entry");
        assert_eq!(slots(l.chain((20, r(20)), 5)), vec![10, 20]);
        l.append(span(20, 30)).unwrap();
        drop(l);
        assert_eq!(slots(open(&dir).chain((30, r(30)), 5)), vec![10, 20, 30]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// An entry whose checksum fails ends what is read: the file is cut
    /// there, and a read that needs a block after it has no coverage.
    /// Must-fail: take an entry's bytes without checking its sum, and the
    /// changed span reads, so the term is covered.
    #[test]
    fn a_bad_checksum_is_no_coverage() {
        let dir = fresh("checksum");
        {
            let mut l = open(&dir);
            for (a, b) in [(0, 10), (10, 20), (20, 30)] {
                l.append(span(a, b)).unwrap();
            }
        }
        let path = dir.join(FILE);
        let mut bytes = fs::read(&path).unwrap();
        let ends: Vec<usize> = entries(&bytes).iter().map(|(_, end)| *end).collect();
        // The last byte of the second span's record body, before its sum.
        bytes[ends[2] - 33] ^= 1;
        fs::write(&path, &bytes).unwrap();
        let l = open(&dir);
        assert_eq!(l.chain((30, r(30)), 5), Err(NoCoverage::Gap((30, r(30)))));
        assert_eq!(fs::metadata(&path).unwrap().len() as usize, ends[1], "cut at the entry that doesn't read");
        assert_eq!(slots(l.chain((10, r(10)), 5)), vec![10], "what is before it still reads");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A capture that starts after the term's start slot covers no read
    /// from it, though it covers a later start. Must-fail: end the walk
    /// at a block the file doesn't hold instead of calling it a gap, and
    /// the late capture covers the term.
    #[test]
    fn a_capture_that_starts_after_the_terms_start_is_no_coverage() {
        let dir = fresh("late");
        let mut l = open(&dir);
        l.append(span(40, 50)).unwrap();
        l.append(span(50, 60)).unwrap();
        assert_eq!(slots(l.chain((60, r(60)), 45)), vec![50, 60], "it starts below 45");
        assert_eq!(l.chain((60, r(60)), 30), Err(NoCoverage::Gap((40, r(40)))), "no block at slot 40");
        let _ = fs::remove_dir_all(&dir);
    }

    /// No file, and a block missing between two spans, are no coverage.
    #[test]
    fn no_file_and_a_gap_are_no_coverage() {
        let dir = fresh("gap");
        let mut l = open(&dir);
        assert_eq!(l.chain((30, r(30)), 5), Err(NoCoverage::Gap((30, r(30)))), "a new file");
        l.append(span(0, 10)).unwrap();
        l.append(span(20, 30)).unwrap();
        assert_eq!(l.chain((30, r(30)), 5), Err(NoCoverage::Gap((20, r(20)))));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A span written twice, as a restart's finalize writes it again, is
    /// kept once, and an account of a block with its records unread takes
    /// nothing from one with them; a block given with other records ends
    /// every read that passes it, after a restart too, and only those.
    /// Must-fail: take a second account of a block whatever its records,
    /// and the differing span is kept; or end every read once any block
    /// differs, and a read that doesn't pass it ends too.
    #[test]
    fn a_span_written_twice_is_kept_once_and_a_different_one_ends_reads() {
        let dir = fresh("twice");
        let path = dir.join(FILE);
        let mut l = open(&dir);
        l.append(span(0, 10)).unwrap();
        let len = fs::metadata(&path).unwrap().len();
        l.append(span(0, 10)).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), len, "not written again");
        let mut unread = span(0, 10);
        unread[0].records = None;
        l.append(unread).unwrap();
        assert_eq!(l.chain((10, r(10)), 5).unwrap().blocks[0].records, Some(vec![rec(10)]), "still read");
        let mut other = span(0, 10);
        other[0].records = Some(Vec::new());
        assert!(l.append(other).is_err());
        assert_eq!(l.chain((10, r(10)), 5), Err(NoCoverage::Differs(r(10))));
        l.append(span(10, 20)).unwrap();
        assert_eq!(l.chain((20, r(20)), 5), Err(NoCoverage::Differs(r(10))), "a read that passes it");
        assert_eq!(slots(l.chain((20, r(20)), 15)), vec![20], "a read that doesn't");
        drop(l);
        let l = open(&dir);
        assert_eq!(l.chain((10, r(10)), 5), Err(NoCoverage::Differs(r(10))), "after a restart");
        assert_eq!(slots(l.chain((20, r(20)), 15)), vec![20], "after a restart, a read that doesn't");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file of another chain is set aside whole and a new one started.
    #[test]
    fn another_chains_file_is_set_aside() {
        let dir = fresh("aside");
        open(&dir).append(span(0, 10)).unwrap();
        let l = Lists::open(&dir, &[8; 32], &CHAMPION).unwrap();
        assert_eq!(l.chain((10, r(10)), 5), Err(NoCoverage::Gap((10, r(10)))), "its spans aren't read");
        assert_eq!(spans_in_aside(&dir), vec![span(0, 10)]);
        assert!(spans_in(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file of another champion, or of another form, is set aside whole
    /// too. Must-fail: leave the champion out of the head, and another
    /// champion's spans are read; or read a head without its form byte,
    /// and a later form's spans are read.
    #[test]
    fn a_file_of_another_champion_or_form_is_set_aside() {
        let dir = fresh("champion");
        open(&dir).append(span(0, 10)).unwrap();
        let l = Lists::open(&dir, &NET, &[6; 32]).unwrap();
        assert_eq!(l.chain((10, r(10)), 5), Err(NoCoverage::Gap((10, r(10)))), "another champion's");
        assert_eq!(spans_in_aside(&dir), vec![span(0, 10)]);
        drop(l);
        // A file of a later form: its head's second byte.
        let mut h = head(&NET, &CHAMPION);
        h[1] = VERSION + 1;
        let mut bytes = frame(&h);
        bytes.extend(frame(&encode_span((0, r(0)), &span(0, 10))));
        fs::write(dir.join(FILE), &bytes).unwrap();
        let l = open(&dir);
        assert_eq!(l.chain((10, r(10)), 5), Err(NoCoverage::Gap((10, r(10)))), "another form's");
        assert_eq!(spans_in_aside(&dir), vec![span(0, 10)]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A read ends at the block before the first whose records weren't
    /// read, and says where. Must-fail: give every block, the unread
    /// among the read, and no stop.
    #[test]
    fn a_read_ends_at_the_block_before_the_first_unread_one() {
        let dir = fresh("cut");
        let mut l = open(&dir);
        let mut blocks = run(0, &[10, 20, 30]);
        blocks[1].records = None;
        l.append(blocks).unwrap();
        let c = l.chain((30, r(30)), 5).unwrap();
        assert_eq!(c.blocks.iter().map(|b| b.slot).collect::<Vec<_>>(), vec![10]);
        assert_eq!(c.stop, Some((20, r(20))));
        let c = l.chain((30, r(30)), 25).unwrap();
        assert_eq!((c.blocks.iter().map(|b| b.slot).collect::<Vec<_>>(), c.stop), (vec![30], None), "after it");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A write that fails keeps nothing of its span, on disk or in the
    /// map: what it left past the last whole entry is cut off, a read
    /// over its blocks finds a gap, a term that starts after them is
    /// covered, and the writes after it go on. Must-fail: write no more
    /// after a failed write, and the next span isn't kept; or keep the
    /// span though its write failed, and the term over it reads; or
    /// leave what the write left, and the file keeps it.
    #[test]
    fn a_failed_write_leaves_a_gap_and_later_spans_are_kept() {
        let dir = fresh("failed");
        let path = dir.join(FILE);
        let mut l = open(&dir);
        l.append(span(0, 10)).unwrap();
        let len = fs::metadata(&path).unwrap().len();
        // A handle that can't write: the next write fails. The bytes past
        // the last whole entry stand for what a write that fails partway
        // leaves.
        let good = std::mem::replace(&mut l.file, File::open(&path).unwrap());
        OpenOptions::new().append(true).open(&path).unwrap().write_all(&[1, 2, 3]).unwrap();
        assert!(l.append(span(10, 20)).is_err());
        assert_eq!(fs::metadata(&path).unwrap().len(), len, "cut back to the last whole entry");
        l.file = good;
        l.append(span(20, 30)).unwrap();
        assert_eq!(l.chain((30, r(30)), 5), Err(NoCoverage::Gap((20, r(20)))), "a term over it");
        assert_eq!(slots(l.chain((30, r(30)), 25)), vec![30], "a term that starts after it");
        drop(l);
        let l = open(&dir);
        assert_eq!(l.chain((30, r(30)), 5), Err(NoCoverage::Gap((20, r(20)))), "after a restart");
        assert_eq!(slots(l.chain((30, r(30)), 25)), vec![30], "after a restart");
        assert_eq!(spans_in(&dir), vec![span(0, 10), span(20, 30)]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// What a failed write left on disk is cut off before the next write,
    /// so the spans after it read back. Must-fail: never cut back, and
    /// the next reopen ends at the torn bytes.
    #[test]
    fn a_torn_write_is_cut_back_before_the_next_one() {
        let dir = fresh("cutback");
        let path = dir.join(FILE);
        let mut l = open(&dir);
        l.append(span(0, 10)).unwrap();
        // A write that failed halfway: half its frame on disk.
        let torn = frame(&encode_span((10, r(10)), &span(10, 20)));
        OpenOptions::new().append(true).open(&path).unwrap().write_all(&torn[..torn.len() / 2]).unwrap();
        l.torn = true;
        l.append(span(20, 30)).unwrap();
        drop(l);
        let l = open(&dir);
        assert_eq!(slots(l.chain((30, r(30)), 25)), vec![30], "the span after it reads back");
        assert_eq!(spans_in(&dir), vec![span(0, 10), span(20, 30)]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A span over the entry limit isn't written or kept: a gap, and the
    /// spans after it are kept. Must-fail: write it whatever its size.
    #[test]
    fn an_oversized_span_is_not_kept() {
        let dir = fresh("oversized");
        let path = dir.join(FILE);
        let mut l = open(&dir);
        let len = fs::metadata(&path).unwrap().len();
        l.max_entry = 16;
        assert!(l.append(span(0, 10)).is_err());
        assert_eq!(fs::metadata(&path).unwrap().len(), len, "not written");
        assert_eq!(l.chain((10, r(10)), 5), Err(NoCoverage::Gap((10, r(10)))));
        l.max_entry = MAX_ENTRY;
        l.append(span(10, 20)).unwrap();
        assert_eq!(slots(l.chain((20, r(20)), 15)), vec![20]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// An account that read a block's records fills one that didn't: a
    /// span with a block unread, then the same span read, reads through
    /// it, before and after a reopen. Must-fail: keep the unread account,
    /// and the read still ends at that block.
    #[test]
    fn an_account_that_read_a_block_fills_one_that_didnt() {
        let dir = fresh("fill");
        let mut l = open(&dir);
        let mut unread = span(0, 10);
        unread[0].records = None;
        l.append(unread).unwrap();
        assert_eq!(l.chain((10, r(10)), 5).map(|c| c.stop), Ok(Some((10, r(10)))), "unread");
        l.append(span(0, 10)).unwrap();
        let read = |l: &Lists| l.chain((10, r(10)), 5).map(|c| (c.blocks.len(), c.stop));
        assert_eq!(read(&l), Ok((1, None)));
        drop(l);
        assert_eq!(read(&open(&dir)), Ok((1, None)), "after a reopen");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A cut back that fails keeps the file marked torn, so the next write
    /// cuts it back first and the spans after it read back. Must-fail:
    /// clear the mark before the cut back, and what the failed write left
    /// stays, so the reopen ends there.
    #[test]
    fn a_failed_cut_back_is_tried_again_before_the_next_write() {
        let dir = fresh("cutfails");
        let path = dir.join(FILE);
        let mut l = open(&dir);
        l.append(span(0, 10)).unwrap();
        let len = fs::metadata(&path).unwrap().len();
        // A handle that can't write, and a path in a folder that isn't
        // there: the write fails, and so does its cut back. The bytes past
        // the last whole entry stand for what the write left.
        let good = std::mem::replace(&mut l.file, File::open(&path).unwrap());
        let real = std::mem::replace(&mut l.path, dir.join("missing").join(FILE));
        OpenOptions::new().append(true).open(&path).unwrap().write_all(&[1, 2, 3]).unwrap();
        assert!(l.append(span(10, 20)).is_err());
        assert_eq!(fs::metadata(&path).unwrap().len(), len + 3, "not cut back");
        (l.file, l.path) = (good, real);
        l.append(span(20, 30)).unwrap();
        drop(l);
        let l = open(&dir);
        assert_eq!(slots(l.chain((30, r(30)), 25)), vec![30], "the span after it reads back");
        assert_eq!(spans_in(&dir), vec![span(0, 10), span(20, 30)]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file of the form before the reader, which kept every block
    /// unread, is set aside whole and a new one started. Must-fail: keep
    /// the form, and the old file's blocks are read on, unread.
    #[test]
    fn a_file_of_the_form_before_the_reader_is_set_aside() {
        let dir = fresh("form1");
        let mut h = head(&NET, &CHAMPION);
        h[1] = 1;
        let mut unread = span(0, 10);
        unread[0].records = None;
        let mut bytes = frame(&h);
        bytes.extend(frame(&encode_span((0, r(0)), &unread)));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(FILE), &bytes).unwrap();
        let l = open(&dir);
        assert_eq!(l.chain((10, r(10)), 5), Err(NoCoverage::Gap((10, r(10)))), "its spans aren't read");
        assert_eq!(spans_in_aside(&dir), vec![unread]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The service is given the records of the finalized blocks after the
    /// last one it took, through the finalized block, and from the term's
    /// start while it took none; nothing when it took the finalized block,
    /// or before the term starts.
    #[test]
    fn the_service_is_given_the_records_after_its_mark_through_the_finalized_block() {
        let dir = fresh("given");
        let mut l = open(&dir);
        l.append(listed(0, &[10, 20], 2)).unwrap();
        l.append(listed(20, &[30], 2)).unwrap();
        let base = (30, r(30));
        let given = |after, through: Option<u64>, slots: &[u64]| -> Given {
            (ListRecords { after, through: through.map(|s| (s, r(s))), records: want(slots, 2) }, None)
        };
        assert_eq!(l.final_lists(base, 5, None), given(None, Some(30), &[10, 20, 30]));
        assert_eq!(l.final_lists(base, 15, None), given(None, Some(30), &[20, 30]), "from the term's start");
        assert_eq!(l.final_lists(base, 5, Some((10, r(10)))), given(Some((10, r(10))), Some(30), &[20, 30]));
        assert_eq!(l.final_lists((20, r(20)), 5, Some((10, r(10)))), given(Some((10, r(10))), Some(20), &[20]));
        assert_eq!(l.final_lists(base, 5, Some(base)), given(Some(base), None, &[]), "all taken");
        assert_eq!(l.final_lists((3, r(3)), 5, None), given(None, None, &[]), "the term hasn't started");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A last block taken that isn't on the finalized chain's way gives no
    /// read, and says so. Must-fail: take the walk's end whatever it is,
    /// and the blocks after a block of another chain are given.
    #[test]
    fn a_mark_off_the_finalized_chain_gives_nothing() {
        let dir = fresh("offchain");
        let mut l = open(&dir);
        l.append(listed(0, &[10, 20, 30], 1)).unwrap();
        let (given, why) = l.final_lists((30, r(30)), 5, Some((10, [9; 32])));
        assert_eq!(given, ListRecords { after: Some((10, [9; 32])), through: None, records: Vec::new() });
        assert!(why.is_some());
        let (given, why) = l.final_lists((30, r(30)), 5, Some((15, r(15))));
        assert_eq!((given.through, given.records.len()), (None, 0), "no block at slot 15 on the way");
        assert!(why.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A read ends on a whole block at most 256 records in, and the next
    /// read, after its last block, gives the rest; a block of more than 256
    /// gives nothing, and says so. Must-fail: give every block whatever
    /// the count, and the first read holds 300.
    #[test]
    fn a_read_ends_on_a_whole_block_at_256_records() {
        let dir = fresh("most");
        let mut l = open(&dir);
        l.append(listed(0, &[10, 20, 30], 100)).unwrap();
        let base = (30, r(30));
        let (first, why) = l.final_lists(base, 5, None);
        assert_eq!((first.through, first.records.len(), why), (Some((20, r(20))), 200, None));
        assert_eq!(first.records, want(&[10, 20], 100));
        let (next, why) = l.final_lists(base, 5, first.through);
        assert_eq!((next.after, next.through, why), (Some((20, r(20))), Some(base), None));
        assert_eq!(next.records, want(&[30], 100));
        l.append(listed(30, &[40], 257)).unwrap();
        let (big, why) = l.final_lists((40, r(40)), 5, Some(base));
        assert_eq!((big.through, big.records.len()), (None, 0));
        assert!(why.is_some_and(|w| w.contains("holds 257 records")));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A block whose records weren't read ends the read at the block
    /// before it, and says so; a block the file doesn't hold on the way
    /// gives no read at all, as the walk back from the finalized block
    /// can't pass it. Must-fail: end the walk at a block the file doesn't
    /// hold, and the block after the gap is given.
    #[test]
    fn an_unread_block_ends_the_read_and_a_gap_gives_none() {
        let dir = fresh("stopgap");
        let mut l = open(&dir);
        let mut blocks = listed(0, &[10, 20, 30], 1);
        blocks[1].records = None;
        l.append(blocks).unwrap();
        let (given, why) = l.final_lists((30, r(30)), 5, None);
        assert_eq!((given.through, given.records), (Some((10, r(10))), want(&[10], 1)));
        assert!(why.is_some_and(|w| w.contains("slot 20")));
        let gap = fresh("batchgap");
        let mut g = open(&gap);
        g.append(listed(0, &[10], 1)).unwrap();
        g.append(listed(20, &[30], 1)).unwrap();
        let (given, why) = g.final_lists((30, r(30)), 5, None);
        assert_eq!(given, ListRecords::default());
        assert!(why.is_some_and(|w| w.contains("no block held at slot 20")));
        let (given, _) = g.final_lists((30, r(30)), 5, Some((10, r(10))));
        assert_eq!((given.through, given.records.len()), (None, 0), "from a block taken before the gap");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&gap);
    }

    /// A gap after the last block taken gives no read, so the service takes
    /// nothing and keeps its mark. Once the file holds the missing block,
    /// the next read from the same mark gives every block after it, and so
    /// does a reopen.
    #[test]
    fn a_gap_that_fills_gives_the_read_from_the_same_mark() {
        let dir = fresh("gapfills");
        let mut l = open(&dir);
        l.append(listed(0, &[10], 1)).unwrap();
        l.append(listed(20, &[30], 1)).unwrap();
        let (base, mark) = ((30, r(30)), Some((10, r(10))));
        let (given, why) = l.final_lists(base, 5, mark);
        assert_eq!(given, ListRecords { after: mark, through: None, records: Vec::new() });
        assert!(why.is_some_and(|w| w.contains("no block held at slot 20")));
        l.append(listed(10, &[20], 1)).unwrap();
        let filled = ListRecords { after: mark, through: Some(base), records: want(&[20, 30], 1) };
        assert_eq!(l.final_lists(base, 5, mark), (filled, None));
        drop(l);
        assert_eq!(open(&dir).final_lists(base, 5, mark).0.records, want(&[20, 30], 1), "after a reopen");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A capture that starts after the term's start slot gives no read
    /// from the term's start, and says why, though it gives one from a
    /// later start. Must-fail: end the walk at a block the file doesn't
    /// hold, and the blocks after the capture's start are given.
    #[test]
    fn a_capture_after_the_terms_start_gives_no_read_from_it() {
        let dir = fresh("latebatch");
        let mut l = open(&dir);
        l.append(listed(40, &[50, 60], 1)).unwrap();
        let (given, why) = l.final_lists((60, r(60)), 30, None);
        assert_eq!(given, ListRecords::default());
        assert!(why.is_some_and(|w| w.contains("no block held at slot 40")));
        assert_eq!(l.final_lists((60, r(60)), 45, None).0.records, want(&[50, 60], 1), "a start after it");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Two nodes fed the same blocks, one finalizing every 20 slots and one
    /// in one step after a stall, give the service the same reads, from
    /// the term's start and after each block taken.
    #[test]
    fn two_nodes_give_the_same_reads() {
        let (a_dir, b_dir) = (fresh("node-a"), fresh("node-b"));
        let (mut a, mut b) = (open(&a_dir), open(&b_dir));
        for (from, to) in [(0, [10, 20]), (20, [30, 40]), (40, [50, 60])] {
            a.append(listed(from, &to, 100)).unwrap();
        }
        b.append(listed(0, &[10, 20, 30, 40, 50, 60], 100)).unwrap();
        let base = (60, r(60));
        let mut after = None;
        for _ in 0..3 {
            let read = a.final_lists(base, 5, after);
            assert_eq!(read, b.final_lists(base, 5, after));
            after = read.0.through;
        }
        assert_eq!(after, Some(base));
        let _ = fs::remove_dir_all(&a_dir);
        let _ = fs::remove_dir_all(&b_dir);
    }

    /// The reads given before a restart are given again after it, from the
    /// term's start, the file reopened: a node that ran from before the
    /// term's start takes part again.
    #[test]
    fn a_restart_gives_the_same_reads_from_the_terms_start() {
        let dir = fresh("rereads");
        let base = (60, r(60));
        let reads = |l: &Lists| {
            let (mut out, mut after) = (Vec::new(), None);
            loop {
                let read = l.final_lists(base, 5, after);
                if read.0.through.is_none() {
                    break;
                }
                after = read.0.through;
                out.push(read);
            }
            out
        };
        let mut l = open(&dir);
        l.append(listed(0, &[10, 20, 30], 100)).unwrap();
        l.append(listed(30, &[40, 50, 60], 100)).unwrap();
        let before = reads(&l);
        assert_eq!(before.len(), 3);
        drop(l);
        assert_eq!(reads(&open(&dir)), before);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A clock a test fixes, trusted.
    struct At(u64);

    impl Time for At {
        fn now_ms(&self) -> u64 {
            self.0
        }
        fn may_sign(&self) -> bool {
            true
        }
    }

    /// A driver over a store in `dir` holding chain-block's test blocks at
    /// slots 1 to `n` above the anchor, kept and none finalized, and the
    /// blocks.
    fn held(dir: &Path, n: u64) -> (Core<DiskChain>, Vec<Owned>) {
        let s = sched(vec![]);
        let anchor = genesis(&s);
        let mut t = TestChain::anchored(s.clone(), genesis(&s));
        let mut blocks = Vec::new();
        for slot in 1..=n {
            let b = t.build(slot, Body::default());
            t.apply(&b);
            blocks.push(b);
        }
        fs::create_dir_all(dir).unwrap();
        let store = DiskStore::open(dir).unwrap();
        let e = Engine::from_anchor(store, &anchor, s.clone(), Arc::new(Keyed), Arc::new(GivenDays::new())).unwrap();
        let clock = ScheduleClock::new(Arc::new(s)).unwrap();
        let now = clock.slot_start(n + 1) + 1;
        let mut c = Core::new(
            e,
            anchor.root,
            Open::default(),
            clock.clone(),
            Arc::new(At(now)),
            Ports::default(),
            Caps::default(),
        );
        for b in &blocks {
            let received_ms = clock.slot_start(b.block.header.slot);
            c.inboxes()
                .blocks
                .push(Peer::Net("peer".into()), Received { bytes: b.block.encode(), received_ms, ticket: None });
        }
        c.pass();
        for b in &blocks {
            assert!(c.chain().tree().get(&b.root()).is_some(), "block {} held", b.block.header.slot);
        }
        (c, blocks)
    }

    /// The port within: it reads the file as it hears each finalizing call.
    struct OnDisk {
        dir: PathBuf,
        seen: Arc<Mutex<Vec<Vec<Vec<Block>>>>>,
    }

    impl IndexPort<DiskChain> for OnDisk {
        fn kept(&mut self, _: &DiskChain, _: &B32) {}
        fn finalizing(&mut self, _: &DiskChain, _: &B32) {
            self.seen.lock().unwrap().push(spans_in(&self.dir));
        }
        fn finalized(&mut self, _: &DiskChain, _: &Finalization) {}
        fn ran(&mut self, _: u64, _: u64) {}
    }

    /// Each block's one record: its slot as its body.
    fn one_each() -> Option<Extract> {
        Some(Box::new(|slot, _, _, _| Ok(vec![rec(slot)])))
    }

    /// The capture over the engine's own tree and store: the finalize's
    /// span, every block from the finalized one's child to the block
    /// finalized to, is on disk when the port within hears the call, so
    /// before the engine commits; a crash then leaves it in the file.
    /// Must-fail: capture at finalized instead, and neither the port
    /// within nor the reopened file sees the span.
    #[test]
    fn finalizing_keeps_the_span_on_disk_before_it_hands_on() {
        let dir = fresh("finalizing");
        let (c, blocks) = held(&dir.join("chain"), 3);
        let lists = Arc::new(Mutex::new(open(&dir.join("lists"))));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let inner = Box::new(OnDisk { dir: dir.join("lists"), seen: seen.clone() });
        let mut ix = ListsIndex::new(inner, lists.clone(), one_each());
        let base = c.chain().tree().base().root;
        let to = blocks[2].root();
        ix.finalizing(c.chain(), &to);
        let mut parent = (0, base);
        let mut want = Vec::new();
        for b in &blocks {
            let slot = b.block.header.slot;
            want.push(Block { slot, root: b.root(), parent, records: Some(vec![rec(slot)]) });
            parent = (slot, b.root());
        }
        assert_eq!(*seen.lock().unwrap(), vec![vec![want.clone()]], "on disk as the call is handed on");
        // A crash before the engine's finalize: nothing more runs.
        drop((ix, lists, c));
        assert_eq!(
            open(&dir.join("lists")).chain((3, to), 1),
            Ok(Covered { blocks: want.iter().collect(), stop: None })
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// The port a node runs reads each block with the reader of the file's
    /// champion: chain-block's test blocks hold no transaction, so each is
    /// kept read, with no record, and the term reads as covered with none.
    /// Must-fail: wire no reader, and every block is kept unread.
    #[test]
    fn the_node_reads_each_block_with_the_reader() {
        let dir = fresh("reader");
        let (c, blocks) = held(&dir.join("chain"), 3);
        let lists = Arc::new(Mutex::new(open(&dir.join("lists"))));
        let inner = Box::new(OnDisk { dir: dir.join("lists"), seen: Arc::new(Mutex::new(Vec::new())) });
        let mut ix = index(inner, lists.clone());
        let to = blocks[2].root();
        ix.finalizing(c.chain(), &to);
        let spans = spans_in(&dir.join("lists"));
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].iter().map(|b| b.records.clone()).collect::<Vec<_>>(), vec![Some(Vec::new()); 3]);
        let l = lists.lock().unwrap();
        assert_eq!(slots(l.chain((3, to), 1)), vec![1, 2, 3]);
        let all = ListRecords { after: None, through: Some((3, to)), records: Vec::new() };
        assert_eq!(l.final_lists((3, to), 1, None), (all, None));
        drop(l);
        drop((ix, c));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A block whose records can't be read is kept unread, and so is every
    /// later block of its span: the records before it kept, none at or
    /// after it. Must-fail: read on past it, and the block after it has
    /// its records.
    #[test]
    fn a_block_that_cant_be_read_is_the_spans_stop() {
        let dir = fresh("stop");
        let (c, blocks) = held(&dir.join("chain"), 3);
        let lists = Arc::new(Mutex::new(open(&dir.join("lists"))));
        let extract: Extract = Box::new(|slot, _, _, _| match slot {
            2 => Err("its records don't decode".into()),
            _ => Ok(Vec::new()),
        });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let inner = Box::new(OnDisk { dir: dir.join("lists"), seen });
        let mut ix = ListsIndex::new(inner, lists, Some(extract));
        ix.finalizing(c.chain(), &blocks[2].root());
        let spans = spans_in(&dir.join("lists"));
        assert_eq!(spans.len(), 1);
        let read: Vec<_> = spans[0].iter().map(|b| (b.slot, b.records.clone())).collect();
        assert_eq!(read, vec![(1, Some(Vec::new())), (2, None), (3, None)]);
        drop((ix, c));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A finalize to the finalized block itself, or to a block the tree
    /// doesn't hold, writes nothing, and the port within hears both.
    #[test]
    fn a_finalize_with_no_new_block_writes_nothing() {
        let dir = fresh("nothing");
        let (c, _) = held(&dir.join("chain"), 1);
        let lists = Arc::new(Mutex::new(open(&dir.join("lists"))));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let inner = Box::new(OnDisk { dir: dir.join("lists"), seen: seen.clone() });
        let mut ix = ListsIndex::new(inner, lists, one_each());
        let base = c.chain().tree().base().root;
        ix.finalizing(c.chain(), &base);
        ix.finalizing(c.chain(), &[9; 32]);
        assert_eq!(*seen.lock().unwrap(), vec![Vec::<Vec<Block>>::new(), Vec::new()]);
        drop((ix, c));
        let _ = fs::remove_dir_all(&dir);
    }

    /// `list_tx`'s list with its body changed by `change`: its wire bytes,
    /// its signature no longer its own, which the reader doesn't check.
    fn changed(tx: &[u8], change: impl FnOnce(&mut ChampionList)) -> Vec<u8> {
        let mut t = SignedTx::decode(tx).unwrap();
        let Some(Op::ChampionList(mut list)) = Op::from_value(t.op_type, &t.body) else { panic!("a list") };
        change(list.as_mut());
        t.body = Op::ChampionList(list).to_value();
        t.encode().unwrap()
    }

    /// A result of code `rc` for the transaction `tx`.
    fn result_of(tx: &[u8], rc: u16) -> TxResult {
        TxResult { tx_id: SignedTx::decode(tx).unwrap().tx_id().unwrap(), code: rc, ..TxResult::default() }
    }

    /// The transaction `tx`'s body's bytes, as the reader keeps them.
    fn body_of(tx: &[u8]) -> Vec<u8> {
        SignedTx::decode(tx).unwrap().body_bytes().unwrap()
    }

    /// Of a block's transactions the reader keeps, in order and each with
    /// its place, the champion's CHAMPION_LISTs that ran with code 0, their
    /// bodies as the chain encodes them, which map to the crate's body; it
    /// passes over a refused one, another champion's and another
    /// operation. Must-fail: keep a list whatever its code, and the refused
    /// one is kept.
    #[test]
    fn the_reader_keeps_the_champions_lists_that_ran() {
        let (mut chain, w) = TestChain::listing(2);
        let sent = list_tx(&w, 2, 4);
        let mut b = chain.build(4, Body { txs: vec![sent.clone()], ..Body::default() });
        let ran = chain.apply(&b);
        assert_eq!(ran.results.iter().map(|r| r.code).collect::<Vec<_>>(), vec![0], "the chain ran it");
        let refused = changed(&sent, |l| l.turn = 2);
        let other = changed(&sent, |l| l.champion = [0x5d; 32]);
        let mut release = SignedTx::decode(&sent).unwrap();
        release.op_type = code::CHAMPION_RELEASE;
        release.body = Op::ChampionRelease(ChampionRelease { champion: LIST_CHAMPION }).to_value();
        let release = release.encode().unwrap();
        let second = changed(&sent, |l| l.turn = 3);
        let mut results = ran.results.clone();
        for (tx, rc) in [(&refused, 0x315A), (&other, 0), (&release, 0), (&second, 0)] {
            b.section(SEC_TXS).push(tx.clone());
            results.push(result_of(tx, rc));
        }
        let kept = records_of(&LIST_CHAMPION, &b.block.encode(), &results).unwrap();
        let want = vec![Captured { index: 0, body: body_of(&sent) }, Captured { index: 4, body: body_of(&second) }];
        assert_eq!(kept, want);
        let body = ListBody {
            champion: LIST_CHAMPION,
            term: 0,
            seat_table: [0x22; 32],
            attempt: 1,
            step: Step::First,
            turn: 1,
            digest: [0x33; 32],
            mark: 0,
            seats: vec![0xff],
            out: vec![0x01],
            endorsers: vec![0xff],
            signature: [0xaa; 96],
        };
        assert_eq!(list_body(&kept[0].body), Ok(body));
    }

    /// A block whose transactions and results don't pair, in number or by
    /// a list's transaction ID, or whose bytes aren't a block, isn't read.
    /// Must-fail: take a list's result without checking its ID, and
    /// another transaction's result is read as the list's.
    #[test]
    fn a_block_whose_results_dont_pair_isnt_read() {
        let (mut chain, w) = TestChain::listing(2);
        let b = chain.build(4, Body { txs: vec![list_tx(&w, 2, 4)], ..Body::default() });
        let ran = chain.apply(&b);
        let bytes = b.block.encode();
        assert_eq!(records_of(&LIST_CHAMPION, &bytes, &ran.results).map(|r| r.len()), Ok(1));
        assert!(records_of(&LIST_CHAMPION, &bytes, &[]).is_err(), "a result short");
        let mut other = ran.results.clone();
        other[0].tx_id = [9; 32];
        assert!(records_of(&LIST_CHAMPION, &bytes, &other).is_err(), "another transaction's result");
        assert!(records_of(&LIST_CHAMPION, &bytes[1..], &ran.results).is_err(), "not a block");
    }

    /// The chain's list maps to the crate's body field by field, less the
    /// sender's day and index; a step other than 1 or 2, or a signature of
    /// other than 96 bytes, doesn't map.
    #[test]
    fn a_chain_list_maps_to_the_crates_body() {
        let want = ListBody {
            champion: CHAMPION,
            term: 1,
            seat_table: [2; 32],
            attempt: 0,
            step: Step::First,
            turn: 7,
            digest: [3; 32],
            mark: 0,
            seats: vec![1],
            out: vec![1],
            endorsers: vec![1],
            signature: [6; 96],
        };
        assert_eq!(list_body(&list_bytes(7)), Ok(want));
        let second = ChampionList { step: 2, mark: 1, signature: vec![6; 96], ..ChampionList::default() };
        assert_eq!(list_of(&second).map(|b| (b.step, b.mark)), Ok((Step::Second, 1)));
        assert!(list_of(&ChampionList { step: 3, ..second.clone() }).is_err());
        assert!(list_of(&ChampionList { signature: vec![6; 95], ..second }).is_err());
        assert!(list_body(&[1, 2, 3]).is_err(), "not a body");
    }

    /// Each block's one list, as `lists_of` makes it.
    fn a_list_each() -> Extract {
        Box::new(|slot, _, _, _| Ok(lists_of(slot, 1)))
    }

    /// The landed records are those of every block above the finalized one
    /// through the head, after the finalized block, all of them at each
    /// reading: a head that moves back, as a reorg to another branch does,
    /// gives the blocks to it alone. Must-fail: give only the blocks not
    /// given before, and the head moved back gives none.
    #[test]
    fn the_landed_records_are_read_whole_at_each_head() {
        let dir = fresh("landed");
        let (c, blocks) = held(&dir.join("chain"), 3);
        let base = c.chain().tree().base();
        let finalized = (base.slot, base.root);
        let mut landed = Landed::new(a_list_each());
        let to = |n: usize| Some((blocks[n].block.header.slot, blocks[n].root()));
        let read = |through, slots: &[u64]| -> Given {
            (ListRecords { after: Some(finalized), through, records: want(slots, 1) }, None)
        };
        assert_eq!(landed.snapshot(c.chain(), &blocks[2].root()), read(to(2), &[1, 2, 3]));
        assert_eq!(landed.snapshot(c.chain(), &blocks[1].root()), read(to(1), &[1, 2]), "the head moved back");
        assert_eq!(landed.snapshot(c.chain(), &finalized.1), read(Some(finalized), &[]), "none above");
        drop(c);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A block above the finalized one that can't be read ends the landed
    /// records at the block before it, and says why; one that would take
    /// them past 256 records ends them too, without a word.
    #[test]
    fn the_landed_records_end_before_a_block_that_cant_be_read() {
        let dir = fresh("landedstop");
        let (c, blocks) = held(&dir.join("chain"), 3);
        let extract: Extract = Box::new(|slot, _, _, _| match slot {
            2 => Err("its records don't decode".into()),
            _ => Ok(lists_of(slot, 1)),
        });
        let (read, why) = Landed::new(extract).snapshot(c.chain(), &blocks[2].root());
        assert_eq!((read.through, read.records), (Some((1, blocks[0].root())), want(&[1], 1)));
        assert!(why.is_some_and(|w| w.contains("don't decode")));
        let many: Extract = Box::new(|slot, _, _, _| Ok(lists_of(slot, 100)));
        let (read, why) = Landed::new(many).snapshot(c.chain(), &blocks[2].root());
        assert_eq!((read.through, read.records.len(), why), (Some((2, blocks[1].root())), 200, None));
        drop(c);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Each kind of failure, a block that can't be read and a span that
    /// isn't kept, is said once for each new reason, whatever the other
    /// kind said between. Must-fail: keep one key for both kinds, and the
    /// two reasons, said in turn, are said again at every finalize.
    #[test]
    fn each_kind_of_failure_is_said_once() {
        let dir = fresh("said");
        let (c, blocks) = held(&dir.join("chain"), 3);
        let lists = Arc::new(Mutex::new(open(&dir.join("lists"))));
        lists.lock().unwrap().max_entry = 16;
        let extract: Extract = Box::new(|slot, _, _, _| match slot {
            2 => Err("its records don't decode".into()),
            _ => Ok(Vec::new()),
        });
        let inner = Box::new(OnDisk { dir: dir.join("lists"), seen: Arc::new(Mutex::new(Vec::new())) });
        let mut ix = ListsIndex::new(inner, lists, Some(extract));
        let to = blocks[2].root();
        assert_eq!(ix.capture(c.chain(), &to), 2, "both kinds, the first time");
        assert_eq!(ix.capture(c.chain(), &to), 0, "neither again");
        drop((ix, c));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A list of the champion whose every field differs from the others of
    /// its type, at `step`, marked `mark`, with the holders out `out`.
    fn a_body(step: Step, mark: u8, out: &[u8]) -> ListBody {
        ListBody {
            champion: CHAMPION,
            term: 3,
            seat_table: [2; 32],
            attempt: 4,
            step,
            turn: 5,
            digest: [3; 32],
            mark,
            seats: vec![0xef, 0xf7],
            out: out.to_vec(),
            endorsers: vec![0x0b],
            signature: [6; 96],
        }
    }

    /// The chain's list of a body holds its step's code and the sender's
    /// day and index as given, and maps back to the body, at either step.
    /// Must-fail: read the seats from the out bitmap in `chain_list`, and
    /// the first list doesn't map back.
    #[test]
    fn a_body_maps_to_the_chains_list_and_back() {
        for b in [a_body(Step::First, 0, &[0, 2]), a_body(Step::Second, 1, &[])] {
            let list = chain_list(&b, 9, 7);
            assert_eq!((list.step, list.sender_day, list.sender_index), (b.step.code(), 9, 7), "the step and sender");
            assert_eq!(list_of(&list), Ok(b), "the body back");
        }
    }

    /// The chain's list of a body reads back from its body bytes, as the
    /// reader reads a record's (`list_body`), at either step.
    #[test]
    fn a_mapped_list_reads_back_from_its_bytes() {
        for b in [a_body(Step::First, 0, &[0, 2]), a_body(Step::Second, 1, &[])] {
            assert_eq!(list_body(&bytes_of(chain_list(&b, 9, 7))), Ok(b));
        }
    }
}
