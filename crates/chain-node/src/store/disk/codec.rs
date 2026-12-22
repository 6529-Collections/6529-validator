//! The bytes of the disk store's records and files. Every number is
//! big-endian, every list and byte string a uint32 count or length, then
//! its items. Each decoder takes all of its bytes, or gives `None`.

use chain_block::frame::Beside;
use chain_exec::consensus::RosterEntry;
use chain_exec::tdh::{Actor, Lists, TdhLeaf};
use chain_tx::codes::Reject;
use chain_tx::consensus::ChainCheckpoint;
use chain_tx::hash::{ListAcc, B32};
use chain_tx::schema::Reader;

use crate::sm::forkchoice::{Mark, Saved};
use crate::store::{AnchorRecord, BlockInfo, BlockRecord, InvalidRecord, TdhChunk, TdhList};

/// A record's bytes, built field by field.
#[derive(Default)]
pub(super) struct W(pub Vec<u8>);

impl W {
    pub fn u8(&mut self, v: u8) -> &mut W {
        self.0.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut W {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut W {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut W {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn raw(&mut self, b: &[u8]) -> &mut W {
        self.0.extend_from_slice(b);
        self
    }
    /// A count of items or bytes. Everything the store writes is far below
    /// 2^32: a block, a list or a log record.
    pub fn count(&mut self, n: usize) -> &mut W {
        self.u32(u32::try_from(n).expect("a count below 2^32"))
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut W {
        self.count(b.len()).raw(b)
    }
}

/// Reader's results as `Option`, its codes dropped: the store's files are
/// checksummed, so a decode that fails is damage whatever its kind.
pub(super) struct R<'a>(pub Reader<'a>);

impl<'a> R<'a> {
    pub fn new(b: &'a [u8]) -> R<'a> {
        R(Reader::new(b))
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.0.u8().ok()
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.0.u16().ok()
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.0.u32().ok()
    }
    pub fn u64(&mut self) -> Option<u64> {
        self.0.u64().ok()
    }
    pub fn b32(&mut self) -> Option<B32> {
        self.0.b32().ok()
    }
    pub fn fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.0.take(N).ok()?.try_into().ok()
    }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        self.0.take(n).ok()
    }
    /// A count no larger than what is left, each item taking at least
    /// `min` bytes: a damaged count never makes the reader allocate past
    /// its input.
    pub fn count(&mut self, min: usize) -> Option<usize> {
        let n = self.u32()? as usize;
        (n.checked_mul(min.max(1))? <= self.0.remaining()).then_some(n)
    }
    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.count(1)?;
        self.take(n)
    }
    /// Whether every byte was read.
    pub fn at_end(&self) -> bool {
        self.0.remaining() == 0
    }
    pub fn rest(&mut self) -> &'a [u8] {
        self.0.take(self.0.remaining()).expect("what is left")
    }
    pub fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    pub fn done(&self) -> Option<()> {
        self.0.finish().ok()
    }
}

/// `f` over all of `b`, nothing left.
pub(super) fn whole<'a, T>(b: &'a [u8], f: impl FnOnce(&mut R<'a>) -> Option<T>) -> Option<T> {
    let mut r = R::new(b);
    let v = f(&mut r)?;
    r.done()?;
    Some(v)
}

fn put_acc(w: &mut W, a: &ListAcc) {
    w.bytes(&a.encode());
}

fn get_acc(r: &mut R<'_>, class: &'static str) -> Option<ListAcc> {
    ListAcc::decode(class, r.bytes()?)
}

/// A Beside's first three lists, the form every release reads. Rule
/// version 13's `ethItemAcc` follows only where it holds a head (`put_eth`),
/// so a store with none keeps the form an older release reads.
fn put_beside(w: &mut W, b: &Beside) {
    put_acc(w, &b.history);
    put_acc(w, &b.tdh_export);
    w.raw(&b.tdh_export_hash);
}

/// A Beside of the first three lists; its `ethItemAcc` empty until
/// `get_eth` reads it.
fn get_beside(r: &mut R<'_>) -> Option<Beside> {
    let classes = Beside::new();
    Some(Beside {
        history: get_acc(r, classes.history.root_class())?,
        tdh_export: get_acc(r, classes.tdh_export.root_class())?,
        tdh_export_hash: r.b32()?,
        eth_items: classes.eth_items,
        outbox: classes.outbox,
    })
}

/// Rule version 13's `ethItemAcc` of a Beside.
fn put_eth(w: &mut W, b: &Beside) {
    put_acc(w, &b.eth_items);
}

fn get_eth(r: &mut R<'_>, b: &mut Beside) -> Option<()> {
    b.eth_items = get_acc(r, b.eth_items.root_class())?;
    Some(())
}

/// Rule version 18's outbox list of a Beside, after its `ethItemAcc`.
fn put_outbox(w: &mut W, b: &Beside) {
    put_acc(w, &b.outbox);
}

fn get_outbox(r: &mut R<'_>, b: &mut Beside) -> Option<()> {
    b.outbox = get_acc(r, b.outbox.root_class())?;
    Some(())
}

pub(super) fn put_record(w: &mut W, b: &BlockRecord) {
    w.raw(&b.root).raw(&b.parent).u64(b.slot).u64(b.height).u32(b.day);
    put_beside(w, &b.beside);
}

pub(super) fn get_record(r: &mut R<'_>) -> Option<BlockRecord> {
    Some(BlockRecord {
        root: r.b32()?,
        parent: r.b32()?,
        slot: r.u64()?,
        height: r.u64()?,
        day: r.u32()?,
        beside: get_beside(r)?,
    })
}

/// A block's info: a record less its Beside, what the index keeps.
pub(super) fn put_info(w: &mut W, b: &BlockInfo) {
    w.raw(&b.root).raw(&b.parent).u64(b.slot).u64(b.height).u32(b.day);
}

pub(super) fn get_info(r: &mut R<'_>) -> Option<BlockInfo> {
    Some(BlockInfo { root: r.b32()?, parent: r.b32()?, slot: r.u64()?, height: r.u64()?, day: r.u32()? })
}

pub(super) fn put_invalid(w: &mut W, b: &InvalidRecord) {
    w.raw(&b.root).raw(&b.parent).u64(b.slot).u32(b.day);
    match b.reject {
        None => w.u8(0),
        Some(x) => w.u8(1).u16(x.code).u32(x.detail),
    };
}

pub(super) fn get_invalid(r: &mut R<'_>) -> Option<InvalidRecord> {
    Some(InvalidRecord {
        root: r.b32()?,
        parent: r.b32()?,
        slot: r.u64()?,
        day: r.u32()?,
        reject: match r.u8()? {
            0 => None,
            1 => Some(Reject { code: r.u16()?, detail: r.u32()? }),
            _ => return None,
        },
    })
}

/// A segment's records (2.8's verdicts beside each block's bytes). A
/// valid block's record holds its Beside's four frontiers, far larger than
/// the others; a segment is read one record at a time, so it stays unboxed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub(super) enum Seg {
    /// A valid block's record, then its bytes to the payload's end.
    Valid { record: BlockRecord, bytes: Vec<u8> },
    /// A root that execution made invalid, with no bytes.
    Invalid(InvalidRecord),
    /// The day's seal: the segment's length before it, and keccak-256 of
    /// those bytes.
    Seal { len: u64, hash: B32 },
}

const VALID: u8 = 1;
const INVALID: u8 = 2;
const SEAL: u8 = 3;
/// A valid block whose Beside holds committed Ethereum heads (rule version
/// 13): its record, then the `ethItemAcc` frontier, then its bytes.
const VALID_ETH: u8 = 4;
/// A valid block whose Beside holds outbox entries (rule version 18): its
/// record, the `ethItemAcc` frontier, the outbox's, then its bytes.
const VALID_OUTBOX: u8 = 5;

/// A seal record's payload length, so its framed length is fixed.
pub(super) const SEAL_PAYLOAD: usize = 1 + 8 + 32;

impl Seg {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::default();
        match self {
            Seg::Valid { record, bytes } if !record.beside.outbox.is_empty() => {
                w.u8(VALID_OUTBOX);
                put_record(&mut w, record);
                put_eth(&mut w, &record.beside);
                put_outbox(&mut w, &record.beside);
                w.raw(bytes);
            }
            Seg::Valid { record, bytes } if record.beside.eth_items.is_empty() => {
                w.u8(VALID);
                put_record(&mut w, record);
                w.raw(bytes);
            }
            Seg::Valid { record, bytes } => {
                w.u8(VALID_ETH);
                put_record(&mut w, record);
                put_eth(&mut w, &record.beside);
                w.raw(bytes);
            }
            Seg::Invalid(rec) => {
                w.u8(INVALID);
                put_invalid(&mut w, rec);
            }
            Seg::Seal { len, hash } => {
                w.u8(SEAL).u64(*len).raw(hash);
            }
        }
        w.0
    }

    pub fn decode(b: &[u8]) -> Option<Seg> {
        let mut r = R::new(b);
        let seg = match r.u8()? {
            VALID => Seg::Valid { record: get_record(&mut r)?, bytes: r.rest().to_vec() },
            VALID_ETH => {
                let mut record = get_record(&mut r)?;
                get_eth(&mut r, &mut record.beside)?;
                Seg::Valid { record, bytes: r.rest().to_vec() }
            }
            VALID_OUTBOX => {
                let mut record = get_record(&mut r)?;
                get_eth(&mut r, &mut record.beside)?;
                get_outbox(&mut r, &mut record.beside)?;
                Seg::Valid { record, bytes: r.rest().to_vec() }
            }
            INVALID => Seg::Invalid(get_invalid(&mut r)?),
            SEAL => Seg::Seal { len: r.u64()?, hash: r.b32()? },
            _ => return None,
        };
        r.done()?;
        Some(seg)
    }
}

/// The index's entries: each segment record but the bytes and the Beside,
/// with where it sits in its segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Entry {
    /// A valid block's info at `offset`, its segment record ending at
    /// `end`. Its Beside is read from the segment record, so the index
    /// stays small and open reads it fast.
    Valid {
        offset: u64,
        end: u64,
        info: BlockInfo,
    },
    Invalid {
        offset: u64,
        end: u64,
        record: InvalidRecord,
    },
    Seal {
        day: u32,
        len: u64,
        hash: B32,
    },
}

impl Entry {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::default();
        match self {
            Entry::Valid { offset, end, info } => {
                w.u8(VALID).u64(*offset).u64(*end);
                put_info(&mut w, info);
            }
            Entry::Invalid { offset, end, record } => {
                w.u8(INVALID).u64(*offset).u64(*end);
                put_invalid(&mut w, record);
            }
            Entry::Seal { day, len, hash } => {
                w.u8(SEAL).u32(*day).u64(*len).raw(hash);
            }
        }
        w.0
    }

    pub fn decode(b: &[u8]) -> Option<Entry> {
        whole(b, |r| {
            Some(match r.u8()? {
                VALID => Entry::Valid { offset: r.u64()?, end: r.u64()?, info: get_info(r)? },
                INVALID => Entry::Invalid { offset: r.u64()?, end: r.u64()?, record: get_invalid(r)? },
                SEAL => Entry::Seal { day: r.u32()?, len: r.u64()?, hash: r.b32()? },
                _ => return None,
            })
        })
    }

    /// The UTC day whose segment the entry is of.
    pub fn day(&self) -> u32 {
        match self {
            Entry::Valid { info, .. } => info.day,
            Entry::Invalid { record, .. } => record.day,
            Entry::Seal { day, .. } => *day,
        }
    }
}

pub(super) fn anchor_bytes(a: &AnchorRecord) -> Vec<u8> {
    let mut w = W::default();
    w.raw(&a.chain_activation_id).raw(&a.root).raw(&a.genesis_files_root);
    w.0
}

pub(super) fn anchor_of(b: &[u8]) -> Option<AnchorRecord> {
    whole(b, |r| Some(AnchorRecord { chain_activation_id: r.b32()?, root: r.b32()?, genesis_files_root: r.b32()? }))
}

/// The intent written before each commit of the finalized state: the
/// block's height, its root and its parent's, and both blocks' Besides,
/// the parent's absent for the anchor's commit. So the finalized block's
/// Beside, which a restart's replay reads, has a copy beside its segment
/// record's, whichever of the two the state holds after a crash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Intent {
    pub height: u64,
    pub root: B32,
    pub parent: B32,
    pub beside: Beside,
    pub parent_beside: Option<Beside>,
}

pub(super) fn intent_bytes(i: &Intent) -> Vec<u8> {
    let mut w = W::default();
    w.u64(i.height).raw(&i.root).raw(&i.parent);
    put_beside(&mut w, &i.beside);
    match &i.parent_beside {
        None => w.u8(0),
        Some(b) => {
            w.u8(1);
            put_beside(&mut w, b);
            &mut w
        }
    };
    // Rule version 13: both `ethItemAcc` frontiers at the end, once either
    // holds a head; an intent with none keeps the older form.
    let parent_eth = i.parent_beside.as_ref().is_some_and(|b| !b.eth_items.is_empty());
    // Rule version 18: both outbox frontiers after them, once either holds
    // an entry (the `ethItemAcc` frontiers then written too).
    let outbox = !i.beside.outbox.is_empty() || i.parent_beside.as_ref().is_some_and(|b| !b.outbox.is_empty());
    if !i.beside.eth_items.is_empty() || parent_eth || outbox {
        put_eth(&mut w, &i.beside);
        if let Some(b) = &i.parent_beside {
            put_eth(&mut w, b);
        }
    }
    if outbox {
        put_outbox(&mut w, &i.beside);
        if let Some(b) = &i.parent_beside {
            put_outbox(&mut w, b);
        }
    }
    w.0
}

pub(super) fn intent_of(b: &[u8]) -> Option<Intent> {
    whole(b, |r| {
        let (height, root, parent, beside) = (r.u64()?, r.b32()?, r.b32()?, get_beside(r)?);
        let mut parent_beside = match r.u8()? {
            0 => None,
            1 => Some(get_beside(r)?),
            _ => return None,
        };
        let mut beside = beside;
        if !r.at_end() {
            get_eth(r, &mut beside)?;
            if let Some(b) = parent_beside.as_mut() {
                get_eth(r, b)?;
            }
        }
        if !r.at_end() {
            get_outbox(r, &mut beside)?;
            if let Some(b) = parent_beside.as_mut() {
                get_outbox(r, b)?;
            }
        }
        Some(Intent { height, root, parent, beside, parent_beside })
    })
}

/// A roster entry's bytes: keyId, pubkey, account, weight, first, active.
const ENTRY_LEN: usize = 32 + 48 + 32 + 8 + 1 + 1;

pub(super) fn roster_bytes(entries: &[RosterEntry]) -> Vec<u8> {
    let mut w = W(Vec::with_capacity(4 + ENTRY_LEN * entries.len()));
    w.count(entries.len());
    for e in entries {
        w.raw(&e.key_id).raw(&e.pubkey).raw(&e.account).u64(e.weight).u8(e.first as u8).u8(e.active as u8);
    }
    w.0
}

pub(super) fn roster_of(b: &[u8]) -> Option<Vec<RosterEntry>> {
    whole(b, |r| {
        let n = r.count(ENTRY_LEN)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(RosterEntry {
                key_id: r.b32()?,
                pubkey: r.fixed()?,
                account: r.b32()?,
                weight: r.u64()?,
                first: r.bool()?,
                active: r.bool()?,
            });
        }
        Some(out)
    })
}

fn put_addrs(w: &mut W, a: &[[u8; 20]]) {
    w.count(a.len());
    for x in a {
        w.raw(x);
    }
}

fn get_addrs(r: &mut R<'_>) -> Option<Vec<[u8; 20]>> {
    let n = r.count(20)?;
    (0..n).map(|_| r.fixed()).collect()
}

/// A TDH day log's first record: each list's chunk size and length, then
/// where each chunk's record starts, the lists in `TdhList::ALL`'s order
/// and each list's chunks in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct TdhMeta {
    pub sizes: [u32; 4],
    pub lens: [u32; 4],
    pub offsets: Vec<u64>,
}

impl TdhMeta {
    /// The chunks list `l` (its index in `TdhList::ALL`) takes.
    pub fn chunks(&self, l: usize) -> u64 {
        u64::from(self.lens[l]).div_ceil(u64::from(self.sizes[l]))
    }

    /// Chunk `i` of list `l`: its index among all the chunks, and its
    /// entries; `None` past the list's end.
    pub fn place(&self, l: usize, i: u32) -> Option<(usize, usize)> {
        if u64::from(i) >= self.chunks(l) {
            return None;
        }
        let before: u64 = (0..l).map(|k| self.chunks(k)).sum();
        let (len, size) = (u64::from(self.lens[l]), u64::from(self.sizes[l]));
        let from = u64::from(i) * size;
        Some(((before + u64::from(i)) as usize, (len - from).min(size) as usize))
    }

    /// The bytes of a meta that names `chunks` chunks.
    pub fn len_for(chunks: usize) -> usize {
        16 + 16 + 4 + 8 * chunks
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = W::default();
        for v in self.sizes.iter().chain(&self.lens) {
            w.u32(*v);
        }
        w.count(self.offsets.len());
        for o in &self.offsets {
            w.u64(*o);
        }
        w.0
    }

    /// The meta, its offsets as many as its lengths and sizes take.
    pub fn decode(b: &[u8]) -> Option<TdhMeta> {
        whole(b, |r| {
            let mut v = [0u32; 8];
            for x in &mut v {
                *x = r.u32()?;
            }
            let (sizes, lens): ([u32; 4], [u32; 4]) = (v[..4].try_into().ok()?, v[4..].try_into().ok()?);
            if sizes.contains(&0) {
                return None;
            }
            let n = r.count(8)?;
            let offsets = (0..n).map(|_| r.u64()).collect::<Option<Vec<_>>>()?;
            let m = TdhMeta { sizes, lens, offsets };
            ((0..4).map(|l| m.chunks(l)).sum::<u64>() == n as u64).then_some(m)
        })
    }
}

/// A TDH chunk's record: its list's byte, its index, then entries
/// `from..to` of the list as a counted list. A wallet is P28 4.3's leaf, 69
/// bytes; an actor its wallet, registrations and two address lists.
pub(super) fn tdh_chunk_bytes(lists: &Lists, list: TdhList, i: u32, from: usize, to: usize) -> Vec<u8> {
    let mut w = W::default();
    w.u8(list as u8).u32(i).count(to - from);
    match list {
        TdhList::Wallets => {
            for x in &lists.leaves[from..to] {
                w.raw(&x.wallet).raw(&x.cid).u64(x.identity_tdh).u64(x.wallet_tdh).u8(x.wallet_count);
            }
        }
        TdhList::Changes => {
            for x in &lists.changes[from..to] {
                w.raw(x);
            }
        }
        TdhList::Pairs => {
            for (lo, hi) in &lists.pairs[from..to] {
                w.raw(lo).raw(hi);
            }
        }
        TdhList::Actors => {
            for a in &lists.actors[from..to] {
                w.raw(&a.wallet).u32(a.registrations);
                put_addrs(&mut w, &a.registered_to);
                put_addrs(&mut w, &a.revoked_from);
            }
        }
    }
    w.0
}

/// The length of [`tdh_chunk_bytes`]'s bytes, without making them.
pub(super) fn tdh_chunk_len(lists: &Lists, list: TdhList, from: usize, to: usize) -> usize {
    let entries = match list {
        TdhList::Wallets => 69 * (to - from),
        TdhList::Changes => 20 * (to - from),
        TdhList::Pairs => 40 * (to - from),
        TdhList::Actors => {
            lists.actors[from..to].iter().map(|a| 32 + 20 * (a.registered_to.len() + a.revoked_from.len())).sum()
        }
    };
    1 + 4 + 4 + entries
}

/// A TDH chunk's record: its list, its index and its entries.
pub(super) fn tdh_chunk_of(b: &[u8]) -> Option<(TdhList, u32, TdhChunk)> {
    whole(b, |r| {
        let list = TdhList::of(r.u8()?)?;
        let i = r.u32()?;
        let chunk = match list {
            TdhList::Wallets => {
                let n = r.count(69)?;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    v.push(TdhLeaf {
                        wallet: r.fixed()?,
                        cid: r.b32()?,
                        identity_tdh: r.u64()?,
                        wallet_tdh: r.u64()?,
                        wallet_count: r.u8()?,
                    });
                }
                TdhChunk::Wallets(v)
            }
            TdhList::Changes => TdhChunk::Changes(get_addrs(r)?),
            TdhList::Pairs => {
                let n = r.count(40)?;
                TdhChunk::Pairs((0..n).map(|_| Some((r.fixed()?, r.fixed()?))).collect::<Option<Vec<_>>>()?)
            }
            TdhList::Actors => {
                let n = r.count(32)?;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    v.push(Actor {
                        wallet: r.fixed()?,
                        registrations: r.u32()?,
                        registered_to: get_addrs(r)?,
                        revoked_from: get_addrs(r)?,
                    });
                }
                TdhChunk::Actors(v)
            }
        };
        Some((list, i, chunk))
    })
}

fn put_cp(w: &mut W, c: &ChainCheckpoint) {
    w.u64(c.epoch).raw(&c.root);
}

fn get_cp(r: &mut R<'_>) -> Option<ChainCheckpoint> {
    Some(ChainCheckpoint { epoch: r.u64()?, root: r.b32()? })
}

/// fork choice's file: the checkpoints, the time and the marks file it
/// goes with, by the hash of that file's payload (`None` before any write
/// carried marks).
pub(super) fn saved_bytes(s: &Saved, marks: Option<&B32>) -> Vec<u8> {
    let mut w = W::default();
    for c in [&s.justified, &s.finalized, &s.unrealized_justified, &s.unrealized_finalized] {
        put_cp(&mut w, c);
    }
    w.u64(s.time_ms);
    match marks {
        None => w.u8(0),
        Some(h) => w.u8(1).raw(h),
    };
    w.0
}

/// fork choice's file with its marks left out, and the marks file's hash.
pub(super) fn saved_of(b: &[u8]) -> Option<(Saved, Option<B32>)> {
    whole(b, |r| {
        let s = Saved {
            justified: get_cp(r)?,
            finalized: get_cp(r)?,
            unrealized_justified: get_cp(r)?,
            unrealized_finalized: get_cp(r)?,
            time_ms: r.u64()?,
            marks: None,
        };
        let h = match r.u8()? {
            0 => None,
            1 => Some(r.b32()?),
            _ => return None,
        };
        Some((s, h))
    })
}

const MARK_BLOCK: u8 = 1;
const MARK_CHAIN: u8 = 2;
const MARK_NETWORK: u8 = 3;
// 4 was the held bundle's mark before fork choice took the day's union
//: a file that still holds one doesn't read.
const MARK_UNION: u8 = 5;

pub(super) fn marks_bytes(m: &[(B32, Mark)]) -> Vec<u8> {
    let mut w = W(Vec::with_capacity(4 + 65 * m.len()));
    w.count(m.len());
    for (k, mark) in m {
        w.raw(k);
        match mark {
            Mark::Block(r) => w.u8(MARK_BLOCK).raw(r),
            Mark::Chain => w.u8(MARK_CHAIN),
            Mark::Network(e) => w.u8(MARK_NETWORK).u64(*e),
            Mark::Union(day) => w.u8(MARK_UNION).u64(*day),
        };
    }
    w.0
}

pub(super) fn marks_of(b: &[u8]) -> Option<Vec<(B32, Mark)>> {
    whole(b, |r| {
        let n = r.count(33)?;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let k = r.b32()?;
            let m = match r.u8()? {
                MARK_BLOCK => Mark::Block(r.b32()?),
                MARK_CHAIN => Mark::Chain,
                MARK_NETWORK => Mark::Network(r.u64()?),
                MARK_UNION => Mark::Union(r.u64()?),
                _ => return None,
            };
            out.push((k, m));
        }
        Some(out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::hash::keccak256;

    fn record() -> BlockRecord {
        let mut beside = Beside::new();
        for i in 0..5u8 {
            beside.history.push([i; 32]);
        }
        beside.tdh_export.push([9; 32]);
        beside.tdh_export_hash = [8; 32];
        BlockRecord { root: [1; 32], parent: [2; 32], slot: 3, height: 4, day: 5, beside }
    }

    /// Rule version 13's `ethItemAcc`: a segment and an intent whose Beside
    /// holds heads keep them; one with none keeps the older form's bytes.
    #[test]
    fn the_eth_item_frontier_round_trips() {
        let plain = record();
        let mut eth = record();
        for i in 0..3u8 {
            eth.beside.eth_items.push([0x40 + i; 32]);
        }
        let seg = |r: &BlockRecord| Seg::Valid { record: r.clone(), bytes: vec![7, 7] };
        assert_eq!(seg(&plain).encode()[0], VALID);
        assert_eq!(seg(&eth).encode()[0], VALID_ETH);
        for r in [&plain, &eth] {
            assert_eq!(Seg::decode(&seg(r).encode()), Some(seg(r)));
        }
        let intent = |b: &BlockRecord, p: Option<&BlockRecord>| Intent {
            height: 4,
            root: [1; 32],
            parent: [2; 32],
            beside: b.beside.clone(),
            parent_beside: p.map(|p| p.beside.clone()),
        };
        for i in [
            intent(&plain, None),
            intent(&plain, Some(&plain)),
            intent(&eth, None),
            intent(&eth, Some(&plain)),
            intent(&plain, Some(&eth)),
            intent(&eth, Some(&eth)),
        ] {
            assert_eq!(intent_of(&intent_bytes(&i)), Some(i.clone()));
        }
        // With no head, an intent ends where the older form ends: no
        // frontier follows.
        let older = intent_bytes(&intent(&plain, Some(&plain)));
        assert!(intent_bytes(&intent(&eth, Some(&eth))).len() > older.len());
    }

    /// Rule version 18's outbox list: a segment and an intent whose Beside
    /// holds entries keep them after the `ethItemAcc` frontier.
    #[test]
    fn the_outbox_frontier_round_trips() {
        let mut eth = record();
        eth.beside.eth_items.push([0x40; 32]);
        let mut out = eth.clone();
        for i in 0..3u8 {
            out.beside.outbox.push([0x50 + i; 32]);
        }
        let seg = |r: &BlockRecord| Seg::Valid { record: r.clone(), bytes: vec![7, 7] };
        assert_eq!(seg(&out).encode()[0], VALID_OUTBOX);
        assert_eq!(Seg::decode(&seg(&out).encode()), Some(seg(&out)));
        let intent = |b: &BlockRecord, p: Option<&BlockRecord>| Intent {
            height: 4,
            root: [1; 32],
            parent: [2; 32],
            beside: b.beside.clone(),
            parent_beside: p.map(|p| p.beside.clone()),
        };
        for i in [intent(&out, None), intent(&out, Some(&eth)), intent(&eth, Some(&out)), intent(&out, Some(&out))] {
            assert_eq!(intent_of(&intent_bytes(&i)), Some(i.clone()));
        }
    }

    #[test]
    fn every_record_round_trips() {
        let rec = record();
        let inv =
            InvalidRecord { root: [3; 32], parent: [4; 32], slot: 9, day: 2, reject: Some(Reject::header(0x0416, 13)) };
        for s in [
            Seg::Valid { record: rec.clone(), bytes: b"block".to_vec() },
            Seg::Valid { record: rec.clone(), bytes: vec![] },
            Seg::Invalid(inv),
            Seg::Invalid(InvalidRecord { reject: None, ..inv }),
            Seg::Seal { len: 72, hash: [6; 32] },
        ] {
            assert_eq!(Seg::decode(&s.encode()), Some(s.clone()));
        }
        assert_eq!(Seg::Seal { len: 0, hash: [0; 32] }.encode().len(), SEAL_PAYLOAD);
        for e in [
            Entry::Valid { offset: 72, end: 300, info: rec.info() },
            Entry::Invalid { offset: 300, end: 400, record: inv },
            Entry::Seal { day: 5, len: 400, hash: [7; 32] },
        ] {
            let b = e.encode();
            assert_eq!(Entry::decode(&b), Some(e.clone()));
            assert_eq!(Entry::decode(&[&b[..], &[0]].concat()), None, "a byte past the end");
            assert_eq!(Entry::decode(&b[..b.len() - 1]), None, "cut short");
        }
        let roster = vec![RosterEntry {
            key_id: [1; 32],
            pubkey: [2; 48],
            account: [3; 32],
            weight: 4,
            first: true,
            active: false,
        }];
        assert_eq!(roster_of(&roster_bytes(&roster)), Some(roster));
        for parent_beside in [None, Some(Beside::new())] {
            let i = Intent { height: 4, root: [1; 32], parent: [2; 32], beside: rec.beside.clone(), parent_beside };
            assert_eq!(intent_of(&intent_bytes(&i)), Some(i));
        }
        let lists = Lists {
            leaves: vec![TdhLeaf { wallet: [1; 20], cid: [2; 32], identity_tdh: 3, wallet_tdh: 4, wallet_count: 1 }],
            changes: vec![[5; 20]],
            pairs: vec![([6; 20], [7; 20])],
            actors: vec![Actor {
                wallet: [8; 20],
                registrations: 2,
                registered_to: vec![[9; 20]],
                revoked_from: vec![],
            }],
        };
        for list in TdhList::ALL {
            let b = tdh_chunk_bytes(&lists, list, 7, 0, 1);
            assert_eq!(b.len(), tdh_chunk_len(&lists, list, 0, 1), "{list:?}");
            assert_eq!(tdh_chunk_of(&b), Some((list, 7, TdhChunk::of(&lists, list, 0).unwrap())));
            assert_eq!(tdh_chunk_of(&b[..b.len() - 1]), None, "cut short");
        }
        let mut wrong = tdh_chunk_bytes(&lists, TdhList::Pairs, 0, 0, 1);
        wrong[0] = 5;
        assert_eq!(tdh_chunk_of(&wrong), None, "no list 5");
        let meta =
            TdhMeta { sizes: [256, 256, 256, 32], lens: [600, 0, 1, 33], offsets: vec![72, 90, 100, 110, 120, 130] };
        assert_eq!(meta.encode().len(), TdhMeta::len_for(6));
        assert_eq!(TdhMeta::decode(&meta.encode()), Some(meta.clone()));
        assert_eq!((meta.place(0, 2), meta.place(0, 3), meta.place(1, 0)), (Some((2, 88)), None, None));
        assert_eq!((meta.place(2, 0), meta.place(3, 1)), (Some((3, 1)), Some((5, 1))));
        let short = TdhMeta { offsets: vec![72; 5], ..meta.clone() };
        assert_eq!(TdhMeta::decode(&short.encode()), None, "an offset for every chunk");
        let zero = TdhMeta { sizes: [0, 256, 256, 32], ..meta };
        assert_eq!(TdhMeta::decode(&zero.encode()), None, "no chunk of size 0");
        let marks = vec![
            ([1; 32], Mark::Block([2; 32])),
            ([1; 32], Mark::Chain),
            ([3; 32], Mark::Network(7)),
            ([4; 32], Mark::Union(20_500)),
        ];
        assert_eq!(marks_of(&marks_bytes(&marks)), Some(marks));
        let cp = ChainCheckpoint { epoch: 3, root: [1; 32] };
        let s = Saved {
            justified: cp,
            finalized: cp,
            unrealized_justified: cp,
            unrealized_finalized: cp,
            time_ms: 9,
            marks: None,
        };
        let h = keccak256(b"m");
        assert_eq!(saved_of(&saved_bytes(&s, Some(&h))), Some((s.clone(), Some(h))));
        assert_eq!(saved_of(&saved_bytes(&s, None)), Some((s, None)));
    }

    #[test]
    fn an_old_bundle_mark_does_not_read() {
        // Tag 4 was fork choice's held-bundle mark before U1 (the network
        // draft A) took the day's union, tag 5: a marks file that still
        // holds one is damage, never a mark misread.
        let union = marks_bytes(&[([4; 32], Mark::Union(20_500))]);
        let tag = 4 + 32;
        assert_eq!(union[tag], MARK_UNION);
        let mut four = union.clone();
        four[tag] = 4;
        assert_eq!(marks_of(&four), None, "tag 4 with a day");
        let bundle = [&union[..tag], &[4][..], &[5; 32][..]].concat();
        assert_eq!(marks_of(&bundle), None, "tag 4 with a bundle's root, as it was written");
    }

    #[test]
    fn a_count_past_the_input_is_refused_before_any_allocation() {
        assert_eq!(roster_of(&[0xff, 0xff, 0xff, 0xff]), None);
        assert_eq!(tdh_chunk_of(&[1, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]), None);
        assert_eq!(marks_of(&[0x7f, 0xff, 0xff, 0xff, 0]), None);
    }
}
