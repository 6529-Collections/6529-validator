//! `chain-tdh-lists` (P61 3.5): a chunk of an applied
//! TDH day's wallet, change, pair or actor list, with the hashes that tie
//! it to the list's root in the day's header. A node serves the lists of
//! the applied days it keeps; a node that executes an old day (2.8 step
//! 7's old days) fetches them chunk by chunk and checks each. Under rule
//! version 5 a node serves the lists of any day it holds, applied or not,
//! its own days from the moment they are derived (design 2.4, step 1), and
//! a node that lacks a day's lists fetches them the same way, by the
//! item's roots, while its blocks wait (`super::super::agree`).
//!
//! - **Request,** 41 bytes: `uint32 cycleDay || uint8 list || bytes32 root
//!   || uint32 chunk`. `list` is 1 wallets, 2 changes, 3 pairs, 4 actors;
//!   `root` is that list's root in the day's header.
//! - **Chunks:** 256 entries, or 32 actors, from index `chunk` times that
//!   size. The size is a power of two, so a chunk is one subtree of the
//!   list's LT tree and the last chunk is its right edge.
//! - **Answer:** `uint16 entries`, the entries in their own fields, then
//!   `uint8 m` and m sibling hashes from the chunk's subtree to the list's
//!   top, m at most 32 less the size's log2 (24, or 27 for actors); or the
//!   byte 0x00 when the peer holds no list of that day under that root, or
//!   for a chunk past the end.
//! - **Entries:** a wallet is P28 4.3's leaf, 69 bytes (wallet, cid,
//!   uint64 identityTDH, uint64 walletTDH, uint8 walletCount); a change an
//!   address; a pair its lo and hi; an actor its address, uint32
//!   registrations, and registeredTo and revokedFrom each as
//!   `list<address>` (uint32 length, then the addresses), at most 16.
//! - **The check:** hash each entry under its list's leaf tag, build the
//!   chunk's node, walk to the top by P28 3.3's verify loop from index
//!   `chunk` with `last = (count - 1) >> s`, a promoted node taking no
//!   sibling and every sibling used, and require `ROOT(rootClass, count,
//!   top)` to equal `root`, `count` from the header. `entries` must be the
//!   chunk's size, or what is left of the list for the last chunk.
//!
//! A list whose count is 0 needs no fetch. The lists a node keeps for an
//! applied day are stored under [`super::lists_key`], the keccak256 of the
//! day's TDH_DAILY_APPLY body, which binds all four lists' roots and counts.

use chain_exec::daily::TdhDailyApply;
/// A day's four lists, which the chunks are cut from.
pub use chain_exec::tdh::Lists;
use chain_exec::tdh::{self, Actor, TdhLeaf, MAX_ACTOR_LIST};
use chain_tx::hash::{keccak256_parts, list_root, tag, B32};

/// A request's length.
pub const REQUEST_LEN: usize = 41;
/// The answer that says the peer holds no such list, or the chunk is past
/// the end.
pub const NOT_HELD: u8 = 0x00;
/// A wallet entry's length: P28 4.3's leaf.
pub const WALLET_ENTRY_LEN: usize = 69;

/// Which list of the day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum List {
    Wallets = 1,
    Changes = 2,
    Pairs = 3,
    Actors = 4,
}

impl List {
    pub fn from_byte(b: u8) -> Option<List> {
        match b {
            1 => Some(List::Wallets),
            2 => Some(List::Changes),
            3 => Some(List::Pairs),
            4 => Some(List::Actors),
            _ => None,
        }
    }

    /// The chunk size's log2: 8, or 5 for actors.
    pub fn log2(self) -> u32 {
        match self {
            List::Actors => 5,
            _ => 8,
        }
    }

    /// Entries a chunk holds: 256, or 32 actors.
    pub fn chunk_size(self) -> u32 {
        1 << self.log2()
    }

    /// The most sibling hashes an answer carries: 32 less the size's log2.
    pub fn max_siblings(self) -> usize {
        32 - self.log2() as usize
    }

    /// The list's root class (P61 5.3).
    pub fn root_class(self) -> &'static str {
        match self {
            List::Wallets => tdh::WALLET_ROOT,
            List::Changes => tdh::CHANGES_ROOT,
            List::Pairs => tdh::PAIRS_ROOT,
            List::Actors => tdh::ACTORS_ROOT,
        }
    }

    /// The list's root and count in the day's header.
    pub fn in_header(self, item: &TdhDailyApply) -> (B32, u32) {
        match self {
            List::Wallets => (item.wallet_root, item.wallet_count),
            List::Changes => (item.changes_root, item.changes_count),
            List::Pairs => (item.pairs_root, item.pairs_count),
            List::Actors => (item.actors_root, item.actors_count),
        }
    }
}

/// A chunk request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub cycle_day: u32,
    pub list: List,
    pub root: B32,
    pub chunk: u32,
}

/// Why bytes are no request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadRequest {
    Length(usize),
    List(u8),
}

impl Request {
    pub fn encode(&self) -> [u8; REQUEST_LEN] {
        let mut out = [0u8; REQUEST_LEN];
        out[..4].copy_from_slice(&self.cycle_day.to_be_bytes());
        out[4] = self.list as u8;
        out[5..37].copy_from_slice(&self.root);
        out[37..].copy_from_slice(&self.chunk.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Request, BadRequest> {
        if bytes.len() != REQUEST_LEN {
            return Err(BadRequest::Length(bytes.len()));
        }
        let list = List::from_byte(bytes[4]).ok_or(BadRequest::List(bytes[4]))?;
        let mut root = [0u8; 32];
        root.copy_from_slice(&bytes[5..37]);
        Ok(Request {
            cycle_day: u32::from_be_bytes(bytes[..4].try_into().expect("4 bytes")),
            list,
            root,
            chunk: u32::from_be_bytes(bytes[37..].try_into().expect("4 bytes")),
        })
    }

    /// The chunk's first index and its number of entries in a list of
    /// `count`, or `None` past the end.
    pub fn span(&self, count: u32) -> Option<(usize, usize)> {
        let size = u64::from(self.list.chunk_size());
        let first = u64::from(self.chunk) * size;
        if first >= u64::from(count) {
            return None;
        }
        let n = size.min(u64::from(count) - first);
        Some((first as usize, n as usize))
    }
}

/// A chunk's entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entries {
    Wallets(Vec<TdhLeaf>),
    Changes(Vec<[u8; 20]>),
    Pairs(Vec<([u8; 20], [u8; 20])>),
    Actors(Vec<Actor>),
}

impl Entries {
    pub fn len(&self) -> usize {
        match self {
            Entries::Wallets(v) => v.len(),
            Entries::Changes(v) => v.len(),
            Entries::Pairs(v) => v.len(),
            Entries::Actors(v) => v.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Each entry's leaf hash under its list's leaf tag (P61 5.3).
    pub fn leaf_hashes(&self) -> Vec<B32> {
        match self {
            Entries::Wallets(v) => v.iter().map(TdhLeaf::hash).collect(),
            Entries::Changes(v) => v.iter().map(tdh::change_leaf).collect(),
            Entries::Pairs(v) => v.iter().map(|(lo, hi)| tdh::pair_leaf(lo, hi)).collect(),
            Entries::Actors(v) => v.iter().map(Actor::hash).collect(),
        }
    }

    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Entries::Wallets(v) => {
                for l in v {
                    out.extend_from_slice(&l.wallet);
                    out.extend_from_slice(&l.cid);
                    out.extend_from_slice(&l.identity_tdh.to_be_bytes());
                    out.extend_from_slice(&l.wallet_tdh.to_be_bytes());
                    out.push(l.wallet_count);
                }
            }
            Entries::Changes(v) => v.iter().for_each(|a| out.extend_from_slice(a)),
            Entries::Pairs(v) => v.iter().for_each(|(lo, hi)| {
                out.extend_from_slice(lo);
                out.extend_from_slice(hi);
            }),
            Entries::Actors(v) => {
                for a in v {
                    out.extend_from_slice(&a.wallet);
                    out.extend_from_slice(&a.registrations.to_be_bytes());
                    out.extend_from_slice(&tdh::address_list_ce(&a.registered_to));
                    out.extend_from_slice(&tdh::address_list_ce(&a.revoked_from));
                }
            }
        }
    }
}

/// A checked answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The chunk, tied to the root.
    Chunk(Entries),
    /// The byte 0x00: the peer holds no such list. It changes no score;
    /// ask another peer.
    NotHeld,
}

/// Why an answer is bad: a bad answer from that peer, which changes no
/// verdict on a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BadAnswer {
    /// The request asks past the list's end, or of an empty list: no
    /// requester sends it.
    NoChunk,
    /// Cut short, or bytes left after the siblings.
    Length,
    /// `entries` is not the chunk's size, or what is left of the list.
    Entries { got: usize, want: usize },
    /// More siblings than the size allows.
    Siblings(usize),
    /// An actor's list longer than 16.
    ActorList(usize),
    /// The walk doesn't reach the root.
    Root,
}

/// The node of `a` and `b` in the LT tree (P28 3.3).
fn node(a: &B32, b: &B32) -> B32 {
    keccak256_parts(&[&tag("6529.MerkleNode.v1"), a, b])
}

/// `TOP` of a run of hashes, an odd last one promoted.
fn top(level: &[B32]) -> B32 {
    if level.is_empty() {
        return [0u8; 32];
    }
    let mut level = level.to_vec();
    while level.len() > 1 {
        level = level.chunks(2).map(|p| if p.len() == 2 { node(&p[0], &p[1]) } else { p[0] }).collect();
    }
    level[0]
}

/// The level of chunk nodes of one list: the top of each chunk's leaf
/// hashes, in order. The serving side computes it once a held day and
/// list, and answers every chunk of that list from it.
pub fn chunk_nodes(lists: &Lists, list: List) -> Vec<B32> {
    let size = list.chunk_size() as usize;
    leaf_hashes_of(lists, list).chunks(size).map(top).collect()
}

/// A kept list as the node serving it keeps it, computed once with one
/// pass over the list ([`Served::of`]): its root and count, and its LT
/// tree from the chunk nodes ([`chunk_nodes`]) up. A chunk is one subtree
/// of the list's tree, so the tree over the chunk nodes is the list's top
/// part, and a chunk's answer reads its siblings there: serving it hashes
/// nothing. About 64 bytes a chunk: 50 KB for 200,000 wallets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Served {
    root: B32,
    count: u32,
    /// The chunk nodes, then each level up to the top's one node; the
    /// chunk nodes alone, none, for an empty list.
    levels: Vec<Vec<B32>>,
}

impl Served {
    /// List `list` of `lists`.
    pub fn of(lists: &Lists, list: List) -> Served {
        let mut levels = vec![chunk_nodes(lists, list)];
        while let Some(level) = levels.last().filter(|l| l.len() > 1) {
            let up = level.chunks(2).map(|p| if p.len() == 2 { node(&p[0], &p[1]) } else { p[0] }).collect();
            levels.push(up);
        }
        let top = levels.last().and_then(|l| l.first()).copied().unwrap_or([0u8; 32]);
        let count = u32::try_from(list_len(lists, list)).unwrap_or(u32::MAX);
        Served { root: list_root_of(list, count, &top), count, levels }
    }

    /// The list's root, as the day's header gives it.
    pub fn root(&self) -> B32 {
        self.root
    }

    /// The answer to `req` from `lists`, the lists this was computed from:
    /// the chunk with its siblings, or 0x00 for a chunk past the end, as
    /// [`answer`] gives it. `None` when `req.root` isn't this list's root
    /// or `lists` don't hold its count of entries. The lists stored under
    /// a key are the ones the key's item binds, so they are this one's.
    pub fn answer(&self, lists: &Lists, req: &Request) -> Option<Vec<u8>> {
        if req.root != self.root || list_len(lists, req.list) != self.count as usize {
            return None;
        }
        let Some((first, n)) = req.span(self.count) else { return Some(vec![NOT_HELD]) };
        let mut i = req.chunk as usize;
        let mut siblings = Vec::new();
        for level in &self.levels[..self.levels.len() - 1] {
            if i % 2 == 1 {
                siblings.push(level[i - 1]);
            } else if i + 1 < level.len() {
                siblings.push(level[i + 1]);
            }
            i /= 2;
        }
        Some(encode_answer(lists, req.list, first, n, &siblings))
    }
}

/// The serving side: the answer to `req` from `day`, an applied day this
/// node holds with its four lists, or 0x00. `nodes` is
/// [`chunk_nodes`] of the asked list, computed here when not given.
pub fn answer(day: Option<(&TdhDailyApply, &Lists)>, nodes: Option<&[B32]>, req: &Request) -> Vec<u8> {
    let Some((item, lists)) = day else { return vec![NOT_HELD] };
    let (root, count) = req.list.in_header(item);
    if item.cycle_day != req.cycle_day || root != req.root || list_len(lists, req.list) != count as usize {
        return vec![NOT_HELD];
    }
    let Some((first, n)) = req.span(count) else { return vec![NOT_HELD] };
    let mut level: Vec<B32> = nodes.map_or_else(|| chunk_nodes(lists, req.list), <[B32]>::to_vec);
    if level.len() != count.div_ceil(req.list.chunk_size()) as usize {
        return vec![NOT_HELD];
    }
    let mut i = req.chunk as usize;
    let mut siblings = Vec::new();
    while level.len() > 1 {
        let last = level.len() - 1;
        if i % 2 == 1 {
            siblings.push(level[i - 1]);
        } else if i < last {
            siblings.push(level[i + 1]);
        }
        level = level.chunks(2).map(|p| if p.len() == 2 { node(&p[0], &p[1]) } else { p[0] }).collect();
        i /= 2;
    }
    encode_answer(lists, req.list, first, n, &siblings)
}

/// An answer's bytes: `uint16 entries`, the `n` entries from `first`, then
/// `uint8 m` and the siblings.
fn encode_answer(lists: &Lists, list: List, first: usize, n: usize, siblings: &[B32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + n * WALLET_ENTRY_LEN + 32 * siblings.len());
    out.extend_from_slice(&(n as u16).to_be_bytes());
    chunk_of(lists, list, first, n).encode_into(&mut out);
    out.push(siblings.len() as u8);
    siblings.iter().for_each(|s| out.extend_from_slice(s));
    out
}

fn list_len(lists: &Lists, list: List) -> usize {
    match list {
        List::Wallets => lists.leaves.len(),
        List::Changes => lists.changes.len(),
        List::Pairs => lists.pairs.len(),
        List::Actors => lists.actors.len(),
    }
}

fn leaf_hashes_of(lists: &Lists, list: List) -> Vec<B32> {
    match list {
        List::Wallets => lists.leaves.iter().map(TdhLeaf::hash).collect(),
        List::Changes => lists.changes.iter().map(tdh::change_leaf).collect(),
        List::Pairs => lists.pairs.iter().map(|(lo, hi)| tdh::pair_leaf(lo, hi)).collect(),
        List::Actors => lists.actors.iter().map(Actor::hash).collect(),
    }
}

fn chunk_of(lists: &Lists, list: List, first: usize, n: usize) -> Entries {
    let r = first..first + n;
    match list {
        List::Wallets => Entries::Wallets(lists.leaves[r].to_vec()),
        List::Changes => Entries::Changes(lists.changes[r].to_vec()),
        List::Pairs => Entries::Pairs(lists.pairs[r].to_vec()),
        List::Actors => Entries::Actors(lists.actors[r].to_vec()),
    }
}

/// The requester's check of `bytes`, the answer to `req`, for a list of
/// `count` entries (the header's).
pub fn check(req: &Request, count: u32, bytes: &[u8]) -> Result<Answer, BadAnswer> {
    if bytes == [NOT_HELD] {
        return Ok(Answer::NotHeld);
    }
    let (_, want) = req.span(count).ok_or(BadAnswer::NoChunk)?;
    let mut r = Reader::new(bytes);
    let n = usize::from(r.u16()?);
    if n != want {
        return Err(BadAnswer::Entries { got: n, want });
    }
    let entries = read_entries(&mut r, req.list, n)?;
    let m = usize::from(r.u8()?);
    if m > req.list.max_siblings() {
        return Err(BadAnswer::Siblings(m));
    }
    let siblings: Vec<B32> = (0..m).map(|_| r.b32()).collect::<Result<_, _>>()?;
    if !r.done() {
        return Err(BadAnswer::Length);
    }
    // P28 3.3's verify loop from the chunk's node.
    let (mut h, mut i, mut last, mut k) = (top(&entries.leaf_hashes()), req.chunk, (count - 1) >> req.list.log2(), 0);
    while last > 0 {
        if i % 2 == 1 {
            h = node(siblings.get(k).ok_or(BadAnswer::Root)?, &h);
            k += 1;
        } else if i < last {
            h = node(&h, siblings.get(k).ok_or(BadAnswer::Root)?);
            k += 1;
        }
        i >>= 1;
        last >>= 1;
    }
    if k != m || list_root_of(req.list, count, &h) != req.root {
        return Err(BadAnswer::Root);
    }
    Ok(Answer::Chunk(entries))
}

/// `ROOT(rootClass, count, top)`, as `list_root` makes it.
fn list_root_of(list: List, count: u32, top: &B32) -> B32 {
    chain_tx::hash::Abi::tagged(list.root_class()).uint(u128::from(count)).bytes32(top).hash()
}

/// The root of a whole list, for tests and the serving side's own check.
pub fn root_of(entries: &Entries, list: List) -> B32 {
    list_root(list.root_class(), &entries.leaf_hashes())
}

/// `n` entries of `list` in their own fields.
pub(crate) fn read_entries(r: &mut Reader<'_>, list: List, n: usize) -> Result<Entries, BadAnswer> {
    Ok(match list {
        List::Wallets => Entries::Wallets(
            (0..n)
                .map(|_| {
                    Ok(TdhLeaf {
                        wallet: r.addr()?,
                        cid: r.b32()?,
                        identity_tdh: r.u64()?,
                        wallet_tdh: r.u64()?,
                        wallet_count: r.u8()?,
                    })
                })
                .collect::<Result<_, BadAnswer>>()?,
        ),
        List::Changes => Entries::Changes((0..n).map(|_| r.addr()).collect::<Result<_, _>>()?),
        List::Pairs => Entries::Pairs((0..n).map(|_| Ok((r.addr()?, r.addr()?))).collect::<Result<_, BadAnswer>>()?),
        List::Actors => Entries::Actors(
            (0..n)
                .map(|_| {
                    Ok(Actor {
                        wallet: r.addr()?,
                        registrations: r.u32()?,
                        registered_to: r.addr_list()?,
                        revoked_from: r.addr_list()?,
                    })
                })
                .collect::<Result<_, BadAnswer>>()?,
        ),
    })
}

/// A cursor over bytes; a read past the end is [`BadAnswer::Length`].
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Reader<'a> {
        Reader { bytes, at: 0 }
    }
    pub(crate) fn done(&self) -> bool {
        self.at == self.bytes.len()
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&[u8], BadAnswer> {
        let end = self.at.checked_add(n).filter(|e| *e <= self.bytes.len()).ok_or(BadAnswer::Length)?;
        let s = &self.bytes[self.at..end];
        self.at = end;
        Ok(s)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, BadAnswer> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn u16(&mut self) -> Result<u16, BadAnswer> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2 bytes")))
    }
    pub(crate) fn u32(&mut self) -> Result<u32, BadAnswer> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }
    pub(crate) fn u64(&mut self) -> Result<u64, BadAnswer> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }
    pub(crate) fn addr(&mut self) -> Result<[u8; 20], BadAnswer> {
        Ok(self.take(20)?.try_into().expect("20 bytes"))
    }
    pub(crate) fn b32(&mut self) -> Result<B32, BadAnswer> {
        Ok(self.take(32)?.try_into().expect("32 bytes"))
    }
    pub(crate) fn addr_list(&mut self) -> Result<Vec<[u8; 20]>, BadAnswer> {
        let n = self.u32()? as usize;
        if n > MAX_ACTOR_LIST {
            return Err(BadAnswer::ActorList(n));
        }
        (0..n).map(|_| self.addr()).collect()
    }
}
