//! The per-day turn logs, `index/days/<day>.log`: each kept block's
//! proposer and the votes it first included, the roster copies those
//! votes are placed on, and the final marks of the day's blocks. What the
//! network awards routes read for "blocks made" and "votes included" per
//! key, and for whose votes a block carried.
//!
//! **Why apart from `blocks.log`.** Open replays `blocks.log` whole and
//! the index holds a final block in memory only while it has rows. Votes
//! would give every block rows, about 0.7 MB a day at 224 keys and
//! 5.6 MB at 10,000 even in this compact form, so they live here instead:
//! open reads only the first that holds a turn (where the turns start),
//! and a request reads a few days'.
//!
//! **The compact form.** A [`Turn`] is a block's root, height, slot and
//! proposer key, and for each slot whose votes it first included, a
//! bitmap over that slot's day's roster in its own order (ascending
//! keyId): bit i set is roster entry i's vote, in this block, weighing the
//! entry's weight. A vote of any other `w` (0, its target another chain's)
//! is listed beside the bitmap as (index, `w`), and a vote the roster copy
//! doesn't place is kept whole ([`Loose`]). The roster itself is written
//! once a run per (day, root), into its own day's log ([`RosterCopy`]): a
//! vote's key, account, weight and key code all come from its index.
//!
//! **Final marks.** A finalization appends to each day's log the roots it
//! finalized there ([`DayRecord::Final`]), before `final.log`, so a mark
//! is never missing for a block `final.log` holds final; a repeat is a
//! union. A reader takes a turn as on its chain when its root is marked
//! and at or below the read's finalized height, or when the read holds it
//! above the finalized block.
//!
//! **On disk** each record is framed as the index's other logs are, after
//! a 4-byte mark ([`MARK`]), so a reader past a damaged frame finds the
//! next one by its mark without trying every offset. A torn last frame is cut before the run's first append to that log, a
//! bad frame mid-file is passed over to the next good one (the reader's
//! [`DayLog::damaged`]), and a record of a kind or version this release
//! doesn't know is skipped, so an older node keeps a newer node's records.
//! A failed write is counted ([`Logs::failures`]) and never poisons the
//! index: the next write reopens the log and cuts what the failure tore,
//! and the reader shows a day missing a turn as part recorded.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use chain_exec::consensus::votes::First;
use chain_exec::consensus::RosterEntry;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;

use super::codec::{Bad, R, W};
use super::disk;
use super::IndexError;
use crate::store::BlockInfo;

/// The logs' folder under `index/`.
pub const DIR: &str = "days";

/// The kinds of a day log's records.
pub const KIND_TURN: u8 = 1;
pub const KIND_ROSTER: u8 = 2;
pub const KIND_FINAL: u8 = 3;
/// A roster copy's and a final mark's version, 1; a turn's, 2 (it carries
/// its proposer's account and key code), and 3 for a backup's block (P61
/// 8.2 from rule version 4), which adds its rank. A release before it
/// skips a version 3 turn, as any it doesn't know: it can't follow a chain
/// of rule version 4 anyway.
pub const VERSION: u8 = 1;
pub const VERSION_TURN: u8 = 2;
pub const VERSION_TURN_RANKED: u8 = 3;

/// What starts each frame of a day log.
pub const MARK: [u8; 4] = *b"6day";

/// How many days' final marks wait for a write to work again.
const UNMARKED_DAYS: usize = 7;

/// How many day logs a writer keeps open at once: today's, yesterday's
/// (the first blocks' votes and marks) and one more.
const OPEN_MOST: usize = 3;

/// Most entries a roster copy or a list may claim.
const MOST_ITEMS: usize = 1 << 20;

/// A kept block's turn: its proposer and the votes it first included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Turn {
    pub root: B32,
    pub height: u64,
    pub slot: u64,
    /// The proposer's key, its roster account and its key code
    /// (`Applied.proposer`): the block's own, so no copy is needed for them.
    pub proposer: B32,
    pub proposer_account: B32,
    pub proposer_code: [u8; 4],
    /// The block's rank (P61 8.2): 0 its maker is the slot's proposer, 1
    /// its backup. Written only when not 0 (`VERSION_TURN_RANKED`).
    pub rank: u8,
    /// The rosters its groups are placed on, `(day, roster root)`; a
    /// group's `roster` is a place in this list.
    pub rosters: Vec<(u32, B32)>,
    /// One per slot it first included votes for, ascending by slot.
    pub groups: Vec<Group>,
    pub loose: Vec<Loose>,
}

/// One slot's votes in a block, over that slot's day's roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub slot: u64,
    pub roster: u8,
    /// The roster's length in entries, which the bitmap covers.
    pub len: u32,
    /// Bit i (byte i / 8, bit i % 8 from the lowest) is entry i's vote at
    /// the entry's weight.
    pub bits: Vec<u8>,
    /// Votes of any other weight, `(index, w)`, ascending by index.
    pub odd: Vec<(u32, u64)>,
}

/// A vote no roster copy places: its key isn't on the copy, or its
/// account isn't the entry's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Loose {
    pub slot: u64,
    pub key_id: B32,
    pub account: B32,
    pub w: u64,
}

/// One entry of a roster copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    pub key_id: B32,
    pub account: B32,
    pub weight: u64,
    /// The public key's last 4 bytes: the key code a page shows.
    pub code: [u8; 4],
}

/// A day's roster as the votes on it are placed: entries ascending by
/// keyId, as the store's roster list holds them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterCopy {
    pub day: u32,
    pub root: B32,
    pub lines: Vec<Line>,
}

impl RosterCopy {
    pub fn of(day: u32, root: B32, entries: &[RosterEntry]) -> RosterCopy {
        let lines = entries
            .iter()
            .map(|e| {
                let mut code = [0u8; 4];
                code.copy_from_slice(&e.pubkey[44..]);
                Line { key_id: e.key_id, account: e.account, weight: e.weight, code }
            })
            .collect();
        RosterCopy { day, root, lines }
    }

    /// Key `key_id`'s place, the copy being ascending by keyId.
    pub fn place(&self, key_id: &B32) -> Option<usize> {
        self.lines.binary_search_by(|l| l.key_id.cmp(key_id)).ok()
    }
}

/// A record of a day log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DayRecord {
    Turn(Box<Turn>),
    Roster(RosterCopy),
    /// Blocks of the day a finalization made final.
    Final(Vec<B32>),
}

/// A vote as a reader sees it, placed or loose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vote {
    pub slot: u64,
    pub key_id: B32,
    pub account: B32,
    pub w: u64,
    /// The key code, when a roster copy placed it.
    pub code: Option<[u8; 4]>,
}

/// The rosters a turn is built against: day `day`'s list and its root,
/// when the node still holds it.
pub trait RosterAt {
    fn at(&self, day: u32) -> Option<(B32, &[RosterEntry])>;
}

/// A turn ready to write, with the roster copies its groups name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurnRows {
    pub day: u32,
    pub turn: Turn,
    pub copies: Vec<RosterCopy>,
}

impl TurnRows {
    /// Block `block` as execution gave it: its proposer's roster entry
    /// (`Applied.proposer`) and its first-included votes
    /// (`Applied.votes.first`), placed on the rosters `rosters` gives for
    /// each vote's slot's day under `sched`. A vote listed twice is kept
    /// once.
    pub fn of(
        block: &BlockInfo,
        proposer: &RosterEntry,
        first: &[First],
        sched: &Schedule,
        rosters: &dyn RosterAt,
    ) -> TurnRows {
        let BlockInfo { root, height, slot, day, .. } = *block;
        let mut refs: Vec<(u32, B32)> = Vec::new();
        let mut copies: Vec<RosterCopy> = Vec::new();
        // A day's roster, looked up once.
        let mut looked: BTreeMap<u32, Option<usize>> = BTreeMap::new();
        let mut place_of = |d: u32, refs: &mut Vec<(u32, B32)>, copies: &mut Vec<RosterCopy>| -> Option<usize> {
            *looked.entry(d).or_insert_with(|| {
                // A turn names at most 256 rosters; a block's votes reach
                // two days at most.
                if refs.len() > usize::from(u8::MAX) {
                    return None;
                }
                let (r, list) = rosters.at(d)?;
                refs.push((d, r));
                copies.push(RosterCopy::of(d, r, list));
                Some(refs.len() - 1)
            })
        };
        let mut groups: BTreeMap<u64, Group> = BTreeMap::new();
        let mut loose = Vec::new();
        let mut seen: BTreeSet<(u64, B32)> = BTreeSet::new();
        for v in first.iter().filter(|v| seen.insert((v.slot, v.key_id))) {
            let vd = sched.cycle_day(v.slot).and_then(|d| u32::try_from(d).ok());
            let at = vd.and_then(|d| place_of(d, &mut refs, &mut copies));
            let placed = at.and_then(|i| {
                let copy = copies.get(i)?;
                let p = copy.place(&v.key_id)?;
                let line = copy.lines.get(p)?;
                (line.account == v.account).then_some((i, p, line.weight, copy.lines.len()))
            });
            let Some((i, p, weight, len)) = placed else {
                loose.push(Loose { slot: v.slot, key_id: v.key_id, account: v.account, w: v.w });
                continue;
            };
            let (Ok(roster), Ok(len32), Ok(p32)) = (u8::try_from(i), u32::try_from(len), u32::try_from(p)) else {
                loose.push(Loose { slot: v.slot, key_id: v.key_id, account: v.account, w: v.w });
                continue;
            };
            let g = groups.entry(v.slot).or_insert_with(|| Group {
                slot: v.slot,
                roster,
                len: len32,
                bits: vec![0; len.div_ceil(8)],
                odd: Vec::new(),
            });
            if g.roster != roster {
                // One slot is on one day's roster; never two.
                loose.push(Loose { slot: v.slot, key_id: v.key_id, account: v.account, w: v.w });
                continue;
            }
            if v.w == weight {
                g.bits[p / 8] |= 1 << (p % 8);
            } else {
                g.odd.push((p32, v.w));
            }
        }
        let mut groups: Vec<Group> = groups.into_values().collect();
        for g in &mut groups {
            g.odd.sort_unstable();
        }
        let mut proposer_code = [0u8; 4];
        proposer_code.copy_from_slice(&proposer.pubkey[44..]);
        let turn = Turn {
            root,
            height,
            slot,
            proposer: proposer.key_id,
            proposer_account: proposer.account,
            proposer_code,
            rank: 0,
            rosters: refs,
            groups,
            loose,
        };
        TurnRows { day, turn, copies }
    }
}

impl Turn {
    /// The votes the block carried, placed on `copies` (by `(day, root)`),
    /// in slot order, each group's placed votes by roster place, then the
    /// loose ones. A group whose roster no copy holds gives none, and
    /// `unplaced` counts it.
    pub fn votes(&self, copies: &BTreeMap<(u32, B32), RosterCopy>) -> (Vec<Vote>, u32) {
        self.votes_where(copies, |_| true)
    }

    /// [`Turn::votes`] for the slots `keep` takes alone: the others aren't
    /// decoded or counted.
    pub fn votes_where(
        &self,
        copies: &BTreeMap<(u32, B32), RosterCopy>,
        keep: impl Fn(u64) -> bool,
    ) -> (Vec<Vote>, u32) {
        let mut out = Vec::new();
        let mut unplaced = 0u32;
        for g in self.groups.iter().filter(|g| keep(g.slot)) {
            let Some(copy) = self.copy_of(g, copies) else {
                unplaced = unplaced.saturating_add(1);
                continue;
            };
            let n = copy.lines.len();
            let set = |p: usize| g.bits.get(p / 8).is_some_and(|b| b & (1 << (p % 8)) != 0);
            let mut placed: Vec<(usize, Option<u64>)> = (0..n).filter(|p| set(*p)).map(|p| (p, None)).collect();
            placed.extend(
                g.odd.iter().filter_map(|(i, w)| Some((usize::try_from(*i).ok().filter(|p| *p < n)?, Some(*w)))),
            );
            placed.sort_by_key(|(p, _)| *p);
            for (p, w) in placed {
                let Some(line) = copy.lines.get(p) else { continue };
                let w = w.unwrap_or(line.weight);
                out.push(Vote { slot: g.slot, key_id: line.key_id, account: line.account, w, code: Some(line.code) });
            }
        }
        for l in self.loose.iter().filter(|l| keep(l.slot)) {
            out.push(Vote { slot: l.slot, key_id: l.key_id, account: l.account, w: l.w, code: None });
        }
        (out, unplaced)
    }

    /// How many of its groups no copy in `copies` places, without decoding
    /// any vote.
    pub fn unplaced(&self, copies: &BTreeMap<(u32, B32), RosterCopy>) -> u32 {
        let n = self.groups.iter().filter(|g| self.copy_of(g, copies).is_none()).count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    fn copy_of<'c>(&self, g: &Group, copies: &'c BTreeMap<(u32, B32), RosterCopy>) -> Option<&'c RosterCopy> {
        let copy = self.rosters.get(usize::from(g.roster)).and_then(|r| copies.get(r))?;
        (u32::try_from(copy.lines.len()).ok() == Some(g.len)).then_some(copy)
    }
}

// ------------------------------------------------------------ codec

pub fn encode(r: &DayRecord) -> Vec<u8> {
    let mut w = W(Vec::with_capacity(256));
    match r {
        DayRecord::Turn(t) => {
            w.u8(KIND_TURN);
            // A proposer's block's turn keeps version 2's bytes.
            w.u8(if t.rank == 0 { VERSION_TURN } else { VERSION_TURN_RANKED });
            w.b32(&t.root);
            w.u64(t.height);
            w.u64(t.slot);
            w.b32(&t.proposer);
            w.b32(&t.proposer_account);
            w.0.extend_from_slice(&t.proposer_code);
            if t.rank != 0 {
                w.u8(t.rank);
            }
            w.count(t.rosters.len());
            for (d, root) in &t.rosters {
                w.u32(*d);
                w.b32(root);
            }
            w.count(t.groups.len());
            for g in &t.groups {
                w.u64(g.slot);
                w.u8(g.roster);
                w.u32(g.len);
                w.0.extend_from_slice(&g.bits);
                w.count(g.odd.len());
                for (i, v) in &g.odd {
                    w.u32(*i);
                    w.u64(*v);
                }
            }
            w.count(t.loose.len());
            for l in &t.loose {
                w.u64(l.slot);
                w.b32(&l.key_id);
                w.b32(&l.account);
                w.u64(l.w);
            }
        }
        DayRecord::Roster(c) => {
            w.u8(KIND_ROSTER);
            w.u8(VERSION);
            w.u32(c.day);
            w.b32(&c.root);
            w.count(c.lines.len());
            for l in &c.lines {
                w.b32(&l.key_id);
                w.b32(&l.account);
                w.u64(l.weight);
                w.0.extend_from_slice(&l.code);
            }
        }
        DayRecord::Final(roots) => {
            w.u8(KIND_FINAL);
            w.u8(VERSION);
            w.count(roots.len());
            roots.iter().for_each(|r| w.b32(r));
        }
    }
    w.0
}

/// A record from its bytes: `Ok(None)` for a kind or version this release
/// doesn't read, which a reader skips.
pub fn decode(bytes: &[u8]) -> Result<Option<DayRecord>, Bad> {
    let mut r = R::new(bytes);
    let kind = r.u8()?;
    let version = r.u8()?;
    let known = match kind {
        KIND_TURN => version == VERSION_TURN || version == VERSION_TURN_RANKED,
        KIND_ROSTER | KIND_FINAL => version == VERSION,
        _ => false,
    };
    if !known {
        return Ok(None);
    }
    let out = match kind {
        KIND_TURN => {
            let root = r.b32()?;
            let height = r.u64()?;
            let slot = r.u64()?;
            let proposer = r.b32()?;
            let proposer_account = r.b32()?;
            let proposer_code = r.arr()?;
            let rank = if version == VERSION_TURN_RANKED { r.u8()? } else { 0 };
            let rosters = r.list(|r| Ok((r.u32()?, r.b32()?)))?;
            let groups = r.list(|r| {
                let slot = r.u64()?;
                let roster = r.u8()?;
                if usize::from(roster) >= rosters.len() {
                    return Err(Bad("a group on a roster the turn doesn't name"));
                }
                let len = r.u32()?;
                let n = usize::try_from(len).map_err(|_| Bad("a roster longer than this computer can hold"))?;
                if n > MOST_ITEMS {
                    return Err(Bad("a roster longer than any"));
                }
                let bits = r.take(n.div_ceil(8))?.to_vec();
                if n % 8 != 0 && bits.last().is_some_and(|b| b >> (n % 8) != 0) {
                    return Err(Bad("a bit past the roster"));
                }
                let odd = r.list(|r| Ok((r.u32()?, r.u64()?)))?;
                if odd.windows(2).any(|p| p[0].0 >= p[1].0) || odd.last().is_some_and(|(i, _)| *i >= len) {
                    return Err(Bad("odd votes out of order or past the roster"));
                }
                Ok(Group { slot, roster, len, bits, odd })
            })?;
            let loose = r.list(|r| Ok(Loose { slot: r.u64()?, key_id: r.b32()?, account: r.b32()?, w: r.u64()? }))?;
            if groups.windows(2).any(|p| p[0].slot >= p[1].slot) {
                return Err(Bad("groups out of slot order"));
            }
            DayRecord::Turn(Box::new(Turn {
                root,
                height,
                slot,
                proposer,
                proposer_account,
                proposer_code,
                rank,
                rosters,
                groups,
                loose,
            }))
        }
        KIND_ROSTER => {
            let day = r.u32()?;
            let root = r.b32()?;
            let lines =
                r.list(|r| Ok(Line { key_id: r.b32()?, account: r.b32()?, weight: r.u64()?, code: r.arr()? }))?;
            if lines.windows(2).any(|p| p[0].key_id >= p[1].key_id) {
                return Err(Bad("a roster copy not ascending by keyId"));
            }
            DayRecord::Roster(RosterCopy { day, root, lines })
        }
        _ => DayRecord::Final(r.list(|r| r.b32())?),
    };
    r.end()?;
    Ok(Some(out))
}

// ------------------------------------------------------------ reading

/// One day's log as read: its turns (each root once, the first kept), its
/// roster copies by `(day, root)`, the roots marked final, and whether a
/// damaged frame was passed over.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DayLog {
    pub turns: Vec<Turn>,
    pub rosters: BTreeMap<(u32, B32), RosterCopy>,
    pub finals: BTreeSet<B32>,
    pub damaged: bool,
}

/// Where a day's log is: a file, bytes held in memory, or none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaySource {
    None,
    File(PathBuf),
    Bytes(Vec<u8>),
}

impl DaySource {
    /// The log read whole. A missing file reads as empty; a read that
    /// fails is the caller's to show as not recorded.
    pub fn load(&self) -> std::io::Result<DayLog> {
        match self {
            DaySource::None => Ok(DayLog::default()),
            DaySource::Bytes(b) => Ok(read_log(b)),
            DaySource::File(p) => match std::fs::read(p) {
                Ok(b) => Ok(read_log(&b)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DayLog::default()),
                Err(e) => Err(e),
            },
        }
    }
}

/// The records of a log's bytes. A bad frame or record with a good frame
/// after it is damage, passed over to that frame; one with none after is
/// the log's end (a writer may be appending).
pub fn read_log(bytes: &[u8]) -> DayLog {
    let mut log = DayLog::default();
    let mut seen = BTreeSet::new();
    let mut at = 0usize;
    loop {
        let rec = match read_frame(bytes, at) {
            Ok(None) => break,
            Ok(Some((record, next))) => match decode(record) {
                Ok(r) => {
                    at = next;
                    r
                }
                Err(_) => match next_good(bytes, at) {
                    Some(n) => {
                        log.damaged = true;
                        at = n;
                        continue;
                    }
                    None => break,
                },
            },
            Err(_) => match next_good(bytes, at) {
                Some(n) => {
                    log.damaged = true;
                    at = n;
                    continue;
                }
                None => break,
            },
        };
        match rec {
            Some(DayRecord::Turn(t)) => {
                if seen.insert(t.root) {
                    log.turns.push(*t);
                }
            }
            Some(DayRecord::Roster(c)) => {
                log.rosters.entry((c.day, c.root)).or_insert(c);
            }
            Some(DayRecord::Final(roots)) => log.finals.extend(roots),
            None => {}
        }
    }
    log
}

/// The first offset after `at` where a good frame starts whose record
/// decodes or is of a kind this release skips.
fn next_good(bytes: &[u8], at: usize) -> Option<usize> {
    let marks = bytes.windows(MARK.len()).enumerate().skip(at + 1).filter(|(_, w)| *w == MARK);
    marks.map(|(i, _)| i).find(|&i| matches!(read_frame(bytes, i), Ok(Some((r, _))) if decode(r).is_ok()))
}

/// A record framed for a day log: [`MARK`], then the index's frame.
pub fn frame(record: &[u8]) -> Vec<u8> {
    let mut out = MARK.to_vec();
    out.extend_from_slice(&disk::frame(record));
    out
}

/// One frame of a day log read at `at`, as `disk::read_frame` reads the
/// index's, after its mark.
pub fn read_frame(bytes: &[u8], at: usize) -> Result<Option<(&[u8], usize)>, &'static str> {
    if at == bytes.len() {
        return Ok(None);
    }
    if bytes.get(at..at + MARK.len()) != Some(&MARK[..]) {
        return Err("a frame without its mark");
    }
    match disk::read_frame(bytes, at + MARK.len())? {
        Some(r) => Ok(Some(r)),
        None => Err("a mark with no frame after it"),
    }
}

/// Where the good frames of `bytes` end: a torn tail starts there when it
/// isn't the end and no good frame follows.
fn torn_at(bytes: &[u8]) -> Option<usize> {
    let mut at = 0usize;
    loop {
        match read_frame(bytes, at) {
            Ok(None) => return None,
            Ok(Some((r, next))) if decode(r).is_ok() => at = next,
            // Damage with a good frame after it, not a tear: on past it.
            _ => match next_good(bytes, at) {
                Some(n) => at = n,
                None => return Some(at),
            },
        }
    }
}

// ------------------------------------------------------------ writing

/// The day logs a writer appends to.
#[derive(Debug, Default)]
pub enum Logs {
    /// No day logs: an in-memory index (the engine's tests, a node whose
    /// index folder can't be written), or a run whose day logs failed.
    #[default]
    Off,
    /// In memory, for the API's tests: each day's framed bytes.
    Mem { bytes: BTreeMap<u32, Vec<u8>>, copies: BTreeSet<(u32, B32)>, unmarked: BTreeMap<u32, Vec<B32>> },
    /// The node's: `index/days/`. `failures` counts this run's failed
    /// writes; each later write tries again, after the failed one's bytes
    /// are cut (or, failing that, its log reopened and its tear cut).
    Dir {
        dir: PathBuf,
        open: BTreeMap<u32, File>,
        copies: BTreeSet<(u32, B32)>,
        failures: u64,
        /// Final marks a failed write didn't record, tried again with the
        /// next finalization's.
        unmarked: BTreeMap<u32, Vec<B32>>,
    },
}

fn log_name(day: u32) -> String {
    format!("{day}.log")
}

impl Logs {
    /// The logs under `dir`, made if missing.
    pub(super) fn open(dir: &Path) -> Result<Logs, IndexError> {
        std::fs::create_dir_all(dir)?;
        Ok(Logs::Dir {
            dir: dir.to_path_buf(),
            open: BTreeMap::new(),
            copies: BTreeSet::new(),
            failures: 0,
            unmarked: BTreeMap::new(),
        })
    }

    /// How many writes failed this run.
    pub fn failures(&self) -> u64 {
        match self {
            Logs::Dir { failures, .. } => *failures,
            _ => 0,
        }
    }

    /// Where day `day`'s log is read from.
    pub fn source(&self, day: u32) -> DaySource {
        match self {
            Logs::Off => DaySource::None,
            Logs::Mem { bytes, .. } => bytes.get(&day).map_or(DaySource::None, |b| DaySource::Bytes(b.clone())),
            Logs::Dir { dir, .. } => DaySource::File(dir.join(log_name(day))),
        }
    }

    /// The days that have a log.
    pub fn days(&self) -> BTreeSet<u32> {
        match self {
            Logs::Off => BTreeSet::new(),
            Logs::Mem { bytes, .. } => bytes.keys().copied().collect(),
            Logs::Dir { dir, .. } => std::fs::read_dir(dir)
                .map(|rd| {
                    rd.filter_map(Result::ok)
                        .filter_map(|e| e.file_name().to_str()?.strip_suffix(".log")?.parse::<u32>().ok())
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    /// A kept block's turn into its day's log, after the roster copies it
    /// names that this run hasn't written yet, each into its own day's:
    /// whether the turn was written.
    pub(super) fn turn(&mut self, rows: &TurnRows) -> bool {
        for c in &rows.copies {
            if !self.copied(c.day, &c.root) {
                if self.append(c.day, &DayRecord::Roster(c.clone())).is_err() {
                    return false;
                }
                self.mark_copied(c.day, c.root);
            }
        }
        self.append(rows.day, &DayRecord::Turn(Box::new(rows.turn.clone()))).is_ok()
    }

    /// A finalization's roots, each day's into its log, when the day has
    /// one: a block with a turn has its day's log already, and a day with
    /// none (a rebuild's, or one before this release) needs no marks.
    /// Marks a failed write didn't record go with the next call's.
    pub(super) fn finals(&mut self, by_day: &BTreeMap<u32, Vec<B32>>) {
        let mut all = match self {
            Logs::Off => return,
            Logs::Mem { unmarked, .. } | Logs::Dir { unmarked, .. } => std::mem::take(unmarked),
        };
        for (day, roots) in by_day {
            all.entry(*day).or_default().extend_from_slice(roots);
        }
        let mut failed = BTreeMap::new();
        for (day, roots) in all {
            if self.has_log(day) && self.append(day, &DayRecord::Final(roots.clone())).is_err() {
                failed.insert(day, roots);
            }
        }
        // While writes keep failing, the newest days' marks wait, no more.
        while failed.len() > UNMARKED_DAYS {
            failed.pop_first();
        }
        if let Logs::Mem { unmarked, .. } | Logs::Dir { unmarked, .. } = self {
            *unmarked = failed;
        }
    }

    fn has_log(&self, day: u32) -> bool {
        match self {
            Logs::Off => false,
            Logs::Mem { bytes, .. } => bytes.contains_key(&day),
            Logs::Dir { dir, open, .. } => open.contains_key(&day) || dir.join(log_name(day)).exists(),
        }
    }

    fn copied(&self, day: u32, root: &B32) -> bool {
        match self {
            Logs::Off => true,
            Logs::Mem { copies, .. } | Logs::Dir { copies, .. } => copies.contains(&(day, *root)),
        }
    }

    fn mark_copied(&mut self, day: u32, root: B32) {
        if let Logs::Mem { copies, .. } | Logs::Dir { copies, .. } = self {
            copies.insert((day, root));
        }
    }

    /// One record into day `day`'s log. A failure is counted and closes
    /// the logs, so the next write reopens them (the module's rule).
    fn append(&mut self, day: u32, rec: &DayRecord) -> Result<(), ()> {
        let framed = frame(&encode(rec));
        match self {
            Logs::Off => Err(()),
            Logs::Mem { bytes, .. } => {
                bytes.entry(day).or_default().extend_from_slice(&framed);
                Ok(())
            }
            Logs::Dir { dir, open, failures, .. } => {
                let r = append_file(dir, open, day, &framed);
                if r.is_err() {
                    *failures = failures.saturating_add(1);
                }
                r.map_err(|_| ())
            }
        }
    }
}

/// `framed` onto day `day`'s file, opened (and its torn tail cut) on the
/// run's first append to it, and synced.
fn append_file(dir: &Path, open: &mut BTreeMap<u32, File>, day: u32, framed: &[u8]) -> std::io::Result<()> {
    if !open.contains_key(&day) {
        let path = dir.join(log_name(day));
        let new = !path.exists();
        let mut f = OpenOptions::new().create(true).read(true).write(true).truncate(false).open(&path)?;
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes)?;
        if let Some(at) = torn_at(&bytes) {
            f.set_len(at as u64)?;
            f.sync_all()?;
        }
        f.seek(SeekFrom::End(0))?;
        if new {
            sync_dir(dir)?;
        }
        while open.len() >= OPEN_MOST {
            let Some(&lowest) = open.keys().next() else { break };
            open.remove(&lowest);
        }
        open.insert(day, f);
    }
    let f = open.get_mut(&day).ok_or_else(|| std::io::Error::other("a day log not open"))?;
    let at = f.seek(SeekFrom::End(0))?;
    let wrote = f.write_all(framed).and_then(|()| f.sync_data());
    if wrote.is_err() {
        // Cut what the failed write left, so the log stays open, whole,
        // and isn't read again to find its tear; if even that fails, the
        // next write reopens it.
        if f.set_len(at).and_then(|()| f.seek(SeekFrom::Start(at))).is_err() {
            open.remove(&day);
        }
    }
    wrote
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}
