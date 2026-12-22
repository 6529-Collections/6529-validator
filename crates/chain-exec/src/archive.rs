//! The node's awards archive, the core's part: the records a kept block
//! gives the archive (`of_block`), the anchor's roster (`of_fix`) and a
//! finalization's final roots (`of_final`); version 1 of their bytes
//! (`encode`, `decode`); and the frame the node's logs keep each record in
//! (`frame`, `read_frame`, `resync`). The awards page reads every figure
//! from these records, so the node computes no award itself.
//!
//! Pure: no file, no clock and no state read, so it builds wherever
//! execution runs, a witness's included. The node writes the files: a
//! day's log holds its SLOTS, ROSTER, START, FINAL and CHECKED records, and
//! a votes file beside it its VOTES.
//!
//! The format is version 1 of the one the core and node lanes agreed for
//! rc.19. `vectors/archive/v1.json` holds its golden records and logs, which
//! the node's tests read. A change to any byte here is a version 2, read
//! by an older node as `Decoded::Unknown` and skipped, never cut.
//!
//! **Bytes.** Integers big-endian, 32-byte values as they are, a list a
//! `u32` count then its items, at most `MAX_LIST` items; a record at most
//! `MAX_RECORD` bytes. Every record starts with a header of `HEAD_LEN`
//! bytes: kind, version, then `Head`'s day, root and height.
//!
//! **Decode refuses** (`Bad`): a bool or a flag byte out of range, a list
//! past `MAX_LIST` or past its bytes, a SLOTS `unpaid` list not ascending
//! by (day, key) or with a repeat, and bytes after the body. So a record
//! that decodes encodes back to the same bytes. It refuses values no
//! writer makes as well: an `others` kind outside SLOTS to START, an
//! incident step above 3 (7.2's steps) and a check both passed and not
//! applicable. A record whose kind or version this build doesn't know
//! decodes as `Unknown`.
//!
//! **Reading** (M5): a day's figures come from its records through the
//! helpers here (`shares`, `not_issued`, `unpaid_shares`, `Rates`), never
//! from a split of the node's own; the checks (`check_day`, `check_walk`,
//! `check_issued`) hold the records to each other, and `final_chain`,
//! `missing`, `writers_of` and `in_force` to the node's coverage and
//! verdicts.

use chain_econ::daily;
use chain_tx::hash::B32;

mod build;
mod check;
mod codec;
mod read;

pub use build::{of_block, of_final, of_fix, paid_units, BlockFacts};
#[cfg(test)]
pub(crate) use build::{start as start_days, unpaid as unpaid_pairs};
pub use check::{check_day, check_issued, check_walk, Mismatch, Walk};
pub use codec::{decode, encode, frame, read_frame, resync};
pub use read::{
    day_slots, final_chain, in_force, missing, not_issued, shares, unpaid_set, unpaid_shares, vote_total_at_end,
    writers_of, Damage, FinalChain, NotIssued, Rates,
};

/// The format's version.
pub const VERSION: u8 = 1;

/// The record kinds, each the header's first byte.
pub mod kind {
    pub const SLOTS: u8 = 0x41;
    pub const VOTES: u8 = 0x42;
    pub const ROSTER: u8 = 0x43;
    pub const START: u8 = 0x44;
    pub const FINAL: u8 = 0x45;
    pub const CHECKED: u8 = 0x46;
}

/// The most items a list holds: 2^20.
pub const MAX_LIST: usize = 1 << 20;
/// The most bytes a record holds: 64 MiB. A frame that claims more is bad.
pub const MAX_RECORD: usize = 64 << 20;
/// The header's bytes: kind, version, day (4), root (32), height (8).
pub const HEAD_LEN: usize = 46;

/// Every record's header after its kind and version: the day the record
/// is about, and the block that produced it, its root and height. The
/// anchor's roster carries the anchor's root at height 0; FINAL carries
/// the finalization's final block, and CHECKED the final block whose chain
/// was checked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Head {
    pub day: u32,
    pub root: B32,
    pub height: u64,
}

/// One record of the archive. Built, encoded or decoded and read once,
/// never kept in bulk, so its variants stay unboxed.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Slots(Head, Slots),
    Votes(Head, Votes),
    Roster(Head, RosterCopy),
    Start(Head, DayRecord),
    Final(Head, FinalRoots),
    Checked(Head, Verdict),
}

impl Record {
    /// Its kind (`kind`).
    pub fn kind(&self) -> u8 {
        match self {
            Record::Slots(..) => kind::SLOTS,
            Record::Votes(..) => kind::VOTES,
            Record::Roster(..) => kind::ROSTER,
            Record::Start(..) => kind::START,
            Record::Final(..) => kind::FINAL,
            Record::Checked(..) => kind::CHECKED,
        }
    }

    pub fn head(&self) -> &Head {
        match self {
            Record::Slots(h, _)
            | Record::Votes(h, _)
            | Record::Roster(h, _)
            | Record::Start(h, _)
            | Record::Final(h, _)
            | Record::Checked(h, _) => h,
        }
    }
}

/// SLOTS (0x41): what a block's slot processing did on `day`, and, in the
/// SLOTS of the block's own day, what else the block did. A block writes
/// one for each day its slot processing reached; its own day's comes last
/// and lists the others (`others`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Slots {
    /// The block's slot.
    pub slot: u64,
    /// Some when the block's slot is in `day`: its proposer key, and
    /// whether its block was credited (`Earned.proposer` is Some).
    pub proposer: Option<Proposer>,
    /// `(slot, W_s)` for each slot of `day` the block weighed, ascending,
    /// in the one-shot form (`of_block`).
    pub weights: Vec<(u64, u64)>,
    /// `(epoch, W)` for each whole epoch of a gap in `day`, added at once:
    /// W is the day's W, with no per-slot `W_s` and no draw.
    pub whole: Vec<(u64, u64)>,
    /// The draws behind `weights`, one per epoch, ascending.
    pub draws: Vec<Draw>,
    /// Some when the block finished a walk: the walk's first day. In the
    /// block's own day's SLOTS.
    pub done: Option<u32>,
    /// Some when the switch to $6529 ran at a slot of `day`: that slot.
    pub switch: Option<u64>,
    /// In the block's own day's SLOTS only: each (day, key) a Settled unit
    /// of the block read at an incident step above 0 (`settle::DayParts`),
    /// whatever the start read; ascending, no repeat. The reader marks a
    /// pair unpaid when START's `incident` for it is 0.
    pub unpaid: Vec<(u32, B32)>,
    /// In the block's own day's SLOTS only: `(kind, day)` of each other
    /// record the block wrote, in the order it wrote them.
    pub others: Vec<(u8, u32)>,
}

/// A block's proposer in its own day's SLOTS: its key, and whether its
/// block was credited.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Proposer {
    pub key_id: B32,
    pub credited: bool,
}

/// An epoch's committee draw (8.2) as SLOTS keeps it: `EpochDraw`'s fields
/// but its day, which is the record's, with `n` and `k` in 16 bits (a
/// roster holds at most `maxRosterKeys`, a u16).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Draw {
    pub epoch: u64,
    pub first_slot: u64,
    pub slots_per_epoch: u16,
    pub n: u16,
    pub k: u16,
    pub seed: B32,
}

impl Draw {
    /// The draw as execution made it, on day `day`, the record's: its
    /// `committees` and `due` say who was due to vote.
    pub fn epoch_draw(&self, day: u32) -> crate::consensus::committees::EpochDraw {
        crate::consensus::committees::EpochDraw {
            epoch: self.epoch,
            first_slot: self.first_slot,
            day,
            slots_per_epoch: self.slots_per_epoch,
            n: u32::from(self.n),
            k: u32::from(self.k),
            seed: self.seed,
        }
    }
}

/// VOTES (0x42): a block's first-included votes for slots of `day`. Each
/// vote is in `groups` or in `wide`, never both.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Votes {
    /// The votes whose `w` is 0 or the signer's roster weight, by slot,
    /// ascending, in block order within a slot.
    pub groups: Vec<Group>,
    /// A vote whose `w` is neither 0 nor its roster weight: none under
    /// rule versions 1 to 3, kept so the format never assumes it.
    pub wide: Vec<Wide>,
}

/// One slot's votes in VOTES' `groups`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Group {
    pub slot: u64,
    pub votes: Vec<GroupVote>,
}

/// A vote in a group: its signer's place on `day`'s roster, and its flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupVote {
    pub index: u16,
    pub flags: u8,
}

impl GroupVote {
    /// Counted: its `w` is its roster weight, above 0. 0 when `w` is 0.
    pub const COUNTED: u8 = 0x01;
    /// Earned: its `w` joined its key's KeyDay. Needs `COUNTED`.
    pub const EARNED: u8 = 0x02;
}

/// A vote of VOTES' `wide`: its slot, its signer's place, its `w`, and
/// whether `w` joined its key's KeyDay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wide {
    pub slot: u64,
    pub index: u16,
    pub w: u64,
    pub earned: bool,
}

/// ROSTER (0x43): `day`'s roster as the block's last fix of the day made
/// it, or for the anchor's day as the genesis files give it (`of_fix`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RosterCopy {
    /// The Roster record's `rosterRoot`, `W` and `accounts`.
    pub roster_root: B32,
    pub w: u64,
    pub accounts: u32,
    /// Ascending by keyId, so an entry's place is its index.
    pub entries: Vec<RosterRow>,
}

/// A roster entry: `code` is its BLS public key's last 4 bytes, which a
/// page shows as 8 lowercase hex digits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RosterRow {
    pub key_id: B32,
    pub account: B32,
    pub weight: u64,
    pub code: [u8; 4],
    pub flags: u8,
}

impl RosterRow {
    /// The account's first roster day.
    pub const FIRST: u8 = 0x01;
    /// Active.
    pub const ACTIVE: u8 = 0x02;
}

/// START (0x44): one day of a walk as its start fixed it (7.2, 7.5), from
/// the block that started the walk: `settle::Started`'s day.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DayRecord {
    pub walk_first: u32,
    pub walk_last: u32,
    /// `currencyAsset`, whose `issued` the four running values follow.
    pub currency: B32,
    /// `D` and `Q`.
    pub issuance: u128,
    pub returned: u128,
    /// `T_p` and `T_v`.
    pub slots: u128,
    pub vote_total: u128,
    /// As `daily::DayStart`.
    pub issued_before: u128,
    pub pool_before: u128,
    pub paid_issue: u128,
    pub paid_return: u128,
    /// The four splits: proposer issue, voter issue, proposer return,
    /// voter return.
    pub splits: daily::Splits,
    /// The day's keys in KeyDayAt order (`settle::KeyRead`).
    pub keys: Vec<KeyRow>,
}

/// A key of a START day: its KeyDay, whose account the day's weight goes
/// to, its KeyDayAt index, and its account's incident step on the day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyRow {
    pub key_id: B32,
    pub account: B32,
    pub index: u32,
    pub blocks: u32,
    pub votes: u128,
    pub incident: u8,
}

/// FINAL (0x45), the node's: the roots of `day` a finalization, or a
/// repair, recorded as final.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FinalRoots {
    /// `(height, root)`, ascending by height.
    pub roots: Vec<(u64, B32)>,
    /// The writer's running `contiguous_to` once this record is written.
    pub contiguous_to: u64,
}

/// CHECKED (0x46), the node's: a day's verdict. The one in force is the
/// day's CHECKED with the highest `seq`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// The day's previous `seq` plus 1, from 1.
    pub seq: u64,
    /// The checks that passed, and those that don't apply: `Verdict`'s
    /// bits.
    pub passed: u8,
    pub na: u8,
    /// What check_walk ran on: `WALK_INDEX`, `WALK_REPLAY` or `WALK_NA`.
    pub walk: u8,
    /// Who checked: `BY_LIVE` or `BY_BACKFILL`.
    pub by: u8,
}

impl Verdict {
    /// Nothing missing.
    pub const MISSING: u8 = 0x01;
    pub const CHECK_DAY: u8 = 0x02;
    pub const CHECK_WALK: u8 = 0x04;
    pub const CHECK_ISSUED: u8 = 0x08;
    /// The four checks.
    pub const ALL: u8 = 0x0F;
    /// check_walk ran on the index's Settled rows, on a replay's own units,
    /// or doesn't apply.
    pub const WALK_INDEX: u8 = 0;
    pub const WALK_REPLAY: u8 = 1;
    pub const WALK_NA: u8 = 2;
    /// The live checker, or the backfill.
    pub const BY_LIVE: u8 = 1;
    pub const BY_BACKFILL: u8 = 2;

    /// Whether the verdict passes: each of the four checks passed or does
    /// not apply, and none is both. Fails closed: a bit set in both, which
    /// decode refuses, fails it, as does a bit outside the four.
    pub fn passes(&self) -> bool {
        self.passed & self.na == 0 && self.passed | self.na == Verdict::ALL
    }
}

/// A record decoded: one this build knows, or the kind and version of one
/// it doesn't, which the reader skips and never cuts.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decoded {
    Record(Record),
    Unknown { kind: u8, version: u8 },
}

/// Why bytes are not a good frame or a record of a known kind and version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bad(pub &'static str);

impl core::fmt::Display for Bad {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

/// Why the archive can't give what was asked. `Facts`: a block's facts
/// execution never makes together, or a record past the format's limits
/// (`of_block`). `Record`: a record whose figures its own rules refuse,
/// such as a key's weight past its day's total (the reading helpers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArchiveError {
    Facts(&'static str),
    Record(&'static str),
}

impl core::fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ArchiveError::Facts(why) | ArchiveError::Record(why) => f.write_str(why),
        }
    }
}
