//! The Waves v1 file (P61 4.7, 1.15 and 1.16, rule version 7): 6529.io's
//! groups, waves, decisions, pauses, entries with their recent history,
//! votes, results already made, polls and wave REP at the freeze T_w,
//! which a release carries beside its schedule as `waves` and the waves
//! import writes onto the chain. Its keccak256 is the schedule key
//! `wavesImportFileHash` (0x0660).
//!
//! ```text
//! Waves v1     = uint16 0x411D || uint16 1 || WavesHeader
//!                || list<GroupRow> (<= 65,536)       || list<MemberRow> (<= 1,048,576)
//!                || list<WaveRow> (<= 65,536)        || list<DecisionRow> (<= 65,536)
//!                || list<PauseRow> (<= 65,536)       || list<EntryRow> (<= 1,048,576)
//!                || list<VoteRow> (<= 4,194,304)     || list<ResultRow> (<= 262,144)
//!                || list<PollRow> (<= 65,536)        || list<WaveRepRow> (<= 1,048,576)
//! WavesHeader  = (uint64 freezeMs, bytes20 exporterRevision, bytes32 identitiesFileHash,
//!                 bytes32 docsRoot, bytes32 dropArchiveRoot, uint8 mainStage,
//!                 bytes16 mainStageDecision, uint32 groupCount, uint32 memberCount,
//!                 uint32 waveCount, uint32 decisionCount, uint32 pauseCount, uint32 entryCount,
//!                 uint32 voteCount, uint32 resultCount, uint32 pollCount, uint32 waveRepCount)
//! GroupRow     = (bytes16 legacyId, bytes16 controller, bytes32 defHash, uint8 predicateMode,
//!                 list<RowClause> clauses (<= 16), list<RowMember> includes (<= 16),
//!                 list<RowMember> excludes (<= 16), uint32 storedIncludes, uint32 storedExcludes,
//!                 uint64 createdMs)
//! RowClause    = (uint8 metric, bytes32 category, bytes16 rater, int64 min, int64 max)
//! RowMember    = (uint8 kind, bytes32 value)
//! MemberRow    = (bytes16 group, uint8 list, RowMember member)
//! WaveRow      = (bytes16 legacyId, bytes16 controller, bytes16 readGroup, bytes16 postGroup,
//!                 bytes16 adminGroup, bytes metadataCid (<= 64), uint8 status, uint64 createdMs)
//! WaveRepRow   = (bytes16 rater, bytes16 wave, string category (<= 100), int64 value)
//! DecisionRow  = (bytes16 legacyId, bytes16 wave, bytes16 submitGroup, bytes16 voteGroup,
//!                 bytes metadataCid (<= 64), DecisionConfig config, string creditCategory (<= 100),
//!                 bytes16 creditor, uint8 status, uint8 phase, uint32 configVersion,
//!                 uint32 nextOccurrence, uint64 nextResultTime, uint32 pauseSeq, uint64 createdMs)
//! PauseRow     = (bytes16 decision, uint32 pauseId, uint64 start, uint64 end, uint16 reason,
//!                 uint32 version, uint8 status)
//! EntryRow     = (bytes16 legacyId, bytes16 decision, bytes16 author, bytes32 manifestHash,
//!                 bytes contentCid (<= 64), uint8 status, uint64 createdMs, uint64 lastIncreaseMs,
//!                 uint64 resultTime, uint8 rank, list<HistoryRow> history (<= 131,000))
//! HistoryRow   = (uint64 t, int128 totalAfter)
//! VoteRow      = (bytes16 decision, bytes16 voter, bytes16 entry, int64 value)
//! ResultRow    = (bytes16 decision, uint64 D, uint32 occurrence, uint8 status, uint32 pauseId,
//!                 list<WinnerRow> winners (<= 16))
//! WinnerRow    = (bytes16 entry, uint8 rank, int128 score)
//! PollRow      = (bytes16 legacyId, bytes16 wave, bytes32 optionsHash, uint8 optionCount,
//!                 uint8 maxChoices, uint64 closeTime, uint64 minTdh, bool onlyPosters,
//!                 uint32 ballots, list<uint32> tallies (<= 32))
//! ```
//!
//! `DecisionConfig` is rule version 7's, P40 8.7's 21 fields and 1.16's
//! four (`ballots`, `threshold`, `holdMs`, `maxWinners`); a row holds zero
//! in its items 3 and 4 (`creditParam`, `creditor`), which the import maps
//! from `creditCategory` and `creditor`.
//!
//! One module for both sides: the snapshot tooling builds a [`WavesFile`]
//! and writes it with [`WavesFile::encode`]; a node reads it with
//! [`WavesFile::read`], which is [`check_length`] and [`WavesFile::decode`]
//! (4.7's rule 1, at most 64 MiB, then exact CE) and [`WavesFile::check`]
//! (rules 2 to 10; rule 7 is 1.16's rules
//! for its rows). A node's start check refuses a file either refuses
//! (0x2C27, field 7), so the import never meets a malformed one. The
//! tooling's own checks (the exporters agree, each document and archive
//! hashes to its leaf) are not here; [`docs_root`] and
//! [`drop_archive_root`] compute the two roots the header commits to.

use std::collections::{BTreeMap, BTreeSet};

use crate::codes;
use crate::hash::{keccak256, list_root, Abi, B32, ZERO32};
use crate::ids::{category_id, is_cid};
use crate::schema::Reader;
use crate::text::is_category_name;

/// The file's schema ID (P61 appendix B).
pub const WAVES_SCHEMA: u16 = 0x411D;
/// Its version.
pub const VERSION: u16 = 1;

/// The lists' CE maxima.
pub const MAX_GROUPS: u32 = 65_536;
pub const MAX_MEMBERS: u32 = 1_048_576;
pub const MAX_WAVES: u32 = 65_536;
pub const MAX_DECISIONS: u32 = 65_536;
pub const MAX_PAUSES: u32 = 65_536;
pub const MAX_ENTRIES: u32 = 1_048_576;
pub const MAX_VOTES: u32 = 4_194_304;
pub const MAX_RESULTS: u32 = 262_144;
pub const MAX_POLLS: u32 = 65_536;
pub const MAX_WAVE_REP: u32 = 1_048_576;
/// A group's clauses and each inline list.
pub const MAX_CLAUSES: u32 = 16;
pub const MAX_INLINE: u32 = 16;
pub const MAX_CID: u32 = 64;
pub const MAX_CATEGORY: u32 = 100;
pub const MAX_GAPS: u32 = 16;
pub const MAX_HISTORY: u32 = 131_000;
pub const MAX_WINNERS: u32 = 16;
pub const MAX_TALLIES: u32 = 32;

/// A 6529.io UUID: a profile, group, wave, competition, drop or poll.
pub type Uuid = [u8; 16];
pub const ZERO16: Uuid = [0; 16];
/// `ALL`, the category word every category's total sums into.
pub const ALL: B32 = [0xff; 32];
/// The largest size an imported history row's `totalAfter` may have, and
/// an imported `integralAt` (1.16's rows rule 3).
pub const IMPORT_TOTAL_MAX: u128 = 1 << 80;
pub const IMPORT_INTEGRAL_MAX: u128 = 1 << 120;
/// An imported uint32 counter (configVersion, pauseSeq, nextOccurrence, a
/// pause's version, a result's occurrence) stays below it, so a native
/// step's + 1 never wraps (1.16's rows rules 1, 2 and 5).
pub const COUNTER_LIMIT: u32 = 1 << 31;
/// An imported schedule time (a config's times, nextResultTime, a pause's
/// start and end, a poll's closeTime) is at most T_w plus this, the most
/// maxGapMs may be (1.16's rows rules 1, 2 and 6).
pub const FUTURE_MAX: u64 = (1 << 53) - 1;
/// 3.2's largest maxLivePauses: an ENDED or ARCHIVED decision's live
/// pauses stay within it, as after a lowered key (1.16's rows rule 2).
pub const LIVE_PAUSES_MOST: u32 = 64;
/// 4.7's waves rule 1 bound: at most 67,108,864 bytes (64 MiB), a length
/// a node checks before it reads or hashes the file, as the identities
/// file's rule 1 does for its 256 MiB ([`check_length`]). It holds the
/// import to about 2.8 million units (24 bytes the smallest, a history
/// row).
pub const WAVES_FILE_MAX_BYTES: u64 = 67_108_864;
/// AuthorEntries.active, a uint8: an ENDED or ARCHIVED decision's ACTIVE
/// entries of one author stay within it (1.16's rows rule 3(b)).
pub const AUTHOR_ENTRIES_MOST: u32 = 255;
/// 4.7's rule 11: `freezeMs` at most the activationTimeMs of the entry
/// that sets `wavesImportFileHash`, and at least the genesis time T0,
/// checked after rules 1 to 10 ([`WavesFile::check_activation`]).
pub const RULE_ACTIVATION: u8 = 11;
/// The most a rater's sizes may sum to: RATING_SET's bound on `spent`.
pub const MAX_SPENT: u64 = 1 << 59;

/// Group modes, clause metrics, member kinds and lists (P40 5.1).
pub const LIST_ONLY: u8 = 1;
pub const ALL_CLAUSES: u8 = 2;
pub const METRIC_TDH: u8 = 1;
pub const METRIC_REP: u8 = 2;
pub const METRIC_NIC: u8 = 3;
pub const METRIC_LEVEL: u8 = 4;
pub const MEMBER_PROFILE: u8 = 1;
pub const MEMBER_ADDRESS: u8 = 2;
pub const LIST_INCLUDE: u8 = 1;
pub const LIST_EXCLUDE: u8 = 2;
/// A wave's status.
pub const WAVE_OPEN: u8 = 1;
pub const WAVE_CLOSED: u8 = 2;
/// The header's Main Stage choice (1.15).
pub const MAIN_LIVE: u8 = 1;
pub const MAIN_CLOSED: u8 = 2;
pub const MAIN_OUT: u8 = 3;
/// 1.16's enumerations: a decision's kind, credit source and scope, its
/// status and phase; an entry's status; a pause's; a result's.
pub const RANK: u8 = 1;
pub const APPROVE: u8 = 2;
pub const CREDIT_TDH: u8 = 1;
// 2 and 3, 6529.io's numbers in the file, kept only for the import's refusal.
pub const CREDIT_XTDH: u8 = 2;
pub const CREDIT_TDH_XTDH: u8 = 3;
pub const CREDIT_REP: u8 = 4;
/// CARD_SET_TDH: defined, and refused at step 6 in rule version 7.
pub const CREDIT_CARD_SET_TDH: u8 = 5;
pub const SCOPE_DECISION: u8 = 1;
pub const SCOPE_ENTRY: u8 = 2;
pub const DRAFT: u8 = 1;
pub const PUBLISHED: u8 = 2;
pub const ENDED: u8 = 3;
pub const ARCHIVED: u8 = 4;
pub const PHASE_OPEN: u8 = 1;
pub const ENTRY_ACTIVE: u8 = 1;
pub const ENTRY_WINNER: u8 = 2;
pub const PAUSE_ACTIVE: u8 = 1;
pub const PAUSE_REMOVED: u8 = 2;
pub const RESULT_SKIPPED: u8 = 1;
pub const RESULT_DECIDED: u8 = 2;
/// The most options a poll has, and winners a result keeps.
pub const MAX_POLL_OPTIONS: u8 = 32;
pub const RESULT_WINNERS: u8 = 16;

/// The header.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Header {
    /// T_w, when 6529.io stopped taking wave changes, protocol ms.
    pub freeze_ms: u64,
    pub exporter_revision: [u8; 20],
    /// The Identities v1 file's keccak256, the schedule's `importFileHash`.
    pub identities_file_hash: B32,
    pub docs_root: B32,
    pub drop_archive_root: B32,
    /// 1 LIVE, 2 CLOSED, 3 OUT.
    pub main_stage: u8,
    /// The Main Stage's competition UUID; zero when 6529.io has none.
    pub main_stage_decision: Uuid,
    pub group_count: u32,
    pub member_count: u32,
    pub wave_count: u32,
    pub decision_count: u32,
    pub pause_count: u32,
    pub entry_count: u32,
    pub vote_count: u32,
    pub result_count: u32,
    pub poll_count: u32,
    pub wave_rep_count: u32,
}

/// A clause: a metric's bounds, a REP clause's category and rater.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RowClause {
    pub metric: u8,
    pub category: B32,
    /// Zero, or a profile.
    pub rater: Uuid,
    pub min: i64,
    pub max: i64,
}

impl RowClause {
    /// Its CE bytes (uint8, bytes32, bytes16, int64, int64), the order a
    /// group's clauses ascend by (4.7 rule 4).
    pub fn ce(&self) -> [u8; 65] {
        let mut b = [0u8; 65];
        b[0] = self.metric;
        b[1..33].copy_from_slice(&self.category);
        b[33..49].copy_from_slice(&self.rater);
        b[49..57].copy_from_slice(&self.min.to_be_bytes());
        b[57..].copy_from_slice(&self.max.to_be_bytes());
        b
    }
}

/// A list member: kind 1 a profile (its UUID, then 16 zero bytes), kind 2
/// an address word.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct RowMember {
    pub kind: u8,
    pub value: B32,
}

impl RowMember {
    /// A profile member.
    pub fn profile(u: &Uuid) -> RowMember {
        let mut value = ZERO32;
        value[..16].copy_from_slice(u);
        RowMember { kind: MEMBER_PROFILE, value }
    }

    /// An address member.
    pub fn address(a: &[u8; 20]) -> RowMember {
        RowMember { kind: MEMBER_ADDRESS, value: crate::hash::address_word(a) }
    }

    /// Its CE bytes, the order lists and member rows ascend by.
    pub fn ce(&self) -> [u8; 33] {
        let mut b = [0u8; 33];
        b[0] = self.kind;
        b[1..].copy_from_slice(&self.value);
        b
    }
}

/// A group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupRow {
    /// The group id's UUID (a short id decoded).
    pub legacy_id: Uuid,
    pub controller: Uuid,
    /// Zero, or a definition document's commitment.
    pub def_hash: B32,
    pub predicate_mode: u8,
    pub clauses: Vec<RowClause>,
    pub includes: Vec<RowMember>,
    pub excludes: Vec<RowMember>,
    pub stored_includes: u32,
    pub stored_excludes: u32,
    pub created_ms: u64,
}

/// A stored member: one of a group's lists of more than 16.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberRow {
    pub group: Uuid,
    pub list: u8,
    pub member: RowMember,
}

/// A wave: public only, its `read_group` zero (`RULE_PUBLIC`); no members-only or DM wave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaveRow {
    pub legacy_id: Uuid,
    pub controller: Uuid,
    /// Group UUIDs; zero for none.
    pub read_group: Uuid,
    pub post_group: Uuid,
    pub admin_group: Uuid,
    pub metadata_cid: Vec<u8>,
    pub status: u8,
    pub created_ms: u64,
}

/// Rule version 7's DecisionConfig (1.16): P40 8.7's 21 fields, then
/// `ballots`, `threshold`, `holdMs` and `maxWinners`. `creditor` is CE's
/// `optional<bytes32>`: zero is absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecisionConfig {
    pub kind: u8,
    pub credit_source: u8,
    pub credit_param: B32,
    pub creditor: B32,
    pub credit_scope: u8,
    pub credit_mode: u8,
    pub min_vote: i64,
    pub max_vote: i64,
    pub per_entry_cap: u64,
    pub participation_start: u64,
    pub participation_end: u64,
    pub voting_start: u64,
    pub voting_end: u64,
    pub first_result: u64,
    pub gaps: Vec<u64>,
    pub rolling: bool,
    pub schedule_end: u64,
    pub time_lock: u64,
    pub winners_per_result: u8,
    pub max_entries_per_author: u8,
    pub outcome_template_hash: B32,
    pub ballots: u8,
    pub threshold: i64,
    pub hold_ms: u64,
    pub max_winners: u32,
}

impl DecisionConfig {
    /// 1.16's "counted": RANK with a result time. Only such a decision is
    /// ever counted, and only its entries keep history.
    pub fn counted(&self) -> bool {
        self.kind == RANK && self.first_result != 0
    }

    /// Its CE bytes (P28 2.6).
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.kind);
        out.push(self.credit_source);
        out.extend_from_slice(&self.credit_param);
        match self.creditor == ZERO32 {
            true => out.push(0),
            false => {
                out.push(1);
                out.extend_from_slice(&self.creditor);
            }
        }
        out.push(self.credit_scope);
        out.push(self.credit_mode);
        out.extend_from_slice(&self.min_vote.to_be_bytes());
        out.extend_from_slice(&self.max_vote.to_be_bytes());
        for x in [
            self.per_entry_cap,
            self.participation_start,
            self.participation_end,
            self.voting_start,
            self.voting_end,
            self.first_result,
        ] {
            out.extend_from_slice(&x.to_be_bytes());
        }
        out.extend_from_slice(&(self.gaps.len() as u32).to_be_bytes());
        for g in &self.gaps {
            out.extend_from_slice(&g.to_be_bytes());
        }
        out.push(u8::from(self.rolling));
        out.extend_from_slice(&self.schedule_end.to_be_bytes());
        out.extend_from_slice(&self.time_lock.to_be_bytes());
        out.push(self.winners_per_result);
        out.push(self.max_entries_per_author);
        out.extend_from_slice(&self.outcome_template_hash);
        out.push(self.ballots);
        out.extend_from_slice(&self.threshold.to_be_bytes());
        out.extend_from_slice(&self.hold_ms.to_be_bytes());
        out.extend_from_slice(&self.max_winners.to_be_bytes());
    }
}

/// A decision (6529.io's v3 competition).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DecisionRow {
    pub legacy_id: Uuid,
    pub wave: Uuid,
    pub submit_group: Uuid,
    pub vote_group: Uuid,
    pub metadata_cid: Vec<u8>,
    pub config: DecisionConfig,
    /// REP credit's category name; empty for the other sources.
    pub credit_category: String,
    /// Zero, or REP credit's creditor profile.
    pub creditor: Uuid,
    pub status: u8,
    pub phase: u8,
    pub config_version: u32,
    pub next_occurrence: u32,
    pub next_result_time: u64,
    pub pause_seq: u32,
    pub created_ms: u64,
}

/// A pause of a decision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PauseRow {
    pub decision: Uuid,
    pub pause_id: u32,
    pub start: u64,
    pub end: u64,
    pub reason: u16,
    pub version: u32,
    pub status: u8,
}

/// One change of an entry's total.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoryRow {
    pub t: u64,
    pub total_after: i128,
}

/// An entry (a drop submitted to a decision).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryRow {
    pub legacy_id: Uuid,
    pub decision: Uuid,
    pub author: Uuid,
    pub manifest_hash: B32,
    pub content_cid: Vec<u8>,
    pub status: u8,
    pub created_ms: u64,
    pub last_increase_ms: u64,
    pub result_time: u64,
    pub rank: u8,
    pub history: Vec<HistoryRow>,
}

/// A current vote.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VoteRow {
    pub decision: Uuid,
    pub voter: Uuid,
    pub entry: Uuid,
    pub value: i64,
}

/// A winner of a result.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WinnerRow {
    pub entry: Uuid,
    pub rank: u8,
    pub score: i128,
}

/// A result already made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResultRow {
    pub decision: Uuid,
    pub d: u64,
    pub occurrence: u32,
    pub status: u8,
    pub pause_id: u32,
    pub winners: Vec<WinnerRow>,
}

/// A poll, imported closed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PollRow {
    pub legacy_id: Uuid,
    pub wave: Uuid,
    pub options_hash: B32,
    pub option_count: u8,
    pub max_choices: u8,
    pub close_time: u64,
    pub min_tdh: u64,
    pub only_posters: bool,
    pub ballots: u32,
    pub tallies: Vec<u32>,
}

/// A wave REP rating.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaveRepRow {
    pub rater: Uuid,
    pub wave: Uuid,
    /// A category name; empty for none.
    pub category: String,
    pub value: i64,
}

impl WaveRepRow {
    /// `categoryId`: 5.5's id of the name, zero for an empty name.
    pub fn category_id(&self) -> B32 {
        match self.category.is_empty() {
            true => ZERO32,
            false => category_id(&self.category),
        }
    }
}

/// A whole file.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WavesFile {
    pub header: Header,
    pub groups: Vec<GroupRow>,
    pub members: Vec<MemberRow>,
    pub waves: Vec<WaveRow>,
    pub decisions: Vec<DecisionRow>,
    pub pauses: Vec<PauseRow>,
    pub entries: Vec<EntryRow>,
    pub votes: Vec<VoteRow>,
    pub results: Vec<ResultRow>,
    pub polls: Vec<PollRow>,
    pub wave_rep: Vec<WaveRepRow>,
}

/// Why a file is refused, by 4.7's rule (`rule`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileError {
    /// Rule 1: the bytes are not exact CE of the layout (the CE code, P28,
    /// and the byte it was found at).
    Decode { code: u16, at: usize },
    /// Rule 1: not schema 0x411D version 1.
    Schema { id: u16, version: u16 },
    /// Rule 1: a header count other than its list's length.
    Count { list: &'static str, header: u32, actual: usize },
    /// Rule 1's length bound ([`check_length`]), and rules 2 to 6 and 8
    /// to 10.
    Rule { rule: u8, why: String },
    /// Rule 7: 1.16's rules for its rows, item 1 decisions, 2 pauses, 3
    /// entries, 4 votes, 5 results, 6 polls.
    Rows { item: u8, why: String },
}

impl FileError {
    /// The number of 4.7's rule it breaks, 1 to 10.
    pub fn rule(&self) -> u8 {
        match self {
            FileError::Decode { .. } | FileError::Schema { .. } | FileError::Count { .. } => 1,
            FileError::Rule { rule, .. } => *rule,
            FileError::Rows { .. } => 7,
        }
    }

    /// For rule 7, the item of 1.16's rows rules; 0 otherwise.
    pub fn item(&self) -> u8 {
        match self {
            FileError::Rows { item, .. } => *item,
            _ => 0,
        }
    }
}

impl core::fmt::Display for FileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let r = self.rule();
        match self {
            FileError::Decode { code, at } => {
                write!(f, "rule {r}: not exact CE at byte {at} ({})", codes::name(*code))
            }
            FileError::Schema { id, version } => {
                write!(f, "rule {r}: schema 0x{id:04X} version {version}, not Waves v1")
            }
            FileError::Count { list, header, actual } => {
                write!(f, "rule {r}: the header counts {header} {list}, the list holds {actual}")
            }
            FileError::Rule { why, .. } => write!(f, "rule {r}: {why}"),
            FileError::Rows { item, why } => write!(f, "rule 7, item {item}: {why}"),
        }
    }
}

impl std::error::Error for FileError {}

/// 4.7's waves rule 1 bound on a file of `n` bytes, which a node checks
/// before it reads or hashes the file (the reference's `check_length`;
/// chain-exec's waves kind gives the runner the same cap, so a longer file
/// is refused whatever its hash). [`WavesFile::read`] checks it first.
pub fn check_length(n: u64) -> Result<(), FileError> {
    match n > WAVES_FILE_MAX_BYTES {
        true => Err(rule(1, format!("{} bytes, more than {}", commas(n), commas(WAVES_FILE_MAX_BYTES)))),
        false => Ok(()),
    }
}

/// `n` in groups of three digits, as the reference's `format(n, ",")`.
fn commas(n: u64) -> String {
    let d = n.to_string();
    let mut out = String::with_capacity(d.len() + d.len() / 3);
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn rule(rule: u8, why: impl Into<String>) -> FileError {
    FileError::Rule { rule, why: why.into() }
}

fn rows(item: u8, why: impl Into<String>) -> FileError {
    FileError::Rows { item, why: why.into() }
}

/// `wavesImportFileHash` of a file's bytes: their keccak256.
pub fn file_hash(bytes: &[u8]) -> B32 {
    keccak256(bytes)
}

pub use crate::ids::legacy_object_id;

/// `docsRoot` (4.7): the list root over `H("6529.WaveDoc.v1", uint8
/// docClass, bytes32 ref, bytes32 keccak256(doc))`, ascending by
/// (docClass, ref). `docs` holds (docClass, ref, the document's bytes).
pub fn docs_root(docs: &[(u8, B32, Vec<u8>)]) -> B32 {
    let mut d: Vec<&(u8, B32, Vec<u8>)> = docs.iter().collect();
    d.sort_by_key(|x| (x.0, x.1));
    let leaves: Vec<B32> = d
        .iter()
        .map(|(c, r, doc)| Abi::tagged("6529.WaveDoc.v1").uint((*c).into()).bytes32(r).bytes32(&keccak256(doc)).hash())
        .collect();
    list_root("6529.WaveDocs.v1", &leaves)
}

/// `dropArchiveRoot` (4.7): the list root over `H("6529.DropArchive.v1",
/// bytes32 waveId, bytes32 keccak256(archive))`, ascending by the chain's
/// waveId. `archives` holds (waveId, the archive's bytes).
pub fn drop_archive_root(archives: &[(B32, Vec<u8>)]) -> B32 {
    let mut a: Vec<&(B32, Vec<u8>)> = archives.iter().collect();
    a.sort_by_key(|x| x.0);
    let leaves: Vec<B32> = a
        .iter()
        .map(|(w, arc)| Abi::tagged("6529.DropArchive.v1").bytes32(w).bytes32(&keccak256(arc)).hash())
        .collect();
    list_root("6529.DropArchives.v1", &leaves)
}

/// 4.7's rule 10, which refuses a wave row with a non-zero `readGroup`: the
/// import carries public waves only (the coordinator's private-default
/// ruling, Tue 24 Nov; P61 at the reference), checked in rule
/// 6's pass right after a wave's group check. Rows naming a wave the file
/// leaves out keep rules 7.1, 7.6 and 8.
pub const RULE_PUBLIC: u8 = 10;

/// What rule 7's rows are held to: the rule set's keys at the entry that
/// sets `wavesImportFileHash`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// `maxVoteAbs` (0x0609).
    pub max_vote_abs: u64,
    /// 0x0661-0x0667.
    pub max_decisions_per_wave: u16,
    pub max_entries_per_author: u8,
    pub min_gap_ms: u64,
    pub max_gap_ms: u64,
    pub max_time_lock_ms: u64,
    pub max_live_pauses: u16,
    pub max_active_entries: u16,
}

impl Limits {
    /// Rule version 7's entry as P61 3.2 lists it:
    /// `maxEntriesPerAuthor` 255 and `maxGapMs` 200 years, since 6529.io
    /// allows 100 entries an author and leaves most unset (the export
    /// writes 255), and has a live 10-year gap and ended ones of 191 years.
    pub const ROW7: Limits = Limits {
        max_vote_abs: (1 << 53) - 1,
        max_decisions_per_wave: 64,
        max_entries_per_author: 255,
        min_gap_ms: 3_600_000,
        max_gap_ms: 6_307_200_000_000,
        max_time_lock_ms: 2_592_000_000,
        max_live_pauses: 16,
        max_active_entries: 1_024,
    };
}

/// What the start check holds a file to beyond its own bytes.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    /// The schedule's non-zero `importFileHash` (zero when it sets none,
    /// which rule 2 then refuses).
    pub identities_hash: B32,
    /// The non-zero `legacyId`s of that identities file's identities.
    pub profiles: &'a BTreeSet<Uuid>,
    pub limits: Limits,
}

/// The reader with the byte position of its first failure.
struct In<'a> {
    r: Reader<'a>,
}

impl<'a> In<'a> {
    fn fail(&self, code: u16) -> FileError {
        FileError::Decode { code, at: self.r.position() }
    }
    fn n<T>(&self, x: Result<T, u16>) -> Result<T, FileError> {
        x.map_err(|c| self.fail(c))
    }
    fn u8(&mut self) -> Result<u8, FileError> {
        let x = self.r.u8();
        self.n(x)
    }
    fn u16(&mut self) -> Result<u16, FileError> {
        let x = self.r.u16();
        self.n(x)
    }
    fn u32(&mut self) -> Result<u32, FileError> {
        let x = self.r.u32();
        self.n(x)
    }
    fn u64(&mut self) -> Result<u64, FileError> {
        let x = self.r.u64();
        self.n(x)
    }
    fn i64(&mut self) -> Result<i64, FileError> {
        let x = self.r.u64();
        self.n(x).map(|v| v as i64)
    }
    fn i128(&mut self) -> Result<i128, FileError> {
        let x = self.r.u128();
        self.n(x).map(|v| v as i128)
    }
    fn b32(&mut self) -> Result<B32, FileError> {
        let x = self.r.b32();
        self.n(x)
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], FileError> {
        let x = self.r.take(N);
        self.n(x).map(|b| b.try_into().expect("N bytes"))
    }
    fn boolean(&mut self) -> Result<bool, FileError> {
        let at = self.r.position();
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(FileError::Decode { code: codes::MALFORMED, at }),
        }
    }
    /// CE's `optional<bytes32>`: tag 0 is zero; tag 1 a non-zero word.
    fn opt_b32(&mut self) -> Result<B32, FileError> {
        let at = self.r.position();
        match self.u8()? {
            0 => Ok(ZERO32),
            1 => match self.b32()? {
                w if w == ZERO32 => Err(FileError::Decode { code: codes::MALFORMED, at }),
                w => Ok(w),
            },
            _ => Err(FileError::Decode { code: codes::MALFORMED, at }),
        }
    }
    fn count(&mut self, max: u32) -> Result<usize, FileError> {
        let x = self.r.len_prefix(max);
        self.n(x)
    }
    fn bytes(&mut self, max: u32) -> Result<Vec<u8>, FileError> {
        let n = self.count(max)?;
        let x = self.r.take(n);
        self.n(x).map(<[u8]>::to_vec)
    }
    /// A CE string: UTF-8 with no NUL (P28 2.6), else BAD_TEXT.
    fn string(&mut self, max: u32) -> Result<String, FileError> {
        let start = self.r.position();
        let b = self.bytes(max)?;
        match String::from_utf8(b) {
            Ok(s) if !s.contains('\0') => Ok(s),
            _ => Err(FileError::Decode { code: codes::BAD_TEXT, at: start }),
        }
    }
    fn member(&mut self) -> Result<RowMember, FileError> {
        Ok(RowMember { kind: self.u8()?, value: self.b32()? })
    }
    fn members(&mut self) -> Result<Vec<RowMember>, FileError> {
        let n = self.count(MAX_INLINE)?;
        (0..n).map(|_| self.member()).collect()
    }
    fn config(&mut self) -> Result<DecisionConfig, FileError> {
        Ok(DecisionConfig {
            kind: self.u8()?,
            credit_source: self.u8()?,
            credit_param: self.b32()?,
            creditor: self.opt_b32()?,
            credit_scope: self.u8()?,
            credit_mode: self.u8()?,
            min_vote: self.i64()?,
            max_vote: self.i64()?,
            per_entry_cap: self.u64()?,
            participation_start: self.u64()?,
            participation_end: self.u64()?,
            voting_start: self.u64()?,
            voting_end: self.u64()?,
            first_result: self.u64()?,
            gaps: {
                let n = self.count(MAX_GAPS)?;
                (0..n).map(|_| self.u64()).collect::<Result<Vec<u64>, FileError>>()?
            },
            rolling: self.boolean()?,
            schedule_end: self.u64()?,
            time_lock: self.u64()?,
            winners_per_result: self.u8()?,
            max_entries_per_author: self.u8()?,
            outcome_template_hash: self.b32()?,
            ballots: self.u8()?,
            threshold: self.i64()?,
            hold_ms: self.u64()?,
            max_winners: self.u32()?,
        })
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn put_len(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u32).to_be_bytes());
}

fn put_member(out: &mut Vec<u8>, m: &RowMember) {
    out.push(m.kind);
    out.extend_from_slice(&m.value);
}

/// Whether `w` is a non-zero address word: 12 zero bytes, then an address
/// that is not zero.
pub fn is_address_word(w: &B32) -> bool {
    w[..12].iter().all(|&b| b == 0) && *w != ZERO32
}

/// Each row's place by its key, the first of a key that appears twice
/// (which the list's order rule refuses before anything reads it).
fn index_by<T>(rows: &[T], key: impl Fn(&T) -> Uuid) -> BTreeMap<Uuid, usize> {
    let mut m = BTreeMap::new();
    for (i, r) in rows.iter().enumerate() {
        m.entry(key(r)).or_insert(i);
    }
    m
}

impl WavesFile {
    /// The header's ten counts set to the lists' lengths.
    pub fn with_counts(mut self) -> WavesFile {
        let h = &mut self.header;
        h.group_count = self.groups.len() as u32;
        h.member_count = self.members.len() as u32;
        h.wave_count = self.waves.len() as u32;
        h.decision_count = self.decisions.len() as u32;
        h.pause_count = self.pauses.len() as u32;
        h.entry_count = self.entries.len() as u32;
        h.vote_count = self.votes.len() as u32;
        h.result_count = self.results.len() as u32;
        h.poll_count = self.polls.len() as u32;
        h.wave_rep_count = self.wave_rep.len() as u32;
        self
    }

    /// The file's CE bytes, as given: it encodes what it holds, so a file
    /// that breaks a rule encodes too, and `read` refuses it.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&WAVES_SCHEMA.to_be_bytes());
        out.extend_from_slice(&VERSION.to_be_bytes());
        let h = &self.header;
        out.extend_from_slice(&h.freeze_ms.to_be_bytes());
        out.extend_from_slice(&h.exporter_revision);
        out.extend_from_slice(&h.identities_file_hash);
        out.extend_from_slice(&h.docs_root);
        out.extend_from_slice(&h.drop_archive_root);
        out.push(h.main_stage);
        out.extend_from_slice(&h.main_stage_decision);
        for c in [
            h.group_count,
            h.member_count,
            h.wave_count,
            h.decision_count,
            h.pause_count,
            h.entry_count,
            h.vote_count,
            h.result_count,
            h.poll_count,
            h.wave_rep_count,
        ] {
            out.extend_from_slice(&c.to_be_bytes());
        }
        put_len(&mut out, self.groups.len());
        for g in &self.groups {
            out.extend_from_slice(&g.legacy_id);
            out.extend_from_slice(&g.controller);
            out.extend_from_slice(&g.def_hash);
            out.push(g.predicate_mode);
            put_len(&mut out, g.clauses.len());
            for c in &g.clauses {
                out.push(c.metric);
                out.extend_from_slice(&c.category);
                out.extend_from_slice(&c.rater);
                out.extend_from_slice(&c.min.to_be_bytes());
                out.extend_from_slice(&c.max.to_be_bytes());
            }
            for list in [&g.includes, &g.excludes] {
                put_len(&mut out, list.len());
                for m in list {
                    put_member(&mut out, m);
                }
            }
            out.extend_from_slice(&g.stored_includes.to_be_bytes());
            out.extend_from_slice(&g.stored_excludes.to_be_bytes());
            out.extend_from_slice(&g.created_ms.to_be_bytes());
        }
        put_len(&mut out, self.members.len());
        for m in &self.members {
            out.extend_from_slice(&m.group);
            out.push(m.list);
            put_member(&mut out, &m.member);
        }
        put_len(&mut out, self.waves.len());
        for w in &self.waves {
            out.extend_from_slice(&w.legacy_id);
            out.extend_from_slice(&w.controller);
            out.extend_from_slice(&w.read_group);
            out.extend_from_slice(&w.post_group);
            out.extend_from_slice(&w.admin_group);
            put_bytes(&mut out, &w.metadata_cid);
            out.push(w.status);
            out.extend_from_slice(&w.created_ms.to_be_bytes());
        }
        put_len(&mut out, self.decisions.len());
        for d in &self.decisions {
            out.extend_from_slice(&d.legacy_id);
            out.extend_from_slice(&d.wave);
            out.extend_from_slice(&d.submit_group);
            out.extend_from_slice(&d.vote_group);
            put_bytes(&mut out, &d.metadata_cid);
            d.config.encode(&mut out);
            put_bytes(&mut out, d.credit_category.as_bytes());
            out.extend_from_slice(&d.creditor);
            out.push(d.status);
            out.push(d.phase);
            out.extend_from_slice(&d.config_version.to_be_bytes());
            out.extend_from_slice(&d.next_occurrence.to_be_bytes());
            out.extend_from_slice(&d.next_result_time.to_be_bytes());
            out.extend_from_slice(&d.pause_seq.to_be_bytes());
            out.extend_from_slice(&d.created_ms.to_be_bytes());
        }
        put_len(&mut out, self.pauses.len());
        for p in &self.pauses {
            out.extend_from_slice(&p.decision);
            out.extend_from_slice(&p.pause_id.to_be_bytes());
            out.extend_from_slice(&p.start.to_be_bytes());
            out.extend_from_slice(&p.end.to_be_bytes());
            out.extend_from_slice(&p.reason.to_be_bytes());
            out.extend_from_slice(&p.version.to_be_bytes());
            out.push(p.status);
        }
        put_len(&mut out, self.entries.len());
        for e in &self.entries {
            out.extend_from_slice(&e.legacy_id);
            out.extend_from_slice(&e.decision);
            out.extend_from_slice(&e.author);
            out.extend_from_slice(&e.manifest_hash);
            put_bytes(&mut out, &e.content_cid);
            out.push(e.status);
            out.extend_from_slice(&e.created_ms.to_be_bytes());
            out.extend_from_slice(&e.last_increase_ms.to_be_bytes());
            out.extend_from_slice(&e.result_time.to_be_bytes());
            out.push(e.rank);
            put_len(&mut out, e.history.len());
            for h in &e.history {
                out.extend_from_slice(&h.t.to_be_bytes());
                out.extend_from_slice(&h.total_after.to_be_bytes());
            }
        }
        put_len(&mut out, self.votes.len());
        for v in &self.votes {
            out.extend_from_slice(&v.decision);
            out.extend_from_slice(&v.voter);
            out.extend_from_slice(&v.entry);
            out.extend_from_slice(&v.value.to_be_bytes());
        }
        put_len(&mut out, self.results.len());
        for r in &self.results {
            out.extend_from_slice(&r.decision);
            out.extend_from_slice(&r.d.to_be_bytes());
            out.extend_from_slice(&r.occurrence.to_be_bytes());
            out.push(r.status);
            out.extend_from_slice(&r.pause_id.to_be_bytes());
            put_len(&mut out, r.winners.len());
            for w in &r.winners {
                out.extend_from_slice(&w.entry);
                out.push(w.rank);
                out.extend_from_slice(&w.score.to_be_bytes());
            }
        }
        put_len(&mut out, self.polls.len());
        for p in &self.polls {
            out.extend_from_slice(&p.legacy_id);
            out.extend_from_slice(&p.wave);
            out.extend_from_slice(&p.options_hash);
            out.push(p.option_count);
            out.push(p.max_choices);
            out.extend_from_slice(&p.close_time.to_be_bytes());
            out.extend_from_slice(&p.min_tdh.to_be_bytes());
            out.push(u8::from(p.only_posters));
            out.extend_from_slice(&p.ballots.to_be_bytes());
            put_len(&mut out, p.tallies.len());
            for t in &p.tallies {
                out.extend_from_slice(&t.to_be_bytes());
            }
        }
        put_len(&mut out, self.wave_rep.len());
        for r in &self.wave_rep {
            out.extend_from_slice(&r.rater);
            out.extend_from_slice(&r.wave);
            put_bytes(&mut out, r.category.as_bytes());
            out.extend_from_slice(&r.value.to_be_bytes());
        }
        out
    }

    /// 4.7's rule 1: exact CE of the layout, each header count its list's
    /// length. The other rules are `check`'s.
    pub fn decode(bytes: &[u8]) -> Result<WavesFile, FileError> {
        let mut i = In { r: Reader::new(bytes) };
        let (id, version) = (i.u16()?, i.u16()?);
        if (id, version) != (WAVES_SCHEMA, VERSION) {
            return Err(FileError::Schema { id, version });
        }
        let header = Header {
            freeze_ms: i.u64()?,
            exporter_revision: i.fixed()?,
            identities_file_hash: i.b32()?,
            docs_root: i.b32()?,
            drop_archive_root: i.b32()?,
            main_stage: i.u8()?,
            main_stage_decision: i.fixed()?,
            group_count: i.u32()?,
            member_count: i.u32()?,
            wave_count: i.u32()?,
            decision_count: i.u32()?,
            pause_count: i.u32()?,
            entry_count: i.u32()?,
            vote_count: i.u32()?,
            result_count: i.u32()?,
            poll_count: i.u32()?,
            wave_rep_count: i.u32()?,
        };
        let cap = |n: usize| n.min(1 << 16);
        let n = i.count(MAX_GROUPS)?;
        let mut groups = Vec::with_capacity(cap(n));
        for _ in 0..n {
            let legacy_id = i.fixed()?;
            let controller = i.fixed()?;
            let def_hash = i.b32()?;
            let predicate_mode = i.u8()?;
            let c = i.count(MAX_CLAUSES)?;
            let mut clauses = Vec::with_capacity(c);
            for _ in 0..c {
                clauses.push(RowClause {
                    metric: i.u8()?,
                    category: i.b32()?,
                    rater: i.fixed()?,
                    min: i.i64()?,
                    max: i.i64()?,
                });
            }
            groups.push(GroupRow {
                legacy_id,
                controller,
                def_hash,
                predicate_mode,
                clauses,
                includes: i.members()?,
                excludes: i.members()?,
                stored_includes: i.u32()?,
                stored_excludes: i.u32()?,
                created_ms: i.u64()?,
            });
        }
        let n = i.count(MAX_MEMBERS)?;
        let mut members = Vec::with_capacity(cap(n));
        for _ in 0..n {
            members.push(MemberRow { group: i.fixed()?, list: i.u8()?, member: i.member()? });
        }
        let n = i.count(MAX_WAVES)?;
        let mut waves = Vec::with_capacity(cap(n));
        for _ in 0..n {
            waves.push(WaveRow {
                legacy_id: i.fixed()?,
                controller: i.fixed()?,
                read_group: i.fixed()?,
                post_group: i.fixed()?,
                admin_group: i.fixed()?,
                metadata_cid: i.bytes(MAX_CID)?,
                status: i.u8()?,
                created_ms: i.u64()?,
            });
        }
        let n = i.count(MAX_DECISIONS)?;
        let mut decisions = Vec::with_capacity(cap(n));
        for _ in 0..n {
            decisions.push(DecisionRow {
                legacy_id: i.fixed()?,
                wave: i.fixed()?,
                submit_group: i.fixed()?,
                vote_group: i.fixed()?,
                metadata_cid: i.bytes(MAX_CID)?,
                config: i.config()?,
                credit_category: i.string(MAX_CATEGORY)?,
                creditor: i.fixed()?,
                status: i.u8()?,
                phase: i.u8()?,
                config_version: i.u32()?,
                next_occurrence: i.u32()?,
                next_result_time: i.u64()?,
                pause_seq: i.u32()?,
                created_ms: i.u64()?,
            });
        }
        let n = i.count(MAX_PAUSES)?;
        let mut pauses = Vec::with_capacity(cap(n));
        for _ in 0..n {
            pauses.push(PauseRow {
                decision: i.fixed()?,
                pause_id: i.u32()?,
                start: i.u64()?,
                end: i.u64()?,
                reason: i.u16()?,
                version: i.u32()?,
                status: i.u8()?,
            });
        }
        let n = i.count(MAX_ENTRIES)?;
        let mut entries = Vec::with_capacity(cap(n));
        for _ in 0..n {
            let legacy_id = i.fixed()?;
            let decision = i.fixed()?;
            let author = i.fixed()?;
            let manifest_hash = i.b32()?;
            let content_cid = i.bytes(MAX_CID)?;
            let status = i.u8()?;
            let created_ms = i.u64()?;
            let last_increase_ms = i.u64()?;
            let result_time = i.u64()?;
            let rank = i.u8()?;
            let h = i.count(MAX_HISTORY)?;
            let mut history = Vec::with_capacity(cap(h));
            for _ in 0..h {
                history.push(HistoryRow { t: i.u64()?, total_after: i.i128()? });
            }
            entries.push(EntryRow {
                legacy_id,
                decision,
                author,
                manifest_hash,
                content_cid,
                status,
                created_ms,
                last_increase_ms,
                result_time,
                rank,
                history,
            });
        }
        let n = i.count(MAX_VOTES)?;
        let mut votes = Vec::with_capacity(cap(n));
        for _ in 0..n {
            votes.push(VoteRow { decision: i.fixed()?, voter: i.fixed()?, entry: i.fixed()?, value: i.i64()? });
        }
        let n = i.count(MAX_RESULTS)?;
        let mut results = Vec::with_capacity(cap(n));
        for _ in 0..n {
            let decision = i.fixed()?;
            let d = i.u64()?;
            let occurrence = i.u32()?;
            let status = i.u8()?;
            let pause_id = i.u32()?;
            let w = i.count(MAX_WINNERS)?;
            let mut winners = Vec::with_capacity(w);
            for _ in 0..w {
                winners.push(WinnerRow { entry: i.fixed()?, rank: i.u8()?, score: i.i128()? });
            }
            results.push(ResultRow { decision, d, occurrence, status, pause_id, winners });
        }
        let n = i.count(MAX_POLLS)?;
        let mut polls = Vec::with_capacity(cap(n));
        for _ in 0..n {
            let legacy_id = i.fixed()?;
            let wave = i.fixed()?;
            let options_hash = i.b32()?;
            let option_count = i.u8()?;
            let max_choices = i.u8()?;
            let close_time = i.u64()?;
            let min_tdh = i.u64()?;
            let only_posters = i.boolean()?;
            let ballots = i.u32()?;
            let t = i.count(MAX_TALLIES)?;
            let tallies = (0..t).map(|_| i.u32()).collect::<Result<Vec<u32>, FileError>>()?;
            polls.push(PollRow {
                legacy_id,
                wave,
                options_hash,
                option_count,
                max_choices,
                close_time,
                min_tdh,
                only_posters,
                ballots,
                tallies,
            });
        }
        let n = i.count(MAX_WAVE_REP)?;
        let mut wave_rep = Vec::with_capacity(cap(n));
        for _ in 0..n {
            wave_rep.push(WaveRepRow {
                rater: i.fixed()?,
                wave: i.fixed()?,
                category: i.string(MAX_CATEGORY)?,
                value: i.i64()?,
            });
        }
        let end = i.r.finish();
        i.n(end)?;
        let f =
            WavesFile { header, groups, members, waves, decisions, pauses, entries, votes, results, polls, wave_rep };
        let h = &f.header;
        for (list, header, actual) in [
            ("groups", h.group_count, f.groups.len()),
            ("members", h.member_count, f.members.len()),
            ("waves", h.wave_count, f.waves.len()),
            ("decisions", h.decision_count, f.decisions.len()),
            ("pauses", h.pause_count, f.pauses.len()),
            ("entries", h.entry_count, f.entries.len()),
            ("votes", h.vote_count, f.votes.len()),
            ("results", h.result_count, f.results.len()),
            ("polls", h.poll_count, f.polls.len()),
            ("wave REP rows", h.wave_rep_count, f.wave_rep.len()),
        ] {
            if header as usize != actual {
                return Err(FileError::Count { list, header, actual });
            }
        }
        Ok(f)
    }

    /// The file a node accepts: rule 1's length ([`check_length`]), then
    /// `decode`, then `check`.
    pub fn read(bytes: &[u8], ctx: &Context<'_>) -> Result<WavesFile, FileError> {
        check_length(bytes.len() as u64)?;
        let f = WavesFile::decode(bytes)?;
        f.check(ctx)?;
        Ok(f)
    }

    /// 4.7's rule 11, after rules 1 to 10 pass: `freezeMs` at most
    /// `activation_ms`, the activationTimeMs of the entry that sets
    /// `wavesImportFileHash`, then at least `genesis_ms`, the genesis time
    /// T0 (entry 0's activationTimeMs): the reference's `read_file` with
    /// `activation_ms` and `genesis_ms`, in that order.
    pub fn check_activation(&self, activation_ms: u64, genesis_ms: u64) -> Result<(), FileError> {
        if self.header.freeze_ms > activation_ms {
            return Err(rule(RULE_ACTIVATION, "freezeMs after the entry's activation"));
        }
        if self.header.freeze_ms < genesis_ms {
            return Err(rule(RULE_ACTIVATION, "freezeMs before the genesis time"));
        }
        Ok(())
    }

    /// 4.7's rules 2 to 10 on a decoded file, in the reference's order
    /// (`waves.read_file` with `decisions.file_rules` as its rule-7 hook):
    /// rule 2; the groups (rules 4 and 3); the member rows (5 and 3); the
    /// waves (6 and 3); the decisions half's profiles (3) and rows (7); the
    /// wave REP rows (8 and 3); the Main Stage (9). The first rule broken.
    pub fn check(&self, ctx: &Context<'_>) -> Result<(), FileError> {
        let hdr = &self.header;
        let t_w = hdr.freeze_ms;
        let mva = ctx.limits.max_vote_abs;
        let profiles = ctx.profiles;
        if hdr.identities_file_hash == ZERO32 || hdr.identities_file_hash != ctx.identities_hash {
            return Err(rule(2, "the identities file's hash is not the schedule's importFileHash"));
        }
        // Rule 4: the groups.
        if self.groups.windows(2).any(|w| w[0].legacy_id >= w[1].legacy_id) {
            return Err(rule(4, "groups not strictly ascending"));
        }
        let mut groups: BTreeMap<Uuid, &GroupRow> = BTreeMap::new();
        for (gi, g) in self.groups.iter().enumerate() {
            if g.legacy_id == ZERO16 {
                return Err(rule(4, format!("group {gi}: a zero id")));
            }
            if g.created_ms > t_w {
                return Err(rule(4, format!("group {gi}: created after T_w")));
            }
            if !profiles.contains(&g.controller) {
                return Err(rule(3, format!("group {gi}: a controller not in the identities file")));
            }
            if !matches!(g.predicate_mode, LIST_ONLY | ALL_CLAUSES) {
                return Err(rule(4, format!("group {gi}: predicateMode")));
            }
            for c in &g.clauses {
                if !(METRIC_TDH..=METRIC_LEVEL).contains(&c.metric) {
                    return Err(rule(4, format!("group {gi}: a clause's metric")));
                }
                if c.rater != ZERO16 && !profiles.contains(&c.rater) {
                    return Err(rule(3, format!("group {gi}: a clause's rater not in the identities file")));
                }
                let bad = match c.metric {
                    METRIC_REP => c.category == ALL || (c.rater != ZERO16 && c.category == ZERO32),
                    _ => c.category != ZERO32 || c.rater != ZERO16,
                };
                if bad {
                    return Err(rule(4, format!("group {gi}: a clause's category or rater")));
                }
                if c.min.unsigned_abs() > mva || c.max.unsigned_abs() > mva || c.min > c.max {
                    return Err(rule(4, format!("group {gi}: a clause's bounds")));
                }
            }
            if g.clauses.windows(2).any(|w| w[0].ce() >= w[1].ce()) {
                return Err(rule(4, format!("group {gi}: clauses not strictly ascending")));
            }
            for (list, stored) in [(&g.includes, g.stored_includes), (&g.excludes, g.stored_excludes)] {
                for m in list {
                    check_member(m, profiles, 4, gi)?;
                }
                if list.windows(2).any(|w| w[0].ce() >= w[1].ce()) {
                    return Err(rule(4, format!("group {gi}: an inline list not strictly ascending")));
                }
                if stored != 0 && (!list.is_empty() || stored <= MAX_INLINE) {
                    return Err(rule(
                        4,
                        format!("group {gi}: a list both inline and stored, or stored with 16 or fewer"),
                    ));
                }
            }
            if g.predicate_mode == LIST_ONLY
                && (!g.clauses.is_empty() || (g.includes.is_empty() && g.stored_includes == 0))
            {
                return Err(rule(4, format!("group {gi}: LIST_ONLY with a clause or no include list")));
            }
            if g.excludes.iter().any(|x| g.includes.contains(x)) {
                return Err(rule(4, format!("group {gi}: a member in both lists")));
            }
            groups.insert(g.legacy_id, g);
        }
        // Rule 5: the stored members.
        if self
            .members
            .windows(2)
            .any(|w| (w[0].group, w[0].list, w[0].member.ce()) >= (w[1].group, w[1].list, w[1].member.ce()))
        {
            return Err(rule(5, "member rows not strictly ascending"));
        }
        let mut counts: BTreeMap<(Uuid, u8), u32> = BTreeMap::new();
        for (mi, r) in self.members.iter().enumerate() {
            if !groups.contains_key(&r.group) || !matches!(r.list, LIST_INCLUDE | LIST_EXCLUDE) {
                return Err(rule(5, format!("member row {mi}: its group or list")));
            }
            check_member(&r.member, profiles, 5, mi)?;
            *counts.entry((r.group, r.list)).or_insert(0) += 1;
        }
        // No member in both of a group's lists, stored rows and inline
        // lists together (rule 4 held the inline lists to each other).
        let mut lists: BTreeMap<(Uuid, RowMember), u8> = BTreeMap::new();
        for r in &self.members {
            *lists.entry((r.group, r.member)).or_insert(0) |= r.list;
        }
        for g in &self.groups {
            for (list, ms) in [(LIST_INCLUDE, &g.includes), (LIST_EXCLUDE, &g.excludes)] {
                for m in ms {
                    *lists.entry((g.legacy_id, *m)).or_insert(0) |= list;
                }
            }
        }
        if lists.values().any(|l| *l == LIST_INCLUDE | LIST_EXCLUDE) {
            return Err(rule(5, "a member in both of a group's lists"));
        }
        for g in &self.groups {
            let got = |l: u8| counts.get(&(g.legacy_id, l)).copied().unwrap_or(0);
            if got(LIST_INCLUDE) != g.stored_includes || got(LIST_EXCLUDE) != g.stored_excludes {
                return Err(rule(5, "a group's stored counts are not its member rows"));
            }
        }
        // Rule 6: the waves.
        if self.waves.windows(2).any(|w| w[0].legacy_id >= w[1].legacy_id) {
            return Err(rule(6, "waves not strictly ascending"));
        }
        let mut waves: BTreeMap<Uuid, &WaveRow> = BTreeMap::new();
        for (wi, w) in self.waves.iter().enumerate() {
            if w.legacy_id == ZERO16 {
                return Err(rule(6, format!("wave {wi}: a zero id")));
            }
            if !profiles.contains(&w.controller) {
                return Err(rule(3, format!("wave {wi}: a controller not in the identities file")));
            }
            if w.created_ms > t_w {
                return Err(rule(6, format!("wave {wi}: created after T_w")));
            }
            for g in [&w.read_group, &w.post_group, &w.admin_group] {
                if *g != ZERO16 && !groups.contains_key(g) {
                    return Err(rule(6, format!("wave {wi}: a group not in the file")));
                }
            }
            if w.read_group != ZERO16 {
                return Err(rule(RULE_PUBLIC, format!("wave {wi}: a read group; only public waves are imported")));
            }
            let cid_ok = w.metadata_cid.is_empty() || is_cid(&w.metadata_cid);
            if !cid_ok || !matches!(w.status, WAVE_OPEN | WAVE_CLOSED) {
                return Err(rule(6, format!("wave {wi}: its CID or status")));
            }
            waves.insert(w.legacy_id, w);
        }
        // Rule 3 for the decisions half's profiles, then rule 7.
        for d in &self.decisions {
            if d.creditor != ZERO16 && !profiles.contains(&d.creditor) {
                return Err(rule(3, "a creditor not in the identities file"));
            }
        }
        if self.entries.iter().any(|e| !profiles.contains(&e.author)) {
            return Err(rule(3, "an author not in the identities file"));
        }
        if self.votes.iter().any(|v| !profiles.contains(&v.voter)) {
            return Err(rule(3, "a voter not in the identities file"));
        }
        self.check_rows(&waves, &groups, &ctx.limits)?;
        // Rule 8: wave REP. Each name against P40 5.3 first, in a pass of
        // its own, before the rows' keys (category ids) are compared.
        if let Some(ri) = self.wave_rep.iter().position(|r| !r.category.is_empty() && !is_category_name(&r.category)) {
            return Err(rule(8, format!("wave REP row {ri}: a category name outside P40 5.3")));
        }
        if self
            .wave_rep
            .windows(2)
            .any(|w| (w[0].rater, w[0].wave, w[0].category_id()) >= (w[1].rater, w[1].wave, w[1].category_id()))
        {
            return Err(rule(8, "wave REP rows not strictly ascending"));
        }
        let mut spent: BTreeMap<Uuid, u64> = BTreeMap::new();
        for (ri, r) in self.wave_rep.iter().enumerate() {
            if !profiles.contains(&r.rater) {
                return Err(rule(3, format!("wave REP row {ri}: a rater not in the identities file")));
            }
            match waves.get(&r.wave) {
                Some(w) if w.controller != r.rater => {}
                _ => return Err(rule(8, format!("wave REP row {ri}: its wave, or the wave's controller rating it"))),
            }
            if r.value == 0 || r.value.unsigned_abs() > mva {
                return Err(rule(8, format!("wave REP row {ri}: its value")));
            }
            let s = spent.entry(r.rater).or_insert(0);
            *s = s.saturating_add(r.value.unsigned_abs());
            if *s > MAX_SPENT {
                return Err(rule(8, format!("wave REP row {ri}: a rater's sizes past 2^59")));
            }
        }
        // Rule 9: the Main Stage.
        if !matches!(hdr.main_stage, MAIN_LIVE | MAIN_CLOSED | MAIN_OUT) {
            return Err(rule(9, "mainStage"));
        }
        if hdr.main_stage == MAIN_OUT && self.decisions.iter().any(|d| d.legacy_id == hdr.main_stage_decision) {
            return Err(rule(9, "the Main Stage left out, and its decision in the file"));
        }
        // CLOSED: the Main Stage's decision row, if any, is ARCHIVED; LIVE:
        // it is not.
        let main = self.decisions.iter().find(|d| d.legacy_id == hdr.main_stage_decision);
        if main.is_some_and(|d| (hdr.main_stage == MAIN_CLOSED) != (d.status == ARCHIVED)) {
            return Err(rule(9, "the Main Stage's status against the choice"));
        }
        Ok(())
    }

    /// 4.7's rule 7, 1.16's rules for the decision, pause, entry, vote,
    /// result and poll rows (`decisions.check_rows`), with T_w the
    /// header's `freezeMs`. `waves` and `groups` are the file's.
    fn check_rows(
        &self,
        waves: &BTreeMap<Uuid, &WaveRow>,
        groups: &BTreeMap<Uuid, &GroupRow>,
        keys: &Limits,
    ) -> Result<(), FileError> {
        let t_w = self.header.freeze_ms;
        let mva = keys.max_vote_abs;
        let dec = index_by(&self.decisions, |d| d.legacy_id);
        // DECIDED results by (decision, D), and every result's D by decision.
        let mut decided: BTreeMap<(Uuid, u64), Vec<usize>> = BTreeMap::new();
        let mut results_of: BTreeMap<Uuid, Vec<u64>> = BTreeMap::new();
        for (i, r) in self.results.iter().enumerate() {
            if r.status == RESULT_DECIDED {
                decided.entry((r.decision, r.d)).or_default().push(i);
            }
            results_of.entry(r.decision).or_default().push(r.d);
        }
        // 1: decisions.
        if self.decisions.windows(2).any(|w| w[0].legacy_id >= w[1].legacy_id) {
            return Err(rows(1, "decisions not strictly ascending"));
        }
        let mut per_wave: BTreeMap<Uuid, u32> = BTreeMap::new();
        for (di, r) in self.decisions.iter().enumerate() {
            let need = |ok: bool, why: &str| if ok { Ok(()) } else { Err(rows(1, format!("decision {di}: {why}"))) };
            let cfg = &r.config;
            need(r.legacy_id != ZERO16, "a zero legacyId")?;
            let wave = waves.get(&r.wave);
            need(wave.is_some(), "wave")?;
            let latest = t_w.saturating_add(FUTURE_MAX);
            need(
                [
                    cfg.participation_start,
                    cfg.participation_end,
                    cfg.voting_start,
                    cfg.voting_end,
                    cfg.first_result,
                    cfg.schedule_end,
                    r.next_result_time,
                ]
                .iter()
                .all(|t| *t <= latest),
                "a schedule time past T_w + 2^53 - 1",
            )?;
            // Sources 2 and 3 are refused whatever the decision's status;
            // kept, with the vectors' text, so the file is checked as before.
            need(
                !matches!(cfg.credit_source, CREDIT_XTDH | CREDIT_TDH_XTDH),
                "xTDH credit (source 2 or 3), reserved (no xTDH on the chain)",
            )?;
            for g in [&r.submit_group, &r.vote_group] {
                need(*g == ZERO16 || groups.contains_key(g), "group")?;
            }
            need(r.metadata_cid.is_empty() || is_cid(&r.metadata_cid), "metadataCid")?;
            need((DRAFT..=ARCHIVED).contains(&r.status), "status")?;
            need(
                matches!(cfg.kind, RANK | APPROVE)
                    && matches!(cfg.credit_source, CREDIT_TDH | CREDIT_REP | CREDIT_CARD_SET_TDH)
                    && matches!(cfg.credit_scope, SCOPE_DECISION | SCOPE_ENTRY),
                "kind, creditSource or creditScope no rule version defines",
            )?;
            need(r.created_ms <= t_w, "created after T_w")?;
            need(
                [r.config_version, r.pause_seq, r.next_occurrence].iter().all(|c| *c < COUNTER_LIMIT),
                "a counter at 2^31 or above",
            )?;
            need(
                wave.is_some_and(|w| w.status != WAVE_CLOSED) || r.status == ARCHIVED,
                "a live decision of a CLOSED wave",
            )?;
            need(r.phase == PHASE_OPEN, "phase")?;
            need(r.config_version >= 1, "configVersion")?;
            if r.status != ARCHIVED {
                let n = per_wave.entry(r.wave).or_insert(0);
                *n += 1;
                need(*n <= u32::from(keys.max_decisions_per_wave), "maxDecisionsPerWave")?;
            }
            let runs = matches!(r.status, DRAFT | PUBLISHED);
            need(
                cfg.credit_param == ZERO32 && cfg.creditor == ZERO32,
                "config items 3 and 4 not zero (the row's own fields map)",
            )?;
            if runs {
                let rep = cfg.credit_source == CREDIT_REP;
                need(
                    if rep { is_category_name(&r.credit_category) } else { r.credit_category.is_empty() },
                    "creditCategory",
                )?;
                need(rep || r.creditor == ZERO16, "creditor")?;
                // creditParam is the category's id on the chain, so step 6
                // reads a stand-in that is neither zero nor ALL.
                let mut c = cfg.clone();
                c.credit_param = if rep { [1; 32] } else { ZERO32 };
                c.creditor = if r.creditor == ZERO16 { ZERO32 } else { [2; 32] };
                if let Err((code, item)) = config_rules(&c, keys) {
                    return Err(rows(1, format!("decision {di}: config: step 6 0x{code:04X} item {item}")));
                }
            }
            if r.status == PUBLISHED && cfg.counted() {
                need(r.next_result_time >= cfg.time_lock, "a score window before time 0")?;
                need(series_index(cfg, r.next_result_time) == Some(u64::from(r.next_occurrence)), "nextResultTime")?;
                need(r.next_result_time >= t_w, "a result 6529.io had not made by T_w")?;
            }
            if runs && !cfg.counted() {
                match cfg.kind == RANK {
                    true => need(r.next_occurrence == 0 && r.next_result_time == 0, "a leaderboard's next")?,
                    false => {
                        let won = results_of.get(&r.legacy_id).map_or(&[][..], |v| &v[..]);
                        let last = won.iter().copied().max().unwrap_or(0);
                        need(
                            r.next_occurrence as usize == won.len() && r.next_result_time == last,
                            "an APPROVE decision's next",
                        )?;
                        need(
                            r.status != PUBLISHED
                                || cfg.max_winners == 0
                                || (won.len() as u64) < u64::from(cfg.max_winners),
                            "a PUBLISHED APPROVE decision at maxWinners",
                        )?;
                    }
                }
            }
        }
        // 2: pauses.
        if self.pauses.windows(2).any(|w| (w[0].decision, w[0].pause_id) >= (w[1].decision, w[1].pause_id)) {
            return Err(rows(2, "pauses not strictly ascending"));
        }
        let mut live: BTreeMap<Uuid, u32> = BTreeMap::new();
        for (pi, r) in self.pauses.iter().enumerate() {
            let need = |ok: bool, why: &str| if ok { Ok(()) } else { Err(rows(2, format!("pause {pi}: {why}"))) };
            let Some(d) = dec.get(&r.decision).map(|&i| &self.decisions[i]) else {
                return Err(rows(2, format!("pause {pi}: decision")));
            };
            need((1..=d.pause_seq).contains(&r.pause_id), "pauseId")?;
            need(r.end == 0 || r.end >= r.start, "end")?;
            let latest = t_w.saturating_add(FUTURE_MAX);
            need(r.start <= latest && r.end <= latest, "a pause time past T_w + 2^53 - 1")?;
            need((1..=6).contains(&r.reason), "reason")?;
            need(matches!(r.status, PAUSE_ACTIVE | PAUSE_REMOVED), "status")?;
            need((1..COUNTER_LIMIT).contains(&r.version), "version")?;
            if r.status == PAUSE_ACTIVE && (r.end == 0 || r.end >= t_w) {
                let n = live.entry(r.decision).or_insert(0);
                *n += 1;
                // A live decision's pauses within the key; an ENDED or
                // ARCHIVED one's within 3.2's largest key, 64, since no count
                // or pause reads them again, as after a lowered key.
                let most = match d.status {
                    DRAFT | PUBLISHED => u32::from(keys.max_live_pauses),
                    _ => LIVE_PAUSES_MOST,
                };
                need(*n <= most, "maxLivePauses")?;
            }
        }
        // 3: entries.
        if self.entries.windows(2).any(|w| w[0].legacy_id >= w[1].legacy_id) {
            return Err(rows(3, "entries not strictly ascending"));
        }
        let ent = index_by(&self.entries, |e| e.legacy_id);
        let mut sums: BTreeMap<Uuid, i128> = BTreeMap::new();
        for v in &self.votes {
            *sums.entry(v.entry).or_insert(0) += i128::from(v.value);
        }
        let mut act: BTreeMap<Uuid, u32> = BTreeMap::new();
        let mut per_author: BTreeMap<(Uuid, Uuid), u32> = BTreeMap::new();
        for (ei, r) in self.entries.iter().enumerate() {
            let need = |ok: bool, why: &str| if ok { Ok(()) } else { Err(rows(3, format!("entry {ei}: {why}"))) };
            need(r.legacy_id != ZERO16, "a zero legacyId")?;
            let Some(d) = dec.get(&r.decision).map(|&i| &self.decisions[i]) else {
                return Err(rows(3, format!("entry {ei}: decision")));
            };
            need(r.manifest_hash != ZERO32, "manifestHash")?;
            need(r.content_cid.is_empty(), "contentCid")?;
            need(r.created_ms <= t_w, "created after T_w")?;
            need((ENTRY_ACTIVE..=4).contains(&r.status), "status")?;
            need(d.status != DRAFT, "an entry of a DRAFT")?;
            let won = r.status == ENTRY_WINNER;
            if won {
                let res = decided.get(&(r.decision, r.result_time)).map_or(&[][..], |v| &v[..]);
                let named = res.len() == 1
                    && (r.rank > RESULT_WINNERS
                        || self.results[res[0]].winners.iter().any(|w| w.entry == r.legacy_id && w.rank == r.rank));
                need(named, "a winner its result does not name")?;
                need(
                    r.rank <= RESULT_WINNERS || self.results[res[0]].winners.len() == usize::from(RESULT_WINNERS),
                    "a winner above 16 beside a result of fewer",
                )?;
            }
            need(
                if won { r.result_time != 0 && r.rank != 0 } else { r.result_time == 0 && r.rank == 0 },
                "winner fields",
            )?;
            let h = &r.history;
            need(r.last_increase_ms == 0 || (r.created_ms..t_w).contains(&r.last_increase_ms), "lastIncreaseMs")?;
            let last_raise = h.windows(2).rev().find(|w| w[1].total_after > w[0].total_after).map(|w| w[1].t);
            need(last_raise.is_none_or(|t| r.last_increase_ms == t), "lastIncreaseMs not the history's last raise")?;
            // An ACTIVE entry of a PUBLISHED APPROVE decision at or above
            // its threshold is imported as it is; its next VOTE_SET that
            // changes a vote on it approves it (1.16, draft B).
            if r.status == ENTRY_ACTIVE {
                let n = act.entry(r.decision).or_insert(0);
                *n += 1;
                // PUBLISHED's alone (a DRAFT holds none): an ENDED or
                // ARCHIVED decision may hold more, as after a lowered key.
                need(d.status != PUBLISHED || *n <= u32::from(keys.max_active_entries), "maxActiveEntries")?;
                let a = per_author.entry((r.decision, r.author)).or_insert(0);
                *a += 1;
                // A PUBLISHED decision's authors within its config; an
                // ENDED or ARCHIVED one's within AuthorEntries' uint8.
                let most = match d.status {
                    PUBLISHED => u32::from(d.config.max_entries_per_author),
                    _ => AUTHOR_ENTRIES_MOST,
                };
                need(*a <= most, "maxEntriesPerAuthor")?;
            }
            if !(r.status == ENTRY_ACTIVE && d.status == PUBLISHED) {
                need(h.is_empty(), "history of an entry nothing counts")?;
                continue;
            }
            need(h.windows(2).all(|w| w[0].t < w[1].t) && h.iter().all(|x| x.t < t_w), "history times")?;
            // An imported total's size at most 2^80, and each integralAt the
            // import writes (unit 5c) at most 2^120: from there a total of
            // 2^80 takes 2^46 ms, about 2,200 years, to leave int128.
            need(h.iter().all(|x| x.total_after.unsigned_abs() <= IMPORT_TOTAL_MAX), "a totalAfter above 2^80")?;
            let mut integral = 0i128;
            for w in h.windows(2) {
                let next = integral_step(integral, w[0].total_after, i128::from(w[1].t) - i128::from(w[0].t))
                    .filter(|x| x.unsigned_abs() <= IMPORT_INTEGRAL_MAX);
                integral = next.ok_or_else(|| rows(3, format!("entry {ei}: an integralAt above 2^120")))?;
            }
            let cfg = &d.config;
            if cfg.counted() {
                let nrt = d.next_result_time;
                need(h.iter().all(|x| x.t <= nrt) && r.last_increase_ms <= nrt, "a change after the next result time")?;
                need(r.created_ms <= nrt, "created after the next result time")?;
                // 4.7's list bound (R1): a count reads A(D) by a search
                // priced at 2^24 records, so no tighter bound. CE's bound on
                // the list refuses more first; this holds a built file.
                need(h.len() <= MAX_HISTORY as usize, "history beyond 4.7's 131,000 rows")?;
                let before = match nrt.checked_sub(cfg.time_lock) {
                    Some(r0) => h.iter().filter(|x| x.t < r0).count(),
                    None => 0,
                };
                need(before <= 1, "history before the window")?;
            } else {
                need(h.len() <= 1, "history of a decision with no counts")?;
            }
            let total = sums.get(&r.legacy_id).copied().unwrap_or(0);
            need(
                (h.is_empty() && total == 0) || h.last().is_some_and(|x| x.total_after == total),
                "history's last total",
            )?;
        }
        // 4: votes.
        if self
            .votes
            .windows(2)
            .any(|w| (w[0].decision, w[0].voter, w[0].entry) >= (w[1].decision, w[1].voter, w[1].entry))
        {
            return Err(rows(4, "votes not strictly ascending"));
        }
        for (vi, r) in self.votes.iter().enumerate() {
            let need = |ok: bool, why: &str| if ok { Ok(()) } else { Err(rows(4, format!("vote {vi}: {why}"))) };
            let e = ent.get(&r.entry).map(|&i| &self.entries[i]);
            let d = dec.get(&r.decision).map(|&i| &self.decisions[i]);
            let (Some(e), Some(d)) = (e, d) else { return Err(rows(4, format!("vote {vi}: entry"))) };
            need(e.decision == r.decision && e.status == ENTRY_ACTIVE && d.status == PUBLISHED, "entry")?;
            need(r.value != 0 && r.value.unsigned_abs() <= mva, "value")?;
            let c = &d.config;
            need(
                (c.min_vote..=c.max_vote).contains(&r.value)
                    && (c.per_entry_cap == 0 || r.value.unsigned_abs() <= c.per_entry_cap),
                "a value its config refuses",
            )?;
        }
        // 5: results.
        if self.results.windows(2).any(|w| (w[0].decision, w[0].d) >= (w[1].decision, w[1].d)) {
            return Err(rows(5, "results not strictly ascending"));
        }
        for (ri, r) in self.results.iter().enumerate() {
            let need = |ok: bool, why: &str| if ok { Ok(()) } else { Err(rows(5, format!("result {ri}: {why}"))) };
            let d = dec.get(&r.decision).map(|&i| &self.decisions[i]).filter(|_| r.d < t_w);
            let Some(d) = d else { return Err(rows(5, format!("result {ri}: decision or D"))) };
            need(r.occurrence < COUNTER_LIMIT, "occurrence at 2^31")?;
            need(d.status != DRAFT, "a result of a DRAFT")?;
            let cfg = &d.config;
            need(cfg.kind != RANK || cfg.first_result != 0, "a result of a leaderboard")?;
            // Its place among its decision's results in D order: the list is
            // ascending by (decision, D), so the first of equal Ds.
            let mine = results_of.get(&r.decision).map_or(&[][..], |v| &v[..]);
            let place = mine.iter().position(|x| *x == r.d);
            need(place == Some(r.occurrence as usize), "occurrence not its place among the decision's results")?;
            if cfg.kind == RANK {
                need(d.status != PUBLISHED || r.d < d.next_result_time, "a result at or after the next result time")?;
            }
            need(matches!(r.status, RESULT_SKIPPED | RESULT_DECIDED), "status")?;
            if r.status == RESULT_SKIPPED {
                need((1..=d.pause_seq).contains(&r.pause_id) && r.winners.is_empty(), "SKIPPED")?;
            } else {
                let w = &r.winners;
                need(r.pause_id == 0, "a DECIDED result with a pause")?;
                let ranks_ok = w.iter().enumerate().all(|(k, x)| usize::from(x.rank) == k + 1);
                need((cfg.kind != APPROVE || w.len() == 1) && ranks_ok && (cfg.kind == RANK || w.len() == 1), "ranks")?;
                let distinct: std::collections::BTreeSet<&Uuid> = w.iter().map(|x| &x.entry).collect();
                need(distinct.len() == w.len(), "an entry twice among a result's winners")?;
                for x in w {
                    let e = ent.get(&x.entry).map(|&i| &self.entries[i]);
                    need(
                        e.is_some_and(|e| {
                            e.decision == r.decision
                                && e.status == ENTRY_WINNER
                                && e.result_time == r.d
                                && e.rank == x.rank
                        }),
                        "a winner",
                    )?;
                }
            }
        }
        // 6: polls.
        if self.polls.windows(2).any(|w| w[0].legacy_id >= w[1].legacy_id) {
            return Err(rows(6, "polls not strictly ascending"));
        }
        for (qi, r) in self.polls.iter().enumerate() {
            let need = |ok: bool, why: &str| if ok { Ok(()) } else { Err(rows(6, format!("poll {qi}: {why}"))) };
            need(r.legacy_id != ZERO16, "a zero legacyId")?;
            need(waves.contains_key(&r.wave), "wave")?;
            need(r.close_time <= t_w.saturating_add(FUTURE_MAX), "closeTime past T_w + 2^53 - 1")?;
            need((2..=MAX_POLL_OPTIONS).contains(&r.option_count), "optionCount")?;
            need((1..=r.option_count).contains(&r.max_choices), "maxChoices")?;
            need(r.min_tdh >= 1, "minTdh")?;
            need(r.tallies.len() == usize::from(r.option_count), "tallies")?;
        }
        Ok(())
    }

    /// The legacyIds of the profiles the file names, for the tooling's
    /// identity export: controllers, clause raters, kind-1 members (inline
    /// and stored), creditors, authors, voters and wave REP raters.
    pub fn profiles_named(&self) -> BTreeSet<Uuid> {
        let mut out = BTreeSet::new();
        let mut member = |m: &RowMember| {
            if m.kind == MEMBER_PROFILE {
                out.insert(<Uuid>::try_from(&m.value[..16]).expect("16 bytes"));
            }
        };
        for g in &self.groups {
            g.includes.iter().chain(&g.excludes).for_each(&mut member);
        }
        self.members.iter().for_each(|r| member(&r.member));
        for g in &self.groups {
            out.insert(g.controller);
            out.extend(g.clauses.iter().map(|c| c.rater).filter(|r| *r != ZERO16));
        }
        out.extend(self.waves.iter().map(|w| w.controller));
        out.extend(self.decisions.iter().map(|d| d.creditor).filter(|c| *c != ZERO16));
        out.extend(self.entries.iter().map(|e| e.author));
        out.extend(self.votes.iter().map(|v| v.voter));
        out.extend(self.wave_rep.iter().map(|r| r.rater));
        out
    }

    /// The REP credit categories the import's category units take from the
    /// decision rows (1.15's order 4, the reference's
    /// `credit_category_names`), in file order: the non-empty
    /// `creditCategory` of each DRAFT or PUBLISHED decision with REP credit,
    /// whose name rule 7 holds to P40 5.3. An ENDED or ARCHIVED decision's
    /// credit reads no category.
    pub fn credit_category_names(&self) -> impl Iterator<Item = &str> {
        self.decisions
            .iter()
            .filter(|d| {
                d.config.credit_source == CREDIT_REP
                    && matches!(d.status, DRAFT | PUBLISHED)
                    && !d.credit_category.is_empty()
            })
            .map(|d| d.credit_category.as_str())
    }
}

/// A list member under rules 4 and 5: kind 1 a profile of the identities
/// file (rule 3), kind 2 a non-zero address word (`r`).
fn check_member(m: &RowMember, profiles: &BTreeSet<Uuid>, r: u8, at: usize) -> Result<(), FileError> {
    match m.kind {
        MEMBER_PROFILE => {
            let u: Uuid = m.value[..16].try_into().expect("16 bytes");
            if m.value[16..].iter().any(|&b| b != 0) {
                return Err(rule(r, format!("row {at}: a profile member's form")));
            }
            if !profiles.contains(&u) {
                return Err(rule(3, format!("row {at}: a member profile not in the identities file")));
            }
            Ok(())
        }
        MEMBER_ADDRESS if is_address_word(&m.value) => Ok(()),
        MEMBER_ADDRESS => Err(rule(r, format!("row {at}: a member address"))),
        _ => Err(rule(r, format!("row {at}: a member kind"))),
    }
}

/// One step of an entry's integral (1.16): `integral + total * dt`,
/// `None` when the sum leaves int128. Exact: a product past int128 whose
/// sum would come back within it counts, as the reference's integers do.
pub fn integral_step(integral: i128, total: i128, dt: i128) -> Option<i128> {
    let m = total.unsigned_abs().checked_mul(dt.unsigned_abs())?;
    match (total < 0) == (dt < 0) {
        true => integral.checked_add_unsigned(m),
        false => integral.checked_sub_unsigned(m),
    }
}

/// DECISION_CREATE's step-6 rules on a DecisionConfig (1.16), in field
/// order: `Err((code, item))` at the first broken, the item its field in
/// the config (1 to 25).
pub fn config_rules(c: &DecisionConfig, keys: &Limits) -> Result<(), (u16, u32)> {
    const BOUND: u16 = codes::FIELD_BOUND;
    const ENUM: u16 = 0x010A;
    const VALUE: u16 = 0x010D;
    let mva = i128::from(keys.max_vote_abs);
    let fail = |code: u16, item: u32| Err((code, item));
    if !matches!(c.kind, RANK | APPROVE) {
        return fail(ENUM, 1);
    }
    // 2, 3 and 5 are reserved in rule version 7.
    if !matches!(c.credit_source, CREDIT_TDH | CREDIT_REP) {
        return fail(ENUM, 2);
    }
    let rep = c.credit_source == CREDIT_REP;
    if (!rep && c.credit_param != ZERO32) || (rep && (c.credit_param == ZERO32 || c.credit_param == ALL)) {
        return fail(VALUE, 3);
    }
    if !rep && c.creditor != ZERO32 {
        return fail(VALUE, 4);
    }
    if !matches!(c.credit_scope, SCOPE_DECISION | SCOPE_ENTRY) {
        return fail(ENUM, 5);
    }
    if c.credit_mode != 1 {
        return fail(ENUM, 6);
    }
    if !(-mva..=0).contains(&i128::from(c.min_vote)) {
        return fail(BOUND, 7);
    }
    if !(1..=mva).contains(&i128::from(c.max_vote)) {
        return fail(BOUND, 8);
    }
    if u128::from(c.per_entry_cap) > mva as u128 {
        return fail(BOUND, 9);
    }
    if c.participation_end != 0 && c.participation_end < c.participation_start {
        return fail(VALUE, 11);
    }
    if c.voting_end != 0 && c.voting_end < c.voting_start {
        return fail(VALUE, 13);
    }
    if c.first_result == 0 && (!c.gaps.is_empty() || c.rolling || c.schedule_end != 0) {
        return fail(VALUE, 14);
    }
    if c.gaps.iter().any(|g| !(keys.min_gap_ms..=keys.max_gap_ms).contains(g)) {
        return fail(BOUND, 15);
    }
    if c.rolling && c.gaps.is_empty() {
        return fail(VALUE, 15);
    }
    if c.schedule_end != 0 && c.schedule_end <= c.first_result {
        return fail(VALUE, 17);
    }
    if c.time_lock > keys.max_time_lock_ms {
        return fail(BOUND, 18);
    }
    if !(1..=RESULT_WINNERS).contains(&c.winners_per_result) {
        return fail(BOUND, 19);
    }
    if !(1..=keys.max_entries_per_author).contains(&c.max_entries_per_author) {
        return fail(BOUND, 20);
    }
    if c.ballots != 1 {
        return fail(ENUM, 22);
    }
    let approve = c.kind == APPROVE;
    if (approve && c.threshold < 1) || (!approve && c.threshold != 0) {
        return fail(VALUE, 23);
    }
    if c.hold_ms != 0 {
        return fail(VALUE, 24);
    }
    if !approve && c.max_winners != 0 {
        return fail(VALUE, 25);
    }
    if approve {
        for (item, ok) in [(14, c.first_result == 0), (18, c.time_lock == 0), (19, c.winners_per_result == 1)] {
            if !ok {
                return fail(VALUE, item);
            }
        }
    }
    Ok(())
}

/// The index of `t` among the times of a decision's series, `None` when
/// it is not one of them (1.16's `series`): `firstResult`, then each gap in
/// turn, the gaps repeating when `rolling`, else ending after the last;
/// no time after a non-zero `scheduleEnd`. Arithmetic for a rolling
/// series, so a far time costs no walk.
pub fn series_index(c: &DecisionConfig, t: u64) -> Option<u64> {
    if t < c.first_result || (c.schedule_end != 0 && t > c.schedule_end) {
        return None;
    }
    let m = c.gaps.len() as u64;
    if m == 0 {
        return (t == c.first_result).then_some(0);
    }
    let (mut j, mut at) = (0u64, u128::from(c.first_result));
    if c.rolling {
        let cycle: u128 = c.gaps.iter().map(|g| u128::from(*g)).sum();
        if cycle == 0 {
            return (t == c.first_result).then_some(0);
        }
        let k = (u128::from(t) - at) / cycle;
        at += k * cycle;
        j = u64::try_from(k * u128::from(m)).ok()?;
    }
    // At most one cycle's walk (or, not rolling, the m gaps).
    for step in 0..=m {
        if at == u128::from(t) {
            return Some(j);
        }
        if at > u128::from(t) || (!c.rolling && j >= m) || step == m {
            return None;
        }
        at += u128::from(c.gaps[(j % m) as usize]);
        j += 1;
    }
    None
}

#[cfg(test)]
mod tests;
