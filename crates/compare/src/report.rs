//! The comparison's result: everything P53 §7.5's CompareReport needs.
//!
//! | CompareReport field (P53 §7.5) | Here |
//! | --- | --- |
//! | Status (COMPARED, PENDING_LIVE, LIVE_GAP, SKIPPED; and PARSE_FAILED, proposed here) | [`CompareResult::status`] |
//! | Live sources used: Arweave ids and `keccak256` of each file | [`CompareResult::sources`] (SHA-256 too) |
//! | Records compared, matched and differing, identity and wallet level | [`CompareResult::identity`], [`CompareResult::wallet`] |
//! | Differences by class A, B, C and D | [`LevelSummary::by_class`] |
//! | Cause codes found, P38 §2.7's `causesHash` | [`CompareResult::causes`], [`CompareResult::causes_hash`] |
//! | `diffRoot` and `diffCount` over `ShadowDiff` leaves | [`CompareResult::diff_root`], [`CompareResult::diff_count`] |
//! | Totals with and without sinks, ours and live | [`CompareResult::totals`] |
//!
//! Plus per-field counts, every differing record with its fields and
//! classification, L1 over every live row, whether L4 had a capture
//! ([`L4Status`]), the alerts, and warnings.
//!
//! # `ShadowDiff` leaves (provisional)
//!
//! P38 §2.7 proposes `H("6529.ShadowDiff.v1", uint8 subject, bytes32 key,
//! int64 shadow, int64 live, uint8 class, bytes32 causesHash)` and
//! `diffRoot` as an LT root, without fixing `key` or the root class. Here:
//!
//! - one leaf per differing record: subject 1 (wallet, `key` the address
//!   word) or 2 (identity, `key` its P28 §2.4 `cid`), `shadow` and `live`
//!   the record's final TDH (0 when absent);
//! - one leaf per differing token field: subject 3, `key =
//!   keccak256(abi.encode(bytes32 recordKey, uint8 level subject, address
//!   contract, uint256 tokenId, uint8 field code, uint8 shadowScale, uint8
//!   liveScale, uint8 presence))`, and the record's class and causes. The
//!   values are exact ([`crate::record::FieldValue::leaf_value`]): an
//!   integer as it is, a decimal (`hodl_rate`) as its units at its own
//!   scale, which the key commits to, so `3.94` is `394` at scale 2 and
//!   `3.945` is `3945` at scale 3; nothing is rounded. `presence` has bit 0
//!   set when our side lists the token and bit 1 when the live side does;
//!   an absent side's value is 0;
//! - one leaf per differing API total: subject 4, `key =
//!   keccak256(abi.encode(uint8 total code))`;
//! - one leaf per differing Rules field: subject 5, `key =
//!   keccak256(abi.encode(uint8 rules field code, bytes32 seasons))`, where
//!   `seasons` commits to both season lists for the season-set field and
//!   is zero otherwise; the values are the blocks, the counts, or the
//!   numbers of seasons;
//! - leaves sorted by `(subject, key)`; `diffRoot = ROOT("6529.ShadowDiffRoot.v1", leaves)`.
//!
//! The protocol crate may fix these differently; they are diagnostics.

use crate::api::{ApiTotals, SeasonSet};
use crate::class::{causes_hash, Alert, AlertLevel, Cause, Class, Classification};
use crate::fetch::LiveSource;
use crate::fields::Field;
use crate::l1::{L1Problem, L1Summary};
use crate::record::{FieldDiff, Level};
use commit::abi::Abi;
use commit::B32;

/// P53 §7.5's status codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareStatus {
    Compared,
    /// The uploads are not there yet (under 24 hours after `t_N`).
    PendingLive,
    /// Still missing 24 hours after `t_N`: AL3.
    LiveGap,
    /// The node does not compare (D120 makes the comparison optional).
    Skipped,
    /// A live upload was fetched and does not parse: a schema change or a
    /// wrong file (AL3, P38 §3.4's "schema pause"). Not in P53 §7.5's list:
    /// proposed here.
    ParseFailed,
}

impl CompareStatus {
    /// PENDING_LIVE until 24 hours after `t_N`, then LIVE_GAP (P38 §3.1).
    pub fn for_missing_upload(cycle_day: u32, now_unix: u64) -> CompareStatus {
        if now_unix < cycle_day as u64 * 86_400 + 86_400 {
            CompareStatus::PendingLive
        } else {
            CompareStatus::LiveGap
        }
    }
}

/// Counts for one level.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LevelSummary {
    pub ours_records: u64,
    pub live_records: u64,
    /// Records present on both sides.
    pub compared: u64,
    /// Compared records equal in every field.
    pub matched: u64,
    /// Compared records with at least one differing field.
    pub differing: u64,
    pub only_ours: u64,
    pub only_live: u64,
    /// Differing and one-sided records by class A, B, C, D.
    pub by_class: [u64; 4],
}

/// One field's counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldCount {
    pub level: Level,
    pub field: Field,
    pub compared: u64,
    pub differing: u64,
}

/// One differing or one-sided record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordDiff {
    pub level: Level,
    /// The identity key or the lowercase address.
    pub key: String,
    pub ours_final: Option<u64>,
    pub live_final: Option<u64>,
    /// Empty for a one-sided record.
    pub fields: Vec<FieldDiff>,
    pub classification: Classification,
    /// L1's findings on the live record, if it has one.
    pub l1: Vec<L1Problem>,
}

/// Totals of one side (P26 §8.5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SideTotals {
    /// Sum of identity finals, sinks included.
    pub final_tdh: u64,
    /// The same without the sink identities (the registry's `sinks`, ZERO
    /// and DEAD under `tdh-v1.4`).
    pub final_excluding_sinks: u64,
    pub base: u64,
    pub raw: u64,
    pub identities: u64,
    pub wallets: u64,
}

/// The totals check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Totals {
    pub ours: SideTotals,
    /// Summed from the uploads.
    pub live: SideTotals,
    /// `/tdh_global_history`, when an opt-in node captured it.
    pub api: Option<ApiTotals>,
    /// The API totals that differ from ours (one subject-4 leaf each), by
    /// class A, B, C, D. A total is class D unless the uploads sum to it
    /// and our total is the sum of our records, when it takes the worst
    /// class of the record differences. Counted by [`CompareResult::count`].
    pub by_class: [u64; 4],
}

impl Totals {
    /// Class D totals: no record difference accounts for them.
    pub fn unexplained(&self) -> u64 {
        self.by_class[Class::D.index()]
    }
}

/// Whether L4 (P38 §3.3.3, timing) had the API capture it needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L4Status {
    /// No capture was offered: the node does not read the API (the default,
    /// P53 §12 item 2).
    NotCaptured,
    /// A capture of the API's live values, taken at `captured_at` (Unix
    /// seconds), with this many identities.
    Captured { captured_at: u64, identities: u64 },
    /// "L4 unavailable": the cycle was signed LATE, and the day the capture
    /// would have been read on was still open for a key, so the blind gate
    /// refused the read ([`crate::BlindError::CurrentDayOpen`]). Nothing was
    /// read; this is not an alert.
    Unavailable { reason: String },
}

/// A field of the Rules level (P38 §2.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RulesField {
    /// `snapshot.block_number` against `B_N`.
    SnapshotBlock,
    /// `snapshot.eligible_memes_count`.
    EligibleMemesCount,
    /// `boost.season_sets` against our boostable seasons.
    SeasonSets,
}

impl RulesField {
    pub fn code(&self) -> u8 {
        match self {
            RulesField::SnapshotBlock => 1,
            RulesField::EligibleMemesCount => 2,
            RulesField::SeasonSets => 3,
        }
    }
}

/// One side of the Rules level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulesValues {
    pub block: u64,
    pub eligible_memes_count: u64,
    pub season_sets: Vec<SeasonSet>,
}

/// One differing Rules field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulesDiff {
    pub field: RulesField,
    pub ours: String,
    pub live: String,
    pub classification: Classification,
}

/// The Rules level, when an opt-in node read `/tdh/rules`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulesCheck {
    pub ours: RulesValues,
    pub live: RulesValues,
    pub diffs: Vec<RulesDiff>,
}

/// The cutoff check (L0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CutoffCheck {
    /// `B_N`.
    pub ours: u64,
    /// The upload's `block`.
    pub live: u64,
    /// The cutoff of the rerun used for L0, if any.
    pub rerun: Option<u64>,
}

/// One `ShadowDiff` leaf (provisional layout; module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ShadowDiffLeaf {
    pub subject: u8,
    pub key: B32,
    pub shadow: i64,
    pub live: i64,
    pub class: u8,
    pub causes_hash: B32,
}

/// An `int64` as a sign-extended ABI word.
fn int64_word(v: i64) -> B32 {
    let mut w = if v < 0 { [0xffu8; 32] } else { [0u8; 32] };
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

impl ShadowDiffLeaf {
    /// `H("6529.ShadowDiff.v1", ...)`.
    pub fn hash(&self) -> B32 {
        Abi::tagged("6529.ShadowDiff.v1")
            .uint(self.subject as u64)
            .bytes32(&self.key)
            .uint256(&int64_word(self.shadow))
            .uint256(&int64_word(self.live))
            .uint(self.class as u64)
            .bytes32(&self.causes_hash)
            .hash()
    }
}

/// The root class of `diffRoot` (provisional).
pub const DIFF_ROOT_CLASS: &str = "6529.ShadowDiffRoot.v1";

/// `diffRoot` over leaves sorted by `(subject, key)`.
pub fn diff_root(leaves: &[ShadowDiffLeaf]) -> B32 {
    let mut sorted = leaves.to_vec();
    sorted.sort();
    let hashes: Vec<B32> = sorted.iter().map(ShadowDiffLeaf::hash).collect();
    commit::tree::root(DIFF_ROOT_CLASS, &hashes)
}

/// The result of one comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareResult {
    pub cycle_day: u32,
    pub status: CompareStatus,
    pub sources: Vec<LiveSource>,
    pub cutoff: Option<CutoffCheck>,
    pub identity: LevelSummary,
    pub wallet: LevelSummary,
    /// Per-field counts, both levels.
    pub fields: Vec<FieldCount>,
    /// The BUG-15 fields: listed, not compared (T7).
    pub excluded_fields: Vec<&'static str>,
    /// Every differing or one-sided record.
    pub diffs: Vec<RecordDiff>,
    /// Every cause found, ascending.
    pub causes: Vec<Cause>,
    pub causes_hash: B32,
    pub leaves: Vec<ShadowDiffLeaf>,
    pub diff_root: B32,
    pub diff_count: u32,
    pub totals: Option<Totals>,
    /// The Rules level, when the API's rules were read.
    pub rules: Option<RulesCheck>,
    /// Whether L4 had a capture.
    pub l4: L4Status,
    pub alerts: Vec<Alert>,
    /// L1 over every live row (identity, wallet), when run.
    pub l1_identities: Option<L1Summary>,
    pub l1_wallets: Option<L1Summary>,
    /// T1 signature groups and identities found in our transfers.
    pub t1_groups: Option<(usize, usize)>,
    pub notes_applied: u32,
    pub notes_rejected: Vec<String>,
    pub warnings: Vec<String>,
}

impl CompareResult {
    /// A result for a cycle that was not compared.
    pub fn not_compared(cycle_day: u32, status: CompareStatus) -> CompareResult {
        let mut alerts = Vec::new();
        if status == CompareStatus::LiveGap {
            alerts.push(Alert { level: AlertLevel::AL3, reason: "live upload more than 24 hours late".into() });
        }
        CompareResult {
            cycle_day,
            status,
            sources: vec![],
            cutoff: None,
            identity: LevelSummary::default(),
            wallet: LevelSummary::default(),
            fields: vec![],
            excluded_fields: crate::fields::EXCLUDED_BUG15.to_vec(),
            diffs: vec![],
            causes: vec![],
            causes_hash: causes_hash(&[]),
            leaves: vec![],
            diff_root: diff_root(&[]),
            diff_count: 0,
            totals: None,
            rules: None,
            l4: L4Status::NotCaptured,
            alerts,
            l1_identities: None,
            l1_wallets: None,
            t1_groups: None,
            notes_applied: 0,
            notes_rejected: vec![],
            warnings: vec![],
        }
    }

    /// A live upload that does not parse: status PARSE_FAILED and AL3.
    pub fn parse_failed(cycle_day: u32, error: &str) -> CompareResult {
        let mut r = CompareResult::not_compared(cycle_day, CompareStatus::ParseFailed);
        r.alerts.push(Alert {
            level: AlertLevel::AL3,
            reason: format!("schema pause: a live upload does not parse: {}", error),
        });
        r
    }

    /// Differences of `class`: records of both levels, the API totals and
    /// the Rules level.
    pub fn count(&self, class: Class) -> u64 {
        let totals = self.totals.as_ref().map(|t| t.by_class[class.index()]).unwrap_or(0);
        let rules =
            self.rules.iter().flat_map(|r| r.diffs.iter()).filter(|d| d.classification.class == class).count() as u64;
        self.identity.by_class[class.index()] + self.wallet.by_class[class.index()] + totals + rules
    }

    /// Whether the comparison finished with no class C or D (P38 §3.5).
    pub fn is_clean(&self) -> bool {
        self.status == CompareStatus::Compared && self.count(Class::C) == 0 && self.count(Class::D) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int64_words_sign_extend() {
        assert_eq!(int64_word(-1), [0xff; 32]);
        let w = int64_word(258);
        assert_eq!(&w[30..], &[1, 2]);
        assert!(w[..30].iter().all(|b| *b == 0));
    }

    #[test]
    fn leaves_and_root() {
        let a = ShadowDiffLeaf { subject: 2, key: [1; 32], shadow: 914, live: 1092, class: 1, causes_hash: [0; 32] };
        let b = ShadowDiffLeaf { subject: 1, key: [2; 32], shadow: 914, live: 1092, class: 1, causes_hash: [0; 32] };
        assert_ne!(a.hash(), b.hash());
        // The root does not depend on the order leaves are given in.
        assert_eq!(diff_root(&[a, b]), diff_root(&[b, a]));
        assert_eq!(diff_root(&[]), commit::tree::root(DIFF_ROOT_CLASS, &[]));
    }

    #[test]
    fn missing_upload_status() {
        let n = 20_740u32;
        let t = n as u64 * 86_400;
        assert_eq!(CompareStatus::for_missing_upload(n, t + 1800), CompareStatus::PendingLive);
        assert_eq!(CompareStatus::for_missing_upload(n, t + 86_400), CompareStatus::LiveGap);
        let r = CompareResult::not_compared(n, CompareStatus::LiveGap);
        assert_eq!(r.alerts[0].level, AlertLevel::AL3);
        assert!(!r.is_clean());
        assert!(CompareResult::not_compared(n, CompareStatus::PendingLive).alerts.is_empty());
    }

    /// Review finding: a malformed live upload had no status and no alert.
    #[test]
    fn a_parse_failure_is_a_status_with_an_alert() {
        let r = CompareResult::parse_failed(20_740, "upload line 2: Number: x");
        assert_eq!(r.status, CompareStatus::ParseFailed);
        assert_eq!(r.alerts.len(), 1);
        assert_eq!(r.alerts[0].level, AlertLevel::AL3);
        assert!(r.alerts[0].reason.contains("line 2"));
        assert!(!r.is_clean());
    }
}
