//! Schema IDs and size bounds (P53 §7.1).
//!
//! P53 proposes the 0x53xx range for its own objects; the IDs stay
//! provisional until P28's registry adopts them (P53 §19). The bounds are
//! P53's estimates [E], enforced on encode and decode.

pub const VOTE: u16 = 0x5301;
pub const GRANT: u16 = 0x5302;
pub const CERTIFICATE: u16 = 0x5303;
pub const CYCLE_REPORT: u16 = 0x5304;
pub const COMPARE_REPORT: u16 = 0x5305;
pub const EVIDENCE: u16 = 0x5306;
pub const ROSTER: u16 = 0x5307;
/// A T proof and its statement (P53 §4.6, D119), on the `proofs` topic and
/// served by `/6529/validator/1/sync/proofs`.
pub const TPROOF: u16 = 0x5308;

/// The CycleReport's schema version: 2 since it carries `historyRoot` and
/// `historyCount` (P53 §4.6, §7.5; D130) and the opt-in state and metro area
/// (D127). Version 1 had neither, and is refused.
pub const CYCLE_REPORT_VERSION: u16 = 2;

/// A Grant's second schema version: a grant that a contract wallet's
/// delegate signs, which carries `delegateSeq` (P53 §7.3; proposed with P61
/// rule version 19). schemaVersion 1 stays the account's own grant.
pub const GRANT_BY_DELEGATE_VERSION: u16 = 2;

/// The `schemaVersion` of each known schema, a Grant's first; `None` for an
/// unknown one. Every other object is still at version 1
/// ([`crate::ce::SCHEMA_VERSION`]). A Grant has a second,
/// [`GRANT_BY_DELEGATE_VERSION`] ([`knows`]).
pub const fn version(schema_id: u16) -> Option<u16> {
    match schema_id {
        CYCLE_REPORT => Some(CYCLE_REPORT_VERSION),
        VOTE | GRANT | CERTIFICATE | COMPARE_REPORT | EVIDENCE | ROSTER | TPROOF => Some(crate::ce::SCHEMA_VERSION),
        _ => None,
    }
}

/// Whether `schema_version` is a version of `schema_id` this node reads:
/// [`version`]'s, or for a Grant also [`GRANT_BY_DELEGATE_VERSION`].
pub const fn knows(schema_id: u16, schema_version: u16) -> bool {
    match version(schema_id) {
        Some(v) if v == schema_version => true,
        _ => schema_id == GRANT && schema_version == GRANT_BY_DELEGATE_VERSION,
    }
}

pub const VOTE_MAX: usize = 256;
pub const GRANT_MAX: usize = 2_560;
pub const CERTIFICATE_MAX: usize = 64 * 1024;
pub const CYCLE_REPORT_MAX: usize = 2 * 1024;
pub const COMPARE_REPORT_MAX: usize = 2 * 1024;
pub const EVIDENCE_MAX: usize = 512;
pub const ROSTER_MAX: usize = 2 * 1024 * 1024;
pub const TPROOF_MAX: usize = 4 * 1024;

/// `TStatementV1` (P53 §4.6): 25 ABI words.
pub const TSTATEMENT_LEN: usize = 25 * 32;
/// A TProof without its proof bytes: the top-level header, `cycleDay`,
/// `program`, `programVKey`, the statement with its length, and the proof's
/// length.
pub const TPROOF_FIXED_LEN: usize = 4 + 4 + 1 + 32 + 4 + TSTATEMENT_LEN + 4;
/// The longest wrapper proof a TProof carries: what fits its size bound.
pub const TPROOF_PROOF_MAX: usize = TPROOF_MAX - TPROOF_FIXED_LEN;
/// cycleDays one `/6529/validator/1/sync/proofs` request may name (P53
/// §8.3 [E]).
pub const SYNC_PROOFS_CYCLES_MAX: u32 = 64;
/// TProofs one peer may relay for one cycle before the rest are ignored
/// unchecked (P53 §8.2 [E]).
pub const PROOFS_PER_PEER_PER_CYCLE: u32 = 4;

/// Keys per grant (D101 MK1).
pub const GRANT_KEYS_MAX: usize = 16;
/// Signer groups per certificate: one per source class, and D118 leaves two
/// classes (P53 §7.4).
pub const CERT_GROUPS_MAX: usize = 2;
/// Encoded size of one roster entry.
pub const ROSTER_ENTRY_LEN: usize = 32 + 48 + 32 + 8 + 32;
/// Roster entries within the roster's size bound: the most keys Roster_N
/// holds. When more keys qualify, `roster::build_roster` admits accounts by
/// descending TDH until the next would not fit, so a built roster always
/// encodes.
pub const ROSTER_ENTRIES_MAX: usize = (ROSTER_MAX - 4 - 4 - 32 - 4) / ROSTER_ENTRY_LEN;
/// A certificate's encoded size without its bitfields and excluded
/// accounts: the top-level header, the fields of P53 §7.4 and the counts.
pub const CERT_FIXED_LEN: usize = 4 + 4 + 176 + 32 + 32 + 4 + 8 + 4 + 8 * 4 + 4 + 1 + 4;
/// One signer group without its bitfield: class, length, weight, aggregate.
pub const CERT_GROUP_FIXED_LEN: usize = 1 + 4 + 8 + 96;
/// Excluded accounts a certificate lists: as many as fit beside two full
/// bitfields over the largest roster. When more accounts are excluded,
/// `roster::build_roster` keeps those with the most TDH, so a built
/// certificate always encodes.
pub const CERT_EXCLUDED_MAX: usize =
    (CERTIFICATE_MAX - CERT_FIXED_LEN - CERT_GROUPS_MAX * (CERT_GROUP_FIXED_LEN + ROSTER_ENTRIES_MAX.div_ceil(8))) / 32;
/// `sourceText` (P53 §7.5).
pub const SOURCE_TEXT_MAX: usize = 64;
/// An ISO 3166-2 code such as `AU-NSW`: two letters, a hyphen, at most three
/// more (D127).
pub const STATE_CODE_MAX: usize = 6;
/// A metro area's identifier in the validator's list, such as `us-chicago`
/// (D127).
pub const METRO_ID_MAX: usize = 32;
/// The largest CycleReport: every optional present and every string at its
/// maximum. `CYCLE_REPORT_MAX` (P53 §7.1's 2 KiB [E]) leaves room for it.
pub const CYCLE_REPORT_LARGEST: usize = 4 // schemaId, schemaVersion
    + 4 + 32 // cycleDay, keyId
    + 2 // status, reason
    + 1 + 176 // header
    + 1 + 1 // sourceClass
    + 4 + SOURCE_TEXT_MAX
    + 32 // softwareId
    + 1 + 1 // implementations, dualRun
    + 1 + 32 + 8 // historyRoot, historyCount (D130)
    + 1 + 32 + 32 + 4 + 32 + 8 // diagnostics
    + 4 // computeMillis
    + 1 + 1 // continent
    + 1 + 1 // infrastructure
    + 1 + 2 // country (D126)
    + 1 + 4 + STATE_CODE_MAX // state (D127)
    + 1 + 2 + 4 + METRO_ID_MAX // metro area (D127)
    + 96; // signature
/// Live sources in a CompareReport.
pub const LIVE_SOURCES_MAX: usize = 16;
/// Cause codes in a CompareReport.
pub const CAUSES_MAX: usize = 64;

// The largest certificate and roster the protocol builds fit their bounds.
const _: () = assert!(
    CERT_FIXED_LEN + CERT_GROUPS_MAX * (CERT_GROUP_FIXED_LEN + ROSTER_ENTRIES_MAX.div_ceil(8)) + 32 * CERT_EXCLUDED_MAX
        <= CERTIFICATE_MAX
);
const _: () = assert!(4 + 4 + 32 + 4 + ROSTER_ENTRIES_MAX * ROSTER_ENTRY_LEN <= ROSTER_MAX);
// So does the largest CycleReport.
const _: () = assert!(CYCLE_REPORT_LARGEST <= CYCLE_REPORT_MAX);
// A TProof has room for a wrapper proof (an SP1 Groth16 or PLONK proof is
// under 1 KiB), and a sync answer of 64 cycles, one proof per program each,
// fits P53 §7.1's 4 MiB.
const _: () = assert!(TPROOF_PROOF_MAX >= 2 * 1024);
const _: () = assert!(SYNC_PROOFS_CYCLES_MAX as usize * 2 * TPROOF_MAX <= 4 * 1024 * 1024);
