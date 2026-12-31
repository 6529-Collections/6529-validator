//! Decisions on the chain, rule version 7 (P61 1.16): entries, votes,
//! their releases and the daily vote scan, and the helpers a decision's
//! count and MODERATION_DECIDE share with them.
//!
//! - `entry`: an entry's change (its total, its time-weighted integral and
//!   the history a count reads, with the history's pruning), and an entry
//!   leaving ACTIVE (`entry_leave`), which SUBMISSION_WITHDRAW, a count's
//!   closing unit, an approval and MODERATION_DECIDE call;
//! - `votes`: a voter's list of votes in a decision (VoteAt), the scan's
//!   list of budgets (VoterAt), a vote's removal and release, and the
//!   release walk;
//! - `submission`: SUBMISSION_CREATE and SUBMISSION_WITHDRAW, and rule
//!   version 17's SUBMISSION_EDIT, which makes an entry in another's place;
//! - `vote`: VOTE_SET, with an APPROVE decision's approval, and
//!   VOTE_RELEASE;
//! - `credit`: a voter's credit in a decision (TDH, REP);
//! - `read`: the index lists as a node reads them for the API (no rule);
//! - `scan`: the daily vote scan, lag-able system work after the rating
//!   scan (5.1, 1.16 "The vote scan");
//! - `export`: the decision export (1.28, rule version 18): the settings
//!   by version DECISION_EXPORT_SET writes, the lookup DECISION_EXPORT
//!   reads, and a FINAL result's `winnersHash`.
//!
//! Each handler's core takes the answers that belong to other sections
//! (`isMember` of 1.15, a principal's credit of 5.5) through `VoteInputs`
//! and `SubmitInputs`, read only at the check that needs them, so the
//! reads a transaction pays for are the ones the specification makes.
//! See `tests/spec_decisions.rs` for a replay of the reference cases.

use crate::typed::Decision;

pub mod count;
pub mod credit;
pub mod entry;
pub mod export;
pub mod main_stage;
pub mod pauses;
pub mod polls;
pub mod read;
pub mod scan;
pub mod score;
pub mod series;
pub mod submission;
pub mod vote;
pub mod votes;

/// `Decision.status` (1.16).
pub mod status {
    pub const DRAFT: u8 = 1;
    pub const PUBLISHED: u8 = 2;
    pub const ENDED: u8 = 3;
    pub const ARCHIVED: u8 = 4;
}

/// `Decision.phase`: SETTLING only for an ARCHIVED decision whose count was
/// due when it was archived.
pub mod phase {
    pub const OPEN: u8 = 1;
    pub const SETTLING: u8 = 2;
}

/// `Entry.status`.
pub mod entry_status {
    pub const ACTIVE: u8 = 1;
    pub const WINNER: u8 = 2;
    pub const WITHDRAWN: u8 = 3;
    pub const DISQUALIFIED: u8 = 4;
    /// D248 (rule version 17): replaced by its author's SUBMISSION_EDIT.
    /// Every rule that reads "not ACTIVE" treats it as WITHDRAWN: its votes
    /// are released by the take-back case, the walk and VOTE_RELEASE, the
    /// scan releases them, and no count reads it.
    pub const EDITED: u8 = 5;
}

/// DecisionConfig's `kind`.
pub const RANK: u8 = 1;
pub const APPROVE: u8 = 2;

/// DecisionConfig's `creditScope`, and VOTE_SET's `budgetScope`.
pub const SCOPE_DECISION: u8 = 1;
pub const SCOPE_ENTRY: u8 = 2;

/// DecisionConfig's `creditSource` (2, 3 and 5 are reserved in rule
/// version 7: step 6 and the import refuse them, so no decision holds
/// one).
pub const CREDIT_TDH: u8 = 1;
pub const CREDIT_REP: u8 = 4;

/// A record's `origin`.
pub const NATIVE: u8 = 1;
pub const LEGACY: u8 = 2;

/// `Result.status` and `Result.stage`.
pub const RESULT_DECIDED: u8 = 2;
pub const STAGE_FINAL: u8 = 3;

/// `VoteReduce.phase`.
pub const PHASE_RELEASE: u8 = 1;
pub const PHASE_CUT: u8 = 2;

/// `VoterBudget.scanIndex` of a budget on no list.
pub const NO_INDEX: u32 = u32::MAX;

/// CREDIT_STALE_DAYS: VOTE_SET's check 10 refuses a credit that reads TDH
/// when `Meta.tdhCycleCurrent + 2 < cycleDay(tau)` (0x2614).
pub const CREDIT_STALE_DAYS: u32 = 2;

/// `counted(d)`: a RANK decision with a result time. Only such a decision
/// keeps entry history, since only a count reads it; an APPROVE decision
/// and a leaderboard (`firstResult` 0) never become one once PUBLISHED.
pub fn counted(d: &Decision) -> bool {
    d.config.kind == RANK && d.config.first_result != 0
}

/// `due(d)` at block time `tau` (1.16): a counted decision, PUBLISHED with
/// `tau >= nextResultTime`, or ARCHIVED with phase SETTLING. From D itself
/// nothing a count reads can change, so every "phase is OPEN" check of
/// P40 reads `not due(d)` and fails 0x2601.
pub fn due(d: &Decision, tau: u64) -> bool {
    if !counted(d) {
        return false;
    }
    (d.status == status::PUBLISHED && tau >= d.next_result_time)
        || (d.status == status::ARCHIVED && d.phase == phase::SETTLING)
}

/// Whether a credit source reads TDH, and so check 10's staleness test
/// applies to it (1.16: source 1; 2, 3 and 5 are reserved).
pub fn reads_tdh(credit_source: u8) -> bool {
    credit_source == CREDIT_TDH
}

/// Rule version 7's work for this module's units (5.4, the W2 table), each
/// built from the rule set's read prices and the compute 5.4 states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Work {
    /// The walk: a vote read (VoteAt, Entry; compute 500), and a vote
    /// released on top of it (Vote, VoteAt's last, the moved Vote; compute
    /// 1,500). A take-back's release is `release_more` alone.
    pub walk_read: u64,
    pub release_more: u64,
    /// An APPROVE decision's approval (DecisionEntryAt's last, the moved
    /// Entry, AuthorEntries present, the Result absent; compute 5,000).
    pub approval: u64,
    /// Every reduction step's reads: VoteReduce, its Decision and
    /// VoterBudget.
    pub scan_step: u64,
    /// A budget checked (VoterAt, VoterBudget, Decision; compute 3,000),
    /// before its credit's reads.
    pub scan_check: u64,
    /// A budget leaving VoterAt: a check and VoterAt's last and the moved
    /// VoterBudget.
    pub scan_leave: u64,
    /// Phase 2: a vote cut (VoteAt, Vote, Entry, two EntryHistory; compute
    /// 5,000); a vote its share leaves as it was (VoteAt, Entry, Vote;
    /// compute 500); a cut to 0 (a cut, VoteAt's last and the moved Vote).
    pub scan_cut: u64,
    pub scan_unchanged: u64,
    pub scan_cut_to_zero: u64,
    /// A reduction's end that deletes an empty budget: VoterAt's last and
    /// the moved VoterBudget.
    pub scan_end_empty: u64,
    /// A credit's record read by a check.
    pub credit_read: u64,
}

impl Work {
    /// The prices at `read` RU a present read and `absent` an absent one.
    pub fn at(read: u64, absent: u64) -> Work {
        Work {
            walk_read: 2 * read + 500,
            release_more: 3 * read + 1_500,
            approval: 3 * read + absent + 5_000,
            scan_step: 3 * read,
            scan_check: 3 * read + 3_000,
            scan_leave: 5 * read + 3_000,
            scan_cut: 5 * read + 5_000,
            scan_unchanged: 3 * read + 500,
            scan_cut_to_zero: 7 * read + 5_000,
            scan_end_empty: 2 * read,
            credit_read: read,
        }
    }

    /// The prices of the rule set's table.
    pub fn of(p: &chain_tx::work::Prices) -> Work {
        Work::at(p.read(), p.absent())
    }
}
