//! Step 6 of rule version 7's decision operations (P61 1.16): the schema
//! rules of DECISION_CREATE, DECISION_OPEN, DECISION_ARCHIVE, the pauses,
//! the entries, VOTE_SET, SETTLEMENT_REQUEST and VOTE_RELEASE, the polls,
//! and the DecisionConfig of DECISION_CREATE and of WAVE_POLICY_REPLACE at
//! a decision's scope; and DECISION_EXPORT_SET's (P61 1.28 "Decision
//! export", rule version 18). The bodies are `wave_ops`'.
//!
//! The skeleton (groups lane) leaves each rule set to its lane: the
//! decisions lane fills the decision, pause, entry, vote and count rules
//! and `check_config`, the polls lane the two poll rules. Until then each
//! passes, and no rule set accepts these operations outside the tests'
//! row-7 preview (`Rules::row7_preview`).

use crate::codes::{self, Reject};
use crate::hash::ZERO32;
use crate::header::TxHeader;
use crate::rules::Rules;
use crate::wave_ops::{
    DecisionArchive, DecisionConfig, DecisionCreate, DecisionExportSet, DecisionOpen, PollBallotSet, PollCreate,
    SettlementRequest, SubmissionCreate, SubmissionEdit, SubmissionWithdraw, VoteRelease, VoteSet, WavePauseRemove,
    WavePauseSet,
};

/// 0x010D naming body field `field`.
fn rule(field: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, field, 0)
}

/// 0x0109 naming body field `field`.
fn bound(field: u32) -> Reject {
    Reject::field(codes::FIELD_BOUND, field, 0)
}

/// A DecisionConfig's 25 rules (1.16), naming body field `field` and the
/// config field as the item: DECISION_CREATE's field 6,
/// WAVE_POLICY_REPLACE's field 12. In field order, the first that fails
/// gives the code: a bound 0x0109, an undefined or reserved value 0x010A,
/// any other value or cross-field rule 0x010D. The key values are the rule
/// set's (`maxVoteAbs`, `minGapMs`, `maxGapMs`, `maxTimeLockMs`,
/// `maxEntriesPerAuthor`). Results-and-polls lane.
pub fn check_config(c: &DecisionConfig, field: u32, _h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    config_rules(c, field, rules)
}

/// DECISION_CREATE's step 6 (1.16): `waveId` non-zero (0x010D, field 1);
/// `expectedVersion` at least 1 (0x0109, field 2); each GroupRef with a
/// zero `groupId` at version 0 (0x010D, field 3 or 4); `metadataCid` empty
/// or a CID (0x0111, field 5); the config (field 6). Results-and-polls
/// lane.
pub fn check_decision_create(o: &DecisionCreate, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    non_zero(&o.wave_id, 1)?;
    at_least_one(o.expected_version, 2)?;
    group_ref(&o.submit_group, 3)?;
    group_ref(&o.vote_group, 4)?;
    let cid_ok = o.metadata_cid.is_empty() || crate::ids::is_cid(&o.metadata_cid);
    if !cid_ok {
        return Err(fault(crate::codes::BAD_CID, 5, 0));
    }
    check_config(&o.decision, 6, h, rules)
}

/// DECISION_OPEN's step 6 (1.16): `decisionId` non-zero (0x010D, field 1);
/// `expectedConfigVersion` at least 1 (0x0109, field 2); `workCreditAU` and
/// `workFundTokens` 0, nothing being prepaid (0x010D, fields 3 and 4).
/// Results-and-polls lane.
pub fn check_decision_open(o: &DecisionOpen) -> Result<(), Reject> {
    non_zero(&o.decision_id, 1)?;
    at_least_one(o.expected_config_version, 2)?;
    if o.work_credit_au != 0 {
        return Err(fault(crate::codes::FIELD_RULE, 3, 0));
    }
    if o.work_fund_tokens != 0 {
        return Err(fault(crate::codes::FIELD_RULE, 4, 0));
    }
    Ok(())
}

/// DECISION_ARCHIVE's step 6 (1.16): `decisionId` non-zero (0x010D, field
/// 1); `expectedConfigVersion` at least 1 (0x0109, field 2); `disposition`
/// 1 ARCHIVE (0x010A, field 3). Results-and-polls lane.
pub fn check_decision_archive(o: &DecisionArchive) -> Result<(), Reject> {
    non_zero(&o.decision_id, 1)?;
    at_least_one(o.expected_config_version, 2)?;
    if o.disposition != crate::wave_ops::wave::ARCHIVE {
        return Err(fault(crate::codes::BAD_ENUM, 3, 0));
    }
    Ok(())
}

/// DECISION_EXPORT_SET's step 6 (P61 1.28, the draft rules, lines 13160-13175 at
/// the reference), in field order: `waveId` non-zero (0x010D, field
/// 1); `decisionId` non-zero (0x010D, field 2); `expectedExportVersion`
/// below 2^32 - 1, so the next version fits (0x0109, field 3). With
/// `exportLine` zero (no export), `exportNoticeSec` and `exportWindowSec`
/// 0 (0x010D, field 5 or 6); with a line, `exportNoticeSec` from a day to
/// 90 days (0x0109, field 5) and `exportWindowSec` from a day to 90 days
/// (0x0109, field 6). The export fits the settings to the outbox's keys in
/// force when it runs (1.31's check 3).
pub fn check_decision_export_set(o: &DecisionExportSet) -> Result<(), Reject> {
    use crate::decisions_export::{NOTICE_MAX_SEC, NOTICE_MIN_SEC, WINDOW_MAX_SEC, WINDOW_MIN_SEC};
    non_zero(&o.wave_id, 1)?;
    non_zero(&o.decision_id, 2)?;
    if o.expected_export_version == u32::MAX {
        return Err(bound(3));
    }
    if o.export_line == [0; 20] {
        if o.export_notice_sec != 0 {
            return Err(rule(5));
        }
        if o.export_window_sec != 0 {
            return Err(rule(6));
        }
        return Ok(());
    }
    if !(NOTICE_MIN_SEC..=NOTICE_MAX_SEC).contains(&o.export_notice_sec) {
        return Err(bound(5));
    }
    if !(WINDOW_MIN_SEC..=WINDOW_MAX_SEC).contains(&o.export_window_sec) {
        return Err(bound(6));
    }
    Ok(())
}

/// WAVE_PAUSE_SET's step 6 (1.16): `decisionId` non-zero (0x010D, field
/// 1); `expectedConfigVersion` at least 1 (0x0109, field 2); field 4 zero
/// exactly when field 3 is (0x010D, field 4); `end` 0 or at least `start`
/// (0x010D, field 6); `reason` 1 to 6 (0x010A, field 7). Results-and-polls
/// lane.
pub fn check_wave_pause_set(o: &WavePauseSet) -> Result<(), Reject> {
    non_zero(&o.decision_id, 1)?;
    at_least_one(o.expected_config_version, 2)?;
    if (o.expected_pause_version == 0) != (o.pause_id == 0) {
        return Err(fault(crate::codes::FIELD_RULE, 4, 0));
    }
    if o.end != 0 && o.end < o.start {
        return Err(fault(crate::codes::FIELD_RULE, 6, 0));
    }
    if !(1..=6).contains(&o.reason) {
        return Err(fault(crate::codes::BAD_ENUM, 7, 0));
    }
    Ok(())
}

/// WAVE_PAUSE_REMOVE's step 6 (1.16): `decisionId` non-zero (0x010D,
/// field 1); `pauseId` and `expectedPauseVersion` at least 1 (0x0109,
/// fields 2 and 3). Results-and-polls lane.
pub fn check_wave_pause_remove(o: &WavePauseRemove) -> Result<(), Reject> {
    non_zero(&o.decision_id, 1)?;
    at_least_one(o.pause_id, 2)?;
    at_least_one(o.expected_pause_version, 3)
}

/// SUBMISSION_CREATE's step 6 (1.16): `decisionId` non-zero (0x010D,
/// field 1); `expectedConfigVersion` at least 1 (0x0109, field 2);
/// `manifestHash` non-zero (0x010D, field 3); `contentCid` a CID, not
/// empty (0x0111, field 4).
pub fn check_submission_create(o: &SubmissionCreate) -> Result<(), Reject> {
    if o.decision_id == ZERO32 {
        return Err(rule(1));
    }
    if o.expected_config_version < 1 {
        return Err(bound(2));
    }
    if o.manifest_hash == ZERO32 {
        return Err(rule(3));
    }
    if !crate::ids::is_cid(&o.content_cid) {
        return Err(Reject::field(codes::BAD_CID, 4, 0));
    }
    Ok(())
}

/// SUBMISSION_WITHDRAW's step 6 (1.16): `entryId` non-zero (0x010D, field
/// 1); `expectedVersion` at least 1 (0x0109, field 2).
pub fn check_submission_withdraw(o: &SubmissionWithdraw) -> Result<(), Reject> {
    if o.entry_id == ZERO32 {
        return Err(rule(1));
    }
    if o.expected_version < 1 {
        return Err(bound(2));
    }
    Ok(())
}

/// SUBMISSION_EDIT's step 6 (rule version 17, P61 "Submission edits: rule
/// version 17"), in field order: `entryId` non-zero (0x010D, field 1);
/// `expectedVersion` at least 1 (0x0109, field 2); `manifestHash` non-zero
/// (0x010D, field 3); `contentCid` a CID, not empty (0x0111, field 4).
/// The first rule that fails gives the code: SUBMISSION_WITHDRAW's two,
/// then SUBMISSION_CREATE's last two.
pub fn check_submission_edit(o: &SubmissionEdit) -> Result<(), Reject> {
    check_submission_withdraw(&SubmissionWithdraw { entry_id: o.entry_id, expected_version: o.expected_version })?;
    if o.manifest_hash == ZERO32 {
        return Err(rule(3));
    }
    if !crate::ids::is_cid(&o.content_cid) {
        return Err(Reject::field(codes::BAD_CID, 4, 0));
    }
    Ok(())
}

/// VOTE_SET's step 6 (1.16): `decisionId` non-zero (0x010D, field 1);
/// `expectedConfigVersion` at least 1 (0x0109, field 2); `entryId` non-zero
/// (0x010D, field 3); `abs(amount)` at most `maxVoteAbs` (0x0109, field 4);
/// `budgetScope` 1 DECISION or 2 ENTRY (0x010A, field 6).
pub fn check_vote_set(o: &VoteSet, rules: &Rules) -> Result<(), Reject> {
    if o.decision_id == ZERO32 {
        return Err(rule(1));
    }
    if o.expected_config_version < 1 {
        return Err(bound(2));
    }
    if o.entry_id == ZERO32 {
        return Err(rule(3));
    }
    if o.amount.unsigned_abs() > rules.max_vote_abs {
        return Err(bound(4));
    }
    if !matches!(o.budget_scope, 1 | 2) {
        return Err(Reject::field(codes::BAD_ENUM, 6, 0));
    }
    Ok(())
}

/// SETTLEMENT_REQUEST's step 6 (1.16): `decisionId` non-zero (0x010D,
/// field 1); `maxEntries` 1 to `maxActiveEntries` (0x0109, field 3).
/// Results-and-polls lane.
pub fn check_settlement_request(o: &SettlementRequest, rules: &Rules) -> Result<(), Reject> {
    non_zero(&o.decision_id, 1)?;
    if o.max_entries == 0 || o.max_entries > rules.max_active_entries {
        return Err(fault(crate::codes::FIELD_BOUND, 3, 0));
    }
    Ok(())
}

/// VOTE_RELEASE's step 6 (1.16): `decisionId` and `voter` non-zero
/// (0x010D, field 1 or 2).
pub fn check_vote_release(o: &VoteRelease) -> Result<(), Reject> {
    if o.decision_id == ZERO32 {
        return Err(rule(1));
    }
    if o.voter == ZERO32 {
        return Err(rule(2));
    }
    Ok(())
}

/// POLL_CREATE's step 6 (1.16): `waveId` and `optionsHash` non-zero
/// (0x010D, fields 1 and 2); `optionCount` 2 to 32 (0x0109, field 3);
/// `maxChoices` at least 1 (0x0109) and at most `optionCount` (0x010D),
/// field 4; `closeTime` at or after the header's `expiresAt`, so at or after
/// the block's time, and at most 30 days after it (0x010D, field 5);
/// `minTdh` and `snapshotDay` at least 1 (0x0109, fields 6 and 8).
pub fn check_poll_create(o: &PollCreate, h: &TxHeader) -> Result<(), Reject> {
    use crate::codes::{FIELD_BOUND, FIELD_RULE};
    non_zero(&o.wave_id, 1)?;
    non_zero(&o.options_hash, 2)?;
    if !(2..=limits::MAX_POLL_OPTIONS).contains(&o.option_count) {
        return Err(fault(FIELD_BOUND, 3, 0));
    }
    if o.max_choices == 0 {
        return Err(fault(FIELD_BOUND, 4, 0));
    }
    if o.max_choices > o.option_count {
        return Err(fault(FIELD_RULE, 4, 0));
    }
    if o.close_time < h.expires_at || o.close_time - h.expires_at > limits::MAX_POLL_MS {
        return Err(fault(FIELD_RULE, 5, 0));
    }
    at_least_one(o.min_tdh, 6)?;
    at_least_one(o.snapshot_day, 8)
}

/// POLL_BALLOT_SET's step 6 (1.16): `pollId`, `selection` and `wallet`
/// non-zero (0x010D, fields 1, 2 and 4). A session key may sign it, so the
/// body names the wallet whose cluster answers.
pub fn check_poll_ballot_set(o: &PollBallotSet) -> Result<(), Reject> {
    non_zero(&o.poll_id, 1)?;
    if o.selection == 0 {
        return Err(fault(crate::codes::FIELD_RULE, 2, 0));
    }
    if o.wallet == [0; 20] {
        return Err(fault(crate::codes::FIELD_RULE, 4, 0));
    }
    Ok(())
}

// ------------------------------------------- the results-and-polls lane's
// helpers and constants (P61 1.16), below every entry point.

/// Rule version 7's constants (1.16, "Constants"): no key carries them.
pub mod limits {
    /// The most winners a result names (DecisionConfig field 19).
    pub const MAX_WINNERS: u8 = 16;
    /// The most options of a poll.
    pub const MAX_POLL_OPTIONS: u8 = 32;
    /// The most open polls a wave holds (0x261A).
    pub const MAX_OPEN_POLLS: u16 = 16;
    /// A poll's `closeTime` at most this long after its header's
    /// `expiresAt`: 30 days.
    pub const MAX_POLL_MS: u64 = 2_592_000_000;
}

/// DecisionConfig's enumerations (1.16) beside `wave_ops::decision`'s kinds.
pub mod config {
    pub const CREDIT_TDH: u8 = 1;
    // 2 and 3 are reserved in rule version 7 and have no name here.
    pub const CREDIT_REP: u8 = 4;
    /// Reserved in rule version 7.
    pub const CREDIT_CARD_SET_TDH: u8 = 5;
    pub const SCOPE_DECISION: u8 = 1;
    pub const SCOPE_ENTRY: u8 = 2;
    pub const MODE_CURRENT: u8 = 1;
    pub const BALLOTS_PUBLIC: u8 = 1;
}

/// `code` naming body field `field` and `item` (P40 2.6).
fn fault(code: u16, field: u32, item: u32) -> Reject {
    Reject::field(code, field, item)
}

/// An identifier that is not zero (P40 2.5), else 0x010D naming `field`.
fn non_zero(id: &crate::hash::B32, field: u32) -> Result<(), Reject> {
    if *id == crate::hash::ZERO32 {
        return Err(fault(crate::codes::FIELD_RULE, field, 0));
    }
    Ok(())
}

/// A version or count of at least 1, else 0x0109 naming `field`.
fn at_least_one(v: impl Into<u64>, field: u32) -> Result<(), Reject> {
    if v.into() == 0 {
        return Err(fault(crate::codes::FIELD_BOUND, field, 0));
    }
    Ok(())
}

/// A GroupRef with a zero `groupId` has `version` 0 (P40 5.1), else 0x010D
/// naming `field`.
fn group_ref(g: &crate::wave_ops::GroupRef, field: u32) -> Result<(), Reject> {
    if !g.well_formed() {
        return Err(fault(crate::codes::FIELD_RULE, field, 0));
    }
    Ok(())
}

/// DecisionConfig's rules in field order (1.16; `check_config`).
fn config_rules(c: &DecisionConfig, field: u32, rules: &Rules) -> Result<(), Reject> {
    use crate::codes::{BAD_ENUM, FIELD_BOUND, FIELD_RULE};
    use crate::wave_ops::decision::{APPROVE, RANK};
    use config::*;
    let bad = |code, item| Err(fault(code, field, item));
    let mva = i128::from(rules.max_vote_abs);
    if !matches!(c.kind, RANK | APPROVE) {
        return bad(BAD_ENUM, 1);
    }
    // Sources 2, 3 and 5 are reserved from rule version 7: only TDH and REP
    // pass (the reference).
    if !matches!(c.credit_source, CREDIT_TDH | CREDIT_REP) {
        return bad(BAD_ENUM, 2);
    }
    // REP credits one category: neither zero nor ALL.
    let rep = c.credit_source == CREDIT_REP;
    let zero = crate::hash::ZERO32;
    let all = crate::wave_ops::ALL;
    if (!rep && c.credit_param != zero) || (rep && (c.credit_param == zero || c.credit_param == all)) {
        return bad(FIELD_RULE, 3);
    }
    if !rep && c.creditor != zero {
        return bad(FIELD_RULE, 4);
    }
    if !matches!(c.credit_scope, SCOPE_DECISION | SCOPE_ENTRY) {
        return bad(BAD_ENUM, 5);
    }
    if c.credit_mode != MODE_CURRENT {
        return bad(BAD_ENUM, 6);
    }
    if !(-mva..=0).contains(&i128::from(c.min_vote)) {
        return bad(FIELD_BOUND, 7);
    }
    if !(1..=mva).contains(&i128::from(c.max_vote)) {
        return bad(FIELD_BOUND, 8);
    }
    if c.per_entry_cap > rules.max_vote_abs {
        return bad(FIELD_BOUND, 9);
    }
    if c.participation_end != 0 && c.participation_end < c.participation_start {
        return bad(FIELD_RULE, 11);
    }
    if c.voting_end != 0 && c.voting_end < c.voting_start {
        return bad(FIELD_RULE, 13);
    }
    if c.first_result == 0 && (!c.gaps.is_empty() || c.rolling || c.schedule_end != 0) {
        return bad(FIELD_RULE, 14);
    }
    if c.gaps.iter().any(|g| !(rules.min_gap_ms..=rules.max_gap_ms).contains(g)) {
        return bad(FIELD_BOUND, 15);
    }
    if c.rolling && c.gaps.is_empty() {
        return bad(FIELD_RULE, 15);
    }
    if c.schedule_end != 0 && c.schedule_end <= c.first_result {
        return bad(FIELD_RULE, 17);
    }
    if c.time_lock > rules.max_time_lock_ms {
        return bad(FIELD_BOUND, 18);
    }
    if !(1..=limits::MAX_WINNERS).contains(&c.winners_per_result) {
        return bad(FIELD_BOUND, 19);
    }
    if !(1..=rules.max_entries_per_author).contains(&c.max_entries_per_author) {
        return bad(FIELD_BOUND, 20);
    }
    if c.ballots != BALLOTS_PUBLIC {
        return bad(BAD_ENUM, 22);
    }
    let approve = c.kind == APPROVE;
    if (approve && c.threshold < 1) || (!approve && c.threshold != 0) {
        return bad(FIELD_RULE, 23);
    }
    if c.hold_ms != 0 {
        return bad(FIELD_RULE, 24);
    }
    if !approve && c.max_winners != 0 {
        return bad(FIELD_RULE, 25);
    }
    // APPROVE in rule version 7: no result time, no time lock, one winner
    // a result; the first such field that is not names the item.
    if approve {
        for (item, ok) in [(14, c.first_result == 0), (18, c.time_lock == 0), (19, c.winners_per_result == 1)] {
            if !ok {
                return bad(FIELD_RULE, item);
            }
        }
    }
    Ok(())
}
