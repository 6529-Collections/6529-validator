//! Rule version 7's records (P61 1.15 and 1.16: waves, groups and
//! decisions on the chain): groups, their definitions and stored members,
//! roles, waves, their policies, moderation, the waves import's cursor and
//! a rating matter's rater count; decisions, pauses, entries and their
//! history, votes and budgets, results, polls and ballots, decision
//! policies, the index lists, the vote reduction and scan, and a wave's
//! open polls. GroupMember is a presence family, written with no fields.
//!
//! GroupRef, Clause, Member and DecisionConfig are chain-tx's body structs
//! (`chain_tx::wave_ops`), so a record holds what a transaction carried.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;
use chain_tx::schema::Value;
use chain_tx::wave_ops::{Clause, DecisionConfig, GroupRef, Member};

use super::{record, FieldValue};

impl FieldValue for bool {
    fn from_value(v: &Value) -> Option<bool> {
        v.as_bool()
    }
    fn to_value(&self) -> Value {
        Value::Bool(*self)
    }
}

/// A `list<uint32>`, a poll's tallies.
impl FieldValue for Vec<u32> {
    fn from_value(v: &Value) -> Option<Vec<u32>> {
        v.as_list()?.iter().map(<u32 as FieldValue>::from_value).collect()
    }
    fn to_value(&self) -> Value {
        Value::List(self.iter().map(FieldValue::to_value).collect())
    }
}

/// chain-tx's row-7 structs, as their bodies carry them.
macro_rules! body_field {
    ($($t:ty),*) => {$(
        impl FieldValue for $t {
            fn from_value(v: &Value) -> Option<$t> {
                <$t as chain_tx::wave_ops::BodyField>::from_value(v)
            }
            fn to_value(&self) -> Value {
                chain_tx::wave_ops::BodyField::to_value(self)
            }
        }
    )*};
}
body_field!(GroupRef, Vec<Clause>, Vec<Member>, DecisionConfig);

// ------------------------------------------------------------ 1.15

record! {
    /// `Group[groupId]` (0x0401): a group's current version.
    Group = fam::GROUP;
    version: u32 = "version",
    controller: B32 = "controller",
    /// 1 PUBLIC.
    visibility: u8 = "visibility",
    /// The block time of the version's write.
    active_from: u64 = "activeFrom",
    /// 1 NATIVE, 2 LEGACY.
    origin: u8 = "origin",
}

record! {
    /// `GroupDef[(groupId, version)]` (0x0402): one version of a group's
    /// definition, never deleted. A list is inline (at most 16) or stored
    /// (GroupMember records, the import's), never both.
    GroupDef = fam::GROUP_DEF;
    /// Zero: none.
    def_hash: B32 = "defHash",
    /// 1 LIST_ONLY, 2 ALL_CLAUSES.
    predicate_mode: u8 = "predicateMode",
    clauses: Vec<Clause> = "clauses",
    includes: Vec<Member> = "includes",
    excludes: Vec<Member> = "excludes",
    /// GroupMember records of this version's include list.
    stored_includes: u32 = "storedIncludes",
    /// GroupMember records of this version's exclude list.
    stored_excludes: u32 = "storedExcludes",
    activation_height: u64 = "activationHeight",
}

record! {
    /// `RoleGrant[(scopeId, role, principalId)]` (0x0403): a role in a
    /// wave. Expired grants stay until revoked and read as absent.
    RoleGrant = fam::ROLE_GRANT;
    version: u32 = "version",
    granted_by: B32 = "grantedBy",
    /// 0: none.
    expires_at: u64 = "expiresAt",
}

record! {
    /// `Wave[waveId]` (0x0501).
    Wave = fam::WAVE;
    version: u32 = "version",
    controller: B32 = "controller",
    /// 1 CHAT.
    wave_type: u8 = "type",
    /// 1 OPEN, 2 CLOSED.
    status: u8 = "status",
    read_group: GroupRef = "readGroup",
    post_group: GroupRef = "postGroup",
    admin_group: GroupRef = "adminGroup",
    policy_version: u32 = "policyVersion",
    /// keccak256 of the current WavePolicy value's CE body.
    policy_hash: B32 = "policyHash",
    metadata_cid: Vec<u8> = "metadataCid",
    /// Its decisions that are not ARCHIVED.
    decisions: u32 = "decisions",
    origin: u8 = "origin",
}

record! {
    /// `WavePolicy[(waveId, version)]` (0x0502): every version of a wave's
    /// groups.
    WavePolicy = fam::WAVE_POLICY;
    read_group: GroupRef = "readGroup",
    post_group: GroupRef = "postGroup",
    admin_group: GroupRef = "adminGroup",
    activation_height: u64 = "activationHeight",
}

record! {
    /// `Moderation[(scopeId, subjectId)]` (0x0506).
    Moderation = fam::MODERATION;
    /// 1 DISQUALIFY.
    action: u8 = "action",
    version: u32 = "version",
    policy_version: u32 = "policyVersion",
    /// 0 for DISQUALIFY, which is permanent.
    until: u64 = "until",
    decided_by: B32 = "decidedBy",
    reason_hash: B32 = "reasonHash",
}

record! {
    /// `WavesImport`, the singleton (0x050B): the waves import's cursor,
    /// IdentityImport's five fields. "Completed" is the record present
    /// with `next == count`.
    WavesImport = fam::WAVES_IMPORT;
    /// The `wavesImportFileHash` that started it.
    file_hash: B32 = "fileHash",
    /// The plan's units.
    count: u64 = "count",
    /// The next unit; `count` once done.
    next: u64 = "next",
    /// The activating entry's time.
    start_ms: u64 = "startMs",
    /// The block whose units reached `count`; 0 before.
    done_height: u64 = "doneHeight",
}

impl WavesImport {
    /// Whether every unit of the plan has run.
    pub fn completed(&self) -> bool {
        self.next == self.count
    }
}

record! {
    /// `RaterCount[matter]` (0x070A): the raters of matter 3 and above
    /// (RatingScan keeps matters 1 and 2's). Deleted at 0.
    RaterCount = fam::RATER_COUNT;
    raters: u32 = "raters",
}

// ------------------------------------------------------------ 1.16

record! {
    /// `Decision[decisionId]` (0x0601).
    Decision = fam::DECISION;
    wave_id: B32 = "waveId",
    config_version: u32 = "configVersion",
    /// 1 DRAFT, 2 PUBLISHED, 3 ENDED, 4 ARCHIVED.
    status: u8 = "status",
    frozen: bool = "frozen",
    origin: u8 = "origin",
    submit_group: GroupRef = "submitGroup",
    vote_group: GroupRef = "voteGroup",
    config: DecisionConfig = "config",
    next_occurrence: u32 = "nextOccurrence",
    next_result_time: u64 = "nextResultTime",
    /// 1 OPEN, 2 SETTLING.
    phase: u8 = "phase",
    active_entries: u32 = "activeEntries",
    /// 0 NONE in rule version 7.
    designation: u8 = "designation",
    policy_hash: B32 = "policyHash",
    pause_seq: u32 = "pauseSeq",
    live_pauses: u8 = "livePauses",
    left_height: u64 = "leftHeight",
    ; schema2(ever_main_stage: bool)
}

record! {
    /// `Pause[(decisionId, pauseId)]` (0x0602).
    Pause = fam::PAUSE;
    start: u64 = "start",
    /// 0: open-ended.
    end: u64 = "end",
    reason: u16 = "reason",
    version: u32 = "version",
    /// 1 ACTIVE, 2 REMOVED.
    status: u8 = "status",
}

record! {
    /// `Entry[entryId]` (0x0603).
    Entry = fam::ENTRY;
    decision_id: B32 = "decisionId",
    author: B32 = "author",
    version: u32 = "version",
    origin: u8 = "origin",
    manifest_hash: B32 = "manifestHash",
    content_cid: Vec<u8> = "contentCid",
    /// 1 ACTIVE, 2 WINNER, 3 WITHDRAWN, 4 DISQUALIFIED, 5 EDITED (D248,
    /// rule version 17).
    status: u8 = "status",
    total: i128 = "total",
    integral: i128 = "integral",
    t_last: u64 = "tLast",
    last_increase_time: u64 = "lastIncreaseTime",
    last_increase_height: u64 = "lastIncreaseHeight",
    last_increase_index: u32 = "lastIncreaseIndex",
    history_first: u32 = "historyFirst",
    history_next: u32 = "historyNext",
    list_index: u32 = "listIndex",
    created_ms: u64 = "createdMs",
    result_time: u64 = "resultTime",
    rank: u8 = "rank",
    ; schema2(act_hash: B32)
}

record! {
    /// `EntryHistory[(entryId, seq)]` (0x0604).
    EntryHistory = fam::ENTRY_HISTORY;
    t: u64 = "t",
    total_after: i128 = "totalAfter",
    integral_at: i128 = "integralAt",
}

record! {
    /// `AuthorEntries[(decisionId, author)]` (0x0605). Deleted at 0.
    AuthorEntries = fam::AUTHOR_ENTRIES;
    active: u8 = "active",
}

record! {
    /// `Vote[(voter, decisionId, entryId)]` (0x0607).
    Vote = fam::VOTE;
    value: i64 = "value",
    updated_height: u64 = "updatedHeight",
    /// Its place in VoteAt.
    index: u32 = "index",
}

record! {
    /// `VoterBudget[(voter, decisionId)]` (0x0609).
    VoterBudget = fam::VOTER_BUDGET;
    spent: u64 = "spent",
    active_votes: u32 = "activeVotes",
    walked_height: u64 = "walkedHeight",
    /// Its place in VoterAt; 0xffffffff off the list.
    scan_index: u32 = "scanIndex",
    peak: u64 = "peak",
}

/// One winner of a Result (1.16).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Winner {
    pub entry_id: B32,
    pub rank: u8,
    pub score: i128,
    pub last_increase_time: u64,
    pub last_increase_height: u64,
    pub last_increase_index: u32,
}

/// A Result's `list<Winner>`.
impl FieldValue for Vec<Winner> {
    fn from_value(v: &Value) -> Option<Vec<Winner>> {
        v.as_list()?
            .iter()
            .map(|w| {
                let mut f = super::Fields::new(w.as_struct()?);
                let x = Winner {
                    entry_id: f.next()?,
                    rank: f.next()?,
                    score: f.next()?,
                    last_increase_time: f.next()?,
                    last_increase_height: f.next()?,
                    last_increase_index: f.next()?,
                };
                f.done().map(|_| x)
            })
            .collect()
    }
    fn to_value(&self) -> Value {
        Value::List(
            self.iter()
                .map(|w| {
                    Value::Struct(vec![
                        FieldValue::to_value(&w.entry_id),
                        FieldValue::to_value(&w.rank),
                        FieldValue::to_value(&w.score),
                        FieldValue::to_value(&w.last_increase_time),
                        FieldValue::to_value(&w.last_increase_height),
                        FieldValue::to_value(&w.last_increase_index),
                    ])
                })
                .collect(),
        )
    }
}

record! {
    /// `Result[(id, D)]` (0x060A): a decision's or a poll's result at D.
    /// Named apart from `std`'s `Result`.
    ResultRecord = fam::RESULT;
    occurrence: u32 = "occurrence",
    /// 1 SKIPPED, 2 DECIDED, 3 CANCELLED; 0 while the count runs.
    status: u8 = "status",
    pause_id: u32 = "pauseId",
    winners: Vec<Winner> = "winners",
    outcome_hash: B32 = "outcomeHash",
    settled_height: u64 = "settledHeight",
    /// 1 SCORING, 3 FINAL.
    stage: u8 = "stage",
    next: u32 = "next",
    origin: u8 = "origin",
}

record! {
    /// `Poll[pollId]` (0x060B).
    Poll = fam::POLL;
    wave_id: B32 = "waveId",
    options_hash: B32 = "optionsHash",
    option_count: u8 = "optionCount",
    max_choices: u8 = "maxChoices",
    close_time: u64 = "closeTime",
    snapshot_day: u32 = "snapshotDay",
    wallet_root: B32 = "walletRoot",
    min_tdh: u64 = "minTdh",
    only_posters: bool = "onlyPosters",
    /// 1 OPEN, 2 CLOSED.
    status: u8 = "status",
    ballots: u32 = "ballots",
    tallies: Vec<u32> = "tallies",
    origin: u8 = "origin",
}

record! {
    /// `PollBallot[(pollId, cid)]` (0x060C).
    PollBallot = fam::POLL_BALLOT;
    selection: u32 = "selection",
    version: u32 = "version",
}

record! {
    /// `DecisionPolicy[(decisionId, version)]` (0x060D).
    DecisionPolicy = fam::DECISION_POLICY;
    submit_group: GroupRef = "submitGroup",
    vote_group: GroupRef = "voteGroup",
    metadata_cid: Vec<u8> = "metadataCid",
    config: DecisionConfig = "config",
    activation_height: u64 = "activationHeight",
}

record! {
    /// `VoteAt[(voter, decisionId, i)]` (0x060E).
    VoteAt = fam::VOTE_AT;
    entry_id: B32 = "entryId",
}

record! {
    /// `VoterAt[i]` (0x060F).
    VoterAt = fam::VOTER_AT;
    voter: B32 = "voter",
    decision_id: B32 = "decisionId",
}

record! {
    /// `DecisionEntryAt[(decisionId, i)]` (0x0610).
    DecisionEntryAt = fam::DECISION_ENTRY_AT;
    entry_id: B32 = "entryId",
}

record! {
    /// `VoteReduce`, the singleton (0x0611).
    VoteReduce = fam::VOTE_REDUCE;
    voter: B32 = "voter",
    decision_id: B32 = "decisionId",
    /// 1 RELEASE, 2 CUT.
    phase: u8 = "phase",
    next: u32 = "next",
    num: u64 = "num",
    den: u64 = "den",
    start_height: u64 = "startHeight",
}

record! {
    /// `VoteScan`, the singleton (0x0612). Deleted at all zero.
    VoteScan = fam::VOTE_SCAN;
    voters: u32 = "voters",
    scan_day: u32 = "scanDay",
    scanning: u8 = "scanning",
    scan_next: u32 = "scanNext",
    finished_day: u32 = "finishedDay",
}

record! {
    /// `PollCount[waveId]` (0x0613). Deleted at 0.
    PollCount = fam::POLL_COUNT;
    open: u16 = "open",
}

record! {
    /// `PauseAt[(decisionId, i)]` (0x0614).
    PauseAt = fam::PAUSE_AT;
    pause_id: u32 = "pauseId",
    start: u64 = "start",
    end: u64 = "end",
}

record! {
    /// `DecisionExport[(decisionId, v)]` (0x0615, P61 1.28 "Decision
    /// export", rule version 18): version v of a decision's export
    /// settings. The all-zero version, a stop from occurrence 0, is not
    /// stored and reads as zero (4.1).
    DecisionExport = fam::DECISION_EXPORT;
    /// The Ethereum contract the results go to; zero for no export.
    export_line: [u8; 20] = "exportLine",
    export_notice_sec: u32 = "exportNoticeSec",
    export_window_sec: u32 = "exportWindowSec",
    /// The first occurrence these settings apply to.
    from_occurrence: u32 = "fromOccurrence",
}

record! {
    /// `DecisionExportHead[decisionId]` (0x0616, P61 1.28): the decision's
    /// last version, absent (0) before its first set.
    DecisionExportHead = fam::DECISION_EXPORT_HEAD;
    v: u32 = "v",
}

record! {
    /// `EntryEditedTo[entryId]` (0x0617, rule version 17, submission
    /// edits): the entry SUBMISSION_EDIT made in an EDITED entry's place,
    /// written once and kept. Following the records from an entry reads its
    /// later versions to the latest, which has none.
    EntryEditedTo = fam::ENTRY_EDITED_TO;
    next: B32 = "next",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    fn gref(n: u8) -> GroupRef {
        GroupRef { group_id: [n; 32], version: u32::from(n) }
    }

    fn config() -> DecisionConfig {
        DecisionConfig {
            kind: 1,
            credit_source: 1,
            min_vote: -5,
            max_vote: 5,
            first_result: 1_743_436_800_000,
            gaps: vec![172_800_000, 259_200_000],
            rolling: true,
            time_lock: 86_400_000,
            winners_per_result: 1,
            max_entries_per_author: 3,
            ballots: 1,
            ..DecisionConfig::default()
        }
    }

    #[test]
    fn the_waves_records() {
        check(Group { version: 2, controller: [1; 32], visibility: 1, active_from: 3, origin: 1 });
        check(GroupDef {
            def_hash: [2; 32],
            predicate_mode: 2,
            clauses: vec![Clause { metric: 2, category: [3; 32], rater: [0; 32], min: -4, max: 9 }],
            includes: vec![Member { kind: 1, value: [4; 32] }],
            excludes: vec![Member { kind: 2, value: [5; 32] }],
            stored_includes: 0,
            stored_excludes: 7,
            activation_height: 8,
        });
        check(RoleGrant { version: 1, granted_by: [1; 32], expires_at: 9 });
        check(Wave {
            version: 1,
            controller: [1; 32],
            wave_type: 1,
            status: 1,
            read_group: gref(2),
            post_group: gref(3),
            admin_group: GroupRef::default(),
            policy_version: 1,
            policy_hash: [4; 32],
            metadata_cid: vec![1, 2, 3],
            decisions: 2,
            origin: 2,
        });
        check(WavePolicy { read_group: gref(1), post_group: gref(2), admin_group: gref(3), activation_height: 4 });
        check(Moderation {
            action: 1,
            version: 1,
            policy_version: 2,
            until: 0,
            decided_by: [3; 32],
            reason_hash: [4; 32],
        });
        check(WavesImport { file_hash: [1; 32], count: 9, next: 4, start_ms: 5, done_height: 0 });
        check(RaterCount { raters: 3 });
        assert!(WavesImport { count: 3, next: 3, ..WavesImport::default() }.completed());
    }

    #[test]
    fn the_decisions_records() {
        check(Decision {
            wave_id: [1; 32],
            config_version: 1,
            status: 2,
            frozen: true,
            origin: 1,
            submit_group: gref(2),
            vote_group: GroupRef::default(),
            config: config(),
            next_occurrence: 3,
            next_result_time: 4,
            phase: 1,
            active_entries: 5,
            designation: 0,
            policy_hash: [6; 32],
            pause_seq: 2,
            live_pauses: 1,
            left_height: 7,
            ever_main_stage: None,
        });
        check(Pause { start: 1, end: 2, reason: 3, version: 1, status: 1 });
        check(Entry {
            decision_id: [1; 32],
            author: [2; 32],
            version: 1,
            origin: 2,
            manifest_hash: [3; 32],
            content_cid: vec![],
            status: 1,
            total: -12,
            integral: i128::from(i64::MAX) * 3,
            t_last: 4,
            last_increase_time: 5,
            last_increase_height: 6,
            last_increase_index: 7,
            history_first: 1,
            history_next: 3,
            list_index: 8,
            created_ms: 9,
            result_time: 0,
            rank: 0,
            act_hash: None,
        });
        check(EntryHistory { t: 1, total_after: -2, integral_at: 3 });
        check(AuthorEntries { active: 2 });
        check(Vote { value: -9, updated_height: 3, index: 1 });
        check(VoterBudget { spent: 9, active_votes: 1, walked_height: 2, scan_index: u32::MAX, peak: 9 });
        check(ResultRecord {
            occurrence: 1,
            status: 2,
            pause_id: 0,
            winners: vec![Winner {
                entry_id: [1; 32],
                rank: 1,
                score: -3,
                last_increase_time: 4,
                last_increase_height: 5,
                last_increase_index: 6,
            }],
            outcome_hash: [7; 32],
            settled_height: 8,
            stage: 3,
            next: 1,
            origin: 1,
        });
        check(Poll {
            wave_id: [1; 32],
            options_hash: [2; 32],
            option_count: 3,
            max_choices: 2,
            close_time: 4,
            snapshot_day: 5,
            wallet_root: [6; 32],
            min_tdh: 7,
            only_posters: true,
            status: 1,
            ballots: 2,
            tallies: vec![1, 0, 1],
            origin: 1,
        });
        check(PollBallot { selection: 5, version: 1 });
        check(DecisionPolicy {
            submit_group: gref(1),
            vote_group: gref(2),
            metadata_cid: vec![9],
            config: config(),
            activation_height: 3,
        });
        check(VoteAt { entry_id: [1; 32] });
        check(VoterAt { voter: [1; 32], decision_id: [2; 32] });
        check(DecisionEntryAt { entry_id: [3; 32] });
        check(VoteReduce { voter: [1; 32], decision_id: [2; 32], phase: 2, next: 3, num: 4, den: 5, start_height: 6 });
        check(VoteScan { voters: 1, scan_day: 2, scanning: 1, scan_next: 1, finished_day: 1 });
        check(PollCount { open: 2 });
        check(PauseAt { pause_id: 1, start: 2, end: 0 });
        check(DecisionExport {
            export_line: [0x5a; 20],
            export_notice_sec: 86_400,
            export_window_sec: 604_800,
            from_occurrence: 2,
        });
        check(DecisionExportHead { v: 3 });
        check(EntryEditedTo { next: [0x3c; 32] });
    }
}
