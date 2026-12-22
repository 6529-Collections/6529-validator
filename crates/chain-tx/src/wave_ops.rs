//! Rule version 7's operation bodies (P61 1.15 and 1.16; P40 §5.1, §7,
//! §8; the catalogue's C.4, C.7 and C.9): groups, roles, waves,
//! moderation, decisions, pauses, entries, votes, polls, the count's
//! request and a voter's release; and rule version 18's DECISION_EXPORT_SET
//! (P61 1.28 "Decision export"). Each body is its schema's fields in order
//! (`schema.rs`), with `from_fields` and `to_fields` for `ops::Op`.
//!
//! Step 6 (the schema rules, which read the body, the header and the rules
//! only) is here for 1.15's operations, and in `decision_ops` for 1.16's,
//! which the decisions and polls lanes fill. Detail rule (1.15): a value
//! check names its field, a list item `field << 16 | item`.

use crate::codes::{self, Reject};
use crate::hash::{word_address, B32, ZERO32};
use crate::header::TxHeader;
use crate::rules::Rules;
use crate::schema::Value;

/// Groups (P61 1.15; P40 §5.1).
pub mod group {
    /// `visibility` 1 PUBLIC; 2 COMMITTED is reserved.
    pub const PUBLIC: u8 = 1;
    /// `predicateMode`: members by the lists alone, or by the clauses too.
    pub const LIST_ONLY: u8 = 1;
    pub const ALL_CLAUSES: u8 = 2;
    /// Clause metrics: 1 to 4 open in rule version 7; 5 and 6 reserved,
    /// and any other number refused at step 6.
    pub const TDH: u8 = 1;
    pub const REP: u8 = 2;
    pub const NIC: u8 = 3;
    pub const LEVEL: u8 = 4;
    /// Member kinds.
    pub const PRINCIPAL: u8 = 1;
    pub const ADDRESS: u8 = 2;
    /// GroupMember's `list`.
    pub const INCLUDE: u8 = 1;
    pub const EXCLUDE: u8 = 2;
    /// The most inline clauses and members a list holds (P40 §14 item 3).
    pub const MAX_INLINE: usize = 16;
}

/// A wave's roles (P61 1.15; P40 7.3).
pub mod role {
    pub const ADMIN: u8 = 1;
    pub const MODERATOR: u8 = 2;
    pub const CURATOR: u8 = 3;
}

/// Waves (P61 1.15).
pub mod wave {
    /// `Wave.type`.
    pub const CHAT: u8 = 1;
    /// `Wave.status`.
    pub const OPEN: u8 = 1;
    pub const CLOSED: u8 = 2;
    /// WAVE_CLOSE's and DECISION_ARCHIVE's `disposition`.
    pub const ARCHIVE: u8 = 1;
    /// MODERATION_DECIDE's `action`: 1 DISQUALIFY; 2 HIDE_EVENT, 3
    /// SUSPEND_DISCUSSION and 4 RESTORE reserved.
    pub const DISQUALIFY: u8 = 1;
    /// The most subjects one MODERATION_DECIDE names.
    pub const MAX_SUBJECTS: usize = 16;
}

/// Decisions (P61 1.16): `Decision.status`, `phase` and `config.kind`.
pub mod decision {
    pub const DRAFT: u8 = 1;
    pub const PUBLISHED: u8 = 2;
    pub const ENDED: u8 = 3;
    pub const ARCHIVED: u8 = 4;
    /// `phase`.
    pub const OPEN: u8 = 1;
    pub const SETTLING: u8 = 2;
    /// `config.kind`.
    pub const RANK: u8 = 1;
    pub const APPROVE: u8 = 2;
}

/// Entries (P61 1.16): `Entry.status`.
pub mod entry {
    pub const ACTIVE: u8 = 1;
    pub const WINNER: u8 = 2;
    pub const WITHDRAWN: u8 = 3;
    pub const DISQUALIFIED: u8 = 4;
    /// D248 (rule version 17): replaced by its author's SUBMISSION_EDIT.
    pub const EDITED: u8 = 5;
}

/// A record's `origin` (P61 1.15, 1.16): written by an operation, or by
/// the waves import.
pub mod origin {
    pub const NATIVE: u8 = 1;
    pub const LEGACY: u8 = 2;
}

/// `category` ALL: every REP category (P40 §5.3).
pub const ALL: B32 = [0xff; 32];

/// A field of a row-7 body, struct or record, as its schema value.
pub trait BodyField: Sized {
    fn from_value(v: &Value) -> Option<Self>;
    fn to_value(&self) -> Value;
}

macro_rules! uint_body_field {
    ($($t:ty),*) => {$(
        impl BodyField for $t {
            fn from_value(v: &Value) -> Option<$t> {
                <$t>::try_from(v.as_uint()?).ok()
            }
            fn to_value(&self) -> Value {
                Value::Uint((*self).into())
            }
        }
    )*};
}
uint_body_field!(u8, u16, u32, u64, u128);

impl BodyField for i64 {
    fn from_value(v: &Value) -> Option<i64> {
        i64::try_from(v.as_int()?).ok()
    }
    fn to_value(&self) -> Value {
        Value::Int((*self).into())
    }
}

impl BodyField for bool {
    fn from_value(v: &Value) -> Option<bool> {
        v.as_bool()
    }
    fn to_value(&self) -> Value {
        Value::Bool(*self)
    }
}

impl BodyField for B32 {
    fn from_value(v: &Value) -> Option<B32> {
        v.as_b32()
    }
    fn to_value(&self) -> Value {
        Value::b32(self)
    }
}

impl BodyField for [u8; 20] {
    fn from_value(v: &Value) -> Option<[u8; 20]> {
        v.as_bytes()?.try_into().ok()
    }
    fn to_value(&self) -> Value {
        Value::Bytes(self.to_vec())
    }
}

/// `bytes16`, such as a curation's `orderKey`.
impl BodyField for [u8; 16] {
    fn from_value(v: &Value) -> Option<[u8; 16]> {
        v.as_bytes()?.try_into().ok()
    }
    fn to_value(&self) -> Value {
        Value::Bytes(self.to_vec())
    }
}

/// `bytes`, such as a CID.
impl BodyField for Vec<u8> {
    fn from_value(v: &Value) -> Option<Vec<u8>> {
        Some(v.as_bytes()?.to_vec())
    }
    fn to_value(&self) -> Value {
        Value::Bytes(self.clone())
    }
}

/// `list<uint64>`, a decision's gaps.
impl BodyField for Vec<u64> {
    fn from_value(v: &Value) -> Option<Vec<u64>> {
        v.as_list()?.iter().map(u64::from_value).collect()
    }
    fn to_value(&self) -> Value {
        Value::List(self.iter().map(BodyField::to_value).collect())
    }
}

/// `list<uint16>`, an allowance's operations.
impl BodyField for Vec<u16> {
    fn from_value(v: &Value) -> Option<Vec<u16>> {
        v.as_list()?.iter().map(u16::from_value).collect()
    }
    fn to_value(&self) -> Value {
        Value::List(self.iter().map(BodyField::to_value).collect())
    }
}

/// A struct whose fields are all `BodyField`s: its fields in schema order,
/// `from_fields`, `to_fields`, and `BodyField` as a `Value::Struct`.
macro_rules! body {
    (
        $(#[$doc:meta])*
        $name:ident { $($(#[$fdoc:meta])* $field:ident: $ty:ty = $schema:literal,)+ }
    ) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            $($(#[$fdoc])* pub $field: $ty,)+
        }

        impl $name {
            /// The schema's field names, in order.
            pub const FIELDS: &'static [&'static str] = &[$($schema),+];

            /// The body from its decoded fields; `None` when they don't fit.
            pub fn from_fields(f: &[Value]) -> Option<$name> {
                let mut it = f.iter();
                let v = $name { $($field: BodyField::from_value(it.next()?)?,)+ };
                it.next().is_none().then_some(v)
            }

            /// The fields in schema order.
            pub fn to_fields(&self) -> Vec<Value> {
                vec![$(BodyField::to_value(&self.$field)),+]
            }
        }

        impl BodyField for $name {
            fn from_value(v: &Value) -> Option<$name> {
                $name::from_fields(v.as_struct()?)
            }
            fn to_value(&self) -> Value {
                Value::Struct(self.to_fields())
            }
        }
    };
}

macro_rules! list_field {
    ($($t:ty),*) => {$(
        impl BodyField for Vec<$t> {
            fn from_value(v: &Value) -> Option<Vec<$t>> {
                v.as_list()?.iter().map(<$t>::from_value).collect()
            }
            fn to_value(&self) -> Value {
                Value::List(self.iter().map(BodyField::to_value).collect())
            }
        }
    )*};
}

// The pTDH row's bodies (`ptdh_ops`) are built the same way.
pub(crate) use {body, list_field};

body! {
    /// A group at a version (P40 §5.1): version 0 follows the group's
    /// current one; a zero `group_id` is no group.
    #[derive(Copy, PartialOrd, Ord, Hash)]
    GroupRef {
        group_id: B32 = "groupId",
        version: u32 = "version",
    }
}

impl GroupRef {
    /// Whether this is no group (a zero `group_id`).
    pub fn is_none(&self) -> bool {
        self.group_id == ZERO32
    }

    /// 1.15's step-6 rule: a zero `group_id` has `version` 0.
    pub fn well_formed(&self) -> bool {
        !self.is_none() || self.version == 0
    }
}

body! {
    /// A group clause (P40 §5.1): `min <= value <= max` of a metric.
    #[derive(PartialOrd, Ord, Hash)]
    Clause {
        metric: u8 = "metric",
        category: B32 = "category",
        rater: B32 = "rater",
        min: i64 = "min",
        max: i64 = "max",
    }
}

body! {
    /// A group member (P40 §5.1): kind 1 a principal, 2 an address word.
    #[derive(Copy, PartialOrd, Ord, Hash)]
    Member {
        kind: u8 = "kind",
        value: B32 = "value",
    }
}

body! {
    /// A moderation subject (P40 §7.8): an entry at its version.
    #[derive(Copy, PartialOrd, Ord, Hash)]
    SubjectRef {
        subject_id: B32 = "subjectId",
        version: u32 = "version",
    }
}

list_field!(Clause, Member, SubjectRef);

body! {
    /// A decision's configuration (P40 §8.7's 21 fields, and P61 1.16's
    /// 22 `ballots`, 23 `threshold`, 24 `holdMs`, 25 `maxWinners`).
    /// `creditor` is an optional, zero when absent.
    DecisionConfig {
        kind: u8 = "kind",
        credit_source: u8 = "creditSource",
        credit_param: B32 = "creditParam",
        creditor: B32 = "creditor",
        credit_scope: u8 = "creditScope",
        credit_mode: u8 = "creditMode",
        min_vote: i64 = "minVote",
        max_vote: i64 = "maxVote",
        per_entry_cap: u64 = "perEntryCap",
        participation_start: u64 = "participationStart",
        participation_end: u64 = "participationEnd",
        voting_start: u64 = "votingStart",
        voting_end: u64 = "votingEnd",
        first_result: u64 = "firstResult",
        gaps: Vec<u64> = "gaps",
        rolling: bool = "rolling",
        schedule_end: u64 = "scheduleEnd",
        time_lock: u64 = "timeLock",
        winners_per_result: u8 = "winnersPerResult",
        max_entries_per_author: u8 = "maxEntriesPerAuthor",
        outcome_template_hash: B32 = "outcomeTemplateHash",
        ballots: u8 = "ballots",
        threshold: i64 = "threshold",
        hold_ms: u64 = "holdMs",
        max_winners: u32 = "maxWinners",
    }
}

/// `optional<DecisionConfig>`: absent is the all-zero config, which CE
/// never carries present (the decoder refuses a present zero).
impl BodyField for Option<DecisionConfig> {
    fn from_value(v: &Value) -> Option<Option<DecisionConfig>> {
        let c = DecisionConfig::from_value(v)?;
        Some((c != DecisionConfig::default()).then_some(c))
    }
    fn to_value(&self) -> Value {
        self.clone().unwrap_or_default().to_value()
    }
}

/// A boxed config, as DECISION_CREATE's body carries it.
impl BodyField for Box<DecisionConfig> {
    fn from_value(v: &Value) -> Option<Box<DecisionConfig>> {
        DecisionConfig::from_value(v).map(Box::new)
    }
    fn to_value(&self) -> Value {
        (**self).to_value()
    }
}

/// A boxed optional config, as WAVE_POLICY_REPLACE's body carries it.
impl BodyField for Option<Box<DecisionConfig>> {
    fn from_value(v: &Value) -> Option<Option<Box<DecisionConfig>>> {
        Some(Option::<DecisionConfig>::from_value(v)?.map(Box::new))
    }
    fn to_value(&self) -> Value {
        self.as_deref().cloned().unwrap_or_default().to_value()
    }
}

body! {
    /// GROUP_CREATE (0x0401). `controller` and `def_hash` are optionals,
    /// zero when absent; the sets are in CE order.
    GroupCreate {
        controller: B32 = "controller",
        visibility: u8 = "visibility",
        def_hash: B32 = "defHash",
        predicate_mode: u8 = "predicateMode",
        clauses: Vec<Clause> = "clauses",
        includes: Vec<Member> = "includes",
        excludes: Vec<Member> = "excludes",
    }
}

body! {
    /// GROUP_REPLACE (0x0402).
    GroupReplace {
        group_id: B32 = "groupId",
        expected_version: u32 = "expectedVersion",
        new_controller: B32 = "newController",
        def_hash: B32 = "defHash",
        predicate_mode: u8 = "predicateMode",
        clauses: Vec<Clause> = "clauses",
        includes: Vec<Member> = "includes",
        excludes: Vec<Member> = "excludes",
    }
}

body! {
    /// ROLE_GRANT (0x0403).
    RoleGrant {
        scope_id: B32 = "scopeId",
        role: u8 = "role",
        member: B32 = "member",
        expires_at: u64 = "expiresAt",
        expected_version: u32 = "expectedVersion",
    }
}

body! {
    /// ROLE_REVOKE (0x0404).
    RoleRevoke {
        scope_id: B32 = "scopeId",
        role: u8 = "role",
        member: B32 = "member",
        expected_version: u32 = "expectedVersion",
    }
}

body! {
    /// WAVE_CREATE (0x0501). `controller` zero when absent.
    WaveCreate {
        wave_type: u8 = "waveType",
        controller: B32 = "controller",
        read_group: GroupRef = "readGroup",
        post_group: GroupRef = "postGroup",
        admin_group: GroupRef = "adminGroup",
        metadata_cid: Vec<u8> = "metadataCid",
    }
}

body! {
    /// WAVE_POLICY_REPLACE (0x0502): the wave's own scope when
    /// `decision_id` is zero (absent), a decision's otherwise (1.16).
    WavePolicyReplace {
        wave_id: B32 = "waveId",
        expected_version: u32 = "expectedVersion",
        decision_id: B32 = "decisionId",
        expected_config_version: u32 = "expectedConfigVersion",
        new_controller: B32 = "newController",
        read_group: GroupRef = "readGroup",
        post_group: GroupRef = "postGroup",
        admin_group: GroupRef = "adminGroup",
        submit_group: GroupRef = "submitGroup",
        vote_group: GroupRef = "voteGroup",
        metadata_cid: Vec<u8> = "metadataCid",
        decision: Option<Box<DecisionConfig>> = "decision",
    }
}

impl WavePolicyReplace {
    /// Whether the body is at a decision's scope (field 3 present).
    pub fn decision_scope(&self) -> bool {
        self.decision_id != ZERO32
    }
}

body! {
    /// WAVE_CLOSE (0x0503).
    WaveClose {
        wave_id: B32 = "waveId",
        expected_version: u32 = "expectedVersion",
        disposition: u8 = "disposition",
    }
}

body! {
    /// MODERATION_DECIDE (0x0504), with the catalogue's change: no queue
    /// item.
    ModerationDecide {
        wave_id: B32 = "waveId",
        policy_version: u32 = "policyVersion",
        action: u8 = "action",
        subjects: Vec<SubjectRef> = "subjects",
        reason_hash: B32 = "reasonHash",
        until: u64 = "until",
    }
}

body! {
    /// WAVE_PAUSE_SET (0x0601).
    WavePauseSet {
        decision_id: B32 = "decisionId",
        expected_config_version: u32 = "expectedConfigVersion",
        pause_id: u32 = "pauseId",
        expected_pause_version: u32 = "expectedPauseVersion",
        start: u64 = "start",
        end: u64 = "end",
        reason: u16 = "reason",
    }
}

body! {
    /// WAVE_PAUSE_REMOVE (0x0602).
    WavePauseRemove {
        decision_id: B32 = "decisionId",
        pause_id: u32 = "pauseId",
        expected_pause_version: u32 = "expectedPauseVersion",
    }
}

body! {
    /// DECISION_OPEN (0x0603).
    DecisionOpen {
        decision_id: B32 = "decisionId",
        expected_config_version: u32 = "expectedConfigVersion",
        work_credit_au: u128 = "workCreditAU",
        work_fund_tokens: u128 = "workFundTokens",
    }
}

body! {
    /// SUBMISSION_CREATE (0x0604).
    SubmissionCreate {
        decision_id: B32 = "decisionId",
        expected_config_version: u32 = "expectedConfigVersion",
        manifest_hash: B32 = "manifestHash",
        content_cid: Vec<u8> = "contentCid",
    }
}

body! {
    /// SUBMISSION_WITHDRAW (0x0605).
    SubmissionWithdraw {
        entry_id: B32 = "entryId",
        expected_version: u32 = "expectedVersion",
    }
}

body! {
    /// SUBMISSION_EDIT (0x060C, rule version 17, P61 "Submission edits:
    /// rule version 17"): SUBMISSION_WITHDRAW's two fields, then
    /// SUBMISSION_CREATE's last two, the new content.
    SubmissionEdit {
        entry_id: B32 = "entryId",
        expected_version: u32 = "expectedVersion",
        manifest_hash: B32 = "manifestHash",
        content_cid: Vec<u8> = "contentCid",
    }
}

body! {
    /// VOTE_SET (0x0606).
    VoteSet {
        decision_id: B32 = "decisionId",
        expected_config_version: u32 = "expectedConfigVersion",
        entry_id: B32 = "entryId",
        amount: i64 = "amount",
        prior_vote_version: u64 = "priorVoteVersion",
        budget_scope: u8 = "budgetScope",
    }
}

body! {
    /// POLL_CREATE (0x0607).
    PollCreate {
        wave_id: B32 = "waveId",
        options_hash: B32 = "optionsHash",
        option_count: u8 = "optionCount",
        max_choices: u8 = "maxChoices",
        close_time: u64 = "closeTime",
        min_tdh: u64 = "minTdh",
        only_posters: bool = "onlyPosters",
        snapshot_day: u32 = "snapshotDay",
    }
}

body! {
    /// POLL_BALLOT_SET (0x0608): `wallet` names the snapshot leaf.
    PollBallotSet {
        poll_id: B32 = "pollId",
        selection: u32 = "selection",
        prior_version: u32 = "priorVersion",
        wallet: [u8; 20] = "wallet",
    }
}

body! {
    /// SETTLEMENT_REQUEST (0x0609).
    SettlementRequest {
        decision_id: B32 = "decisionId",
        occurrence: u32 = "occurrence",
        max_entries: u16 = "maxEntries",
    }
}

body! {
    /// VOTE_RELEASE (0x060A): a voter's releasable votes in a decision.
    VoteRelease {
        decision_id: B32 = "decisionId",
        voter: B32 = "voter",
    }
}

body! {
    /// DECISION_CREATE (0x0610).
    DecisionCreate {
        wave_id: B32 = "waveId",
        expected_version: u32 = "expectedVersion",
        submit_group: GroupRef = "submitGroup",
        vote_group: GroupRef = "voteGroup",
        metadata_cid: Vec<u8> = "metadataCid",
        decision: Box<DecisionConfig> = "decision",
    }
}

body! {
    /// DECISION_ARCHIVE (0x0611).
    DecisionArchive {
        decision_id: B32 = "decisionId",
        expected_config_version: u32 = "expectedConfigVersion",
        disposition: u8 = "disposition",
    }
}

body! {
    /// DECISION_EXPORT_SET (0x060B, P61 1.28, rule version 18): the
    /// controller's next version of a decision's export settings
    /// (`DecisionExportSetBody`, the draft rules in
    /// draft A).
    DecisionExportSet {
        wave_id: B32 = "waveId",
        decision_id: B32 = "decisionId",
        expected_export_version: u32 = "expectedExportVersion",
        export_line: [u8; 20] = "exportLine",
        export_notice_sec: u32 = "exportNoticeSec",
        export_window_sec: u32 = "exportWindowSec",
    }
}

// ------------------------------------------------------------- step 6

fn rule(field: u32, item: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, field, item)
}

fn non_zero(id: &B32, field: u32) -> Result<(), Reject> {
    if *id == ZERO32 {
        return Err(rule(field, 0));
    }
    Ok(())
}

fn cid_or_empty(c: &[u8], field: u32) -> Result<(), Reject> {
    if c.is_empty() || crate::ids::is_cid(c) {
        Ok(())
    } else {
        Err(Reject::field(codes::BAD_CID, field, 0))
    }
}

fn group_ref(r: &GroupRef, field: u32) -> Result<(), Reject> {
    if !r.well_formed() {
        return Err(rule(field, 0));
    }
    Ok(())
}

/// A GroupRef that must be no group: a zero `group_id` and version 0.
fn no_group(r: &GroupRef, field: u32) -> Result<(), Reject> {
    if *r != GroupRef::default() {
        return Err(rule(field, 0));
    }
    Ok(())
}

/// A group definition's step 6 (1.15), fields `first` to `first + 4`:
/// `defHash` (nothing to check: a present zero does not decode),
/// `predicateMode`, `clauses`, `includes`, `excludes`.
fn check_definition(
    first: u32,
    mode: u8,
    clauses: &[Clause],
    includes: &[Member],
    excludes: &[Member],
    rules: &Rules,
) -> Result<(), Reject> {
    let (f_mode, f_clauses, f_inc, f_exc) = (first + 1, first + 2, first + 3, first + 4);
    if !matches!(mode, group::LIST_ONLY | group::ALL_CLAUSES) {
        return Err(Reject::field(codes::BAD_ENUM, f_mode, 0));
    }
    let bound = i128::from(rules.max_vote_abs);
    for (k, c) in clauses.iter().enumerate() {
        let item = k as u32 + 1;
        if !matches!(c.metric, group::TDH | group::REP | group::NIC | group::LEVEL) {
            return Err(Reject::field(codes::BAD_ENUM, f_clauses, item));
        }
        let shape_ok = match c.metric {
            group::REP => c.category != ALL && (c.rater == ZERO32 || c.category != ZERO32),
            _ => c.category == ZERO32 && c.rater == ZERO32,
        };
        if !shape_ok {
            return Err(rule(f_clauses, item));
        }
        if [c.min, c.max].iter().any(|x| i128::from(*x).abs() > bound) {
            return Err(Reject::field(codes::FIELD_BOUND, f_clauses, item));
        }
        if c.min > c.max {
            return Err(rule(f_clauses, item));
        }
    }
    if mode == group::LIST_ONLY && !clauses.is_empty() {
        return Err(rule(f_clauses, 0));
    }
    let member = |m: &Member, field: u32, item: u32| -> Result<(), Reject> {
        if !matches!(m.kind, group::PRINCIPAL | group::ADDRESS) {
            return Err(Reject::field(codes::BAD_ENUM, field, item));
        }
        if m.value == ZERO32 || (m.kind == group::ADDRESS && word_address(&m.value).is_none()) {
            return Err(rule(field, item));
        }
        Ok(())
    };
    for (k, m) in includes.iter().enumerate() {
        member(m, f_inc, k as u32 + 1)?;
    }
    if mode == group::LIST_ONLY && includes.is_empty() {
        return Err(rule(f_inc, 0));
    }
    for (k, m) in excludes.iter().enumerate() {
        member(m, f_exc, k as u32 + 1)?;
    }
    if let Some(k) = excludes.iter().position(|m| includes.contains(m)) {
        return Err(rule(f_exc, k as u32 + 1));
    }
    Ok(())
}

/// GROUP_CREATE's step 6 (1.15), in field order.
pub fn check_group_create(o: &GroupCreate, rules: &Rules) -> Result<(), Reject> {
    if o.visibility != group::PUBLIC {
        return Err(Reject::field(codes::BAD_ENUM, 2, 0));
    }
    check_definition(3, o.predicate_mode, &o.clauses, &o.includes, &o.excludes, rules)
}

/// GROUP_REPLACE's step 6 (1.15), in field order.
pub fn check_group_replace(o: &GroupReplace, rules: &Rules) -> Result<(), Reject> {
    non_zero(&o.group_id, 1)?;
    if o.expected_version == 0 {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    check_definition(4, o.predicate_mode, &o.clauses, &o.includes, &o.excludes, rules)
}

fn check_role(scope_id: &B32, role: u8, member: &B32) -> Result<(), Reject> {
    non_zero(scope_id, 1)?;
    if !matches!(role, role::ADMIN | role::MODERATOR | role::CURATOR) {
        return Err(Reject::field(codes::BAD_ENUM, 2, 0));
    }
    non_zero(member, 3)
}

/// ROLE_GRANT's step 6 (1.15).
pub fn check_role_grant(o: &RoleGrant) -> Result<(), Reject> {
    check_role(&o.scope_id, o.role, &o.member)
}

/// ROLE_REVOKE's step 6 (1.15).
pub fn check_role_revoke(o: &RoleRevoke) -> Result<(), Reject> {
    check_role(&o.scope_id, o.role, &o.member)?;
    if o.expected_version == 0 {
        return Err(Reject::field(codes::FIELD_BOUND, 4, 0));
    }
    Ok(())
}

/// WAVE_CREATE's step 6 (1.15).
pub fn check_wave_create(o: &WaveCreate) -> Result<(), Reject> {
    if o.wave_type != wave::CHAT {
        return Err(Reject::field(codes::BAD_ENUM, 1, 0));
    }
    group_ref(&o.read_group, 3)?;
    group_ref(&o.post_group, 4)?;
    group_ref(&o.admin_group, 5)?;
    cid_or_empty(&o.metadata_cid, 6)
}

/// WAVE_POLICY_REPLACE's step 6 (1.15), in field order; at a decision's
/// scope, fields 9 and 10 take DECISION_CREATE's GroupRef rule and field 12
/// the config's rules (`decision_ops::check_config`, 1.16).
pub fn check_wave_policy_replace(o: &WavePolicyReplace, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    let scoped = o.decision_scope();
    non_zero(&o.wave_id, 1)?;
    if o.expected_version == 0 {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    match (scoped, o.expected_config_version) {
        (false, 0) | (true, 1..) => {}
        (false, _) => return Err(rule(4, 0)),
        (true, 0) => return Err(Reject::field(codes::FIELD_BOUND, 4, 0)),
    }
    if scoped && o.new_controller != ZERO32 {
        return Err(rule(5, 0));
    }
    for (r, f) in [(&o.read_group, 6), (&o.post_group, 7), (&o.admin_group, 8)] {
        if scoped {
            no_group(r, f)?;
        } else {
            group_ref(r, f)?;
        }
    }
    for (r, f) in [(&o.submit_group, 9), (&o.vote_group, 10)] {
        if scoped {
            group_ref(r, f)?;
        } else {
            no_group(r, f)?;
        }
    }
    cid_or_empty(&o.metadata_cid, 11)?;
    match (&o.decision, scoped) {
        (None, false) => Ok(()),
        (Some(c), true) => crate::decision_ops::check_config(c, 12, h, rules),
        _ => Err(rule(12, 0)),
    }
}

/// WAVE_CLOSE's step 6 (1.15).
pub fn check_wave_close(o: &WaveClose) -> Result<(), Reject> {
    non_zero(&o.wave_id, 1)?;
    if o.expected_version == 0 {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    if o.disposition != wave::ARCHIVE {
        return Err(Reject::field(codes::BAD_ENUM, 3, 0));
    }
    Ok(())
}

/// MODERATION_DECIDE's step 6 (1.15), in field order. `policyVersion` is
/// the handler's (0x1001).
pub fn check_moderation_decide(o: &ModerationDecide) -> Result<(), Reject> {
    non_zero(&o.wave_id, 1)?;
    if o.action != wave::DISQUALIFY {
        return Err(Reject::field(codes::BAD_ENUM, 3, 0));
    }
    if o.subjects.is_empty() {
        return Err(Reject::field(codes::FIELD_BOUND, 4, 0));
    }
    if let Some(k) = o.subjects.iter().position(|s| s.subject_id == ZERO32) {
        return Err(rule(4, k as u32 + 1));
    }
    non_zero(&o.reason_hash, 5)?;
    if o.until != 0 {
        return Err(rule(6, 0));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::registry;

    /// Each body's field names are its schema's, in order.
    #[test]
    fn bodies_follow_their_schemas() {
        let r = registry();
        let names = |s: &str| r.fields(s).unwrap().iter().map(|(n, _)| *n).collect::<Vec<_>>();
        let cases: [(&str, &[&str]); 27] = [
            ("GroupRef", GroupRef::FIELDS),
            ("Clause", Clause::FIELDS),
            ("Member", Member::FIELDS),
            ("SubjectRef", SubjectRef::FIELDS),
            ("DecisionConfig", DecisionConfig::FIELDS),
            ("GroupCreateBody", GroupCreate::FIELDS),
            ("GroupReplaceBody", GroupReplace::FIELDS),
            ("RoleGrantBody", RoleGrant::FIELDS),
            ("RoleRevokeBody", RoleRevoke::FIELDS),
            ("WaveCreateBody", WaveCreate::FIELDS),
            ("WavePolicyReplaceBody", WavePolicyReplace::FIELDS),
            ("WaveCloseBody", WaveClose::FIELDS),
            ("ModerationDecideBody", ModerationDecide::FIELDS),
            ("WavePauseSetBody", WavePauseSet::FIELDS),
            ("WavePauseRemoveBody", WavePauseRemove::FIELDS),
            ("DecisionOpenBody", DecisionOpen::FIELDS),
            ("SubmissionCreateBody", SubmissionCreate::FIELDS),
            ("SubmissionWithdrawBody", SubmissionWithdraw::FIELDS),
            ("VoteSetBody", VoteSet::FIELDS),
            ("PollCreateBody", PollCreate::FIELDS),
            ("PollBallotSetBody", PollBallotSet::FIELDS),
            ("SettlementRequestBody", SettlementRequest::FIELDS),
            ("VoteReleaseBody", VoteRelease::FIELDS),
            ("DecisionCreateBody", DecisionCreate::FIELDS),
            ("DecisionArchiveBody", DecisionArchive::FIELDS),
            ("DecisionExportSetBody", DecisionExportSet::FIELDS),
            ("SubmissionEditBody", SubmissionEdit::FIELDS),
        ];
        for (schema, fields) in cases {
            assert_eq!(names(schema), fields, "{schema}");
        }
        assert_eq!(DecisionConfig::FIELDS.len(), 25);
        assert_eq!(r.encode_type("DecisionConfig").matches(',').count(), 24);
    }

    /// Every row-7 operation, and the decision export's, has a typed body
    /// that survives its schema value, the zero body and a full one.
    #[test]
    fn every_row_7_body_round_trips() {
        use crate::ops::Op;
        let r = registry();
        for code in crate::waves::ops().chain(crate::submission_edit::OPS).chain(crate::decisions_export::OPS) {
            let body = format!("{}Body", r.primary_type(code, 1).unwrap());
            let zero = r.zero(&crate::schema::Ty::Struct(r.struct_names().find(|n| *n == body).unwrap()));
            let op = Op::from_value(code, &zero).unwrap_or_else(|| panic!("0x{code:04X} has no typed body"));
            assert_eq!((op.code(), op.to_value()), (code, zero), "0x{code:04X}");
        }
        let export = Op::DecisionExportSet(DecisionExportSet {
            wave_id: [1; 32],
            decision_id: [2; 32],
            expected_export_version: 3,
            export_line: [0x5a; 20],
            export_notice_sec: 86_400,
            export_window_sec: 604_800,
        });
        assert_eq!(Op::from_value(0x060B, &export.to_value()), Some(export));
        let cfg = DecisionConfig { kind: 1, gaps: vec![3_600_000, 7_200_000], rolling: true, ..Default::default() };
        let full = WavePolicyReplace {
            wave_id: [1; 32],
            expected_version: 2,
            decision_id: [3; 32],
            expected_config_version: 4,
            submit_group: GroupRef { group_id: [5; 32], version: 6 },
            metadata_cid: vec![7; 36],
            decision: Some(Box::new(cfg.clone())),
            ..Default::default()
        };
        let op = Op::WavePolicyReplace(Box::new(full));
        assert_eq!(Op::from_value(0x0502, &op.to_value()), Some(op));
        let g = GroupCreate {
            controller: [1; 32],
            visibility: 1,
            def_hash: [0; 32],
            predicate_mode: 2,
            clauses: vec![Clause { metric: 2, category: [2; 32], rater: [0; 32], min: -1, max: 1 }],
            includes: vec![Member { kind: 2, value: crate::hash::address_word(&[9; 20]) }],
            excludes: vec![],
        };
        let op = Op::GroupCreate(g);
        assert_eq!(Op::from_value(0x0401, &op.to_value()), Some(op));
        // A present config decodes as present; the zero config as absent.
        assert_eq!(Option::<DecisionConfig>::from_value(&cfg.to_value()), Some(Some(cfg)));
        assert_eq!(Option::<DecisionConfig>::from_value(&DecisionConfig::default().to_value()), Some(None));
    }

    fn rules() -> Rules {
        Rules::row7_preview([1; 32])
    }

    fn field(code: u16, f: u32, i: u32) -> Result<(), Reject> {
        Err(Reject::field(code, f, i))
    }

    #[test]
    fn group_definitions_step_6() {
        let r = rules();
        let ok = GroupCreate { visibility: 1, predicate_mode: 2, ..Default::default() };
        assert_eq!(check_group_create(&ok, &r), Ok(()), "ALL_CLAUSES with nothing: everyone");
        let clause = |metric, category, rater, min, max| Clause { metric, category, rater, min, max };
        let with = |f: fn(&mut GroupCreate)| {
            let mut g = ok.clone();
            f(&mut g);
            check_group_create(&g, &r)
        };
        assert_eq!(with(|g| g.visibility = 2), field(codes::BAD_ENUM, 2, 0));
        assert_eq!(with(|g| g.predicate_mode = 3), field(codes::BAD_ENUM, 4, 0));
        let cases: [(Clause, Result<(), Reject>); 11] = [
            (clause(1, ZERO32, ZERO32, 0, 10), Ok(())),
            (clause(5, ZERO32, ZERO32, 0, 10), field(codes::BAD_ENUM, 5, 1)),
            // 7 and 0 are refused as any unknown metric.
            (clause(7, ZERO32, ZERO32, 0, 10), field(codes::BAD_ENUM, 5, 1)),
            (clause(0, ZERO32, ZERO32, 0, 10), field(codes::BAD_ENUM, 5, 1)),
            (clause(1, [1; 32], ZERO32, 0, 10), field(codes::FIELD_RULE, 5, 1)),
            (clause(4, ZERO32, [1; 32], 0, 10), field(codes::FIELD_RULE, 5, 1)),
            (clause(2, ALL, ZERO32, 0, 10), field(codes::FIELD_RULE, 5, 1)),
            (clause(2, ZERO32, [1; 32], 0, 10), field(codes::FIELD_RULE, 5, 1)),
            (clause(2, [1; 32], [1; 32], -1, 1), Ok(())),
            (clause(3, ZERO32, ZERO32, -(1 << 53), 0), field(codes::FIELD_BOUND, 5, 1)),
            (clause(3, ZERO32, ZERO32, 2, 1), field(codes::FIELD_RULE, 5, 1)),
        ];
        for (i, (c, want)) in cases.into_iter().enumerate() {
            let g = GroupCreate { clauses: vec![c], ..ok.clone() };
            assert_eq!(check_group_create(&g, &r), want, "case {i}");
        }
        let list = GroupCreate { predicate_mode: 1, ..ok.clone() };
        assert_eq!(check_group_create(&list, &r), field(codes::FIELD_RULE, 6, 0), "LIST_ONLY with no include");
        let p = Member { kind: 1, value: [4; 32] };
        let a = Member { kind: 2, value: crate::hash::address_word(&[4; 20]) };
        let list = GroupCreate { includes: vec![p], ..list };
        assert_eq!(check_group_create(&list, &r), Ok(()));
        let mut bad = list.clone();
        bad.clauses = vec![clause(1, ZERO32, ZERO32, 0, 1)];
        assert_eq!(check_group_create(&bad, &r), field(codes::FIELD_RULE, 5, 0), "LIST_ONLY with a clause");
        bad = list.clone();
        bad.includes = vec![p, Member { kind: 2, value: [4; 32] }];
        assert_eq!(check_group_create(&bad, &r), field(codes::FIELD_RULE, 6, 2), "not an address word");
        bad = list.clone();
        bad.excludes = vec![Member { kind: 3, value: [1; 32] }];
        assert_eq!(check_group_create(&bad, &r), field(codes::BAD_ENUM, 7, 1));
        bad = list.clone();
        bad.excludes = vec![a, p];
        assert_eq!(check_group_create(&bad, &r), field(codes::FIELD_RULE, 7, 2), "in both lists");
        // GROUP_REPLACE: the same rules a field later.
        let rep = GroupReplace { group_id: [1; 32], expected_version: 1, predicate_mode: 3, ..Default::default() };
        assert_eq!(check_group_replace(&rep, &r), field(codes::BAD_ENUM, 5, 0));
        let rep = GroupReplace { predicate_mode: 2, ..rep };
        assert_eq!(check_group_replace(&rep, &r), Ok(()));
        let zero_id = GroupReplace { group_id: ZERO32, ..rep.clone() };
        assert_eq!(check_group_replace(&zero_id, &r), field(codes::FIELD_RULE, 1, 0));
        let zero_version = GroupReplace { expected_version: 0, ..rep };
        assert_eq!(check_group_replace(&zero_version, &r), field(codes::FIELD_BOUND, 2, 0));
    }

    #[test]
    fn roles_waves_and_moderation_step_6() {
        let r = rules();
        let h = TxHeader::default();
        let g = RoleGrant { scope_id: [1; 32], role: 2, member: [2; 32], ..Default::default() };
        assert_eq!(check_role_grant(&g), Ok(()));
        assert_eq!(check_role_grant(&RoleGrant { role: 4, ..g.clone() }), field(codes::BAD_ENUM, 2, 0));
        assert_eq!(check_role_grant(&RoleGrant { member: ZERO32, ..g }), field(codes::FIELD_RULE, 3, 0));
        let v = RoleRevoke { scope_id: [1; 32], role: 3, member: [2; 32], expected_version: 0 };
        assert_eq!(check_role_revoke(&v), field(codes::FIELD_BOUND, 4, 0));
        let w = WaveCreate { wave_type: 1, ..Default::default() };
        assert_eq!(check_wave_create(&w), Ok(()));
        assert_eq!(check_wave_create(&WaveCreate { wave_type: 2, ..w.clone() }), field(codes::BAD_ENUM, 1, 0));
        let pinned_none = GroupRef { group_id: ZERO32, version: 1 };
        let bad_post = WaveCreate { post_group: pinned_none, ..w.clone() };
        assert_eq!(check_wave_create(&bad_post), field(codes::FIELD_RULE, 4, 0));
        let bad_cid = WaveCreate { metadata_cid: vec![1, 2], ..w };
        assert_eq!(check_wave_create(&bad_cid), field(codes::BAD_CID, 6, 0));
        let hub = WavePolicyReplace { wave_id: [1; 32], expected_version: 1, ..Default::default() };
        assert_eq!(check_wave_policy_replace(&hub, &h, &r), Ok(()));
        let hub_with = |f: fn(&mut WavePolicyReplace)| {
            let mut o = hub.clone();
            f(&mut o);
            check_wave_policy_replace(&o, &h, &r)
        };
        assert_eq!(hub_with(|o| o.expected_config_version = 1), field(codes::FIELD_RULE, 4, 0));
        assert_eq!(
            hub_with(|o| o.vote_group = GroupRef { group_id: [2; 32], version: 0 }),
            field(codes::FIELD_RULE, 10, 0)
        );
        let some_config = |o: &mut WavePolicyReplace| {
            // The least config DecisionConfig's 25 rules take (decision_ops).
            o.decision = Some(Box::new(DecisionConfig {
                kind: 1,
                credit_source: 1,
                credit_scope: 1,
                credit_mode: 1,
                max_vote: 1,
                winners_per_result: 1,
                max_entries_per_author: 1,
                ballots: 1,
                ..Default::default()
            }));
        };
        assert_eq!(hub_with(some_config), field(codes::FIELD_RULE, 12, 0));
        let mut scoped = hub.clone();
        scoped.decision_id = [2; 32];
        scoped.expected_config_version = 1;
        some_config(&mut scoped);
        assert_eq!(check_wave_policy_replace(&scoped, &h, &r), Ok(()));
        let scoped_with = |f: fn(&mut WavePolicyReplace)| {
            let mut o = scoped.clone();
            f(&mut o);
            check_wave_policy_replace(&o, &h, &r)
        };
        assert_eq!(scoped_with(|o| o.expected_config_version = 0), field(codes::FIELD_BOUND, 4, 0));
        assert_eq!(scoped_with(|o| o.new_controller = [3; 32]), field(codes::FIELD_RULE, 5, 0));
        assert_eq!(
            scoped_with(|o| o.read_group = GroupRef { group_id: [2; 32], version: 0 }),
            field(codes::FIELD_RULE, 6, 0)
        );
        assert_eq!(scoped_with(|o| o.decision = None), field(codes::FIELD_RULE, 12, 0));
        let c = WaveClose { wave_id: [1; 32], expected_version: 1, disposition: 1 };
        assert_eq!(check_wave_close(&c), Ok(()));
        assert_eq!(check_wave_close(&WaveClose { disposition: 2, ..c }), field(codes::BAD_ENUM, 3, 0));
        let m = ModerationDecide {
            wave_id: [1; 32],
            policy_version: 0,
            action: 1,
            subjects: vec![SubjectRef { subject_id: [2; 32], version: 1 }],
            reason_hash: [3; 32],
            until: 0,
        };
        assert_eq!(check_moderation_decide(&m), Ok(()));
        let moderation_with = |f: fn(&mut ModerationDecide)| {
            let mut o = m.clone();
            f(&mut o);
            check_moderation_decide(&o)
        };
        assert_eq!(moderation_with(|o| o.action = 2), field(codes::BAD_ENUM, 3, 0));
        assert_eq!(moderation_with(|o| o.subjects.clear()), field(codes::FIELD_BOUND, 4, 0));
        assert_eq!(moderation_with(|o| o.subjects.insert(0, SubjectRef::default())), field(codes::FIELD_RULE, 4, 1));
        assert_eq!(moderation_with(|o| o.reason_hash = ZERO32), field(codes::FIELD_RULE, 5, 0));
        assert_eq!(moderation_with(|o| o.until = 1), field(codes::FIELD_RULE, 6, 0));
    }
}
