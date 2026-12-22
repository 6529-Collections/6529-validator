//! Kind 2, the waves import (P61 1.15 and 1.16, rule version 7): 6529.io's
//! groups, waves, decisions, pauses, entries with their recent history,
//! votes, results already made, polls and wave REP, from the Waves v1 file
//! (`chain_tx::waves_file`) whose keccak256 is `wavesImportFileHash` (0x0660).
//! Its cursor is `WavesImport` (0x050B), IdentityImport's five fields.
//!
//! - **The start check** ([`Waves`]): the file must pass 4.7's rules 1 to 9
//!   under the rule set of the entry that sets its hash, with rule 2 and 3
//!   held to the identities file the same start check read (the identity
//!   import's plan): its hash is the schedule's `importFileHash`, and every
//!   profile the file names is one of its identities. Else 0x2C27 field 7;
//!   no file with the hash is field 6.
//! - **The plan** ([`WavesPlan`]): 1.15's units in order: G one per group,
//!   M one per stored member, W one per wave, C one per REP category the
//!   file names (each non-empty wave REP category, and the REP credit
//!   category of each DRAFT or PUBLISHED decision), 1.16's units, always
//!   (D1 decisions, D2 pauses, D3 entries, D4
//!   history rows of counted decisions, D5 (decision, author) pairs with
//!   ACTIVE entries, D6 votes, D7 (decision, voter) pairs, D8 results, D9
//!   polls, D10 the vote scan's start, which a file with no decision row
//!   has alone), R1 one per wave REP row, R2 one per rater, R3 one per
//!   total, E the end. Each aggregate is one unit written once with its
//!   final value, so a unit reads nothing but C's Category and D10's Meta.
//! - **Once a block** it reads and then writes NumberCounter[(8, zero)]
//!   WAVE, [(9, zero)] DECISION, [(10, zero)] ENTRY and [(4, zero)]
//!   REP_CATEGORY: four records; the cursor, the runner's, is the fifth. A
//!   counter read as absent that no unit of the block moves stays absent.
//! - **The gate** (`crate::waves::gate`, the groups lane's): step 9's
//!   0x2507 WAVES_IMPORT_RUNNING, right after 0x210D, under a rule set with
//!   waves, until [`completed`].
//!
//! A unit's records for the block's bound are fixed by the file alone, as
//! 1.15 says: a category unit counts the three it writes when the chain
//! does not hold the category, even in a block where it does (P61 draft A,
//! the reference's `unit_records`).

use std::collections::BTreeMap;
use std::sync::Arc;

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{keccak256, Abi, B32, ZERO32};
use chain_tx::ids::category_id;
use chain_tx::rules::Rules;
use chain_tx::schema::Value;
use chain_tx::waves_file::{
    self as file, legacy_object_id, Context, DecisionConfig, Limits, RowMember, Uuid, WavesFile, CREDIT_REP, DRAFT,
    ENTRY_ACTIVE, MEMBER_PROFILE, PAUSE_ACTIVE, ZERO16,
};

use super::identities::ImportPlan as IdentitiesPlan;
use super::{FileRefused, Imports, Kind, Plan, Units};
use crate::error::ExecError;
use crate::numbers::kind as number;
use crate::typed::{self, Category, LegacyId, Meta, RaterAt, RaterBudget, Rating, RatingAt, RatingTotal};

/// This kind's number.
pub const KIND: u8 = 2;
/// `wavesImportFileHash` (0x0660, bytes32): the Waves v1 file's keccak256.
/// The waves key: a rule set that registers it has waves.
pub const WAVES_IMPORT_FILE_HASH: u16 = chain_tx::params::WAVES_IMPORT_FILE_HASH;
/// The file's name beside the genesis files.
pub const FILE: &str = "waves";
/// 0x2C27's fields for the waves file: none with the hash, and a broken one.
pub const FIELD_MISSING: u32 = 6;
pub const FIELD_BROKEN: u32 = 7;
/// The records a block that runs this kind's units writes once, the cursor
/// apart: the four number counters.
pub const ONCE_RECORDS: u64 = 4;
/// The most records one unit writes (a wave or a decision: five).
pub const MAX_UNIT_RECORDS: u64 = 5;
/// RATING_SET's `targetKind` for a wave.
pub const TARGET_WAVE: u8 = chain_tx::ops::TARGET_WAVE;

/// Object kinds (registry `objectKind`) and LegacyId kinds (1.6).
const OBJ_PRINCIPAL: u16 = 0x0101;
const OBJ_GROUP: u16 = 0x0401;
const OBJ_WAVE: u16 = 0x0501;
const OBJ_DECISION: u16 = 0x0601;
const OBJ_ENTRY: u16 = 0x0603;
const OBJ_POLL: u16 = 0x060B;
const LEGACY_GROUP: u8 = 2;
const LEGACY_WAVE: u8 = 3;
const LEGACY_DECISION: u8 = 4;
const LEGACY_ENTRY: u8 = 5;
const LEGACY_POLL: u8 = 6;
/// Number kinds of rule version 7 (1.6), scope zero.
pub const NUMBER_WAVE: u8 = number::WAVE;
pub const NUMBER_DECISION: u8 = number::DECISION;
pub const NUMBER_ENTRY: u8 = number::ENTRY;
/// Record values: origin LEGACY, public visibility, a CHAT wave, matter 3
/// WAVE_REP, a CLOSED poll, a FINAL result, DECIDED.
const LEGACY: u8 = 2;
const PUBLIC: u8 = 1;
const CHAT: u8 = 1;
pub const MATTER_WAVE_REP: u8 = 3;
const POLL_CLOSED: u8 = 2;
const STAGE_FINAL: u8 = 3;
const DECIDED: u8 = 2;

/// The waves import, as the runner sees it.
#[derive(Clone, Copy, Debug)]
pub struct Waves;

/// `Limits` from the rule set of the entry that sets the hash: its
/// `maxVoteAbs` and rule version 7's keys 0x0661-0x0667.
pub fn limits(rules: &Rules) -> Limits {
    Limits {
        max_vote_abs: rules.max_vote_abs,
        max_decisions_per_wave: rules.max_decisions_per_wave,
        max_entries_per_author: rules.max_entries_per_author,
        min_gap_ms: rules.min_gap_ms,
        max_gap_ms: rules.max_gap_ms,
        max_time_lock_ms: rules.max_time_lock_ms,
        max_live_pauses: rules.max_live_pauses,
        max_active_entries: rules.max_active_entries,
    }
}

/// The non-zero legacyIds of an identities plan's identities: the profiles
/// a waves file may name (rule 3).
pub fn profiles_of(identities: &IdentitiesPlan) -> std::collections::BTreeSet<Uuid> {
    identities.file().identities.iter().map(|e| e.legacy_id).filter(|l| *l != ZERO16).collect()
}

impl Kind for Waves {
    fn id(&self) -> u8 {
        KIND
    }
    fn name(&self) -> &'static str {
        "waves"
    }
    fn file_name(&self) -> &'static str {
        FILE
    }
    fn hash_key(&self) -> u16 {
        WAVES_IMPORT_FILE_HASH
    }
    fn hash_key_name(&self) -> &'static str {
        "wavesImportFileHash"
    }
    fn refusal_fields(&self) -> (u32, u32) {
        (FIELD_MISSING, FIELD_BROKEN)
    }
    /// 4.7's waves rule 1: at most 64 MiB, checked before the file is read
    /// or hashed (`waves_file::WAVES_FILE_MAX_BYTES`), so a longer one is
    /// broken, 0x2C27 field 7, whatever its hash.
    fn max_file_bytes(&self) -> Option<u64> {
        Some(file::WAVES_FILE_MAX_BYTES)
    }
    fn cursor_key(&self) -> Vec<u8> {
        keys::waves_import()
    }
    /// Kind 3, the handle corrections, waits on the waves import only
    /// where one exists (P61 "Handle corrections: rule version 13" at
    /// the reference): with no waves file there is no WavesImport.
    fn holds_later_when_absent(&self) -> bool {
        false
    }
    /// Alone, with no identities file: rule 2 refuses it.
    fn plan(&self, file_hash: B32, bytes: &[u8], rules: &Rules) -> Result<Arc<dyn Plan>, FileRefused> {
        self.plan_with(file_hash, bytes, rules, &Imports::default())
    }
    /// 4.7's rule 11's upper bound alone (`check_activation_at` with T0
    /// zero).
    fn check_activation(&self, plan: &dyn Plan, activation_ms: u64) -> Result<(), FileRefused> {
        self.check_activation_at(plan, activation_ms, 0)
    }
    /// 4.7's rule 11, after rules 1 to 10: the file's `freezeMs` at most
    /// the activationTimeMs of the entry that sets `wavesImportFileHash`,
    /// then at least the genesis time T0 (0x2C27 field 7).
    fn check_activation_at(&self, plan: &dyn Plan, activation_ms: u64, genesis_ms: u64) -> Result<(), FileRefused> {
        let Some(p) = plan.as_any().downcast_ref::<WavesPlan>() else { return Ok(()) };
        p.file.check_activation(activation_ms, genesis_ms).map_err(|e| broken(&e))
    }
    /// 4.7's rules with the identities file the start check read before it.
    /// With none, rule 2 refuses the file, naming the identities file the
    /// schedule wants and what the release carries instead: a release
    /// whose schedule sets `wavesImportFileHash` carries both files, since
    /// every node's start check holds the waves file to the identities
    /// file (rules 2 and 3; the coordinator's ruling, rc29 GATES).
    fn plan_with(
        &self,
        file_hash: B32,
        bytes: &[u8],
        rules: &Rules,
        earlier: &Imports,
    ) -> Result<Arc<dyn Plan>, FileRefused> {
        let ids = earlier.identities();
        let plan = verify(file_hash, bytes, &limits(rules), ids).map_err(|e| match e {
            FileRefused::Broken { rule: 2, .. } if ids.is_none() => {
                FileRefused::Broken { file: FILE, field: FIELD_BROKEN, rule: 2, why: no_identities(earlier) }
            }
            e => e,
        })?;
        Ok(Arc::new(plan))
    }
}

/// Rule 2's why for a waves file the start check met with no identities
/// plan: the identities file the schedule names, from the start check's
/// unfiled kinds, and what the release holds in its place.
fn no_identities(earlier: &Imports) -> String {
    let hex = chain_tx::hash::hex;
    match earlier.unfiled().iter().find(|u| u.kind == super::identities::KIND) {
        Some(u) => {
            let holds = match u.got {
                Some(got) => format!("one whose keccak256 is {}", hex(&got)),
                None if u.too_long => "one over its byte cap".to_string(),
                None => "none".to_string(),
            };
            format!(
                "rule 2: identities file: the schedule's importFileHash is {}, which the start check holds this \
                 file to, and the release carries {holds}",
                hex(&u.want)
            )
        }
        None => "rule 2: identities file: the schedule sets no importFileHash".to_string(),
    }
}

fn broken(e: &file::FileError) -> FileRefused {
    FileRefused::Broken { file: FILE, field: FIELD_BROKEN, rule: e.rule(), why: e.to_string() }
}

/// The waves file `bytes`, already held to `file_hash`, through 4.7's
/// rules under `limits`, with `identities` the identity import's plan
/// (`None`: no identities file, which rule 2 refuses); its plan then.
pub fn verify(
    file_hash: B32,
    bytes: &[u8],
    limits: &Limits,
    identities: Option<&IdentitiesPlan>,
) -> Result<WavesPlan, FileRefused> {
    let profiles = identities.map(profiles_of).unwrap_or_default();
    let ctx =
        Context { identities_hash: identities.map_or(ZERO32, |p| p.file_hash()), profiles: &profiles, limits: *limits };
    let f = WavesFile::read(bytes, &ctx).map_err(|e| broken(&e))?;
    WavesPlan::new(file_hash, f).map_err(|e| broken(&e))
}

/// One unit of the plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// G: group i, file order.
    Group(usize),
    /// M: stored member row i.
    Member(usize),
    /// W: wave i.
    Wave(usize),
    /// C: REP category i, ascending by categoryId.
    Category(usize),
    /// D1: decision i.
    Decision(usize),
    /// D2: pause i.
    Pause(usize),
    /// D3: entry i.
    Entry(usize),
    /// D4: history row i of the counted decisions' entries, file order.
    History(usize),
    /// D5: (decision, author) pair i, in the order of each one's first
    /// ACTIVE entry.
    Author(usize),
    /// D6: vote row i.
    Vote(usize),
    /// D7: (decision, voter) pair i, in the order of each one's first vote.
    Budget(usize),
    /// D8: result row i.
    Result(usize),
    /// D9: poll i.
    Poll(usize),
    /// D10: VoteScan.
    DecisionsEnd,
    /// R1: wave REP row i.
    Rating(usize),
    /// R2: wave REP rater i.
    Rater(usize),
    /// R3: total i, ascending by (wave, category), ALL after the wave's
    /// categories.
    Total(usize),
    /// E: RaterCount[3].
    End,
}

/// The sections, in order; `WavesPlan::sections` counts each one's units.
pub const SECTIONS: [&str; 18] = [
    "groups",
    "members",
    "waves",
    "categories",
    "decisions",
    "pauses",
    "entries",
    "history",
    "authors",
    "votes",
    "budgets",
    "results",
    "polls",
    "decisionsEnd",
    "ratings",
    "raters",
    "totals",
    "end",
];

/// A GroupRef: a group's id and version (P40 5.1).
pub type GroupRef = (B32, u32);

/// D1's unit, mapped (1.16): ids, the GroupRefs, the config with its
/// creditor and REP category, and the counts the decision starts with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionUnit {
    pub id: B32,
    pub wave: B32,
    pub submit_group: GroupRef,
    pub vote_group: GroupRef,
    pub config: DecisionConfig,
    pub policy_hash: B32,
    pub active_entries: u32,
    pub live_pauses: u8,
}

/// D3's unit: an entry's id, its decision's, its author's principal, and
/// what its history gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryUnit {
    pub id: B32,
    pub decision: B32,
    pub author: B32,
    pub total: i128,
    pub integral: i128,
    pub t_last: u64,
    /// `historyNext`: the history records D4 writes (0 for a decision with
    /// no counts).
    pub history_next: u32,
    /// Its place in DecisionEntryAt while ACTIVE.
    pub list_index: Option<u32>,
    /// `integralAt` of each history row, from 0 at the first.
    pub integrals: Vec<i128>,
}

/// D7's unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetUnit {
    pub voter: B32,
    pub decision: B32,
    pub spent: u64,
    pub count: u32,
    pub peak: u64,
}

/// R2's unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaterUnit {
    pub rater: B32,
    pub spent: u64,
    pub count: u32,
}

/// R3's unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TotalUnit {
    pub wave: B32,
    pub category: B32,
    pub sum: i128,
    pub count: u64,
}

/// The import's plan: the file and what its units need, built once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WavesPlan {
    file_hash: B32,
    file: WavesFile,
    /// The end of each section in unit numbers.
    ends: [u64; 18],
    /// W: each wave's decisions that are not ARCHIVED.
    wave_decisions: Vec<u32>,
    /// C: (categoryId, the name its first row gives), ascending.
    categories: Vec<(B32, String)>,
    pub decisions: Vec<DecisionUnit>,
    /// D2: each pause's place in PauseAt when it is live.
    pause_at: Vec<Option<u32>>,
    /// The decision unit of each pause, entry, vote and result row.
    pause_decision: Vec<usize>,
    pub entries: Vec<EntryUnit>,
    /// D4: (entry, row) of each history record.
    history: Vec<(usize, u32)>,
    /// D5: (decision, author, active entries).
    authors: Vec<(B32, B32, u8)>,
    /// D6: each vote's place among its pair's, and its pair.
    vote_at: Vec<(u32, usize)>,
    budgets: Vec<BudgetUnit>,
    result_decision: Vec<usize>,
    /// D9: (pollId, waveId).
    pub polls: Vec<(B32, B32)>,
    /// R1: each row's categoryId and place among its rater's rows.
    ratings: Vec<(B32, u32)>,
    raters: Vec<RaterUnit>,
    totals: Vec<TotalUnit>,
}

/// A profile's principal (1.14).
pub fn principal(u: &Uuid) -> B32 {
    legacy_object_id(u, OBJ_PRINCIPAL)
}

/// A group's GroupRef at version 0, or the zero ref for no group.
pub fn group_ref(u: &Uuid) -> GroupRef {
    match *u == ZERO16 {
        true => (ZERO32, 0),
        false => (legacy_object_id(u, OBJ_GROUP), 0),
    }
}

/// A file member as the chain's: a profile becomes its principal.
fn member(m: &RowMember) -> RowMember {
    mapped(m, &principal)
}

/// `member` with the profiles mapped by `map`.
fn mapped(m: &RowMember, map: &dyn Fn(&Uuid) -> B32) -> RowMember {
    match m.kind {
        MEMBER_PROFILE => RowMember { kind: MEMBER_PROFILE, value: map(&m.value[..16].try_into().expect("16")) },
        _ => *m,
    }
}

/// Items as a set holds them: ascending by their CE bytes, a repeat kept
/// once.
fn canonical(items: impl Iterator<Item = (Vec<u8>, Value)>) -> Vec<Value> {
    let mut set: BTreeMap<Vec<u8>, Value> = BTreeMap::new();
    for (k, v) in items {
        set.entry(k).or_insert(v);
    }
    set.into_values().collect()
}

/// GroupDef's fields for file group `g` at `height`, its profiles mapped
/// by `map` (unit 1 maps by `principal`, the principal 1.14 imported):
/// its clauses and inline lists as GROUP_CREATE's sets, each mapped, then
/// ascending by its chain CE (Clause, Member), a repeat dropped (1.15; the
/// reference's `_canonical`). The stored counts are the file's: each
/// stored row is a key of its own.
pub fn group_def_fields(g: &file::GroupRow, height: u64, map: &dyn Fn(&Uuid) -> B32) -> Vec<Value> {
    let clauses = canonical(g.clauses.iter().map(|c| {
        let rater = if c.rater == ZERO16 { ZERO32 } else { map(&c.rater) };
        let mut k = Vec::with_capacity(81);
        k.push(c.metric);
        k.extend_from_slice(&c.category);
        k.extend_from_slice(&rater);
        k.extend_from_slice(&c.min.to_be_bytes());
        k.extend_from_slice(&c.max.to_be_bytes());
        (k, Value::Struct(vec![u(c.metric), b(&c.category), b(&rater), int(c.min), int(c.max)]))
    }));
    let list = |l: &[RowMember]| {
        Value::List(canonical(l.iter().map(|m| {
            let m = mapped(m, map);
            (m.ce().to_vec(), member_value(&m))
        })))
    };
    vec![
        b(&g.def_hash),
        u(g.predicate_mode),
        Value::List(clauses),
        list(&g.includes),
        list(&g.excludes),
        u(g.stored_includes),
        u(g.stored_excludes),
        u(height),
    ]
}

fn rows_err(item: u8, why: &str) -> file::FileError {
    file::FileError::Rows { item, why: why.into() }
}

/// keccak256 of the CE of (submitGroup, voteGroup, metadataCid, config):
/// a decision policy's signed fields (1.16).
pub fn decision_policy_hash(submit: &GroupRef, vote: &GroupRef, cid: &[u8], config: &DecisionConfig) -> B32 {
    let mut b = Vec::with_capacity(512);
    for g in [submit, vote] {
        b.extend_from_slice(&g.0);
        b.extend_from_slice(&g.1.to_be_bytes());
    }
    b.extend_from_slice(&(cid.len() as u32).to_be_bytes());
    b.extend_from_slice(cid);
    config.encode(&mut b);
    keccak256(&b)
}

/// keccak256 of WavePolicy's CE value (P40 7.5): the three GroupRefs and
/// the activation height.
pub fn wave_policy_hash(refs: &[GroupRef; 3], height: u64) -> B32 {
    let mut b = Vec::with_capacity(116);
    for g in refs {
        b.extend_from_slice(&g.0);
        b.extend_from_slice(&g.1.to_be_bytes());
    }
    b.extend_from_slice(&height.to_be_bytes());
    keccak256(&b)
}

/// A closed poll's outcome (1.16): `H("6529.PollOutcome.v1", bytes32 q,
/// bytes32 optionsHash, uint32 ballots, bytes32 keccak256(CE of the
/// tallies, list<uint32>))`.
pub fn poll_outcome(q: &B32, options_hash: &B32, ballots: u32, tallies: &[u32]) -> B32 {
    let mut ce = Vec::with_capacity(4 + 4 * tallies.len());
    ce.extend_from_slice(&(tallies.len() as u32).to_be_bytes());
    for t in tallies {
        ce.extend_from_slice(&t.to_be_bytes());
    }
    Abi::tagged("6529.PollOutcome.v1")
        .bytes32(q)
        .bytes32(options_hash)
        .uint(ballots.into())
        .bytes32(&keccak256(&ce))
        .hash()
}

impl WavesPlan {
    /// The plan of a file `WavesFile::read` accepted, `file_hash` its
    /// keccak256. It sums each entry's integral as the start check does
    /// (`integral_step`), which held it to 2^120 (rule 7, item 3); a file
    /// the check never saw is refused only where it leaves int128.
    pub fn new(file_hash: B32, file: WavesFile) -> Result<WavesPlan, file::FileError> {
        let f = &file;
        let t_w = f.header.freeze_ms;
        let wave_index: BTreeMap<Uuid, usize> = f.waves.iter().enumerate().map(|(i, w)| (w.legacy_id, i)).collect();
        let decision_index: BTreeMap<Uuid, usize> =
            f.decisions.iter().enumerate().map(|(i, d)| (d.legacy_id, i)).collect();
        let dix =
            |u: &Uuid| decision_index.get(u).copied().ok_or_else(|| rows_err(1, "a row names no decision of the file"));
        // W: decisions not ARCHIVED per wave.
        let mut wave_decisions = vec![0u32; f.waves.len()];
        for d in &f.decisions {
            if d.status != file::ARCHIVED {
                if let Some(&w) = wave_index.get(&d.wave) {
                    wave_decisions[w] += 1;
                }
            }
        }
        // C: the names the decisions (DRAFT or PUBLISHED with REP credit),
        // then the wave REP rows, give first.
        let mut names: BTreeMap<B32, String> = BTreeMap::new();
        for name in f.credit_category_names().chain(f.wave_rep.iter().map(|r| r.category.as_str())) {
            if !name.is_empty() {
                names.entry(category_id(name)).or_insert_with(|| name.to_string());
            }
        }
        let categories: Vec<(B32, String)> = names.into_iter().collect();
        // D2: live pauses (ACTIVE, not ended at T_w), in pauseId order per
        // decision; the file holds them ascending by (decision, pauseId).
        let mut live: BTreeMap<usize, u32> = BTreeMap::new();
        let mut pause_at = Vec::with_capacity(f.pauses.len());
        let mut pause_decision = Vec::with_capacity(f.pauses.len());
        for p in &f.pauses {
            let d = dix(&p.decision)?;
            pause_decision.push(d);
            let is_live = p.status == PAUSE_ACTIVE && (p.end == 0 || p.end >= t_w);
            pause_at.push(match is_live {
                true => {
                    let n = live.entry(d).or_insert(0);
                    *n += 1;
                    Some(*n - 1)
                }
                false => None,
            });
        }
        // D3: ACTIVE entries' places per decision, totals from the history.
        let mut active: BTreeMap<usize, u32> = BTreeMap::new();
        let mut entries = Vec::with_capacity(f.entries.len());
        let mut history = Vec::new();
        let mut entry_decision = Vec::with_capacity(f.entries.len());
        for (ei, e) in f.entries.iter().enumerate() {
            let d = dix(&e.decision)?;
            entry_decision.push(d);
            let keep = f.decisions[d].config.counted();
            let (mut integral, mut t_last, mut total) = (0i128, e.created_ms, 0i128);
            let mut integrals = Vec::with_capacity(e.history.len());
            for (j, h) in e.history.iter().enumerate() {
                if j > 0 {
                    let dt = i128::from(h.t) - i128::from(t_last);
                    integral = file::integral_step(integral, total, dt)
                        .ok_or_else(|| rows_err(3, "an entry's integral past int128"))?;
                }
                integrals.push(integral);
                (t_last, total) = (h.t, h.total_after);
            }
            let list_index = match e.status == ENTRY_ACTIVE {
                true => {
                    let n = active.entry(d).or_insert(0);
                    *n += 1;
                    Some(*n - 1)
                }
                false => None,
            };
            let history_next = match keep {
                true => u32::try_from(e.history.len()).map_err(|_| rows_err(3, "a history past 2^32"))?,
                false => 0,
            };
            history.extend((0..history_next).map(|j| (ei, j)));
            entries.push(EntryUnit {
                id: legacy_object_id(&e.legacy_id, OBJ_ENTRY),
                decision: legacy_object_id(&f.decisions[d].legacy_id, OBJ_DECISION),
                author: principal(&e.author),
                total,
                integral,
                t_last,
                history_next,
                list_index,
                integrals,
            });
        }
        // D1.
        let mut decisions = Vec::with_capacity(f.decisions.len());
        for (di, d) in f.decisions.iter().enumerate() {
            let mut config = d.config.clone();
            // The category's id only where a rule reads it: a DRAFT or
            // PUBLISHED REP decision; zero otherwise (1.16's unit 5a).
            if config.credit_source == CREDIT_REP && matches!(d.status, DRAFT | file::PUBLISHED) {
                config.credit_param = category_id(&d.credit_category);
            }
            config.creditor = match d.creditor == ZERO16 {
                true => ZERO32,
                false => principal(&d.creditor),
            };
            let (submit_group, vote_group) = (group_ref(&d.submit_group), group_ref(&d.vote_group));
            let policy_hash = decision_policy_hash(&submit_group, &vote_group, &d.metadata_cid, &config);
            let live_pauses = live.get(&di).copied().unwrap_or(0);
            decisions.push(DecisionUnit {
                id: legacy_object_id(&d.legacy_id, OBJ_DECISION),
                wave: legacy_object_id(&d.wave, OBJ_WAVE),
                submit_group,
                vote_group,
                config,
                policy_hash,
                active_entries: active.get(&di).copied().unwrap_or(0),
                live_pauses: u8::try_from(live_pauses).map_err(|_| rows_err(2, "more than 255 live pauses"))?,
            });
        }
        // D5: (decision, author) with ACTIVE entries, in the order of each
        // pair's first ACTIVE entry.
        let mut author_place: BTreeMap<(usize, Uuid), usize> = BTreeMap::new();
        let mut authors: Vec<(B32, B32, u8)> = Vec::new();
        for (ei, e) in f.entries.iter().enumerate().filter(|(_, e)| e.status == ENTRY_ACTIVE) {
            let d = entry_decision[ei];
            let at = *author_place.entry((d, e.author)).or_insert_with(|| {
                authors.push((decisions[d].id, principal(&e.author), 0));
                authors.len() - 1
            });
            let n = &mut authors[at].2;
            *n = n.checked_add(1).ok_or_else(|| rows_err(3, "more than 255 ACTIVE entries an author"))?;
        }
        // D6 and D7: each vote's place among its (decision, voter)'s, and the
        // pairs in the order of their first vote.
        let mut pair_place: BTreeMap<(usize, Uuid), usize> = BTreeMap::new();
        let mut budgets: Vec<BudgetUnit> = Vec::new();
        let mut vote_at = Vec::with_capacity(f.votes.len());
        for v in &f.votes {
            let d = dix(&v.decision)?;
            let at = *pair_place.entry((d, v.voter)).or_insert_with(|| {
                budgets.push(BudgetUnit {
                    voter: principal(&v.voter),
                    decision: decisions[d].id,
                    spent: 0,
                    count: 0,
                    peak: 0,
                });
                budgets.len() - 1
            });
            let b = &mut budgets[at];
            let size = v.value.unsigned_abs();
            vote_at.push((b.count, at));
            b.spent = b.spent.checked_add(size).ok_or_else(|| rows_err(4, "a voter's sizes past 2^64"))?;
            b.count += 1;
            b.peak = b.peak.max(size);
        }
        let result_decision = f.results.iter().map(|r| dix(&r.decision)).collect::<Result<Vec<usize>, _>>()?;
        let polls = f
            .polls
            .iter()
            .map(|q| (legacy_object_id(&q.legacy_id, OBJ_POLL), legacy_object_id(&q.wave, OBJ_WAVE)))
            .collect();
        // R1-R3: the wave REP rows ascend by rater, so each rater's rows are
        // one run.
        let mut ratings = Vec::with_capacity(f.wave_rep.len());
        let mut raters: Vec<RaterUnit> = Vec::new();
        let mut last_rater: Option<Uuid> = None;
        let mut totals: BTreeMap<(Uuid, bool, B32), (i128, u64)> = BTreeMap::new();
        for r in &f.wave_rep {
            let c = r.category_id();
            let size = r.value.unsigned_abs();
            if last_rater != Some(r.rater) {
                raters.push(RaterUnit { rater: principal(&r.rater), spent: 0, count: 0 });
                last_rater = Some(r.rater);
            }
            let u = raters.last_mut().expect("pushed");
            ratings.push((c, u.count));
            u.spent += size;
            u.count += 1;
            for k in [(r.wave, false, c), (r.wave, true, file::ALL)] {
                let t = totals.entry(k).or_insert((0, 0));
                t.0 += i128::from(r.value);
                t.1 += 1;
            }
        }
        let totals: Vec<TotalUnit> = totals
            .into_iter()
            .map(|((w, _, category), (sum, count))| TotalUnit {
                wave: legacy_object_id(&w, OBJ_WAVE),
                category,
                sum,
                count,
            })
            .collect();
        let sizes = [
            f.groups.len(),
            f.members.len(),
            f.waves.len(),
            categories.len(),
            f.decisions.len(),
            f.pauses.len(),
            f.entries.len(),
            history.len(),
            authors.len(),
            f.votes.len(),
            budgets.len(),
            f.results.len(),
            f.polls.len(),
            1,
            f.wave_rep.len(),
            raters.len(),
            totals.len(),
            1,
        ];
        let mut ends = [0u64; 18];
        let mut at = 0u64;
        for (end, n) in ends.iter_mut().zip(sizes) {
            at += n as u64;
            *end = at;
        }
        Ok(WavesPlan {
            file_hash,
            ends,
            wave_decisions,
            categories,
            decisions,
            pause_at,
            pause_decision,
            entries,
            history,
            authors,
            vote_at,
            budgets,
            result_decision,
            polls,
            ratings,
            raters,
            totals,
            file,
        })
    }

    pub fn file(&self) -> &WavesFile {
        &self.file
    }

    /// The units of each section (`SECTIONS`).
    pub fn sections(&self) -> [u64; 18] {
        let mut out = [0u64; 18];
        let mut start = 0;
        for (o, end) in out.iter_mut().zip(self.ends) {
            *o = end - start;
            start = end;
        }
        out
    }

    /// Unit `u`, `None` at or past `count`.
    pub fn unit(&self, u: u64) -> Option<Unit> {
        let s = self.ends.iter().position(|end| u < *end)?;
        let start = if s == 0 { 0 } else { self.ends[s - 1] };
        let i = (u - start) as usize;
        Some(match s {
            0 => Unit::Group(i),
            1 => Unit::Member(i),
            2 => Unit::Wave(i),
            3 => Unit::Category(i),
            4 => Unit::Decision(i),
            5 => Unit::Pause(i),
            6 => Unit::Entry(i),
            7 => Unit::History(i),
            8 => Unit::Author(i),
            9 => Unit::Vote(i),
            10 => Unit::Budget(i),
            11 => Unit::Result(i),
            12 => Unit::Poll(i),
            13 => Unit::DecisionsEnd,
            14 => Unit::Rating(i),
            15 => Unit::Rater(i),
            16 => Unit::Total(i),
            _ => Unit::End,
        })
    }

    /// The records unit `u` writes, the once-a-block ones apart: what it
    /// writes at most, fixed by the file (a category unit three).
    pub fn records(&self, u: Unit) -> u64 {
        match u {
            Unit::Group(_) | Unit::Category(_) | Unit::Rating(_) | Unit::Poll(_) => 3,
            Unit::Member(_) | Unit::History(_) | Unit::Author(_) | Unit::Result(_) => 1,
            Unit::DecisionsEnd | Unit::Total(_) => 1,
            Unit::Wave(_) | Unit::Decision(_) => 5,
            Unit::Pause(i) => 1 + u64::from(self.pause_at[i].is_some()),
            Unit::Entry(i) => 4 + u64::from(self.entries[i].list_index.is_some()),
            Unit::Vote(_) | Unit::Budget(_) | Unit::Rater(_) => 2,
            Unit::End => u64::from(!self.raters.is_empty()),
        }
    }
}

impl Plan for WavesPlan {
    fn kind(&self) -> u8 {
        KIND
    }
    fn file_hash(&self) -> B32 {
        self.file_hash
    }
    fn count(&self) -> u64 {
        self.ends[17]
    }
    fn unit_records(&self, u: u64) -> u64 {
        self.unit(u).map_or(0, |x| self.records(x))
    }
    fn once_records(&self) -> u64 {
        ONCE_RECORDS
    }
    fn block<'a>(&'a self, s: &dyn StateWrite, _start_ms: u64, height: u64) -> Result<Box<dyn Units + 'a>, ExecError> {
        Ok(Box::new(self.writer(s, height)?))
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl Imports {
    /// The waves import's plan, when the release's schedule sets one.
    pub fn waves(&self) -> Option<&WavesPlan> {
        self.get(KIND)?.as_any().downcast_ref::<WavesPlan>()
    }
}

/// A block's writer: the counters read once, written after the last unit.
pub struct Writer<'a> {
    plan: &'a WavesPlan,
    height: u64,
    /// NumberCounter[(8, 9, 10, 4)] as stored, 0 when absent.
    next: [u64; 4],
}

const COUNTERS: [u8; 4] = [NUMBER_WAVE, NUMBER_DECISION, NUMBER_ENTRY, number::REP_CATEGORY];

fn read_counter<V: StateView + ?Sized>(s: &V, kind: u8) -> Result<u64, ExecError> {
    let f = records::read(s, &keys::number_counter(kind, &ZERO32))?;
    let n = records::uint(keys::family::NUMBER_COUNTER, &f, "next").map_err(records::AccessError::Record)?;
    u64::try_from(n).map_err(|_| ExecError::Invariant("a number over 64 bits"))
}

impl WavesPlan {
    /// The block writer at `height`, outside the runner (tests and tools).
    pub fn writer<V: StateView + ?Sized>(&self, s: &V, height: u64) -> Result<Writer<'_>, ExecError> {
        let mut next = [0u64; 4];
        for (n, k) in next.iter_mut().zip(COUNTERS) {
            *n = read_counter(s, k)?;
        }
        Ok(Writer { plan: self, height, next })
    }
}

impl Units for Writer<'_> {
    fn write(&mut self, s: &mut dyn StateWrite, u: u64) -> Result<(), ExecError> {
        let unit = self.plan.unit(u).ok_or(ExecError::Invariant("a unit past the plan"))?;
        self.write_unit(s, unit)
    }
    fn finish(self: Box<Self>, s: &mut dyn StateWrite) -> Result<(), ExecError> {
        self.finish_block(s)
    }
}

fn u(x: impl Into<u128>) -> Value {
    Value::Uint(x.into())
}

fn int(x: impl Into<i128>) -> Value {
    Value::Int(x.into())
}

fn b(x: &B32) -> Value {
    Value::b32(x)
}

fn gref(g: &GroupRef) -> Value {
    Value::Struct(vec![b(&g.0), u(g.1)])
}

fn member_value(m: &RowMember) -> Value {
    Value::Struct(vec![u(m.kind), b(&m.value)])
}

/// A DecisionConfig as its record's struct, in field order.
pub fn config_value(c: &DecisionConfig) -> Value {
    Value::Struct(vec![
        u(c.kind),
        u(c.credit_source),
        b(&c.credit_param),
        b(&c.creditor),
        u(c.credit_scope),
        u(c.credit_mode),
        int(c.min_vote),
        int(c.max_vote),
        u(c.per_entry_cap),
        u(c.participation_start),
        u(c.participation_end),
        u(c.voting_start),
        u(c.voting_end),
        u(c.first_result),
        Value::List(c.gaps.iter().map(|g| u(*g)).collect()),
        Value::Bool(c.rolling),
        u(c.schedule_end),
        u(c.time_lock),
        u(c.winners_per_result),
        u(c.max_entries_per_author),
        b(&c.outcome_template_hash),
        u(c.ballots),
        int(c.threshold),
        u(c.hold_ms),
        u(c.max_winners),
    ])
}

fn put(s: &mut dyn StateWrite, key: &[u8], fields: Vec<Value>) -> Result<(), ExecError> {
    Ok(records::write(s, key, fields)?)
}

impl Writer<'_> {
    /// The next number of counter `c` (an index into `COUNTERS`), and
    /// `id`'s NumberToId and IdToNumber records, blind.
    fn number(&mut self, s: &mut dyn StateWrite, c: usize, id: &B32) -> Result<(), ExecError> {
        let n = self.next[c].max(1);
        self.next[c] = n.checked_add(1).ok_or(ExecError::Invariant("a number counter past 2^64"))?;
        let (kind, h) = (COUNTERS[c], self.height);
        put(s, &keys::number_to_id(kind, &ZERO32, n), vec![b(id), u(h)])?;
        put(s, &keys::id_to_number(kind, &ZERO32, id), vec![u(n), u(h)])
    }

    fn legacy(s: &mut dyn StateWrite, kind: u8, uuid: &Uuid, id: &B32) -> Result<(), ExecError> {
        typed::put(s, &keys::legacy_id(kind, uuid), &LegacyId { object_id: *id, reservation: None })
    }

    /// The four counters, after the block's last unit: a counter read as
    /// absent that no unit moved stays absent (its zero is not stored).
    fn finish_block(&self, s: &mut dyn StateWrite) -> Result<(), ExecError> {
        for (n, k) in self.next.iter().zip(COUNTERS) {
            put(s, &keys::number_counter(k, &ZERO32), vec![u(*n)])?;
        }
        Ok(())
    }

    fn write_unit(&mut self, s: &mut dyn StateWrite, unit: Unit) -> Result<(), ExecError> {
        let (h, plan) = (self.height, self.plan);
        let f = &plan.file;
        match unit {
            Unit::Group(i) => {
                let g = &f.groups[i];
                let id = legacy_object_id(&g.legacy_id, OBJ_GROUP);
                put(
                    s,
                    &keys::group(&id),
                    vec![u(1u32), b(&principal(&g.controller)), u(PUBLIC), u(g.created_ms), u(LEGACY)],
                )?;
                put(s, &keys::group_def(&id, 1), group_def_fields(g, h, &principal))?;
                Self::legacy(s, LEGACY_GROUP, &g.legacy_id, &id)
            }
            Unit::Member(i) => {
                let r = &f.members[i];
                let m = member(&r.member);
                let k = keys::group_member(&legacy_object_id(&r.group, OBJ_GROUP), 1, r.list, m.kind, &m.value);
                put(s, &k, vec![])
            }
            Unit::Wave(i) => {
                let w = &f.waves[i];
                let id = legacy_object_id(&w.legacy_id, OBJ_WAVE);
                let refs = [group_ref(&w.read_group), group_ref(&w.post_group), group_ref(&w.admin_group)];
                put(s, &keys::wave_policy(&id, 1), vec![gref(&refs[0]), gref(&refs[1]), gref(&refs[2]), u(h)])?;
                put(
                    s,
                    &keys::wave(&id),
                    vec![
                        u(1u32),
                        b(&principal(&w.controller)),
                        u(CHAT),
                        u(w.status),
                        gref(&refs[0]),
                        gref(&refs[1]),
                        gref(&refs[2]),
                        u(1u32),
                        b(&wave_policy_hash(&refs, h)),
                        Value::Bytes(w.metadata_cid.clone()),
                        u(plan.wave_decisions[i]),
                        u(LEGACY),
                    ],
                )?;
                Self::legacy(s, LEGACY_WAVE, &w.legacy_id, &id)?;
                self.number(s, 0, &id)
            }
            Unit::Category(i) => {
                // The one key the import reads: a RATING_SET of a principal
                // may have created the category during the import.
                let (id, name) = &plan.categories[i];
                if records::exists(&*s, &keys::category(id))? {
                    return Ok(());
                }
                typed::put(s, &keys::category(id), &Category { name: name.clone(), created_height: h })?;
                self.number(s, 3, id)
            }
            Unit::Decision(i) => {
                let r = &f.decisions[i];
                let d = &plan.decisions[i];
                put(
                    s,
                    &keys::decision(&d.id),
                    vec![
                        b(&d.wave),
                        u(r.config_version),
                        u(r.status),
                        Value::Bool(r.status != DRAFT),
                        u(LEGACY),
                        gref(&d.submit_group),
                        gref(&d.vote_group),
                        config_value(&d.config),
                        u(r.next_occurrence),
                        u(r.next_result_time),
                        u(r.phase),
                        u(d.active_entries),
                        u(0u8),
                        b(&d.policy_hash),
                        u(r.pause_seq),
                        u(d.live_pauses),
                        u(0u64),
                    ],
                )?;
                put(
                    s,
                    &keys::decision_policy(&d.id, r.config_version),
                    vec![
                        gref(&d.submit_group),
                        gref(&d.vote_group),
                        Value::Bytes(r.metadata_cid.clone()),
                        config_value(&d.config),
                        u(h),
                    ],
                )?;
                Self::legacy(s, LEGACY_DECISION, &r.legacy_id, &d.id)?;
                self.number(s, 1, &d.id)
            }
            Unit::Pause(i) => {
                let p = &f.pauses[i];
                let d = plan.decisions[plan.pause_decision[i]].id;
                put(
                    s,
                    &keys::pause(&d, p.pause_id),
                    vec![u(p.start), u(p.end), u(p.reason), u(p.version), u(p.status)],
                )?;
                match plan.pause_at[i] {
                    Some(at) => put(s, &keys::pause_at(&d, at), vec![u(p.pause_id), u(p.start), u(p.end)]),
                    None => Ok(()),
                }
            }
            Unit::Entry(i) => {
                let r = &f.entries[i];
                let e = &plan.entries[i];
                put(
                    s,
                    &keys::entry(&e.id),
                    vec![
                        b(&e.decision),
                        b(&e.author),
                        u(1u32),
                        u(LEGACY),
                        b(&r.manifest_hash),
                        Value::Bytes(r.content_cid.clone()),
                        u(r.status),
                        int(e.total),
                        int(e.integral),
                        u(e.t_last),
                        u(r.last_increase_ms),
                        u(0u64),
                        u(0u32),
                        u(0u32),
                        u(e.history_next),
                        u(e.list_index.unwrap_or(0)),
                        u(r.created_ms),
                        u(r.result_time),
                        u(r.rank),
                    ],
                )?;
                Self::legacy(s, LEGACY_ENTRY, &r.legacy_id, &e.id)?;
                self.number(s, 2, &e.id)?;
                match e.list_index {
                    Some(at) => put(s, &keys::decision_entry_at(&e.decision, at), vec![b(&e.id)]),
                    None => Ok(()),
                }
            }
            Unit::History(i) => {
                let (ei, j) = plan.history[i];
                let row = &f.entries[ei].history[j as usize];
                let e = &plan.entries[ei];
                put(
                    s,
                    &keys::entry_history(&e.id, j),
                    vec![u(row.t), int(row.total_after), int(e.integrals[j as usize])],
                )
            }
            Unit::Author(i) => {
                let (d, p, n) = plan.authors[i];
                put(s, &keys::author_entries(&d, &p), vec![u(n)])
            }
            Unit::Vote(i) => {
                let v = &f.votes[i];
                let (at, pair) = plan.vote_at[i];
                let bu = &plan.budgets[pair];
                let e = legacy_object_id(&v.entry, OBJ_ENTRY);
                put(s, &keys::vote(&bu.voter, &bu.decision, &e), vec![int(v.value), u(h), u(at)])?;
                put(s, &keys::vote_at(&bu.voter, &bu.decision, at), vec![b(&e)])
            }
            Unit::Budget(j) => {
                let bu = &plan.budgets[j];
                let at = u32::try_from(j).map_err(|_| ExecError::Invariant("a VoterAt place past 2^32"))?;
                put(
                    s,
                    &keys::voter_budget(&bu.voter, &bu.decision),
                    vec![u(bu.spent), u(bu.count), u(h), u(at), u(bu.peak)],
                )?;
                put(s, &keys::voter_at(at), vec![b(&bu.voter), b(&bu.decision)])
            }
            Unit::Result(i) => {
                let r = &f.results[i];
                let d = plan.decisions[plan.result_decision[i]].id;
                let winners = r
                    .winners
                    .iter()
                    .map(|w| {
                        let e = legacy_object_id(&w.entry, OBJ_ENTRY);
                        Value::Struct(vec![b(&e), u(w.rank), int(w.score), u(0u64), u(0u64), u(0u32)])
                    })
                    .collect();
                put(
                    s,
                    &keys::result(&d, r.d),
                    vec![
                        u(r.occurrence),
                        u(r.status),
                        u(r.pause_id),
                        Value::List(winners),
                        b(&ZERO32),
                        u(h),
                        u(STAGE_FINAL),
                        u(0u32),
                        u(LEGACY),
                    ],
                )
            }
            Unit::Poll(i) => {
                let r = &f.polls[i];
                let (q, wave) = plan.polls[i];
                put(
                    s,
                    &keys::poll(&q),
                    vec![
                        b(&wave),
                        b(&r.options_hash),
                        u(r.option_count),
                        u(r.max_choices),
                        u(r.close_time),
                        u(0u32),
                        b(&ZERO32),
                        u(r.min_tdh),
                        Value::Bool(r.only_posters),
                        u(POLL_CLOSED),
                        u(r.ballots),
                        Value::List(r.tallies.iter().map(|t| u(*t)).collect()),
                        u(LEGACY),
                    ],
                )?;
                Self::legacy(s, LEGACY_POLL, &r.legacy_id, &q)?;
                let outcome = poll_outcome(&q, &r.options_hash, r.ballots, &r.tallies);
                put(
                    s,
                    &keys::result(&q, r.close_time),
                    vec![
                        u(0u32),
                        u(DECIDED),
                        u(0u32),
                        Value::List(vec![]),
                        b(&outcome),
                        u(h),
                        u(STAGE_FINAL),
                        u(0u32),
                        u(LEGACY),
                    ],
                )
            }
            Unit::DecisionsEnd => {
                // VoteScan: the pairs' count, no scan under way, and the day
                // in force as its last finished day, so the first vote scan
                // starts on the next TDH day.
                let day = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
                let voters = u32::try_from(plan.budgets.len()).map_err(|_| ExecError::Invariant("voters past 2^32"))?;
                put(s, &keys::vote_scan(), vec![u(voters), u(0u32), u(0u8), u(0u32), u(day)])
            }
            Unit::Rating(i) => {
                let r = &f.wave_rep[i];
                let (category, place) = plan.ratings[i];
                let (rater, w) = (principal(&r.rater), legacy_object_id(&r.wave, OBJ_WAVE));
                let m = MATTER_WAVE_REP;
                let rk = keys::rating(&rater, m, TARGET_WAVE, &w, &category);
                typed::put(s, &rk, &Rating { value: r.value, updated_height: h, via_grant: ZERO32, index: place })?;
                put(s, &keys::rating_by_target(TARGET_WAVE, &w, m, &category, &rater), vec![])?;
                let at = RatingAt { target_kind: TARGET_WAVE, target: w, category };
                typed::put(s, &keys::rating_at(&rater, m, place), &at)
            }
            Unit::Rater(j) => {
                let r = &plan.raters[j];
                let index = u32::try_from(j).map_err(|_| ExecError::Invariant("a rater place past 2^32"))?;
                let rb = RaterBudget { spent: r.spent, count: r.count, rater_index: index };
                typed::put(s, &keys::rater_budget(&r.rater, MATTER_WAVE_REP), &rb)?;
                typed::put(s, &keys::rater_at(MATTER_WAVE_REP, index), &RaterAt { rater: r.rater })
            }
            Unit::Total(i) => {
                let t = &plan.totals[i];
                let rec = RatingTotal { sum: t.sum, raters: t.count };
                typed::put(s, &keys::rating_total(TARGET_WAVE, &t.wave, MATTER_WAVE_REP, &t.category), &rec)
            }
            Unit::End => match plan.raters.len() {
                0 => Ok(()),
                n => {
                    let n = u32::try_from(n).map_err(|_| ExecError::Invariant("raters past 2^32"))?;
                    put(s, &keys::rater_count(MATTER_WAVE_REP), vec![u(n)])
                }
            },
        }
    }
}

/// The waves import's cursor, `None` when it never started.
pub fn cursor<V: StateView + ?Sized>(view: &V) -> Result<Option<crate::typed::IdentityImport>, ExecError> {
    super::cursor_at(view, &keys::waves_import())
}

/// Whether the waves import has completed: WavesImport exists and `next`
/// is `count`. The gate reads it.
pub fn completed<V: StateView + ?Sized>(view: &V) -> Result<bool, ExecError> {
    Ok(cursor(view)?.is_some_and(|c| c.completed()))
}

/// Whether the waves import is under way: the rating scan starts no scan
/// meanwhile (1.15).
pub fn running<V: StateView + ?Sized>(view: &V) -> Result<bool, ExecError> {
    Ok(cursor(view)?.is_some_and(|c| !c.completed()))
}

/// A summary of what the import writes over a state that starts empty but
/// for `meta_day`: each family's records, and the root of a tree holding
/// them alone, for the switch-on check (the `waves-import-records` tool).
/// The plan runs in one block at `height` with no record bound, so heights
/// in the records are `height`; a node's records carry its own blocks'.
pub fn records_alone(plan: &WavesPlan, height: u64, meta_day: u32) -> Result<chain_state::State, ExecError> {
    let mut s = chain_state::State::new();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: meta_day })?;
    let mut w = plan.writer(&s, height)?;
    for i in 0..Plan::count(plan) {
        let unit = plan.unit(i).ok_or(ExecError::Invariant("a unit past the plan"))?;
        w.write_unit(&mut s, unit)?;
    }
    w.finish_block(&mut s)?;
    records::remove(&mut s, &keys::meta())?;
    Ok(s)
}

#[cfg(test)]
mod tests;
