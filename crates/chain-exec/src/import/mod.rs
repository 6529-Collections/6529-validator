//! Imports: data a release carries, copied onto the chain once when the
//! entry that sets its file's hash activates (P61 1.14's identity import,
//! and the kinds that follow it, such as row 7's waves and decisions). One
//! runner for every kind:
//!
//! - **A kind** ([`Kind`]) names its file (beside the genesis files), the
//!   rule key that holds the file's keccak256 (a rule key, so the release
//!   entry sets it and no list entry can), its cursor record, and how a
//!   node builds its plan from the file at the start check. [`kinds`] lists
//!   them, ascending by number; the identities are kind 1
//!   ([`identities::Identities`]), rule version 7's waves and decisions
//!   kind 2 ([`waves::Waves`]), whose file names its people through the
//!   identities file, so its plan reads kind 1's ([`Kind::plan_with`]).
//! - **A plan** ([`Plan`]) is the file as a list of units, each written whole
//!   in one block, with each unit's record count. Its block writer
//!   ([`Units`]) reads what the kind reads once a block, writes units, and
//!   writes the once-a-block records after the block's last unit.
//! - **The start check** ([`verify_files`]): for each kind whose hash a
//!   schedule entry sets non-zero, the release must hold its file with that
//!   keccak256, and the file must pass the kind's rules under the rule set of
//!   that entry, else 0x2C27 GENESIS_FILES with the kind's fields: 4 (no
//!   such file) or 5 (a broken one) for the identities, 6 or 7 for the
//!   waves. The plans ([`Imports`]) ride on the start check's token,
//!   `VerifiedGenesis::imports`, so no import meets a missing file.
//! - **Activation** ([`activate_at`]): in slot processing, at the first slot
//!   whose entry has a non-zero hash of a kind other than the entry's before
//!   it, the kind's cursor = (hash, count, 0, the entry's
//!   `activationTimeMs`, 0). Nothing else.
//! - **Each block** ([`step`]): system work's last step. Kinds go in
//!   number order: the first kind whose import is under way at the block's
//!   start runs, and a later kind waits until every earlier one has
//!   completed. The first unit always runs; after it a unit runs while the
//!   budget left holds `IMPORT_UNIT_RU` and the block's import records (its
//!   units', the kind's once-a-block ones and the cursor) stay within
//!   `importRecordsPerBlock`, one bound for every kind, so 3.2's commit rule
//!   has one part for imports. The block that reaches `count` sets
//!   `doneHeight`. The cursor stays: "completed" is `next == count`.
//!
//! Writes are blind: a kind's gate keeps every key its units write absent
//! until its import has completed. A node that restarts mid-import builds
//! its plans again from the files and goes on from the cursors.
//!
//! Kind 3, rule version 13's handle corrections ([`handle_fix::HandleFixes`],
//! P61 "Handle corrections: rule version 13"), differs
//! where that section says: its units read the keys they write and skip
//! through two gates, each at its own price ([`Plan::unit_ru`]) and at the
//! block's time ([`Plan::block_at`]); a later entry may start another run of
//! another file, so its files are named by their hashes
//! ([`Kind::per_hash_files`]) and the start check needs them by the node's
//! starting state and slot ([`check_started_at`]); and it waits on the waves
//! import only when one exists ([`Kind::holds_later_when_absent`]).

use std::sync::Arc;

use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{B32, ZERO32};
use chain_tx::rules::Rules;
use chain_tx::schedule::Schedule;

use crate::error::ExecError;
use crate::typed::{IdentityImport, Record};

pub mod handle_fix;
pub mod identities;
#[cfg(test)]
mod tests;
pub mod waves;

pub use identities::{
    completed, cursor, file_hash_at, gate, gate_when, gated, principal_id, running, scheduled_hash, verify_bytes,
    verify_file, ImportPlan, RaterUnit, TotalUnit, Unit, DELEGATION_REVOKE, DELEGATION_SET, IMPORT_FILE_HASH,
    MAX_UNIT_RECORDS, VIA_IMPORTED,
};

/// `importRecordsPerBlock` (0x061D, uint32): the most records the imports
/// write in a block, every kind's together.
pub const IMPORT_RECORDS_PER_BLOCK: u16 = chain_tx::params::IMPORT_RECORDS_PER_BLOCK;
/// Each unit's price from the system budget (5.4's `IMPORT_UNIT_RU`): rule
/// version 6's (`chain_tx::work::V6_IMPORT_UNIT`), the one rule version
/// with the import (the reference's `identity_import.IMPORT_UNIT_RU`).
pub const IMPORT_UNIT_RU: u64 = chain_tx::work::V6_IMPORT_UNIT;
/// The identity import's records written once a block: its three and the
/// cursor (P61 1.14's "four written once").
pub const BLOCK_RECORDS: u64 = identities::ONCE_RECORDS + 1;

/// One kind of import.
pub trait Kind: Sync {
    /// Its number: 1 the identities; the next kinds 2, 3, ...
    fn id(&self) -> u8;
    /// For logs and messages.
    fn name(&self) -> &'static str;
    /// Its file's name beside the genesis files, in a release's genesis
    /// slot and in a devnet's folder.
    fn file_name(&self) -> &'static str;
    /// The bytes32 rule key holding the file's keccak256.
    fn hash_key(&self) -> u16;
    /// That key's name, as a release's schedule.json writes it.
    fn hash_key_name(&self) -> &'static str;
    /// 0x2C27 GENESIS_FILES' fields for its file: no file with the
    /// schedule's hash, and a file that breaks its rules. The identities'
    /// are 4 and 5.
    fn refusal_fields(&self) -> (u32, u32);
    /// The most bytes its file may hold, checked before the file is read
    /// or hashed: a longer one breaks the kind's rule 1 (its second field)
    /// whatever its hash. `None`, the default, for no such rule.
    fn max_file_bytes(&self) -> Option<u64> {
        None
    }
    /// The state key of its cursor, a record whose value fields are
    /// IdentityImport's: (fileHash, count, next, startMs, doneHeight).
    fn cursor_key(&self) -> Vec<u8>;
    /// Its cursor, `None` when its import never started: the record at
    /// `cursor_key`.
    fn cursor(&self, view: &dyn StateView) -> Result<Option<IdentityImport>, ExecError> {
        cursor_at(view, &self.cursor_key())
    }
    /// Writes its cursor at `cursor_key`.
    fn put_cursor(&self, s: &mut dyn StateWrite, c: &IdentityImport) -> Result<(), ExecError> {
        Ok(records::write(s, &self.cursor_key(), c.to_fields())?)
    }
    /// Its plan from the file's bytes, already held to `file_hash`, under
    /// `rules`, the rule set of the entry that sets the hash; a file that
    /// breaks the kind's rules is `FileRefused::Broken`.
    fn plan(&self, file_hash: B32, bytes: &[u8], rules: &Rules) -> Result<Arc<dyn Plan>, FileRefused>;
    /// `plan`, with the plans the start check built for the kinds before
    /// it and the ones it found no file for (`earlier`): a kind whose file
    /// names another kind's records checks it against that file. The start
    /// check calls this one.
    fn plan_with(
        &self,
        file_hash: B32,
        bytes: &[u8],
        rules: &Rules,
        earlier: &Imports,
    ) -> Result<Arc<dyn Plan>, FileRefused> {
        let _ = earlier;
        self.plan(file_hash, bytes, rules)
    }

    /// The file against the entry that sets its hash, activating at
    /// `activation_ms` (the identities' 4.7 rule 7: day C after day
    /// tdhDay); a refusal is the kind's second field. None by default.
    fn check_activation(&self, _plan: &dyn Plan, _activation_ms: u64) -> Result<(), FileRefused> {
        Ok(())
    }
    /// `check_activation` with the genesis time T0 too, entry 0's
    /// activationTimeMs, for a kind whose rule bounds a time by it (the
    /// waves file's rule 11). The start check calls this one; by default it
    /// is `check_activation`.
    fn check_activation_at(&self, plan: &dyn Plan, activation_ms: u64, genesis_ms: u64) -> Result<(), FileRefused> {
        let _ = genesis_ms;
        self.check_activation(plan, activation_ms)
    }
    /// Whether its files are named by their hash, one a run, and a later
    /// entry may start a run of another file (kind 3): the start check
    /// reads each file an entry starts under its own name
    /// (`file_name_of`) and needs one only by the node's starting state
    /// (`check_started_at`). False, the default, for a kind of one file
    /// under `file_name`.
    fn per_hash_files(&self) -> bool {
        false
    }
    /// The name a release carries the file of `hash` under: `file_name`
    /// by default; a kind with `per_hash_files` names it by the hash.
    fn file_name_of(&self, hash: &B32) -> String {
        let _ = hash;
        self.file_name().to_string()
    }
    /// Whether a later kind waits while this kind has no cursor: true, the
    /// default, the fail-safe of an entry that carries no file. The waves
    /// import's is false: kind 3 waits on it only where it exists (P61
    /// "Handle corrections: rule version 13").
    fn holds_later_when_absent(&self) -> bool {
        true
    }
}

/// The import kinds, ascending by number. A rule version that adds a kind
/// adds it here, with its rule key registered from that row only.
pub fn kinds() -> &'static [&'static dyn Kind] {
    &[&identities::Identities, &waves::Waves, &handle_fix::HandleFixes]
}

/// A kind by number.
pub fn kind(id: u8) -> Option<&'static dyn Kind> {
    kinds().iter().copied().find(|k| k.id() == id)
}

/// A kind's plan, built at the start check from its file.
pub trait Plan: Send + Sync + core::fmt::Debug {
    fn kind(&self) -> u8;
    /// The file's keccak256.
    fn file_hash(&self) -> B32;
    /// Its units.
    fn count(&self) -> u64;
    /// The records unit `u` writes, the once-a-block ones apart.
    fn unit_records(&self, u: u64) -> u64;
    /// The records it writes once in each block that runs its units, the
    /// cursor apart.
    fn once_records(&self) -> u64;
    /// A block's writer, at `height`, `start_ms` the import's start: it
    /// reads what the kind reads once a block.
    fn block<'a>(&'a self, s: &dyn StateWrite, start_ms: u64, height: u64) -> Result<Box<dyn Units + 'a>, ExecError>;
    /// For a kind's own accessors (`Imports::identities`).
    fn as_any(&self) -> &dyn std::any::Any;
    /// Each unit's price from the system budget: `IMPORT_UNIT_RU` by
    /// default; kind 3's adds its two reads (P61 "Handle corrections: rule
    /// version 13").
    fn unit_ru(&self) -> u64 {
        IMPORT_UNIT_RU
    }
    /// `block` with the block's time, `None` where the caller holds none:
    /// the runner calls this one. A kind whose units read the block's time
    /// (kind 3's gate 2) refuses `None`.
    fn block_at<'a>(
        &'a self,
        s: &dyn StateWrite,
        start_ms: u64,
        height: u64,
        time_ms: Option<u64>,
    ) -> Result<Box<dyn Units + 'a>, ExecError> {
        let _ = time_ms;
        self.block(s, start_ms, height)
    }
}

/// A block's writer of one kind's units.
pub trait Units {
    /// Unit `u`'s writes, blind.
    fn write(&mut self, s: &mut dyn StateWrite, u: u64) -> Result<(), ExecError>;
    /// `write`, and why the unit skipped, when it did: a kind whose units
    /// read and skip (kind 3) says so here; the runner calls this one.
    fn write_unit(&mut self, s: &mut dyn StateWrite, u: u64) -> Result<Option<&'static str>, ExecError> {
        self.write(s, u).map(|()| None)
    }
    /// The once-a-block records, after the block's last unit.
    fn finish(self: Box<Self>, s: &mut dyn StateWrite) -> Result<(), ExecError>;
}

/// A kind whose scheduled hash the release holds no file for (or holds
/// another file, `got`, or one over the kind's cap, `too_long`): the start
/// check leaves it to the node's starting state (`check_started`), since a
/// release need not carry the file of an import that state shows completed
/// (P61 1.14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unfiled {
    pub kind: u8,
    pub want: B32,
    pub got: Option<B32>,
    /// The file is longer than [`Kind::max_file_bytes`], so it was never
    /// hashed (`got` is `None`): broken by the kind's rule 1, its second
    /// field, whatever its hash, if the starting state needs it.
    pub too_long: bool,
}

/// The plans a node's start check built, at most one per kind, ascending by
/// kind, and the kinds it found no file for. Two equal when they hold the
/// same kinds' files and leave the same ones.
#[derive(Clone, Default)]
pub struct Imports {
    plans: Vec<Arc<dyn Plan>>,
    unfiled: Vec<Unfiled>,
    /// A per-hash kind's runs, each an entry that starts one, in entry
    /// order (`Kind::per_hash_files`).
    starts: Vec<Start>,
    /// A per-hash kind's files the start check found missing, of another
    /// hash or broken, each with its refusal: refused only if the node's
    /// starting state needs it (`check_started_at`).
    held_back: Vec<HeldBack>,
}

/// A per-hash kind's file the start check held back: its kind, its hash and
/// its refusal.
type HeldBack = (u8, B32, FileRefused);

/// A per-hash kind's part of the start check's file part: its plans, the
/// runs the schedule starts and the files held back.
type PerHashFiles = (Vec<Arc<dyn Plan>>, Vec<Start>, Vec<HeldBack>);

/// An entry that starts a run of a per-hash kind (kind 3): its non-zero
/// hash differs from the entry's before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub kind: u8,
    /// The entry's index and activation slot.
    pub entry: usize,
    pub slot: u64,
    pub file_hash: B32,
}

impl Imports {
    /// The plans given, one per kind and file.
    pub fn new(mut plans: Vec<Arc<dyn Plan>>) -> Imports {
        plans.sort_by_key(|p| (p.kind(), p.file_hash()));
        plans.dedup_by_key(|p| (p.kind(), p.file_hash()));
        Imports { plans, ..Imports::default() }
    }

    /// One plan.
    pub fn of(plan: Arc<dyn Plan>) -> Imports {
        Imports { plans: vec![plan], ..Imports::default() }
    }

    /// Kind `kind`'s plan; for a per-hash kind, its first by hash
    /// (`get_file` names one).
    pub fn get(&self, kind: u8) -> Option<&dyn Plan> {
        self.plans.iter().find(|p| p.kind() == kind).map(|p| &**p)
    }

    /// Kind `kind`'s plan of the file `hash`.
    pub fn get_file(&self, kind: u8, hash: &B32) -> Option<&dyn Plan> {
        self.plans.iter().find(|p| p.kind() == kind && p.file_hash() == *hash).map(|p| &**p)
    }

    /// No plan, and no kind left to the starting state.
    pub fn is_empty(&self) -> bool {
        self.plans.is_empty() && self.unfiled.is_empty() && self.starts.is_empty() && self.held_back.is_empty()
    }

    /// The runs of per-hash kinds the schedule starts, in entry order.
    pub fn starts(&self) -> &[Start] {
        &self.starts
    }

    /// Each plan, ascending by kind.
    pub fn plans(&self) -> impl Iterator<Item = &dyn Plan> {
        self.plans.iter().map(|p| &**p)
    }

    /// The kinds the start check found no file for.
    pub fn unfiled(&self) -> &[Unfiled] {
        &self.unfiled
    }
}

impl core::fmt::Debug for Imports {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Imports")
            .field(
                "plans",
                &self
                    .plans
                    .iter()
                    .map(|p| (p.kind(), chain_tx::hash::hex(&p.file_hash()), p.count()))
                    .collect::<Vec<_>>(),
            )
            .field("unfiled", &self.unfiled)
            .field("starts", &self.starts)
            .field("held_back", &self.held_back)
            .finish()
    }
}

impl PartialEq for Imports {
    fn eq(&self, other: &Imports) -> bool {
        let id = |i: &Imports| i.plans.iter().map(|p| (p.kind(), p.file_hash(), p.count())).collect::<Vec<_>>();
        id(self) == id(other)
            && self.unfiled == other.unfiled
            && self.starts == other.starts
            && self.held_back == other.held_back
    }
}

impl Eq for Imports {}

/// Why a node's start check refuses an import's file: 0x2C27
/// GENESIS_FILES, field 4 for no file with the schedule's hash, field 5 for
/// a file that breaks its kind's rules (P61 1.14, 4.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileRefused {
    /// The schedule names `want` for `file`, and the release holds none, or
    /// one whose keccak256 is `got`: 0x2C27 field `field`, the kind's first
    /// (`Kind::refusal_fields`).
    Missing { file: &'static str, field: u32, want: B32, got: Option<B32> },
    /// `file` breaks its kind's rule `rule`: 0x2C27 field `field`, the
    /// kind's second.
    Broken { file: &'static str, field: u32, rule: u8, why: String },
}

impl FileRefused {
    /// 0x2C27's field: 4 and 5 for the identities file, the waves kind's
    /// own (6 and 7) for its.
    pub fn field(&self) -> u32 {
        match self {
            FileRefused::Missing { field, .. } | FileRefused::Broken { field, .. } => *field,
        }
    }

    pub fn reject(&self) -> Reject {
        Reject::field(codes::GENESIS_FILES, self.field(), 0)
    }
}

impl core::fmt::Display for FileRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let hex = chain_tx::hash::hex;
        match self {
            FileRefused::Missing { file, want, got: None, .. } => {
                write!(f, "the schedule names {file} file {} and this release carries none", hex(want))
            }
            FileRefused::Missing { file, want, got: Some(got), .. } => {
                write!(f, "the schedule names {file} file {} and this release carries {}", hex(want), hex(got))
            }
            FileRefused::Broken { file, why, .. } => write!(f, "the {file} file breaks its {why}"),
        }
    }
}

impl std::error::Error for FileRefused {}

/// The value of rule key `key` in force from entry `i`: the last entry at
/// or before it that sets it, an entry setting only the keys it changes.
/// `None` when none sets it.
pub fn param_in_force(sched: &Schedule, i: usize, key: u16) -> Option<&[u8]> {
    sched.entries().get(..=i)?.iter().rev().find_map(|e| e.params.iter().find(|(k, _)| *k == key)).map(|(_, v)| &v[..])
}

/// The bytes32 rule key `key` in force from entry `i`; zero when no entry
/// sets it.
pub fn hash_at(sched: &Schedule, i: usize, key: u16) -> B32 {
    param_in_force(sched, i, key).and_then(|v| v.try_into().ok()).unwrap_or(ZERO32)
}

/// The latest non-zero `key` of `sched`, the value in force at its last
/// entry, and the entry that set it: the hash a release's file must have.
/// Under rule version 6, 3.2 keeps it fixed once set; a later kind or a
/// correction import checks its own latest hash (1.14). `None` when the
/// last entry has it zero.
pub fn scheduled(sched: &Schedule, key: u16) -> Option<(usize, B32)> {
    let last = sched.entries().len().checked_sub(1)?;
    let h = hash_at(sched, last, key);
    if h == ZERO32 {
        return None;
    }
    let mut i = last;
    while i > 0 && hash_at(sched, i - 1, key) == h {
        i -= 1;
    }
    Some((i, h))
}

/// `importRecordsPerBlock` in force at slot `x`; `None` when no entry at or
/// before it sets it.
pub fn records_per_block_at(sched: &Schedule, x: u64) -> Option<u32> {
    let i = sched.index_at(x)?;
    param_in_force(sched, i, IMPORT_RECORDS_PER_BLOCK).and_then(|v| <[u8; 4]>::try_from(v).ok()).map(u32::from_be_bytes)
}

/// The start check's part for the imports (P61 1.14): for each kind whose
/// latest scheduled hash is non-zero, a file of `files` (each `(name,
/// bytes)`) with that keccak256 must pass the kind's rules under the rule
/// set of the entry that set it (else 0x2C27, the kind's second field), and
/// gives the kind's plan. A kind whose file isn't there, is another, or is
/// over the kind's cap (never hashed) is left to the node's starting state
/// (`Imports::unfiled`, `check_started`): its file is needed only while its
/// import is not completed there (1.14). A kind no entry names has its file
/// left unread.
pub fn verify_files(sched: &Schedule, files: &[(&str, &[u8])]) -> Result<Imports, FileRefused> {
    verify_files_in(kinds(), sched, files)
}

/// `verify_files` over the kinds `kinds`.
pub fn verify_files_in(kinds: &[&dyn Kind], sched: &Schedule, files: &[(&str, &[u8])]) -> Result<Imports, FileRefused> {
    let (mut plans, mut unfiled) = (Vec::new(), Vec::new());
    let (mut starts, mut held_back) = (Vec::new(), Vec::new());
    for k in kinds {
        if k.per_hash_files() {
            let mut earlier = Imports::new(plans.clone());
            earlier.unfiled = unfiled.clone();
            let (p, s, h) = verify_per_hash(*k, sched, files, &earlier);
            plans.extend(p);
            starts.extend(s);
            held_back.extend(h);
            continue;
        }
        let Some((i, want)) = scheduled(sched, k.hash_key()) else { continue };
        let (file, field) = (k.file_name(), k.refusal_fields().0);
        let held = files.iter().find(|(n, _)| *n == file).map(|(_, b)| *b);
        // The length first: a file over the cap is never hashed, and is
        // broken whatever its hash (the identities' 4.7 rule 1). Like a
        // missing file it is left to the starting state, which needs it
        // only while the import has not completed.
        if held.is_some_and(|b| too_long(*k, b).is_some()) {
            unfiled.push(Unfiled { kind: k.id(), want, got: None, too_long: true });
            continue;
        }
        let got = held.map(|b| (chain_tx::hash::keccak256(b), b));
        match got {
            Some((h, bytes)) if h == want => {
                let rules = sched.rules(i).ok_or(FileRefused::Missing { file, field, want, got: None })?;
                let mut earlier = Imports::new(plans.clone());
                earlier.unfiled = unfiled.clone();
                let plan = k.plan_with(want, bytes, rules, &earlier)?;
                let at = sched.entries().get(i).map_or(0, |e| e.activation_time_ms);
                let t0 = sched.entries().first().map_or(0, |e| e.activation_time_ms);
                k.check_activation_at(&*plan, at, t0)?;
                plans.push(plan);
            }
            other => unfiled.push(Unfiled { kind: k.id(), want, got: other.map(|(h, _)| h), too_long: false }),
        }
    }
    let mut imports = Imports::new(plans);
    imports.unfiled = unfiled;
    imports.starts = starts;
    imports.held_back = held_back;
    Ok(imports)
}

/// A per-hash kind's part of the start check's file part (P61 "Handle
/// corrections: rule version 13"): each entry `i >=
/// 1` whose non-zero hash differs from entry `i - 1`'s starts a run
/// (`Start`), a hash named again after another or after 0 included. The
/// file of each hash those entries name, read under its own name
/// (`Kind::file_name_of`), gives its plan when it has that keccak256 and
/// passes the kind's rules; otherwise its refusal is held back, the kind's
/// first field for no file or another hash and its second for a broken
/// one, since the node needs a file only by its starting state
/// (`check_started_at`). Entry 0 starts none: it is the anchor's, and slot
/// processing activates no entry 0 (`activate_in`).
fn verify_per_hash(k: &dyn Kind, sched: &Schedule, files: &[(&str, &[u8])], earlier: &Imports) -> PerHashFiles {
    let key = k.hash_key();
    let (file, field) = (k.file_name(), k.refusal_fields().0);
    let mut starts = Vec::new();
    for (i, e) in sched.entries().iter().enumerate().skip(1) {
        let (before, now) = (hash_at(sched, i - 1, key), hash_at(sched, i, key));
        if now != ZERO32 && now != before {
            starts.push(Start { kind: k.id(), entry: i, slot: e.activation_slot, file_hash: now });
        }
    }
    let mut plans: Vec<Arc<dyn Plan>> = Vec::new();
    let mut held_back: Vec<HeldBack> = Vec::new();
    for st in &starts {
        let want = st.file_hash;
        if plans.iter().any(|p| p.file_hash() == want) || held_back.iter().any(|(_, h, _)| *h == want) {
            continue;
        }
        let name = k.file_name_of(&want);
        let held = files.iter().find(|(n, _)| *n == name).map(|(_, b)| *b);
        let outcome = match held {
            None => Err(FileRefused::Missing { file, field, want, got: None }),
            // The hash first, as 4.7 orders the refusals: a file of another
            // hash is field 8 whatever its length, and one of the needed
            // hash that does not decode is field 9 (`Kind::plan`).
            Some(bytes) => {
                let got = chain_tx::hash::keccak256(bytes);
                match (got == want, sched.rules(st.entry)) {
                    (false, _) => Err(FileRefused::Missing { file, field, want, got: Some(got) }),
                    (true, None) => Err(FileRefused::Missing { file, field, want, got: None }),
                    (true, Some(rules)) => k.plan_with(want, bytes, rules, earlier),
                }
            }
        };
        match outcome {
            Ok(plan) => plans.push(plan),
            Err(r) => held_back.push((k.id(), want, r)),
        }
    }
    (plans, starts, held_back)
}

/// `kind`'s rule 1 refusal, its second field, when `bytes` is longer than
/// [`Kind::max_file_bytes`]; `None` otherwise. A node checks it before it
/// hashes or decodes the file.
pub fn too_long(kind: &dyn Kind, bytes: &[u8]) -> Option<FileRefused> {
    let most = kind.max_file_bytes()?;
    (bytes.len() as u64 > most).then(|| over_cap(kind, most))
}

/// `kind`'s rule 1 refusal for a file over `most` bytes, its cap.
fn over_cap(kind: &dyn Kind, most: u64) -> FileRefused {
    FileRefused::Broken {
        file: kind.file_name(),
        field: kind.refusal_fields().1,
        rule: 1,
        why: format!("rule 1: more than {most} bytes"),
    }
}

/// The start check's second part, on the node's starting state `view`
/// (the anchor's, or the finalized state a restart opens): each kind the
/// release holds no file for must have completed its import there, its
/// cursor naming the scheduled hash with `next == count`; else 0x2C27, the
/// kind's first field (`Ok(Some)`), or its second for a file over its cap.
/// A node whose state has not reached the import, or is still in it, needs
/// the file.
pub fn check_started(view: &dyn StateView, imports: &Imports) -> Result<Option<FileRefused>, ExecError> {
    check_started_in(kinds(), view, imports)
}

/// `check_started` over the kinds `kinds`.
pub fn check_started_in(
    kinds: &[&dyn Kind],
    view: &dyn StateView,
    imports: &Imports,
) -> Result<Option<FileRefused>, ExecError> {
    for u in &imports.unfiled {
        let k = kinds.iter().find(|k| k.id() == u.kind).ok_or(ExecError::Invariant("an unfiled import of no kind"))?;
        let done = k.cursor(view)?.is_some_and(|c| c.file_hash == u.want && c.completed());
        if !done {
            if u.too_long {
                let most = k.max_file_bytes().ok_or(ExecError::Invariant("a file over the cap of a kind with none"))?;
                return Ok(Some(over_cap(*k, most)));
            }
            let (file, field) = (k.file_name(), k.refusal_fields().0);
            return Ok(Some(FileRefused::Missing { file, field, want: u.want, got: u.got }));
        }
    }
    Ok(None)
}

/// The start check's state part for every kind, on the node's starting
/// state `view` at slot `start_slot` (the anchor's, or the finalized block's
/// on a restart): `check_started`, then for each per-hash kind (P61 "Handle
/// corrections: rule version 13") the files that
/// state needs (`files_needed`), in order. A needed file the start check
/// held back is refused with its own field (0x2C27: 8 for no file or
/// another hash, 9 for a broken one), and the first refusal stops the
/// node. A node that needs none reads none.
pub fn check_started_at(
    view: &dyn StateView,
    imports: &Imports,
    start_slot: u64,
) -> Result<Option<FileRefused>, ExecError> {
    check_started_at_in(kinds(), view, imports, start_slot)
}

/// `check_started_at` over the kinds `kinds`.
pub fn check_started_at_in(
    kinds: &[&dyn Kind],
    view: &dyn StateView,
    imports: &Imports,
    start_slot: u64,
) -> Result<Option<FileRefused>, ExecError> {
    if let Some(r) = check_started_in(kinds, view, imports)? {
        return Ok(Some(r));
    }
    for k in kinds.iter().filter(|k| k.per_hash_files()) {
        for want in files_needed(*k, view, imports, start_slot)? {
            if imports.get_file(k.id(), &want).is_some() {
                continue;
            }
            let held = imports.held_back.iter().find(|(kind, h, _)| *kind == k.id() && *h == want);
            let (file, field) = (k.file_name(), k.refusal_fields().0);
            return Ok(Some(held.map_or(FileRefused::Missing { file, field, want, got: None }, |(_, _, r)| r.clone())));
        }
    }
    Ok(None)
}

/// The hashes whose files a node starting from `view` at slot `start_slot`
/// needs for per-hash kind `k`, in order, each once: the file of the run
/// its cursor names while that run is open (`next` below `count`), then
/// the file of each run an entry activating after `start_slot` starts.
pub fn files_needed(
    k: &dyn Kind,
    view: &dyn StateView,
    imports: &Imports,
    start_slot: u64,
) -> Result<Vec<B32>, ExecError> {
    let mut out = Vec::new();
    if let Some(c) = k.cursor(view)? {
        if !c.completed() {
            out.push(c.file_hash);
        }
    }
    for st in imports.starts.iter().filter(|s| s.kind == k.id() && s.slot > start_slot) {
        if !out.contains(&st.file_hash) {
            out.push(st.file_hash);
        }
    }
    Ok(out)
}

/// A cursor at `key`, `None` when absent. Its family's value fields must be
/// IdentityImport's, which every kind's cursor shares.
pub fn cursor_at<V: StateView + ?Sized>(view: &V, key: &[u8]) -> Result<Option<IdentityImport>, ExecError> {
    if !records::exists(view, key)? {
        return Ok(None);
    }
    let f = records::read(view, key)?;
    IdentityImport::from_fields(&f).map(Some).ok_or(ExecError::Invariant("an import cursor of another layout"))
}

/// Whether kind `kind`'s import has completed: its cursor exists and `next`
/// is `count`. The kind's gate reads it.
pub fn kind_completed(view: &dyn StateView, kind: &dyn Kind) -> Result<bool, ExecError> {
    Ok(kind.cursor(view)?.is_some_and(|c| c.completed()))
}

/// What an activation wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Activated {
    pub kind: u8,
    pub slot: u64,
    pub file_hash: B32,
    pub count: u64,
    pub start_ms: u64,
}

/// Slot processing's import step at slot `x` (1.14, "What starts it"): for
/// each kind, ascending, when an entry activating at `x` has a non-zero hash
/// of the kind other than the entry's before it, the kind's cursor = (the
/// hash, its plan's `count`, 0, the entry's `activationTimeMs`, 0).
/// Entries activate at an epoch's first slot, which slot processing visits,
/// a gap's too, so a block after a gap runs it at its own slot. A hash the
/// node holds no plan for stops the block: the start check refuses such a
/// release.
pub fn activate_at(
    s: &mut dyn StateWrite,
    sched: &Schedule,
    x: u64,
    imports: &Imports,
) -> Result<Vec<Activated>, ExecError> {
    activate_in(kinds(), s, sched, x, imports)
}

/// `activate_at` over the kinds `kinds`.
pub fn activate_in(
    kinds: &[&dyn Kind],
    s: &mut dyn StateWrite,
    sched: &Schedule,
    x: u64,
    imports: &Imports,
) -> Result<Vec<Activated>, ExecError> {
    let mut out = Vec::new();
    for (i, e) in sched.entries().iter().enumerate().skip(1) {
        if e.activation_slot != x {
            continue;
        }
        for k in kinds {
            let (before, now) = (hash_at(sched, i - 1, k.hash_key()), hash_at(sched, i, k.hash_key()));
            if now == ZERO32 || now == before {
                continue;
            }
            let plan = imports
                .get_file(k.id(), &now)
                .ok_or(ExecError::Invariant("an import whose file the start check did not hold"))?;
            let start_ms = e.activation_time_ms;
            let rec = IdentityImport { file_hash: now, count: plan.count(), next: 0, start_ms, done_height: 0 };
            k.put_cursor(s, &rec)?;
            out.push(Activated { kind: k.id(), slot: x, file_hash: now, count: plan.count(), start_ms });
        }
    }
    Ok(out)
}

/// One kind's part of a block's imports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KindRun {
    pub kind: u8,
    /// The units it ran, `from` to `from + units - 1`.
    pub from: u64,
    pub units: u64,
    /// The records it wrote: its units', its once-a-block ones and its
    /// cursor.
    pub records: u64,
    /// Whether its units reached `count`.
    pub done: bool,
}

/// A unit that wrote nothing (kind 3's skips, P61 "Handle corrections:
/// rule version 13"): the node logs it with its entry and its reason. No
/// state holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub kind: u8,
    /// The unit, the file's entry index for kind 3.
    pub unit: u64,
    pub reason: &'static str,
}

/// What a block's share of the imports did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportRun {
    /// The work from the system budget: each unit's price (`Plan::unit_ru`).
    pub work: u64,
    /// The records written, every kind's together: at most
    /// `importRecordsPerBlock`, but for a block's first unit.
    pub records: u64,
    /// Each kind that ran units, in order.
    pub kinds: Vec<KindRun>,
    /// The units that skipped, in order.
    pub skipped: Vec<Skipped>,
}

impl ImportRun {
    /// The units run, every kind's.
    pub fn units(&self) -> u64 {
        self.kinds.iter().map(|k| k.units).sum()
    }

    /// Kind `kind`'s part, if it ran.
    pub fn of(&self, kind: u8) -> Option<&KindRun> {
        self.kinds.iter().find(|k| k.kind == kind)
    }
}

/// Whether any import is under way.
pub fn any_running(view: &dyn StateView) -> Result<bool, ExecError> {
    for k in kinds() {
        if k.cursor(view)?.is_some_and(|c| !c.completed()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A block's share of the imports, system work's last step (1.14, "Each
/// block's share"), at `height`, with `left` RU of the system budget the
/// steps before it left and `records_per_block`, `importRecordsPerBlock`.
/// Kinds go in number order, and a kind's units run only once every
/// earlier kind's import has completed (its cursor present, `next ==
/// count`): a kind with no cursor holds every later one back, the fail-safe
/// of an entry that carries no file. So a later kind can start in the block
/// that completes the one before it. The block's first unit always runs,
/// whichever kind's; after it a unit runs while `left` holds
/// `IMPORT_UNIT_RU` more and the block's records stay within the bound,
/// counting every kind that ran: its units', its once-a-block records and
/// its cursor, which a kind writes only in a block where it runs a unit. A
/// cursor whose file the node holds no plan for stops the block.
pub fn run_block(
    s: &mut dyn StateWrite,
    imports: &Imports,
    records_per_block: u64,
    left: u64,
    height: u64,
) -> Result<ImportRun, ExecError> {
    run_block_in(kinds(), s, imports, records_per_block, left, height)
}

/// `run_block` with the block's time `time_ms`, which kind 3's units read
/// (P61 "Handle corrections: rule version 13"): system work calls this one.
pub fn run_block_at(
    s: &mut dyn StateWrite,
    imports: &Imports,
    records_per_block: u64,
    left: u64,
    height: u64,
    time_ms: u64,
) -> Result<ImportRun, ExecError> {
    run_block_at_in(kinds(), s, imports, records_per_block, left, height, Some(time_ms))
}

/// `run_block` over the kinds `kinds`, with no block time: a kind whose
/// units read it stops the block. So `run_block`, `run_block_in` and
/// `step_at`, which hold no block time, stop the block once a kind 3 run is
/// open; system work calls `step`, which passes the block's time. Tests and
/// tools of kinds 1 and 2 call them.
pub fn run_block_in(
    kinds: &[&dyn Kind],
    s: &mut dyn StateWrite,
    imports: &Imports,
    records_per_block: u64,
    left: u64,
    height: u64,
) -> Result<ImportRun, ExecError> {
    run_block_at_in(kinds, s, imports, records_per_block, left, height, None)
}

/// `run_block_at` over the kinds `kinds`. A kind with no cursor holds every
/// later kind back unless it says otherwise (`Kind::holds_later_when_absent`,
/// the waves import's: kind 3 waits on it only where it exists). Each unit
/// costs its plan's `unit_ru`, and each unit that skips is reported
/// (`ImportRun::skipped`). Each kind's cursor is looked up every block to
/// see whether its import is under way, as for kinds 1 and 2: that lookup
/// is charged no RU and counted as no record, and a kind that runs no unit
/// writes nothing.
#[allow(clippy::too_many_arguments)]
pub fn run_block_at_in(
    kinds: &[&dyn Kind],
    s: &mut dyn StateWrite,
    imports: &Imports,
    records_per_block: u64,
    left: u64,
    height: u64,
    time_ms: Option<u64>,
) -> Result<ImportRun, ExecError> {
    let mut run = ImportRun::default();
    for k in kinds {
        let Some(mut cur) = k.cursor(&*s)? else {
            match k.holds_later_when_absent() {
                true => break,
                false => continue,
            }
        };
        if cur.completed() {
            continue;
        }
        let plan = imports
            .get_file(k.id(), &cur.file_hash)
            .filter(|p| p.count() == cur.count)
            .ok_or(ExecError::Invariant("an import whose file this node does not hold"))?;
        if cur.next > cur.count {
            return Err(ExecError::Invariant("an import cursor past its count"));
        }
        let once = plan.once_records() + 1;
        let first = run.kinds.iter().all(|k| k.units == 0);
        let mut part = KindRun { kind: k.id(), from: cur.next, ..KindRun::default() };
        let mut units: Option<Box<dyn Units + '_>> = None;
        while cur.next < cur.count {
            // A kind's first unit brings its once-a-block records and cursor.
            let add = plan.unit_records(cur.next) + if part.units == 0 { once } else { 0 };
            let always = first && part.units == 0;
            let price = plan.unit_ru();
            if !always && (run.work.saturating_add(price) > left || run.records.saturating_add(add) > records_per_block)
            {
                break;
            }
            let w = match units.as_mut() {
                Some(w) => w,
                None => units.insert(plan.block_at(&*s, cur.start_ms, height, time_ms)?),
            };
            if let Some(reason) = w.write_unit(s, cur.next)? {
                run.skipped.push(Skipped { kind: k.id(), unit: cur.next, reason });
            }
            part.units += 1;
            part.records = part.records.saturating_add(add);
            run.work = run.work.saturating_add(price);
            run.records = run.records.saturating_add(add);
            cur.next += 1;
        }
        // No unit of this kind fit: it writes nothing, and later kinds wait.
        let Some(units) = units else { break };
        units.finish(s)?;
        part.done = cur.completed();
        if part.done {
            cur.done_height = height;
        }
        k.put_cursor(s, &cur)?;
        run.kinds.push(part);
        if !part.done {
            break;
        }
    }
    Ok(run)
}

/// Whether rule set `rules` holds `key`: it registers it, or it is rule
/// set L's at an unknown rule version (`Rules::keys_in_force`).
fn holds(rules: &Rules, key: u16) -> bool {
    rules.keys_in_force().binary_search(&key).is_ok()
}

/// System work's import step under `rules`, the rule set in force: nothing
/// under a rule set that doesn't hold `importRecordsPerBlock`, where no
/// import can be under way (one found stops the block).
/// The block's time is `time_ms`, which kind 3's units read.
pub fn step(
    s: &mut dyn StateWrite,
    imports: &Imports,
    rules: &Rules,
    left: u64,
    height: u64,
    time_ms: u64,
) -> Result<ImportRun, ExecError> {
    if !holds(rules, IMPORT_RECORDS_PER_BLOCK) {
        return match any_running(&*s)? {
            true => Err(ExecError::Invariant("an import under a rule set without importRecordsPerBlock")),
            false => Ok(ImportRun::default()),
        };
    }
    run_block_at(s, imports, rules.import_records_per_block.into(), left, height, time_ms)
}

/// `step` with `importRecordsPerBlock` read from the schedule's entries at
/// slot `x`, for callers that hold the schedule but not the rule set. It
/// holds no block time, so it stops the block once a kind 3 run is open
/// (`run_block_in`).
pub fn step_at(
    s: &mut dyn StateWrite,
    imports: &Imports,
    sched: &Schedule,
    x: u64,
    left: u64,
    height: u64,
) -> Result<ImportRun, ExecError> {
    if !any_running(&*s)? {
        return Ok(ImportRun::default());
    }
    let rpb = records_per_block_at(sched, x)
        .ok_or(ExecError::Invariant("an import under a rule set without importRecordsPerBlock"))?;
    run_block(s, imports, rpb.into(), left, height)
}

/// 3.2's commit rule's part for the imports: `importRecordsPerBlock` under a
/// rule set that holds it, else 0.
pub fn commit_records(rules: &Rules) -> u64 {
    match holds(rules, IMPORT_RECORDS_PER_BLOCK) {
        true => rules.import_records_per_block.into(),
        false => 0,
    }
}

/// The keys a kind's cursor lives at, for the API and the watcher: each
/// kind's number, name and cursor key.
pub fn cursor_keys() -> Vec<(u8, &'static str, Vec<u8>)> {
    kinds().iter().map(|k| (k.id(), k.name(), k.cursor_key())).collect()
}

#[cfg(test)]
mod runner_tests {
    use super::*;
    use crate::typed::{self, HandleClaimAt};
    use chain_state::keys;
    use chain_state::State;
    use chain_tx::schedule::Entry;

    /// A kind for the runner alone: file `name`, rule key `key` (a
    /// stand-in no rule set registers), each byte of the file a unit that
    /// writes one HandleClaimAt (principal [id, unit]), nothing once a
    /// block. Kind 2 keeps its cursor at IdentityImport's key; kind 3 keeps
    /// it in memory, for tests only, since no other family has the cursor's
    /// layout.
    struct Toy {
        id: u8,
        key: u16,
        name: &'static str,
        memory: Option<std::sync::Mutex<Option<IdentityImport>>>,
    }

    impl Toy {
        fn new(id: u8, key: u16, name: &'static str, memory: bool) -> Toy {
            Toy { id, key, name, memory: memory.then(|| std::sync::Mutex::new(None)) }
        }
    }

    #[derive(Debug)]
    struct ToyPlan {
        id: u8,
        hash: B32,
        bytes: Vec<u8>,
    }

    struct ToyUnits<'a> {
        plan: &'a ToyPlan,
        finished: bool,
    }

    impl Kind for Toy {
        fn id(&self) -> u8 {
            self.id
        }
        fn name(&self) -> &'static str {
            self.name
        }
        fn file_name(&self) -> &'static str {
            self.name
        }
        fn hash_key(&self) -> u16 {
            self.key
        }
        fn hash_key_name(&self) -> &'static str {
            "toyFileHash"
        }
        fn refusal_fields(&self) -> (u32, u32) {
            (6, 7)
        }
        fn cursor_key(&self) -> Vec<u8> {
            keys::identity_import()
        }
        fn cursor(&self, view: &dyn StateView) -> Result<Option<IdentityImport>, ExecError> {
            match &self.memory {
                Some(m) => Ok(m.lock().unwrap().clone()),
                None => cursor_at(view, &self.cursor_key()),
            }
        }
        fn put_cursor(&self, s: &mut dyn StateWrite, c: &IdentityImport) -> Result<(), ExecError> {
            match &self.memory {
                Some(m) => {
                    *m.lock().unwrap() = Some(c.clone());
                    Ok(())
                }
                None => Ok(records::write(s, &self.cursor_key(), c.to_fields())?),
            }
        }
        fn plan(&self, hash: B32, bytes: &[u8], _: &Rules) -> Result<Arc<dyn Plan>, FileRefused> {
            match bytes.is_empty() {
                true => Err(FileRefused::Broken { file: self.name, field: 7, rule: 1, why: "rule 1: no unit".into() }),
                false => Ok(Arc::new(ToyPlan { id: self.id, hash, bytes: bytes.to_vec() })),
            }
        }
    }

    impl Plan for ToyPlan {
        fn kind(&self) -> u8 {
            self.id
        }
        fn file_hash(&self) -> B32 {
            self.hash
        }
        fn count(&self) -> u64 {
            self.bytes.len() as u64
        }
        fn unit_records(&self, _: u64) -> u64 {
            1
        }
        fn once_records(&self) -> u64 {
            0
        }
        fn block<'a>(&'a self, _: &dyn StateWrite, _: u64, _: u64) -> Result<Box<dyn Units + 'a>, ExecError> {
            Ok(Box::new(ToyUnits { plan: self, finished: false }))
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    impl Units for ToyUnits<'_> {
        fn write(&mut self, s: &mut dyn StateWrite, u: u64) -> Result<(), ExecError> {
            assert!(!self.finished);
            let x = HandleClaimAt { last_claim_ms: u64::from(self.plan.bytes[u as usize]) + 1 };
            let mut p = [0u8; 32];
            (p[0], p[1]) = (self.plan.id, u as u8);
            typed::put(s, &keys::handle_claim_at(&p), &x)
        }
        fn finish(mut self: Box<Self>, _: &mut dyn StateWrite) -> Result<(), ExecError> {
            self.finished = true;
            Ok(())
        }
    }

    /// Entry 0 of rule version 1 and entry 1 at epoch 10's first slot,
    /// which sets `params`; and that slot.
    fn sched_with(params: Vec<chain_tx::params::Param>) -> (Schedule, u64) {
        let p0 = crate::params::Params::v1();
        let r = &p0.rules;
        let x = 10 * u64::from(r.slots_per_epoch);
        let e0 = p0.lone_schedule().entries()[0].clone();
        let e1 = Entry::new(r.version, params, x, x * u64::from(r.slot_ms));
        (Schedule::new(vec![e0, e1], p0.network_id), x)
    }

    /// A kind other than the identities runs through the same runner: its
    /// own rule key, file and plan; the start check's refusals; the
    /// activation at its entry's activationTimeMs; blocks within the record
    /// bound, the cursor counted; completion.
    #[test]
    fn a_second_kind_runs_through_the_runner() {
        let toy = Toy::new(2, 0x0699, "toys", false);
        let kinds: [&dyn Kind; 1] = [&toy];
        let file = vec![10u8, 20, 30, 40, 50];
        let hash = chain_tx::hash::keccak256(&file);
        let (sched, x) = sched_with(vec![(0x0699, hash.to_vec())]);
        // The start check, at the kind's own fields.
        // No file, or another: left to the starting state, which refuses it
        // while the import hasn't completed there (0x2C27 field 6).
        let empty_state = State::new();
        let none = verify_files_in(&kinds, &sched, &[]).unwrap();
        assert_eq!(none.unfiled(), &[Unfiled { kind: 2, want: hash, got: None, too_long: false }]);
        let r = check_started_in(&kinds, &empty_state, &none).unwrap().unwrap();
        assert_eq!((r.field(), r.to_string().contains("toys file")), (6, true));
        let other = verify_files_in(&kinds, &sched, &[("toys", &[1u8][..])]).unwrap();
        let r = check_started_in(&kinds, &empty_state, &other).unwrap().unwrap();
        assert_eq!((r.field(), other.unfiled()[0].got), (6, Some(chain_tx::hash::keccak256(&[1u8]))));
        let imports = verify_files_in(&kinds, &sched, &[("toys", &file[..])]).unwrap();
        assert_eq!(imports.get(2).map(|p| (p.count(), p.file_hash())), Some((5, hash)));
        assert!(imports.get(1).is_none() && imports.identities().is_none());
        let (empty, _) = sched_with(vec![(0x0699, chain_tx::hash::keccak256(&[]).to_vec())]);
        assert_eq!(verify_files_in(&kinds, &empty, &[("toys", &[][..])]).unwrap_err().field(), 7);
        // Activation: the entry's activationTimeMs, the kind's cursor.
        let mut s = State::new();
        let a = activate_in(&kinds, &mut s, &sched, x, &imports).unwrap();
        let ms = sched.entries()[1].activation_time_ms;
        assert_eq!(a, vec![Activated { kind: 2, slot: x, file_hash: hash, count: 5, start_ms: ms }]);
        // Blocks: 3 records a block, the cursor one of them, so two units.
        let mut runs = Vec::new();
        for h in 1.. {
            let run = run_block_in(&kinds, &mut s, &imports, 3, 1_000_000, h).unwrap();
            let k = run.kinds[0];
            runs.push((k.kind, k.from, k.units, k.records, k.done));
            if k.done {
                break;
            }
        }
        assert_eq!(runs, vec![(2, 0, 2, 3, false), (2, 2, 2, 3, false), (2, 4, 1, 2, true)]);
        let c = cursor_at(&s, &keys::identity_import()).unwrap().unwrap();
        assert_eq!((c.next, c.count, c.start_ms, c.done_height), (5, 5, ms, 3));
        assert!(kind_completed(&s, &toy).unwrap());
        // A node starting from this state needs no file: the import has
        // completed under the scheduled hash.
        assert_eq!(check_started_in(&kinds, &s, &none), Ok(None));
        let mut p = [0u8; 32];
        (p[0], p[1]) = (2, 4);
        assert_eq!(typed::get::<HandleClaimAt, _>(&s, &keys::handle_claim_at(&p)).unwrap().last_claim_ms, 51);
        assert_eq!(run_block_in(&kinds, &mut s, &imports, 3, 1_000_000, 9).unwrap(), ImportRun::default());
    }

    /// Two kinds: the later waits while the earlier has no cursor (the
    /// fail-safe), starts in the block that completes the earlier, within
    /// one record bound and one budget counting both kinds' once-a-block
    /// records, and runs its first unit unconditionally only in a block
    /// where no earlier kind ran one.
    #[test]
    fn a_later_kind_waits_for_the_earlier_and_shares_its_last_block() {
        let (a, b) = (Toy::new(2, 0x0698, "first", false), Toy::new(3, 0x0699, "second", true));
        let kinds: [&dyn Kind; 2] = [&a, &b];
        let (fa, fb) = (vec![1u8, 2, 3], vec![4u8, 5, 6, 7]);
        let (ha, hb) = (chain_tx::hash::keccak256(&fa), chain_tx::hash::keccak256(&fb));
        let (only_b, x) = sched_with(vec![(0x0699, hb.to_vec())]);
        let imports = verify_files_in(&kinds, &only_b, &[("second", &fb[..])]).unwrap();
        let mut s = State::new();
        activate_in(&kinds, &mut s, &only_b, x, &imports).unwrap();
        let held = run_block_in(&kinds, &mut s, &imports, 6, 1_000_000, 1).unwrap();
        assert_eq!(held, ImportRun::default(), "no earlier import: the later one never runs");
        // Both: the second's first unit and cursor fit beside the first's
        // last units; its second doesn't.
        let (both, x) = sched_with(vec![(0x0698, ha.to_vec()), (0x0699, hb.to_vec())]);
        let files = [("first", &fa[..]), ("second", &fb[..])];
        let imports = verify_files_in(&kinds, &both, &files).unwrap();
        let mut s = State::new();
        *b.memory.as_ref().unwrap().lock().unwrap() = None;
        assert_eq!(activate_in(&kinds, &mut s, &both, x, &imports).unwrap().len(), 2);
        let r = run_block_in(&kinds, &mut s, &imports, 6, 1_000_000, 1).unwrap();
        let first = KindRun { kind: 2, from: 0, units: 3, records: 4, done: true };
        let second = KindRun { kind: 3, from: 0, units: 1, records: 2, done: false };
        assert_eq!(r, ImportRun { work: 4 * IMPORT_UNIT_RU, records: 6, kinds: vec![first, second], skipped: vec![] });
        // The next block: the second alone, its first unit always, then two
        // more within 6 records.
        let r = run_block_in(&kinds, &mut s, &imports, 6, 1_000_000, 2).unwrap();
        assert_eq!(r.kinds, vec![KindRun { kind: 3, from: 1, units: 3, records: 4, done: true }]);
        // A budget for one unit: the first kind's first unit only, and the
        // second waits.
        let mut s = State::new();
        *b.memory.as_ref().unwrap().lock().unwrap() = None;
        activate_in(&kinds, &mut s, &both, x, &imports).unwrap();
        let r = run_block_in(&kinds, &mut s, &imports, 6, 0, 1).unwrap();
        assert_eq!((r.units(), r.kinds.len()), (1, 1));
    }

    #[test]
    fn the_identity_cursor_is_identity_imports() {
        assert_eq!(kind(1).map(|k| k.cursor_key()), Some(keys::identity_import()));
        assert_eq!(kind(1).map(|k| (k.file_name(), k.hash_key())), Some(("identities", 0x061B)));
        assert_eq!(
            kind(3).map(|k| (k.file_name(), k.hash_key(), k.per_hash_files())),
            Some(("handleFixes", 0x0695, true))
        );
        assert!(kind(1).is_some_and(|k| k.holds_later_when_absent()));
        assert!(
            kind(2).is_some_and(|k| !k.holds_later_when_absent()),
            "the waves import holds kind 3 back only where it exists"
        );
        assert!(kind(0).is_none());
        let ids: Vec<u8> = kinds().iter().map(|k| k.id()).collect();
        assert!(ids.windows(2).all(|w| w[0] < w[1]), "ascending, one each");
    }
}
