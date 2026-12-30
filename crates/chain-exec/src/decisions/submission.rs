//! SUBMISSION_CREATE (0x0604) and SUBMISSION_WITHDRAW (0x0605), P61 1.16
//! with P40 §8.4 and §8.5; and rule version 17's SUBMISSION_EDIT (D248,
//! `edit`), the two in one step inside an entry's first 15 minutes. Each is
//! signed by a bound wallet of the author (`wallet_only_ops`).
//!
//! SUBMISSION_CREATE, in order:
//!
//! | # | Check | On failure |
//! | ---: | --- | --- |
//! | 1 | `Decision[decisionId]` exists; its wave is OPEN | 0x1002, 0x2501, field 1 |
//! | 2 | PUBLISHED | 0x2606, field 1 |
//! | 3 | `configVersion` is field 2 | 0x1001, field 2 |
//! | 4 | `not due(d)` | 0x2601, field 1 |
//! | 5 | `participationStart <= tau` and (`participationEnd` 0 or `tau <= participationEnd`) | 0x2608, field 1 |
//! | 6 | `isMember(d.submitGroup, p)` | 0x260A, field 1 |
//! | 7 | `AuthorEntries[(d, p)].active < config.maxEntriesPerAuthor` | 0x2605, 0 |
//! | 8 | `activeEntries < maxActiveEntries` | 0x2615, 0 |
//!
//! Effects: e = `ObjectId(txId, 0, 0x0603)`, an ACTIVE Entry with total 0
//! and `tLast` and `createdMs` the block's time; `DecisionEntryAt[(d,
//! activeEntries)] = e`; `activeEntries + 1`; the author's AuthorEntries
//! + 1; `frozen` true; e's ENTRY number (kind 10, scope zero).
//!
//! SUBMISSION_WITHDRAW, in order: the Entry exists (0x1002, field 1); its
//! author is p (0x1004, field 1); its version is field 2 (0x1001, field 2);
//! it is ACTIVE (0x2609, field 1); its decision is not due (0x2601, field
//! 1). Effects: `entry_leave(e, WITHDRAWN)`. No queue item: each vote on
//! it is released by its voter's next VOTE_SET or VOTE_RELEASE in the
//! decision.

use chain_state::keys;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::ids::{self, kind};
use chain_tx::submission_edit::EDIT_WINDOW_MS;
use chain_tx::wave_ops::{GroupRef, SubmissionCreate, SubmissionEdit, SubmissionWithdraw};

use super::entry::leave;
use super::{due, entry_status, status, NATIVE};
use crate::error::{ExecError, Fail};
use crate::numbers;
use crate::typed::{self, AuthorEntries, Decision, DecisionEntryAt, Entry, EntryEditedTo};

/// What SUBMISSION_CREATE reads of other sections, each only at the check
/// that needs it, its reads charged as they are made.
pub trait SubmitInputs {
    /// Whether the decision's wave is OPEN (check 1).
    fn wave_open(&mut self, s: &dyn StateView, wave_id: &B32) -> Result<bool, Fail>;
    /// `isMember(group, p)` (1.15), check 6.
    fn member(&mut self, s: &dyn StateView, group: &GroupRef) -> Result<bool, Fail>;
}

/// SUBMISSION_CREATE's handler after step 9, in the block at `height` and
/// time `tau`. `max_active_entries` is the rule set's `maxActiveEntries`.
/// Returns the entry's id.
#[allow(clippy::too_many_arguments)]
pub fn create(
    s: &mut dyn StateWrite,
    height: u64,
    tau: u64,
    tx_id: &B32,
    p: &B32,
    o: &SubmissionCreate,
    max_active_entries: u32,
    inputs: &mut dyn SubmitInputs,
) -> Result<B32, Fail> {
    create_record(s, height, tau, tx_id, p, o, max_active_entries, inputs, None)
}

/// Both signed layouts go through the same checks and write one Entry.
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_record(
    s: &mut dyn StateWrite,
    height: u64,
    tau: u64,
    tx_id: &B32,
    p: &B32,
    o: &SubmissionCreate,
    max_active_entries: u32,
    inputs: &mut dyn SubmitInputs,
    act_hash: Option<B32>,
) -> Result<B32, Fail> {
    let d_id = o.decision_id;
    let dk = keys::decision(&d_id);
    if !chain_state::records::exists(&*s, &dk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let mut d = typed::get::<Decision, _>(&*s, &dk)?;
    if !inputs.wave_open(&*s, &d.wave_id)? {
        return Err(Fail::field(codes::WAVE_CLOSED, 1));
    }
    if d.status != status::PUBLISHED {
        return Err(Fail::field(codes::DECISION_NOT_OPEN, 1));
    }
    if d.config_version != o.expected_config_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if due(&d, tau) {
        return Err(Fail::field(codes::RESULT_PENDING, 1));
    }
    let cfg = &d.config;
    if cfg.participation_start > tau || (cfg.participation_end != 0 && tau > cfg.participation_end) {
        return Err(Fail::field(codes::PARTICIPATION_CLOSED, 1));
    }
    if !inputs.member(&*s, &d.submit_group)? {
        return Err(Fail::field(codes::NOT_ELIGIBLE, 1));
    }
    let ak = keys::author_entries(&d_id, p);
    let ae = typed::get::<AuthorEntries, _>(&*s, &ak)?;
    if ae.active >= cfg.max_entries_per_author {
        return Err(Fail::field(codes::ENTRY_LIMIT, 0));
    }
    if d.active_entries >= max_active_entries {
        return Err(Fail::field(codes::ACTIVE_ENTRY_LIMIT, 0));
    }

    let e_id = ids::object_id(tx_id, 0, kind::ENTRY);
    let e = Entry {
        decision_id: d_id,
        author: *p,
        version: 1,
        origin: NATIVE,
        manifest_hash: o.manifest_hash,
        content_cid: o.content_cid.clone(),
        status: entry_status::ACTIVE,
        total: 0,
        integral: 0,
        t_last: tau,
        last_increase_time: 0,
        last_increase_height: 0,
        last_increase_index: 0,
        history_first: 0,
        history_next: 0,
        list_index: d.active_entries,
        created_ms: tau,
        result_time: 0,
        rank: 0,
        act_hash,
    };
    typed::put(s, &keys::entry(&e_id), &e)?;
    typed::put(s, &keys::decision_entry_at(&d_id, d.active_entries), &DecisionEntryAt { entry_id: e_id })?;
    typed::put(s, &ak, &AuthorEntries { active: ae.active + 1 })?;
    d.active_entries = d.active_entries.checked_add(1).ok_or(ExecError::Invariant("activeEntries past 2^32"))?;
    d.frozen = true;
    typed::put(s, &dk, &d)?;
    numbers::assign(s, chain_tx::numbers::KIND_ENTRY, &ZERO32, &e_id, height)?;
    Ok(e_id)
}

/// SUBMISSION_WITHDRAW's handler after step 9, by p in the block at
/// `height` and time `tau`.
pub fn withdraw(s: &mut dyn StateWrite, height: u64, tau: u64, p: &B32, o: &SubmissionWithdraw) -> Result<(), Fail> {
    let ek = keys::entry(&o.entry_id);
    if !chain_state::records::exists(&*s, &ek)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let mut e = typed::get::<Entry, _>(&*s, &ek)?;
    if e.author != *p {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if e.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if e.status != entry_status::ACTIVE {
        return Err(Fail::field(codes::ENTRY_NOT_ACTIVE, 1));
    }
    let d_id = e.decision_id;
    let dk = keys::decision(&d_id);
    let mut d = typed::get_present::<Decision, _>(&*s, &dk, "an entry's decision is absent")?;
    if due(&d, tau) {
        return Err(Fail::field(codes::RESULT_PENDING, 1));
    }
    leave(s, height, &o.entry_id, &mut e, &d_id, &mut d, entry_status::WITHDRAWN)?;
    typed::put(s, &ek, &e)?;
    typed::put(s, &dk, &d)?;
    Ok(())
}

/// SUBMISSION_EDIT's handler after step 9 (D248; rule version 17, P61
/// "Submission edits: rule version 17"), by p in the block at `height`
/// and time `tau`: SUBMISSION_WITHDRAW and SUBMISSION_CREATE in one step.
/// Returns the new entry's id. The window is chain-tx's
/// `submission_edit::EDIT_WINDOW_MS`.
///
/// | # | Check | On failure |
/// | ---: | --- | --- |
/// | 1 | the Entry exists | 0x1002, field 1 |
/// | 2 | its author is p | 0x1004, field 1 |
/// | 3 | its version is `expectedVersion` | 0x1001, field 2 |
/// | 4 | it is ACTIVE | 0x2609, field 1 |
/// | 5 | its Decision's wave is OPEN | 0x2501, field 1 |
/// | 6 | the Decision is PUBLISHED | 0x2606, field 1 |
/// | 7 | `not due(d)`, so a count never reads half an edit | 0x2601, field 1 |
/// | 8 | inside the participation period | 0x2608, field 1 |
/// | 9 | `isMember(d.submitGroup, p)` | 0x260A, field 1 |
/// | 10 | `tau < createdMs + EDIT_WINDOW_MS` | 0x261E EDIT_WINDOW_CLOSED, field 1 |
///
/// Not checked: `maxEntriesPerAuthor` and `maxActiveEntries`, whose counts
/// do not change, and the config version, since the entry already exists
/// under the decision.
///
/// Effects: the old entry leaves ACTIVE as EDITED (its status and version;
/// the Decision's `leftHeight` the block's height); its votes stay until
/// released and its history stays. The new entry e' = `ObjectId(txId, 0,
/// 0x0603)` is made as SUBMISSION_CREATE makes one, but it takes the old
/// entry's `listIndex` (DecisionEntryAt[(d, listIndex)] = e', no swap and
/// no append) and keeps its `createdMs`; its total, integral and history
/// start at zero. `EntryEditedTo[e] = e'`, written once, since an entry is
/// EDITED once. `activeEntries` and AuthorEntries do not change. e' gets
/// its own ENTRY number (kind 10).
pub fn edit(
    s: &mut dyn StateWrite,
    height: u64,
    tau: u64,
    tx_id: &B32,
    p: &B32,
    o: &SubmissionEdit,
    inputs: &mut dyn SubmitInputs,
) -> Result<B32, Fail> {
    let ek = keys::entry(&o.entry_id);
    if !chain_state::records::exists(&*s, &ek)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let mut old = typed::get::<Entry, _>(&*s, &ek)?;
    if old.author != *p {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if old.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if old.status != entry_status::ACTIVE {
        return Err(Fail::field(codes::ENTRY_NOT_ACTIVE, 1));
    }
    let d_id = old.decision_id;
    let dk = keys::decision(&d_id);
    let mut d = typed::get_present::<Decision, _>(&*s, &dk, "an entry's decision is absent")?;
    if !inputs.wave_open(&*s, &d.wave_id)? {
        return Err(Fail::field(codes::WAVE_CLOSED, 1));
    }
    if d.status != status::PUBLISHED {
        return Err(Fail::field(codes::DECISION_NOT_OPEN, 1));
    }
    if due(&d, tau) {
        return Err(Fail::field(codes::RESULT_PENDING, 1));
    }
    let cfg = &d.config;
    if cfg.participation_start > tau || (cfg.participation_end != 0 && tau > cfg.participation_end) {
        return Err(Fail::field(codes::PARTICIPATION_CLOSED, 1));
    }
    if !inputs.member(&*s, &d.submit_group)? {
        return Err(Fail::field(codes::NOT_ELIGIBLE, 1));
    }
    if tau >= old.created_ms.saturating_add(EDIT_WINDOW_MS) {
        return Err(Fail::field(codes::EDIT_WINDOW_CLOSED, 1));
    }

    let i = old.list_index;
    let new_id = ids::object_id(tx_id, 0, kind::ENTRY);
    let new = Entry {
        decision_id: d_id,
        author: *p,
        version: 1,
        origin: NATIVE,
        manifest_hash: o.manifest_hash,
        content_cid: o.content_cid.clone(),
        status: entry_status::ACTIVE,
        total: 0,
        integral: 0,
        t_last: tau,
        last_increase_time: 0,
        last_increase_height: 0,
        last_increase_index: 0,
        history_first: 0,
        history_next: 0,
        list_index: i,
        created_ms: old.created_ms,
        result_time: 0,
        rank: 0,
        // An edit creates a different entry without any signed act.
        // The old entry keeps its original commitment.
        act_hash: None,
    };
    old.status = entry_status::EDITED;
    old.version = old.version.checked_add(1).ok_or(ExecError::Invariant("an entry's version past 2^32"))?;
    typed::put(s, &ek, &old)?;
    typed::put(s, &keys::entry(&new_id), &new)?;
    typed::put(s, &keys::decision_entry_at(&d_id, i), &DecisionEntryAt { entry_id: new_id })?;
    typed::put(s, &keys::entry_edited_to(&o.entry_id), &EntryEditedTo { next: new_id })?;
    d.left_height = height;
    typed::put(s, &dk, &d)?;
    numbers::assign(s, chain_tx::numbers::KIND_ENTRY, &ZERO32, &new_id, height)?;
    Ok(new_id)
}
