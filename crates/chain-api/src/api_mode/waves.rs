//! Rule version 7's reads (P61 1.15 and 1.16): waves, groups and their
//! versions, roles, moderation, decisions, pauses, entries, votes, results,
//! the live leaderboard, polls and ballots, wave REP, the LegacyId map of
//! imported objects, the waves import's cursor, and the relays' rights;
//! and a wave's curations, their entries in order and who may curate them
//! (P61 "Curation").
//! Routes and shapes: `WAVES-API.md` (waves scratch).
//!
//! Every read is of one block's state, as the identity reads are. What the
//! chain keys directly (a wave, its roles, a group's versions and stored
//! members, a voter's votes, a decision's results and pauses, a poll's
//! ballots, a wave's REP) is a range over its keys. What it keys no other
//! way (an entry's voters, a decision's past entries, an author's entries,
//! a wave's decisions and polls) comes from an [`Index`] built from one
//! block's state in one pass and kept for the latest few blocks read.
//!
//! Membership (`isMember`, `isManager`, `isModerator`) is chain-exec's
//! `waves::Reader`, the function the handlers run, read from p's side at
//! the read's block time and TDH day, outside consensus (no meter).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use chain_exec::decisions::{self as dec, count, score};
use chain_exec::error::{ExecError, Fail};
use chain_exec::tdh::{HeldLists, TdhInputs};
use chain_exec::typed::{
    self, Curation, CurationEntry, Decision, DecisionEntryAt, DecisionPolicy, Entry, EntryHistory, Group, GroupDef,
    LegacyId, Moderation, Pause, PauseAt, Poll, PollBallot, PollCount, Principal, Rating, RatingTotal, Record,
    ResultRecord, RoleGrant, Vote, VoterBudget, Wave, WavePolicy, WavesImport,
};
use chain_exec::waves::{Manage, Reader};
use chain_state::keys::{self, family, KeyBuilder};
use chain_state::records;
use chain_state::state::StateScan;
use chain_state::State;
use chain_tx::curation as cu;
use chain_tx::hash::{word_address, B32, ZERO32};
use chain_tx::schema::Ty;
use chain_tx::wave_ops::{self as wo, BodyField, Clause, DecisionConfig, GroupRef, Member};
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::http::Request;
use super::reads::{self, uuid_text, ApiError, Ctx};
use super::routes::{after_word, data, limit_of, list_page as list, need_word, uuid_of, Answer};
use super::Hub;

#[cfg(feature = "test-clock")]
pub mod history;
#[cfg(any(test, feature = "test-clock"))]
pub mod independent;
pub(super) mod mixed;

/// Rating target kind 2 (a wave) and state matter 3 (wave REP, P61 1.15).
pub const TARGET_WAVE: u8 = 2;
pub const MATTER_WAVE_REP: u8 = 3;

/// The most rows a page returns.
pub const MAX_PAGE: usize = 500;
/// The most entries a leaderboard ranks: `maxActiveEntries`' bound.
pub const MAX_BOARD: usize = 1_024;
/// Blocks whose [`Index`] is kept.
pub const INDEXES_KEPT: usize = 3;

// ------------------------------------------------------------ names

fn wave_status(s: u8) -> &'static str {
    match s {
        wo::wave::OPEN => "open",
        wo::wave::CLOSED => "closed",
        _ => "unknown",
    }
}

fn origin_name(o: u8) -> &'static str {
    match o {
        wo::origin::NATIVE => "native",
        wo::origin::LEGACY => "legacy",
        _ => "unknown",
    }
}

fn role_name(r: u8) -> &'static str {
    match r {
        wo::role::ADMIN => "admin",
        wo::role::MODERATOR => "moderator",
        wo::role::CURATOR => "curator",
        _ => "unknown",
    }
}

fn role_of(s: &str) -> Option<u8> {
    match s {
        "admin" => Some(wo::role::ADMIN),
        "moderator" => Some(wo::role::MODERATOR),
        "curator" => Some(wo::role::CURATOR),
        _ => None,
    }
}

fn decision_status(s: u8) -> &'static str {
    match s {
        dec::status::DRAFT => "draft",
        dec::status::PUBLISHED => "published",
        dec::status::ENDED => "ended",
        dec::status::ARCHIVED => "archived",
        _ => "unknown",
    }
}

fn phase_name(p: u8) -> &'static str {
    match p {
        dec::phase::OPEN => "open",
        dec::phase::SETTLING => "settling",
        _ => "unknown",
    }
}

fn entry_status(s: u8) -> &'static str {
    match s {
        dec::entry_status::ACTIVE => "active",
        dec::entry_status::WINNER => "winner",
        dec::entry_status::WITHDRAWN => "withdrawn",
        dec::entry_status::DISQUALIFIED => "disqualified",
        dec::entry_status::EDITED => "edited",
        _ => "unknown",
    }
}

fn result_status(s: u8) -> &'static str {
    match s {
        0 => "counting",
        1 => "skipped",
        2 => "decided",
        3 => "cancelled",
        _ => "unknown",
    }
}

fn stage_name(s: u8) -> &'static str {
    match s {
        0 => "none",
        1 => "scoring",
        3 => "final",
        _ => "unknown",
    }
}

fn open_closed(s: u8) -> &'static str {
    match s {
        1 => "open",
        2 => "closed",
        _ => "unknown",
    }
}

fn metric_name(m: u8) -> &'static str {
    match m {
        wo::group::TDH => "tdh",
        wo::group::REP => "rep",
        wo::group::NIC => "nic",
        wo::group::LEVEL => "level",
        _ => "unknown",
    }
}

fn mode_name(m: u8) -> &'static str {
    match m {
        wo::group::LIST_ONLY => "list_only",
        wo::group::ALL_CLAUSES => "all_clauses",
        _ => "unknown",
    }
}

fn list_name(l: u8) -> &'static str {
    match l {
        wo::group::INCLUDE => "include",
        wo::group::EXCLUDE => "exclude",
        _ => "unknown",
    }
}

/// LegacyId kinds (INTERFACES 1.5).
const LEGACY_KINDS: [(u8, &str); 6] =
    [(1, "profile"), (2, "group"), (3, "wave"), (4, "decision"), (5, "entry"), (6, "poll")];

fn legacy_kind_of(s: &str) -> Option<u8> {
    LEGACY_KINDS.iter().find(|(n, name)| *name == s || n.to_string() == s).map(|(n, _)| *n)
}

fn legacy_kind_name(k: u8) -> &'static str {
    LEGACY_KINDS.iter().find(|(n, _)| *n == k).map_or("unknown", |(_, name)| name)
}

// ------------------------------------------------------------ reading

fn decode<R: Record>(fam: u16, v: &[u8]) -> Result<R, ApiError> {
    let f = records::decode_value(fam, v).map_err(|e| ApiError::new(500, "state", e.to_string()))?;
    R::from_fields(&f).ok_or_else(|| ApiError::new(500, "state", "a record that doesn't fit its typed form"))
}

/// The record at `key`, `None` when absent.
fn opt<R: Record>(s: &State, key: &[u8]) -> Result<Option<R>, ApiError> {
    if !records::exists(s, key)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<R, _>(s, key)?))
}

fn b32_at(k: &[u8], at: usize) -> Result<B32, ApiError> {
    k.get(at..at + 32).and_then(|b| b.try_into().ok()).ok_or_else(|| ApiError::new(500, "state", "a short key"))
}

fn u32_at(k: &[u8], at: usize) -> Result<u32, ApiError> {
    k.get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or_else(|| ApiError::new(500, "state", "a short key"))
}

fn u64_at(k: &[u8], at: usize) -> Result<u64, ApiError> {
    k.get(at..at + 8)
        .and_then(|b| b.try_into().ok())
        .map(u64::from_be_bytes)
        .ok_or_else(|| ApiError::new(500, "state", "a short key"))
}

/// Every record under `prefix`, in key order.
fn scan_all(s: &State, prefix: &[u8], mut f: impl FnMut(&[u8], &[u8]) -> Result<(), ApiError>) -> Result<(), ApiError> {
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = s.range(prefix, after.as_deref(), 4_096)?;
        let done = page.len() < 4_096;
        for (k, v) in &page {
            f(k, v)?;
        }
        match page.last() {
            Some((k, _)) if !done => after = Some(k.clone()),
            _ => return Ok(()),
        }
    }
}

/// One page of the records under `prefix` after the key `after`: the rows
/// and the cursor (the last key, `None` at the end).
type KeyPage = (Vec<(Vec<u8>, Vec<u8>)>, Option<String>);

fn key_page(s: &State, prefix: &[u8], after: Option<&[u8]>, limit: usize) -> Result<KeyPage, ApiError> {
    let limit = limit.clamp(1, MAX_PAGE);
    let mut rows = s.range(prefix, after, limit + 1)?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let next = if more { rows.last().map(|(k, _)| h(k)) } else { None };
    Ok((rows, next))
}

/// `after` as a key cursor a page gave.
fn after_key(req: &Request) -> Result<Option<Vec<u8>>, ApiError> {
    req.query("after")
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.starts_with("0x")
                .then(|| chain_tx::hash::unhex(s))
                .flatten()
                .ok_or_else(|| ApiError::bad(format!("{s}: after is a cursor a page gave")))
        })
        .transpose()
}

/// A page of a sorted id list after `after`.
fn page_ids<'a>(ids: &'a [B32], after: Option<&B32>, limit: usize) -> (&'a [B32], Option<String>) {
    let limit = limit.clamp(1, MAX_PAGE);
    let start = after.map_or(0, |a| ids.partition_point(|x| x <= a));
    let end = ids.len().min(start + limit);
    let page = &ids[start..end];
    let next = if end < ids.len() { page.last().map(h32) } else { None };
    (page, next)
}

/// A page of `rows`, a list in its own order (not by id), after the row
/// whose id (`id`) is `after`. An `after` the list no longer holds, such
/// as an item a removal took out, fails 400, so a client starts the list
/// again rather than reading an empty page as its end.
fn page_placed<'a, T>(
    rows: &'a [T],
    id: impl Fn(&T) -> B32,
    after: Option<&B32>,
    limit: usize,
) -> Result<(&'a [T], Option<String>), ApiError> {
    let limit = limit.clamp(1, MAX_PAGE);
    let start = match after.map(|a| rows.iter().position(|x| id(x) == *a)) {
        None => 0,
        Some(Some(i)) => i + 1,
        Some(None) => return Err(ApiError::bad("after: not in this list")),
    };
    let end = rows.len().min(start + limit);
    let page = &rows[start..end];
    let next = if end < rows.len() { page.last().map(|x| h32(&id(x))) } else { None };
    Ok((page, next))
}

fn number(s: &State, kind: u8, id: &B32) -> Result<Option<u64>, ApiError> {
    Ok(chain_exec::numbers::number_of(s, kind, &ZERO32, id)?)
}

/// The id number `n` of `kind` names, `None` when none does.
fn by_number(s: &State, kind: u8, n: u64) -> Result<Option<B32>, ApiError> {
    if !records::exists(s, &keys::number_to_id(kind, &ZERO32, n))? {
        return Ok(None);
    }
    Ok(Some(chain_exec::numbers::id_of(s, kind, &ZERO32, n)?).filter(|id| *id != ZERO32))
}

fn legacy_object(s: &State, kind: u8, uuid: &[u8; 16]) -> Result<Option<B32>, ApiError> {
    let l: Option<LegacyId> = opt(s, &keys::legacy_id(kind, uuid))?;
    Ok(l.map(|l| l.object_id).filter(|id| *id != ZERO32))
}

// ------------------------------------------------------------ caches

/// Object id to the 6529.io UUID it was imported from, for LegacyId kinds
/// 2 to 6 (groups, waves, decisions, entries, polls). Only the waves import
/// writes them, so the map is built once per WavesImport record.
pub type ObjectLegacy = HashMap<B32, [u8; 16]>;

/// What chain state keys no other way, from one block's state.
#[derive(Debug, Default)]
pub struct Index {
    /// The block whose state it was built from.
    pub root: B32,
    pub decisions_by_wave: HashMap<B32, Vec<B32>>,
    pub polls_by_wave: HashMap<B32, Vec<B32>>,
    /// Every entry of a decision, past ones too, ascending by id.
    pub entries_by_decision: HashMap<B32, Vec<B32>>,
    pub entries_by_author: HashMap<B32, Vec<B32>>,
    /// An entry's voters (VoteByEntry is not written in rule version 7),
    /// ascending.
    pub voters_by_entry: HashMap<B32, Vec<B32>>,
    /// A wave's curations in the order apps show them: by `orderKey`, then
    /// by `curationId` (P61 "Curation").
    pub curations_by_wave: HashMap<B32, Vec<B32>>,
    /// A curation's items (entry ids) in the order apps show them: by
    /// `orderKey`, then by the entry's id (P61 "Curation").
    pub entries_by_curation: HashMap<B32, Vec<B32>>,
    // Build only on a permitted mixed read. Earlier blocks and the
    // original entry-only routes need no extra index or post scan.
    mixed: std::sync::OnceLock<Result<mixed::Items, ApiError>>,
}

impl Index {
    /// One pass over Decision, Poll, Entry, Vote, Curation and
    /// CurationEntry. Range order is key order, so every list comes out
    /// ascending; a wave's curations and a curation's items are then put in
    /// their own order.
    pub fn build(s: &State, root: B32) -> Result<Index, ApiError> {
        let mut ix = Index { root, ..Index::default() };
        scan_all(s, &family::DECISION.to_be_bytes(), |k, v| {
            let d: Decision = decode(family::DECISION, v)?;
            ix.decisions_by_wave.entry(d.wave_id).or_default().push(b32_at(k, 2)?);
            Ok(())
        })?;
        scan_all(s, &family::POLL.to_be_bytes(), |k, v| {
            let p: Poll = decode(family::POLL, v)?;
            ix.polls_by_wave.entry(p.wave_id).or_default().push(b32_at(k, 2)?);
            Ok(())
        })?;
        scan_all(s, &family::ENTRY.to_be_bytes(), |k, v| {
            let e: Entry = decode(family::ENTRY, v)?;
            let id = b32_at(k, 2)?;
            ix.entries_by_decision.entry(e.decision_id).or_default().push(id);
            ix.entries_by_author.entry(e.author).or_default().push(id);
            Ok(())
        })?;
        // Vote[voter, decisionId, entryId]: voters come in ascending.
        scan_all(s, &family::VOTE.to_be_bytes(), |k, _| {
            ix.voters_by_entry.entry(b32_at(k, 66)?).or_default().push(b32_at(k, 2)?);
            Ok(())
        })?;
        let mut placed: HashMap<B32, Vec<([u8; 16], B32)>> = HashMap::new();
        scan_all(s, &family::CURATION.to_be_bytes(), |k, v| {
            let q: Curation = decode(family::CURATION, v)?;
            placed.entry(q.wave_id).or_default().push((q.order_key, b32_at(k, 2)?));
            Ok(())
        })?;
        for (w, mut l) in placed {
            cu::sort_items(&mut l);
            ix.curations_by_wave.insert(w, l.into_iter().map(|(_, id)| id).collect());
        }
        // CurationEntry[curationId, itemId].
        let mut items: HashMap<B32, Vec<([u8; 16], B32)>> = HashMap::new();
        scan_all(s, &family::CURATION_ENTRY.to_be_bytes(), |k, v| {
            let e: CurationEntry = decode(family::CURATION_ENTRY, v)?;
            items.entry(b32_at(k, 2)?).or_default().push((e.order_key, b32_at(k, 34)?));
            Ok(())
        })?;
        for (q, mut held) in items {
            cu::sort_items(&mut held);
            ix.entries_by_curation.insert(q, held.into_iter().map(|(_, id)| id).collect());
        }
        Ok(ix)
    }
}

/// The legacy map and the WavesImport record (its value bytes) it was
/// built under.
type LegacyHeld = (Option<Vec<u8>>, Arc<ObjectLegacy>);

/// The hub's row-7 caches.
#[derive(Default)]
pub struct Caches {
    legacy: Mutex<Option<LegacyHeld>>,
    index: Mutex<VecDeque<Arc<Index>>>,
}

impl Caches {
    /// The LegacyId map of `s`'s imported row-7 objects, built again only
    /// when its WavesImport record moved.
    pub fn legacy(&self, s: &State) -> Result<Arc<ObjectLegacy>, ApiError> {
        let import = chain_state::state::StateView::get(s, &keys::waves_import())?;
        let mut held = self.legacy.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((k, m)) = held.as_ref() {
            if *k == import {
                return Ok(m.clone());
            }
        }
        let mut m = ObjectLegacy::new();
        for kind in 2..=6u8 {
            let prefix = KeyBuilder::new(family::LEGACY_ID).u8(kind).build();
            scan_all(s, &prefix, |k, v| {
                let uuid: [u8; 16] =
                    k.get(3..19).and_then(|b| b.try_into().ok()).ok_or_else(|| ApiError::bad("a LegacyId key"))?;
                let l: LegacyId = decode(family::LEGACY_ID, v)?;
                if l.object_id != ZERO32 {
                    m.insert(l.object_id, uuid);
                }
                Ok(())
            })?;
        }
        let m = Arc::new(m);
        *held = Some((import, m.clone()));
        Ok(m)
    }

    /// The index of the block `c` reads, built at most once per block (one
    /// build at a time; the latest [`INDEXES_KEPT`] kept).
    pub fn index(&self, c: &Ctx<'_>) -> Result<Arc<Index>, ApiError> {
        let mut held = self.index.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(ix) = held.iter().find(|ix| ix.root == c.at.root) {
            return Ok(ix.clone());
        }
        let ix = Arc::new(Index::build(c.state, c.at.root)?);
        held.push_back(ix.clone());
        while held.len() > INDEXES_KEPT {
            held.pop_front();
        }
        Ok(ix)
    }
}

// ------------------------------------------------------------ JSON

fn gref(r: &GroupRef) -> J {
    json!({ "groupId": h32(&r.group_id), "version": r.version })
}

fn member_json(m: &Member) -> J {
    match (m.kind, word_address(&m.value)) {
        (wo::group::ADDRESS, Some(a)) => json!({ "kind": "address", "value": h(&a) }),
        (wo::group::PRINCIPAL, _) => json!({ "kind": "principal", "value": h32(&m.value) }),
        (k, _) => json!({ "kind": k, "value": h32(&m.value) }),
    }
}

fn opt_word(w: &B32) -> J {
    if *w == ZERO32 {
        J::Null
    } else {
        json!(h32(w))
    }
}

fn clause_json(s: &State, c: &Clause) -> Result<J, ApiError> {
    Ok(json!({
        "metric": metric_name(c.metric),
        "metricCode": c.metric,
        "category": if c.category == ZERO32 { J::Null } else { reads::category_json(s, &c.category)? },
        "rater": opt_word(&c.rater),
        "min": c.min.to_string(),
        "max": c.max.to_string(),
    }))
}

fn group_def_json(s: &State, v: u32, d: &GroupDef) -> Result<J, ApiError> {
    Ok(json!({
        "version": v,
        "defHash": opt_word(&d.def_hash),
        "predicateMode": mode_name(d.predicate_mode),
        "clauses": d.clauses.iter().map(|c| clause_json(s, c)).collect::<Result<Vec<_>, _>>()?,
        "includes": d.includes.iter().map(member_json).collect::<Vec<_>>(),
        "excludes": d.excludes.iter().map(member_json).collect::<Vec<_>>(),
        "storedIncludes": d.stored_includes,
        "storedExcludes": d.stored_excludes,
        "activationHeight": d.activation_height,
    }))
}

fn group_json(s: &State, legacy: &ObjectLegacy, id: &B32, g: &Group) -> Result<J, ApiError> {
    let d: GroupDef = typed::get(s, &keys::group_def(id, g.version))?;
    Ok(json!({
        "groupId": h32(id),
        "legacyId": legacy.get(id).map(uuid_text),
        "version": g.version,
        "controller": h32(&g.controller),
        "visibility": if g.visibility == wo::group::PUBLIC { "public" } else { "unknown" },
        "activeFrom": g.active_from,
        "origin": origin_name(g.origin),
        "definition": group_def_json(s, g.version, &d)?,
    }))
}

fn wave_json(s: &State, legacy: &ObjectLegacy, id: &B32, w: &Wave) -> Result<J, ApiError> {
    let polls: PollCount = typed::get(s, &keys::poll_count(id))?;
    Ok(json!({
        "waveId": h32(id),
        "number": number(s, chain_exec::numbers::kind::WAVE, id)?,
        "legacyId": legacy.get(id).map(uuid_text),
        "version": w.version,
        "controller": h32(&w.controller),
        "type": if w.wave_type == wo::wave::CHAT { "chat" } else { "unknown" },
        "status": wave_status(w.status),
        "readGroup": gref(&w.read_group),
        "postGroup": gref(&w.post_group),
        "adminGroup": gref(&w.admin_group),
        "membersOnly": !w.read_group.is_none(),
        "policyVersion": w.policy_version,
        "policyHash": h32(&w.policy_hash),
        "metadataCid": h(&w.metadata_cid),
        "decisions": w.decisions,
        "openPolls": polls.open,
        "origin": origin_name(w.origin),
    }))
}

fn wave_policy_json(v: u32, p: &WavePolicy) -> J {
    json!({
        "version": v,
        "readGroup": gref(&p.read_group),
        "postGroup": gref(&p.post_group),
        "adminGroup": gref(&p.admin_group),
        "activationHeight": p.activation_height,
    })
}

/// A DecisionConfig by field name, as a draft's body takes it (EIP-712's
/// encoding: values wider than 32 bits are decimal strings).
pub fn config_json(c: &DecisionConfig) -> J {
    super::json::to_json(chain_tx::schema::registry(), &Ty::Struct("DecisionConfig"), &c.to_value()).unwrap_or(J::Null)
}

fn decision_json(c: &Ctx<'_>, legacy: &ObjectLegacy, id: &B32, d: &Decision) -> Result<J, ApiError> {
    let s = c.state;
    let policy: Option<DecisionPolicy> = opt(s, &keys::decision_policy(id, d.config_version))?;
    Ok(json!({
        "decisionId": h32(id),
        "number": number(s, chain_exec::numbers::kind::DECISION, id)?,
        "legacyId": legacy.get(id).map(uuid_text),
        "waveId": h32(&d.wave_id),
        "configVersion": d.config_version,
        "status": decision_status(d.status),
        "frozen": d.frozen,
        "origin": origin_name(d.origin),
        "kind": match d.config.kind { dec::RANK => "rank", dec::APPROVE => "approve", _ => "unknown" },
        "submitGroup": gref(&d.submit_group),
        "voteGroup": gref(&d.vote_group),
        "metadataCid": policy.map(|p| h(&p.metadata_cid)),
        "config": config_json(&d.config),
        "nextOccurrence": d.next_occurrence,
        "nextResultTime": d.next_result_time,
        "counted": dec::counted(d),
        "due": dec::due(d, c.at.time_ms),
        "phase": phase_name(d.phase),
        "activeEntries": d.active_entries,
        "designation": d.designation,
        "policyHash": h32(&d.policy_hash),
        "pauseSeq": d.pause_seq,
        "livePauses": d.live_pauses,
        "leftHeight": d.left_height,
    }))
}

fn decision_policy_json(v: u32, p: &DecisionPolicy) -> J {
    json!({
        "version": v,
        "submitGroup": gref(&p.submit_group),
        "voteGroup": gref(&p.vote_group),
        "metadataCid": h(&p.metadata_cid),
        "config": config_json(&p.config),
        "activationHeight": p.activation_height,
    })
}

fn entry_json(s: &State, legacy: &ObjectLegacy, id: &B32, e: &Entry) -> Result<J, ApiError> {
    Ok(json!({
        "entryId": h32(id),
        "number": number(s, chain_exec::numbers::kind::ENTRY, id)?,
        "legacyId": legacy.get(id).map(uuid_text),
        "decisionId": h32(&e.decision_id),
        "author": h32(&e.author),
        "version": e.version,
        "origin": origin_name(e.origin),
        "manifestHash": h32(&e.manifest_hash),
        "contentCid": h(&e.content_cid),
        "status": entry_status(e.status),
        "total": e.total.to_string(),
        "integral": e.integral.to_string(),
        "tLast": e.t_last,
        "lastIncrease": { "time": e.last_increase_time, "height": e.last_increase_height, "index": e.last_increase_index },
        "history": { "first": e.history_first, "next": e.history_next },
        "listIndex": e.list_index,
        "createdMs": e.created_ms,
        "resultTime": e.result_time,
        "rank": e.rank,
    }))
}

fn result_json(id: &B32, d_ms: u64, r: &ResultRecord) -> J {
    let winners: Vec<J> = r
        .winners
        .iter()
        .map(|w| {
            json!({
                "entryId": h32(&w.entry_id),
                "rank": w.rank,
                "score": w.score.to_string(),
                "lastIncrease": { "time": w.last_increase_time, "height": w.last_increase_height, "index": w.last_increase_index },
            })
        })
        .collect();
    json!({
        "id": h32(id),
        "resultTime": d_ms,
        "occurrence": r.occurrence,
        "status": result_status(r.status),
        "pauseId": r.pause_id,
        "winners": winners,
        "outcomeHash": opt_word(&r.outcome_hash),
        "settledHeight": r.settled_height,
        "stage": stage_name(r.stage),
        "next": r.next,
        "origin": origin_name(r.origin),
    })
}

fn poll_json(s: &State, legacy: &ObjectLegacy, id: &B32, p: &Poll) -> Result<J, ApiError> {
    let result: Option<ResultRecord> = opt(s, &keys::result(id, p.close_time))?;
    Ok(json!({
        "pollId": h32(id),
        "legacyId": legacy.get(id).map(uuid_text),
        "waveId": h32(&p.wave_id),
        "optionsHash": h32(&p.options_hash),
        "optionCount": p.option_count,
        "maxChoices": p.max_choices,
        "closeTime": p.close_time,
        "snapshotDay": p.snapshot_day,
        "walletRoot": h32(&p.wallet_root),
        "minTdh": p.min_tdh.to_string(),
        "onlyPosters": p.only_posters,
        "status": open_closed(p.status),
        "ballots": p.ballots,
        "tallies": p.tallies,
        "origin": origin_name(p.origin),
        "result": result.map(|r| result_json(id, p.close_time, &r)),
    }))
}

fn choices(selection: u32) -> Vec<u32> {
    (0..32).filter(|i| (selection >> i) & 1 == 1).collect()
}

fn vote_json(voter: &B32, d: &B32, e: &B32, v: &Vote) -> J {
    json!({
        "voter": h32(voter),
        "decisionId": h32(d),
        "entryId": h32(e),
        "value": v.value.to_string(),
        "updatedHeight": v.updated_height,
        "index": v.index,
    })
}

fn budget_json(b: &VoterBudget) -> J {
    json!({
        "spent": b.spent.to_string(),
        "activeVotes": b.active_votes,
        "walkedHeight": b.walked_height,
        "scanIndex": if b.scan_index == u32::MAX { J::Null } else { json!(b.scan_index) },
        "peak": b.peak.to_string(),
    })
}

fn import_json(s: &State) -> Result<J, ApiError> {
    let i: Option<WavesImport> = opt(s, &keys::waves_import())?;
    Ok(match i {
        None => json!({ "started": false, "completed": false }),
        Some(i) => json!({
            "started": true,
            "fileHash": h32(&i.file_hash),
            "count": i.count,
            "next": i.next,
            "startMs": i.start_ms,
            "doneHeight": i.done_height,
            "completed": i.completed(),
        }),
    })
}

// ------------------------------------------------------------ membership

/// A membership reader for `p` at the read's block time and TDH day.
fn reader<'a>(c: &'a Ctx<'_>, p: B32, none: &'a HeldLists) -> Reader<'a> {
    let tdh: &dyn TdhInputs = match &c.tdh {
        Some(t) => &*t.lists,
        None => none,
    };
    Reader::for_principal(p, c.at.time_ms, 0, tdh, &chain_exec::meter::UNMETERED)
}

fn fail(f: Fail) -> ApiError {
    match f {
        Fail::Stop(ExecError::Input(m)) => ApiError::unavailable(format!(
            "a clause reads the TDH day this state reads, whose lists this node hasn't copied yet ({m}); try again"
        )),
        Fail::Stop(e) => ApiError::from(e),
        Fail::Rule(r) => ApiError::new(500, "state", format!("a membership read was refused: {r}")),
    }
}

/// Whether `p` is an ACTIVE PERSON principal; `None` when no Principal
/// names it.
fn active(s: &State, p: &B32) -> Result<Option<bool>, ApiError> {
    let pr: Option<Principal> = opt(s, &keys::principal(p))?;
    Ok(pr.map(|pr| pr.kind == Principal::PERSON && pr.status == Principal::ACTIVE))
}

/// The relays' rights of `p` in wave `w` (INTERFACES 3.11): read and post
/// group membership, and management.
pub(super) fn rights(c: &Ctx<'_>, w_id: &B32, w: &Wave, p: &B32) -> Result<J, ApiError> {
    let Some(is_active) = active(c.state, p)? else {
        return Err(ApiError::not_found("no identity has that principal id"));
    };
    let open = w.status == wo::wave::OPEN;
    if !is_active {
        return Ok(json!({
            "waveId": h32(w_id), "principalId": h32(p), "active": false, "waveOpen": open,
            "canRead": false, "canPost": false, "isManager": false, "manages": J::Null, "isModerator": false,
        }));
    }
    let none = HeldLists::new();
    let mut r = reader(c, *p, &none);
    let can_read = r.is_member(c.state, &w.read_group, false).map_err(fail)?;
    let in_post = r.is_member(c.state, &w.post_group, false).map_err(fail)?;
    let manages = r.is_manager(c.state, w_id, w).map_err(fail)?;
    let moderates = manages.is_some() || r.is_moderator(c.state, w_id, w).map_err(fail)?;
    Ok(json!({
        "waveId": h32(w_id),
        "principalId": h32(p),
        "active": true,
        "waveOpen": open,
        "canRead": can_read,
        "canPost": open && in_post,
        "isManager": manages.is_some(),
        "manages": manages.map(|m| match m {
            Manage::Controller => "controller",
            Manage::Admin => "admin",
            Manage::AdminGroup => "admin_group",
            Manage::Expiring(_) => "expiring",
        }),
        "isModerator": moderates,
    }))
}

// ------------------------------------------------------------ curation

/// A curation (P61 "Curation"): its wave, curators, document and place,
/// whether it is open, and how many entries it holds.
fn curation_json(id: &B32, q: &Curation) -> J {
    json!({
        "curationId": h32(id),
        "waveId": h32(&q.wave_id),
        "version": q.version,
        "curators": gref(&q.curators),
        "metadataCid": h(&q.metadata_cid),
        "orderKey": h(&q.order_key),
        "status": open_closed(q.status),
        "entryCount": q.entry_count,
        "origin": origin_name(q.origin),
    })
}

/// What `p` may do to curation `q_id`: set its entries (`isCurator`) and
/// replace or close it (`isManager` of its wave), each only while the
/// curation and its wave are open, as the handlers check.
fn curation_rights(c: &Ctx<'_>, q_id: &B32, q: &Curation, p: &B32) -> Result<J, ApiError> {
    let Some(is_active) = active(c.state, p)? else {
        return Err(ApiError::not_found("no identity has that principal id"));
    };
    let w = need_wave(c.state, &q.wave_id)?;
    let open = q.status == cu::status::OPEN && w.status == wo::wave::OPEN;
    let (curates, manages) = if is_active {
        let none = HeldLists::new();
        let mut r = reader(c, *p, &none);
        let curates = chain_exec::handlers::curation::is_curator(&mut r, c.state, q).map_err(fail)?;
        (curates, r.is_manager(c.state, &q.wave_id, &w).map_err(fail)?.is_some())
    } else {
        (false, false)
    };
    Ok(json!({
        "curationId": h32(q_id),
        "principalId": h32(p),
        "active": is_active,
        "open": open,
        "isCurator": curates,
        "isManager": manages,
        "canSetEntries": open && curates,
        "canReplace": open && manages,
    }))
}

// ------------------------------------------------------------ leaderboard

/// One row of a decision's live leaderboard: the entry, its score by the
/// native rules at `at`, and the record it was scored from.
struct Scored {
    id: B32,
    e: Entry,
    w: score::Winner,
}

/// Decision `d`'s ACTIVE entries ranked by the native count's rules (P61
/// 1.16): a counted decision (RANK with result times) by each entry's
/// time-weighted score at `D`, the read's block time or the next result
/// time when that came first (from D nothing a count reads changes); any
/// other by its current total. Ties as the count breaks them.
fn leaderboard(c: &Ctx<'_>, d_id: &B32, d: &Decision) -> Result<(u64, bool, Vec<Scored>), ApiError> {
    let s = c.state;
    let counted = dec::counted(d);
    let at =
        if counted && d.status == dec::status::PUBLISHED { c.at.time_ms.min(d.next_result_time) } else { c.at.time_ms };
    let ids = dec::read::active_entries(s, d_id)?;
    let mut rows = Vec::with_capacity(ids.len());
    for id in ids {
        let e: Entry = typed::get(s, &keys::entry(&id))?;
        let sc = if counted {
            // The score at `at` from the entry's history, as the count
            // reads it: a cut the vote scan makes after D, while the
            // decision is due (R1), appends history after D and changes
            // nothing at D.
            count::entry_score(s, &id, &e, at, d.config.time_lock)?.0
        } else {
            e.total
        };
        let w = score::Winner {
            entry_id: id,
            rank: 0,
            score: sc,
            last_increase_time: e.last_increase_time,
            last_increase_height: e.last_increase_height,
            last_increase_index: e.last_increase_index,
        };
        rows.push(Scored { id, e, w });
    }
    rows.sort_by(|a, b| score::rank_order(&a.w, &b.w));
    Ok((at, counted, rows))
}

/// One entry's live score as its decision's leaderboard gives it.
fn live_score(c: &Ctx<'_>, d: &Decision, id: &B32, e: &Entry) -> Result<Option<String>, ApiError> {
    if e.status != dec::entry_status::ACTIVE {
        return Ok(None);
    }
    if !dec::counted(d) {
        return Ok(Some(e.total.to_string()));
    }
    let at = if d.status == dec::status::PUBLISHED { c.at.time_ms.min(d.next_result_time) } else { c.at.time_ms };
    Ok(Some(count::entry_score(c.state, id, e, at, d.config.time_lock)?.0.to_string()))
}

// ------------------------------------------------------------ settlement

/// The most entries one SETTLEMENT_REQUEST can count under `rules`: the
/// largest `maxEntries` whose admission bound fits `maxTxWork`, with the
/// decision's stored live pauses.
fn settle_fit(rules: &chain_tx::rules::Rules, d_id: &B32, live_pauses: u8) -> u16 {
    let sigs = [chain_tx::header::SigEntry {
        role: chain_tx::header::ROLE_SIGNER,
        key_type: 1,
        sig: vec![0; 65],
        proof: Vec::new(),
    }];
    let stored = chain_tx::work::Stored { active_votes: 0, live_pauses: live_pauses.saturating_add(1).min(64) };
    let fits = |n: u16| {
        let op = chain_tx::ops::Op::SettlementRequest(wo::SettlementRequest {
            decision_id: *d_id,
            occurrence: 0,
            max_entries: n,
        });
        chain_tx::work::admission_bound_stored(&op, &sigs, rules, false, &stored)
            .is_some_and(|b| b <= rules.max_tx_work)
    };
    let (mut lo, mut hi) = (0u16, rules.max_active_entries.max(1));
    if fits(hi) {
        return hi;
    }
    // fits(lo) holds (0 counts nothing), fits(hi) doesn't.
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if fits(mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo.max(1)
}

fn settlement(hub: &Hub, c: &Ctx<'_>, d_id: &B32, d: &Decision) -> Result<J, ApiError> {
    let s = c.state;
    let count_rec: Option<ResultRecord> = opt(s, &keys::result(d_id, d.next_result_time))?;
    let rules = hub.views().and_then(|v| v.schedule.rules_at(v.head.at.slot.saturating_add(1)).cloned());
    let fit = rules.as_ref().map(|r| settle_fit(r, d_id, d.live_pauses));
    let due = dec::due(d, c.at.time_ms);
    Ok(json!({
        "decisionId": h32(d_id),
        "counted": dec::counted(d),
        "due": due,
        "status": decision_status(d.status),
        "phase": phase_name(d.phase),
        "occurrence": d.next_occurrence,
        "resultTime": d.next_result_time,
        "activeEntries": d.active_entries,
        "count": count_rec.map(|r| json!({ "status": result_status(r.status), "stage": stage_name(r.stage), "next": r.next })),
        "maxEntriesPerRequest": fit,
        "draft": due.then(|| json!({
            "opType": "SETTLEMENT_REQUEST",
            "principal": J::Null,
            "body": { "decisionId": h32(d_id), "occurrence": d.next_occurrence, "maxEntries": fit.unwrap_or(1) },
        })),
    }))
}

// ------------------------------------------------------------ routes

fn need_wave(s: &State, id: &B32) -> Result<Wave, ApiError> {
    opt::<Wave>(s, &keys::wave(id))?.ok_or_else(|| ApiError::not_found("no wave has that id"))
}

fn need_decision(s: &State, id: &B32) -> Result<Decision, ApiError> {
    opt::<Decision>(s, &keys::decision(id))?.ok_or_else(|| ApiError::not_found("no decision has that id"))
}

fn need_curation(s: &State, id: &B32) -> Result<Curation, ApiError> {
    opt::<Curation>(s, &keys::curation(id))?.ok_or_else(|| ApiError::not_found("no curation has that id"))
}

/// Item `e`'s CurationEntry record in curation `q`. The block's index is
/// built from these records, so an item it holds with no record is a
/// broken index: the read fails rather than return a short page.
fn need_item(s: &State, q: &B32, e: &B32) -> Result<CurationEntry, ApiError> {
    let broken = || ApiError::new(500, "state", "the index holds a curation item with no CurationEntry record");
    opt::<CurationEntry>(s, &keys::curation_entry(q, e))?.ok_or_else(broken)
}

fn need_entry(s: &State, id: &B32) -> Result<Entry, ApiError> {
    opt::<Entry>(s, &keys::entry(id))?.ok_or_else(|| ApiError::not_found("no entry has that id"))
}

fn need_group(s: &State, id: &B32) -> Result<Group, ApiError> {
    opt::<Group>(s, &keys::group(id))?.ok_or_else(|| ApiError::not_found("no group has that id"))
}

/// `GET /v1/identities/{p}/groups`: the groups p is a member of. No family
/// is keyed by member, so a page walks Group (0x0401) in key order from
/// `after`, `limit` groups (at most [`MAX_PAGE`]), and tests each at its
/// current version by isMember from p's side, one `Reader` for the page,
/// as `/v1/groups/{g}/members/{p}` does. A row's `how` is `include` when
/// isMember's include step holds ([`Reader::included`]), else `criteria`
/// (every clause holds). A group whose exclude list names p is left out,
/// as isMember leaves p out of it. A page can hold fewer rows than it
/// walked, or none, with `next` (the last group walked) set while groups
/// remain. An identity that isn't ACTIVE is a member of none (the
/// members route's `active`). The chain holds no group name: `legacyId`
/// is the 6529.io group it was imported from. A member group is read twice
/// over: `included` reads its GroupDef and stored include list again after
/// isMember, a few reads more per row, as isMember stays unchanged.
pub(super) fn identity_groups(hub: &Hub, c: &Ctx<'_>, req: &Request, p: &B32) -> Result<Answer, ApiError> {
    let s = c.state;
    let Some(is_active) = active(s, p)? else { return Err(super::validators::no_identity("that principal id")) };
    let after = after_word(req)?.map(|g| keys::group(&g));
    let limit = limit_of(req, MAX_PAGE)?.min(MAX_PAGE);
    let (rows, more) = if is_active {
        key_page(s, &family::GROUP.to_be_bytes(), after.as_deref(), limit)?
    } else {
        (Vec::new(), None)
    };
    let legacy = hub.waves.legacy(s)?;
    let none = HeldLists::new();
    let mut r = reader(c, *p, &none);
    let mut out = Vec::new();
    for (k, v) in &rows {
        // The reader logs every key it reads; nothing here reads the log.
        r.reads.clear();
        let id = b32_at(k, 2)?;
        let g: Group = decode(family::GROUP, v)?;
        let at = GroupRef { group_id: id, version: g.version };
        if !r.is_member(s, &at, false).map_err(fail)? {
            continue;
        }
        let how = if r.included(s, &at).map_err(fail)? { "include" } else { "criteria" };
        out.push(json!({
            "groupId": h32(&id),
            "legacyId": legacy.get(&id).map(uuid_text),
            "version": g.version,
            "controller": h32(&g.controller),
            "member": true,
            "how": how,
        }));
    }
    let next = more.and_then(|_| rows.last().map(|(k, _)| h(&k[2..34])));
    let data = json!({ "principalId": h32(p), "active": is_active, "groups": out });
    Ok(Answer { data, next: Some(next) })
}

fn need_poll(s: &State, id: &B32) -> Result<Poll, ApiError> {
    opt::<Poll>(s, &keys::poll(id))?.ok_or_else(|| ApiError::not_found("no poll has that id"))
}

fn by_legacy(s: &State, kind: u8, u: &str, what: &str) -> Result<B32, ApiError> {
    legacy_object(s, kind, &uuid_of(u)?)?
        .ok_or_else(|| ApiError::not_found(format!("no {what} was imported from that id")))
}

pub(super) fn by_number_or_404(s: &State, kind: u8, n: &str, what: &str) -> Result<B32, ApiError> {
    let n = n.parse::<u64>().map_err(|_| ApiError::bad(format!("{n}: a number")))?;
    by_number(s, kind, n)?.ok_or_else(|| ApiError::not_found(format!("no {what} has number {n}")))
}

fn version_of(req: &Request) -> Result<Option<u32>, ApiError> {
    req.query("version")
        .filter(|s| !s.is_empty())
        .map(|v| v.parse::<u32>().map_err(|_| ApiError::bad(format!("{v}: a version is a number"))))
        .transpose()
}

/// Answers a row-7 route, or 404 for a path none matches.
pub(super) fn route(hub: &Hub, c: &Ctx<'_>, req: &Request, parts: &[&str]) -> Result<Answer, ApiError> {
    let s = c.state;
    match parts {
        // ---------------------------------------------------- waves
        ["waves"] => {
            let legacy = hub.waves.legacy(s)?;
            let after = after_word(req)?.map(|w| keys::wave(&w));
            let (rows, next) =
                key_page(s, &family::WAVE.to_be_bytes(), after.as_deref(), limit_of(req, 100)?.min(MAX_PAGE))?;
            let out = rows
                .iter()
                .map(|(k, v)| wave_json(s, &legacy, &b32_at(k, 2)?, &decode(family::WAVE, v)?))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(list(out, next.and_then(|_| rows.last().map(|(k, _)| k[2..34].to_vec())).map(|k| h(&k))))
        }
        ["waves", "import"] => Ok(data(import_json(s)?)),
        ["waves", "by-legacy", u] => {
            let id = by_legacy(s, 3, u, "wave")?;
            Ok(data(wave_json(s, &*hub.waves.legacy(s)?, &id, &need_wave(s, &id)?)?))
        }
        ["waves", "by-number", n] => {
            let id = by_number_or_404(s, chain_exec::numbers::kind::WAVE, n, "wave")?;
            Ok(data(wave_json(s, &*hub.waves.legacy(s)?, &id, &need_wave(s, &id)?)?))
        }
        ["waves", "rep", "by-rater", p] => {
            // Rating[rater, 3, targetKind 2, wave, category].
            let p = need_word(p, "a principal id")?;
            let prefix = KeyBuilder::new(family::RATING).b32(&p).u8(MATTER_WAVE_REP).build();
            let (rows, next) = key_page(s, &prefix, after_key(req)?.as_deref(), limit_of(req, 500)?)?;
            let mut out = Vec::with_capacity(rows.len());
            for (k, v) in &rows {
                let (wave, category) = (b32_at(k, 36)?, b32_at(k, 68)?);
                let r: Rating = decode(family::RATING, v)?;
                out.push(json!({
                    "rater": h32(&p),
                    "waveId": h32(&wave),
                    "category": reads::category_json(s, &category)?,
                    "value": r.value,
                    "updatedHeight": r.updated_height,
                    "viaGrant": opt_word(&r.via_grant),
                }));
            }
            Ok(list(out, next))
        }
        ["waves", w] => {
            let id = need_word(w, "a wave id")?;
            Ok(data(wave_json(s, &*hub.waves.legacy(s)?, &id, &need_wave(s, &id)?)?))
        }
        ["waves", w, "rights", p] => {
            let id = need_word(w, "a wave id")?;
            let p = need_word(p, "a principal id")?;
            Ok(data(rights(c, &id, &need_wave(s, &id)?, &p)?))
        }
        ["waves", w, "policies"] => {
            let id = need_word(w, "a wave id")?;
            let wave = need_wave(s, &id)?;
            let mut out = Vec::new();
            for v in 1..=wave.policy_version {
                if let Some(p) = opt::<WavePolicy>(s, &keys::wave_policy(&id, v))? {
                    out.push(wave_policy_json(v, &p));
                }
            }
            Ok(data(json!(out)))
        }
        ["waves", w, "roles"] => {
            // RoleGrant[scopeId, role, principal].
            let id = need_word(w, "a wave id")?;
            need_wave(s, &id)?;
            let mut prefix = KeyBuilder::new(family::ROLE_GRANT).b32(&id);
            if let Some(r) = req.query("role").filter(|r| !r.is_empty()) {
                prefix = prefix.u8(role_of(r).ok_or_else(|| ApiError::bad("role: admin, moderator or curator"))?);
            }
            let (rows, next) = key_page(s, &prefix.build(), after_key(req)?.as_deref(), limit_of(req, 500)?)?;
            let mut out = Vec::with_capacity(rows.len());
            for (k, v) in &rows {
                let g: RoleGrant = decode(family::ROLE_GRANT, v)?;
                out.push(json!({
                    "role": role_name(*k.get(34).unwrap_or(&0)),
                    "principalId": h32(&b32_at(k, 35)?),
                    "version": g.version,
                    "grantedBy": h32(&g.granted_by),
                    "expiresAt": g.expires_at,
                    "live": g.expires_at == 0 || c.at.time_ms < g.expires_at,
                }));
            }
            Ok(list(out, next))
        }
        ["waves", w, "moderation"] => {
            // Moderation[scopeId, subjectId].
            let id = need_word(w, "a wave id")?;
            let prefix = KeyBuilder::new(family::MODERATION).b32(&id).build();
            let (rows, next) = key_page(s, &prefix, after_key(req)?.as_deref(), limit_of(req, 500)?)?;
            let mut out = Vec::with_capacity(rows.len());
            for (k, v) in &rows {
                let m: Moderation = decode(family::MODERATION, v)?;
                out.push(json!({
                    "subjectId": h32(&b32_at(k, 34)?),
                    "action": if m.action == wo::wave::DISQUALIFY { "disqualify" } else { "unknown" },
                    "version": m.version,
                    "policyVersion": m.policy_version,
                    "until": m.until,
                    "decidedBy": h32(&m.decided_by),
                    "reasonHash": h32(&m.reason_hash),
                }));
            }
            Ok(list(out, next))
        }
        ["waves", w, "decisions"] => {
            let id = need_word(w, "a wave id")?;
            let ix = hub.waves.index(c)?;
            let ids = ix.decisions_by_wave.get(&id).map_or(&[][..], Vec::as_slice);
            let (page, next) = page_ids(ids, after_word(req)?.as_ref(), limit_of(req, 100)?);
            let legacy = hub.waves.legacy(s)?;
            let out = page
                .iter()
                .map(|d| decision_json(c, &legacy, d, &need_decision(s, d)?))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(list(out, next))
        }
        ["waves", w, "polls"] => {
            let id = need_word(w, "a wave id")?;
            let ix = hub.waves.index(c)?;
            let ids = ix.polls_by_wave.get(&id).map_or(&[][..], Vec::as_slice);
            let (page, next) = page_ids(ids, after_word(req)?.as_ref(), limit_of(req, 100)?);
            let legacy = hub.waves.legacy(s)?;
            let out =
                page.iter().map(|q| poll_json(s, &legacy, q, &need_poll(s, q)?)).collect::<Result<Vec<_>, _>>()?;
            Ok(list(out, next))
        }
        ["waves", w, "rep"] => {
            // RatingTotal[2, wave, 3, category]: each category and ALL.
            let id = need_word(w, "a wave id")?;
            let prefix = KeyBuilder::new(family::RATING_TOTAL).u8(TARGET_WAVE).b32(&id).u8(MATTER_WAVE_REP).build();
            let mut out = Vec::new();
            scan_all(s, &prefix, |k, v| {
                let t: RatingTotal = decode(family::RATING_TOTAL, v)?;
                out.push(json!({
                    "category": reads::category_json(s, &b32_at(k, 36)?)?,
                    "total": t.sum.to_string(),
                    "raters": t.raters,
                }));
                Ok(())
            })?;
            Ok(data(json!(out)))
        }
        ["waves", w, "rep", "ratings"] => {
            // RatingByTarget[2, wave, 3, category, rater].
            let id = need_word(w, "a wave id")?;
            let prefix = KeyBuilder::new(family::RATING_BY_TARGET).u8(TARGET_WAVE).b32(&id).u8(MATTER_WAVE_REP).build();
            let (rows, next) = key_page(s, &prefix, after_key(req)?.as_deref(), limit_of(req, 500)?)?;
            let mut out = Vec::with_capacity(rows.len());
            for (k, _) in &rows {
                let (category, rater) = (b32_at(k, 36)?, b32_at(k, 68)?);
                let r: Rating = typed::get(s, &keys::rating(&rater, MATTER_WAVE_REP, TARGET_WAVE, &id, &category))?;
                out.push(json!({
                    "rater": h32(&rater),
                    "waveId": h32(&id),
                    "category": reads::category_json(s, &category)?,
                    "value": r.value,
                    "updatedHeight": r.updated_height,
                    "viaGrant": opt_word(&r.via_grant),
                }));
            }
            Ok(list(out, next))
        }
        // ---------------------------------------------------- curation
        ["waves", w, "curations"] => {
            let id = need_word(w, "a wave id")?;
            let ix = hub.waves.index(c)?;
            let ids = ix.curations_by_wave.get(&id).map_or(&[][..], Vec::as_slice);
            let (page, next) = page_placed(ids, |q| *q, after_word(req)?.as_ref(), limit_of(req, 100)?)?;
            let mut out = Vec::with_capacity(page.len());
            for q in page {
                out.push(curation_json(q, &need_curation(s, q)?));
            }
            Ok(list(out, next))
        }
        ["curations", q] => {
            let id = need_word(q, "a curation id")?;
            Ok(data(curation_json(&id, &need_curation(s, &id)?)))
        }
        ["curations", q, "entries"] => {
            // Each entry with its record's status now, which may have left
            // ACTIVE since it was added; null for none. An entry its author
            // edited names the entry that replaced it (EntryEditedTo, rule
            // version 17's submission edits), so apps can show the new
            // version; `editedTo` is null for every other.
            let id = need_word(q, "a curation id")?;
            need_curation(s, &id)?;
            let ix = hub.waves.index(c)?;
            let items = ix.entries_by_curation.get(&id).map_or(&[][..], Vec::as_slice);
            let (page, next) = page_placed(items, |e| *e, after_word(req)?.as_ref(), limit_of(req, 100)?)?;
            let mut out = Vec::with_capacity(page.len());
            for item in page {
                let e = need_item(s, &id, item)?;
                let status = opt::<Entry>(s, &keys::entry(item))?.map(|x| entry_status(x.status));
                let edited_to = opt::<typed::EntryEditedTo>(s, &keys::entry_edited_to(item))?.map(|x| h32(&x.next));
                out.push(json!({
                    "curationId": h32(&id),
                    "entryId": h32(item),
                    "orderKey": h(&e.order_key),
                    "version": e.version,
                    "entryStatus": status,
                    "editedTo": edited_to,
                }));
            }
            Ok(list(out, next))
        }
        ["curations", q, "rights", p] => {
            let id = need_word(q, "a curation id")?;
            let p = need_word(p, "a principal id")?;
            Ok(data(curation_rights(c, &id, &need_curation(s, &id)?, &p)?))
        }
        // ---------------------------------------------------- groups
        ["groups"] => {
            let legacy = hub.waves.legacy(s)?;
            let after = after_word(req)?.map(|g| keys::group(&g));
            let (rows, next) =
                key_page(s, &family::GROUP.to_be_bytes(), after.as_deref(), limit_of(req, 100)?.min(MAX_PAGE))?;
            let out = rows
                .iter()
                .map(|(k, v)| group_json(s, &legacy, &b32_at(k, 2)?, &decode(family::GROUP, v)?))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(list(out, next.and_then(|_| rows.last().map(|(k, _)| h(&k[2..34])))))
        }
        ["groups", "by-legacy", u] => {
            let id = by_legacy(s, 2, u, "group")?;
            Ok(data(group_json(s, &*hub.waves.legacy(s)?, &id, &need_group(s, &id)?)?))
        }
        ["groups", g] => {
            let id = need_word(g, "a group id")?;
            Ok(data(group_json(s, &*hub.waves.legacy(s)?, &id, &need_group(s, &id)?)?))
        }
        ["groups", g, "versions"] => {
            let id = need_word(g, "a group id")?;
            let group = need_group(s, &id)?;
            let mut out = Vec::with_capacity(group.version as usize);
            for v in 1..=group.version {
                if let Some(d) = opt::<GroupDef>(s, &keys::group_def(&id, v))? {
                    out.push(group_def_json(s, v, &d)?);
                }
            }
            Ok(data(json!(out)))
        }
        ["groups", g, "versions", v] => {
            let id = need_word(g, "a group id")?;
            let v = v.parse::<u32>().map_err(|_| ApiError::bad(format!("{v}: a version is a number")))?;
            let d = opt::<GroupDef>(s, &keys::group_def(&id, v))?
                .ok_or_else(|| ApiError::not_found(format!("the group has no version {v}")))?;
            Ok(data(group_def_json(s, v, &d)?))
        }
        ["groups", g, "members"] => {
            // The stored lists: GroupMember[groupId, version, list, kind, value].
            let id = need_word(g, "a group id")?;
            let group = need_group(s, &id)?;
            let v = version_of(req)?.unwrap_or(group.version);
            let mut prefix = KeyBuilder::new(family::GROUP_MEMBER).b32(&id).u32(v);
            match req.query("list").filter(|l| !l.is_empty()) {
                None => {}
                Some("include") => prefix = prefix.u8(wo::group::INCLUDE),
                Some("exclude") => prefix = prefix.u8(wo::group::EXCLUDE),
                Some(o) => return Err(ApiError::bad(format!("{o}: list is include or exclude"))),
            }
            let (rows, next) = key_page(s, &prefix.build(), after_key(req)?.as_deref(), limit_of(req, 500)?)?;
            let mut out = Vec::with_capacity(rows.len());
            for (k, _) in &rows {
                let (list_byte, kind) = (*k.get(38).unwrap_or(&0), *k.get(39).unwrap_or(&0));
                let mut m = member_json(&Member { kind, value: b32_at(k, 40)? });
                m["list"] = json!(list_name(list_byte));
                out.push(m);
            }
            let mut a = list(out, next);
            a.data = json!({ "version": v, "members": a.data });
            Ok(a)
        }
        ["groups", g, "members", p] => {
            // isMember at the read, from p's side, at `version` (0, the
            // default, follows the group's current one).
            let id = need_word(g, "a group id")?;
            let p = need_word(p, "a principal id")?;
            let group = need_group(s, &id)?;
            let v = version_of(req)?.unwrap_or(0);
            if v > group.version {
                return Err(ApiError::not_found(format!("the group has no version {v}")));
            }
            let is_active = active(s, &p)?.ok_or_else(|| ApiError::not_found("no identity has that principal id"))?;
            let member = if is_active {
                let none = HeldLists::new();
                reader(c, p, &none).is_member(s, &GroupRef { group_id: id, version: v }, false).map_err(fail)?
            } else {
                false
            };
            Ok(data(json!({
                "groupId": h32(&id),
                "version": if v == 0 { group.version } else { v },
                "principalId": h32(&p),
                "active": is_active,
                "member": member,
            })))
        }
        // ---------------------------------------------------- decisions
        ["decisions"] => {
            let legacy = hub.waves.legacy(s)?;
            let after = after_word(req)?.map(|d| keys::decision(&d));
            let (rows, next) =
                key_page(s, &family::DECISION.to_be_bytes(), after.as_deref(), limit_of(req, 100)?.min(MAX_PAGE))?;
            let out = rows
                .iter()
                .map(|(k, v)| decision_json(c, &legacy, &b32_at(k, 2)?, &decode(family::DECISION, v)?))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(list(out, next.and_then(|_| rows.last().map(|(k, _)| h(&k[2..34])))))
        }
        ["decisions", which @ ("due" | "upcoming")] => {
            // Counted decisions whose next result is due at the read's
            // block time (`due`), or every counted, live one by its next
            // result time (`upcoming`, `until` in ms): what a settlement
            // sender polls.
            let until = req
                .query("until")
                .filter(|u| !u.is_empty())
                .map(|u| u.parse::<u64>().map_err(|_| ApiError::bad(format!("{u}: until is a time in ms"))))
                .transpose()?
                .unwrap_or(u64::MAX);
            let mut live: Vec<(u64, B32, Decision)> = Vec::new();
            scan_all(s, &family::DECISION.to_be_bytes(), |k, v| {
                let d: Decision = decode(family::DECISION, v)?;
                let open = d.status == dec::status::PUBLISHED
                    || (d.status == dec::status::ARCHIVED && d.phase == dec::phase::SETTLING);
                let pick = if *which == "due" { dec::due(&d, c.at.time_ms) } else { open && dec::counted(&d) };
                if pick && d.next_result_time <= until {
                    live.push((d.next_result_time, b32_at(k, 2)?, d));
                }
                Ok(())
            })?;
            live.sort_by_key(|x| (x.0, x.1));
            let limit = limit_of(req, 100)?.clamp(1, MAX_PAGE);
            let out =
                live.iter().take(limit).map(|(_, id, d)| settlement(hub, c, id, d)).collect::<Result<Vec<_>, _>>()?;
            Ok(data(json!({ "at": c.at.time_ms, "count": live.len(), "decisions": out })))
        }
        ["decisions", "by-legacy", u] => {
            let id = by_legacy(s, 4, u, "decision")?;
            Ok(data(decision_json(c, &*hub.waves.legacy(s)?, &id, &need_decision(s, &id)?)?))
        }
        ["decisions", "by-number", n] => {
            let id = by_number_or_404(s, chain_exec::numbers::kind::DECISION, n, "decision")?;
            Ok(data(decision_json(c, &*hub.waves.legacy(s)?, &id, &need_decision(s, &id)?)?))
        }
        ["decisions", d] => {
            let id = need_word(d, "a decision id")?;
            Ok(data(decision_json(c, &*hub.waves.legacy(s)?, &id, &need_decision(s, &id)?)?))
        }
        ["decisions", d, "policies"] => {
            let id = need_word(d, "a decision id")?;
            let dd = need_decision(s, &id)?;
            let mut out = Vec::new();
            for v in 1..=dd.config_version {
                if let Some(p) = opt::<DecisionPolicy>(s, &keys::decision_policy(&id, v))? {
                    out.push(decision_policy_json(v, &p));
                }
            }
            Ok(data(json!(out)))
        }
        ["decisions", d, "pauses"] => {
            // Every Pause[decisionId, pauseId], each marked live when
            // PauseAt lists it.
            let id = need_word(d, "a decision id")?;
            let dd = need_decision(s, &id)?;
            let mut live = Vec::with_capacity(usize::from(dd.live_pauses));
            for i in 0..u32::from(dd.live_pauses) {
                if let Some(p) = opt::<PauseAt>(s, &keys::pause_at(&id, i))? {
                    live.push(p.pause_id);
                }
            }
            let mut out = Vec::new();
            scan_all(s, &KeyBuilder::new(family::PAUSE).b32(&id).build(), |k, v| {
                let p: Pause = decode(family::PAUSE, v)?;
                let pause_id = u32_at(k, 34)?;
                out.push(json!({
                    "pauseId": pause_id,
                    "start": p.start,
                    "end": p.end,
                    "reason": p.reason,
                    "version": p.version,
                    "status": match p.status { 1 => "active", 2 => "removed", _ => "unknown" },
                    "live": live.contains(&pause_id),
                }));
                Ok(())
            })?;
            Ok(data(json!({ "livePauses": dd.live_pauses, "pauseSeq": dd.pause_seq, "pauses": out })))
        }
        ["decisions", d, "entries"] => {
            let id = need_word(d, "a decision id")?;
            let dd = need_decision(s, &id)?;
            let legacy = hub.waves.legacy(s)?;
            let limit = limit_of(req, 100)?.clamp(1, MAX_PAGE);
            match req.query("status").filter(|x| !x.is_empty()) {
                // The ACTIVE entries in DecisionEntryAt's order; the cursor
                // is a place in it.
                Some("active") => {
                    let start = match req.query("after").filter(|a| !a.is_empty()) {
                        None => 0,
                        Some(a) => a.parse::<u32>().map_err(|_| ApiError::bad("after is a cursor a page gave"))?,
                    };
                    let end = dd.active_entries.min(start.saturating_add(limit as u32));
                    let mut out = Vec::new();
                    for i in start..end {
                        let at: DecisionEntryAt = typed::get(s, &keys::decision_entry_at(&id, i))?;
                        out.push(entry_json(s, &legacy, &at.entry_id, &need_entry(s, &at.entry_id)?)?);
                    }
                    Ok(list(out, (end < dd.active_entries).then(|| end.to_string())))
                }
                None | Some("all") => {
                    let ix = hub.waves.index(c)?;
                    let ids = ix.entries_by_decision.get(&id).map_or(&[][..], Vec::as_slice);
                    let (page, next) = page_ids(ids, after_word(req)?.as_ref(), limit);
                    let out = page
                        .iter()
                        .map(|e| entry_json(s, &legacy, e, &need_entry(s, e)?))
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(list(out, next))
                }
                Some(o) => Err(ApiError::bad(format!("{o}: status is active or all"))),
            }
        }
        ["decisions", d, "leaderboard"] => {
            let id = need_word(d, "a decision id")?;
            let dd = need_decision(s, &id)?;
            let limit = limit_of(req, 100)?.clamp(1, MAX_BOARD);
            let (at, counted, rows) = leaderboard(c, &id, &dd)?;
            let legacy = hub.waves.legacy(s)?;
            let out: Vec<J> = rows
                .iter()
                .take(limit)
                .enumerate()
                .map(|(i, r)| {
                    json!({
                        "rank": i + 1,
                        "entryId": h32(&r.id),
                        "legacyId": legacy.get(&r.id).map(uuid_text),
                        "author": h32(&r.e.author),
                        "score": r.w.score.to_string(),
                        "total": r.e.total.to_string(),
                        "lastIncrease": { "time": r.w.last_increase_time, "height": r.w.last_increase_height, "index": r.w.last_increase_index },
                        "createdMs": r.e.created_ms,
                    })
                })
                .collect();
            Ok(data(json!({
                "decisionId": h32(&id),
                "scoredAt": at,
                "by": if counted { "time_weighted_score" } else { "total" },
                "timeLock": dd.config.time_lock,
                "winnersPerResult": dd.config.winners_per_result,
                "nextResultTime": dd.next_result_time,
                "count": rows.len(),
                "rows": out,
            })))
        }
        ["decisions", d, "results"] => {
            // Result[decisionId, D], ascending by D.
            let id = need_word(d, "a decision id")?;
            let prefix = KeyBuilder::new(family::RESULT).b32(&id).build();
            let (rows, next) = key_page(s, &prefix, after_key(req)?.as_deref(), limit_of(req, 100)?)?;
            let out = rows
                .iter()
                .map(|(k, v)| Ok(result_json(&id, u64_at(k, 34)?, &decode(family::RESULT, v)?)))
                .collect::<Result<Vec<_>, ApiError>>()?;
            Ok(list(out, next))
        }
        ["decisions", d, "results", t] => {
            let id = need_word(d, "a decision id")?;
            let t = t.parse::<u64>().map_err(|_| ApiError::bad(format!("{t}: a result time in ms")))?;
            let r = opt::<ResultRecord>(s, &keys::result(&id, t))?
                .ok_or_else(|| ApiError::not_found("no result at that time"))?;
            Ok(data(result_json(&id, t, &r)))
        }
        ["decisions", d, "settlement"] => {
            let id = need_word(d, "a decision id")?;
            Ok(data(settlement(hub, c, &id, &need_decision(s, &id)?)?))
        }
        ["decisions", d, "voters", p] => {
            let id = need_word(d, "a decision id")?;
            let p = need_word(p, "a principal id")?;
            let b: Option<VoterBudget> = opt(s, &keys::voter_budget(&p, &id))?;
            let votes = dec::read::votes_of(s, &p, &id)?;
            Ok(data(json!({
                "decisionId": h32(&id),
                "voter": h32(&p),
                "budget": b.as_ref().map(budget_json),
                "votes": votes.iter().map(|v| json!({
                    "entryId": h32(&v.entry_id), "value": v.value.to_string(), "updatedHeight": v.updated_height,
                })).collect::<Vec<_>>(),
            })))
        }
        // ---------------------------------------------------- entries
        ["entries", "by-legacy", u] => {
            let id = by_legacy(s, 5, u, "entry")?;
            entry_answer(c, hub, &id)
        }
        ["entries", "by-number", n] => {
            let id = by_number_or_404(s, chain_exec::numbers::kind::ENTRY, n, "entry")?;
            entry_answer(c, hub, &id)
        }
        ["entries", "by-author", p] => {
            let p = need_word(p, "a principal id")?;
            let ix = hub.waves.index(c)?;
            let ids = ix.entries_by_author.get(&p).map_or(&[][..], Vec::as_slice);
            let (page, next) = page_ids(ids, after_word(req)?.as_ref(), limit_of(req, 100)?);
            let legacy = hub.waves.legacy(s)?;
            let out =
                page.iter().map(|e| entry_json(s, &legacy, e, &need_entry(s, e)?)).collect::<Result<Vec<_>, _>>()?;
            Ok(list(out, next))
        }
        ["entries", e] => entry_answer(c, hub, &need_word(e, "an entry id")?),
        ["entries", e, "votes"] => {
            let id = need_word(e, "an entry id")?;
            let en = need_entry(s, &id)?;
            let ix = hub.waves.index(c)?;
            let voters = ix.voters_by_entry.get(&id).map_or(&[][..], Vec::as_slice);
            let (page, next) = page_ids(voters, after_word(req)?.as_ref(), limit_of(req, 500)?);
            let mut out = Vec::with_capacity(page.len());
            for voter in page {
                if let Some(v) = opt::<Vote>(s, &keys::vote(voter, &en.decision_id, &id))? {
                    out.push(vote_json(voter, &en.decision_id, &id, &v));
                }
            }
            Ok(list(out, next))
        }
        ["entries", e, "history"] => {
            // EntryHistory[entryId, seq] for seq in [historyFirst, historyNext).
            let id = need_word(e, "an entry id")?;
            let en = need_entry(s, &id)?;
            let limit = limit_of(req, 500)?.clamp(1, MAX_PAGE) as u32;
            let start = match req.query("after").filter(|a| !a.is_empty()) {
                None => en.history_first,
                Some(a) => {
                    a.parse::<u32>().map_err(|_| ApiError::bad("after is a cursor a page gave"))?.saturating_add(1)
                }
            }
            .max(en.history_first);
            let end = en.history_next.min(start.saturating_add(limit));
            let mut out = Vec::new();
            for seq in start..end {
                let r: EntryHistory = typed::get(s, &keys::entry_history(&id, seq))?;
                out.push(json!({
                    "seq": seq, "t": r.t, "totalAfter": r.total_after.to_string(), "integralAt": r.integral_at.to_string(),
                }));
            }
            Ok(list(out, (end < en.history_next && end > start).then(|| (end - 1).to_string())))
        }
        // ---------------------------------------------------- votes
        ["votes", "by-voter", p] => {
            // Vote[voter, decisionId, entryId]; `decision` narrows it.
            let p = need_word(p, "a principal id")?;
            let mut prefix = KeyBuilder::new(family::VOTE).b32(&p);
            if let Some(d) = req.query("decision").filter(|d| !d.is_empty()) {
                prefix = prefix.b32(&need_word(d, "decision")?);
            }
            let (rows, next) = key_page(s, &prefix.build(), after_key(req)?.as_deref(), limit_of(req, 500)?)?;
            let out = rows
                .iter()
                .map(|(k, v)| Ok(vote_json(&p, &b32_at(k, 34)?, &b32_at(k, 66)?, &decode(family::VOTE, v)?)))
                .collect::<Result<Vec<_>, ApiError>>()?;
            Ok(list(out, next))
        }
        // ---------------------------------------------------- polls
        ["polls", "by-legacy", u] => {
            let id = by_legacy(s, 6, u, "poll")?;
            Ok(data(poll_json(s, &*hub.waves.legacy(s)?, &id, &need_poll(s, &id)?)?))
        }
        ["polls", q] => {
            let id = need_word(q, "a poll id")?;
            Ok(data(poll_json(s, &*hub.waves.legacy(s)?, &id, &need_poll(s, &id)?)?))
        }
        ["polls", q, "ballots"] => {
            // PollBallot[pollId, cid]: one ballot a TDH cluster.
            let id = need_word(q, "a poll id")?;
            need_poll(s, &id)?;
            let prefix = KeyBuilder::new(family::POLL_BALLOT).b32(&id).build();
            let (rows, next) = key_page(s, &prefix, after_key(req)?.as_deref(), limit_of(req, 500)?)?;
            let out = rows
                .iter()
                .map(|(k, v)| {
                    let b: PollBallot = decode(family::POLL_BALLOT, v)?;
                    Ok(json!({
                        "cid": h32(&b32_at(k, 34)?),
                        "selection": b.selection,
                        "choices": choices(b.selection),
                        "version": b.version,
                    }))
                })
                .collect::<Result<Vec<_>, ApiError>>()?;
            Ok(list(out, next))
        }
        // ---------------------------------------------------- legacy ids
        ["legacy", kind, u] => {
            let k = legacy_kind_of(kind).ok_or_else(|| {
                ApiError::bad(format!("{kind}: a kind is profile, group, wave, decision, entry or poll"))
            })?;
            let uuid = uuid_of(u)?;
            let id =
                legacy_object(s, k, &uuid)?.ok_or_else(|| ApiError::not_found("nothing was imported from that id"))?;
            Ok(data(
                json!({ "kind": legacy_kind_name(k), "kindCode": k, "legacyId": uuid_text(&uuid), "objectId": h32(&id) }),
            ))
        }
        _ => Err(ApiError::not_found("no such route")),
    }
}

/// An entry with its live score (its decision's leaderboard's).
fn entry_answer(c: &Ctx<'_>, hub: &Hub, id: &B32) -> Result<Answer, ApiError> {
    let s = c.state;
    let e = need_entry(s, id)?;
    let d = need_decision(s, &e.decision_id)?;
    let mut j = entry_json(s, &*hub.waves.legacy(s)?, id, &e)?;
    j["score"] = live_score(c, &d, id, &e)?.map_or(J::Null, J::String);
    Ok(data(j))
}

/// What the routes of this module give a block height, for `/v1/blocks`:
/// its slot, time and the finalized block's root.
pub fn block_json(height: u64, slot: u64, time_ms: u64, root: &B32) -> J {
    json!({ "height": height, "slot": slot, "time": time_ms, "root": h32(root) })
}
