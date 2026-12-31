//! A decision's lifecycle and its pauses (P61 1.16; P40 8.1, 8.2, 8.3,
//! 8.7, 8.8): DECISION_CREATE (0x0610), DECISION_OPEN (0x0603),
//! DECISION_ARCHIVE (0x0611), WAVE_PAUSE_SET (0x0601), WAVE_PAUSE_REMOVE
//! (0x0602), and WAVE_POLICY_REPLACE's checks 5 to 12 and effects at
//! decision scope, which 1.15's handler calls after its checks 1 to 4.
//!
//! Each is signed by a bound wallet of p (step 5's wallet-only list), and a
//! decision's manager is its wave's: `isManager(Wave[d.waveId], p)`
//! (1.15), asked of the transaction's membership reader (`waves::Reader`)
//! at the check that needs it, its reads charged as they are made.
//!
//! | Operation | Check, in order | On failure |
//! | --- | --- | --- |
//! | DECISION_CREATE | the wave exists; OPEN; `isManager`; its version | 0x1002, 0x2501, 0x1004 field 1; 0x1001 field 2 |
//! | DECISION_CREATE | `Wave.decisions` below `maxDecisionsPerWave` | 0x2505, 0 |
//! | DECISION_CREATE | each non-zero GroupRef resolves | 0x2401 field 3 or 4 |
//! | DECISION_CREATE | REP credit: the Category; a creditor's Principal | 0x2703, 0x100F field 6, item 3 or 4 |
//! | DECISION_OPEN | exists; its wave OPEN; `isManager` | 0x1002, 0x2501, 0x1004 field 1 |
//! | DECISION_OPEN | `configVersion`; DRAFT; `firstResult` 0 or after tau | 0x1001 field 2; 0x2607, 0x260F field 1 |
//! | DECISION_ARCHIVE | exists; `isManager`; `configVersion` | 0x1002, 0x1004 field 1; 0x1001 field 2 |
//! | DECISION_ARCHIVE | DRAFT, PUBLISHED or ENDED; past DRAFT, p is the wave's controller; designation NONE | 0x2606, 0x1004, 0x2503 field 1 |
//! | WAVE_PAUSE_SET | exists; `isManager`; DRAFT or PUBLISHED and counted | 0x1002, 0x1004, 0x2606 field 1 |
//! | WAVE_PAUSE_SET | `configVersion`; not due | 0x1001 field 2; 0x2601 field 1 |
//! | WAVE_PAUSE_SET, add | `start` at or after tau; pauses not ended below `maxLivePauses` | 0x2610 field 5; 0x2613, 0 |
//! | WAVE_PAUSE_SET, change | the Pause ACTIVE; its version; `start` kept; not ended; new `end` 0 or at or after tau | 0x1002 field 3; 0x1001 field 4; 0x2612 field 5; 0x2611 field 3; 0x2610 field 6 |
//! | WAVE_PAUSE_REMOVE | exists; `isManager`; the Pause ACTIVE; its version | 0x1002, 0x1004 field 1; 0x1002 field 2; 0x1001 field 3 |
//! | WAVE_PAUSE_REMOVE | not due; not ended | 0x2601 field 1; 0x2611 field 2 |
//!
//! WAVE_POLICY_REPLACE at decision scope: the Decision in this wave
//! (0x1002 field 3); `configVersion` (0x1001 field 4); DRAFT or PUBLISHED
//! (0x2606 field 3); not due (0x2601 field 3); every fixed config field
//! unchanged (0x100B field 12, item k, the first); `perEntryCap` not
//! lowered (0x2502 field 12, item 9); then check 11's resolves (0x2401
//! field 9 or 10; 0x2703, 0x100F field 12, item 3 or 4) and check 12's
//! change (0x100C).
//!
//! **Work** (5.4, rule version 7's prices): each operation's base, plus
//! `isManager` as it reads, plus 3,700 per PauseAt entry a pause operation
//! reads (an add all of them, a change up to its own, a removal up to its
//! own and the last when it moves). WAVE_POLICY_REPLACE adds 3,700 for
//! each non-zero GroupRef, the Category and a creditor it reads.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{B32, ZERO32};
use chain_tx::ids;
use chain_tx::wave_ops::{
    self as wo, DecisionArchive, DecisionConfig, DecisionCreate, DecisionOpen, GroupRef, WavePauseRemove, WavePauseSet,
    WavePolicyReplace,
};

use super::Cx;
use crate::decisions::{self as dec, pauses, phase, status, CREDIT_REP, NATIVE};
use crate::error::{ExecError, Fail};
use crate::numbers;
use crate::typed::{self, Decision, DecisionPolicy, Pause, PauseAt, Wave};
use crate::waves::Reader;

/// `Pause.status` (1.16).
pub mod pause_status {
    pub const ACTIVE: u8 = 1;
    pub const REMOVED: u8 = 2;
}

fn rule(code: u16, field: u32) -> Fail {
    Fail::field(code, field)
}

fn item(code: u16, field: u32, item: u32) -> Fail {
    Fail::Rule(Reject::field(code, field, item))
}

/// The Wave a check reads, `None` when absent.
fn wave_of(s: &dyn StateWrite, id: &B32) -> Result<Option<Wave>, ExecError> {
    let k = keys::wave(id);
    if !records::exists(s, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get(s, &k)?))
}

/// The Wave of an existing decision: present while the decision is.
fn decision_wave(s: &dyn StateWrite, d: &Decision) -> Result<Wave, ExecError> {
    typed::get_present(s, &keys::wave(&d.wave_id), "a decision's Wave")
}

/// The Decision a body field names, else 0x1002 naming that field.
fn decision_of(s: &dyn StateWrite, id: &B32, field: u32) -> Result<Decision, Fail> {
    let k = keys::decision(id);
    if !records::exists(s, &k)? {
        return Err(rule(codes::NOT_FOUND, field));
    }
    Ok(typed::get(s, &k)?)
}

/// `isManager(wave, p)`, else 0x1004 naming `field`.
fn manages(s: &dyn StateWrite, r: &mut Reader<'_>, wave_id: &B32, wave: &Wave, field: u32) -> Result<(), Fail> {
    if r.is_manager(s, wave_id, wave)?.is_none() {
        return Err(rule(codes::NOT_AUTHORIZED_FOR_OBJECT, field));
    }
    Ok(())
}

/// Whether a non-zero GroupRef resolves (1.15): version 0 reads its Group,
/// a pinned version its GroupDef. One read.
pub fn group_resolves(s: &dyn StateWrite, g: &GroupRef) -> Result<bool, ExecError> {
    let k = if g.version == 0 { keys::group(&g.group_id) } else { keys::group_def(&g.group_id, g.version) };
    Ok(records::exists(s, &k)?)
}

/// The work of `n` reads at the rule set's read price.
fn reads(cx: &Cx<'_>, n: u32) -> Result<(), Fail> {
    cx.meter.add(cx.params.rules.prices().read() * u64::from(n))
}

/// `policyHash` = keccak256 of the CE of (submitGroup, voteGroup,
/// metadataCid, config): the policy's signed fields (1.16).
pub fn policy_hash(submit: &GroupRef, vote: &GroupRef, cid: &[u8], config: &DecisionConfig) -> Result<B32, ExecError> {
    use chain_tx::schema::{registry, Ty, Value};
    use chain_tx::wave_ops::BodyField;
    let r = registry();
    let mut buf = Vec::new();
    let mut enc = |t: &Ty, v: &Value| {
        r.encode(t, v, &mut buf).map_err(|_| ExecError::Invariant("a decision policy that does not encode"))
    };
    enc(&Ty::Struct("GroupRef"), &submit.to_value())?;
    enc(&Ty::Struct("GroupRef"), &vote.to_value())?;
    enc(&Ty::Bytes(64), &Value::Bytes(cid.to_vec()))?;
    enc(&Ty::Struct("DecisionConfig"), &config.to_value())?;
    Ok(chain_tx::hash::keccak256(&buf))
}

/// Check 11's reads for a decision's groups and credit (DECISION_CREATE's
/// handler, WAVE_POLICY_REPLACE at decision scope): each non-zero GroupRef
/// resolves (0x2401 naming its field), a REP credit's Category exists
/// (0x2703) and a creditor's Principal is present (0x100F), the two naming
/// `config_field` with the config field as item. `charge` adds 3,700 per
/// record read (WAVE_POLICY_REPLACE; DECISION_CREATE's base holds them).
fn groups_and_credit(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    groups: [(u32, &GroupRef); 2],
    config: &DecisionConfig,
    config_field: u32,
    charge: bool,
) -> Result<(), Fail> {
    let read = |cx: &Cx<'_>| if charge { reads(cx, 1) } else { Ok(()) };
    for (field, g) in groups {
        if g.group_id == ZERO32 {
            continue;
        }
        read(cx)?;
        if !group_resolves(s, g)? {
            return Err(rule(codes::GROUP_NOT_FOUND, field));
        }
    }
    if config.credit_source == CREDIT_REP {
        read(cx)?;
        if !records::exists(s, &keys::category(&config.credit_param))? {
            return Err(item(codes::CATEGORY_NOT_FOUND, config_field, 3));
        }
    }
    if config.creditor != ZERO32 {
        read(cx)?;
        if !records::exists(s, &keys::principal(&config.creditor))? {
            return Err(item(codes::TARGET_INACTIVE, config_field, 4));
        }
    }
    Ok(())
}

/// DECISION_CREATE (0x0610).
pub fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DecisionCreate, r: &mut Reader<'_>) -> Result<(), Fail> {
    let Some(mut wave) = wave_of(&*s, &o.wave_id)? else {
        return Err(rule(codes::NOT_FOUND, 1));
    };
    if wave.status != wo::wave::OPEN {
        return Err(rule(codes::WAVE_CLOSED, 1));
    }
    manages(&*s, r, &o.wave_id, &wave, 1)?;
    if wave.version != o.expected_version {
        return Err(rule(codes::STALE_VERSION, 2));
    }
    if wave.decisions >= u32::from(cx.params.rules.max_decisions_per_wave) {
        return Err(rule(codes::DECISION_LIMIT, 0));
    }
    groups_and_credit(&*s, cx, [(3, &o.submit_group), (4, &o.vote_group)], &o.decision, 6, false)?;

    let (h, c) = (cx.block.height, &*o.decision);
    let id = ids::object_id(cx.tx_id, 0, ids::kind::DECISION);
    let d = Decision {
        wave_id: o.wave_id,
        config_version: 1,
        status: status::DRAFT,
        frozen: false,
        origin: NATIVE,
        submit_group: o.submit_group,
        vote_group: o.vote_group,
        config: c.clone(),
        next_occurrence: 0,
        next_result_time: c.first_result,
        phase: phase::OPEN,
        active_entries: 0,
        designation: 0,
        policy_hash: policy_hash(&o.submit_group, &o.vote_group, &o.metadata_cid, c)?,
        pause_seq: 0,
        live_pauses: 0,
        left_height: 0,
        ever_main_stage: chain_tx::actions::active(&cx.params.rules).then_some(false),
    };
    typed::put(s, &keys::decision(&id), &d)?;
    let policy = DecisionPolicy {
        submit_group: o.submit_group,
        vote_group: o.vote_group,
        metadata_cid: o.metadata_cid.clone(),
        config: c.clone(),
        activation_height: h,
    };
    typed::put(s, &keys::decision_policy(&id, 1), &policy)?;
    wave.decisions += 1;
    typed::put(s, &keys::wave(&o.wave_id), &wave)?;
    numbers::assign(s, chain_tx::numbers::KIND_DECISION, &ZERO32, &id, h)?;
    Ok(())
}

/// DECISION_OPEN (0x0603). Nothing is queued or paid: a count waits for a
/// SETTLEMENT_REQUEST.
pub fn open(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DecisionOpen, r: &mut Reader<'_>) -> Result<(), Fail> {
    let mut d = decision_of(&*s, &o.decision_id, 1)?;
    let wave = decision_wave(&*s, &d)?;
    if wave.status != wo::wave::OPEN {
        return Err(rule(codes::WAVE_CLOSED, 1));
    }
    manages(&*s, r, &d.wave_id, &wave, 1)?;
    if d.config_version != o.expected_config_version {
        return Err(rule(codes::STALE_VERSION, 2));
    }
    if d.status != status::DRAFT {
        return Err(rule(codes::DECISION_NOT_DRAFT, 1));
    }
    if d.config.first_result != 0 && d.config.first_result <= cx.block.time_ms {
        return Err(rule(codes::SCHEDULE_IN_PAST, 1));
    }
    d.status = status::PUBLISHED;
    d.next_occurrence = 0;
    d.next_result_time = d.config.first_result;
    typed::put(s, &keys::decision(&o.decision_id), &d)?;
    Ok(())
}

/// DECISION_ARCHIVE (0x0611). P40's check 5 is not applied: an archive is
/// accepted at any time, and a due occurrence stays countable (`phase`
/// SETTLING). Any manager archives a DRAFT; a PUBLISHED or ENDED decision
/// only its wave's controller (P61 1.16).
pub fn archive(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DecisionArchive, r: &mut Reader<'_>) -> Result<(), Fail> {
    let mut d = decision_of(&*s, &o.decision_id, 1)?;
    let mut wave = decision_wave(&*s, &d)?;
    manages(&*s, r, &d.wave_id, &wave, 1)?;
    if d.config_version != o.expected_config_version {
        return Err(rule(codes::STALE_VERSION, 2));
    }
    if !matches!(d.status, status::DRAFT | status::PUBLISHED | status::ENDED) {
        return Err(rule(codes::DECISION_NOT_OPEN, 1));
    }
    // Only the wave's controller archives a decision past DRAFT (1.16).
    if d.status != status::DRAFT && cx.header.principal != wave.controller {
        return Err(rule(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if d.designation != 0 {
        return Err(rule(codes::DESIGNATED, 1));
    }
    let was_due = dec::due(&d, cx.block.time_ms);
    d.status = status::ARCHIVED;
    d.phase = if was_due { phase::SETTLING } else { phase::OPEN };
    d.left_height = cx.block.height;
    typed::put(s, &keys::decision(&o.decision_id), &d)?;
    wave.decisions =
        wave.decisions.checked_sub(1).ok_or(ExecError::Invariant("a wave's decisions below its live ones"))?;
    typed::put(s, &keys::wave(&d.wave_id), &wave)?;
    Ok(())
}

/// The checks both pause operations open with: the Decision exists, p
/// manages it.
fn pause_decision(s: &dyn StateWrite, id: &B32, r: &mut Reader<'_>) -> Result<Decision, Fail> {
    let d = decision_of(s, id, 1)?;
    let wave = decision_wave(s, &d)?;
    manages(s, r, &d.wave_id, &wave, 1)?;
    Ok(d)
}

/// WAVE_PAUSE_SET (0x0601): an add (field 3 zero) or a change of pause n.
/// Pauses never move the schedule; a pause skips results, not voting.
pub fn pause_set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &WavePauseSet, r: &mut Reader<'_>) -> Result<(), Fail> {
    let id = &o.decision_id;
    let tau = cx.block.time_ms;
    let mut d = pause_decision(&*s, id, r)?;
    if !matches!(d.status, status::DRAFT | status::PUBLISHED) || !dec::counted(&d) {
        return Err(rule(codes::DECISION_NOT_OPEN, 1));
    }
    if d.config_version != o.expected_config_version {
        return Err(rule(codes::STALE_VERSION, 2));
    }
    if dec::due(&d, tau) {
        return Err(rule(codes::RESULT_PENDING, 1));
    }
    if o.pause_id == 0 {
        if o.start < tau {
            return Err(rule(codes::PAUSE_IN_PAST, 5));
        }
        // The sweep reads every entry; its swaps read none again.
        reads(cx, u32::from(d.live_pauses))?;
        let (live, _) = pauses::sweep(s, id, &mut d, tau)?;
        if live >= u32::from(cx.params.rules.max_live_pauses) {
            return Err(rule(codes::PAUSE_LIMIT, 0));
        }
        let n = d.pause_seq.checked_add(1).ok_or(ExecError::Invariant("a pauseSeq past 2^32 - 1"))?;
        let p = Pause { start: o.start, end: o.end, reason: o.reason, version: 1, status: pause_status::ACTIVE };
        typed::put(s, &keys::pause(id, n), &p)?;
        let at = PauseAt { pause_id: n, start: o.start, end: o.end };
        typed::put(s, &keys::pause_at(id, u32::from(d.live_pauses)), &at)?;
        d.live_pauses = d.live_pauses.checked_add(1).ok_or(ExecError::Invariant("livePauses past 255"))?;
        d.pause_seq = n;
        typed::put(s, &keys::decision(id), &d)?;
        return Ok(());
    }
    let pk = keys::pause(id, o.pause_id);
    let p = records::exists(&*s, &pk)?.then(|| typed::get::<Pause, _>(&*s, &pk)).transpose()?;
    let Some(mut p) = p.filter(|p| p.status == pause_status::ACTIVE) else {
        return Err(rule(codes::NOT_FOUND, 3));
    };
    if p.version != o.expected_pause_version {
        return Err(rule(codes::STALE_VERSION, 4));
    }
    if o.start != p.start {
        return Err(rule(codes::PAUSE_START_IMMUTABLE, 5));
    }
    if pauses::ended(p.end, tau) {
        return Err(rule(codes::PAUSE_ENDED, 3));
    }
    if o.end != 0 && o.end < tau {
        return Err(rule(codes::PAUSE_IN_PAST, 6));
    }
    let (i, mut at, read) = pauses::find(&*s, id, &d, o.pause_id)?;
    reads(cx, read)?;
    p.end = o.end;
    p.reason = o.reason;
    p.version = p.version.checked_add(1).ok_or(ExecError::Invariant("a pause version past 2^32 - 1"))?;
    typed::put(s, &pk, &p)?;
    at.end = o.end;
    typed::put(s, &keys::pause_at(id, i), &at)?;
    Ok(())
}

/// WAVE_PAUSE_REMOVE (0x0602): a future pause becomes REMOVED and leaves
/// PauseAt; a running or open-ended one ends at the block's time, so an
/// occurrence at exactly tau is still skipped.
pub fn pause_remove(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &WavePauseRemove, r: &mut Reader<'_>) -> Result<(), Fail> {
    let id = &o.decision_id;
    let tau = cx.block.time_ms;
    let mut d = pause_decision(&*s, id, r)?;
    let pk = keys::pause(id, o.pause_id);
    let p = records::exists(&*s, &pk)?.then(|| typed::get::<Pause, _>(&*s, &pk)).transpose()?;
    let Some(mut p) = p.filter(|p| p.status == pause_status::ACTIVE) else {
        return Err(rule(codes::NOT_FOUND, 2));
    };
    if p.version != o.expected_pause_version {
        return Err(rule(codes::STALE_VERSION, 3));
    }
    if dec::due(&d, tau) {
        return Err(rule(codes::RESULT_PENDING, 1));
    }
    if pauses::ended(p.end, tau) {
        return Err(rule(codes::PAUSE_ENDED, 2));
    }
    let (i, mut at, read) = pauses::find(&*s, id, &d, o.pause_id)?;
    reads(cx, read)?;
    p.version = p.version.checked_add(1).ok_or(ExecError::Invariant("a pause version past 2^32 - 1"))?;
    if p.start > tau {
        p.status = pause_status::REMOVED;
        typed::put(s, &pk, &p)?;
        if pauses::remove(s, id, &mut d, i)? {
            reads(cx, 1)?;
        }
        typed::put(s, &keys::decision(id), &d)?;
    } else {
        p.end = tau;
        typed::put(s, &pk, &p)?;
        at.end = tau;
        typed::put(s, &keys::pause_at(id, i), &at)?;
    }
    Ok(())
}

/// The config items WAVE_POLICY_REPLACE may not change (1.16): `ballots`
/// (22) always; once PUBLISHED the schedule (14 to 17); once `frozen` every
/// item but 9, `perEntryCap`. Ascending, so the first changed is the
/// detail's item.
pub fn fixed_items(d: &Decision) -> Vec<u32> {
    if d.frozen {
        return (1..=25).filter(|k| *k != 9).collect();
    }
    if d.status == status::DRAFT {
        return vec![22];
    }
    vec![14, 15, 16, 17, 22]
}

/// Whether config item `k` (1-based, P61's field order) differs.
pub fn item_differs(a: &DecisionConfig, b: &DecisionConfig, k: u32) -> bool {
    match k {
        1 => a.kind != b.kind,
        2 => a.credit_source != b.credit_source,
        3 => a.credit_param != b.credit_param,
        4 => a.creditor != b.creditor,
        5 => a.credit_scope != b.credit_scope,
        6 => a.credit_mode != b.credit_mode,
        7 => a.min_vote != b.min_vote,
        8 => a.max_vote != b.max_vote,
        9 => a.per_entry_cap != b.per_entry_cap,
        10 => a.participation_start != b.participation_start,
        11 => a.participation_end != b.participation_end,
        12 => a.voting_start != b.voting_start,
        13 => a.voting_end != b.voting_end,
        14 => a.first_result != b.first_result,
        15 => a.gaps != b.gaps,
        16 => a.rolling != b.rolling,
        17 => a.schedule_end != b.schedule_end,
        18 => a.time_lock != b.time_lock,
        19 => a.winners_per_result != b.winners_per_result,
        20 => a.max_entries_per_author != b.max_entries_per_author,
        21 => a.outcome_template_hash != b.outcome_template_hash,
        22 => a.ballots != b.ballots,
        23 => a.threshold != b.threshold,
        24 => a.hold_ms != b.hold_ms,
        25 => a.max_winners != b.max_winners,
        _ => false,
    }
}

/// WAVE_POLICY_REPLACE at decision scope (field 3 present): checks 5 to
/// 12 and the effects, after 1.15's checks 1 to 4 on the wave. Step 6 has
/// required fields 9, 10 and 12 at this scope. The Wave's version is
/// unchanged.
pub fn policy_replace(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &WavePolicyReplace) -> Result<(), Fail> {
    let id = o.decision_id;
    let Some(new) = o.decision.as_deref() else {
        return Err(Fail::Stop(ExecError::Invariant("decision scope with no config past step 6")));
    };
    let dk = keys::decision(&id);
    // 5. The Decision exists in this wave.
    let d = records::exists(&*s, &dk)?.then(|| typed::get::<Decision, _>(&*s, &dk)).transpose()?;
    let Some(mut d) = d.filter(|d| d.wave_id == o.wave_id) else {
        return Err(rule(codes::NOT_FOUND, 3));
    };
    // 6.
    if d.config_version != o.expected_config_version {
        return Err(rule(codes::STALE_VERSION, 4));
    }
    // 7.
    if !matches!(d.status, status::DRAFT | status::PUBLISHED) {
        return Err(rule(codes::DECISION_NOT_OPEN, 3));
    }
    // 8.
    if dec::due(&d, cx.block.time_ms) {
        return Err(rule(codes::RESULT_PENDING, 3));
    }
    // 9. Fixed fields, the first changed in order.
    if let Some(k) = fixed_items(&d).into_iter().find(|k| item_differs(&d.config, new, *k)) {
        return Err(item(codes::FROZEN, 12, k));
    }
    // 10. A PUBLISHED decision's cap is not lowered.
    if d.status == status::PUBLISHED {
        let (old_cap, new_cap) = (d.config.per_entry_cap, new.per_entry_cap);
        let kept = new_cap == 0 || (old_cap != 0 && new_cap >= old_cap);
        if !kept {
            return Err(item(codes::CAP_LOWERED, 12, 9));
        }
    }
    // 11.
    groups_and_credit(&*s, cx, [(9, &o.submit_group), (10, &o.vote_group)], new, 12, true)?;
    // 12. Something changes: the groups, the config or the metadata CID.
    let pk = keys::decision_policy(&id, d.config_version);
    let current: DecisionPolicy = typed::get_present(&*s, &pk, "a Decision's current DecisionPolicy")?;
    if (o.submit_group, o.vote_group, new, o.metadata_cid.as_slice())
        == (d.submit_group, d.vote_group, &d.config, current.metadata_cid.as_slice())
    {
        return Err(rule(codes::NO_CHANGE, 0));
    }
    let v = d.config_version.checked_add(1).ok_or(ExecError::Invariant("a configVersion past 2^32 - 1"))?;
    let policy = DecisionPolicy {
        submit_group: o.submit_group,
        vote_group: o.vote_group,
        metadata_cid: o.metadata_cid.clone(),
        config: new.clone(),
        activation_height: cx.block.height,
    };
    typed::put(s, &keys::decision_policy(&id, v), &policy)?;
    d.config_version = v;
    d.submit_group = o.submit_group;
    d.vote_group = o.vote_group;
    d.config = new.clone();
    d.policy_hash = policy_hash(&o.submit_group, &o.vote_group, &o.metadata_cid, new)?;
    if d.status == status::DRAFT {
        d.next_result_time = new.first_result;
    }
    typed::put(s, &dk, &d)?;
    Ok(())
}
