//! Offline, bounded, all-or-nothing append rehearsal. This module is reached
//! only from tests. No scheduling, file discovery, signature or dispatch hook.
use super::*;
use crate::typed::{Vote, VoteAt, VoteScan, VoterAt, VoterBudget};
use chain_state::state::{Overlay, Prepared, StateScan};
use std::collections::BTreeSet;

type Roots = (B32, B32);
type Check<T> = Result<T, ExecError>;
const LIMIT: u32 = 256;
const MAX_UNITS: u64 = 256;
const MAX_FILE: usize = 128 * 1024;

fn hold() -> ExecError {
    ExecError::Invariant("append held")
}
fn require(ok: bool) -> Check<()> {
    if ok {
        Ok(())
    } else {
        Err(hold())
    }
}

// Trusted inputs to an offline trial, not an authorization mechanism.
// The reviewed file binds all groups, owners, history, allocations and scores.
// The independent caller supplies the admitted height and both expected roots.
#[derive(Clone, Debug)]
struct Review {
    mode: u8,
    before: Roots,
    prior_file: B32,
    source: B32,
    wave: Uuid,
    decision: Uuid,
    controller: Uuid,
    freeze_ms: u64,
    height: u64,
    day: u32,
    source_roles: [B32; 6],
    target_roles: [B32; 6],
    archive: B32,
    fence: B32,
    approved: bool,
}
fn increment(n: u32, m: usize) -> Check<u32> {
    n.checked_add(u32::try_from(m).map_err(|_| hold())?).ok_or_else(hold)
}

// Full-state, bounded, no proof by omission. Hold larger or sparse sets.
// Scope is the fixed three number kinds at zero, never other namespaces.
fn count_prefix(s: &State, mut sample: Vec<u8>, suffix: usize, n: u32) -> Check<()> {
    require(n <= LIMIT)?;
    sample.truncate(sample.len().checked_sub(suffix).ok_or_else(hold)?);
    let rows = s.range(&sample, None, n as usize + 1).map_err(|_| hold())?;
    require(rows.len() == n as usize)
}

fn numbers(s: &State) -> Check<()> {
    for kind in [NUMBER_WAVE, NUMBER_DECISION, NUMBER_ENTRY] {
        let next = read_counter(s, kind)?.max(1);
        require(next <= u64::from(LIMIT) + 1)?;
        let n = (next - 1) as u32;
        count_prefix(s, keys::number_to_id(kind, &ZERO32, 0), 8, n)?;
        count_prefix(s, keys::id_to_number(kind, &ZERO32, &ZERO32), 32, n)?;
        for i in 1..next {
            let key = keys::number_to_id(kind, &ZERO32, i);
            require(records::exists(s, &key)?)?;
            let v = records::read(s, &key)?;
            let id = v.first().and_then(Value::as_b32).ok_or_else(hold)?;
            require(id != ZERO32 && v.len() == 2)?;
            let back = records::read(s, &keys::id_to_number(kind, &ZERO32, &id))?;
            require(back == vec![u(i), v[1].clone()])?;
        }
    }
    Ok(())
}

fn prefix(s: &State, day: u32) -> Check<VoteScan> {
    require(!s.is_witness() && !records::exists(s, &keys::vote_reduce())?)?;
    let sc: VoteScan = typed::get_present(s, &keys::vote_scan(), "scan absent")?;
    require(sc.scanning == 0 && sc.scan_next == 0 && sc.scan_day == 0 && sc.finished_day == day)?;
    let meta: Meta = typed::get_present(s, &keys::meta(), "meta absent")?;
    require(day > 0 && meta.tdh_cycle_current == day)?;
    count_prefix(s, keys::voter_at(0), 4, sc.voters)?;
    let mut all = 0;
    let mut unique = BTreeSet::new();
    for i in 0..sc.voters {
        let pair: VoterAt = typed::get_present(s, &keys::voter_at(i), "hole")?;
        let (v, d) = (pair.voter, pair.decision_id);
        require(unique.insert((v, d)))?;
        let budget: VoterBudget = typed::get_present(s, &keys::voter_budget(&v, &d), "no budget")?;
        require(budget.scan_index == i && budget.active_votes > 0)?;
        all = increment(all, budget.active_votes as usize)?;
        require(all <= LIMIT)?;
        count_prefix(s, keys::vote_at(&v, &d, 0), 4, budget.active_votes)?;
        count_prefix(s, keys::vote(&v, &d, &ZERO32), 32, budget.active_votes)?;
        let mut spent = 0u64;
        let mut peak = 0;
        for j in 0..budget.active_votes {
            let e: VoteAt = typed::get_present(s, &keys::vote_at(&v, &d, j), "hole")?;
            let vote: Vote = typed::get_present(s, &keys::vote(&v, &d, &e.entry_id), "no vote")?;
            require(vote.index == j && vote.value != 0)?;
            let value = vote.value.unsigned_abs();
            spent = spent.checked_add(value).ok_or_else(hold)?;
            peak = peak.max(value);
        }
        require(spent == budget.spent && peak == budget.peak)?;
    }
    numbers(s)?;
    Ok(sc)
}

fn reviewed(bytes: &[u8], ids: &IdentitiesPlan, a: &Review) -> Check<WavesPlan> {
    require(
        bytes.len() <= MAX_FILE
            && keccak256(bytes) == a.source
            && a.approved
            && a.archive != ZERO32
            && a.fence != ZERO32
            && a.height > 0
            && a.source_roles == a.target_roles
            && !a.source_roles.contains(&ZERO32),
    )?;
    let plan = verify(a.source, bytes, &Limits::ROW7, Some(ids)).map_err(|_| hold())?;
    let f = &plan.file;
    require(
        Plan::count(&plan) <= MAX_UNITS
            && f.waves.len() == 1
            && f.decisions.len() == 1
            && f.header.freeze_ms == a.freeze_ms
            && f.header.main_stage == a.mode
            && match a.mode {
                MAIN_LIVE => f.header.main_stage_decision == a.decision,
                chain_tx::waves_file::MAIN_OUT => f.header.main_stage_decision == ZERO16,
                _ => false,
            }
            && f.header.drop_archive_root == a.archive
            && f.header.docs_root != ZERO32
            && f.wave_rep.is_empty()
            && f.polls.is_empty()
            && f.pauses.is_empty()
            && plan.categories.is_empty(),
    )?;
    let w = &f.waves[0];
    let d = &f.decisions[0];
    require(
        w.legacy_id == a.wave
            && w.controller == a.controller
            && w.status == WAVE_OPEN
            && w.admin_group != ZERO16
            && w.read_group == ZERO16
            && d.legacy_id == a.decision
            && d.wave == a.wave
            && d.status == PUBLISHED
            && d.config.kind == RANK
            && d.config.credit_source == 1
            && d.phase == 1
            && d.next_result_time > a.freeze_ms
            && d.next_result_time > 0
            && d.pause_seq == 0,
    )?;
    let wanted: BTreeSet<_> =
        [w.post_group, w.admin_group, d.submit_group, d.vote_group].into_iter().filter(|g| *g != ZERO16).collect();
    require(wanted == f.groups.iter().map(|g| g.legacy_id).collect::<BTreeSet<_>>())?;
    require(f.results.iter().all(|r| r.d < a.freeze_ms && r.status == RESULT_DECIDED && !r.winners.is_empty()))?;
    Ok(plan)
}

fn stage(
    s: &State,
    bytes: &[u8],
    ids: &IdentitiesPlan,
    a: &Review,
    height: u64,
    mut keep_going: impl FnMut(u64) -> bool,
) -> Check<Prepared> {
    require(s.roots() == a.before && a.height == height && !s.is_witness())?;
    let old = cursor(s)?.ok_or_else(hold)?;
    let identities = ids::cursor(s)?.ok_or_else(hold)?;
    require(
        old.next == old.count
            && old.count > 0
            && old.done_height > 0
            && old.done_height < height
            && old.file_hash == a.prior_file
            && old.file_hash != ZERO32
            && old.file_hash != a.source
            && identities.file_hash == ids.file_hash()
            && identities.next == identities.count
            && identities.count > 0
            && identities.done_height > 0
            && identities.done_height < height,
    )?;
    let plan = reviewed(bytes, ids, a)?;
    let mut sc = prefix(s, a.day)?;
    let first = sc.voters;
    let end = increment(first, plan.budgets.len())?;
    require(end <= LIMIT)?;
    let mut out = Overlay::new(s);
    let mut writer = plan.writer(s, height)?;
    let next = writer.next;
    for i in 0..Plan::count(&plan) {
        require(keep_going(i))?;
        let unit = plan.unit(i).ok_or_else(hold)?;
        match unit {
            Unit::Budget(j) => {
                let bu = &plan.budgets[j];
                let at = increment(first, j)?;
                require(at < end)?;
                typed::put(
                    &mut out,
                    &keys::voter_budget(&bu.voter, &bu.decision),
                    &VoterBudget {
                        spent: bu.spent,
                        active_votes: bu.count,
                        walked_height: height,
                        scan_index: at,
                        peak: bu.peak,
                    },
                )?;
                typed::put(&mut out, &keys::voter_at(at), &VoterAt { voter: bu.voter, decision_id: bu.decision })?;
            }
            Unit::DecisionsEnd => {
                if end != first {
                    sc.voters = end;
                    typed::put(&mut out, &keys::vote_scan(), &sc)?;
                }
            }
            Unit::End => {} // no REP writes in this pilot
            Unit::Category(_) | Unit::Rating(_) | Unit::Rater(_) | Unit::Total(_) | Unit::Poll(_) | Unit::Pause(_) => {
                return Err(hold())
            }
            Unit::Group(_)
            | Unit::Member(_)
            | Unit::Wave(_)
            | Unit::Decision(_)
            | Unit::Entry(_)
            | Unit::History(_)
            | Unit::Author(_)
            | Unit::Vote(_)
            | Unit::Result(_) => writer.write_unit(&mut out, unit)?,
        }
    }
    let mut updates = BTreeSet::new();
    if first != end {
        updates.insert(keys::vote_scan());
    }
    for (i, kind) in COUNTERS.iter().enumerate() {
        if next[i] != writer.next[i] {
            require(i < 3 && next[i] < writer.next[i])?;
            let k = keys::number_counter(*kind, &ZERO32);
            put(&mut out, &k, vec![u(writer.next[i])])?;
            updates.insert(k);
        }
    }
    require(out.diff().len() <= MAX_UNITS as usize * 5 + 4)?;
    for (k, v) in out.diff() {
        require(v.is_some() && (updates.contains(k) || !records::exists(s, k)?))?;
    }
    let mut trial = s.fork();
    trial.apply(out.diff()).map_err(|_| hold())?;
    require(cursor(&trial)? == Some(old) && ids::cursor(&trial)? == Some(identities))?;
    let after = prefix(&trial, a.day)?;
    require(after == sc && keep_going(Plan::count(&plan)))?;
    for result in &plan.file.results {
        let id = legacy_object_id(&result.decision, OBJ_DECISION);
        let stored: typed::ResultRecord = typed::get_present(&trial, &keys::result(&id, result.d), "no result")?;
        require(
            stored.stage == STAGE_FINAL
                && stored.origin == LEGACY
                && stored.status == result.status
                && stored.occurrence == result.occurrence
                && stored.winners.len() == result.winners.len(),
        )?;
        for (old, new) in result.winners.iter().zip(&stored.winners) {
            require(
                old.score == new.score
                    && old.rank == new.rank
                    && legacy_object_id(&old.entry, OBJ_ENTRY) == new.entry_id,
            )?;
        }
    }
    let prepared = out.prepare().map_err(|_| hold())?;
    require(prepared.roots() == trial.roots())?;
    Ok(prepared)
}

// A restart discards the unpublished overlay and rechecks the complete proof.
// There is no partial cursor in consensus and no replayed append after success.
fn accept(s: &mut State, p: Prepared, expected: Roots) -> Check<()> {
    require(p.roots() == expected && s.is_base_of(&p))?;
    s.commit(p).map_err(|_| hold())
}

fn input(ids: &IdentitiesPlan, delta: u8, carry: bool) -> WavesFile {
    let mut f = synthetic(ids.file_hash());
    f.waves.truncate(1);
    f.groups.truncate(2);
    f.decisions.truncate(1);
    f.pauses.clear();
    f.polls.clear();
    f.wave_rep.clear();
    f.entries.retain(|e| e.decision == uid(0x41) && (carry || e.status == ENTRY_WINNER));
    f.votes.retain(|v| carry && v.decision == uid(0x41));
    f.results.truncate(1);
    let adjust = |id: &mut Uuid| id[15] += delta;
    for row in &mut f.groups {
        adjust(&mut row.legacy_id);
    }
    for row in &mut f.members {
        adjust(&mut row.group);
    }
    let w = &mut f.waves[0];
    adjust(&mut w.legacy_id);
    adjust(&mut w.admin_group);
    adjust(&mut w.post_group);
    let d = &mut f.decisions[0];
    adjust(&mut d.legacy_id);
    adjust(&mut d.wave);
    d.pause_seq = 0;
    d.creditor = ZERO16;
    d.config.credit_source = 1;
    d.credit_category.clear();
    d.submit_group = w.post_group;
    f.header.main_stage_decision = d.legacy_id;
    for e in &mut f.entries {
        adjust(&mut e.legacy_id);
        adjust(&mut e.decision);
    }
    for v in &mut f.votes {
        adjust(&mut v.decision);
        adjust(&mut v.entry);
    }
    adjust(&mut f.results[0].decision);
    adjust(&mut f.results[0].winners[0].entry);
    f.with_counts()
}

fn review(s: &State, f: &WavesFile, height: u64) -> Review {
    Review {
        mode: MAIN_LIVE,
        before: s.roots(),
        prior_file: [3; 32],
        source: keccak256(&f.encode()),
        wave: f.waves[0].legacy_id,
        decision: f.decisions[0].legacy_id,
        controller: f.waves[0].controller,
        freeze_ms: T_W,
        height,
        day: META_DAY,
        source_roles: [[1; 32]; 6],
        target_roles: [[1; 32]; 6],
        archive: f.header.drop_archive_root,
        fence: [2; 32],
        approved: true,
    }
}
fn trial(s: &State, f: &WavesFile, ids: &IdentitiesPlan, a: &Review) -> Check<Prepared> {
    stage(s, &f.encode(), ids, a, a.height, |_| true)
}

fn seeded(ids: &IdentitiesPlan) -> (State, crate::tdh::HeldLists) {
    seeded_as(ids, MAIN_LIVE)
}
fn seeded_as(ids: &IdentitiesPlan, mode: u8) -> (State, crate::tdh::HeldLists) {
    use crate::tdh::TdhLeaf;
    use crate::typed::{AddressBinding, Principal, TdhDay};
    let mut s = State::new();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: META_DAY }).unwrap();
    typed::put(&mut s, &keys::vote_scan(), &VoteScan { finished_day: META_DAY, ..VoteScan::default() }).unwrap();
    let done = IdentityImport { file_hash: [3; 32], count: 10, next: 10, start_ms: T_W - DAY, done_height: 1 };
    Waves.put_cursor(&mut s, &done).unwrap();
    ids::Identities.put_cursor(&mut s, &IdentityImport { file_hash: ids.file_hash(), ..done }).unwrap();
    let mut lists = crate::tdh::HeldLists::default();
    for i in 1..=6 {
        let who = principal(&uid(i));
        typed::put(&mut s, &keys::principal(&who), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        crate::bindings::bind(
            &mut s,
            &who,
            &wallet(i),
            AddressBinding::ANCHOR,
            [0xc0 + i; 32],
            0,
            1,
            &chain_tx::ids::asset_fake6529(),
        )
        .unwrap();
    }
    for day in [META_DAY, META_DAY + 1] {
        let leaves = (4..=5)
            .map(|i| TdhLeaf {
                wallet: wallet(i),
                cid: [0xc0 + i; 32],
                identity_tdh: 1000,
                wallet_tdh: 1000,
                wallet_count: 1,
            })
            .collect();
        let (wallet_root, changes_root) = lists.insert(day, leaves, vec![]).unwrap();
        typed::put(
            &mut s,
            &keys::tdh_day(day),
            &TdhDay { wallet_root, wallet_count: 2, changes_root, ..TdhDay::default() },
        )
        .unwrap();
    }
    let mut f = input(ids, 0, true);
    if mode == chain_tx::waves_file::MAIN_OUT {
        f.header.main_stage = mode;
        f.header.main_stage_decision = ZERO16;
    }
    let mut a = review(&s, &f, 500);
    a.mode = mode;
    let p = trial(&s, &f, ids, &a).unwrap();
    let expected = p.roots();
    accept(&mut s, p, expected).unwrap();
    (s, lists)
}
fn oldvote(s: &State) {
    let d = legacy_object_id(&uid(0x41), OBJ_DECISION);
    let e = legacy_object_id(&uid(0x51), OBJ_ENTRY);
    let v = principal(&uid(4));
    assert_eq!(fields(s, &keys::voter_at(0)), vec![b(&v), b(&d)]);
    assert_eq!(fields(s, &keys::vote(&v, &d, &e))[0], int(100));
    let bu: VoterBudget = typed::get(s, &keys::voter_budget(&v, &d)).unwrap();
    assert_eq!((bu.scan_index, bu.spent, bu.peak, bu.active_votes), (0, 150, 100, 2));
    assert_eq!(fields(s, &keys::vote(&principal(&uid(5)), &d, &e))[0], int(-20));
}
fn denied(s: &State, f: &WavesFile, ids: &IdentitiesPlan, a: &Review) {
    let before = (s.roots(), s.len());
    assert!(trial(s, f, ids, a).is_err());
    assert_eq!(before, (s.roots(), s.len()));
}
fn check_cut(carry: bool) {
    let ids = identities_plan();
    let (mut s, lists) = seeded(&ids);
    oldvote(&s);
    let f = input(&ids, 8, carry);
    let a = review(&s, &f, 600);
    let before = s.entries().unwrap();
    let p = trial(&s, &f, &ids, &a).unwrap();
    let roots = p.roots();
    // Cancel mid-plan and at the final checkpoint. Neither leaves a cursor.
    let units = Plan::count(&reviewed(&f.encode(), &ids, &a).unwrap());
    for stop in [0, units / 2, units] {
        assert!(stage(&s, &f.encode(), &ids, &a, 600, |n| n < stop).is_err());
        assert_eq!(s.roots(), a.before);
    }
    let mut restart = s.copy_full();
    let again = trial(&restart, &f, &ids, &a).unwrap();
    assert_eq!(again.diff(), p.diff());
    accept(&mut restart, again, roots).unwrap();
    oldvote(&restart);
    assert_eq!(restart.roots(), roots);
    assert!(accept(&mut s, p.clone(), a.before).is_err());
    assert_eq!(s.roots(), a.before);
    accept(&mut s, p, roots).unwrap();
    denied(&s, &f, &ids, &a);
    denied(&s, &f, &ids, &review(&s, &f, 601));
    let current = prefix(&s, META_DAY).unwrap();
    assert_eq!(current.voters, if carry { 4 } else { 2 });
    let mut mutable = BTreeSet::from([keys::vote_scan()]);
    for k in [NUMBER_WAVE, NUMBER_DECISION, NUMBER_ENTRY] {
        mutable.insert(keys::number_counter(k, &ZERO32));
    }
    for (k, value) in before {
        if !mutable.contains(&k) {
            assert_eq!(s.get(&k).unwrap(), Some(value));
        }
    }
    let d = legacy_object_id(&uid(0x49), OBJ_DECISION);
    let w = legacy_object_id(&uid(0x39), OBJ_WAVE);
    let dd: typed::Decision = typed::get(&s, &keys::decision(&d)).unwrap();
    assert_eq!((dd.wave_id, dd.next_occurrence, dd.next_result_time, dd.designation), (w, 1, T_W + 16 * HOUR, 0));
    assert_eq!(fields(&s, &keys::number_to_id(NUMBER_WAVE, &ZERO32, 2))[0], b(&w));
    assert_eq!(typed::get::<LegacyId, _>(&s, &keys::legacy_id(LEGACY_DECISION, &uid(0x49))).unwrap().object_id, d);
    let result: typed::ResultRecord = typed::get(&s, &keys::result(&d, f.results[0].d)).unwrap();
    assert_eq!(
        (result.winners[0].score, result.winners[0].rank, result.stage, result.origin),
        (777, 1, STAGE_FINAL, LEGACY)
    );
    if carry {
        let e = legacy_object_id(&uid(0x59), OBJ_ENTRY);
        assert_eq!(
            fields(&s, &keys::entry_history(&e, 1)),
            vec![u(T_W - 6 * HOUR), int(80), int(40 * 4 * HOUR as i128)]
        );
        assert_eq!(fields(&s, &keys::voter_at(2)), vec![b(&principal(&uid(4))), b(&d)]);
        assert_eq!(fields(&s, &keys::vote(&principal(&uid(5)), &d, &e))[0], int(-20));
    }
    oldvote(&s);
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: META_DAY + 1 }).unwrap();
    assert!(crate::decisions::scan::start(&mut s, META_DAY + 1, META_DAY + 1, true, true).unwrap());
    let got = scan_at(&mut s, T_W + DAY + 30_000, &lists);
    assert_eq!(got, vec!["checked"; current.voters as usize]);
    assert_eq!(prefix(&s, META_DAY + 1).unwrap().voters, current.voters);
    oldvote(&s);
}
#[test]
fn append_with_live_votes() {
    check_cut(true);
}
#[test]
fn append_with_archive_only() {
    check_cut(false);
}
#[test]
fn reject_prefix_corruption() {
    let ids = identities_plan();
    let (s, _) = seeded(&ids);
    let f = input(&ids, 8, true);
    let n = keys::voter_at(0);
    let d = legacy_object_id(&uid(0x41), OBJ_DECISION);
    let v = principal(&uid(4));
    let e = legacy_object_id(&uid(0x51), OBJ_ENTRY);
    let k = keys::voter_budget(&v, &d);
    let corrupt = |trial_state: &State| denied(trial_state, &f, &ids, &review(trial_state, &f, 600));
    for key in [
        n.clone(),
        k.clone(),
        keys::vote(&v, &d, &e),
        keys::vote_at(&v, &d, 0),
        keys::number_to_id(NUMBER_ENTRY, &ZERO32, 1),
        keys::id_to_number(NUMBER_ENTRY, &ZERO32, &e),
    ] {
        let mut b = s.fork();
        b.delete(&key).unwrap();
        corrupt(&b);
    }
    for (idx, value) in [(0, 149), (1, 0), (3, 1), (4, 99)] {
        let mut b = s.fork();
        let mut fs = fields(&s, &k);
        fs[idx] = u(value as u64);
        put(&mut b, &k, fs).unwrap();
        corrupt(&b);
    }
    let mut duplicate = s.fork();
    duplicate.set(&keys::voter_at(1), s.get(&n).unwrap().unwrap()).unwrap();
    corrupt(&duplicate);
    let mut occupied = s.fork();
    typed::put(
        &mut occupied,
        &keys::voter_budget(&v, &legacy_object_id(&uid(0x49), OBJ_DECISION)),
        &VoterBudget { spent: 9, active_votes: 1, peak: 9, ..VoterBudget::default() },
    )
    .unwrap();
    corrupt(&occupied);
    for (running, cursor, day) in [(1u8, 1u32, META_DAY), (0, 3, META_DAY), (0, 0, META_DAY - 1)] {
        let mut b = s.fork();
        typed::put(
            &mut b,
            &keys::vote_scan(),
            &VoteScan { voters: 2, scanning: running, scan_next: cursor, finished_day: day, ..VoteScan::default() },
        )
        .unwrap();
        corrupt(&b);
    }
    let mut active = s.fork();
    typed::put(
        &mut active,
        &keys::vote_reduce(),
        &typed::VoteReduce { voter: v, decision_id: d, phase: 1, den: 1, ..typed::VoteReduce::default() },
    )
    .unwrap();
    corrupt(&active);
    let mut running = s.fork();
    Waves
        .put_cursor(
            &mut running,
            &IdentityImport { file_hash: [3; 32], count: 10, next: 6, start_ms: T_W, done_height: 0 },
        )
        .unwrap();
    corrupt(&running);
    let mut over = s.fork();
    put(&mut over, &keys::number_counter(NUMBER_WAVE, &ZERO32), vec![u(u64::MAX)]).unwrap();
    corrupt(&over);
    assert_eq!(increment(u32::MAX - 1, 1).unwrap(), u32::MAX);
    assert!(increment(u32::MAX, 1).is_err());
    assert!(increment(0, usize::MAX).is_err());
}
#[test]
fn refuse_changed_context() {
    let ids = identities_plan();
    let (mut s, _) = seeded(&ids);
    let f = input(&ids, 8, true);
    let a = review(&s, &f, 600);
    let mut mismatch = a.clone();
    mismatch.target_roles[3] = [4; 32];
    for bad in [
        mismatch,
        Review { approved: false, ..a.clone() },
        Review { wave: ZERO16, ..a.clone() },
        Review { decision: ZERO16, ..a.clone() },
        Review { controller: ZERO16, ..a.clone() },
        Review { fence: ZERO32, ..a.clone() },
        Review { archive: [0; 32], ..a.clone() },
        Review { freeze_ms: 0, ..a.clone() },
        Review { day: META_DAY - 1, ..a.clone() },
    ] {
        denied(&s, &f, &ids, &bad);
    }
    assert!(stage(&s, &f.encode(), &ids, &a, 601, |_| true).is_err());
    let mut occupied = s.fork();
    typed::put(
        &mut occupied,
        &keys::legacy_id(LEGACY_WAVE, &uid(0x39)),
        &LegacyId { object_id: [7; 32], reservation: None },
    )
    .unwrap();
    denied(&occupied, &f, &ids, &review(&occupied, &f, 600));
    let mut changed = input(&ids, 8, true);
    changed.results[0].winners[0].score = 775;
    denied(&s, &changed, &ids, &a);
    let mut stale = input(&ids, 8, true);
    stale.entries[0].history[1].total_after = 81;
    denied(&s, &stale, &ids, &review(&s, &stale, 600));
    let mut mismatch = input(&ids, 8, true);
    mismatch.waves[0].admin_group = ZERO16;
    denied(&s, &mismatch, &ids, &review(&s, &mismatch, 600));
    let p = trial(&s, &f, &ids, &a).unwrap();
    let approved = p.roots();
    let key = keys::number_counter(NUMBER_WAVE, &ZERO32);
    put(&mut s, &key, vec![u(100u32)]).unwrap();
    let moved = s.roots();
    assert!(accept(&mut s, p, approved).is_err());
    assert_eq!(moved, s.roots());
}

mod lab;
