//! WAVE_CREATE (0x0501), WAVE_POLICY_REPLACE (0x0502), WAVE_CLOSE (0x0503)
//! and MODERATION_DECIDE (0x0504): P61 1.15, rule version 7. A bound
//! wallet of p signs each; step 6 has checked the bodies (chain-tx
//! `wave_ops`).
//!
//! | Operation | # | Check, in order | On failure |
//! | --- | ---: | --- | --- |
//! | WAVE_CREATE | 1 | the controller (field 2, or p) is an ACTIVE principal; p needs no read | 0x100F, field 2 |
//! | WAVE_CREATE | 2 | each non-zero GroupRef, fields 3, 4, 5, resolves: version 0 by its Group, a pinned one by its GroupDef | 0x2401, that field |
//! | WAVE_CREATE | 2 | a non-zero admin group (field 5) does not admit everyone (see below) | 0x1004, field 5 |
//! | WAVE_POLICY_REPLACE | 1, 2 | `Wave[waveId]` present; OPEN | 0x1002, 0x2501, field 1 |
//! | WAVE_POLICY_REPLACE | 3 | `isManager`; a present `newController` only from the controller; at the wave's scope, a field 8 other than `Wave.adminGroup` only from the controller | 0x1004, field 1; field 5; field 8 |
//! | WAVE_POLICY_REPLACE | 4 | `Wave.version` is field 2 | 0x1001, field 2 |
//! | WAVE_POLICY_REPLACE | 5-10 | a decision's scope: 1.16's (`decisions::policy_replace_at_decision`) | |
//! | WAVE_POLICY_REPLACE | - | the wave's scope: a present `newController` is an ACTIVE principal (see below) | 0x100F, field 5 |
//! | WAVE_POLICY_REPLACE | 11 | each non-zero GroupRef, fields 6 to 8, resolves; a new non-zero admin group does not admit everyone | 0x2401, that field; 0x1004, field 8 |
//! | WAVE_POLICY_REPLACE | 12 | the groups, `metadataCid` or the controller change | 0x100C, 0 |
//! | WAVE_CLOSE | 1-4 | present, OPEN, p is `Wave.controller`, version | 0x1002, 0x2501, 0x1004 field 1; 0x1001 field 2 |
//! | WAVE_CLOSE | 5 | `Wave.decisions` 0 | 0x2506, field 1 |
//! | MODERATION_DECIDE | 1 | `Wave` present and OPEN | 0x1002, 0x2501, field 1 |
//! | MODERATION_DECIDE | 2 | `isModerator` | 0x1004, field 1 |
//! | MODERATION_DECIDE | 3 | `Wave.policyVersion` is field 2 | 0x1001, field 2 |
//! | MODERATION_DECIDE | 4 | each subject in list order: its Entry present; its decision in this wave; its version the subject's; its decision neither due nor SETTLING; the entry ACTIVE | 0x1002, 0x2504, 0x1001, 0x2601, 0x2609, field 4 and the item |
//!
//! **WAVE_POLICY_REPLACE's new controller.** P61 1.15 checks only that the
//! controller sends it, and 5.4 prices a read of it ("3,700 for a new
//! controller"); GROUP_REPLACE checks its new controller is an ACTIVE
//! principal. This lane reads it so at the wave's scope, after check 4, as
//! 0x100F field 5 (an ask of spec lane A, NOTES-groups.md).
//!
//! **Who limits the managers** (P61 1.15; 1.16 for DECISION_ARCHIVE).
//! Only the controller changes a wave's admin group or closes the wave;
//! the other managers (ADMIN grants and the admin group's members) do the
//! rest. An admin group must not admit everyone: a GroupRef whose
//! definition (the pinned version, or the Group's current one for version
//! 0) is ALL_CLAUSES with no clause holds for every principal its excludes
//! leave out, whatever its includes (`waves::admits_everyone`). The zero
//! admin group stays allowed: no one manages through it. WAVE_CREATE tests
//! a non-zero field 5; WAVE_POLICY_REPLACE tests field 8 only when it is a
//! new admin group (other than `Wave.adminGroup`), so a wave that holds
//! such a group (an imported one) still changes its document and other
//! groups. A version-0 ref tested reads its GroupDef after its Group, one
//! more charged read; a pinned one reads only the GroupDef that resolves
//! it. At a decision's scope fields 6 to 8 are zero (step 6), the Wave is
//! not written and neither check applies. Known limits, for the next waves
//! rule: a version-0 admin ref follows the GROUP_REPLACEs of the group's
//! own controller, who may add members; and a clause every principal
//! meets (TDH from 0, say) passes the shape test.
//!
//! **Effects.** WAVE_CREATE: w = `ObjectId(txId, 0, WAVE)`; `WavePolicy[(w,
//! 1)]` = (the three GroupRefs, h); `Wave[w]` = (1, the controller, CHAT,
//! OPEN, the three, 1, keccak256 of WavePolicy v1's CE body, `metadataCid`,
//! 0, NATIVE); `RoleGrant[(w, ADMIN, controller)]` = (1, p, 0); w's WAVE
//! number (kind 8, scope zero). WAVE_POLICY_REPLACE at the wave's scope:
//! version + 1; new groups make policyVersion + 1, a WavePolicy and its
//! hash; `metadataCid`; the controller when present (a former controller
//! keeps an ADMIN grant until it is revoked). WAVE_CLOSE: CLOSED and the
//! version up by one, for good. MODERATION_DECIDE, each subject:
//! `Moderation[(waveId, entryId)]` = (DISQUALIFY, the old version + 1 or 1,
//! field 2, 0, p, `reasonHash`), and the entry leaves ACTIVE as DISQUALIFIED
//! by 1.16's leave step; no queue item.
//!
//! **Work** (P61 5.4): beyond each base, 3,700 RU a read for the reads the
//! base does not count, as they are made: a controller other than p, each
//! non-zero GroupRef, a new version-0 admin group's GroupDef, `isManager` and
//! `isModerator`. WAVE_CLOSE reads no membership.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{keccak256, B32, ZERO32};
use chain_tx::ids::{self, kind};
use chain_tx::wave_ops::{self as wo, decision, entry, origin, role, wave, GroupRef};

use super::groups::{check_controller, open_wave};
use super::{decisions, Cx};
use crate::error::{ExecError, Fail};
use crate::numbers;
use crate::typed::{self, Decision, Entry, Group, GroupDef, Moderation, Record, RoleGrant, Wave, WavePolicy};
use crate::waves::{admits_everyone, Reader};

/// A non-zero GroupRef of body field `field` resolves (1.15): version 0 by
/// its Group, a pinned version by its GroupDef, one charged read; else
/// 0x2401 naming the field.
pub(crate) fn resolve<V: StateView + ?Sized>(
    r: &mut Reader<'_>,
    view: &V,
    g: &GroupRef,
    field: u32,
) -> Result<(), Fail> {
    if g.is_none() {
        return Ok(());
    }
    let found = match g.version {
        0 => r.read::<Group, V>(view, keys::group(&g.group_id))?.is_some(),
        v => r.read::<GroupDef, V>(view, keys::group_def(&g.group_id, v))?.is_some(),
    };
    if !found {
        return Err(Fail::field(codes::GROUP_NOT_FOUND, field));
    }
    Ok(())
}

/// A wave's admin group, body field `field`: a non-zero GroupRef resolves
/// as `resolve` does (0x2401), and its definition does not admit everyone
/// (0x1004 naming the field). Version 0 reads the Group, then the GroupDef
/// of its current version; a pinned version reads its GroupDef. Each read
/// is charged.
fn resolve_admin<V: StateView + ?Sized>(r: &mut Reader<'_>, view: &V, g: &GroupRef, field: u32) -> Result<(), Fail> {
    if g.is_none() {
        return Ok(());
    }
    let version = match g.version {
        0 => match r.read::<Group, V>(view, keys::group(&g.group_id))? {
            Some(group) => group.version,
            None => return Err(Fail::field(codes::GROUP_NOT_FOUND, field)),
        },
        v => v,
    };
    let Some(def) = r.read::<GroupDef, V>(view, keys::group_def(&g.group_id, version))? else {
        if g.version == 0 {
            return Err(Fail::Stop(ExecError::Invariant("a Group without its current GroupDef")));
        }
        return Err(Fail::field(codes::GROUP_NOT_FOUND, field));
    };
    if admits_everyone(&def) {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, field));
    }
    Ok(())
}

/// `policyHash`: keccak256 of the WavePolicy value's CE body (P40 7.5).
pub fn policy_hash(p: &WavePolicy) -> Result<B32, ExecError> {
    let bytes = records::encode_value(WavePolicy::FAMILY, p.to_fields()).map_err(records::AccessError::Record)?;
    // A value is `uint16 family || uint16 schemaVersion || CE(fields)`.
    Ok(keccak256(&bytes[4..]))
}

/// WAVE_CREATE (1.15). Its base counts the WAVE NumberCounter and
/// IdToNumber.
pub fn wave_create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::WaveCreate) -> Result<(), Fail> {
    let mut r = Reader::new(cx);
    let p = cx.header.principal;
    let controller = if o.controller == ZERO32 { p } else { o.controller };
    check_controller(&mut r, &*s, &controller, 2)?;
    resolve(&mut r, &*s, &o.read_group, 3)?;
    resolve(&mut r, &*s, &o.post_group, 4)?;
    resolve_admin(&mut r, &*s, &o.admin_group, 5)?;
    let h = cx.block.height;
    let w = ids::object_id(cx.tx_id, 0, kind::WAVE);
    let policy = WavePolicy {
        read_group: o.read_group,
        post_group: o.post_group,
        admin_group: o.admin_group,
        activation_height: h,
    };
    typed::put(s, &keys::wave_policy(&w, 1), &policy)?;
    let wv = Wave {
        version: 1,
        controller,
        wave_type: wave::CHAT,
        status: wave::OPEN,
        read_group: o.read_group,
        post_group: o.post_group,
        admin_group: o.admin_group,
        policy_version: 1,
        policy_hash: policy_hash(&policy)?,
        metadata_cid: o.metadata_cid.clone(),
        decisions: 0,
        origin: origin::NATIVE,
    };
    typed::put(s, &keys::wave(&w), &wv)?;
    typed::put(
        s,
        &keys::role_grant(&w, role::ADMIN, &controller),
        &RoleGrant { version: 1, granted_by: p, expires_at: 0 },
    )?;
    numbers::assign(s, numbers::kind::WAVE, &ZERO32, &w, h)?;
    Ok(())
}

/// WAVE_POLICY_REPLACE (1.15), checks 1 to 4 and the wave's scope; a
/// decision's scope goes on in `decisions::policy_replace_at_decision`.
/// Its base counts the Wave and the WavePolicy.
pub fn wave_policy_replace(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::WavePolicyReplace) -> Result<(), Fail> {
    let mut r = Reader::new(cx);
    let p = cx.header.principal;
    let w = open_wave(&*s, &o.wave_id, 1)?;
    if r.is_manager(&*s, &o.wave_id, &w)?.is_none() {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if o.new_controller != ZERO32 && p != w.controller {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 5));
    }
    // At a decision's scope field 8 is zero by step 6 and the wave's admin
    // group is kept.
    if !o.decision_scope() && o.admin_group != w.admin_group && p != w.controller {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 8));
    }
    if w.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if o.decision_scope() {
        return decisions::policy_replace_at_decision(s, cx, o, &w, &mut r);
    }
    if o.new_controller != ZERO32 {
        check_controller(&mut r, &*s, &o.new_controller, 5)?;
    }
    resolve(&mut r, &*s, &o.read_group, 6)?;
    resolve(&mut r, &*s, &o.post_group, 7)?;
    if o.admin_group == w.admin_group {
        resolve(&mut r, &*s, &o.admin_group, 8)?;
    } else {
        resolve_admin(&mut r, &*s, &o.admin_group, 8)?;
    }
    let groups = (o.read_group, o.post_group, o.admin_group);
    let groups_change = groups != (w.read_group, w.post_group, w.admin_group);
    let controller = if o.new_controller == ZERO32 { w.controller } else { o.new_controller };
    if !groups_change && o.metadata_cid == w.metadata_cid && controller == w.controller {
        return Err(Fail::field(codes::NO_CHANGE, 0));
    }
    let version = w.version.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, 2))?;
    let mut nw = Wave { version, controller, metadata_cid: o.metadata_cid.clone(), ..w };
    if groups_change {
        let pv = nw.policy_version.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, 0))?;
        let policy = WavePolicy {
            read_group: o.read_group,
            post_group: o.post_group,
            admin_group: o.admin_group,
            activation_height: cx.block.height,
        };
        typed::put(s, &keys::wave_policy(&o.wave_id, pv), &policy)?;
        nw.read_group = o.read_group;
        nw.post_group = o.post_group;
        nw.admin_group = o.admin_group;
        nw.policy_version = pv;
        nw.policy_hash = policy_hash(&policy)?;
    }
    typed::put(s, &keys::wave(&o.wave_id), &nw)?;
    Ok(())
}

/// WAVE_CLOSE (1.15), the controller's alone. Its base counts the Wave.
pub fn wave_close(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::WaveClose) -> Result<(), Fail> {
    let w = open_wave(&*s, &o.wave_id, 1)?;
    if cx.header.principal != w.controller {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if w.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if w.decisions != 0 {
        return Err(Fail::field(codes::DECISIONS_LIVE, 1));
    }
    let version = w.version.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, 2))?;
    typed::put(s, &keys::wave(&o.wave_id), &Wave { status: wave::CLOSED, version, ..w })?;
    Ok(())
}

/// MODERATION_DECIDE (1.15), all subjects or none. Its base counts the
/// Wave; each subject is priced apart (5.4).
pub fn moderation_decide(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::ModerationDecide) -> Result<(), Fail> {
    let mut r = Reader::new(cx);
    let p = cx.header.principal;
    let w = open_wave(&*s, &o.wave_id, 1)?;
    if !r.is_moderator(&*s, &o.wave_id, &w)? {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if w.policy_version != o.policy_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    // Check every subject before any write; a decision read once.
    let mut seen: Vec<(B32, Decision)> = Vec::new();
    for (i, sub) in o.subjects.iter().enumerate() {
        // 5.4: each subject's reads and compute as it is checked.
        cx.meter.add(chain_tx::work::moderation_subject_work(cx.params))?;
        let item = |code| Fail::Rule(Reject::field(code, 4, i as u32 + 1));
        let ek = keys::entry(&sub.subject_id);
        if !records::exists(&*s, &ek)? {
            return Err(item(codes::NOT_FOUND));
        }
        let e: Entry = typed::get(&*s, &ek)?;
        let d = match seen.iter().find(|(id, _)| *id == e.decision_id) {
            Some((_, d)) => d.clone(),
            None => {
                let d: Decision = typed::get_present(&*s, &keys::decision(&e.decision_id), "an entry of no decision")?;
                seen.push((e.decision_id, d.clone()));
                d
            }
        };
        if d.wave_id != o.wave_id {
            return Err(item(codes::SUBJECT_NOT_IN_WAVE));
        }
        if e.version != sub.version {
            return Err(item(codes::STALE_VERSION));
        }
        if decisions::due(&d, cx.block.time_ms) || d.phase != decision::OPEN {
            return Err(item(codes::RESULT_PENDING));
        }
        if e.status != entry::ACTIVE {
            return Err(item(codes::ENTRY_NOT_ACTIVE));
        }
    }
    for sub in &o.subjects {
        let mk = keys::moderation(&o.wave_id, &sub.subject_id);
        let old: Moderation = typed::get(&*s, &mk)?;
        let version = old.version.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, 4))?;
        let m = Moderation {
            action: wave::DISQUALIFY,
            version,
            policy_version: o.policy_version,
            until: 0,
            decided_by: p,
            reason_hash: o.reason_hash,
        };
        typed::put(s, &mk, &m)?;
        // An earlier subject's leave may have moved this entry in its
        // decision's list: read it again.
        let e: Entry = typed::get_present(&*s, &keys::entry(&sub.subject_id), "a checked subject gone")?;
        decisions::entry_leave(s, &sub.subject_id, &e, entry::DISQUALIFIED, cx.block.height)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::meter::Meter;
    use crate::params::Params;
    use crate::typed::{AuthorEntries, DecisionEntryAt, Principal};
    use crate::waves::membership::tests::{group, world, READ};
    use chain_state::{Overlay, State};
    use chain_tx::rules::Rules;
    use chain_tx::wave_ops::{group as grp, Clause, DecisionConfig, Member, SubjectRef};

    const OTHER: B32 = [0x0b; 32];
    const W: B32 = [0x77; 32];
    const D: B32 = [0xd1; 32];
    const CID: [u8; 36] = {
        let mut c = [0x5a; 36];
        c[0] = 0x01;
        c[1] = 0x55;
        c[2] = 0x12;
        c[3] = 0x20;
        c
    };

    fn params() -> Params {
        Params::new(Rules::row7_preview([0; 32]))
    }

    fn run<F>(s: &mut dyn StateWrite, who: B32, f: F) -> (Result<(), Fail>, u64)
    where
        F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
    {
        let (h, w, p) = (chain_tx::header::TxHeader { principal: who, ..wallet_header() }, wallet(), params());
        let m = Meter::unlimited();
        let c = Cx { meter: &m, ..cx(&h, &w, &p) };
        (f(s, &c), m.op_work())
    }

    fn rule(code: u16, f: u32, i: u32) -> Result<(), Fail> {
        Err(Fail::Rule(Reject::field(code, f, i)))
    }

    fn person(s: &mut State, p: &B32) {
        typed::put(s, &keys::principal(p), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
    }

    #[test]
    fn wave_create_writes_the_wave_its_policy_admin_and_number() {
        let (mut s, _) = world();
        let g = group(&mut s, 1, GroupDef { predicate_mode: grp::ALL_CLAUSES, ..GroupDef::default() });
        let body = wo::WaveCreate { wave_type: 1, read_group: g, metadata_cid: CID.to_vec(), ..Default::default() };
        let mut o = Overlay::new(&s);
        assert_eq!(run(&mut o, P, |s, c| wave_create(s, c, &body)), (Ok(()), READ), "one GroupRef read");
        let w = ids::object_id(&TX_ID, 0, kind::WAVE);
        let wv: Wave = typed::get(&o, &keys::wave(&w)).unwrap();
        let policy: WavePolicy = typed::get(&o, &keys::wave_policy(&w, 1)).unwrap();
        assert_eq!(policy, WavePolicy { read_group: g, activation_height: BLOCK.height, ..WavePolicy::default() });
        assert_eq!(
            (wv.version, wv.controller, wv.status, wv.policy_version, wv.decisions, wv.origin),
            (1, P, 1, 1, 0, 1)
        );
        assert_eq!(wv.policy_hash, policy_hash(&policy).unwrap());
        assert_eq!(wv.metadata_cid, CID.to_vec());
        let admin: RoleGrant = typed::get(&o, &keys::role_grant(&w, role::ADMIN, &P)).unwrap();
        assert_eq!(admin, RoleGrant { version: 1, granted_by: P, expires_at: 0 });
        assert_eq!(numbers::number_of(&o, numbers::kind::WAVE, &ZERO32, &w).unwrap(), Some(1));
        // A group that is not there, pinned or not; a controller that is no
        // ACTIVE principal.
        let gone = wo::WaveCreate { post_group: GroupRef { group_id: [9; 32], version: 0 }, ..body.clone() };
        assert_eq!(run(&mut Overlay::new(&s), P, |s, c| wave_create(s, c, &gone)).0, rule(0x2401, 4, 0));
        let pinned = wo::WaveCreate { admin_group: GroupRef { version: 2, ..g }, ..body.clone() };
        assert_eq!(run(&mut Overlay::new(&s), P, |s, c| wave_create(s, c, &pinned)).0, rule(0x2401, 5, 0));
        let ctl = wo::WaveCreate { controller: OTHER, ..body.clone() };
        assert_eq!(run(&mut Overlay::new(&s), P, |s, c| wave_create(s, c, &ctl)).0, rule(0x100F, 2, 0));
        person(&mut s, &OTHER);
        let mut o = Overlay::new(&s);
        assert_eq!(run(&mut o, P, |s, c| wave_create(s, c, &ctl)), (Ok(()), 2 * READ));
        let admin: RoleGrant = typed::get(&o, &keys::role_grant(&w, role::ADMIN, &OTHER)).unwrap();
        assert_eq!(admin.granted_by, P, "the controller's ADMIN grant, given by p");
    }

    fn a_wave(s: &mut State, decisions: u32) -> Wave {
        let policy = WavePolicy::default();
        let w = Wave {
            version: 1,
            controller: P,
            wave_type: 1,
            status: wave::OPEN,
            policy_version: 1,
            policy_hash: policy_hash(&policy).unwrap(),
            decisions,
            origin: 1,
            ..Wave::default()
        };
        typed::put(s, &keys::wave(&W), &w).unwrap();
        typed::put(s, &keys::wave_policy(&W, 1), &policy).unwrap();
        w
    }

    #[test]
    fn wave_policy_replace_at_the_waves_scope() {
        let (mut s, _) = world();
        person(&mut s, &OTHER);
        a_wave(&mut s, 0);
        let g = group(&mut s, 1, GroupDef { predicate_mode: grp::ALL_CLAUSES, ..GroupDef::default() });
        let body = wo::WavePolicyReplace { wave_id: W, expected_version: 1, ..Default::default() };
        let go =
            |s: &mut dyn StateWrite, who, b: &wo::WavePolicyReplace| run(s, who, |s, c| wave_policy_replace(s, c, b));
        assert_eq!(go(&mut Overlay::new(&s), P, &body).0, rule(0x100C, 0, 0), "nothing changes");
        let nowhere = wo::WavePolicyReplace { wave_id: [9; 32], ..body.clone() };
        assert_eq!(go(&mut Overlay::new(&s), P, &nowhere).0, rule(0x1002, 1, 0));
        let gone = wo::WavePolicyReplace { admin_group: GroupRef { group_id: [8; 32], version: 0 }, ..body.clone() };
        assert_eq!(go(&mut Overlay::new(&s), P, &gone).0, rule(0x2401, 8, 0));
        assert_eq!(go(&mut Overlay::new(&s), OTHER, &body).0, rule(0x1004, 1, 0));
        assert_eq!(
            go(&mut Overlay::new(&s), P, &wo::WavePolicyReplace { expected_version: 2, ..body.clone() }).0,
            rule(0x1001, 2, 0)
        );
        // A metadata change keeps the policy's version.
        let doc = wo::WavePolicyReplace { metadata_cid: CID.to_vec(), ..body.clone() };
        let mut o = Overlay::new(&s);
        go(&mut o, P, &doc).0.unwrap();
        let wv: Wave = typed::get(&o, &keys::wave(&W)).unwrap();
        assert_eq!((wv.version, wv.policy_version, wv.metadata_cid.len()), (2, 1, 36));
        // New groups: policyVersion 2, its WavePolicy and hash.
        let read = wo::WavePolicyReplace { read_group: g, ..body.clone() };
        let mut o = Overlay::new(&s);
        assert_eq!(go(&mut o, P, &read), (Ok(()), READ));
        let wv: Wave = typed::get(&o, &keys::wave(&W)).unwrap();
        let pv: WavePolicy = typed::get(&o, &keys::wave_policy(&W, 2)).unwrap();
        assert_eq!((wv.policy_version, wv.read_group, pv.read_group), (2, g, g));
        assert_eq!(wv.policy_hash, policy_hash(&pv).unwrap());
        // A new controller: from the controller only, and an ACTIVE one.
        let mut s2 = s.copy_full();
        typed::put(
            &mut s2,
            &keys::role_grant(&W, role::ADMIN, &OTHER),
            &RoleGrant { version: 1, granted_by: P, expires_at: 0 },
        )
        .unwrap();
        let nc = wo::WavePolicyReplace { new_controller: OTHER, ..body.clone() };
        assert_eq!(go(&mut Overlay::new(&s2), OTHER, &nc).0, rule(0x1004, 5, 0), "an ADMIN is no controller");
        assert_eq!(
            go(&mut Overlay::new(&s2), P, &wo::WavePolicyReplace { new_controller: [0x99; 32], ..body.clone() }).0,
            rule(0x100F, 5, 0)
        );
        let mut o = Overlay::new(&s2);
        assert_eq!(go(&mut o, P, &nc), (Ok(()), READ));
        assert_eq!(typed::get::<Wave, _>(&o, &keys::wave(&W)).unwrap().controller, OTHER);
        // A decision's scope goes to the decisions half (the results lane's
        // `lifecycle::policy_replace`): no Decision D here, 0x1002 field 3.
        let scoped = wo::WavePolicyReplace {
            decision_id: D,
            expected_config_version: 1,
            decision: Some(Box::new(DecisionConfig::default())),
            ..body.clone()
        };
        assert_eq!(go(&mut Overlay::new(&s), P, &scoped).0, rule(0x1002, 3, 0));
    }

    #[test]
    fn wave_close_needs_no_live_decision_and_is_final() {
        let (mut s, _) = world();
        a_wave(&mut s, 1);
        let body = wo::WaveClose { wave_id: W, expected_version: 1, disposition: 1 };
        let go = |s: &mut dyn StateWrite, who, b: &wo::WaveClose| run(s, who, |s, c| wave_close(s, c, b)).0;
        assert_eq!(go(&mut Overlay::new(&s), P, &body), rule(0x2506, 1, 0));
        a_wave(&mut s, 0);
        assert_eq!(go(&mut Overlay::new(&s), OTHER, &body), rule(0x1004, 1, 0));
        assert_eq!(go(&mut Overlay::new(&s), P, &wo::WaveClose { expected_version: 3, ..body }), rule(0x1001, 2, 0));
        go(&mut s, P, &body).unwrap();
        let wv: Wave = typed::get(&s, &keys::wave(&W)).unwrap();
        assert_eq!((wv.status, wv.version), (wave::CLOSED, 2));
        assert_eq!(go(&mut s, P, &wo::WaveClose { expected_version: 2, ..body }), rule(0x2501, 1, 0), "final");
        assert_eq!(go(&mut s, P, &wo::WaveClose { wave_id: [9; 32], ..body }), rule(0x1002, 1, 0));
        let doc =
            wo::WavePolicyReplace { wave_id: W, expected_version: 2, metadata_cid: CID.to_vec(), ..Default::default() };
        assert_eq!(run(&mut s, P, |s, c| wave_policy_replace(s, c, &doc)).0, rule(0x2501, 1, 0), "a CLOSED wave");
    }

    /// Wave W controlled by OTHER, `admin` its admin group, and a WavePolicy
    /// to match.
    fn others_wave(s: &mut State, admin: GroupRef) -> Wave {
        let policy = WavePolicy { admin_group: admin, ..WavePolicy::default() };
        let w = Wave {
            version: 1,
            controller: OTHER,
            wave_type: 1,
            status: wave::OPEN,
            admin_group: admin,
            policy_version: 1,
            policy_hash: policy_hash(&policy).unwrap(),
            origin: 1,
            ..Wave::default()
        };
        typed::put(s, &keys::wave(&W), &w).unwrap();
        typed::put(s, &keys::wave_policy(&W, 1), &policy).unwrap();
        w
    }

    fn list_of(who: &[B32]) -> GroupDef {
        let includes = who.iter().map(|p| Member { kind: grp::PRINCIPAL, value: *p }).collect();
        GroupDef { predicate_mode: grp::LIST_ONLY, includes, ..GroupDef::default() }
    }

    fn all_clauses(clauses: Vec<Clause>, includes: Vec<Member>, excludes: Vec<Member>) -> GroupDef {
        GroupDef { predicate_mode: grp::ALL_CLAUSES, clauses, includes, excludes, ..GroupDef::default() }
    }

    fn tdh_at_least(min: i64) -> Clause {
        Clause { metric: grp::TDH, category: ZERO32, rater: ZERO32, min, max: i64::MAX }
    }

    /// P61 1.15: another manager, an admin-group member or an
    /// ADMIN grant, may not change the admin group or close the wave; the
    /// controller may. At a decision's scope the wave's admin group is not
    /// in play.
    #[test]
    fn only_the_controller_changes_the_admin_group_or_closes_the_wave() {
        let (mut s, lists) = world();
        person(&mut s, &OTHER);
        let list = group(&mut s, 2, list_of(&[P]));
        let other_list = group(&mut s, 3, list_of(&[P, OTHER]));
        let wv = others_wave(&mut s, list);
        let body = wo::WavePolicyReplace { wave_id: W, expected_version: 1, admin_group: list, ..Default::default() };
        let go =
            |s: &mut dyn StateWrite, who, b: &wo::WavePolicyReplace| run(s, who, |s, c| wave_policy_replace(s, c, b));
        // P manages through the admin group.
        let m = Meter::unlimited();
        let mut r = Reader::for_principal(P, BLOCK.time_ms, READ, &lists, &m);
        assert_eq!(r.is_manager(&s, &W, &wv), Ok(Some(crate::waves::Manage::AdminGroup)));
        for admin in [GroupRef::default(), other_list, GroupRef { version: 1, ..list }] {
            let b = wo::WavePolicyReplace { admin_group: admin, ..body.clone() };
            assert_eq!(go(&mut Overlay::new(&s), P, &b).0, rule(0x1004, 8, 0), "{admin:?}");
            // Before the version check.
            let stale = wo::WavePolicyReplace { expected_version: 9, ..b };
            assert_eq!(go(&mut Overlay::new(&s), P, &stale).0, rule(0x1004, 8, 0));
        }
        // The admin group kept: P changes the document.
        let doc = wo::WavePolicyReplace { metadata_cid: CID.to_vec(), ..body.clone() };
        let mut o = Overlay::new(&s);
        go(&mut o, P, &doc).0.unwrap();
        let wv: Wave = typed::get(&o, &keys::wave(&W)).unwrap();
        assert_eq!((wv.version, wv.admin_group, wv.metadata_cid.len()), (2, list, 36));
        // The admin group kept: P changes the read and post groups too.
        let groups = wo::WavePolicyReplace { read_group: other_list, post_group: list, ..body.clone() };
        let mut o = Overlay::new(&s);
        go(&mut o, P, &groups).0.unwrap();
        let wv: Wave = typed::get(&o, &keys::wave(&W)).unwrap();
        assert_eq!((wv.read_group, wv.post_group, wv.admin_group, wv.policy_version), (other_list, list, list, 2));
        // The controller changes it, here to none.
        let none = wo::WavePolicyReplace { admin_group: GroupRef::default(), ..body.clone() };
        let mut o = Overlay::new(&s);
        assert_eq!(go(&mut o, OTHER, &none), (Ok(()), 0), "the controller: no membership read, no group");
        let wv: Wave = typed::get(&o, &keys::wave(&W)).unwrap();
        assert_eq!((wv.admin_group, wv.policy_version), (GroupRef::default(), 2));
        // An ADMIN grant is no controller either.
        let mut s2 = s.copy_full();
        others_wave(&mut s2, GroupRef::default());
        let grant = RoleGrant { version: 1, granted_by: OTHER, expires_at: 0 };
        typed::put(&mut s2, &keys::role_grant(&W, role::ADMIN, &P), &grant).unwrap();
        assert_eq!(go(&mut Overlay::new(&s2), P, &body).0, rule(0x1004, 8, 0), "an ADMIN grant adds a group");
        let doc2 = wo::WavePolicyReplace { admin_group: GroupRef::default(), ..doc.clone() };
        assert_eq!(go(&mut Overlay::new(&s2), P, &doc2).0, Ok(()));
        // A decision's scope: fields 6 to 8 are zero and the wave's admin
        // group stays; the admin-group test does not apply and the
        // decisions half runs (no Decision D here: 0x1002 field 3).
        let scoped = wo::WavePolicyReplace {
            decision_id: D,
            expected_config_version: 1,
            admin_group: GroupRef::default(),
            decision: Some(Box::new(DecisionConfig::default())),
            ..body.clone()
        };
        assert_eq!(go(&mut Overlay::new(&s), P, &scoped).0, rule(0x1002, 3, 0));
        // WAVE_CLOSE: neither an admin-group member nor an ADMIN grant, and
        // no membership read; the controller closes.
        let close = wo::WaveClose { wave_id: W, expected_version: 1, disposition: 1 };
        let shut = |s: &mut dyn StateWrite, who| run(s, who, |s, c| wave_close(s, c, &close));
        assert_eq!(shut(&mut Overlay::new(&s), P), (rule(0x1004, 1, 0), 0));
        assert_eq!(shut(&mut Overlay::new(&s2), P), (rule(0x1004, 1, 0), 0));
        let mut o = Overlay::new(&s);
        assert_eq!(shut(&mut o, OTHER), (Ok(()), 0));
        assert_eq!(typed::get::<Wave, _>(&o, &keys::wave(&W)).unwrap().status, wave::CLOSED);
    }

    /// P61 1.15: an admin group that admits everyone, ALL_CLAUSES with
    /// no clause whatever its lists, is refused in WAVE_CREATE (field 5)
    /// and WAVE_POLICY_REPLACE (field 8); 0x1004 after the ref resolves.
    #[test]
    fn an_admin_group_may_not_admit_everyone() {
        let (mut s, _) = world();
        person(&mut s, &OTHER);
        let p_member = Member { kind: grp::PRINCIPAL, value: P };
        let o_member = Member { kind: grp::PRINCIPAL, value: OTHER };
        let everyone = group(&mut s, 3, all_clauses(vec![], vec![], vec![]));
        let with_includes = group(&mut s, 4, all_clauses(vec![], vec![p_member], vec![]));
        let but_one = group(&mut s, 5, all_clauses(vec![], vec![], vec![o_member]));
        let tdh = group(&mut s, 6, all_clauses(vec![tdh_at_least(1)], vec![], vec![]));
        // The import's "nobody": ALL_CLAUSES with one TDH clause from -1 to -1.
        let never = Clause { metric: grp::TDH, category: ZERO32, rater: ZERO32, min: -1, max: -1 };
        let nobody = group(&mut s, 7, all_clauses(vec![never], vec![], vec![]));
        let list = group(&mut s, 8, list_of(&[P]));
        let create = |s: &mut dyn StateWrite, admin: GroupRef| {
            let b = wo::WaveCreate { wave_type: 1, admin_group: admin, ..Default::default() };
            run(s, P, |s, c| wave_create(s, c, &b))
        };
        for g in [everyone, with_includes, but_one] {
            assert_eq!(create(&mut Overlay::new(&s), g), (rule(0x1004, 5, 0), 2 * READ), "{g:?}: Group, GroupDef");
            let pinned = GroupRef { version: 1, ..g };
            assert_eq!(create(&mut Overlay::new(&s), pinned), (rule(0x1004, 5, 0), READ), "{g:?} pinned: its GroupDef");
        }
        for g in [tdh, nobody, list] {
            assert_eq!(create(&mut Overlay::new(&s), g), (Ok(()), 2 * READ), "{g:?}");
            assert_eq!(create(&mut Overlay::new(&s), GroupRef { version: 1, ..g }), (Ok(()), READ));
        }
        assert_eq!(create(&mut Overlay::new(&s), GroupRef::default()), (Ok(()), 0), "no admin group");
        // A pinned version that is not there: 0x2401 still.
        let gone = GroupRef { version: 2, ..everyone };
        assert_eq!(create(&mut Overlay::new(&s), gone).0, rule(0x2401, 5, 0));
        // The read and post groups may admit everyone.
        let open = wo::WaveCreate { wave_type: 1, read_group: everyone, post_group: everyone, ..Default::default() };
        assert_eq!(run(&mut Overlay::new(&s), P, |s, c| wave_create(s, c, &open)).0, Ok(()));
        // WAVE_POLICY_REPLACE at the wave's scope, by the controller.
        a_wave(&mut s, 0);
        let body = wo::WavePolicyReplace { wave_id: W, expected_version: 1, ..Default::default() };
        let go = |s: &mut dyn StateWrite, b: &wo::WavePolicyReplace| run(s, P, |s, c| wave_policy_replace(s, c, b));
        for g in [everyone, with_includes, but_one, GroupRef { version: 1, ..everyone }] {
            let b = wo::WavePolicyReplace { admin_group: g, ..body.clone() };
            assert_eq!(go(&mut Overlay::new(&s), &b).0, rule(0x1004, 8, 0), "{g:?}");
        }
        let b = wo::WavePolicyReplace { admin_group: list, ..body.clone() };
        assert_eq!(go(&mut Overlay::new(&s), &b), (Ok(()), 2 * READ));
        // A wave already holding one (an imported shape): a change that keeps
        // it is not tested again (its Group, one read), so the document and
        // other groups still change; the controller may replace it.
        let mut s2 = s.copy_full();
        let wk = keys::wave(&W);
        let held = Wave { admin_group: everyone, ..typed::get(&s2, &wk).unwrap() };
        typed::put(&mut s2, &wk, &held).unwrap();
        let keep = wo::WavePolicyReplace { admin_group: everyone, metadata_cid: CID.to_vec(), ..body.clone() };
        assert_eq!(go(&mut Overlay::new(&s2), &keep), (Ok(()), READ));
        let other_everyone = wo::WavePolicyReplace { admin_group: with_includes, ..body.clone() };
        assert_eq!(go(&mut Overlay::new(&s2), &other_everyone).0, rule(0x1004, 8, 0));
        let fix = wo::WavePolicyReplace { admin_group: list, ..body.clone() };
        assert_eq!(go(&mut Overlay::new(&s2), &fix), (Ok(()), 2 * READ));
    }

    /// Decision D of wave W with `n` ACTIVE entries [0xe0 + i], author P.
    fn decision_with(s: &mut State, n: u8) -> Vec<B32> {
        let d = Decision {
            wave_id: W,
            config_version: 1,
            status: decision::PUBLISHED,
            phase: decision::OPEN,
            config: DecisionConfig {
                kind: decision::RANK,
                first_result: BLOCK.time_ms + 1,
                ..DecisionConfig::default()
            },
            next_result_time: BLOCK.time_ms + 1,
            active_entries: u32::from(n),
            ..Decision::default()
        };
        typed::put(s, &keys::decision(&D), &d).unwrap();
        let ids: Vec<B32> = (0..n).map(|i| [0xe0 + i; 32]).collect();
        for (i, e) in ids.iter().enumerate() {
            let en = Entry {
                decision_id: D,
                author: P,
                version: 1,
                status: entry::ACTIVE,
                list_index: i as u32,
                ..Entry::default()
            };
            typed::put(s, &keys::entry(e), &en).unwrap();
            typed::put(s, &keys::decision_entry_at(&D, i as u32), &DecisionEntryAt { entry_id: *e }).unwrap();
        }
        typed::put(s, &keys::author_entries(&D, &P), &AuthorEntries { active: n }).unwrap();
        ids
    }

    #[test]
    fn moderation_decides_all_subjects_or_none() {
        let (mut s, _) = world();
        person(&mut s, &OTHER);
        a_wave(&mut s, 1);
        let ids = decision_with(&mut s, 3);
        let subj = |e: &B32, version| SubjectRef { subject_id: *e, version };
        let body = wo::ModerationDecide {
            wave_id: W,
            policy_version: 1,
            action: 1,
            subjects: vec![subj(&ids[0], 1), subj(&ids[2], 1)],
            reason_hash: [0x3a; 32],
            until: 0,
        };
        let go = |s: &mut dyn StateWrite, who, b: &wo::ModerationDecide| run(s, who, |s, c| moderation_decide(s, c, b));
        assert_eq!(go(&mut Overlay::new(&s), OTHER, &body).0, rule(0x1004, 1, 0), "no moderator");
        assert_eq!(
            go(&mut Overlay::new(&s), P, &wo::ModerationDecide { policy_version: 2, ..body.clone() }).0,
            rule(0x1001, 2, 0)
        );
        // The second subject fails each check in turn; nothing is written.
        let second = |e: SubjectRef| wo::ModerationDecide { subjects: vec![subj(&ids[0], 1), e], ..body.clone() };
        let mut o = Overlay::new(&s);
        assert_eq!(go(&mut o, P, &second(subj(&[0xee; 32], 1))).0, rule(0x1002, 4, 2));
        assert!(o.diff().is_empty());
        assert_eq!(go(&mut Overlay::new(&s), P, &second(subj(&ids[1], 2))).0, rule(0x1001, 4, 2));
        let mut s2 = s.copy_full();
        let other_wave = Decision { wave_id: [0x78; 32], ..typed::get(&s2, &keys::decision(&D)).unwrap() };
        typed::put(&mut s2, &keys::decision(&D), &other_wave).unwrap();
        assert_eq!(go(&mut Overlay::new(&s2), P, &body).0, rule(0x2504, 4, 1));
        let mut s2 = s.copy_full();
        let due = Decision { next_result_time: BLOCK.time_ms, ..typed::get(&s2, &keys::decision(&D)).unwrap() };
        typed::put(&mut s2, &keys::decision(&D), &due).unwrap();
        assert_eq!(go(&mut Overlay::new(&s2), P, &body).0, rule(0x2601, 4, 1), "due");
        let mut s2 = s.copy_full();
        let won = Entry { status: entry::WINNER, ..typed::get(&s2, &keys::entry(&ids[2])).unwrap() };
        typed::put(&mut s2, &keys::entry(&ids[2]), &won).unwrap();
        assert_eq!(go(&mut Overlay::new(&s2), P, &body).0, rule(0x2609, 4, 2));
        // A MODERATOR grant moderates; both leave ACTIVE, the list closes up.
        typed::put(
            &mut s,
            &keys::role_grant(&W, role::MODERATOR, &OTHER),
            &RoleGrant { version: 1, granted_by: P, expires_at: 0 },
        )
        .unwrap();
        let (res, ru) = go(&mut s, OTHER, &body);
        assert_eq!(
            (res, ru),
            (Ok(()), 2 * READ + 2 * (6 * READ + 12_000)),
            "isModerator's two grant reads, two subjects"
        );
        let d: Decision = typed::get(&s, &keys::decision(&D)).unwrap();
        assert_eq!((d.active_entries, d.left_height), (1, BLOCK.height));
        let left: DecisionEntryAt = typed::get(&s, &keys::decision_entry_at(&D, 0)).unwrap();
        assert_eq!(left.entry_id, ids[1]);
        assert_eq!(typed::get::<Entry, _>(&s, &keys::entry(&ids[1])).unwrap().list_index, 0);
        assert!(!records::exists(&s, &keys::decision_entry_at(&D, 1)).unwrap());
        assert_eq!(typed::get::<AuthorEntries, _>(&s, &keys::author_entries(&D, &P)).unwrap().active, 1);
        for e in [ids[0], ids[2]] {
            let en: Entry = typed::get(&s, &keys::entry(&e)).unwrap();
            assert_eq!((en.status, en.version), (entry::DISQUALIFIED, 2));
            let m: Moderation = typed::get(&s, &keys::moderation(&W, &e)).unwrap();
            assert_eq!(
                m,
                Moderation {
                    action: 1,
                    version: 1,
                    policy_version: 1,
                    until: 0,
                    decided_by: OTHER,
                    reason_hash: [0x3a; 32]
                }
            );
        }
        // A CLOSED wave is not moderated.
        let closed = Wave { status: wave::CLOSED, ..typed::get(&s, &keys::wave(&W)).unwrap() };
        typed::put(&mut s, &keys::wave(&W), &closed).unwrap();
        let last = wo::ModerationDecide { subjects: vec![subj(&ids[1], 1)], ..body };
        assert_eq!(go(&mut s, P, &last).0, rule(0x2501, 1, 0));
        assert_eq!(go(&mut s, P, &wo::ModerationDecide { wave_id: [9; 32], ..last }).0, rule(0x1002, 1, 0));
    }
}
