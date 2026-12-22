//! GROUP_CREATE (0x0401), GROUP_REPLACE (0x0402), ROLE_GRANT (0x0403) and
//! ROLE_REVOKE (0x0404): P61 1.15, rule version 7. A bound wallet of p
//! signs each (step 5 refuses a session key, 0x020D); step 6 has checked
//! the bodies (chain-tx `wave_ops`).
//!
//! | Operation | # | Check, in order | On failure |
//! | --- | ---: | --- | --- |
//! | GROUP_CREATE | 1 | the controller (field 1, or p) is an ACTIVE principal; p needs no read | 0x100F, field 1 |
//! | GROUP_CREATE | 2 | each REP clause's non-zero category has its Category | 0x2703, field 5, the item |
//! | GROUP_REPLACE | 1 | `Group[groupId]` present | 0x2401, field 1 |
//! | GROUP_REPLACE | 2 | its controller is p | 0x1004, field 1 |
//! | GROUP_REPLACE | 3 | its version is field 2 | 0x1001, field 2 |
//! | GROUP_REPLACE | 4 | a present `newController` is an ACTIVE principal | 0x100F, field 3 |
//! | GROUP_REPLACE | 5 | each REP clause's non-zero category has its Category | 0x2703, field 6, the item |
//! | GROUP_REPLACE | 6 | the controller or the definition changes | 0x100C, 0 |
//! | ROLE_GRANT | 1, 2 | `Wave[scopeId]` present; OPEN | 0x1002, 0x2501, field 1 |
//! | ROLE_GRANT | 3 | `isManager(wave, p)` | 0x1004, field 1 |
//! | ROLE_GRANT | 4 | `member` is an ACTIVE principal | 0x100F, field 3 |
//! | ROLE_GRANT | 5 | the grant's version, 0 when absent, is field 5 | 0x1001, field 5 |
//! | ROLE_GRANT | 6 | `expiresAt` 0 or above tau | 0x100E, field 4 |
//! | ROLE_GRANT | 7 | p manages through an expiring grant only, expiry e: `expiresAt` non-zero and at most e | 0x2402, field 4 |
//! | ROLE_REVOKE | 1 | the grant present | 0x1002, field 1 |
//! | ROLE_REVOKE | 2 | its version is field 4 | 0x1001, field 4 |
//! | ROLE_REVOKE | 3 | p may revoke it (below) | 0x1004, field 1 |
//!
//! ROLE_REVOKE's check 3, in this order, stopping at the first that holds:
//! p is `member`, with no read; reading the wave, p is its controller or
//! `isMember(adminGroup, p)`; p holds a live ADMIN grant of the wave and the
//! role is MODERATOR or CURATOR, or it is ADMIN with `grantedBy` p.
//!
//! **Effects.** GROUP_CREATE: g = `ObjectId(txId, 0, GROUP)`, `Group[g]` =
//! (1, the controller, PUBLIC, tau, NATIVE) and `GroupDef[(g, 1)]` = (the
//! defHash or zero, the mode, the lists as signed, 0, 0, h). GROUP_REPLACE:
//! `GroupDef[(groupId, v + 1)]` likewise, and `Group` at v + 1 with the new
//! controller, if any, and `activeFrom` tau; every earlier version stays.
//! ROLE_GRANT: `RoleGrant[(scopeId, role, member)]` = (field 5 + 1, p,
//! `expiresAt`). ROLE_REVOKE: the grant is deleted, a CLOSED wave's too.
//!
//! **Work** (P61 5.4): beyond each operation's base, 3,700 RU a read for
//! the reads its base does not count, as they are made: a controller other
//! than p, each REP clause's Category, `isManager`, and ROLE_REVOKE's
//! admin group's `isMember` when read (`waves::Reader` charges them).

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{B32, ZERO32};
use chain_tx::ids::{self, kind};
use chain_tx::wave_ops::{self as wo, group, origin, role, wave, Clause, Member};

use super::Cx;
use crate::error::Fail;
use crate::typed::{self, Category, Group, GroupDef, Principal, RoleGrant, Wave};
use crate::waves::{Manage, Reader};

/// 1.15's "an ACTIVE principal": a Principal of kind PERSON and status
/// ACTIVE, read uncharged where the operation's base counts the read.
pub(crate) fn active<V: StateView + ?Sized>(view: &V, c: &B32) -> Result<bool, Fail> {
    let k = keys::principal(c);
    if !records::exists(view, &k)? {
        return Ok(false);
    }
    let pr: Principal = typed::get(view, &k)?;
    Ok(pr.kind == Principal::PERSON && pr.status == Principal::ACTIVE)
}

/// A controller `c` named by body field `field` is an ACTIVE principal:
/// p itself needs no read; another's Principal is one charged read.
pub(crate) fn check_controller<V: StateView + ?Sized>(
    r: &mut Reader<'_>,
    view: &V,
    c: &B32,
    field: u32,
) -> Result<(), Fail> {
    if c == r.principal() {
        return Ok(());
    }
    match r.read::<Principal, V>(view, keys::principal(c))? {
        Some(pr) if pr.kind == Principal::PERSON && pr.status == Principal::ACTIVE => Ok(()),
        _ => Err(Fail::field(codes::TARGET_INACTIVE, field)),
    }
}

/// Each REP clause with a non-zero category names a Category: one charged
/// read each, in list order; else 0x2703 naming `field` and the item.
fn check_categories<V: StateView + ?Sized>(
    r: &mut Reader<'_>,
    view: &V,
    clauses: &[Clause],
    field: u32,
) -> Result<(), Fail> {
    for (k, c) in clauses.iter().enumerate() {
        if c.metric == group::REP
            && c.category != ZERO32
            && r.read::<Category, V>(view, keys::category(&c.category))?.is_none()
        {
            return Err(Fail::Rule(Reject::field(codes::CATEGORY_NOT_FOUND, field, k as u32 + 1)));
        }
    }
    Ok(())
}

/// A GroupDef as an operation writes it: inline lists, no stored ones.
fn definition(
    def_hash: &B32,
    mode: u8,
    clauses: &[Clause],
    includes: &[Member],
    excludes: &[Member],
    height: u64,
) -> GroupDef {
    GroupDef {
        def_hash: *def_hash,
        predicate_mode: mode,
        clauses: clauses.to_vec(),
        includes: includes.to_vec(),
        excludes: excludes.to_vec(),
        stored_includes: 0,
        stored_excludes: 0,
        activation_height: height,
    }
}

/// GROUP_CREATE (1.15).
pub fn group_create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::GroupCreate) -> Result<(), Fail> {
    let mut r = Reader::new(cx);
    let p = cx.header.principal;
    let controller = if o.controller == ZERO32 { p } else { o.controller };
    check_controller(&mut r, &*s, &controller, 1)?;
    check_categories(&mut r, &*s, &o.clauses, 5)?;
    let g = ids::object_id(cx.tx_id, 0, kind::GROUP);
    let gr = Group {
        version: 1,
        controller,
        visibility: group::PUBLIC,
        active_from: cx.block.time_ms,
        origin: origin::NATIVE,
    };
    typed::put(s, &keys::group(&g), &gr)?;
    let d = definition(&o.def_hash, o.predicate_mode, &o.clauses, &o.includes, &o.excludes, cx.block.height);
    typed::put(s, &keys::group_def(&g, 1), &d)?;
    Ok(())
}

/// GROUP_REPLACE (1.15). Its base counts the Group and the current
/// GroupDef.
pub fn group_replace(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::GroupReplace) -> Result<(), Fail> {
    let mut r = Reader::new(cx);
    let p = cx.header.principal;
    let gk = keys::group(&o.group_id);
    if !records::exists(&*s, &gk)? {
        return Err(Fail::field(codes::GROUP_NOT_FOUND, 1));
    }
    let g: Group = typed::get(&*s, &gk)?;
    if g.controller != p {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if g.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if o.new_controller != ZERO32 {
        check_controller(&mut r, &*s, &o.new_controller, 3)?;
    }
    check_categories(&mut r, &*s, &o.clauses, 6)?;
    let old: GroupDef =
        typed::get_present(&*s, &keys::group_def(&o.group_id, g.version), "a group's current version undefined")?;
    let new = definition(&o.def_hash, o.predicate_mode, &o.clauses, &o.includes, &o.excludes, cx.block.height);
    let controller = if o.new_controller == ZERO32 { g.controller } else { o.new_controller };
    // A version with a stored list always differs: no operation writes one.
    let same = GroupDef { activation_height: 0, ..old } == GroupDef { activation_height: 0, ..new.clone() };
    if same && controller == g.controller {
        return Err(Fail::field(codes::NO_CHANGE, 0));
    }
    let version = g.version.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, 2))?;
    typed::put(s, &keys::group_def(&o.group_id, version), &new)?;
    typed::put(s, &gk, &Group { version, controller, active_from: cx.block.time_ms, ..g })?;
    Ok(())
}

/// `Wave[w]` named by body field `field`: absent fails 0x1002, CLOSED
/// 0x2501, both naming the field. The base counts the read.
pub(crate) fn open_wave<V: StateView + ?Sized>(view: &V, w: &B32, field: u32) -> Result<Wave, Fail> {
    let wk = keys::wave(w);
    if !records::exists(view, &wk)? {
        return Err(Fail::field(codes::NOT_FOUND, field));
    }
    let wv: Wave = typed::get(view, &wk)?;
    if wv.status != wave::OPEN {
        return Err(Fail::field(codes::WAVE_CLOSED, field));
    }
    Ok(wv)
}

/// ROLE_GRANT (1.15). Its base counts the Wave, the RoleGrant and the
/// member's Principal.
pub fn role_grant(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::RoleGrant) -> Result<(), Fail> {
    let mut r = Reader::new(cx);
    let p = cx.header.principal;
    let w = open_wave(&*s, &o.scope_id, 1)?;
    let Some(how) = r.is_manager(&*s, &o.scope_id, &w)? else {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    };
    if !active(&*s, &o.member)? {
        return Err(Fail::field(codes::TARGET_INACTIVE, 3));
    }
    let rk = keys::role_grant(&o.scope_id, o.role, &o.member);
    let cur: RoleGrant = typed::get(&*s, &rk)?;
    if cur.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 5));
    }
    if o.expires_at != 0 && o.expires_at <= cx.block.time_ms {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 4));
    }
    if let Manage::Expiring(e) = how {
        if o.expires_at == 0 || o.expires_at > e {
            return Err(Fail::field(codes::ROLE_EXCEEDS_ISSUER, 4));
        }
    }
    let version = o.expected_version.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, 5))?;
    typed::put(s, &rk, &RoleGrant { version, granted_by: p, expires_at: o.expires_at })?;
    Ok(())
}

/// ROLE_REVOKE (1.15). Its base counts the RoleGrant, the Wave and p's
/// ADMIN grant; the admin group's `isMember` is charged when read.
pub fn role_revoke(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::RoleRevoke) -> Result<(), Fail> {
    let mut r = Reader::new(cx);
    let p = cx.header.principal;
    let rk = keys::role_grant(&o.scope_id, o.role, &o.member);
    if !records::exists(&*s, &rk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let cur: RoleGrant = typed::get(&*s, &rk)?;
    if cur.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 4));
    }
    if !(p == o.member || may_revoke(&mut r, &*s, o, &cur)?) {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    records::remove(s, &rk)?;
    Ok(())
}

/// ROLE_REVOKE's check 3 past "p is `member`": the wave's controller or an
/// admin group member; else a live ADMIN grant of p's, for a MODERATOR or
/// CURATOR grant or an ADMIN grant p gave.
fn may_revoke<V: StateView + ?Sized>(
    r: &mut Reader<'_>,
    view: &V,
    o: &wo::RoleRevoke,
    cur: &RoleGrant,
) -> Result<bool, Fail> {
    let p = *r.principal();
    // A grant's wave is there (waves are never deleted); read as the
    // reference reads it, an absent one is no controller and no group.
    let wk = keys::wave(&o.scope_id);
    if records::exists(view, &wk)? {
        let w: Wave = typed::get(view, &wk)?;
        if p == w.controller || r.is_member(view, &w.admin_group, true)? {
            return Ok(true);
        }
    }
    let ak = keys::role_grant(&o.scope_id, role::ADMIN, &p);
    if !records::exists(view, &ak)? {
        return Ok(false);
    }
    let mine: RoleGrant = typed::get(view, &ak)?;
    Ok(r.live(&mine) && (matches!(o.role, role::MODERATOR | role::CURATOR) || cur.granted_by == p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::meter::Meter;
    use crate::params::Params;
    use crate::waves::membership::tests::{group, world, READ};
    use chain_state::{Overlay, State};
    use chain_tx::rules::Rules;

    const OTHER: B32 = [0x0b; 32];
    const MEMBER: B32 = [0x0c; 32];
    const W: B32 = [0x77; 32];

    fn params() -> Params {
        Params::new(Rules::row7_preview([0; 32]))
    }

    fn person(s: &mut State, p: &B32, status: u8) {
        typed::put(s, &keys::principal(p), &Principal { kind: 1, status, ..Principal::default() }).unwrap();
    }

    /// Runs `f` as p (or `who`) with a fresh meter; its result and the
    /// work it charged.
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

    #[test]
    fn group_create_writes_version_1() {
        let (mut s, _) = world();
        person(&mut s, &OTHER, 1);
        let body = wo::GroupCreate {
            visibility: 1,
            predicate_mode: group::ALL_CLAUSES,
            clauses: vec![Clause { metric: group::TDH, category: ZERO32, rater: ZERO32, min: 1, max: 9 }],
            ..Default::default()
        };
        let mut o = Overlay::new(&s);
        assert_eq!(run(&mut o, P, |s, c| group_create(s, c, &body)), (Ok(()), 0), "p controls: no read");
        let g = ids::object_id(&TX_ID, 0, kind::GROUP);
        assert_eq!(
            typed::get::<Group, _>(&o, &keys::group(&g)).unwrap(),
            Group { version: 1, controller: P, visibility: 1, active_from: BLOCK.time_ms, origin: 1 }
        );
        let d: GroupDef = typed::get(&o, &keys::group_def(&g, 1)).unwrap();
        assert_eq!((d.clauses.len(), d.predicate_mode, d.activation_height), (1, 2, BLOCK.height));
        // Another controller: one read; a held or absent one fails.
        let other = wo::GroupCreate { controller: OTHER, ..body.clone() };
        assert_eq!(run(&mut Overlay::new(&s), P, |s, c| group_create(s, c, &other)), (Ok(()), READ));
        person(&mut s, &OTHER, 2);
        assert_eq!(run(&mut Overlay::new(&s), P, |s, c| group_create(s, c, &other)).0, rule(0x100F, 1, 0));
        let absent = wo::GroupCreate { controller: [0x99; 32], ..body.clone() };
        assert_eq!(run(&mut Overlay::new(&s), P, |s, c| group_create(s, c, &absent)).0, rule(0x100F, 1, 0));
        // A REP clause's category must exist; the second clause is item 2.
        let cat = [0xca; 32];
        let rep = |category| Clause { metric: group::REP, category, rater: ZERO32, min: 0, max: 5 };
        let cats = wo::GroupCreate { clauses: vec![rep(ZERO32), rep(cat)], ..body.clone() };
        assert_eq!(run(&mut Overlay::new(&s), P, |s, c| group_create(s, c, &cats)), (rule(0x2703, 5, 2), READ));
        typed::put(&mut s, &keys::category(&cat), &Category { name: "Art".into(), created_height: 1 }).unwrap();
        assert_eq!(run(&mut Overlay::new(&s), P, |s, c| group_create(s, c, &cats)), (Ok(()), READ));
    }

    #[test]
    fn group_replace_checks_and_keeps_every_version() {
        let (mut s, _) = world();
        person(&mut s, &OTHER, 1);
        let g = group(&mut s, 1, GroupDef { predicate_mode: group::ALL_CLAUSES, ..GroupDef::default() });
        let body = wo::GroupReplace {
            group_id: g.group_id,
            expected_version: 1,
            predicate_mode: group::LIST_ONLY,
            includes: vec![Member { kind: group::PRINCIPAL, value: OTHER }],
            ..Default::default()
        };
        let go = |s: &mut dyn StateWrite, who, b: &wo::GroupReplace| run(s, who, |s, c| group_replace(s, c, b)).0;
        assert_eq!(
            go(&mut Overlay::new(&s), P, &wo::GroupReplace { group_id: [9; 32], ..body.clone() }),
            rule(0x2401, 1, 0)
        );
        assert_eq!(go(&mut Overlay::new(&s), OTHER, &body), rule(0x1004, 1, 0));
        assert_eq!(
            go(&mut Overlay::new(&s), P, &wo::GroupReplace { expected_version: 2, ..body.clone() }),
            rule(0x1001, 2, 0)
        );
        let held = [0x0d; 32];
        person(&mut s, &held, 2);
        assert_eq!(
            go(&mut Overlay::new(&s), P, &wo::GroupReplace { new_controller: held, ..body.clone() }),
            rule(0x100F, 3, 0)
        );
        let same = wo::GroupReplace { predicate_mode: group::ALL_CLAUSES, includes: vec![], ..body.clone() };
        assert_eq!(go(&mut Overlay::new(&s), P, &same), rule(0x100C, 0, 0), "nothing changes");
        // A new controller alone is a change.
        let mut o = Overlay::new(&s);
        assert_eq!(go(&mut o, P, &wo::GroupReplace { new_controller: OTHER, ..same.clone() }), Ok(()));
        assert_eq!(typed::get::<Group, _>(&o, &keys::group(&g.group_id)).unwrap().controller, OTHER);
        // The definition: version 2, version 1 kept.
        go(&mut s, P, &body).unwrap();
        let gr: Group = typed::get(&s, &keys::group(&g.group_id)).unwrap();
        assert_eq!((gr.version, gr.controller), (2, P));
        let v1: GroupDef = typed::get(&s, &keys::group_def(&g.group_id, 1)).unwrap();
        let v2: GroupDef = typed::get(&s, &keys::group_def(&g.group_id, 2)).unwrap();
        assert_eq!((v1.predicate_mode, v2.predicate_mode, v2.includes.len()), (2, 1, 1));
        // A REP clause's category must exist: field 6, the item.
        let cat = Clause { metric: group::REP, category: [0xcb; 32], rater: ZERO32, min: 0, max: 1 };
        let missing = wo::GroupReplace { expected_version: 2, clauses: vec![cat], ..body.clone() };
        assert_eq!(go(&mut Overlay::new(&s), P, &missing), rule(0x2703, 6, 1));
        // A version with a stored list always differs.
        let stored =
            group(&mut s, 2, GroupDef { predicate_mode: group::LIST_ONLY, stored_includes: 3, ..GroupDef::default() });
        let b = wo::GroupReplace {
            group_id: stored.group_id,
            expected_version: 1,
            predicate_mode: group::LIST_ONLY,
            ..Default::default()
        };
        assert_eq!(go(&mut Overlay::new(&s), P, &b), Ok(()));
    }

    /// A wave W controlled by P, OPEN, with `admin` its admin group.
    fn wave_of(s: &mut State, controller: B32, admin: GroupRef) {
        let w = Wave {
            version: 1,
            controller,
            wave_type: 1,
            status: wave::OPEN,
            admin_group: admin,
            policy_version: 1,
            ..Wave::default()
        };
        typed::put(s, &keys::wave(&W), &w).unwrap();
    }

    use chain_tx::wave_ops::GroupRef;

    #[test]
    fn role_grant_checks_in_order() {
        let (mut s, _) = world();
        person(&mut s, &OTHER, 1);
        person(&mut s, &MEMBER, 1);
        wave_of(&mut s, P, GroupRef::default());
        let body =
            wo::RoleGrant { scope_id: W, role: role::MODERATOR, member: MEMBER, expires_at: 0, expected_version: 0 };
        let go = |s: &mut dyn StateWrite, who, b: &wo::RoleGrant| run(s, who, |s, c| role_grant(s, c, b)).0;
        assert_eq!(
            go(&mut Overlay::new(&s), P, &wo::RoleGrant { scope_id: [9; 32], ..body.clone() }),
            rule(0x1002, 1, 0)
        );
        assert_eq!(go(&mut Overlay::new(&s), OTHER, &body), rule(0x1004, 1, 0));
        assert_eq!(
            go(&mut Overlay::new(&s), P, &wo::RoleGrant { member: [0x99; 32], ..body.clone() }),
            rule(0x100F, 3, 0)
        );
        assert_eq!(
            go(&mut Overlay::new(&s), P, &wo::RoleGrant { expected_version: 1, ..body.clone() }),
            rule(0x1001, 5, 0)
        );
        let ended = wo::RoleGrant { expires_at: BLOCK.time_ms, ..body.clone() };
        assert_eq!(go(&mut Overlay::new(&s), P, &ended), rule(0x100E, 4, 0));
        go(&mut s, P, &body).unwrap();
        let g: RoleGrant = typed::get(&s, &keys::role_grant(&W, role::MODERATOR, &MEMBER)).unwrap();
        assert_eq!(g, RoleGrant { version: 1, granted_by: P, expires_at: 0 });
        // Through an expiring ADMIN grant: no grant past its expiry.
        let e = BLOCK.time_ms + 100;
        typed::put(
            &mut s,
            &keys::role_grant(&W, role::ADMIN, &OTHER),
            &RoleGrant { version: 1, granted_by: P, expires_at: e },
        )
        .unwrap();
        let curator = wo::RoleGrant { role: role::CURATOR, ..body.clone() };
        assert_eq!(go(&mut Overlay::new(&s), OTHER, &curator), rule(0x2402, 4, 0), "no expiry");
        assert_eq!(
            go(&mut Overlay::new(&s), OTHER, &wo::RoleGrant { expires_at: e + 1, ..curator.clone() }),
            rule(0x2402, 4, 0)
        );
        assert_eq!(go(&mut Overlay::new(&s), OTHER, &wo::RoleGrant { expires_at: e, ..curator.clone() }), Ok(()));
        // A CLOSED wave grants nothing.
        let mut w: Wave = typed::get(&s, &keys::wave(&W)).unwrap();
        w.status = wave::CLOSED;
        typed::put(&mut s, &keys::wave(&W), &w).unwrap();
        assert_eq!(go(&mut Overlay::new(&s), P, &curator), rule(0x2501, 1, 0));
    }

    #[test]
    fn role_revoke_by_whom() {
        let (mut s, _) = world();
        for x in [OTHER, MEMBER] {
            person(&mut s, &x, 1);
        }
        let admins = group(
            &mut s,
            3,
            GroupDef {
                predicate_mode: group::LIST_ONLY,
                includes: vec![Member { kind: 1, value: [0x0e; 32] }],
                ..GroupDef::default()
            },
        );
        wave_of(&mut s, P, admins);
        let put_grant = |s: &mut State, role, who: &B32, by: B32| {
            typed::put(s, &keys::role_grant(&W, role, who), &RoleGrant { version: 1, granted_by: by, expires_at: 0 })
                .unwrap()
        };
        put_grant(&mut s, role::MODERATOR, &MEMBER, P);
        put_grant(&mut s, role::ADMIN, &MEMBER, P);
        let body = wo::RoleRevoke { scope_id: W, role: role::MODERATOR, member: MEMBER, expected_version: 1 };
        let go = |s: &mut dyn StateWrite, who, b: &wo::RoleRevoke| run(s, who, |s, c| role_revoke(s, c, b));
        assert_eq!(
            go(&mut Overlay::new(&s), P, &wo::RoleRevoke { role: role::CURATOR, ..body.clone() }).0,
            rule(0x1002, 1, 0)
        );
        assert_eq!(
            go(&mut Overlay::new(&s), P, &wo::RoleRevoke { expected_version: 2, ..body.clone() }).0,
            rule(0x1001, 4, 0)
        );
        // The member itself, with no read; the controller.
        assert_eq!(go(&mut Overlay::new(&s), MEMBER, &body), (Ok(()), 0));
        assert_eq!(go(&mut Overlay::new(&s), P, &body).0, Ok(()));
        // Another: the admin group read (charged), then p's own ADMIN grant.
        let (res, ru) = go(&mut Overlay::new(&s), OTHER, &body);
        assert_eq!((res, ru), (rule(0x1004, 1, 0), 2 * READ), "no right: Group and GroupDef read");
        put_grant(&mut s, role::ADMIN, &OTHER, P);
        assert_eq!(go(&mut Overlay::new(&s), OTHER, &body).0, Ok(()), "an ADMIN revokes a MODERATOR");
        let admin = wo::RoleRevoke { role: role::ADMIN, ..body.clone() };
        assert_eq!(go(&mut Overlay::new(&s), OTHER, &admin).0, rule(0x1004, 1, 0), "an ADMIN P gave");
        put_grant(&mut s, role::ADMIN, &MEMBER, OTHER);
        assert_eq!(go(&mut Overlay::new(&s), OTHER, &admin).0, Ok(()), "an ADMIN it gave");
        // A CLOSED wave's grants can still be revoked.
        let mut w: Wave = typed::get(&s, &keys::wave(&W)).unwrap();
        w.status = wave::CLOSED;
        typed::put(&mut s, &keys::wave(&W), &w).unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(go(&mut o, P, &body).0, Ok(()));
        assert!(!records::exists(&o, &keys::role_grant(&W, role::MODERATOR, &MEMBER)).unwrap());
    }

    /// P61 1.15: an admin group that admits everyone gives no one manager
    /// rights, so a listed member of one may not revoke another identity's
    /// grant; the same member of an admin list may.
    #[test]
    fn an_everyone_admin_group_revokes_nothing() {
        let (mut s, _) = world();
        for x in [OTHER, MEMBER] {
            person(&mut s, &x, 1);
        }
        let listed = Member { kind: 1, value: OTHER };
        let everyone = group(
            &mut s,
            3,
            GroupDef { predicate_mode: group::ALL_CLAUSES, includes: vec![listed], ..GroupDef::default() },
        );
        let list = group(
            &mut s,
            4,
            GroupDef { predicate_mode: group::LIST_ONLY, includes: vec![listed], ..GroupDef::default() },
        );
        let grant = RoleGrant { version: 1, granted_by: P, expires_at: 0 };
        typed::put(&mut s, &keys::role_grant(&W, role::MODERATOR, &MEMBER), &grant).unwrap();
        let body = wo::RoleRevoke { scope_id: W, role: role::MODERATOR, member: MEMBER, expected_version: 1 };
        let go = |s: &mut dyn StateWrite, who, b: &wo::RoleRevoke| run(s, who, |s, c| role_revoke(s, c, b));
        wave_of(&mut s, P, everyone);
        assert_eq!(go(&mut Overlay::new(&s), OTHER, &body).0, rule(0x1004, 1, 0), "listed in an everyone group");
        wave_of(&mut s, P, list);
        assert_eq!(go(&mut Overlay::new(&s), OTHER, &body).0, Ok(()), "listed in an admin list");
    }
}
