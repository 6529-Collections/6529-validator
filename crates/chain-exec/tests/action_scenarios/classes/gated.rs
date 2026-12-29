//! NF4.4 signed list-only gate. The group version is fixed at declaration.
//! A principal's wallet set, including an excluded wallet, can still change.
use super::pooled_identity::{mint, take};
use super::*;
use chain_exec::typed::{Receipt, Unit};
use chain_tx::{
    beyond::classes::GATED,
    header::ROLE_JOINER,
    ops::{IdentityJoin, IdentityRemove},
    wave_ops::{group, Clause, GroupCreate, GroupReplace, Member},
};

pub(crate) const DENIED: u16 = 0x3479;

pub(crate) fn list(x: &mut Run) -> B32 {
    let mut includes: Vec<_> =
        [3, 5, 6].into_iter().map(|i| Member { kind: group::PRINCIPAL, value: person(i) }).collect();
    // An address of Identity 4 other than the one submitting its orders.
    includes.push(Member { kind: group::ADDRESS, value: addr(12) });
    includes.sort_by_key(|m| (m.kind, m.value));
    let g = GroupCreate {
        visibility: group::PUBLIC,
        predicate_mode: group::LIST_ONLY,
        includes,
        excludes: vec![Member { kind: group::ADDRESS, value: addr(6) }],
        ..Default::default()
    };
    ids::object_id(&x.previous(1, &Op::GroupCreate(g), 0), 0, ids::kind::GROUP)
}

pub(crate) fn change_wallet(x: &mut Run, join: bool) {
    let wallet = wallet(12).address();
    if join {
        x.with_second_wallet(4, &Op::IdentityJoin(IdentityJoin { wallet }), ROLE_JOINER, 12, 0);
    } else {
        x.previous(4, &Op::IdentityRemove(IdentityRemove { wallet }), 0);
    }
    assert_eq!(money::bound_to(&x.s, &wallet).unwrap(), join.then(|| person(4)));
}

pub(crate) fn declaration(w: B32, g: B32) -> Vec<Value> {
    let mut f = extended(builders::terms(w, false, false));
    f[10] = N(GATED.into());
    f[20] = N(1);
    f[21] = b(g);
    f
}

fn open(x: &mut Run, window: bool) -> (B32, B32) {
    let g = list(x);
    let w = create(x, Some((0x03ff, vec![])));
    let mut f = declaration(w, g);
    if window {
        f[3] = N(no::supply::WINDOW.into());
        f[5] = N((T - DAY).into());
        f[6] = N((T + DAY).into());
        f[11] = N(no::sale::FIXED_PRICE.into());
        f[12] = N(101);
        f[17] = N(4);
    }
    x.request(1, person(1), ADD, S(f), 0);
    decide(x, w, 1, no::accept::ACCEPT);
    assert_eq!(work(x, &w).status, Work::OPEN);
    let c = row(x, &w, 1);
    assert_eq!((c.binding, c.binding_ref, c.binding_arg), (GATED, g, 1));
    (w, g)
}

fn send(x: &mut Run, w: B32, from: u8, to: u8, origin: u8) -> B32 {
    let give = Op::NftTransfer(no::NftTransfer {
        work_id: w,
        class_index: 1,
        serial: 1,
        quantity: 1,
        recipient_kind: no::recipient::ADDRESS,
        recipient: addr(to),
        as_receipt: no::as_receipt::LAND,
        fee: 0,
    });
    let tx = x.request(from, ZERO32, (give.code(), 1), give.to_value(), 0);
    let id = ids::receipt_id(&tx, 1);
    let r = receipt(x, &id);
    assert_eq!((r.origin, r.recipient, r.serial), (origin, addr(to), 1));
    id
}

fn refuse(x: &mut Run, who: u8, id: B32) {
    x.request(who, ZERO32, (0x1414, 1), S(vec![L(vec![b(id)])]), 0);
}

pub(crate) fn returned() -> (Run, B32) {
    let mut x = Run::new();
    x.funded_day();
    let (w, _) = open(&mut x, false);
    let tx = mint(&mut x, w, 1, 2, 1, 0, 0);
    let id = ids::receipt_id(&tx, 1);
    assert_eq!(receipt(&x, &id).origin, Receipt::MINT);
    take(&mut x, 2, id, DENIED);
    refuse(&mut x, 2, id);
    let u = x.unit(w, 1);
    assert_eq!(u.holder, addr(1));
    assert_ne!(u.flags & Unit::UNPLACED, 0);
    (x, w)
}

#[test]
fn only_a_nonzero_version_of_a_public_list_can_open() {
    let mut x = Run::new();
    let g = list(&mut x);
    let w = create(&mut x, Some((0x03ff, vec![])));
    let f = declaration(w, g);
    for (i, value, code) in [
        (21, N(0), codes::FIELD_RULE),
        (21, N(1 << 32), codes::FIELD_BOUND),
        (22, z(), codes::FIELD_RULE),
        (10, N(no::numbering::NONE.into()), codes::BAD_ENUM),
    ] {
        let mut bad = f.clone();
        bad[i - 1] = value;
        x.uncharged(1, person(1), ADD, S(bad), Reject::field(code, if i == 10 { 11 } else { i as u32 }, 0));
    }
    for (i, value) in [(20, N(2)), (21, b([0x25; 32]))] {
        let mut missing = f.clone();
        missing[i] = value;
        x.request(1, person(1), ADD, S(missing), codes::GROUP_NOT_FOUND);
    }
    // The test clock bounds clause operands at 2^53 - 1. A proposed
    // unbounded TDH minimum (max = 2^63 - 1) is not expressible here.
    let max = i64::try_from(x.p.rules.max_vote_abs).unwrap();
    for metric in [None, Some(group::TDH), Some(group::REP), Some(group::NIC), Some(group::LEVEL)] {
        let dynamic = GroupCreate {
            visibility: group::PUBLIC,
            predicate_mode: group::ALL_CLAUSES,
            clauses: metric
                .into_iter()
                .map(|metric| Clause { metric, category: ZERO32, rater: ZERO32, min: 1, max })
                .collect(),
            ..Default::default()
        };
        let id = ids::object_id(&x.previous(1, &Op::GroupCreate(dynamic), 0), 0, ids::kind::GROUP);
        x.request(1, person(1), ADD, S(declaration(w, id)), 0x348f);
    }
    assert!(!records::exists(&x.s, &keys::nft_class(&w, 1)).unwrap());
    x.request(1, person(1), ADD, S(f), 0);
}

#[test]
fn a_ranked_winner_still_needs_the_list_and_a_denial_does_not_spend_the_award() {
    let mut x = Run::new();
    x.funded_day();
    let d = waves::open_ranked(&mut x);
    let g = list(&mut x);
    let w = create(&mut x, Some((0x03ff, vec![])));
    let mut f = declaration(w, g);
    f[3] = N(no::supply::DECISION.into());
    f[7] = b(d);
    f[8] = N(2);
    x.request(1, person(1), ADD, S(f), 0);
    decide(&mut x, w, 1, no::accept::ACCEPT);
    let (time, _) = waves::win(&mut x, d, [22; 32]);
    let Op::NftMint(mut m) = builders::mint(w, 1, addr(2), 2) else { unreachable!() };
    m.result_time = time;
    let mut body = m.to_fields();
    body.push(auth::empty());
    let claim = |x: &mut Run, code| x.request(2, person(2), (0x1408, 2), S(body.clone()), code);
    claim(&mut x, DENIED);
    assert_eq!(row(&x, &w, 1).minted, 0);
    x.with_second_wallet(2, &Op::IdentityJoin(IdentityJoin { wallet: wallet(12).address() }), ROLE_JOINER, 12, 0);
    claim(&mut x, 0);
    assert_eq!(row(&x, &w, 1).minted, 2);
    assert_eq!(x.unit(w, 2).holder, addr(2));
    claim(&mut x, codes::ALREADY_EXISTS);
}

#[test]
fn a_paid_window_checks_the_minter_and_excludes_before_includes() {
    let mut x = Run::new();
    let (w, g) = open(&mut x, true);
    let newer = GroupReplace {
        group_id: g,
        expected_version: 1,
        predicate_mode: group::LIST_ONLY,
        includes: vec![Member { kind: group::PRINCIPAL, value: person(2) }],
        ..Default::default()
    };
    x.previous(1, &Op::GroupReplace(newer), 0);
    // The new list would let 2 mint and exclude 3. Neither change applies.
    for who in [2, 6] {
        mint(&mut x, w, who, who, 1, 101, DENIED);
        assert_eq!(x.principal_cash(who), BAL);
    }
    assert_eq!(x.cash(1), BAL);
    mint(&mut x, w, 3, 3, 1, 101, 0);
    assert_eq!((x.cash(1), x.principal_cash(3)), (BAL + 101, BAL - 101));
    assert_eq!(x.unit(w, 1).holder, addr(3));
    let c = row(&x, &w, 1);
    assert_eq!((c.minted, c.pending_qty, c.sale_count, c.volume), (1, 0, 1, 101));
}

#[test]
fn returns_need_no_list_entry_and_only_mint_returns_restore_the_placement_mark() {
    let (mut x, w) = returned();
    let id = send(&mut x, w, 1, 4, Receipt::MINT);
    take(&mut x, 4, id, DENIED);
    change_wallet(&mut x, true);
    take(&mut x, 4, id, 0);
    assert_eq!(x.unit(w, 1).holder, addr(4));
    assert_eq!(x.unit(w, 1).flags & Unit::UNPLACED, 0);
    change_wallet(&mut x, false);
    let gift = send(&mut x, w, 4, 6, Receipt::TRANSFER);
    take(&mut x, 6, gift, DENIED);
    refuse(&mut x, 6, gift);
    assert_eq!(x.unit(w, 1).holder, addr(4));
    assert_eq!(x.unit(w, 1).flags & Unit::UNPLACED, 0);
    let gift = send(&mut x, w, 4, 3, Receipt::TRANSFER);
    take(&mut x, 3, gift, 0);
    assert_eq!(x.unit(w, 1).holder, addr(3));
    let c = row(&x, &w, 1);
    assert_eq!((c.minted, c.burned, c.pending_qty), (1, 0, 0));
}

#[test]
fn imported_lists_use_the_same_inclusion_and_exclusion_order() {
    // The importer's member-presence rows represent this version. Every
    // operation from class creation onwards still goes through admission.
    let mut x = Run::new();
    let g = [0x43; 32];
    let group =
        typed::Group { version: 1, controller: person(1), visibility: group::PUBLIC, origin: 2, ..Default::default() };
    let def = typed::GroupDef {
        predicate_mode: group::LIST_ONLY,
        stored_includes: 2,
        stored_excludes: 1,
        ..Default::default()
    };
    typed::put(&mut x.s, &keys::group(&g), &group).unwrap();
    typed::put(&mut x.s, &keys::group_def(&g, 1), &def).unwrap();
    for (list, kind, value) in [
        (group::INCLUDE, group::ADDRESS, addr(3)),
        (group::INCLUDE, group::PRINCIPAL, person(2)),
        (group::EXCLUDE, group::ADDRESS, addr(2)),
    ] {
        records::write(&mut x.s, &keys::group_member(&g, 1, list, kind, &value), vec![]).unwrap();
    }
    let w = create(&mut x, Some((0x03ff, vec![])));
    x.request(1, person(1), ADD, S(declaration(w, g)), 0);
    decide(&mut x, w, 1, no::accept::ACCEPT);
    for (who, want) in [(2, DENIED), (3, 0)] {
        let tx = mint(&mut x, w, 1, who, 1, 0, 0);
        let id = ids::receipt_id(&tx, 1);
        take(&mut x, who, id, want);
        if want != 0 {
            refuse(&mut x, who, id);
        }
    }
    assert_eq!(x.unit(w, 2).holder, addr(3));
}

#[test]
fn an_unavailable_definition_denies_acquisition_but_cannot_strand_a_return() {
    let mut x = Run::new();
    let (w, g) = open(&mut x, false);
    let tx = mint(&mut x, w, 1, 3, 1, 0, 0);
    let id = ids::receipt_id(&tx, 1);
    // Deliberately incomplete state. No supported transaction deletes a
    // pinned version. The refusal is NF4.4's unavailable-data control.
    records::remove(&mut x.s, &keys::group_def(&g, 1)).unwrap();
    take(&mut x, 3, id, DENIED);
    refuse(&mut x, 3, id);
    assert_eq!(x.unit(w, 1).holder, addr(1));
    assert_ne!(x.unit(w, 1).flags & Unit::UNPLACED, 0);
    assert_eq!(row(&x, &w, 1).pending_qty, 0);
}

#[test]
fn an_included_principals_place_follows_its_heir() {
    use chain_tx::{
        header::ROLE_MERGE_SOURCE,
        merges::{IdentityMerge, IdentityMergeStep},
    };
    let mut x = Run::new();
    x.funded_day();
    let (w, _) = open(&mut x, false);
    let tx = mint(&mut x, w, 1, 2, 1, 0, 0);
    let id = ids::receipt_id(&tx, 1);
    take(&mut x, 2, id, DENIED);
    let merge = Op::IdentityMerge(IdentityMerge { from: person(3), keep_handle: 0, max_units: 0 });
    x.with_second_wallet(2, &merge, ROLE_MERGE_SOURCE, 3, 0);
    let step = Op::IdentityMergeStep(IdentityMergeStep { into: person(2), max_units: 48 });
    for _ in 0..2 {
        x.request(5, ZERO32, (step.code(), step.version()), step.to_value(), 0);
    }
    let p = typed::get::<typed::Principal, _>(&x.s, &keys::principal(&person(2))).unwrap();
    assert_eq!(p.merged_from, vec![person(3)]);
    take(&mut x, 2, id, 0);
    assert_eq!(x.unit(w, 1).holder, addr(2));
}

#[test]
fn an_unbound_address_has_no_principal_even_when_explicitly_listed() {
    let mut x = Run::new();
    let asset = x.cur();
    money::credit_unbound(&mut x.s, &wallet(12).address(), &asset, BAL, x.height - 1).unwrap();
    let (w, _) = open(&mut x, false);
    let tx = mint(&mut x, w, 1, 12, 1, 0, 0);
    let id = ids::receipt_id(&tx, 1);
    take(&mut x, 12, id, DENIED);
    refuse(&mut x, 12, id);
    assert_eq!(x.unit(w, 1).holder, addr(1));
}

#[test]
fn mixed_fixed_issues_gate_the_issuer_once_and_the_other_recipient_at_acceptance() {
    let mut x = Run::new();
    x.funded_day();
    let (w, _) = open(&mut x, false);
    let Op::NftMint(mut m) = builders::mint(w, 1, addr(3), 1) else { unreachable!() };
    m.mints.push(no::MintEntry { recipient_kind: no::recipient::ADDRESS, recipient: addr(1), quantity: 2 });
    let mut f = m.to_fields();
    f.push(auth::empty());
    let issue = |x: &mut Run, want| x.request(1, person(1), (0x1408, 2), S(f.clone()), want);
    let failed = issue(&mut x, DENIED);
    assert!(!records::exists(&x.s, &keys::receipt(&ids::receipt_id(&failed, 1))).unwrap());
    assert_eq!(row(&x, &w, 1).minted, 0);
    let wallet = wallet(12).address();
    x.with_second_wallet(1, &Op::IdentityJoin(IdentityJoin { wallet }), ROLE_JOINER, 12, 0);
    let id = ids::receipt_id(&issue(&mut x, 0), 1);
    assert_eq!(receipt(&x, &id).origin, Receipt::MINT);
    let c = row(&x, &w, 1);
    assert_eq!((c.minted, c.pending_qty), (3, 1));
    for serial in [2, 3] {
        let u = x.unit(w, serial);
        assert_eq!(u.holder, addr(1));
        assert_ne!(u.flags & Unit::PRIMARY_PENDING, 0);
    }
    take(&mut x, 3, id, 0);
    let u = x.unit(w, 1);
    assert_eq!(u.holder, addr(3));
    assert_eq!(u.flags & (Unit::UNPLACED | Unit::PRIMARY_PENDING), 0);
    assert_eq!(row(&x, &w, 1).pending_qty, 0);
}

#[test]
fn minting_to_self_checks_the_signer_but_expiry_restores_a_nonmember() {
    let mut x = Run::new();
    let (w, _) = open(&mut x, false);
    mint(&mut x, w, 1, 1, 1, 0, DENIED);
    let tx = mint(&mut x, w, 1, 3, 1, 0, 0);
    let id = ids::receipt_id(&tx, 1);
    let end = (receipt(&x, &id).expires_ms / DAY + 1) * DAY;
    x.queue(end);
    assert_eq!(x.unit(w, 1).holder, addr(1));
    assert_ne!(x.unit(w, 1).flags & Unit::UNPLACED, 0);
    assert!(!records::exists(&x.s, &keys::receipt(&id)).unwrap());
}
