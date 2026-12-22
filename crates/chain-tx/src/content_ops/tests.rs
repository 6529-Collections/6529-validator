//! The content changes' step-6 rules: each field in order with its code and
//! detail, rule version 18's values against the catalogue's whole, the mode
//! in force, and the bodies' types.

use super::*;
use crate::schema::registry;

fn rules() -> Rules {
    Rules::nft_preview([3; 32])
}

fn cid() -> Vec<u8> {
    let mut c = vec![0x01, 0x55, 0x12, 0x20];
    c.extend([7u8; 32]);
    c
}

fn enum_(f: u32) -> Result<(), Reject> {
    Err(Reject::field(codes::BAD_ENUM, f, 0))
}

fn rule_(f: u32) -> Result<(), Reject> {
    Err(Reject::field(codes::FIELD_RULE, f, 0))
}

fn bound_(f: u32) -> Result<(), Reject> {
    Err(Reject::field(codes::FIELD_BOUND, f, 0))
}

fn offer() -> ContentSet {
    ContentSet {
        work_id: [9; 32],
        act: act::OFFER,
        manifest_hash: [6; 32],
        content_root: [5; 32],
        content_cid: cid(),
        note_hash: [4; 32],
    }
}

fn freeze() -> ContentSet {
    ContentSet { work_id: [9; 32], act: act::FREEZE, ..ContentSet::default() }
}

fn renounce() -> PowerRenounce {
    PowerRenounce { object_kind: object_kind::WORK, object_id: [9; 32], power: power::EDIT, creator: HOLDER_PATH }
}

fn cancel(slot: u8, index: u8) -> PowerCancel {
    PowerCancel { object_kind: object_kind::WORK, object_id: [9; 32], slot, index, creator: HOLDER_PATH }
}

#[test]
fn rule_version_18_opens_the_edit_power_and_both_acts() {
    let o = Open::of(&rules());
    assert_eq!(*o, Open::RV18);
    assert_eq!(o.acts, &[act::OFFER, act::FREEZE]);
    assert_eq!((o.object_kinds, o.renounce_powers), (&[object_kind::WORK][..], &[power::EDIT][..]));
    assert_eq!((o.cancel_slots, o.cancel_powers), (&[slot::POWER, slot::MODE_FREEZE][..], &[power::EDIT][..]));
    assert!(!o.approvals);
    // The catalogue's whole has every value; rule version 18's is inside it.
    for (part, whole) in [
        (o.acts, Open::WHOLE.acts),
        (o.object_kinds, Open::WHOLE.object_kinds),
        (o.renounce_powers, Open::WHOLE.renounce_powers),
        (o.cancel_slots, Open::WHOLE.cancel_slots),
        (o.cancel_powers, Open::WHOLE.cancel_powers),
    ] {
        assert!(part.iter().all(|v| whole.contains(v)));
    }
}

#[test]
fn content_set_step_6_in_field_order() {
    let c = |o: ContentSet| check_content_set(&o, &rules());
    assert_eq!(c(offer()), Ok(()));
    assert_eq!(c(ContentSet { content_cid: Vec::new(), note_hash: ZERO32, ..offer() }), Ok(()));
    assert_eq!(c(freeze()), Ok(()));
    assert_eq!(c(ContentSet { work_id: ZERO32, ..offer() }), rule_(1));
    for a in [0, 3, 255] {
        assert_eq!(c(ContentSet { act: a, ..offer() }), enum_(2), "act {a}");
    }
    // An offer carries its content; a freeze carries none.
    assert_eq!(c(ContentSet { manifest_hash: ZERO32, ..offer() }), rule_(3));
    assert_eq!(c(ContentSet { content_root: ZERO32, ..offer() }), rule_(4));
    assert_eq!(c(ContentSet { manifest_hash: [1; 32], ..freeze() }), rule_(3));
    assert_eq!(c(ContentSet { content_root: [1; 32], ..freeze() }), rule_(4));
    assert_eq!(c(ContentSet { content_cid: cid(), ..freeze() }), rule_(5));
    assert_eq!(c(ContentSet { note_hash: [1; 32], ..freeze() }), rule_(6));
    assert_eq!(c(ContentSet { content_cid: vec![2; 36], ..offer() }), Err(Reject::field(codes::BAD_CID, 5, 0)));
    // A Cid's form first, then a freeze's empty one.
    assert_eq!(c(ContentSet { content_cid: vec![2; 36], ..freeze() }), Err(Reject::field(codes::BAD_CID, 5, 0)));
    // The first failing field is the one named.
    assert_eq!(c(ContentSet { manifest_hash: ZERO32, content_root: ZERO32, ..offer() }), rule_(3));
}

#[test]
fn power_renounce_step_6_in_field_order() {
    let c = |o: PowerRenounce| check_power_renounce(&o, &rules());
    let w = |o: PowerRenounce| check_power_renounce_in(&o, &Open::WHOLE);
    assert_eq!(c(renounce()), Ok(()));
    assert_eq!(c(PowerRenounce { creator: 0, ..renounce() }), Ok(()), "a creator's standing right to end EDIT");
    assert_eq!(c(PowerRenounce { creator: 63, ..renounce() }), Ok(()), "the creator is the handler's to find");
    // A collection's ban is shut at rule version 18; 0 and 3 are no kind.
    for k in [0, object_kind::COLLECTION, 3] {
        assert_eq!(c(PowerRenounce { object_kind: k, ..renounce() }), enum_(1), "kind {k}");
    }
    assert_eq!(c(PowerRenounce { object_id: ZERO32, ..renounce() }), rule_(2));
    assert_eq!(c(PowerRenounce { power: 0, ..renounce() }), enum_(3));
    assert_eq!(c(PowerRenounce { power: 14, ..renounce() }), enum_(3));
    assert_eq!(c(PowerRenounce { power: power::ADD_WORK, ..renounce() }), rule_(3), "a collection's own power");
    for p in [1, 2, 5, 6, 7, 8, 9, 10, 11, 12, 13] {
        assert_eq!(c(PowerRenounce { power: p, ..renounce() }), enum_(3), "power {p} is shut at 18");
        assert_eq!(w(PowerRenounce { power: p, ..renounce() }), Ok(()), "power {p} is the catalogue's");
    }
    // Under the catalogue's whole: a standing right is ROYALTY's and EDIT's
    // alone, and a collection has none.
    assert_eq!(w(PowerRenounce { power: power::ROYALTY, creator: 2, ..renounce() }), Ok(()));
    assert_eq!(w(PowerRenounce { power: power::MINT, creator: 2, ..renounce() }), rule_(4));
    let ban = PowerRenounce { object_kind: object_kind::COLLECTION, power: power::EDIT, ..renounce() };
    assert_eq!(w(ban.clone()), Ok(()));
    assert_eq!(w(PowerRenounce { power: power::ADD_WORK, ..ban.clone() }), Ok(()), "a collection bans ADD_WORK");
    assert_eq!(w(PowerRenounce { creator: 0, ..ban }), rule_(4));
}

#[test]
fn power_cancel_step_6_in_field_order() {
    let c = |o: PowerCancel| check_power_cancel(&o, &rules());
    let w = |o: PowerCancel| check_power_cancel_in(&o, &Open::WHOLE);
    assert_eq!(c(cancel(slot::POWER, power::EDIT)), Ok(()));
    assert_eq!(c(PowerCancel { creator: 3, ..cancel(slot::POWER, power::EDIT) }), Ok(()), "a standing ending");
    assert_eq!(c(cancel(slot::MODE_FREEZE, 0)), Ok(()));
    for k in [0, object_kind::COLLECTION, 3] {
        assert_eq!(c(PowerCancel { object_kind: k, ..cancel(slot::POWER, power::EDIT) }), enum_(1), "kind {k}");
    }
    assert_eq!(c(PowerCancel { object_id: ZERO32, ..cancel(slot::POWER, power::EDIT) }), rule_(2));
    // Slots 2 to 5 are shut at rule version 18; 0 and 7 are no slot.
    for s in [0, slot::CLASS_CLOSE, slot::CONTROL_OFFER, slot::RESALE, slot::LICENSE_WIDEN, 7] {
        assert_eq!(c(cancel(s, 1)), enum_(3), "slot {s}");
    }
    // Slot 1 undoes an ending of EDIT alone at rule version 18.
    for p in [0, 1, 2, 3, 5, 6, 7, 13, 14] {
        assert_eq!(c(cancel(slot::POWER, p)), enum_(4), "power {p}");
    }
    // Slot 6 names the work's mode: no index, and no creator.
    assert_eq!(c(cancel(slot::MODE_FREEZE, 4)), rule_(4));
    assert_eq!(c(PowerCancel { creator: 0, ..cancel(slot::MODE_FREEZE, 0) }), rule_(5));
    // The catalogue's whole: slot 1's power 0 and 14 are no power; slots 2
    // and 4 need a class, and a work; slot 3 no index; a named creator
    // only with slot 1, or slot 4 in the stage `approvals`.
    assert_eq!(w(cancel(slot::POWER, 0)), enum_(4));
    assert_eq!(w(cancel(slot::POWER, 14)), enum_(4));
    assert_eq!(w(cancel(slot::POWER, power::ROYALTY)), Ok(()));
    assert_eq!(w(cancel(slot::CLASS_CLOSE, 0)), bound_(4));
    assert_eq!(w(cancel(slot::RESALE, 0)), bound_(4));
    let coll = |s: u8, i: u8| PowerCancel { object_kind: object_kind::COLLECTION, ..cancel(s, i) };
    assert_eq!(w(coll(slot::CLASS_CLOSE, 1)), rule_(4));
    assert_eq!(w(coll(slot::RESALE, 1)), rule_(4));
    assert_eq!(w(coll(slot::MODE_FREEZE, 0)), rule_(4));
    assert_eq!(w(coll(slot::POWER, power::MINT)), Ok(()), "a ban's cancel");
    assert_eq!(w(cancel(slot::CONTROL_OFFER, 1)), rule_(4));
    assert_eq!(w(cancel(slot::CONTROL_OFFER, 0)), Ok(()));
    assert_eq!(w(PowerCancel { creator: 0, ..cancel(slot::RESALE, 1) }), Ok(()));
    let early = Open { approvals: false, ..Open::WHOLE };
    assert_eq!(check_power_cancel_in(&PowerCancel { creator: 0, ..cancel(slot::RESALE, 1) }, &early), rule_(5));
    assert_eq!(w(PowerCancel { creator: 0, ..cancel(slot::CLASS_CLOSE, 1) }), rule_(5));
    assert_eq!(w(PowerCancel { creator: 0, ..coll(slot::POWER, power::MINT) }), rule_(5));
}

#[test]
fn content_accept_step_6() {
    let a = ContentAccept { work_id: [9; 32], class_index: 1, serial: 0, version: 2 };
    assert_eq!(check_content_accept(&a), Ok(()));
    assert_eq!(check_content_accept(&ContentAccept { serial: 7, version: u32::MAX, ..a.clone() }), Ok(()));
    assert_eq!(check_content_accept(&ContentAccept { work_id: ZERO32, ..a.clone() }), rule_(1));
    assert_eq!(check_content_accept(&ContentAccept { class_index: 0, ..a.clone() }), bound_(2));
    for v in [0, 1] {
        assert_eq!(check_content_accept(&ContentAccept { version: v, ..a.clone() }), bound_(4), "version {v}");
    }
}

#[test]
fn the_mode_in_force_reads_a_freeze_from_its_time() {
    let (f, p) = (mutability::FROZEN, mutability::PROPOSE);
    // No freeze: the stored mode.
    assert_eq!(mode_in_force(p, 0, 0, 5), p);
    // A pending freeze: the stored mode until its time, FROZEN from it.
    assert_eq!(mode_in_force(p, f, 100, 99), p);
    assert_eq!(mode_in_force(p, f, 100, 100), f);
    assert_eq!(mode_in_force(p, f, 100, 101), f);
    assert!(proposes(p, f, 100, 99) && !proposes(p, f, 100, 100));
    assert!(!proposes(f, 0, 0, 1));
}

#[test]
fn the_bodies_round_trip_and_their_types() {
    let reg = registry();
    let want = [
        (
            crate::ops::code::POWER_RENOUNCE,
            "PowerRenounceBody(uint8 objectKind,bytes32 objectId,uint8 power,uint8 creator)",
        ),
        (
            crate::ops::code::CONTENT_SET,
            "ContentSetBody(bytes32 workId,uint8 act,bytes32 manifestHash,bytes32 contentRoot,bytes contentCid,\
             bytes32 noteHash)",
        ),
        (
            crate::ops::code::POWER_CANCEL,
            "PowerCancelBody(uint8 objectKind,bytes32 objectId,uint8 slot,uint8 index,uint8 creator)",
        ),
        (
            crate::ops::code::CONTENT_ACCEPT,
            "ContentAcceptBody(bytes32 workId,uint8 classIndex,uint64 serial,uint32 version)",
        ),
    ];
    for (c, body) in want {
        let primary = reg.primary_type(c, 1).expect("a primary type");
        assert_eq!(reg.encode_type(&format!("{primary}Body")), body, "0x{c:04X}");
    }
    for c in crate::schema::CONTENT_OPS {
        assert!(reg.primary_type(c, 1).is_some(), "0x{c:04X}");
    }
    let ops = [
        crate::ops::Op::ContentSet(offer()),
        crate::ops::Op::ContentSet(freeze()),
        crate::ops::Op::PowerRenounce(renounce()),
        crate::ops::Op::PowerCancel(cancel(slot::MODE_FREEZE, 0)),
        crate::ops::Op::ContentAccept(ContentAccept { work_id: [9; 32], class_index: 2, serial: 7, version: 3 }),
    ];
    for op in ops {
        let back = crate::ops::Op::from_value(op.code(), &op.to_value());
        assert_eq!(back.as_ref(), Some(&op), "0x{:04X}", op.code());
    }
}
